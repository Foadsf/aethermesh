use crate::avatar::{validate_wire_avatar, AvatarData};
use crate::crypto::{CryptoManager, NodeIdentity};
use crate::file_transfer::{chunk_file, CompletedFile, FileReassembler};
use crate::lan_discovery::local_lan_quic_addrs;
use crate::storage::{MeshDb, MAX_OVERLAY_PEERS};
use crate::wire::*;
use anyhow::Result;
use async_trait::async_trait;
use lru::LruCache;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, Mutex};

const MAX_DTN_BUNDLES: usize = 512;
const SEEN_CACHE_CAP: usize = 8192;
/// Retransmit Noise XX step 1 if a handshake stalls without completing.
const HANDSHAKE_RETRY_TIMEOUT: Duration = Duration::from_secs(8);
/// Throttle responder-to-initiator rekey nudges so beacons never flood handshakes.
const REKEY_REQUEST_COOLDOWN: Duration = Duration::from_secs(8);
/// Throttle repeated avatar fetches per peer so periodic beacons never spam requests.
const AVATAR_REQUEST_COOLDOWN: Duration = Duration::from_secs(10);
/// Expire cached DTN store-and-forward bundles after 5 minutes so `queued` drains cleanly.
const DTN_BUNDLE_TTL_MS: u64 = 5 * 60_000;

/// Beacons are broadcast every 5 s. A peer reachable over a local transport (BLE, LAN, P2P Wi-Fi)
/// that has been silent for this long is considered gone and is evicted from the peer table.
const LOCAL_PEER_TTL_MS: u64 = 90_000;
/// A peer heard locally within this window (3 beacons) stays classified as local even though
/// its Tor/I2P beacons keep arriving too; otherwise the link kind flips on every beacon and
/// each flip costs an event, a log line and a UI rebuild on every node.
const LOCAL_LINK_HOLD_MS: u64 = 15_000;
/// Tor/I2P links have much higher and burstier latency, so their peers get a longer grace period.
const OVERLAY_PEER_TTL_MS: u64 = 180_000;
/// A peer silent on local links for this long (six beacons) may be dialed over Tor/I2P.
const OVERLAY_DIAL_AFTER_MS: u64 = 30_000;
/// How often a periodic tick also announces over Tor/I2P and repeats the avatar hash. Local beacons
/// stay at every tick; overlay ones cost a circuit write per peer, and six still fit in the TTL.
const OVERLAY_BEACON_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerMode {
    Eco,      // Slow BLE scan interval, passive Wi-Fi only
    Balanced, // Moderate BLE scan, on-demand Wi-Fi escalation
    Boost,    // Continuous BLE + aggressive DTN bridge hopping
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivacyProfile {
    /// Strict offline / local only (BLE + P2P Wi-Fi + Router LAN). Zero internet traffic.
    LocalOnly,
    /// Default internet mode: Local transports + Tor v3 + I2P. Never leaks local IPs to WAN.
    AnonymousWan,
    /// Maximum reachability: Local + Tor v3 + I2P + Clearnet Direct WAN (Iroh QUIC).
    HybridMax,
}

#[derive(Debug, Clone)]
pub struct PeerView {
    pub node_id: NodeId,
    pub alias: String,
    pub caps: RadioCaps,
    pub link_kind: LinkKind,
    pub overlay: OverlayEndpoints,
    pub avatar_hash: Option<String>,
    pub last_seen_ms: u64,
    /// Last beacon received over a local link (BLE / P2P Wi-Fi / LAN); 0 if never.
    pub last_local_ms: u64,
}

#[derive(Debug, Clone)]
pub enum MeshEvent {
    PeerUpdated(PeerView),
    /// A peer stopped beaconing and was evicted from the peer table.
    PeerLost(NodeId),
    /// A peer's profile picture was fetched, validated, and stored locally.
    PeerAvatarUpdated {
        node_id: NodeId,
        avatar_hash: String,
        mime_type: String,
    },
    MessageReceived {
        from: NodeId,
        alias: String,
        channel: String,
        text: String,
        link_kind: LinkKind,
    },
    FileReceived {
        from: NodeId,
        alias: String,
        file: CompletedFile,
        link_kind: LinkKind,
    },
    WifiUpgradeRequested {
        peer: NodeId,
        mode: WifiLinkMode,
        as_host: bool,
    },
    OverlayPeerDiscovered {
        node_id: NodeId,
        alias: String,
        endpoints: OverlayEndpoints,
        /// False if another peer told us about this one.
        direct: bool,
    },
    StatusChanged {
        nearby_peers: usize,
        lan_links: usize,
        wifi_p2p_links: usize,
        tor_links: usize,
        i2p_links: usize,
        queued_bundles: usize,
    },
}

/// Platform-implemented radio & overlay transport backend.
#[async_trait]
pub trait TransportBackend: Send + Sync {
    async fn broadcast_ble_envelope(&self, raw: Vec<u8>) -> Result<()>;
    async fn send_quic_envelope(&self, peer: NodeId, raw: Vec<u8>) -> Result<()>;
    async fn broadcast_quic_envelope(&self, raw: Vec<u8>, exclude: Option<NodeId>);
    async fn connect_lan_peer(&self, peer: NodeId, addrs: Vec<SocketAddr>) -> Result<()>;
    async fn connected_lan_peers(&self) -> Vec<(NodeId, SocketAddr)>;
    /// Drops any cached link state (e.g. a QUIC connection) for a peer that expired.
    async fn forget_peer(&self, _peer: NodeId) {}

    async fn send_overlay_envelope(&self, peer: NodeId, raw: Vec<u8>) -> Result<()>;
    async fn broadcast_overlay_envelope(&self, raw: Vec<u8>, exclude: Option<NodeId>);
    async fn connect_overlay_peer(&self, peer: NodeId, endpoints: OverlayEndpoints) -> Result<()>;
    async fn local_overlay_endpoints(&self) -> OverlayEndpoints;
    async fn known_overlay_peers(&self, limit: usize) -> Vec<(NodeId, OverlayEndpoints)>;

    async fn start_wifi_host(&self, mode: WifiLinkMode) -> Result<(String, String, String)>;
    async fn join_wifi_peer(
        &self,
        mode: WifiLinkMode,
        ssid: &str,
        passphrase: &str,
        host_ip: &str,
        port: u16,
    ) -> Result<()>;
    async fn set_power_mode(&self, mode: PowerMode) -> Result<()>;
}

struct EngineState {
    alias: String,
    local_caps: RadioCaps,
    privacy_profile: PrivacyProfile,
    quic_port: u16,
    crypto: CryptoManager,
    seen: LruCache<MsgId, ()>,
    dtn_store: HashMap<MsgId, MeshEnvelope>,
    peers: HashMap<NodeId, PeerView>,
    pending_dms: HashMap<NodeId, Vec<(MeshEnvelope, LinkKind)>>,
    last_rekey_req: HashMap<NodeId, Instant>,
    last_avatar_req: HashMap<NodeId, (String, Instant)>,
    last_full_beacon: Option<Instant>,
    /// Peers present at the last full beacon; a new one gets the next full beacon at once.
    announced_to: HashSet<NodeId>,
    avatar_db: Option<MeshDb>,
    own_avatar: Option<AvatarData>,
    peer_avatars: HashMap<NodeId, AvatarData>,
    last_status: Option<StatusTuple>,
    reassembler: BleReassembler,
    file_reassembler: FileReassembler,
}

type StatusTuple = (usize, usize, usize, usize, usize, usize);

pub struct MeshEngine {
    state: Mutex<EngineState>,
    transport: Arc<dyn TransportBackend>,
    events_tx: broadcast::Sender<MeshEvent>,
}

impl MeshEngine {
    pub fn new(
        alias: String,
        local_caps: RadioCaps,
        identity: Arc<NodeIdentity>,
        transport: Arc<dyn TransportBackend>,
    ) -> Self {
        Self::with_options(
            alias,
            local_caps,
            identity,
            transport,
            PrivacyProfile::AnonymousWan,
            QUIC_PORT,
        )
    }

    pub fn with_options(
        alias: String,
        local_caps: RadioCaps,
        identity: Arc<NodeIdentity>,
        transport: Arc<dyn TransportBackend>,
        privacy_profile: PrivacyProfile,
        quic_port: u16,
    ) -> Self {
        let (events_tx, _) = broadcast::channel(256);
        Self {
            state: Mutex::new(EngineState {
                alias,
                local_caps,
                privacy_profile,
                quic_port,
                crypto: CryptoManager::new(identity),
                seen: LruCache::new(NonZeroUsize::new(SEEN_CACHE_CAP).unwrap()),
                dtn_store: HashMap::new(),
                peers: HashMap::new(),
                pending_dms: HashMap::new(),
                last_rekey_req: HashMap::new(),
                last_avatar_req: HashMap::new(),
                last_full_beacon: None,
                announced_to: HashSet::new(),
                avatar_db: None,
                own_avatar: None,
                peer_avatars: HashMap::new(),
                last_status: Some((0, 0, 0, 0, 0, 0)),
                reassembler: BleReassembler::new(),
                file_reassembler: FileReassembler::new(),
            }),
            transport,
            events_tx,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<MeshEvent> {
        self.events_tx.subscribe()
    }

    pub async fn node_id(&self) -> NodeId {
        self.state.lock().await.crypto.identity.node_id()
    }

    pub async fn alias(&self) -> String {
        self.state.lock().await.alias.clone()
    }

    pub async fn set_alias(&self, alias: String) {
        let trimmed = alias.trim();
        if !trimmed.is_empty() {
            self.state.lock().await.alias = trimmed.to_string();
        }
    }

    pub async fn privacy_profile(&self) -> PrivacyProfile {
        self.state.lock().await.privacy_profile
    }

    pub async fn set_privacy_profile(&self, profile: PrivacyProfile) {
        self.state.lock().await.privacy_profile = profile;
    }

    pub async fn set_power_mode(&self, mode: PowerMode) -> Result<()> {
        self.transport.set_power_mode(mode).await
    }

    /// Attaches a persistent per-profile SQLite `MeshDb` and loads any saved own avatar.
    pub async fn attach_db(&self, db: MeshDb) {
        let loaded_own = db.get_own_avatar().ok().flatten();
        let mut st = self.state.lock().await;
        st.avatar_db = Some(db);
        if loaded_own.is_some() {
            st.own_avatar = loaded_own;
        }
    }

    /// Sets this node's local profile avatar, persists to SQLite if attached, and announces
    /// the new `avatar_hash` to connected peers immediately.
    pub async fn set_own_avatar(&self, avatar: AvatarData) -> Result<()> {
        {
            let mut st = self.state.lock().await;
            if let Some(db) = &st.avatar_db {
                db.set_own_avatar(&avatar)?;
            }
            st.own_avatar = Some(avatar);
        }
        let _ = self.broadcast_profile_meta().await;
        Ok(())
    }

    /// Clears this node's local profile avatar and announces removal to connected peers.
    pub async fn clear_own_avatar(&self) -> Result<()> {
        {
            let mut st = self.state.lock().await;
            if let Some(db) = &st.avatar_db {
                db.clear_own_avatar()?;
            }
            st.own_avatar = None;
        }
        let _ = self.broadcast_profile_meta().await;
        Ok(())
    }

    /// Reloads own avatar from the attached `MeshDb` into memory without performing network I/O.
    pub async fn reload_own_avatar_state(&self) -> Option<String> {
        let mut st = self.state.lock().await;
        let loaded = st
            .avatar_db
            .as_ref()
            .and_then(|db| db.get_own_avatar().ok().flatten());
        let hash = loaded.as_ref().map(|a| a.avatar_hash.clone());
        st.own_avatar = loaded;
        hash
    }

    /// Reloads own avatar from the attached `MeshDb` (used when CLI updates disk while daemon runs)
    /// and announces the updated hash to connected peers with a bounded timeout so stalled peers
    /// never block callers.
    pub async fn reload_own_avatar(&self) -> Result<Option<String>> {
        let hash = self.reload_own_avatar_state().await;
        let _ =
            tokio::time::timeout(Duration::from_millis(500), self.broadcast_profile_meta()).await;
        Ok(hash)
    }

    pub async fn own_avatar(&self) -> Option<AvatarData> {
        self.state.lock().await.own_avatar.clone()
    }

    pub async fn own_avatar_hash(&self) -> Option<String> {
        self.state
            .lock()
            .await
            .own_avatar
            .as_ref()
            .map(|a| a.avatar_hash.clone())
    }

    /// Returns cached avatar bytes + MIME type for a remote peer (memory cache or SQLite).
    pub async fn get_peer_avatar(&self, peer: &NodeId) -> Option<AvatarData> {
        let mut st = self.state.lock().await;
        if let Some(av) = st.peer_avatars.get(peer) {
            return Some(av.clone());
        }
        if let Some(db) = &st.avatar_db {
            if let Ok(Some(av)) = db.get_peer_avatar(peer) {
                st.peer_avatars.insert(*peer, av.clone());
                return Some(av);
            }
        }
        None
    }

    /// Announces this node's optional `avatar_hash` over QUIC and enabled anonymous overlays.
    pub async fn broadcast_profile_meta(&self) -> Result<()> {
        let (avatar_hash, privacy_profile) = {
            let st = self.state.lock().await;
            (
                st.own_avatar.as_ref().map(|a| a.avatar_hash.clone()),
                st.privacy_profile,
            )
        };
        let raw = self
            .encode_signed(None, Payload::ProfileMeta { avatar_hash }, 1, false)
            .await?;
        self.transport
            .broadcast_quic_envelope(raw.clone(), None)
            .await;
        if privacy_profile != PrivacyProfile::LocalOnly {
            self.transport.broadcast_overlay_envelope(raw, None).await;
        }
        Ok(())
    }

    /// Evicts peers that stopped beaconing (see `LOCAL_PEER_TTL_MS` / `OVERLAY_PEER_TTL_MS`),
    /// drops their cached transport links, and notifies subscribers. Call once per beacon tick.
    /// Returns the evicted node ids.
    pub async fn prune_stale_peers(&self) -> Vec<NodeId> {
        self.prune_stale_peers_at(now_ms()).await
    }

    async fn prune_stale_peers_at(&self, now: u64) -> Vec<NodeId> {
        let (lost, status) = {
            let mut st = self.state.lock().await;
            // Evict expired store-and-forward bundles so `queued` drains cleanly over time.
            st.dtn_store
                .retain(|_, env| now.saturating_sub(env.timestamp_ms) <= DTN_BUNDLE_TTL_MS);

            let lost: Vec<NodeId> = st
                .peers
                .values()
                .filter(|p| {
                    let ttl = if p.link_kind.is_anonymous_overlay() {
                        OVERLAY_PEER_TTL_MS
                    } else {
                        LOCAL_PEER_TTL_MS
                    };
                    now.saturating_sub(p.last_seen_ms) > ttl
                })
                .map(|p| p.node_id)
                .collect();
            for id in &lost {
                st.peers.remove(id);
                // Keep any established Noise session intact across transient quiet spells
                // (e.g., mobile screen dim / Android Doze throttling): if the peer wakes and sends
                // a DM without restarting, it decrypts immediately; if it restarted, fresh step 1
                // or decrypt_from failure automatically resets and rekeys.
                st.pending_dms.remove(id);
                st.last_rekey_req.remove(id);
                st.last_avatar_req.remove(id);
            }
            let maybe_status = compute_status_if_changed(&mut st);
            (lost, maybe_status)
        };
        for id in &lost {
            self.transport.forget_peer(*id).await;
            let _ = self.events_tx.send(MeshEvent::PeerLost(*id));
        }
        if let Some(status) = status {
            let _ = self.events_tx.send(status);
        }
        lost
    }

    pub async fn resolve_peer_by_hex_prefix(&self, hex_prefix: &str) -> Option<NodeId> {
        let prefix = hex_prefix.to_ascii_lowercase();
        let st = self.state.lock().await;
        st.peers
            .keys()
            .find(|id| hex_encode(*id).starts_with(&prefix))
            .copied()
    }

    /// Resolves a peer by exact/case-insensitive alias or hex NodeId prefix.
    pub async fn resolve_peer(&self, query: &str) -> Option<NodeId> {
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return None;
        }
        let st = self.state.lock().await;
        if let Some((id, _)) = st
            .peers
            .iter()
            .find(|(_, p)| p.alias.eq_ignore_ascii_case(&q))
        {
            return Some(*id);
        }
        st.peers
            .keys()
            .find(|id| hex_encode(*id).starts_with(&q))
            .copied()
    }

    /// Returns a snapshot of all currently active peers.
    pub async fn peers(&self) -> Vec<PeerView> {
        self.state.lock().await.peers.values().cloned().collect()
    }

    /// True if an E2E Noise XX transport session is established with `peer`.
    pub async fn has_noise_session(&self, peer: &NodeId) -> bool {
        self.state.lock().await.crypto.is_established(peer)
    }

    /// Ensures an E2E Noise XX session is established with `peer`, triggering handshake or
    /// rekey negotiation if needed and waiting up to `timeout`.
    pub async fn ensure_noise_session(&self, peer: NodeId, timeout: Duration) -> Result<()> {
        if self.has_noise_session(&peer).await {
            return Ok(());
        }
        let action = {
            let mut st = self.state.lock().await;
            if st.crypto.has_active_session(&peer, Duration::from_secs(2)) {
                None
            } else if st.crypto.is_initiator_for(&peer) {
                st.crypto.start_handshake(peer).ok().map(|b| (1u8, b))
            } else {
                st.last_rekey_req.insert(peer, Instant::now());
                Some((0u8, Vec::new()))
            }
        };
        if let Some((step, data)) = action {
            let _ = self
                .send_signed(
                    Some(peer),
                    Payload::NoiseHandshake { step, data },
                    DEFAULT_TTL,
                )
                .await;
        }
        let deadline = tokio::time::Instant::now() + timeout;
        while tokio::time::Instant::now() < deadline {
            if self.has_noise_session(&peer).await {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if self.has_noise_session(&peer).await {
            Ok(())
        } else {
            anyhow::bail!("timed out waiting for Noise XX session with peer")
        }
    }

    /// Returns the current aggregate status counts.
    pub async fn status(&self) -> (usize, usize, usize, usize, usize, usize) {
        let st = self.state.lock().await;
        match compute_status(&st) {
            MeshEvent::StatusChanged {
                nearby_peers,
                lan_links,
                wifi_p2p_links,
                tor_links,
                i2p_links,
                queued_bundles,
            } => (
                nearby_peers,
                lan_links,
                wifi_p2p_links,
                tor_links,
                i2p_links,
                queued_bundles,
            ),
            _ => (0, 0, 0, 0, 0, 0),
        }
    }

    pub async fn ingest_ble_fragment(&self, raw_chunk: &[u8]) -> Result<()> {
        let complete = {
            let mut st = self.state.lock().await;
            st.reassembler.push(raw_chunk)?
        };
        if let Some(raw_env) = complete {
            self.ingest_envelope(&raw_env, LinkKind::Ble).await?;
        }
        Ok(())
    }

    pub async fn ingest_envelope(&self, raw: &[u8], via_link: LinkKind) -> Result<()> {
        let mut env = MeshEnvelope::decode(raw)?;
        NodeIdentity::verify_envelope(&env)?;

        let (my_id, privacy_profile) = {
            let mut st = self.state.lock().await;
            if st.seen.put(env.id, ()).is_some() {
                return Ok(()); // Deduplicated: already seen
            }
            let my_id = st.crypto.identity.node_id();
            // Store-and-forward retention ONLY for user-data payloads (messages/files) that are
            // broadcasts or destined for another peer. Never cache control packets (Beacon,
            // BundleRequest, NoiseHandshake, Wi-Fi creds), our own echoed messages, or DMs
            // already delivered to us.
            if is_dtn_cacheable(&env.payload) && env.recipient != Some(my_id) && env.sender != my_id
            {
                store_dtn_bundle(&mut st, env.clone());
            }
            (my_id, st.privacy_profile)
        };

        // Dispatch local payloads addressed to us or mesh-wide broadcast.
        if env.recipient.is_none() || env.recipient == Some(my_id) {
            self.handle_local_payload(&env, via_link).await?;
        }

        // Cross-transport managed flooding: decrement TTL and fan out across active transports.
        if env.recipient != Some(my_id) && env.ttl > 1 {
            env.ttl -= 1;
            let relay_bytes = env.encode()?;
            self.transport
                .broadcast_quic_envelope(relay_bytes.clone(), Some(env.sender))
                .await;
            let _ = self
                .transport
                .broadcast_ble_envelope(relay_bytes.clone())
                .await;

            // Privacy boundary: NEVER relay local-IP-bearing Beacons onto Tor/I2P overlays.
            if privacy_profile != PrivacyProfile::LocalOnly
                && !matches!(env.payload, Payload::Beacon { .. })
            {
                self.transport
                    .broadcast_overlay_envelope(relay_bytes, Some(env.sender))
                    .await;
            }
        }
        Ok(())
    }

    async fn handle_local_payload(&self, env: &MeshEnvelope, via_link: LinkKind) -> Result<()> {
        match &env.payload {
            Payload::Beacon {
                alias,
                caps,
                known_bundles,
                lan_addrs,
                known_lan_peers,
                overlay,
                known_overlay_peers,
            } => {
                let (
                    my_id,
                    privacy_profile,
                    peer_view,
                    peer_changed,
                    missing_ids,
                    status,
                    hs_action,
                ) = {
                    let mut st = self.state.lock().await;
                    let my_id = st.crypto.identity.node_id();
                    let now = now_ms();
                    let prev = st.peers.get(&env.sender);
                    // Keep the highest-priority local link if already known, otherwise update.
                    let merged_link = match prev {
                        Some(p) if p.link_kind.is_local() && via_link.is_local() => {
                            p.link_kind.max(via_link)
                        }
                        Some(p)
                            if p.link_kind.is_local()
                                && via_link.is_anonymous_overlay()
                                && now.saturating_sub(p.last_local_ms) <= LOCAL_LINK_HOLD_MS =>
                        {
                            p.link_kind
                        }
                        _ => via_link,
                    };
                    let last_local_ms = if via_link.is_local() {
                        now
                    } else {
                        prev.map_or(0, |p| p.last_local_ms)
                    };
                    // Preserve known Tor/I2P overlay endpoints if a periodic LAN beacon omits them.
                    let merged_overlay = match prev {
                        Some(p) => OverlayEndpoints {
                            onion_v3: overlay
                                .onion_v3
                                .clone()
                                .or_else(|| p.overlay.onion_v3.clone()),
                            i2p_dest: overlay
                                .i2p_dest
                                .clone()
                                .or_else(|| p.overlay.i2p_dest.clone()),
                            iroh_id: overlay
                                .iroh_id
                                .clone()
                                .or_else(|| p.overlay.iroh_id.clone()),
                        },
                        None => overlay.clone(),
                    };
                    let peer_changed = match prev {
                        Some(p) => {
                            p.alias != *alias
                                || p.caps != *caps
                                || p.link_kind != merged_link
                                || p.overlay != merged_overlay
                        }
                        None => true,
                    };
                    let prev_avatar_hash = prev
                        .and_then(|p| p.avatar_hash.clone())
                        .or_else(|| {
                            st.peer_avatars
                                .get(&env.sender)
                                .map(|a| a.avatar_hash.clone())
                        })
                        .or_else(|| {
                            st.avatar_db
                                .as_ref()
                                .and_then(|db| db.get_peer_avatar_hash(&env.sender).ok().flatten())
                        });
                    let view = PeerView {
                        node_id: env.sender,
                        alias: alias.clone(),
                        caps: *caps,
                        link_kind: merged_link,
                        overlay: merged_overlay,
                        avatar_hash: prev_avatar_hash,
                        last_seen_ms: now,
                        last_local_ms,
                    };
                    st.peers.insert(env.sender, view.clone());

                    let missing: Vec<MsgId> = known_bundles
                        .iter()
                        .filter(|id| !st.seen.contains(*id))
                        .copied()
                        .collect();

                    let hs_action = if !st
                        .crypto
                        .has_active_session(&env.sender, HANDSHAKE_RETRY_TIMEOUT)
                    {
                        if st.crypto.is_initiator_for(&env.sender) {
                            st.crypto.start_handshake(env.sender).ok().map(|b| (1u8, b))
                        } else {
                            let should_nudge = st
                                .last_rekey_req
                                .get(&env.sender)
                                .is_none_or(|t| t.elapsed() >= REKEY_REQUEST_COOLDOWN);
                            if should_nudge {
                                st.last_rekey_req.insert(env.sender, Instant::now());
                                Some((0u8, Vec::new()))
                            } else {
                                None
                            }
                        }
                    } else {
                        None
                    };

                    let status = compute_status_if_changed(&mut st);
                    (
                        my_id,
                        st.privacy_profile,
                        view,
                        peer_changed,
                        missing,
                        status,
                        hs_action,
                    )
                };

                if peer_changed {
                    let _ = self.events_tx.send(MeshEvent::PeerUpdated(peer_view));
                }
                if let Some(status) = status {
                    let _ = self.events_tx.send(status);
                }

                // Opportunistic LAN QUIC upgrade via advertised LAN addrs + PEX (non-blocking so
                // an unreachable PEX IP never stalls inbound QUIC packet processing).
                if !lan_addrs.is_empty() && !via_link.is_anonymous_overlay() {
                    let transport = self.transport.clone();
                    let sender_id = env.sender;
                    let addrs = lan_addrs.clone();
                    tokio::spawn(async move {
                        let _ = transport.connect_lan_peer(sender_id, addrs).await;
                    });
                }
                if !via_link.is_anonymous_overlay() && !known_lan_peers.is_empty() {
                    // A peer's PEX list can contain our own address (e.g. after we restarted
                    // with a new identity on the same IP:port); never dial ourselves.
                    let own_addrs = local_lan_quic_addrs(self.state.lock().await.quic_port);
                    let to_dial: Vec<(NodeId, SocketAddr)> = known_lan_peers
                        .iter()
                        .copied()
                        .filter(|(pex_id, pex_addr)| {
                            *pex_id != my_id && !own_addrs.contains(pex_addr)
                        })
                        .collect();
                    for (pex_id, pex_addr) in to_dial {
                        let transport = self.transport.clone();
                        tokio::spawn(async move {
                            let _ = transport.connect_lan_peer(pex_id, vec![pex_addr]).await;
                        });
                    }
                }

                // Decentralized Overlay PEX: record and connect to Tor/I2P endpoints in the
                // background so slow Tor circuit builds never block the QUIC/BLE packet loop!
                if privacy_profile != PrivacyProfile::LocalOnly {
                    let sanitized_sender = overlay.sanitized_for_anonymous_egress();
                    if !sanitized_sender.is_empty() {
                        let _ = self.events_tx.send(MeshEvent::OverlayPeerDiscovered {
                            node_id: env.sender,
                            alias: alias.clone(),
                            endpoints: sanitized_sender,
                            direct: true,
                        });
                    }
                    // A Tor circuit to a peer on the same network is pure cost: dial it once its
                    // local link has been quiet for a while.
                    let on_local_link: HashSet<NodeId> = {
                        let st = self.state.lock().await;
                        let now = now_ms();
                        st.peers
                            .values()
                            .filter(|p| {
                                now.saturating_sub(p.last_local_ms) <= OVERLAY_DIAL_AFTER_MS
                            })
                            .map(|p| p.node_id)
                            .collect()
                    };
                    for (pex_id, pex_ep) in known_overlay_peers.iter().take(MAX_OVERLAY_PEERS) {
                        let sanitized = pex_ep.sanitized_for_anonymous_egress();
                        if *pex_id != my_id && !sanitized.is_empty() {
                            let _ = self.events_tx.send(MeshEvent::OverlayPeerDiscovered {
                                node_id: *pex_id,
                                alias: hex_short(pex_id),
                                endpoints: sanitized.clone(),
                                direct: false,
                            });
                            if on_local_link.contains(pex_id) {
                                continue;
                            }
                            let transport = self.transport.clone();
                            let target_id = *pex_id;
                            tokio::spawn(async move {
                                let _ = transport.connect_overlay_peer(target_id, sanitized).await;
                            });
                        }
                    }
                }

                if let Some((step, hs_data)) = hs_action {
                    let _ = self
                        .send_signed(
                            Some(env.sender),
                            Payload::NoiseHandshake {
                                step,
                                data: hs_data,
                            },
                            DEFAULT_TTL,
                        )
                        .await;
                }

                if !missing_ids.is_empty() {
                    self.send_signed(
                        Some(env.sender),
                        Payload::BundleRequest { ids: missing_ids },
                        1,
                    )
                    .await?;
                }
            }

            Payload::BundleRequest { ids } => {
                let bundles: Vec<(MsgId, bool, Vec<u8>)> = {
                    let st = self.state.lock().await;
                    ids.iter()
                        .filter_map(|id| st.dtn_store.get(id))
                        .filter_map(|e| {
                            let is_for_requester = e.recipient == Some(env.sender);
                            e.encode().ok().map(|raw| (e.id, is_for_requester, raw))
                        })
                        .collect()
                };
                let mut delivered_direct = Vec::new();
                for (bundle_id, is_for_requester, raw) in bundles {
                    if self
                        .transport
                        .send_quic_envelope(env.sender, raw.clone())
                        .await
                        .is_ok()
                    {
                        if is_for_requester {
                            delivered_direct.push(bundle_id);
                        }
                        continue;
                    }
                    if self
                        .transport
                        .send_overlay_envelope(env.sender, raw.clone())
                        .await
                        .is_ok()
                    {
                        if is_for_requester {
                            delivered_direct.push(bundle_id);
                        }
                        continue;
                    }
                    let _ = self.transport.broadcast_ble_envelope(raw).await;
                }
                if !delivered_direct.is_empty() {
                    let status = {
                        let mut st = self.state.lock().await;
                        for id in delivered_direct {
                            st.dtn_store.remove(&id);
                        }
                        compute_status_if_changed(&mut st)
                    };
                    if let Some(status) = status {
                        let _ = self.events_tx.send(status);
                    }
                }
            }

            Payload::NoiseHandshake { step, data } => {
                // Step 0 with empty payload is an authenticated rekey nudge from a restarted
                // responder asking the initiator to start a fresh Noise XX handshake.
                if *step == 0 && data.is_empty() {
                    let fresh_step1 = {
                        let mut st = self.state.lock().await;
                        // Ignore a rekey nudge if we ALREADY have a fresh handshake in flight
                        // (simultaneous boot race), otherwise reset old session and start step 1.
                        if st.crypto.is_initiator_for(&env.sender)
                            && !st
                                .crypto
                                .is_handshaking_fresh(&env.sender, Duration::from_secs(3))
                        {
                            st.crypto.remove_session(&env.sender);
                            st.crypto.start_handshake(env.sender).ok()
                        } else {
                            None
                        }
                    };
                    if let Some(step1) = fresh_step1 {
                        let _ = self
                            .send_signed(
                                Some(env.sender),
                                Payload::NoiseHandshake {
                                    step: 1,
                                    data: step1,
                                },
                                DEFAULT_TTL,
                            )
                            .await;
                    }
                    return Ok(());
                }

                let (reply, drained_events) = {
                    let mut st = self.state.lock().await;
                    let reply = st.crypto.process_handshake_step(env.sender, *step, data)?;
                    let mut drained_events = Vec::new();
                    if st.crypto.is_established(&env.sender) {
                        if let Some(queued) = st.pending_dms.remove(&env.sender) {
                            let alias = st
                                .peers
                                .get(&env.sender)
                                .map(|p| p.alias.clone())
                                .unwrap_or_else(|| hex_short(&env.sender));
                            for (dm_env, dm_link) in queued {
                                if let Payload::EncryptedMessage { ciphertext, .. } =
                                    &dm_env.payload
                                {
                                    if let Ok(plain) =
                                        st.crypto.decrypt_from(&dm_env.sender, ciphertext)
                                    {
                                        drained_events.push(MeshEvent::MessageReceived {
                                            from: dm_env.sender,
                                            alias: alias.clone(),
                                            channel: hex_encode(&dm_env.sender),
                                            text: String::from_utf8_lossy(&plain).to_string(),
                                            link_kind: dm_link,
                                        });
                                    }
                                }
                            }
                        }
                    }
                    (reply, drained_events)
                };
                if let Some(reply_bytes) = reply {
                    self.send_signed(
                        Some(env.sender),
                        Payload::NoiseHandshake {
                            step: step + 1,
                            data: reply_bytes,
                        },
                        DEFAULT_TTL,
                    )
                    .await?;
                }
                for ev in drained_events {
                    let _ = self.events_tx.send(ev);
                }
            }

            Payload::EncryptedMessage {
                channel,
                ciphertext,
            } => {
                enum DmOutcome {
                    Ready(String, String, String),
                    BufferedDuringHandshake,
                    Failed(anyhow::Error, Option<(u8, Vec<u8>)>),
                }
                let outcome = {
                    let mut st = self.state.lock().await;
                    // Our own broadcast can come back through store-and-forward after a restart
                    // (the in-memory dedup cache starts empty); it is not an incoming message.
                    if env.sender == st.crypto.identity.node_id() {
                        return Ok(());
                    }
                    // If a direct message arrives over a parallel QUIC stream a fraction of a
                    // millisecond before Noise XX step 3 finishes, hold it until the handshake
                    // completes instead of failing or resetting the in-flight handshake.
                    if env.recipient.is_some()
                        && st
                            .crypto
                            .is_handshaking_fresh(&env.sender, Duration::from_secs(5))
                    {
                        let slot = st.pending_dms.entry(env.sender).or_default();
                        if slot.len() < 16 {
                            slot.push((env.clone(), via_link));
                        }
                        DmOutcome::BufferedDuringHandshake
                    } else {
                        let plain_res = if env.recipient.is_some() {
                            st.crypto.decrypt_from(&env.sender, ciphertext)
                        } else {
                            Ok(ciphertext.clone()) // Public mesh room (signed by sender Ed25519 key)
                        };
                        match plain_res {
                            Ok(plain) => {
                                let alias = st
                                    .peers
                                    .get(&env.sender)
                                    .map(|p| p.alias.clone())
                                    .unwrap_or_else(|| hex_short(&env.sender));
                                // For direct messages, normalize channel to the sender's NodeId so
                                // UIs and bridges always route replies into the peer's DM thread.
                                let effective_channel = if env.recipient.is_some() {
                                    hex_encode(&env.sender)
                                } else {
                                    channel.clone()
                                };
                                DmOutcome::Ready(
                                    String::from_utf8_lossy(&plain).to_string(),
                                    alias,
                                    effective_channel,
                                )
                            }
                            Err(err) => {
                                // Session desync (e.g. peer restarted): drop stale session and
                                // trigger immediate Noise XX re-negotiation.
                                st.crypto.remove_session(&env.sender);
                                let recovery = if st.crypto.is_initiator_for(&env.sender) {
                                    st.crypto.start_handshake(env.sender).ok().map(|b| (1u8, b))
                                } else {
                                    st.last_rekey_req.insert(env.sender, Instant::now());
                                    Some((0u8, Vec::new()))
                                };
                                DmOutcome::Failed(err, recovery)
                            }
                        }
                    }
                };
                match outcome {
                    DmOutcome::Ready(text, alias, effective_channel) => {
                        let _ = self.events_tx.send(MeshEvent::MessageReceived {
                            from: env.sender,
                            alias,
                            channel: effective_channel,
                            text,
                            link_kind: via_link,
                        });
                    }
                    DmOutcome::BufferedDuringHandshake => {}
                    DmOutcome::Failed(err, recovery) => {
                        if let Some((step, data)) = recovery {
                            let _ = self
                                .send_signed(
                                    Some(env.sender),
                                    Payload::NoiseHandshake { step, data },
                                    DEFAULT_TTL,
                                )
                                .await;
                        }
                        return Err(err);
                    }
                }
            }

            Payload::FileChunk {
                file_hash,
                file_name,
                chunk_index,
                total_chunks,
                data,
            } => {
                let completed = {
                    let mut st = self.state.lock().await;
                    let alias = st
                        .peers
                        .get(&env.sender)
                        .map(|p| p.alias.clone())
                        .unwrap_or_else(|| hex_short(&env.sender));
                    let maybe_file = st.file_reassembler.push_chunk(
                        *file_hash,
                        file_name,
                        *chunk_index,
                        *total_chunks,
                        data.clone(),
                    )?;
                    maybe_file.map(|f| (alias, f))
                };
                if let Some((alias, file)) = completed {
                    let _ = self.events_tx.send(MeshEvent::FileReceived {
                        from: env.sender,
                        alias,
                        file,
                        link_kind: via_link,
                    });
                }
            }

            Payload::WifiUpgradeOffer {
                session_id,
                prefer_aware,
                host_score,
            } => {
                let (local_caps, my_id) = {
                    let st = self.state.lock().await;
                    (st.local_caps, st.crypto.identity.node_id())
                };
                let mode = if *prefer_aware && local_caps.wifi_aware {
                    WifiLinkMode::WifiAwareNan
                } else if local_caps.wifi_direct_go {
                    WifiLinkMode::WifiDirectGo
                } else {
                    WifiLinkMode::EphemeralSoftAp
                };

                let we_host = local_caps.host_score() > *host_score
                    || (local_caps.host_score() == *host_score && my_id > env.sender);

                let _ = self.events_tx.send(MeshEvent::WifiUpgradeRequested {
                    peer: env.sender,
                    mode,
                    as_host: we_host,
                });

                if we_host {
                    let (ssid, passphrase, host_ip) = self.transport.start_wifi_host(mode).await?;
                    self.send_signed(
                        Some(env.sender),
                        Payload::WifiCredentials {
                            session_id: *session_id,
                            mode,
                            ssid,
                            passphrase,
                            host_ip,
                            quic_port: QUIC_PORT,
                        },
                        1,
                    )
                    .await?;
                }
            }

            Payload::WifiCredentials {
                mode,
                ssid,
                passphrase,
                host_ip,
                quic_port,
                ..
            } => {
                self.transport
                    .join_wifi_peer(*mode, ssid, passphrase, host_ip, *quic_port)
                    .await?;
            }

            Payload::ProfileMeta { avatar_hash } => {
                let normalized_hash = avatar_hash
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_ascii_lowercase);
                let (updated_view, fetch_hash) = {
                    let mut st = self.state.lock().await;
                    if env.sender == st.crypto.identity.node_id() {
                        return Ok(());
                    }
                    let mut updated_view = None;
                    if let Some(peer) = st.peers.get_mut(&env.sender) {
                        if peer.avatar_hash != normalized_hash {
                            peer.avatar_hash = normalized_hash.clone();
                            updated_view = Some(peer.clone());
                        }
                    }

                    let fetch_hash = match normalized_hash {
                        Some(ref hash) => {
                            let have_in_mem = st
                                .peer_avatars
                                .get(&env.sender)
                                .is_some_and(|a| a.avatar_hash.eq_ignore_ascii_case(hash));
                            let have_in_db = if have_in_mem {
                                true
                            } else {
                                st.avatar_db
                                    .as_ref()
                                    .and_then(|db| db.has_peer_avatar_hash(&env.sender, hash).ok())
                                    .unwrap_or(false)
                            };
                            if have_in_mem || have_in_db {
                                None
                            } else {
                                let throttled = st.last_avatar_req.get(&env.sender).is_some_and(
                                    |(last_h, at)| {
                                        last_h == hash && at.elapsed() < AVATAR_REQUEST_COOLDOWN
                                    },
                                );
                                if throttled {
                                    None
                                } else {
                                    st.last_avatar_req
                                        .insert(env.sender, (hash.clone(), Instant::now()));
                                    Some(hash.clone())
                                }
                            }
                        }
                        None => {
                            st.peer_avatars.remove(&env.sender);
                            st.last_avatar_req.remove(&env.sender);
                            None
                        }
                    };
                    (updated_view, fetch_hash)
                };

                if let Some(view) = updated_view {
                    let _ = self.events_tx.send(MeshEvent::PeerUpdated(view));
                }
                if let Some(hash) = fetch_hash {
                    let _ = self
                        .send_unicast_fast_plane(
                            env.sender,
                            Payload::AvatarRequest { avatar_hash: hash },
                        )
                        .await;
                }
            }

            Payload::AvatarRequest { avatar_hash } => {
                let maybe_own = {
                    let st = self.state.lock().await;
                    st.own_avatar.as_ref().and_then(|own| {
                        if avatar_hash.is_empty()
                            || own.avatar_hash.eq_ignore_ascii_case(avatar_hash)
                        {
                            Some(own.clone())
                        } else {
                            None
                        }
                    })
                };
                if let Some(own) = maybe_own {
                    let _ = self
                        .send_unicast_fast_plane(
                            env.sender,
                            Payload::AvatarResponse {
                                avatar_hash: own.avatar_hash,
                                mime_type: own.mime_type,
                                data: own.data,
                            },
                        )
                        .await;
                }
            }

            Payload::AvatarResponse {
                avatar_hash,
                mime_type,
                data,
            } => {
                let validated = validate_wire_avatar(mime_type, data, Some(avatar_hash))?;
                let updated_view = {
                    let mut st = self.state.lock().await;
                    if let Some(db) = &st.avatar_db {
                        let _ = db.upsert_peer_avatar(&env.sender, &validated);
                    }
                    st.peer_avatars.insert(env.sender, validated.clone());
                    st.last_avatar_req.remove(&env.sender);
                    st.peers.get_mut(&env.sender).and_then(|peer| {
                        if peer.avatar_hash.as_deref() != Some(validated.avatar_hash.as_str()) {
                            peer.avatar_hash = Some(validated.avatar_hash.clone());
                            Some(peer.clone())
                        } else {
                            None
                        }
                    })
                };
                if let Some(view) = updated_view {
                    let _ = self.events_tx.send(MeshEvent::PeerUpdated(view));
                }
                let _ = self.events_tx.send(MeshEvent::PeerAvatarUpdated {
                    node_id: env.sender,
                    avatar_hash: validated.avatar_hash,
                    mime_type: validated.mime_type,
                });
            }
        }
        Ok(())
    }

    pub async fn send_text(
        &self,
        recipient: Option<NodeId>,
        channel: String,
        text: String,
    ) -> Result<()> {
        let ciphertext = {
            let mut st = self.state.lock().await;
            if let Some(peer) = recipient {
                st.crypto.encrypt_for(&peer, text.as_bytes())?
            } else {
                text.into_bytes()
            }
        };
        self.send_signed(
            recipient,
            Payload::EncryptedMessage {
                channel,
                ciphertext,
            },
            DEFAULT_TTL,
        )
        .await
    }

    pub async fn send_file(
        &self,
        recipient: Option<NodeId>,
        file_name: &str,
        bytes: &[u8],
    ) -> Result<[u8; 32]> {
        let (hash, chunks) = chunk_file(file_name, bytes);
        for payload in chunks {
            self.send_signed(recipient, payload, DEFAULT_TTL).await?;
        }
        Ok(hash)
    }

    /// Requests direct P2P Wi-Fi escalation unless the peer already shares a router/LAN QUIC link.
    pub async fn request_wifi_escalation(&self, peer: NodeId) -> Result<bool> {
        let caps = {
            let st = self.state.lock().await;
            if let Some(existing) = st.peers.get(&peer) {
                if existing.link_kind == LinkKind::LanWifi {
                    return Ok(false); // Suppress routerless SoftAP disruption when LAN exists
                }
            }
            st.local_caps
        };

        self.send_signed(
            Some(peer),
            Payload::WifiUpgradeOffer {
                session_id: rand::random(),
                prefer_aware: caps.wifi_aware,
                host_score: caps.host_score(),
            },
            1,
        )
        .await?;
        Ok(true)
    }

    /// Broadcasts a local beacon (with LAN addresses + PEX) to local radios and a strictly
    /// sanitized beacon (ZERO LAN IPs or clearnet Iroh IDs) to anonymous Tor/I2P overlays.
    pub async fn broadcast_beacon(&self) -> Result<()> {
        self.send_beacon(true).await
    }

    /// The periodic (5 s) beacon: local radios every time, overlays and avatar hash only every
    /// `OVERLAY_BEACON_INTERVAL` or when a peer has appeared since.
    pub async fn beacon_tick(&self) -> Result<()> {
        let full = {
            let st = self.state.lock().await;
            st.last_full_beacon
                .is_none_or(|at| at.elapsed() >= OVERLAY_BEACON_INTERVAL)
                || st.peers.keys().any(|id| !st.announced_to.contains(id))
        };
        self.send_beacon(full).await
    }

    async fn send_beacon(&self, full: bool) -> Result<()> {
        let (alias, caps, known_bundles, privacy_profile, quic_port) = {
            let mut st = self.state.lock().await;
            if full {
                st.last_full_beacon = Some(Instant::now());
                st.announced_to = st.peers.keys().copied().collect();
            }
            (
                st.alias.clone(),
                st.local_caps,
                st.dtn_store.keys().take(32).copied().collect::<Vec<_>>(),
                st.privacy_profile,
                st.quic_port,
            )
        };

        let lan_addrs = local_lan_quic_addrs(quic_port);
        let known_lan_peers = self.transport.connected_lan_peers().await;
        let local_overlay = self.transport.local_overlay_endpoints().await;
        let known_overlay_peers = self.transport.known_overlay_peers(MAX_OVERLAY_PEERS).await;

        // 1. Local beacon (BLE + LAN/P2P QUIC)
        let local_payload = Payload::Beacon {
            alias: alias.clone(),
            caps,
            known_bundles: known_bundles.clone(),
            lan_addrs,
            known_lan_peers,
            overlay: local_overlay.clone(),
            known_overlay_peers: known_overlay_peers.clone(),
        };
        let local_raw = self.encode_signed(None, local_payload, 1, false).await?;
        self.transport
            .broadcast_quic_envelope(local_raw.clone(), None)
            .await;
        let _ = self.transport.broadcast_ble_envelope(local_raw).await;
        if !full {
            return Ok(());
        }

        // 2. If this profile has an avatar configured, advertise its SHA-256 hash over QUIC first
        // so LAN peers receive avatars immediately without waiting on anonymous overlay circuits.
        if self.own_avatar_hash().await.is_some() {
            let _ =
                tokio::time::timeout(Duration::from_secs(2), self.broadcast_profile_meta()).await;
        }

        // 3. Sanitized anonymous overlay beacon (Tor v3 + I2P) — strips all local IP & clearnet data
        // and runs in the background so a slow Tor/I2P stream never stalls LAN beacons or peer pruning.
        if privacy_profile != PrivacyProfile::LocalOnly {
            let sanitized_known: Vec<(NodeId, OverlayEndpoints)> = known_overlay_peers
                .into_iter()
                .map(|(id, ep)| (id, ep.sanitized_for_anonymous_egress()))
                .filter(|(_, ep)| !ep.is_empty())
                .collect();

            let anon_payload = Payload::Beacon {
                alias,
                caps,
                known_bundles,
                lan_addrs: Vec::new(),
                known_lan_peers: Vec::new(),
                overlay: local_overlay.sanitized_for_anonymous_egress(),
                known_overlay_peers: sanitized_known,
            };
            let anon_raw = self.encode_signed(None, anon_payload, 1, false).await?;
            let _ = tokio::time::timeout(
                Duration::from_secs(3),
                self.transport.broadcast_overlay_envelope(anon_raw, None),
            )
            .await;
        }

        Ok(())
    }

    async fn send_unicast_fast_plane(&self, peer: NodeId, payload: Payload) -> Result<()> {
        let privacy_profile = self.state.lock().await.privacy_profile;
        let raw = self.encode_signed(Some(peer), payload, 1, false).await?;
        if self
            .transport
            .send_quic_envelope(peer, raw.clone())
            .await
            .is_ok()
        {
            return Ok(());
        }
        if privacy_profile != PrivacyProfile::LocalOnly {
            let _ = self.transport.send_overlay_envelope(peer, raw).await;
        }
        Ok(())
    }

    async fn encode_signed(
        &self,
        recipient: Option<NodeId>,
        payload: Payload,
        ttl: u8,
        store_in_dtn: bool,
    ) -> Result<Vec<u8>> {
        let mut st = self.state.lock().await;
        let sender = st.crypto.identity.node_id();
        let timestamp_ms = now_ms();
        let nonce: u32 = rand::random();
        let id_hash = blake3::hash(&postcard::to_allocvec(&(
            &sender,
            timestamp_ms,
            nonce,
            &payload,
        ))?);
        let mut id = [0u8; 16];
        id.copy_from_slice(&id_hash.as_bytes()[..16]);

        let mut env = MeshEnvelope {
            id,
            sender,
            recipient,
            ttl,
            timestamp_ms,
            payload,
            signature: Vec::new(),
        };
        st.crypto.identity.sign_envelope(&mut env)?;
        st.seen.put(env.id, ());
        let status_ev = if store_in_dtn {
            store_dtn_bundle(&mut st, env.clone());
            compute_status_if_changed(&mut st)
        } else {
            None
        };
        let encoded = env.encode()?;
        drop(st);
        if let Some(ev) = status_ev {
            let _ = self.events_tx.send(ev);
        }
        Ok(encoded)
    }

    async fn send_signed(
        &self,
        recipient: Option<NodeId>,
        payload: Payload,
        ttl: u8,
    ) -> Result<()> {
        let cacheable = is_dtn_cacheable(&payload);
        let is_beacon = matches!(payload, Payload::Beacon { .. });
        let privacy_profile = self.state.lock().await.privacy_profile;

        if let Some(peer) = recipient {
            // Do not pre-queue direct messages in DTN if immediate QUIC or overlay delivery works.
            let raw = self.encode_signed(Some(peer), payload, ttl, false).await?;
            if self
                .transport
                .send_quic_envelope(peer, raw.clone())
                .await
                .is_ok()
            {
                return Ok(());
            }
            if privacy_profile != PrivacyProfile::LocalOnly
                && !is_beacon
                && self
                    .transport
                    .send_overlay_envelope(peer, raw.clone())
                    .await
                    .is_ok()
            {
                return Ok(());
            }
            if cacheable {
                if let Ok(env) = MeshEnvelope::decode(&raw) {
                    let status = {
                        let mut st = self.state.lock().await;
                        store_dtn_bundle(&mut st, env);
                        compute_status_if_changed(&mut st)
                    };
                    if let Some(ev) = status {
                        let _ = self.events_tx.send(ev);
                    }
                }
            }
            return self.transport.broadcast_ble_envelope(raw).await;
        }

        let raw = self.encode_signed(None, payload, ttl, cacheable).await?;

        // Mesh-wide broadcast across all active transports.
        self.transport
            .broadcast_quic_envelope(raw.clone(), None)
            .await;
        let ble_res = self.transport.broadcast_ble_envelope(raw.clone()).await;
        if privacy_profile != PrivacyProfile::LocalOnly && !is_beacon {
            self.transport.broadcast_overlay_envelope(raw, None).await;
        }
        ble_res
    }
}

fn is_dtn_cacheable(payload: &Payload) -> bool {
    matches!(
        payload,
        Payload::EncryptedMessage { .. } | Payload::FileChunk { .. }
    )
}

fn store_dtn_bundle(st: &mut EngineState, env: MeshEnvelope) {
    if st.dtn_store.len() >= MAX_DTN_BUNDLES {
        if let Some(oldest_id) = st
            .dtn_store
            .iter()
            .min_by_key(|(_, e)| e.timestamp_ms)
            .map(|(k, _)| *k)
        {
            st.dtn_store.remove(&oldest_id);
        }
    }
    st.dtn_store.insert(env.id, env);
}

fn status_tuple(st: &EngineState) -> StatusTuple {
    let mut lan = 0;
    let mut p2p = 0;
    let mut tor = 0;
    let mut i2p = 0;
    for peer in st.peers.values() {
        match peer.link_kind {
            LinkKind::LanWifi => lan += 1,
            LinkKind::P2pWifi => p2p += 1,
            LinkKind::TorOnion => tor += 1,
            LinkKind::I2pGarlic => i2p += 1,
            LinkKind::Ble | LinkKind::WanDirect => {}
        }
    }
    (st.peers.len(), lan, p2p, tor, i2p, st.dtn_store.len())
}

fn compute_status(st: &EngineState) -> MeshEvent {
    let (nearby_peers, lan_links, wifi_p2p_links, tor_links, i2p_links, queued_bundles) =
        status_tuple(st);
    MeshEvent::StatusChanged {
        nearby_peers,
        lan_links,
        wifi_p2p_links,
        tor_links,
        i2p_links,
        queued_bundles,
    }
}

fn compute_status_if_changed(st: &mut EngineState) -> Option<MeshEvent> {
    let cur = status_tuple(st);
    if st.last_status == Some(cur) {
        return None;
    }
    st.last_status = Some(cur);
    Some(MeshEvent::StatusChanged {
        nearby_peers: cur.0,
        lan_links: cur.1,
        wifi_p2p_links: cur.2,
        tor_links: cur.3,
        i2p_links: cur.4,
        queued_bundles: cur.5,
    })
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    struct SimTransport {
        ble_out: StdMutex<Vec<Vec<u8>>>,
        quic_out: StdMutex<Vec<Vec<u8>>>,
        overlay_out: StdMutex<Vec<Vec<u8>>>,
        forgotten: StdMutex<Vec<NodeId>>,
        overlay_dials: StdMutex<Vec<NodeId>>,
        local_overlay: OverlayEndpoints,
    }

    impl SimTransport {
        fn new(local_overlay: OverlayEndpoints) -> Arc<Self> {
            Arc::new(Self {
                ble_out: StdMutex::new(Vec::new()),
                quic_out: StdMutex::new(Vec::new()),
                overlay_out: StdMutex::new(Vec::new()),
                forgotten: StdMutex::new(Vec::new()),
                overlay_dials: StdMutex::new(Vec::new()),
                local_overlay,
            })
        }

        fn drain_ble(&self) -> Vec<Vec<u8>> {
            std::mem::take(&mut *self.ble_out.lock().unwrap())
        }

        fn drain_overlay(&self) -> Vec<Vec<u8>> {
            std::mem::take(&mut *self.overlay_out.lock().unwrap())
        }
    }

    #[async_trait]
    impl TransportBackend for SimTransport {
        async fn broadcast_ble_envelope(&self, raw: Vec<u8>) -> Result<()> {
            self.ble_out.lock().unwrap().push(raw);
            Ok(())
        }
        async fn send_quic_envelope(&self, _peer: NodeId, _raw: Vec<u8>) -> Result<()> {
            anyhow::bail!("no direct quic")
        }
        async fn broadcast_quic_envelope(&self, raw: Vec<u8>, _exclude: Option<NodeId>) {
            self.quic_out.lock().unwrap().push(raw);
        }
        async fn connect_lan_peer(&self, _peer: NodeId, _addrs: Vec<SocketAddr>) -> Result<()> {
            Ok(())
        }
        async fn connected_lan_peers(&self) -> Vec<(NodeId, SocketAddr)> {
            vec![([9u8; 32], "192.168.1.50:41777".parse().unwrap())]
        }
        async fn forget_peer(&self, peer: NodeId) {
            self.forgotten.lock().unwrap().push(peer);
        }
        async fn send_overlay_envelope(&self, _peer: NodeId, _raw: Vec<u8>) -> Result<()> {
            anyhow::bail!("no direct overlay")
        }
        async fn broadcast_overlay_envelope(&self, raw: Vec<u8>, _exclude: Option<NodeId>) {
            self.overlay_out.lock().unwrap().push(raw);
        }
        async fn connect_overlay_peer(
            &self,
            peer: NodeId,
            _endpoints: OverlayEndpoints,
        ) -> Result<()> {
            self.overlay_dials.lock().unwrap().push(peer);
            Ok(())
        }
        async fn local_overlay_endpoints(&self) -> OverlayEndpoints {
            self.local_overlay.clone()
        }
        async fn known_overlay_peers(&self, _limit: usize) -> Vec<(NodeId, OverlayEndpoints)> {
            Vec::new()
        }
        async fn start_wifi_host(&self, _mode: WifiLinkMode) -> Result<(String, String, String)> {
            Ok((
                "DIRECT-AETHER".into(),
                "pass1234".into(),
                "192.168.49.1".into(),
            ))
        }
        async fn join_wifi_peer(
            &self,
            _mode: WifiLinkMode,
            _ssid: &str,
            _passphrase: &str,
            _host_ip: &str,
            _port: u16,
        ) -> Result<()> {
            Ok(())
        }
        async fn set_power_mode(&self, _mode: PowerMode) -> Result<()> {
            Ok(())
        }
    }

    fn default_caps() -> RadioCaps {
        RadioCaps {
            wifi_aware: true,
            wifi_direct_go: true,
            soft_ap_client: true,
            battery_tier: 2,
        }
    }

    #[tokio::test]
    async fn three_node_multihop_flooding_and_dedup() {
        let ta = SimTransport::new(OverlayEndpoints::default());
        let tb = SimTransport::new(OverlayEndpoints::default());
        let tc = SimTransport::new(OverlayEndpoints::default());

        let a = MeshEngine::new(
            "alice".into(),
            default_caps(),
            Arc::new(NodeIdentity::generate().unwrap()),
            ta.clone(),
        );
        let b = MeshEngine::new(
            "bob-relay".into(),
            default_caps(),
            Arc::new(NodeIdentity::generate().unwrap()),
            tb.clone(),
        );
        let c = MeshEngine::new(
            "carol".into(),
            default_caps(),
            Arc::new(NodeIdentity::generate().unwrap()),
            tc.clone(),
        );

        let mut c_rx = c.subscribe();

        // Alice broadcasts a mesh message; only Bob is in BLE range of Alice.
        a.send_text(None, "nearby".into(), "hello across hops".into())
            .await
            .unwrap();
        let from_a = ta.drain_ble();
        assert_eq!(from_a.len(), 1);

        // Bob ingests and relays with decremented TTL.
        b.ingest_envelope(&from_a[0], LinkKind::Ble).await.unwrap();
        let from_b = tb.drain_ble();
        assert_eq!(from_b.len(), 1);
        let relayed = MeshEnvelope::decode(&from_b[0]).unwrap();
        assert_eq!(relayed.ttl, DEFAULT_TTL - 1);

        // Carol receives the relayed message.
        c.ingest_envelope(&from_b[0], LinkKind::Ble).await.unwrap();
        match c_rx.recv().await.unwrap() {
            MeshEvent::MessageReceived { text, .. } => assert_eq!(text, "hello across hops"),
            other => panic!("unexpected event: {other:?}"),
        }

        // Duplicate delivery to Carol must be ignored (no second relay).
        let _ = tc.drain_ble();
        c.ingest_envelope(&from_b[0], LinkKind::Ble).await.unwrap();
        assert!(tc.drain_ble().is_empty());
    }

    #[tokio::test]
    async fn dtn_store_and_forward_recovers_missed_messages() {
        let ta = SimTransport::new(OverlayEndpoints::default());
        let tb = SimTransport::new(OverlayEndpoints::default());
        let tc = SimTransport::new(OverlayEndpoints::default());

        let a = MeshEngine::new(
            "alice".into(),
            default_caps(),
            Arc::new(NodeIdentity::generate().unwrap()),
            ta.clone(),
        );
        let b = MeshEngine::new(
            "bob-mule".into(),
            default_caps(),
            Arc::new(NodeIdentity::generate().unwrap()),
            tb.clone(),
        );
        let c = MeshEngine::new(
            "carol-offline".into(),
            default_caps(),
            Arc::new(NodeIdentity::generate().unwrap()),
            tc.clone(),
        );
        let mut c_rx = c.subscribe();

        // Alice sends while Carol is completely offline; Bob receives & stores it.
        a.send_text(None, "nearby".into(), "dtn payload".into())
            .await
            .unwrap();
        for pkt in ta.drain_ble() {
            b.ingest_envelope(&pkt, LinkKind::Ble).await.unwrap();
        }
        let _ = tb.drain_ble(); // Carol missed the initial broadcast.

        // Later Bob comes into range of Carol and sends a Beacon advertising known_bundles.
        b.broadcast_beacon().await.unwrap();
        for pkt in tb.drain_ble() {
            c.ingest_envelope(&pkt, LinkKind::Ble).await.unwrap();
        }

        // Carol sends a BundleRequest back to Bob.
        let c_reqs = tc.drain_ble();
        assert!(!c_reqs.is_empty());
        for req in c_reqs {
            b.ingest_envelope(&req, LinkKind::Ble).await.unwrap();
        }

        // Bob serves the stored bundle to Carol.
        let served = tb.drain_ble();
        assert!(!served.is_empty());
        for pkt in served {
            c.ingest_envelope(&pkt, LinkKind::Ble).await.unwrap();
        }

        let mut got_dtn = false;
        while let Ok(ev) = c_rx.try_recv() {
            if let MeshEvent::MessageReceived { text, .. } = ev {
                if text == "dtn payload" {
                    got_dtn = true;
                }
            }
        }
        assert!(got_dtn, "Carol should receive missed DTN message");
    }

    #[tokio::test]
    async fn anonymous_overlay_egress_never_leaks_lan_ips_or_iroh() {
        let ep = OverlayEndpoints {
            onion_v3: Some("node1234.onion".into()),
            i2p_dest: Some("node1234.b32.i2p".into()),
            iroh_id: Some("secret-clearnet-iroh".into()),
        };
        let t = SimTransport::new(ep);
        let engine = MeshEngine::new(
            "bridge".into(),
            default_caps(),
            Arc::new(NodeIdentity::generate().unwrap()),
            t.clone(),
        );

        engine.broadcast_beacon().await.unwrap();
        let overlay_pkts = t.drain_overlay();
        assert_eq!(overlay_pkts.len(), 1);

        let env = MeshEnvelope::decode(&overlay_pkts[0]).unwrap();
        match env.payload {
            Payload::Beacon {
                lan_addrs,
                known_lan_peers,
                overlay,
                ..
            } => {
                assert!(lan_addrs.is_empty(), "LAN addrs leaked onto Tor/I2P!");
                assert!(
                    known_lan_peers.is_empty(),
                    "Known LAN peers leaked onto Tor/I2P!"
                );
                assert!(overlay.iroh_id.is_none(), "Clearnet Iroh ID leaked!");
                assert_eq!(overlay.onion_v3.as_deref(), Some("node1234.onion"));
                assert_eq!(overlay.i2p_dest.as_deref(), Some("node1234.b32.i2p"));
            }
            _ => panic!("expected sanitized Beacon"),
        }
    }

    #[tokio::test]
    async fn suppresses_softap_escalation_when_lan_link_exists() {
        let t_host = SimTransport::new(OverlayEndpoints::default());
        let t_peer = SimTransport::new(OverlayEndpoints::default());
        let peer_id = Arc::new(NodeIdentity::generate().unwrap());
        let host = MeshEngine::new(
            "host".into(),
            default_caps(),
            Arc::new(NodeIdentity::generate().unwrap()),
            t_host.clone(),
        );
        let peer = MeshEngine::new(
            "lan-peer".into(),
            default_caps(),
            peer_id.clone(),
            t_peer.clone(),
        );

        peer.broadcast_beacon().await.unwrap();
        let beacon = t_peer.drain_ble().remove(0);
        host.ingest_envelope(&beacon, LinkKind::LanWifi)
            .await
            .unwrap();

        let escalated = host
            .request_wifi_escalation(peer_id.node_id())
            .await
            .unwrap();
        assert!(
            !escalated,
            "SoftAP escalation must be suppressed when peer is already on LanWifi"
        );
    }

    /// Builds an engine pair where `b`'s beacon has been ingested by `a` over `link`.
    async fn engine_pair_with_beacon(
        link: LinkKind,
    ) -> (
        MeshEngine,
        Arc<SimTransport>,
        NodeId,
        broadcast::Receiver<MeshEvent>,
    ) {
        let ta = SimTransport::new(OverlayEndpoints::default());
        let tb = SimTransport::new(OverlayEndpoints::default());
        let a = MeshEngine::new(
            "alice".into(),
            default_caps(),
            Arc::new(NodeIdentity::generate().unwrap()),
            ta.clone(),
        );
        let b = MeshEngine::new(
            "bob".into(),
            default_caps(),
            Arc::new(NodeIdentity::generate().unwrap()),
            tb.clone(),
        );
        let b_id = b.node_id().await;
        let a_rx = a.subscribe();
        b.broadcast_beacon().await.unwrap();
        let beacon = tb.drain_ble().remove(0);
        a.ingest_envelope(&beacon, link).await.unwrap();
        (a, ta, b_id, a_rx)
    }

    #[tokio::test]
    async fn peers_on_a_local_link_are_not_dialed_over_the_overlay() {
        let (a, a_sim, b_id, _rx) = engine_pair_with_beacon(LinkKind::LanWifi).await;
        let away = [7u8; 32];
        let onion = |s: &str| OverlayEndpoints {
            onion_v3: Some(format!("{s}.onion")),
            ..Default::default()
        };
        let carol = MeshEngine::new(
            "carol".into(),
            default_caps(),
            Arc::new(NodeIdentity::generate().unwrap()),
            SimTransport::new(OverlayEndpoints::default()),
        );
        let gossip = || async {
            let payload = Payload::Beacon {
                alias: "carol".into(),
                caps: default_caps(),
                known_bundles: vec![],
                lan_addrs: vec![],
                known_lan_peers: vec![],
                overlay: OverlayEndpoints::default(),
                known_overlay_peers: vec![(b_id, onion("bob")), (away, onion("away"))],
            };
            let raw = carol.encode_signed(None, payload, 1, false).await.unwrap();
            a.ingest_envelope(&raw, LinkKind::LanWifi).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            let mut dials = std::mem::take(&mut *a_sim.overlay_dials.lock().unwrap());
            dials.sort();
            dials
        };
        assert_eq!(gossip().await, vec![away]);

        a.state
            .lock()
            .await
            .peers
            .get_mut(&b_id)
            .unwrap()
            .last_local_ms -= OVERLAY_DIAL_AFTER_MS + 1;
        let mut both = vec![b_id, away];
        both.sort();
        assert_eq!(gossip().await, both, "bob went quiet on the LAN");
    }

    #[tokio::test]
    async fn periodic_ticks_use_the_overlay_sparingly() {
        let (a, a_sim, _b, _rx) = engine_pair_with_beacon(LinkKind::LanWifi).await;
        a.beacon_tick().await.unwrap();
        let _ = (a_sim.drain_ble(), a_sim.drain_overlay());

        for _ in 0..5 {
            a.beacon_tick().await.unwrap();
        }
        assert_eq!(
            a_sim.drain_ble().len(),
            5,
            "local beacons go out every tick"
        );
        assert!(a_sim.drain_overlay().is_empty(), "overlay beacons do not");

        a.state.lock().await.announced_to.clear();
        a.beacon_tick().await.unwrap();
        assert!(!a_sim.drain_overlay().is_empty(), "a new peer gets one now");

        a.state.lock().await.last_full_beacon = Instant::now().checked_sub(OVERLAY_BEACON_INTERVAL);
        a.beacon_tick().await.unwrap();
        assert!(
            !a_sim.drain_overlay().is_empty(),
            "and so does the interval"
        );
    }

    #[tokio::test]
    async fn overlay_beacons_do_not_flap_a_live_local_link() {
        let (a, _ta, b_id, mut a_rx) = engine_pair_with_beacon(LinkKind::LanWifi).await;
        while a_rx.try_recv().is_ok() {}
        let beacon_from_b = |ts: u64| {
            let mut peer = a.state.try_lock().unwrap();
            peer.peers.get_mut(&b_id).unwrap().last_local_ms = ts;
        };
        let kind = || a.state.try_lock().unwrap().peers[&b_id].link_kind;
        let env = |id: u8| MeshEnvelope {
            id: [id; 16],
            sender: b_id,
            recipient: None,
            ttl: 1,
            timestamp_ms: now_ms(),
            payload: Payload::Beacon {
                alias: "bob".into(),
                caps: default_caps(),
                known_bundles: Vec::new(),
                lan_addrs: Vec::new(),
                known_lan_peers: Vec::new(),
                overlay: OverlayEndpoints::default(),
                known_overlay_peers: Vec::new(),
            },
            signature: Vec::new(),
        };

        // Tor beacons interleaved with a live LAN link: still LAN, and nobody is notified.
        a.handle_local_payload(&env(1), LinkKind::TorOnion)
            .await
            .unwrap();
        assert_eq!(kind(), LinkKind::LanWifi);
        assert!(a_rx.try_recv().is_err());

        // LAN silent for longer than the hold window: the next Tor beacon demotes the link once.
        beacon_from_b(now_ms() - LOCAL_LINK_HOLD_MS - 1_000);
        a.handle_local_payload(&env(2), LinkKind::TorOnion)
            .await
            .unwrap();
        assert_eq!(kind(), LinkKind::TorOnion);
        assert!(matches!(
            a_rx.try_recv().unwrap(),
            MeshEvent::PeerUpdated(_)
        ));

        // LAN comes back: promoted immediately.
        a.handle_local_payload(&env(3), LinkKind::LanWifi)
            .await
            .unwrap();
        assert_eq!(kind(), LinkKind::LanWifi);
    }

    #[tokio::test]
    async fn stale_local_peers_are_evicted_and_their_links_dropped() {
        let (a, ta, b_id, mut a_rx) = engine_pair_with_beacon(LinkKind::LanWifi).await;
        assert!(matches!(
            a_rx.recv().await.unwrap(),
            MeshEvent::PeerUpdated(_)
        ));
        assert!(matches!(
            a_rx.recv().await.unwrap(),
            MeshEvent::StatusChanged {
                nearby_peers: 1,
                ..
            }
        ));

        // A freshly seen peer, and one just inside the TTL, are kept.
        assert!(a.prune_stale_peers_at(now_ms()).await.is_empty());
        assert!(a
            .prune_stale_peers_at(now_ms() + LOCAL_PEER_TTL_MS - 1_000)
            .await
            .is_empty());
        assert!(ta.forgotten.lock().unwrap().is_empty());

        // Past the TTL it is evicted, its transport link is dropped and the UI is told.
        let lost = a
            .prune_stale_peers_at(now_ms() + LOCAL_PEER_TTL_MS + 1_000)
            .await;
        assert_eq!(lost, vec![b_id]);
        assert_eq!(ta.forgotten.lock().unwrap().as_slice(), &[b_id]);
        match a_rx.recv().await.unwrap() {
            MeshEvent::PeerLost(id) => assert_eq!(id, b_id),
            other => panic!("unexpected event: {other:?}"),
        }
        match a_rx.recv().await.unwrap() {
            MeshEvent::StatusChanged { nearby_peers, .. } => assert_eq!(nearby_peers, 0),
            other => panic!("unexpected event: {other:?}"),
        }

        // Evicting again is a no-op and emits nothing.
        assert!(a
            .prune_stale_peers_at(now_ms() + 10 * LOCAL_PEER_TTL_MS)
            .await
            .is_empty());
        assert!(a_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn overlay_peers_get_a_longer_grace_period() {
        let (a, _ta, b_id, _rx) = engine_pair_with_beacon(LinkKind::TorOnion).await;
        assert!(a
            .prune_stale_peers_at(now_ms() + LOCAL_PEER_TTL_MS + 1_000)
            .await
            .is_empty());
        let lost = a
            .prune_stale_peers_at(now_ms() + OVERLAY_PEER_TTL_MS + 1_000)
            .await;
        assert_eq!(lost, vec![b_id]);
    }

    #[tokio::test]
    async fn own_messages_echoed_back_after_restart_are_not_shown_as_incoming() {
        let ta = SimTransport::new(OverlayEndpoints::default());
        let identity = Arc::new(NodeIdentity::generate().unwrap());
        let a = MeshEngine::new("alice".into(), default_caps(), identity.clone(), ta.clone());
        a.send_text(None, "nearby".into(), "my own words".into())
            .await
            .unwrap();
        let raw = ta.drain_ble().remove(0);

        // A restart keeps the identity but loses the in-memory dedup cache; a peer's
        // store-and-forward then hands our own message back to us.
        let restarted = MeshEngine::new("alice".into(), default_caps(), identity, ta.clone());
        let mut rx = restarted.subscribe();
        restarted
            .ingest_envelope(&raw, LinkKind::LanWifi)
            .await
            .unwrap();
        assert!(
            rx.try_recv().is_err(),
            "own message must not be re-displayed"
        );
    }

    /// Exchanges all pending BLE packets between `a` and `b` until quiescent.
    async fn pump_ble_pair(a: &MeshEngine, ta: &SimTransport, b: &MeshEngine, tb: &SimTransport) {
        for _ in 0..8 {
            let from_a = ta.drain_ble();
            let from_b = tb.drain_ble();
            if from_a.is_empty() && from_b.is_empty() {
                break;
            }
            for pkt in from_a {
                let _ = b.ingest_envelope(&pkt, LinkKind::LanWifi).await;
            }
            for pkt in from_b {
                let _ = a.ingest_envelope(&pkt, LinkKind::LanWifi).await;
            }
        }
    }

    #[tokio::test]
    async fn direct_message_normalizes_channel_to_sender_id_and_survives_peer_restarts() {
        let id_a = Arc::new(NodeIdentity::generate().unwrap());
        let id_b = Arc::new(NodeIdentity::generate().unwrap());
        let ta = SimTransport::new(OverlayEndpoints::default());
        let tb = SimTransport::new(OverlayEndpoints::default());

        let a = MeshEngine::new("alice".into(), default_caps(), id_a.clone(), ta.clone());
        let b = MeshEngine::new("bob".into(), default_caps(), id_b.clone(), tb.clone());
        let mut rx_b = b.subscribe();

        // Exchange beacons -> deterministic initiator runs Noise XX handshake.
        a.broadcast_beacon().await.unwrap();
        b.broadcast_beacon().await.unwrap();
        pump_ble_pair(&a, &ta, &b, &tb).await;
        assert!(a.has_noise_session(&id_b.node_id()).await);
        assert!(b.has_noise_session(&id_a.node_id()).await);

        // Alice sends DM with recipient's NodeId in wire channel; Bob MUST receive channel == Alice's NodeId!
        a.send_text(
            Some(id_b.node_id()),
            hex_encode(&id_b.node_id()),
            "secret ping".into(),
        )
        .await
        .unwrap();
        pump_ble_pair(&a, &ta, &b, &tb).await;

        let mut got_dm = None;
        while let Ok(ev) = rx_b.try_recv() {
            if let MeshEvent::MessageReceived {
                from,
                channel,
                text,
                ..
            } = ev
            {
                got_dm = Some((from, channel, text));
            }
        }
        let (from, ch, text) = got_dm.expect("Bob should receive decrypted DM");
        assert_eq!(from, id_a.node_id());
        assert_eq!(
            ch,
            hex_encode(&id_a.node_id()),
            "incoming DM channel must be normalized to sender NodeId"
        );
        assert_eq!(text, "secret ping");

        // Now restart BOTH sides independently (responder restart AND initiator restart) and verify recovery!
        let b_restarted = MeshEngine::new("bob".into(), default_caps(), id_b.clone(), tb.clone());
        let mut rx_b2 = b_restarted.subscribe();
        b_restarted.broadcast_beacon().await.unwrap();
        a.broadcast_beacon().await.unwrap();
        pump_ble_pair(&a, &ta, &b_restarted, &tb).await;

        assert!(a.has_noise_session(&id_b.node_id()).await);
        assert!(b_restarted.has_noise_session(&id_a.node_id()).await);

        a.send_text(
            Some(id_b.node_id()),
            hex_encode(&id_b.node_id()),
            "after-restart-ok".into(),
        )
        .await
        .unwrap();
        pump_ble_pair(&a, &ta, &b_restarted, &tb).await;

        let mut got_after_restart = false;
        while let Ok(ev) = rx_b2.try_recv() {
            if let MeshEvent::MessageReceived { text, .. } = ev {
                if text == "after-restart-ok" {
                    got_after_restart = true;
                }
            }
        }
        assert!(
            got_after_restart,
            "DM must succeed seamlessly after peer restarts"
        );
    }

    #[tokio::test]
    async fn lan_beacon_preserves_onion_address_and_deduplicates_unchanged_peer_events() {
        let ta = SimTransport::new(OverlayEndpoints::default());
        let tb_with_onion = SimTransport::new(OverlayEndpoints {
            onion_v3: Some("keepme1234567890.onion".into()),
            i2p_dest: None,
            iroh_id: None,
        });
        let id_b = Arc::new(NodeIdentity::generate().unwrap());
        let a = MeshEngine::new(
            "alice".into(),
            default_caps(),
            Arc::new(NodeIdentity::generate().unwrap()),
            ta.clone(),
        );
        let b_tor = MeshEngine::new(
            "bob".into(),
            default_caps(),
            id_b.clone(),
            tb_with_onion.clone(),
        );
        let mut rx_a = a.subscribe();

        // 1. First beacon advertises .onion address.
        b_tor.broadcast_beacon().await.unwrap();
        let pkt1 = tb_with_onion.drain_ble().remove(0);
        a.ingest_envelope(&pkt1, LinkKind::LanWifi).await.unwrap();
        assert!(matches!(
            rx_a.recv().await.unwrap(),
            MeshEvent::PeerUpdated(_)
        ));
        assert!(matches!(
            rx_a.recv().await.unwrap(),
            MeshEvent::StatusChanged { .. }
        ));
        assert!(matches!(
            rx_a.recv().await.unwrap(),
            MeshEvent::OverlayPeerDiscovered { .. }
        ));

        // 2. Subsequent LAN beacon omits overlay (.onion = None). Must NOT wipe stored .onion or spam events!
        let tb_no_onion = SimTransport::new(OverlayEndpoints::default());
        let b_lan = MeshEngine::new(
            "bob".into(),
            default_caps(),
            id_b.clone(),
            tb_no_onion.clone(),
        );
        b_lan.broadcast_beacon().await.unwrap();
        let pkt2 = tb_no_onion.drain_ble().remove(0);
        a.ingest_envelope(&pkt2, LinkKind::LanWifi).await.unwrap();

        let peers = a.peers().await;
        assert_eq!(peers.len(), 1);
        assert_eq!(
            peers[0].overlay.onion_v3.as_deref(),
            Some("keepme1234567890.onion"),
            "periodic LAN beacon with None overlay must not wipe known onion address"
        );
        assert!(
            rx_a.try_recv().is_err(),
            "unchanged periodic beacon must not emit duplicate PeerUpdated/StatusChanged spam"
        );
    }

    #[tokio::test]
    async fn control_packets_and_delivered_dms_do_not_grow_dtn_queue() {
        let ta = SimTransport::new(OverlayEndpoints::default());
        let tb = SimTransport::new(OverlayEndpoints::default());
        let a = MeshEngine::new(
            "alice".into(),
            default_caps(),
            Arc::new(NodeIdentity::generate().unwrap()),
            ta.clone(),
        );
        let b = MeshEngine::new(
            "bob".into(),
            default_caps(),
            Arc::new(NodeIdentity::generate().unwrap()),
            tb.clone(),
        );

        a.broadcast_beacon().await.unwrap();
        b.broadcast_beacon().await.unwrap();
        pump_ble_pair(&a, &ta, &b, &tb).await;

        // Noise handshake packets must NOT accumulate in DTN store.
        assert_eq!(
            a.status().await.5,
            0,
            "Noise handshakes must not be queued in DTN"
        );
        assert_eq!(
            b.status().await.5,
            0,
            "Noise handshakes must not be queued in DTN"
        );

        // Incoming DM addressed to Bob must NOT be queued in Bob's DTN store once delivered.
        a.send_text(
            Some(b.node_id().await),
            hex_encode(&b.node_id().await),
            "hi".into(),
        )
        .await
        .unwrap();
        pump_ble_pair(&a, &ta, &b, &tb).await;
        assert_eq!(
            b.status().await.5,
            0,
            "Delivered DM must not stay queued on recipient"
        );
    }

    struct StalledBroadcastTransport;

    #[async_trait]
    impl TransportBackend for StalledBroadcastTransport {
        async fn broadcast_ble_envelope(&self, _raw: Vec<u8>) -> Result<()> {
            Ok(())
        }
        async fn send_quic_envelope(&self, _peer: NodeId, _raw: Vec<u8>) -> Result<()> {
            anyhow::bail!("no link")
        }
        async fn broadcast_quic_envelope(&self, _raw: Vec<u8>, _exclude: Option<NodeId>) {
            // Simulate a stalled QUIC broadcast that takes far longer than the reload budget.
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
        async fn connect_lan_peer(&self, _peer: NodeId, _addrs: Vec<SocketAddr>) -> Result<()> {
            Ok(())
        }
        async fn connected_lan_peers(&self) -> Vec<(NodeId, SocketAddr)> {
            Vec::new()
        }
        async fn send_overlay_envelope(&self, _peer: NodeId, _raw: Vec<u8>) -> Result<()> {
            anyhow::bail!("no overlay")
        }
        async fn broadcast_overlay_envelope(&self, _raw: Vec<u8>, _exclude: Option<NodeId>) {
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
        async fn connect_overlay_peer(
            &self,
            _peer: NodeId,
            _endpoints: OverlayEndpoints,
        ) -> Result<()> {
            Ok(())
        }
        async fn local_overlay_endpoints(&self) -> OverlayEndpoints {
            OverlayEndpoints::default()
        }
        async fn known_overlay_peers(&self, _limit: usize) -> Vec<(NodeId, OverlayEndpoints)> {
            Vec::new()
        }
        async fn start_wifi_host(&self, _mode: WifiLinkMode) -> Result<(String, String, String)> {
            anyhow::bail!("unused")
        }
        async fn join_wifi_peer(
            &self,
            _mode: WifiLinkMode,
            _ssid: &str,
            _passphrase: &str,
            _host_ip: &str,
            _port: u16,
        ) -> Result<()> {
            Ok(())
        }
        async fn set_power_mode(&self, _mode: PowerMode) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn reload_own_avatar_does_not_hang_when_transport_broadcast_stalls() {
        let dir = std::env::temp_dir().join(format!(
            "aethermesh-reload-avatar-test-{}",
            rand::random::<u64>()
        ));
        let db = MeshDb::open(&dir).unwrap();
        let avatar = AvatarData {
            avatar_hash: "a".repeat(64),
            mime_type: "image/png".into(),
            data: vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A],
            updated_at_ms: 1,
        };
        db.set_own_avatar(&avatar).unwrap();

        let engine = MeshEngine::new(
            "stalled-node".into(),
            default_caps(),
            Arc::new(NodeIdentity::generate().unwrap()),
            Arc::new(StalledBroadcastTransport),
        );
        engine.attach_db(db).await;

        let started = Instant::now();
        let reloaded = engine.reload_own_avatar().await.unwrap();
        assert_eq!(reloaded.as_deref(), Some(avatar.avatar_hash.as_str()));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "reload_own_avatar must remain bounded even if transport broadcast stalls"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
