use crate::crypto::{CryptoManager, NodeIdentity};
use crate::file_transfer::{chunk_file, CompletedFile, FileReassembler, MAX_FILE_BYTES};
use crate::lan_discovery::local_lan_quic_addrs;
use crate::storage::MAX_OVERLAY_PEERS;
use crate::wire::*;
use anyhow::{bail, Result};
use async_trait::async_trait;
use lru::LruCache;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, Mutex};

const MAX_DTN_BUNDLES: usize = 512;
const SEEN_CACHE_CAP: usize = 8192;
/// CR-03: envelopes older than this are dropped as probable replays. The
/// in-memory dedup cache alone cannot protect a restarted node, so freshness
/// is enforced on the signed timestamp. (Residual: replays *within* the
/// window after a restart are still possible; a persistent seen-set or
/// per-sender sequence number is needed to close that fully.)
const MAX_ENVELOPE_AGE_MS: u64 = 600_000; // 10 minutes
/// CR-03: clock-skew allowance for envelopes timestamped in the future.
const MAX_ENVELOPE_FUTURE_SKEW_MS: u64 = 300_000; // 5 minutes
/// CR-08: maximum peers kept in the peer table (oldest evicted when full).
const MAX_PEERS: usize = 1024;
/// CR-05: maximum bundle ids honoured per BundleRequest.
const MAX_BUNDLE_REQUEST_IDS: usize = 32;
/// CR-21: minimum hex-prefix length for peer resolution.
const MIN_HEX_PREFIX_LEN: usize = 8;
/// CR-19/CR-20: how long an outgoing escalation request / stored incoming
/// offer stays valid.
const WIFI_ESCALATION_TTL_MS: u64 = 120_000;
/// CR-20: minimum interval between honoured WifiUpgradeOffers from one peer.
const WIFI_OFFER_MIN_INTERVAL_MS: u64 = 10_000;

/// Beacons are broadcast every 5 s. A peer reachable over a local transport (BLE, LAN, P2P Wi-Fi)
/// that has been silent for this long is considered gone and is evicted from the peer table.
const LOCAL_PEER_TTL_MS: u64 = 30_000;
/// Tor/I2P links have much higher and burstier latency, so their peers get a longer grace period.
const OVERLAY_PEER_TTL_MS: u64 = 120_000;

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
    pub last_seen_ms: u64,
}

#[derive(Debug, Clone)]
pub enum MeshEvent {
    PeerUpdated(PeerView),
    /// A peer stopped beaconing and was evicted from the peer table.
    PeerLost(NodeId),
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
    /// CR-23: bounded LRU — the oldest bundle is evicted when full instead
    /// of the store silently refusing new bundles forever.
    dtn_store: LruCache<MsgId, MeshEnvelope>,
    peers: HashMap<NodeId, PeerView>,
    reassembler: BleReassembler,
    file_reassembler: FileReassembler,
    /// CR-19: escalation sessions WE requested (session_id -> peer + expiry).
    /// Incoming WifiCredentials are accepted only for a matching live entry.
    pending_escalations: HashMap<u64, PendingEscalation>,
    /// CR-20: incoming WifiUpgradeOffers awaiting confirmation, keyed by
    /// (peer, session_id). Offers are never auto-honoured.
    pending_offers: HashMap<(NodeId, u64), PendingOffer>,
    /// CR-20: last honoured WifiUpgradeOffer per peer, for rate-limiting.
    wifi_offer_last_ms: HashMap<NodeId, u64>,
}

struct PendingEscalation {
    peer: NodeId,
    expires_ms: u64,
}

struct PendingOffer {
    prefer_aware: bool,
    host_score: u16,
    expires_ms: u64,
}

/// Payloads that must never be retained in the DTN store for third-party
/// serving (CR-01/CR-05): beacons are inventory, handshakes are ephemeral,
/// and credentials must never be servable to anyone.
fn should_store_payload(payload: &Payload) -> bool {
    !matches!(
        payload,
        Payload::Beacon { .. }
            | Payload::NoiseHandshake { .. }
            | Payload::WifiCredentials { .. }
            | Payload::WifiCredentialsEncrypted { .. }
    )
}

fn wifi_host_decision(
    local_caps: RadioCaps,
    prefer_aware: bool,
    host_score: u16,
    my_id: NodeId,
    peer: NodeId,
) -> (WifiLinkMode, bool) {
    let mode = if prefer_aware && local_caps.wifi_aware {
        WifiLinkMode::WifiAwareNan
    } else if local_caps.wifi_direct_go {
        WifiLinkMode::WifiDirectGo
    } else {
        WifiLinkMode::EphemeralSoftAp
    };
    let we_host = local_caps.host_score() > host_score
        || (local_caps.host_score() == host_score && my_id > peer);
    (mode, we_host)
}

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
                dtn_store: LruCache::new(NonZeroUsize::new(MAX_DTN_BUNDLES).unwrap()),
                peers: HashMap::new(),
                reassembler: BleReassembler::new(),
                file_reassembler: FileReassembler::new(),
                pending_escalations: HashMap::new(),
                pending_offers: HashMap::new(),
                wifi_offer_last_ms: HashMap::new(),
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

    pub async fn privacy_profile(&self) -> PrivacyProfile {
        self.state.lock().await.privacy_profile
    }

    pub async fn set_privacy_profile(&self, profile: PrivacyProfile) {
        self.state.lock().await.privacy_profile = profile;
    }

    pub async fn set_power_mode(&self, mode: PowerMode) -> Result<()> {
        self.transport.set_power_mode(mode).await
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
            if lost.is_empty() {
                return lost;
            }
            for id in &lost {
                st.peers.remove(id);
            }
            (lost, compute_status(&st))
        };
        for id in &lost {
            self.transport.forget_peer(*id).await;
            let _ = self.events_tx.send(MeshEvent::PeerLost(*id));
        }
        let _ = self.events_tx.send(status);
        lost
    }

    pub async fn resolve_peer_by_hex_prefix(&self, hex_prefix: &str) -> Option<NodeId> {
        // CR-21: an empty/short/ambiguous prefix must never resolve to an
        // arbitrary peer (HashMap order is random). Require a minimum length
        // and exactly one match.
        let prefix = hex_prefix.to_ascii_lowercase();
        if prefix.len() < MIN_HEX_PREFIX_LEN || !prefix.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        let st = self.state.lock().await;
        let mut matches = st
            .peers
            .keys()
            .filter(|id| hex_encode(*id).starts_with(&prefix));
        let first = matches.next()?;
        if matches.next().is_some() {
            return None; // Ambiguous.
        }
        Some(*first)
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

        // CR-03: reject stale or far-future envelopes — the signed timestamp
        // is the only replay defence that survives a restart / cache flush.
        let now = now_ms();
        if env.timestamp_ms > now.saturating_add(MAX_ENVELOPE_FUTURE_SKEW_MS)
            || now.saturating_sub(env.timestamp_ms) > MAX_ENVELOPE_AGE_MS
        {
            return Ok(());
        }
        // CR-06: clamp inbound TTL to DEFAULT_TTL before relaying/storing.
        if env.ttl > DEFAULT_TTL {
            env.ttl = DEFAULT_TTL;
        }

        let (my_id, privacy_profile) = {
            let mut st = self.state.lock().await;
            if st.seen.put(env.id, ()).is_some() {
                return Ok(()); // Deduplicated: already seen
            }
            // Store-and-forward retention for non-beacon payloads. The LRU
            // evicts the oldest bundle when full (CR-23); credentials and
            // handshakes are never stored (CR-01/CR-05).
            if should_store_payload(&env.payload) {
                st.dtn_store.put(env.id, env.clone());
            }
            (st.crypto.identity.node_id(), st.privacy_profile)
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
        // CR-04: single self-sender guard covering every payload arm. Our own
        // envelopes can echo back via store-and-forward after a restart (the
        // in-memory dedup cache starts empty); none of them may act locally.
        {
            let st = self.state.lock().await;
            if env.sender == st.crypto.identity.node_id() {
                return Ok(());
            }
        }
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
                let (my_id, privacy_profile, peer_view, missing_ids, status, start_hs) = {
                    let mut st = self.state.lock().await;
                    let my_id = st.crypto.identity.node_id();
                    // Keep the highest-priority local link if already known, otherwise update.
                    let merged_link = match st.peers.get(&env.sender) {
                        Some(prev) if prev.link_kind.is_local() && via_link.is_local() => {
                            prev.link_kind.max(via_link)
                        }
                        _ => via_link,
                    };
                    let view = PeerView {
                        node_id: env.sender,
                        alias: alias.clone(),
                        caps: *caps,
                        link_kind: merged_link,
                        overlay: overlay.clone(),
                        last_seen_ms: now_ms(),
                    };
                    // CR-08: bound the peer table; evict the stalest peer
                    // when a new peer arrives at capacity.
                    if !st.peers.contains_key(&env.sender) && st.peers.len() >= MAX_PEERS {
                        if let Some(oldest) = st
                            .peers
                            .values()
                            .min_by_key(|p| p.last_seen_ms)
                            .map(|p| p.node_id)
                        {
                            st.peers.remove(&oldest);
                        }
                    }
                    st.peers.insert(env.sender, view.clone());

                    let missing: Vec<MsgId> = known_bundles
                        .iter()
                        .filter(|id| !st.seen.contains(*id))
                        .copied()
                        .collect();

                    let start_hs = if !st.crypto.has_session(&env.sender)
                        && st.crypto.is_initiator_for(&env.sender)
                    {
                        st.crypto.start_handshake(env.sender).ok()
                    } else {
                        None
                    };

                    let status = compute_status(&st);
                    (my_id, st.privacy_profile, view, missing, status, start_hs)
                };

                let _ = self.events_tx.send(MeshEvent::PeerUpdated(peer_view));
                let _ = self.events_tx.send(status);

                // Opportunistic LAN QUIC upgrade via advertised LAN addrs + PEX.
                if !lan_addrs.is_empty() && !via_link.is_anonymous_overlay() {
                    let _ = self
                        .transport
                        .connect_lan_peer(env.sender, lan_addrs.clone())
                        .await;
                }
                if !via_link.is_anonymous_overlay() {
                    // A peer's PEX list can contain our own address (e.g. after we restarted
                    // with a new identity on the same IP:port); never dial ourselves.
                    let own_addrs = local_lan_quic_addrs(self.state.lock().await.quic_port);
                    for (pex_id, pex_addr) in known_lan_peers {
                        if *pex_id != my_id && !own_addrs.contains(pex_addr) {
                            let _ = self
                                .transport
                                .connect_lan_peer(*pex_id, vec![*pex_addr])
                                .await;
                        }
                    }
                }

                // Decentralized Overlay PEX: record and connect to Tor/I2P endpoints when enabled.
                if privacy_profile != PrivacyProfile::LocalOnly {
                    let sanitized_sender = overlay.sanitized_for_anonymous_egress();
                    if !sanitized_sender.is_empty() {
                        let _ = self.events_tx.send(MeshEvent::OverlayPeerDiscovered {
                            node_id: env.sender,
                            alias: alias.clone(),
                            endpoints: sanitized_sender,
                        });
                    }
                    for (pex_id, pex_ep) in known_overlay_peers.iter().take(MAX_OVERLAY_PEERS) {
                        let sanitized = pex_ep.sanitized_for_anonymous_egress();
                        if *pex_id != my_id && !sanitized.is_empty() {
                            let _ = self.events_tx.send(MeshEvent::OverlayPeerDiscovered {
                                node_id: *pex_id,
                                alias: hex_short(pex_id),
                                endpoints: sanitized.clone(),
                            });
                            let _ = self
                                .transport
                                .connect_overlay_peer(*pex_id, sanitized)
                                .await;
                        }
                    }
                }

                if let Some(hs_step1) = start_hs {
                    let _ = self
                        .send_signed(
                            Some(env.sender),
                            Payload::NoiseHandshake {
                                step: 1,
                                data: hs_step1,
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
                // CR-05: cap the id list and serve a bundle only if it is
                // public or addressed to the requester.
                let bundles: Vec<Vec<u8>> = {
                    let st = self.state.lock().await;
                    ids.iter()
                        .take(MAX_BUNDLE_REQUEST_IDS)
                        .filter_map(|id| st.dtn_store.peek(id))
                        .filter(|e| e.recipient.is_none() || e.recipient == Some(env.sender))
                        .filter_map(|e| e.encode().ok())
                        .collect()
                };
                for raw in bundles {
                    if self
                        .transport
                        .send_quic_envelope(env.sender, raw.clone())
                        .await
                        .is_ok()
                    {
                        continue;
                    }
                    if self
                        .transport
                        .send_overlay_envelope(env.sender, raw.clone())
                        .await
                        .is_ok()
                    {
                        continue;
                    }
                    let _ = self.transport.broadcast_ble_envelope(raw).await;
                }
            }

            Payload::NoiseHandshake { step, data } => {
                // CR-13: `step` is attacker-controlled; only 1-3 are valid,
                // and the reply step must use checked_add (step 255 used to
                // panic in debug / wrap to 0 in release).
                if !(1..=3).contains(step) {
                    return Ok(());
                }
                let reply = {
                    let mut st = self.state.lock().await;
                    st.crypto.process_handshake(env.sender, data)?
                };
                if let Some(reply_bytes) = reply {
                    let Some(next_step) = step.checked_add(1) else {
                        return Ok(());
                    };
                    self.send_signed(
                        Some(env.sender),
                        Payload::NoiseHandshake {
                            step: next_step,
                            data: reply_bytes,
                        },
                        DEFAULT_TTL,
                    )
                    .await?;
                }
            }

            Payload::EncryptedMessage {
                channel,
                ciphertext,
            } => {
                let (channel, text, alias) = {
                    let mut st = self.state.lock().await;
                    let plain = if env.recipient.is_some() {
                        st.crypto.decrypt_from(&env.sender, ciphertext)?
                    } else {
                        ciphertext.clone() // Public mesh room (signed by sender Ed25519 key)
                    };
                    // CR-17: for direct messages the real channel travels
                    // inside the ciphertext as postcard (channel, text).
                    // Old senders put the channel in the envelope and raw
                    // text in the ciphertext; accept that shape too.
                    let (channel, text) = if env.recipient.is_some() {
                        match postcard::from_bytes::<(String, String)>(&plain) {
                            Ok((ch, tx)) => (ch, tx),
                            Err(_) => {
                                (channel.clone(), String::from_utf8_lossy(&plain).to_string())
                            }
                        }
                    } else {
                        (channel.clone(), String::from_utf8_lossy(&plain).to_string())
                    };
                    let alias = st
                        .peers
                        .get(&env.sender)
                        .map(|p| p.alias.clone())
                        .unwrap_or_else(|| hex_short(&env.sender));
                    (channel, text, alias)
                };
                let _ = self.events_tx.send(MeshEvent::MessageReceived {
                    from: env.sender,
                    alias,
                    channel,
                    text,
                    link_kind: via_link,
                });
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

            Payload::EncryptedFileChunk {
                file_hash,
                chunk_index,
                total_chunks,
                ciphertext,
            } => {
                // CR-02/CR-17: direct file chunk; decrypt (file_name, data)
                // from the Noise session, then reassemble as usual.
                let completed = {
                    let mut st = self.state.lock().await;
                    let plain = st.crypto.decrypt_from(&env.sender, ciphertext)?;
                    let (file_name, data): (String, Vec<u8>) = postcard::from_bytes(&plain)?;
                    let alias = st
                        .peers
                        .get(&env.sender)
                        .map(|p| p.alias.clone())
                        .unwrap_or_else(|| hex_short(&env.sender));
                    let maybe_file = st.file_reassembler.push_chunk(
                        *file_hash,
                        &file_name,
                        *chunk_index,
                        *total_chunks,
                        data,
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
                // CR-20: an unsolicited offer must NEVER auto-host or hand
                // out credentials. The offer is stored and surfaced via
                // WifiUpgradeRequested; it is honoured only once the local
                // side has also requested escalation with this peer
                // (request_wifi_escalation / confirm_wifi_escalation), which
                // is the user-confirmation gate. Offers are rate-limited.
                let now = now_ms();
                let solicited = {
                    let mut st = self.state.lock().await;
                    if let Some(last) = st.wifi_offer_last_ms.get(&env.sender) {
                        if now.saturating_sub(*last) < WIFI_OFFER_MIN_INTERVAL_MS {
                            return Ok(());
                        }
                    }
                    st.wifi_offer_last_ms.insert(env.sender, now);
                    st.pending_offers.insert(
                        (env.sender, *session_id),
                        PendingOffer {
                            prefer_aware: *prefer_aware,
                            host_score: *host_score,
                            expires_ms: now + WIFI_ESCALATION_TTL_MS,
                        },
                    );
                    st.pending_escalations
                        .values()
                        .any(|p| p.peer == env.sender && p.expires_ms > now)
                };
                let (local_caps, my_id) = {
                    let st = self.state.lock().await;
                    (st.local_caps, st.crypto.identity.node_id())
                };
                let (mode, we_host) =
                    wifi_host_decision(local_caps, *prefer_aware, *host_score, my_id, env.sender);
                let _ = self.events_tx.send(MeshEvent::WifiUpgradeRequested {
                    peer: env.sender,
                    mode,
                    as_host: we_host,
                });
                if solicited {
                    let _ = self
                        .honour_stored_offer(env.sender, *session_id, true)
                        .await;
                }
            }

            Payload::WifiCredentials { .. } => {
                // CR-01/CR-19: plaintext credentials are never honoured.
                // Legitimate credentials arrive as WifiCredentialsEncrypted.
            }

            Payload::WifiCredentialsEncrypted {
                session_id,
                ciphertext,
            } => {
                // CR-19: accept credentials only for a pending escalation WE
                // requested from this peer with a matching session id.
                // Anything else is silently ignored — no Wi-Fi join.
                let accepted = {
                    let mut st = self.state.lock().await;
                    let now = now_ms();
                    let matches_pending = matches!(
                        st.pending_escalations.get(session_id),
                        Some(p) if p.peer == env.sender && p.expires_ms > now
                    );
                    if !matches_pending {
                        None
                    } else {
                        st.pending_escalations.remove(session_id);
                        let plain = match st.crypto.decrypt_from(&env.sender, ciphertext) {
                            Ok(plain) => plain,
                            Err(_) => return Ok(()),
                        };
                        postcard::from_bytes::<(WifiLinkMode, String, String, String, u16)>(&plain)
                            .ok()
                    }
                };
                if let Some((mode, ssid, passphrase, host_ip, quic_port)) = accepted {
                    self.transport
                        .join_wifi_peer(mode, &ssid, &passphrase, &host_ip, quic_port)
                        .await?;
                }
            }
        }
        Ok(())
    }

    /// Accepts a stored incoming `WifiUpgradeOffer` from `peer` (CR-20).
    /// This is the user-confirmation path: the app calls it after the user
    /// approves the `WifiUpgradeRequested` event. Hosts if our score wins and
    /// sends Noise-encrypted credentials; returns `Ok(false)` when no live
    /// offer from the peer exists.
    pub async fn confirm_wifi_escalation(&self, peer: NodeId) -> Result<bool> {
        let session_id = {
            let st = self.state.lock().await;
            let now = now_ms();
            st.pending_offers
                .iter()
                .filter(|((p, _), o)| *p == peer && o.expires_ms > now)
                .map(|((_, s), _)| *s)
                .max()
        };
        match session_id {
            Some(session_id) => self.honour_stored_offer(peer, session_id, false).await,
            None => Ok(false),
        }
    }

    /// Honours a stored incoming offer: hosts (if we win the score) and sends
    /// Noise-encrypted credentials to the peer. When `require_pending` is set,
    /// the offer is honoured only if we have a live outgoing escalation
    /// request for that peer (CR-20). Returns `Ok(false)` if there is nothing
    /// (live) to honour.
    async fn honour_stored_offer(
        &self,
        peer: NodeId,
        session_id: u64,
        require_pending: bool,
    ) -> Result<bool> {
        let (mode, we_host) = {
            let mut st = self.state.lock().await;
            let now = now_ms();
            let Some(offer) = st.pending_offers.remove(&(peer, session_id)) else {
                return Ok(false);
            };
            if offer.expires_ms <= now {
                return Ok(false);
            }
            if require_pending
                && !st
                    .pending_escalations
                    .values()
                    .any(|p| p.peer == peer && p.expires_ms > now)
            {
                return Ok(false);
            }
            let my_id = st.crypto.identity.node_id();
            let (mode, we_host) = wifi_host_decision(
                st.local_caps,
                offer.prefer_aware,
                offer.host_score,
                my_id,
                peer,
            );
            (mode, we_host)
        };
        if !we_host {
            // The peer hosts; it sends credentials when it honours our offer.
            return Ok(true);
        }
        let (ssid, passphrase, host_ip) = self.transport.start_wifi_host(mode).await?;
        self.send_encrypted_credentials(peer, session_id, mode, ssid, passphrase, host_ip)
            .await?;
        Ok(true)
    }

    /// Sends Wi-Fi credentials encrypted with the recipient's established
    /// Noise session (CR-01). Refuses when there is no established session,
    /// and delivers QUIC-then-overlay only — never BLE-broadcasts credentials.
    async fn send_encrypted_credentials(
        &self,
        peer: NodeId,
        session_id: u64,
        mode: WifiLinkMode,
        ssid: String,
        passphrase: String,
        host_ip: String,
    ) -> Result<()> {
        let ciphertext = {
            let mut st = self.state.lock().await;
            if !st.crypto.is_established(&peer) {
                bail!("refusing to send Wi-Fi credentials without an established Noise session");
            }
            let plain = postcard::to_allocvec(&(mode, &ssid, &passphrase, &host_ip, QUIC_PORT))?;
            st.crypto.encrypt_for(&peer, &plain)?
        };
        let payload = Payload::WifiCredentialsEncrypted {
            session_id,
            ciphertext,
        };
        let raw = self.encode_signed(Some(peer), payload, 1, false).await?;
        if self
            .transport
            .send_quic_envelope(peer, raw.clone())
            .await
            .is_ok()
        {
            return Ok(());
        }
        if self.state.lock().await.privacy_profile != PrivacyProfile::LocalOnly {
            self.transport.send_overlay_envelope(peer, raw).await?;
            return Ok(());
        }
        bail!("no direct transport available for Wi-Fi credentials")
    }

    pub async fn send_text(
        &self,
        recipient: Option<NodeId>,
        channel: String,
        text: String,
    ) -> Result<()> {
        // CR-17: for a direct message the channel travels INSIDE the Noise
        // ciphertext (postcard (channel, text)) and the envelope channel is
        // left empty, so relays learn no channel metadata. Broadcasts keep
        // the public channel in the envelope with raw text.
        let (envelope_channel, ciphertext) = {
            let mut st = self.state.lock().await;
            if let Some(peer) = recipient {
                let plain = postcard::to_allocvec(&(&channel, &text))?;
                (String::new(), st.crypto.encrypt_for(&peer, &plain)?)
            } else {
                (channel, text.into_bytes())
            }
        };
        self.send_signed(
            recipient,
            Payload::EncryptedMessage {
                channel: envelope_channel,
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
        if bytes.len() > MAX_FILE_BYTES {
            bail!("file exceeds MAX_FILE_BYTES ({MAX_FILE_BYTES} bytes)");
        }
        let (hash, chunks) = chunk_file(file_name, bytes);
        if let Some(peer) = recipient {
            // CR-02: direct transfers are Noise-encrypted per chunk
            // (file_name + data inside the ciphertext); refuse without an
            // established session rather than leaking plaintext to relays.
            let encrypted: Vec<Payload> = {
                let mut st = self.state.lock().await;
                if !st.crypto.is_established(&peer) {
                    bail!("no established Noise session for direct file transfer");
                }
                let mut out = Vec::with_capacity(chunks.len());
                for payload in chunks {
                    if let Payload::FileChunk {
                        file_hash,
                        file_name,
                        chunk_index,
                        total_chunks,
                        data,
                    } = payload
                    {
                        let plain = postcard::to_allocvec(&(&file_name, &data))?;
                        let ciphertext = st.crypto.encrypt_for(&peer, &plain)?;
                        out.push(Payload::EncryptedFileChunk {
                            file_hash,
                            chunk_index,
                            total_chunks,
                            ciphertext,
                        });
                    }
                }
                out
            };
            for payload in encrypted {
                self.send_signed(recipient, payload, DEFAULT_TTL).await?;
            }
        } else {
            // Broadcast files are explicitly public.
            for payload in chunks {
                self.send_signed(recipient, payload, DEFAULT_TTL).await?;
            }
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

        // CR-19/CR-20: record the request so returned credentials can be
        // matched to it, and so an incoming offer from this peer counts as
        // solicited.
        let session_id: u64 = rand::random();
        {
            let mut st = self.state.lock().await;
            st.pending_escalations.insert(
                session_id,
                PendingEscalation {
                    peer,
                    expires_ms: now_ms() + WIFI_ESCALATION_TTL_MS,
                },
            );
        }

        self.send_signed(
            Some(peer),
            Payload::WifiUpgradeOffer {
                session_id,
                prefer_aware: caps.wifi_aware,
                host_score: caps.host_score(),
            },
            1,
        )
        .await?;
        // If the peer already offered escalation to us, honour it now that
        // we have requested (CR-20 mutual-confirmation flow).
        let _ = self.honour_latest_stored_offer(peer).await;
        Ok(true)
    }

    /// Honours the latest live stored offer from `peer`, if any, requiring a
    /// live outgoing escalation request for that peer (CR-20).
    async fn honour_latest_stored_offer(&self, peer: NodeId) -> Result<bool> {
        let session_id = {
            let st = self.state.lock().await;
            let now = now_ms();
            st.pending_offers
                .iter()
                .filter(|((p, _), o)| *p == peer && o.expires_ms > now)
                .map(|((_, s), _)| *s)
                .max()
        };
        match session_id {
            Some(session_id) => self.honour_stored_offer(peer, session_id, true).await,
            None => Ok(false),
        }
    }

    /// Broadcasts a local beacon (with LAN addresses + PEX) to local radios and a strictly
    /// sanitized beacon (ZERO LAN IPs or clearnet Iroh IDs) to anonymous Tor/I2P overlays.
    pub async fn broadcast_beacon(&self) -> Result<()> {
        let (alias, caps, known_bundles, privacy_profile, quic_port) = {
            let st = self.state.lock().await;
            (
                st.alias.clone(),
                st.local_caps,
                // CR-01/CR-23: only bundles actually retained in the (LRU,
                // credential/handshake-free) DTN store are advertised.
                st.dtn_store
                    .iter()
                    .map(|(id, _)| *id)
                    .take(32)
                    .collect::<Vec<_>>(),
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

        // 2. Sanitized anonymous overlay beacon (Tor v3 + I2P) — strips all local IP & clearnet data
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
            self.transport
                .broadcast_overlay_envelope(anon_raw, None)
                .await;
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
        if store_in_dtn && should_store_payload(&env.payload) {
            // LRU put evicts the oldest bundle when full (CR-23).
            st.dtn_store.put(env.id, env.clone());
        }
        env.encode()
    }

    async fn send_signed(
        &self,
        recipient: Option<NodeId>,
        payload: Payload,
        ttl: u8,
    ) -> Result<()> {
        let store_in_dtn = !matches!(payload, Payload::Beacon { .. });
        let is_beacon = matches!(payload, Payload::Beacon { .. });
        let privacy_profile = self.state.lock().await.privacy_profile;
        let raw = self
            .encode_signed(recipient, payload, ttl, store_in_dtn)
            .await?;

        if let Some(peer) = recipient {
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
            return self.transport.broadcast_ble_envelope(raw).await;
        }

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

fn compute_status(st: &EngineState) -> MeshEvent {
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
    MeshEvent::StatusChanged {
        nearby_peers: st.peers.len(),
        lan_links: lan,
        wifi_p2p_links: p2p,
        tor_links: tor,
        i2p_links: i2p,
        queued_bundles: st.dtn_store.len(),
    }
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
        local_overlay: OverlayEndpoints,
    }

    impl SimTransport {
        fn new(local_overlay: OverlayEndpoints) -> Arc<Self> {
            Arc::new(Self {
                ble_out: StdMutex::new(Vec::new()),
                quic_out: StdMutex::new(Vec::new()),
                overlay_out: StdMutex::new(Vec::new()),
                forgotten: StdMutex::new(Vec::new()),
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
            _peer: NodeId,
            _endpoints: OverlayEndpoints,
        ) -> Result<()> {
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
}
