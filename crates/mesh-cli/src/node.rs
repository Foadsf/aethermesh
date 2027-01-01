use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use mesh_core::avatar::{prepare_avatar_from_file, AvatarData};
use mesh_core::crypto::NodeIdentity;
use mesh_core::engine::{MeshEngine, MeshEvent, PowerMode, PrivacyProfile, TransportBackend};
use mesh_core::lan_discovery::{local_lan_quic_addrs, LanDiscovery};
use mesh_core::overlay::InboundOverlayPacket;
use mesh_core::profile::resolve_profile_quic_port;
use mesh_core::quic_plane::{InboundQuicPacket, QuicPlane};
use mesh_core::storage::{load_or_create_identity, MeshDb, PeerBook, MAX_OVERLAY_PEERS};
use mesh_core::wire::{
    fragment_for_ble, hex_encode, LinkKind, MeshEnvelope, MeshInvite, NodeId, OverlayEndpoints,
    RadioCaps, WifiLinkMode, QUIC_PORT,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, mpsc, watch, Mutex, RwLock};
use tracing::{debug, info, warn};

#[cfg(feature = "i2p")]
use mesh_core::i2p_overlay::I2pOverlay;
#[cfg(feature = "tor")]
use mesh_core::tor_overlay::TorOverlay;

#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub data_dir: PathBuf,
    pub profile: Option<String>,
    pub alias: Option<String>,
    pub avatar_path: Option<PathBuf>,
    pub quic_port: Option<u16>,
    pub enable_tor: bool,
    pub enable_i2p: bool,
    pub enable_ble: bool,
    pub enable_lan_discovery: bool,
    pub initial_peers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CliEvent {
    Message {
        from_id: String,
        from_alias: String,
        channel: String,
        text: String,
        link_tier: u8,
        timestamp_ms: u64,
    },
    PeerUpdated {
        id: String,
        alias: String,
        link_tier: u8,
        onion_address: Option<String>,
        garlic_destination: Option<String>,
        #[serde(default)]
        has_avatar: bool,
        #[serde(default)]
        avatar_hash: Option<String>,
    },
    PeerAvatarUpdated {
        id: String,
        avatar_hash: String,
        mime_type: String,
    },
    PeerLost {
        id: String,
    },
    Status {
        peers: usize,
        lan_links: usize,
        direct_wifi_links: usize,
        tor_links: usize,
        garlic_links: usize,
        queued: usize,
    },
    TorStatus {
        ready: bool,
        progress_pct: u8,
        message: String,
        onion_address: Option<String>,
    },
    GarlicStatus {
        ready: bool,
        message: String,
        destination: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerInfo {
    pub id: String,
    pub alias: String,
    pub link_tier: u8,
    pub noise_ready: bool,
    pub onion_address: Option<String>,
    pub garlic_destination: Option<String>,
    #[serde(default)]
    pub has_avatar: bool,
    #[serde(default)]
    pub avatar_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeStatus {
    pub node_id: String,
    pub alias: String,
    #[serde(default)]
    pub profile: Option<String>,
    pub data_dir: String,
    pub quic_port: u16,
    pub lan_addrs: Vec<String>,
    pub invite_uri: String,
    #[serde(default)]
    pub has_avatar: bool,
    #[serde(default)]
    pub avatar_hash: Option<String>,
    pub peers: usize,
    pub lan_links: usize,
    pub direct_wifi_links: usize,
    pub tor_links: usize,
    pub garlic_links: usize,
    pub queued: usize,
    pub tor_enabled: bool,
    pub tor_ready: bool,
    pub onion_address: Option<String>,
    pub i2p_enabled: bool,
    pub i2p_ready: bool,
    pub i2p_destination: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendResult {
    pub mode: String,
    pub target: String,
    pub channel: String,
    pub bytes: usize,
}

struct OverlaySlots {
    #[cfg(feature = "tor")]
    tor: Option<Arc<TorOverlay>>,
    #[cfg(feature = "i2p")]
    i2p: Option<Arc<I2pOverlay>>,
    tor_enabled: bool,
    tor_ready: bool,
    onion_address: Option<String>,
    i2p_enabled: bool,
    i2p_ready: bool,
    i2p_destination: Option<String>,
}

struct CliTransport {
    quic: Arc<QuicPlane>,
    overlays: Arc<RwLock<OverlaySlots>>,
    peer_book: Arc<Mutex<PeerBook>>,
    #[cfg(all(target_os = "linux", feature = "ble"))]
    linux_ble: RwLock<Option<Arc<mesh_transports::linux_ble::LinuxBleHandle>>>,
}

#[async_trait]
impl TransportBackend for CliTransport {
    async fn broadcast_ble_envelope(&self, raw: Vec<u8>) -> Result<()> {
        let tx_id: u32 = rand::random();
        let chunks = fragment_for_ble(tx_id, &raw);
        for chunk in chunks {
            #[cfg(all(target_os = "linux", feature = "ble"))]
            if let Some(ble) = self.linux_ble.read().await.as_ref() {
                ble.broadcast_chunk(&chunk).await;
            }
            #[cfg(not(all(target_os = "linux", feature = "ble")))]
            let _ = chunk;
        }
        Ok(())
    }

    async fn send_quic_envelope(&self, peer: NodeId, raw: Vec<u8>) -> Result<()> {
        self.quic.send_envelope(peer, &raw).await
    }

    async fn broadcast_quic_envelope(&self, raw: Vec<u8>, exclude: Option<NodeId>) {
        self.quic.broadcast_envelope(&raw, exclude).await;
    }

    async fn connect_lan_peer(&self, peer: NodeId, addrs: Vec<SocketAddr>) -> Result<()> {
        self.quic
            .ensure_connected(peer, &addrs, LinkKind::LanWifi)
            .await
    }

    async fn connected_lan_peers(&self) -> Vec<(NodeId, SocketAddr)> {
        self.quic.connected_lan_peers().await
    }

    async fn forget_peer(&self, peer: NodeId) {
        self.quic.forget_peer(peer).await;
    }

    async fn send_overlay_envelope(&self, peer: NodeId, raw: Vec<u8>) -> Result<()> {
        let slots = self.overlays.read().await;
        #[cfg(feature = "tor")]
        if slots.tor_enabled {
            if let Some(tor) = &slots.tor {
                if tor.send_envelope(peer, &raw).await.is_ok() {
                    return Ok(());
                }
            }
        }
        #[cfg(feature = "i2p")]
        if slots.i2p_enabled {
            if let Some(i2p) = &slots.i2p {
                if i2p.send_envelope(peer, &raw).await.is_ok() {
                    return Ok(());
                }
            }
        }
        let _ = (&slots, peer, raw);
        bail!("no active anonymous overlay stream for peer")
    }

    async fn broadcast_overlay_envelope(&self, raw: Vec<u8>, exclude: Option<NodeId>) {
        let slots = self.overlays.read().await;
        #[cfg(feature = "tor")]
        if slots.tor_enabled {
            if let Some(tor) = &slots.tor {
                tor.broadcast_envelope(&raw, exclude).await;
            }
        }
        #[cfg(feature = "i2p")]
        if slots.i2p_enabled {
            if let Some(i2p) = &slots.i2p {
                i2p.broadcast_envelope(&raw, exclude).await;
            }
        }
        let _ = (&slots, raw, exclude);
    }

    async fn connect_overlay_peer(&self, peer: NodeId, endpoints: OverlayEndpoints) -> Result<()> {
        let slots = self.overlays.read().await;
        #[cfg(feature = "tor")]
        if slots.tor_enabled {
            if let (Some(tor), Some(onion)) = (&slots.tor, endpoints.onion_v3.as_deref()) {
                let _ = tor.ensure_connected(peer, onion).await;
            }
        }
        #[cfg(feature = "i2p")]
        if slots.i2p_enabled {
            if let (Some(i2p), Some(dest)) = (&slots.i2p, endpoints.i2p_dest.as_deref()) {
                let _ = i2p.ensure_connected(peer, dest).await;
            }
        }
        let _ = (&slots, peer, endpoints);
        Ok(())
    }

    async fn local_overlay_endpoints(&self) -> OverlayEndpoints {
        let slots = self.overlays.read().await;
        OverlayEndpoints {
            onion_v3: slots.onion_address.clone(),
            i2p_dest: slots.i2p_destination.clone(),
            iroh_id: None,
        }
    }

    async fn known_overlay_peers(&self, limit: usize) -> Vec<(NodeId, OverlayEndpoints)> {
        self.peer_book.lock().await.peers_to_share(limit, now_ms())
    }

    async fn start_wifi_host(&self, _mode: WifiLinkMode) -> Result<(String, String, String)> {
        #[cfg(all(target_os = "linux", feature = "ble"))]
        {
            mesh_transports::linux_wifi::start_linux_p2p_go().await
        }
        #[cfg(not(all(target_os = "linux", feature = "ble")))]
        {
            bail!("P2P Wi-Fi host unavailable in this build")
        }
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

pub struct CliNode {
    data_dir: PathBuf,
    profile: Option<String>,
    quic_port: u16,
    db: MeshDb,
    engine: Arc<MeshEngine>,
    quic: Arc<QuicPlane>,
    transport: Arc<CliTransport>,
    overlays: Arc<RwLock<OverlaySlots>>,
    peer_book: Arc<Mutex<PeerBook>>,
    events_tx: broadcast::Sender<CliEvent>,
    shutdown_tx: watch::Sender<bool>,
    _lan_discovery: Option<LanDiscovery>,
}

impl CliNode {
    pub async fn start(cfg: NodeConfig) -> Result<Arc<Self>> {
        std::fs::create_dir_all(&cfg.data_dir)?;
        let identity = Arc::new(load_or_create_identity(&cfg.data_dir)?);
        let db = MeshDb::open(&cfg.data_dir)?;
        if let Some(av_path) = cfg.avatar_path.as_deref() {
            let av = prepare_avatar_from_file(av_path)?;
            db.set_own_avatar(&av)?;
            info!(
                avatar_hash = %&av.avatar_hash[..12],
                bytes = av.data.len(),
                mime = %av.mime_type,
                "Loaded profile avatar on startup"
            );
        }
        let peer_book = Arc::new(Mutex::new(PeerBook::load(&cfg.data_dir)?));
        let alias = resolve_alias(&cfg.data_dir, cfg.alias.as_deref(), cfg.profile.as_deref());

        let (events_tx, _) = broadcast::channel(512);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (quic_in_tx, mut quic_in_rx) = mpsc::channel::<InboundQuicPacket>(256);
        let (overlay_in_tx, mut overlay_in_rx) = mpsc::channel::<InboundOverlayPacket>(256);

        let (desired_port, explicit_port) =
            resolve_profile_quic_port(&cfg.data_dir, cfg.profile.as_deref(), cfg.quic_port);
        let quic = match QuicPlane::bind_dual_stack(desired_port, quic_in_tx.clone()) {
            Ok(q) => q,
            Err(err) if !explicit_port || desired_port == QUIC_PORT => {
                warn!(
                    port = desired_port,
                    error = %err,
                    "QUIC port busy; binding ephemeral port"
                );
                QuicPlane::bind_dual_stack(0, quic_in_tx)?
            }
            Err(err) => return Err(err),
        };
        let active_quic_port = quic.local_addr()?.port();
        let my_id_hex = hex_encode(&identity.node_id());
        let lan_addrs = local_lan_quic_addrs(active_quic_port);

        info!(
            node_id = %&my_id_hex[..16],
            alias = %alias,
            quic_port = active_quic_port,
            lan_addrs = ?lan_addrs,
            data_dir = %cfg.data_dir.display(),
            tor = cfg.enable_tor,
            i2p = cfg.enable_i2p,
            ble = cfg.enable_ble,
            lan_discovery = cfg.enable_lan_discovery,
            "AetherMesh CLI node booted"
        );

        let overlays = Arc::new(RwLock::new(OverlaySlots {
            #[cfg(feature = "tor")]
            tor: None,
            #[cfg(feature = "i2p")]
            i2p: None,
            tor_enabled: cfg.enable_tor,
            tor_ready: false,
            onion_address: None,
            i2p_enabled: cfg.enable_i2p,
            i2p_ready: false,
            i2p_destination: None,
        }));

        let transport = Arc::new(CliTransport {
            quic: quic.clone(),
            overlays: overlays.clone(),
            peer_book: peer_book.clone(),
            #[cfg(all(target_os = "linux", feature = "ble"))]
            linux_ble: RwLock::new(None),
        });

        let caps = RadioCaps {
            wifi_aware: false,
            wifi_direct_go: cfg!(target_os = "linux"),
            soft_ap_client: true,
            battery_tier: 2,
        };
        let privacy = if cfg.enable_tor || cfg.enable_i2p {
            PrivacyProfile::AnonymousWan
        } else {
            PrivacyProfile::LocalOnly
        };

        let engine = Arc::new(MeshEngine::with_options(
            alias.clone(),
            caps,
            identity.clone(),
            transport.clone(),
            privacy,
            active_quic_port,
        ));
        engine.attach_db(db.clone()).await;

        // Optional BlueZ BLE on Linux
        #[cfg(all(target_os = "linux", feature = "ble"))]
        if cfg.enable_ble {
            let ble_eng = engine.clone();
            let ble_transport = transport.clone();
            tokio::spawn(async move {
                let rt_handle = tokio::runtime::Handle::current();
                match mesh_transports::linux_ble::LinuxBleHandle::start(move |chunk| {
                    let eng = ble_eng.clone();
                    rt_handle.spawn(async move {
                        let _ = eng.ingest_ble_fragment(&chunk).await;
                    });
                })
                .await
                {
                    Ok(handle) => {
                        info!("Linux BlueZ dual-role BLE GATT server + scanner started");
                        *ble_transport.linux_ble.write().await = Some(handle);
                    }
                    Err(err) => {
                        warn!(error = %err, "Linux BlueZ BLE unavailable");
                    }
                }
            });
        }

        // Inbound QUIC packets: verify Ed25519 signature, register bidirectional conn, ingest.
        let quic_eng = engine.clone();
        let quic_reg = quic.clone();
        let mut quic_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = quic_shutdown.changed() => break,
                    pkt = quic_in_rx.recv() => {
                        let Some(pkt) = pkt else { break };
                        let mut newly_seen_sender = None;
                        if let Ok(env) = MeshEnvelope::decode(&pkt.raw) {
                            if NodeIdentity::verify_envelope(&env).is_ok() {
                                let already_known = quic_reg
                                    .has_healthy_link(env.sender, pkt.kind)
                                    .await;
                                quic_reg
                                    .register_peer_conn(
                                        env.sender,
                                        pkt.conn.clone(),
                                        pkt.kind,
                                        pkt.remote_addr,
                                    )
                                    .await;
                                if !already_known {
                                    newly_seen_sender = Some(env.sender);
                                }
                            }
                        }
                        if let Err(err) = quic_eng.ingest_envelope(&pkt.raw, pkt.kind).await {
                            warn!(remote = %pkt.remote_addr, error = %err, "Rejected QUIC packet");
                        } else if let Some(sender) = newly_seen_sender {
                            debug!(
                                sender = %&hex_encode(&sender)[..12],
                                remote = %pkt.remote_addr,
                                "Registered bidirectional QUIC link; sending immediate return beacon"
                            );
                            let eng = quic_eng.clone();
                            tokio::spawn(async move {
                                let _ = eng.broadcast_beacon().await;
                            });
                        }
                    }
                }
            }
        });

        // Inbound Tor/I2P packets
        let ov_eng = engine.clone();
        let mut ov_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = ov_shutdown.changed() => break,
                    pkt = overlay_in_rx.recv() => {
                        let Some(pkt) = pkt else { break };
                        if let Err(err) = ov_eng.ingest_envelope(&pkt.raw, pkt.kind).await {
                            warn!(kind = ?pkt.kind, error = %err, "Rejected overlay packet");
                        }
                    }
                }
            }
        });

        // Optional LAN discovery (mDNS + UDP multicast/broadcast)
        let lan_discovery = if cfg.enable_lan_discovery {
            let (lan_tx, mut lan_rx) = mpsc::channel(64);
            match LanDiscovery::start(identity, alias, active_quic_port, lan_tx).await {
                Ok(d) => {
                    info!(
                        quic_port = active_quic_port,
                        "LAN discovery active (mDNS + UDP 41778)"
                    );
                    let dial_quic = quic.clone();
                    let dial_eng = engine.clone();
                    let mut dial_shutdown = shutdown_rx.clone();
                    tokio::spawn(async move {
                        let in_flight: Arc<Mutex<HashSet<NodeId>>> =
                            Arc::new(Mutex::new(HashSet::new()));
                        loop {
                            tokio::select! {
                                _ = dial_shutdown.changed() => break,
                                peer = lan_rx.recv() => {
                                    let Some(peer) = peer else { break };
                                    if dial_quic.has_healthy_link(peer.node_id, LinkKind::LanWifi).await {
                                        continue;
                                    }
                                    if !in_flight.lock().await.insert(peer.node_id) {
                                        continue;
                                    }
                                    info!(peer = %peer.alias, addrs = ?peer.addrs, "Discovered LAN peer");
                                    let q = dial_quic.clone();
                                    let e = dial_eng.clone();
                                    let inf = in_flight.clone();
                                    tokio::spawn(async move {
                                        match q.ensure_connected(peer.node_id, &peer.addrs, LinkKind::LanWifi).await {
                                            Ok(()) => {
                                                info!(peer = %peer.alias, "Connected LAN QUIC link");
                                                let _ = e.broadcast_beacon().await;
                                            }
                                            Err(err) => {
                                                warn!(peer = %peer.alias, error = %err, "Failed LAN QUIC connect");
                                            }
                                        }
                                        inf.lock().await.remove(&peer.node_id);
                                    });
                                }
                            }
                        }
                    });
                    Some(d)
                }
                Err(err) => {
                    warn!(error = %err, "LAN discovery failed to start");
                    None
                }
            }
        } else {
            debug!("LAN discovery disabled via --no-lan-discovery");
            None
        };

        // Periodic 5s beacon + stale peer eviction
        let beacon_eng = engine.clone();
        let mut beacon_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(5));
            loop {
                tokio::select! {
                    _ = beacon_shutdown.changed() => break,
                    _ = tick.tick() => {
                        let _ = beacon_eng.beacon_tick().await;
                        let lost = beacon_eng.prune_stale_peers().await;
                        if !lost.is_empty() {
                            debug!(count = lost.len(), "Pruned stale peers");
                        }
                    }
                }
            }
        });

        // Forward MeshEngine events -> CliEvent broadcast channel
        let mut eng_rx = engine.subscribe();
        let ev_tx = events_tx.clone();
        let book_persist = peer_book.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                                    _ = shutdown_rx.changed() => break,
                                    ev = eng_rx.recv() => {
                                        let Ok(ev) = ev else { continue };
                                        let mapped = match ev {
                                            MeshEvent::PeerUpdated(p) => {
                                                info!(
                                                    peer_id = %&hex_encode(&p.node_id)[..12],
                                                    alias = %p.alias,
                                                    link_tier = p.link_kind.as_u8(),
                                                    "Peer updated"
                                                );
                                                CliEvent::PeerUpdated {
                                                    id: hex_encode(&p.node_id),
                                                    alias: p.alias,
                                                    link_tier: p.link_kind.as_u8(),
                                                    onion_address: p.overlay.onion_v3,
                                                    garlic_destination: p.overlay.i2p_dest,
                                                    has_avatar: p.avatar_hash.is_some(),
                                                    avatar_hash: p.avatar_hash,
                                                }
                                            }
                                            MeshEvent::PeerAvatarUpdated {
                                                node_id,
                                                avatar_hash,
                                                mime_type,
                                            } => {
                                                info!(
                                                    peer_id = %&hex_encode(&node_id)[..12],
                                                    avatar_hash = %&avatar_hash[..avatar_hash.len().min(12)],
                                                    mime = %mime_type,
                                                    "Peer avatar synced"
                                                );
                                                CliEvent::PeerAvatarUpdated {
                                                    id: hex_encode(&node_id),
                                                    avatar_hash,
                                                    mime_type,
                                                }
                                            }
                                            MeshEvent::PeerLost(id) => {
                                                info!(peer_id = %&hex_encode(&id)[..12], "Peer lost");
                                                CliEvent::PeerLost { id: hex_encode(&id) }
                                            }
                                            MeshEvent::MessageReceived { from, alias, channel, text, link_kind } => {
                                                info!(
                                                    from = %alias,
                                                    channel = %channel,
                                                    link_tier = link_kind.as_u8(),
                                                    bytes = text.len(),
                                                    "Message received"
                                                );
                                                CliEvent::Message {
                                                    from_id: hex_encode(&from),
                                                    from_alias: alias,
                                                    channel,
                                                    text,
                                                    link_tier: link_kind.as_u8(),
                                                    timestamp_ms: now_ms(),
                                                }
                                            }
                                            MeshEvent::OverlayPeerDiscovered { node_id, alias, endpoints, direct } => {
                                                let mut book = book_persist.lock().await;
                                                if direct {
                book.upsert(node_id, alias, endpoints, now_ms());
                } else {
                book.upsert_hearsay(node_id, alias, endpoints);
                }
                                                let _ = book.save();
                                                continue;
                                            }
                                            MeshEvent::StatusChanged {
                                                nearby_peers,
                                                lan_links,
                                                wifi_p2p_links,
                                                tor_links,
                                                i2p_links,
                                                queued_bundles,
                                            } => CliEvent::Status {
                                                peers: nearby_peers,
                                                lan_links,
                                                direct_wifi_links: wifi_p2p_links,
                                                tor_links,
                                                garlic_links: i2p_links,
                                                queued: queued_bundles,
                                            },
                                            _ => continue,
                                        };
                                        let _ = ev_tx.send(mapped);
                                    }
                                }
            }
        });

        let node = Arc::new(Self {
            data_dir: cfg.data_dir,
            profile: cfg.profile,
            quic_port: active_quic_port,
            db,
            engine,
            quic,
            transport,
            overlays,
            peer_book,
            events_tx,
            shutdown_tx,
            _lan_discovery: lan_discovery,
        });

        if cfg.enable_tor {
            spawn_tor_bootstrap(node.clone(), overlay_in_tx.clone());
        }
        if cfg.enable_i2p {
            spawn_i2p_bootstrap(node.clone(), overlay_in_tx);
        }

        for target in &cfg.initial_peers {
            match node.connect_peer(target).await {
                Ok(msg) => info!(target = %target, detail = %msg, "Connected initial peer"),
                Err(err) => warn!(target = %target, error = %err, "Initial peer connect failed"),
            }
        }

        Ok(node)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<CliEvent> {
        self.events_tx.subscribe()
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        self.quic.close();
    }

    pub async fn reload_avatar(&self) -> Result<Option<String>> {
        let hash = self.engine.reload_own_avatar_state().await;
        let eng = self.engine.clone();
        tokio::spawn(async move {
            let _ =
                tokio::time::timeout(Duration::from_secs(3), eng.broadcast_profile_meta()).await;
        });
        Ok(hash)
    }

    pub async fn get_own_avatar(&self) -> Option<AvatarData> {
        self.engine.own_avatar().await
    }

    pub async fn get_peer_avatar(&self, peer_query: &str) -> Result<Option<AvatarData>> {
        let peer_id = if let Some(id) = self.engine.resolve_peer(peer_query).await {
            id
        } else if let Some(id) = mesh_core::wire::hex_decode_32(peer_query.trim()) {
            id
        } else {
            bail!("unknown peer '{peer_query}'");
        };
        if let Some(av) = self.engine.get_peer_avatar(&peer_id).await {
            return Ok(Some(av));
        }
        self.db.get_peer_avatar(&peer_id)
    }

    pub async fn connect_peer(&self, target: &str) -> Result<String> {
        let trimmed = target.trim();
        if trimmed.is_empty() {
            bail!("empty peer address or invite URI");
        }
        if trimmed.starts_with("aether://")
            || trimmed.ends_with(".onion")
            || trimmed.ends_with(".b32.i2p")
            || trimmed.ends_with(".i2p")
            || trimmed.len() >= 512
        {
            let invite = MeshInvite::from_uri(trimmed)?;
            {
                let mut book = self.peer_book.lock().await;
                book.upsert(
                    invite.node_id,
                    invite.alias.clone(),
                    invite.endpoints.clone(),
                    now_ms(),
                );
                let _ = book.save();
            }
            self.transport
                .connect_overlay_peer(invite.node_id, invite.endpoints)
                .await?;
            let _ = self.engine.broadcast_beacon().await;
            return Ok(format!(
                "Added overlay peer {} ({})",
                invite.alias,
                &hex_encode(&invite.node_id)[..12]
            ));
        }

        let sock: SocketAddr = if trimmed.contains(':') {
            trimmed.parse()?
        } else {
            format!("{trimmed}:{QUIC_PORT}").parse()?
        };
        let temp_id = *blake3::hash(sock.to_string().as_bytes()).as_bytes();
        self.quic
            .ensure_connected(temp_id, &[sock], LinkKind::LanWifi)
            .await?;
        self.engine.broadcast_beacon().await?;
        Ok(format!("Connected QUIC link to {sock}"))
    }

    pub async fn send_message(
        &self,
        to: Option<&str>,
        channel: &str,
        text: &str,
    ) -> Result<SendResult> {
        let bytes = text.len();
        if let Some(target) = to {
            let peer_id =
                self.engine.resolve_peer(target).await.ok_or_else(|| {
                    anyhow!("unknown peer '{target}' (check `aethermesh-cli peers`)")
                })?;

            // Ensure Noise XX handshake is established before encrypting.
            if !self.engine.has_noise_session(&peer_id).await {
                debug!(peer = %target, "Waiting for Noise XX handshake before direct send");
                let _ = self
                    .engine
                    .ensure_noise_session(peer_id, Duration::from_secs(3))
                    .await;
            }

            let peer_hex = hex_encode(&peer_id);
            self.engine
                .send_text(Some(peer_id), peer_hex.clone(), text.to_string())
                .await?;
            info!(to = %target, peer_id = %&peer_hex[..12], bytes, "Sent encrypted direct message");
            Ok(SendResult {
                mode: "direct".into(),
                target: peer_hex.clone(),
                channel: peer_hex,
                bytes,
            })
        } else {
            self.engine
                .send_text(None, channel.to_string(), text.to_string())
                .await?;
            info!(channel = %channel, bytes, "Sent mesh broadcast");
            Ok(SendResult {
                mode: "broadcast".into(),
                target: "mesh".into(),
                channel: channel.to_string(),
                bytes,
            })
        }
    }

    pub async fn peers(&self) -> Vec<PeerInfo> {
        let views = self.engine.peers().await;
        let mut out = Vec::with_capacity(views.len());
        for p in views {
            let noise_ready = self.engine.has_noise_session(&p.node_id).await;
            let cached_hash = if p.avatar_hash.is_some() {
                p.avatar_hash
            } else {
                self.db.get_peer_avatar_hash(&p.node_id).ok().flatten()
            };
            out.push(PeerInfo {
                id: hex_encode(&p.node_id),
                alias: p.alias,
                link_tier: p.link_kind.as_u8(),
                noise_ready,
                onion_address: p.overlay.onion_v3,
                garlic_destination: p.overlay.i2p_dest,
                has_avatar: cached_hash.is_some(),
                avatar_hash: cached_hash,
            });
        }
        out
    }

    pub async fn invite_uri(&self) -> String {
        let node_id = self.engine.node_id().await;
        let alias = self.engine.alias().await;
        let endpoints = self.transport.local_overlay_endpoints().await;
        MeshInvite {
            node_id,
            alias,
            endpoints: endpoints.sanitized_for_anonymous_egress(),
        }
        .to_uri()
    }

    pub async fn status(&self) -> NodeStatus {
        let node_id = hex_encode(&self.engine.node_id().await);
        let alias = self.engine.alias().await;
        let (peers, lan_links, direct_wifi_links, tor_links, garlic_links, queued) =
            self.engine.status().await;
        let slots = self.overlays.read().await;
        let tor_enabled = slots.tor_enabled;
        let tor_ready = slots.tor_ready;
        let onion_address = slots.onion_address.clone();
        let i2p_enabled = slots.i2p_enabled;
        let i2p_ready = slots.i2p_ready;
        let i2p_destination = slots.i2p_destination.clone();
        drop(slots);

        let lan_addrs = local_lan_quic_addrs(self.quic_port)
            .into_iter()
            .map(|a| a.to_string())
            .collect();
        let invite_uri = self.invite_uri().await;
        let avatar_hash = self.engine.own_avatar_hash().await;

        NodeStatus {
            node_id,
            alias,
            profile: self.profile.clone(),
            data_dir: self.data_dir.display().to_string(),
            quic_port: self.quic_port,
            lan_addrs,
            invite_uri,
            has_avatar: avatar_hash.is_some(),
            avatar_hash,
            peers,
            lan_links,
            direct_wifi_links,
            tor_links,
            garlic_links,
            queued,
            tor_enabled,
            tor_ready,
            onion_address,
            i2p_enabled,
            i2p_ready,
            i2p_destination,
        }
    }
}

fn spawn_tor_bootstrap(node: Arc<CliNode>, overlay_in_tx: mpsc::Sender<InboundOverlayPacket>) {
    #[cfg(feature = "tor")]
    tokio::spawn(async move {
        let (prog_tx, mut prog_rx) = mpsc::channel::<(u8, String)>(32);
        let ev_prog = node.events_tx.clone();
        tokio::spawn(async move {
            while let Some((pct, msg)) = prog_rx.recv().await {
                debug!(pct, msg = %msg, "Tor bootstrap progress");
                let _ = ev_prog.send(CliEvent::TorStatus {
                    ready: false,
                    progress_pct: pct,
                    message: msg,
                    onion_address: None,
                });
            }
        });

        match TorOverlay::start(&node.data_dir, overlay_in_tx, prog_tx).await {
            Ok(tor) => {
                let onion = tor.onion_address().to_string();
                info!(onion = %onion, "Tor v3 onion ready");
                {
                    let mut slots = node.overlays.write().await;
                    slots.tor = Some(tor);
                    slots.tor_ready = true;
                    slots.onion_address = Some(onion.clone());
                }
                let _ = node.events_tx.send(CliEvent::TorStatus {
                    ready: true,
                    progress_pct: 100,
                    message: "Tor v3 onion ready".into(),
                    onion_address: Some(onion),
                });
                reconnect_saved_overlay_peers(&node).await;
                let _ = node.engine.broadcast_beacon().await;
            }
            Err(err) => {
                warn!(error = %err, "Tor overlay unavailable");
                let _ = node.events_tx.send(CliEvent::TorStatus {
                    ready: false,
                    progress_pct: 0,
                    message: format!("Tor unavailable: {err}"),
                    onion_address: None,
                });
            }
        }
    });
    #[cfg(not(feature = "tor"))]
    {
        let _ = overlay_in_tx;
        warn!("Tor requested but binary was built without --features tor");
        let _ = node.events_tx.send(CliEvent::TorStatus {
            ready: false,
            progress_pct: 0,
            message: "Tor disabled at build time".into(),
            onion_address: None,
        });
    }
}

fn spawn_i2p_bootstrap(node: Arc<CliNode>, overlay_in_tx: mpsc::Sender<InboundOverlayPacket>) {
    #[cfg(feature = "i2p")]
    tokio::spawn(async move {
        match I2pOverlay::start(&node.data_dir, overlay_in_tx).await {
            Ok(i2p) => {
                let dest = i2p.local_destination().to_string();
                info!(destination = %dest, "I2P garlic tunnels ready");
                {
                    let mut slots = node.overlays.write().await;
                    slots.i2p = Some(i2p);
                    slots.i2p_ready = true;
                    slots.i2p_destination = Some(dest.clone());
                }
                let _ = node.events_tx.send(CliEvent::GarlicStatus {
                    ready: true,
                    message: "I2P garlic tunnels ready".into(),
                    destination: Some(dest),
                });
                reconnect_saved_overlay_peers(&node).await;
                let _ = node.engine.broadcast_beacon().await;
            }
            Err(err) => {
                warn!(error = %err, "I2P overlay unavailable");
                let _ = node.events_tx.send(CliEvent::GarlicStatus {
                    ready: false,
                    message: format!("I2P unavailable: {err}"),
                    destination: None,
                });
            }
        }
    });
    #[cfg(not(feature = "i2p"))]
    {
        let _ = overlay_in_tx;
        warn!("I2P requested but binary was built without --features i2p");
        let _ = node.events_tx.send(CliEvent::GarlicStatus {
            ready: false,
            message: "I2P disabled at build time".into(),
            destination: None,
        });
    }
}

async fn reconnect_saved_overlay_peers(node: &Arc<CliNode>) {
    let saved = node
        .peer_book
        .lock()
        .await
        .sample_overlay_peers(MAX_OVERLAY_PEERS);
    for (peer_id, endpoints) in saved {
        let transport = node.transport.clone();
        tokio::spawn(async move {
            let _ = transport.connect_overlay_peer(peer_id, endpoints).await;
        });
    }
}

fn resolve_alias(
    data_dir: &std::path::Path,
    explicit: Option<&str>,
    profile_name: Option<&str>,
) -> String {
    let file = data_dir.join("alias.txt");
    if let Some(name) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let _ = std::fs::write(&file, name);
        return name.to_string();
    }
    if let Ok(saved) = std::fs::read_to_string(&file) {
        let trimmed = saved.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Some(prof) = profile_name.map(str::trim).filter(|s| !s.is_empty()) {
        let _ = std::fs::write(&file, prof);
        return prof.to_string();
    }
    let host = std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("node-{}", rand::random::<u16>() % 9000 + 1000));
    let _ = std::fs::write(&file, &host);
    host
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
