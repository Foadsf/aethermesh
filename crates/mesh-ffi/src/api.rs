use crate::frb_generated::StreamSink;
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use mesh_core::avatar::prepare_avatar_bytes;
use mesh_core::engine::{MeshEngine, MeshEvent, PowerMode, PrivacyProfile, TransportBackend};
use mesh_core::lan_discovery::{local_lan_quic_addrs, LanDiscovery};
use mesh_core::overlay::InboundOverlayPacket;
use mesh_core::profile::{
    create_profile as core_create_profile, delete_profile as core_delete_profile,
    get_active_profile as core_get_active_profile, list_profiles as core_list_profiles,
    load_profile_metadata, resolve_profile_quic_port,
    set_active_profile as core_set_active_profile, ProfileSummary,
};
use mesh_core::quic_plane::{InboundQuicPacket, QuicPlane};
use mesh_core::storage::{
    load_or_create_identity, MeshDb, PeerBook, StoredChatMessage, MAX_OVERLAY_PEERS,
};
use mesh_core::wire::{
    fragment_for_ble, hex_decode_32, hex_encode, LinkKind, MeshInvite, NodeId, OverlayEndpoints,
    RadioCaps, WifiLinkMode, QUIC_PORT,
};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, mpsc, oneshot, watch, Mutex, RwLock};

#[cfg(feature = "i2p")]
use mesh_core::i2p_overlay::I2pOverlay;
#[cfg(feature = "tor")]
use mesh_core::tor_overlay::TorOverlay;

static RUNTIME: OnceLock<RwLock<Option<Arc<MeshRuntime>>>> = OnceLock::new();

fn runtime_slot() -> &'static RwLock<Option<Arc<MeshRuntime>>> {
    RUNTIME.get_or_init(|| RwLock::new(None))
}

async fn current_runtime() -> Option<Arc<MeshRuntime>> {
    runtime_slot().read().await.clone()
}

#[derive(Debug, Clone)]
pub struct UiPeer {
    pub id_hex: String,
    pub alias: String,
    /// 0=BLE, 1=P2P Wi-Fi, 2=LAN Wi-Fi, 3=Tor v3, 4=I2P Garlic, 5=WAN Direct
    pub link_tier: u8,
    pub onion_address: Option<String>,
    pub garlic_destination: Option<String>,
    pub avatar_hash: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UiAvatar {
    pub avatar_hash: String,
    pub mime_type: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct UiProfile {
    pub name: String,
    pub is_default: bool,
    pub is_active: bool,
    pub data_dir: String,
    pub node_id_hex: Option<String>,
    pub alias: Option<String>,
    pub quic_port: Option<u16>,
    pub has_avatar: bool,
    pub avatar_hash: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UiChatMessage {
    pub id: i64,
    pub channel: String,
    pub from_alias: String,
    pub sender_id_hex: Option<String>,
    pub text: String,
    pub link_tier: u8,
    pub is_me: bool,
    pub timestamp_ms: i64,
}

#[derive(Debug, Clone)]
pub enum UiEvent {
    PeerUpdated(UiPeer),
    /// A peer stopped beaconing and expired from the mesh; remove it from the UI.
    PeerLost {
        id_hex: String,
    },
    /// A peer's profile picture was fetched and cached locally; call `get_peer_avatar`.
    PeerAvatarUpdated {
        id_hex: String,
        avatar_hash: String,
        mime_type: String,
    },
    Message {
        from_alias: String,
        from_id_hex: String,
        channel: String,
        text: String,
        link_tier: u8,
    },
    BleOutboundChunk {
        bytes: Vec<u8>,
    },
    WifiHostCommand {
        mode: String,
    },
    WifiJoinCommand {
        ssid: String,
        passphrase: String,
        host_ip: String,
        port: u16,
    },
    Status {
        peers: u32,
        lan_links: u32,
        direct_wifi_links: u32,
        tor_links: u32,
        garlic_links: u32,
        queued: u32,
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
    DebugLog {
        level: String,
        target: String,
        message: String,
    },
}

fn emit_log(ui_tx: &broadcast::Sender<UiEvent>, level: &str, target: &str, message: String) {
    eprintln!("[aethermesh][{level}][{target}] {message}");
    let _ = ui_tx.send(UiEvent::DebugLog {
        level: level.to_string(),
        target: target.to_string(),
        message,
    });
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

struct BridgeTransport {
    ui_tx: broadcast::Sender<UiEvent>,
    quic: Arc<QuicPlane>,
    overlays: Arc<RwLock<OverlaySlots>>,
    peer_book: Arc<Mutex<PeerBook>>,
    wifi_host_waiter: Mutex<Option<oneshot::Sender<(String, String, String)>>>,
    #[cfg(target_os = "linux")]
    linux_ble: RwLock<Option<Arc<mesh_transports::linux_ble::LinuxBleHandle>>>,
    #[cfg(target_os = "windows")]
    windows_wifi: Mutex<Option<mesh_transports::windows_wifi::WindowsWifiHost>>,
}

#[async_trait]
impl TransportBackend for BridgeTransport {
    async fn broadcast_ble_envelope(&self, raw: Vec<u8>) -> Result<()> {
        let tx_id: u32 = rand::random();
        let chunks = fragment_for_ble(tx_id, &raw);
        for chunk in chunks {
            #[cfg(target_os = "linux")]
            if let Some(ble) = self.linux_ble.read().await.as_ref() {
                ble.broadcast_chunk(&chunk).await;
            }
            let _ = self.ui_tx.send(UiEvent::BleOutboundChunk { bytes: chunk });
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
        let mut ep = OverlayEndpoints::default();
        #[cfg(feature = "tor")]
        if slots.tor_enabled {
            if let Some(tor) = &slots.tor {
                ep.onion_v3 = Some(tor.onion_address().to_string());
            }
        }
        #[cfg(feature = "i2p")]
        if slots.i2p_enabled {
            if let Some(i2p) = &slots.i2p {
                ep.i2p_dest = Some(i2p.local_destination().to_string());
            }
        }
        let _ = &slots;
        ep
    }

    async fn known_overlay_peers(&self, limit: usize) -> Vec<(NodeId, OverlayEndpoints)> {
        self.peer_book.lock().await.peers_to_share(limit, now_ms())
    }

    async fn start_wifi_host(&self, mode: WifiLinkMode) -> Result<(String, String, String)> {
        #[cfg(target_os = "linux")]
        {
            if let Ok(creds) = mesh_transports::linux_wifi::start_linux_p2p_go().await {
                return Ok(creds);
            }
        }

        #[cfg(target_os = "windows")]
        {
            let _ = mode;
            let suffix: u16 = rand::random();
            let ssid = format!("DIRECT-AETHER-{suffix:04X}");
            let pass = format!("aether-{:08x}", rand::random::<u32>());
            let host = mesh_transports::windows_wifi::WindowsWifiHost::start(&ssid, &pass)?;
            let creds = (
                host.ssid.clone(),
                host.passphrase.clone(),
                host.host_ip.clone(),
            );
            *self.windows_wifi.lock().await = Some(host);
            Ok(creds)
        }

        #[cfg(not(target_os = "windows"))]
        {
            let (tx, rx) = oneshot::channel();
            *self.wifi_host_waiter.lock().await = Some(tx);
            let _ = self.ui_tx.send(UiEvent::WifiHostCommand {
                mode: format!("{mode:?}"),
            });

            match tokio::time::timeout(Duration::from_secs(10), rx).await {
                Ok(Ok(creds)) => Ok(creds),
                _ => bail!("timed out waiting for native Wi-Fi host credentials"),
            }
        }
    }

    async fn join_wifi_peer(
        &self,
        _mode: WifiLinkMode,
        ssid: &str,
        passphrase: &str,
        host_ip: &str,
        port: u16,
    ) -> Result<()> {
        let _ = self.ui_tx.send(UiEvent::WifiJoinCommand {
            ssid: ssid.into(),
            passphrase: passphrase.into(),
            host_ip: host_ip.into(),
            port,
        });
        Ok(())
    }

    async fn set_power_mode(&self, _mode: PowerMode) -> Result<()> {
        Ok(())
    }
}

struct MeshRuntime {
    data_dir: PathBuf,
    db: MeshDb,
    engine: Arc<MeshEngine>,
    quic: Arc<QuicPlane>,
    transport: Arc<BridgeTransport>,
    overlays: Arc<RwLock<OverlaySlots>>,
    overlay_in_tx: mpsc::Sender<InboundOverlayPacket>,
    ui_tx: broadcast::Sender<UiEvent>,
    peer_book: Arc<Mutex<PeerBook>>,
    shutdown_tx: watch::Sender<bool>,
    _lan_discovery: Option<LanDiscovery>,
}

impl MeshRuntime {
    fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        self.quic.close();
    }
}

pub async fn stop_mesh() -> Result<()> {
    let prev = runtime_slot().write().await.take();
    if let Some(rt) = prev {
        rt.shutdown();
    }
    Ok(())
}

pub async fn start_mesh(
    alias: String,
    data_dir: String,
    wifi_aware: bool,
    wifi_direct_go: bool,
    enable_tor: bool,
    enable_garlic: bool,
    sink: StreamSink<UiEvent>,
) -> Result<()> {
    let data_path = PathBuf::from(&data_dir);
    // If Android recreated MainActivity inside the same process for the SAME profile data_dir,
    // reuse the live MeshRuntime. If switching to a DIFFERENT profile data_dir, cleanly stop
    // the previous runtime first and boot the newly selected profile.
    {
        let mut slot = runtime_slot().write().await;
        if let Some(rt) = slot.as_ref() {
            if rt.data_dir == data_path {
                let existing = rt.clone();
                drop(slot);
                emit_log(
                    &existing.ui_tx,
                    "INFO",
                    "core",
                    "Re-attaching UI stream to existing MeshRuntime".into(),
                );
                spawn_ui_forwarder(existing.clone(), sink);
                let _ = existing.engine.broadcast_beacon().await;
                return Ok(());
            }
            if let Some(prev) = slot.take() {
                prev.shutdown();
            }
        }
    }

    let identity = Arc::new(load_or_create_identity(&data_path)?);
    let db = MeshDb::open(&data_path)?;
    let peer_book = Arc::new(Mutex::new(PeerBook::load(&data_path)?));

    let (ui_tx, _ui_rx_init) = broadcast::channel(256);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (quic_in_tx, mut quic_in_rx) = mpsc::channel::<InboundQuicPacket>(256);
    let (overlay_in_tx, mut overlay_in_rx) = mpsc::channel::<InboundOverlayPacket>(256);

    // Bind dual-stack QUIC endpoint on saved/profile port or 41777 (fallback to ephemeral if busy).
    let profile_meta = load_profile_metadata(&data_path);
    let (desired_port, _) = resolve_profile_quic_port(
        &data_path,
        profile_meta.as_ref().map(|m| m.name.as_str()),
        None,
    );
    let quic = QuicPlane::bind_dual_stack(desired_port, quic_in_tx.clone())
        .or_else(|_| QuicPlane::bind_dual_stack(0, quic_in_tx))?;
    let active_quic_port = quic.local_addr().map(|a| a.port()).unwrap_or(QUIC_PORT);
    let my_id_hex = hex_encode(&identity.node_id());
    let local_addrs = local_lan_quic_addrs(active_quic_port);
    emit_log(
        &ui_tx,
        "INFO",
        "core",
        format!(
            "Mesh boot: id={}.. alias={} quic_port={} lan_addrs={:?} data_dir={}",
            &my_id_hex[..12],
            alias,
            active_quic_port,
            local_addrs,
            data_dir
        ),
    );

    let overlays = Arc::new(RwLock::new(OverlaySlots {
        #[cfg(feature = "tor")]
        tor: None,
        #[cfg(feature = "i2p")]
        i2p: None,
        tor_enabled: enable_tor,
        tor_ready: false,
        onion_address: None,
        i2p_enabled: enable_garlic,
        i2p_ready: false,
        i2p_destination: None,
    }));

    let transport = Arc::new(BridgeTransport {
        ui_tx: ui_tx.clone(),
        quic: quic.clone(),
        overlays: overlays.clone(),
        peer_book: peer_book.clone(),
        wifi_host_waiter: Mutex::new(None),
        #[cfg(target_os = "linux")]
        linux_ble: RwLock::new(None),
        #[cfg(target_os = "windows")]
        windows_wifi: Mutex::new(None),
    });

    let caps = RadioCaps {
        wifi_aware,
        wifi_direct_go,
        soft_ap_client: true,
        battery_tier: if cfg!(any(
            target_os = "linux",
            target_os = "windows",
            target_os = "macos"
        )) {
            2
        } else {
            1
        },
    };

    let privacy = if enable_tor || enable_garlic {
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

    // 1. Start native Linux BlueZ dual-role BLE adapter when running on Linux desktop.
    #[cfg(target_os = "linux")]
    {
        let ble_eng = engine.clone();
        let ble_transport = transport.clone();
        let ble_log_tx = ui_tx.clone();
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
                    emit_log(
                        &ble_log_tx,
                        "INFO",
                        "linux_ble",
                        "BlueZ dual-role GATT server + scanner started".into(),
                    );
                    *ble_transport.linux_ble.write().await = Some(handle);
                }
                Err(err) => {
                    emit_log(
                        &ble_log_tx,
                        "WARN",
                        "linux_ble",
                        format!("BlueZ BLE unavailable (check bluetooth group/bluetoothd): {err}"),
                    );
                }
            }
        });
    }

    // 2. Feed inbound LAN + P2P QUIC packets directly into MeshEngine.
    let quic_eng = engine.clone();
    let quic_reg = quic.clone();
    let quic_log_tx = ui_tx.clone();
    let mut quic_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = quic_shutdown.changed() => break,
                pkt = quic_in_rx.recv() => {
                    let Some(pkt) = pkt else { break };
                    let mut newly_seen = false;
                    if let Ok(env) = mesh_core::wire::MeshEnvelope::decode(&pkt.raw) {
                        if mesh_core::crypto::NodeIdentity::verify_envelope(&env).is_ok() {
                            let already_known = quic_reg.has_healthy_link(env.sender, pkt.kind).await;
                            quic_reg
                                .register_peer_conn(env.sender, pkt.conn.clone(), pkt.kind, pkt.remote_addr)
                                .await;
                            if !already_known {
                                newly_seen = true;
                            }
                        }
                    }
                    if let Err(err) = quic_eng.ingest_envelope(&pkt.raw, pkt.kind).await {
                        emit_log(
                            &quic_log_tx,
                            "WARN",
                            "quic",
                            format!("Rejected QUIC packet from {}: {err}", pkt.remote_addr),
                        );
                    } else if newly_seen {
                        let eng = quic_eng.clone();
                        tokio::spawn(async move {
                            let _ = eng.broadcast_beacon().await;
                        });
                    }
                }
            }
        }
    });

    // 3. Feed inbound Tor + I2P overlay packets directly into MeshEngine.
    let ov_eng = engine.clone();
    let ov_log_tx = ui_tx.clone();
    let mut ov_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = ov_shutdown.changed() => break,
                pkt = overlay_in_rx.recv() => {
                    let Some(pkt) = pkt else { break };
                    if let Err(err) = ov_eng.ingest_envelope(&pkt.raw, pkt.kind).await {
                        emit_log(
                            &ov_log_tx,
                            "WARN",
                            "overlay",
                            format!("Rejected {:?} packet: {err}", pkt.kind),
                        );
                    }
                }
            }
        }
    });

    // 4. Start mDNS + UDP multicast/broadcast LAN discovery (router/modem/extender/AP/Ethernet).
    let (lan_tx, mut lan_rx) = mpsc::channel(64);
    let lan_discovery = match LanDiscovery::start(identity, alias, active_quic_port, lan_tx).await {
        Ok(d) => {
            emit_log(
                &ui_tx,
                "INFO",
                "lan",
                format!("LAN discovery active (mDNS + UDP 41778 -> QUIC {active_quic_port})"),
            );
            Some(d)
        }
        Err(err) => {
            emit_log(
                &ui_tx,
                "WARN",
                "lan",
                format!("LAN discovery failed to start: {err}"),
            );
            None
        }
    };

    let dial_quic = quic.clone();
    let dial_eng = engine.clone();
    let dial_log_tx = ui_tx.clone();
    let mut dial_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
        // Peers whose dial is currently in flight, so repeated discovery of the same peer
        // (mDNS + UDP multicast + broadcast every few seconds) never stacks up duplicate dials.
        let in_flight: Arc<Mutex<std::collections::HashSet<NodeId>>> =
            Arc::new(Mutex::new(std::collections::HashSet::new()));
        loop {
            tokio::select! {
                _ = dial_shutdown.changed() => break,
                peer = lan_rx.recv() => {
                    let Some(peer) = peer else { break };
                    // Already linked: nothing to do and nothing worth logging.
                    if dial_quic
                        .has_healthy_link(peer.node_id, LinkKind::LanWifi)
                        .await
                    {
                        continue;
                    }
                    if !in_flight.lock().await.insert(peer.node_id) {
                        continue;
                    }
                    emit_log(
                        &dial_log_tx,
                        "INFO",
                        "lan",
                        format!("Discovered LAN peer {} at {:?}", peer.alias, peer.addrs),
                    );
                    let quic = dial_quic.clone();
                    let eng = dial_eng.clone();
                    let log_tx = dial_log_tx.clone();
                    let in_flight = in_flight.clone();
                    // One task per peer: a slow or dead address must not delay discovery of the others.
                    tokio::spawn(async move {
                        match quic
                            .ensure_connected(peer.node_id, &peer.addrs, LinkKind::LanWifi)
                            .await
                        {
                            Ok(()) => {
                                emit_log(
                                    &log_tx,
                                    "INFO",
                                    "quic",
                                    format!("Connected LAN QUIC link to {}", peer.alias),
                                );
                                let _ = eng.broadcast_beacon().await;
                            }
                            Err(err) => {
                                emit_log(
                                    &log_tx,
                                    "WARN",
                                    "quic",
                                    format!(
                                        "Failed LAN QUIC connect to {} ({:?}): {err}",
                                        peer.alias, peer.addrs
                                    ),
                                );
                            }
                        }
                        in_flight.lock().await.remove(&peer.node_id);
                    });
                }
            }
        }
    });

    let runtime = Arc::new(MeshRuntime {
        data_dir: data_path,
        db,
        engine: engine.clone(),
        quic,
        transport,
        overlays,
        overlay_in_tx,
        ui_tx: ui_tx.clone(),
        peer_book: peer_book.clone(),
        shutdown_tx,
        _lan_discovery: lan_discovery,
    });
    *runtime_slot().write().await = Some(runtime.clone());

    // 5. Boot enabled anonymous internet overlays asynchronously so UI opens instantly.
    if enable_tor {
        spawn_tor_bootstrap(runtime.clone());
    }
    if enable_garlic {
        spawn_i2p_bootstrap(runtime.clone());
    }

    // 6. Periodic 5-second presence + DTN inventory + PEX beacon.
    let beacon_eng = engine.clone();
    let mut beacon_shutdown = shutdown_rx;
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            tokio::select! {
                _ = beacon_shutdown.changed() => break,
                _ = tick.tick() => {
                    let _ = beacon_eng.beacon_tick().await;
                    // Evict peers that stopped beaconing so the UI and QUIC link table stay accurate.
                    let _ = beacon_eng.prune_stale_peers().await;
                }
            }
        }
    });

    // 7. Persist every incoming message to per-profile SQLite `mesh.db` independently of UI stream lifecycle.
    spawn_message_persister(runtime.clone());

    // 8. Forward MeshEngine events + radio commands to Flutter StreamSink.
    spawn_ui_forwarder(runtime, sink);

    Ok(())
}

fn normalize_channel_for_storage(from_id_hex: &str, channel: &str) -> String {
    let ch = channel.trim();
    let sender = from_id_hex.trim().to_ascii_lowercase();
    if sender.is_empty() {
        return if ch.is_empty() {
            "nearby".to_string()
        } else {
            ch.to_string()
        };
    }
    if ch == "dm"
        || ch.eq_ignore_ascii_case(&sender)
        || (ch.len() == 64 && ch.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return sender;
    }
    if ch.is_empty() {
        "nearby".to_string()
    } else {
        ch.to_string()
    }
}

fn spawn_message_persister(rt: Arc<MeshRuntime>) {
    let mut eng_rx = rt.engine.subscribe();
    let mut shutdown_rx = rt.shutdown_tx.subscribe();
    let db = rt.db.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                ev = eng_rx.recv() => {
                    let Ok(ev) = ev else { continue };
                    if let MeshEvent::MessageReceived {
                        from,
                        alias,
                        channel,
                        text,
                        link_kind,
                    } = ev
                    {
                        let from_hex = hex_encode(&from);
                        let stored_channel = normalize_channel_for_storage(&from_hex, &channel);
                        let _ = db.append_message(&StoredChatMessage {
                            id: 0,
                            channel: stored_channel,
                            from_alias: alias,
                            sender_id_hex: Some(from_hex),
                            text,
                            link_tier: link_kind.as_u8(),
                            is_me: false,
                            timestamp_ms: now_ms(),
                        });
                    }
                }
            }
        }
    });
}

fn spawn_ui_forwarder(rt: Arc<MeshRuntime>, sink: StreamSink<UiEvent>) {
    let mut eng_rx = rt.engine.subscribe();
    let mut ui_rx = rt.ui_tx.subscribe();
    let mut shutdown_rx = rt.shutdown_tx.subscribe();
    let book_persist = rt.peer_book.clone();
    tokio::spawn(async move {
        // Push initial state snapshot so a newly attached UI immediately sees existing peers & status.
        for p in rt.engine.peers().await {
            if sink
                .add(UiEvent::PeerUpdated(UiPeer {
                    id_hex: hex_encode(&p.node_id),
                    alias: p.alias,
                    link_tier: p.link_kind.as_u8(),
                    onion_address: p.overlay.onion_v3,
                    garlic_destination: p.overlay.i2p_dest,
                    avatar_hash: p.avatar_hash,
                }))
                .is_err()
            {
                return;
            }
        }
        let (peers, lan_links, direct_wifi_links, tor_links, garlic_links, queued) =
            rt.engine.status().await;
        if sink
            .add(UiEvent::Status {
                peers: peers as u32,
                lan_links: lan_links as u32,
                direct_wifi_links: direct_wifi_links as u32,
                tor_links: tor_links as u32,
                garlic_links: garlic_links as u32,
                queued: queued as u32,
            })
            .is_err()
        {
            return;
        }
        {
            let slots = rt.overlays.read().await;
            if slots.tor_ready {
                let _ = sink.add(UiEvent::TorStatus {
                    ready: true,
                    progress_pct: 100,
                    message: "Tor v3 onion ready".into(),
                    onion_address: slots.onion_address.clone(),
                });
            }
            if slots.i2p_ready {
                let _ = sink.add(UiEvent::GarlicStatus {
                    ready: true,
                    message: "I2P garlic tunnels ready".into(),
                    destination: slots.i2p_destination.clone(),
                });
            }
        }

        loop {
            tokio::select! {
                            _ = shutdown_rx.changed() => break,
                            ev = eng_rx.recv() => {
                                let Ok(ev) = ev else { continue };
                                let mapped = match ev {
                                    MeshEvent::PeerUpdated(p) => UiEvent::PeerUpdated(UiPeer {
                                        id_hex: hex_encode(&p.node_id),
                                        alias: p.alias,
                                        link_tier: p.link_kind.as_u8(),
                                        onion_address: p.overlay.onion_v3,
                                        garlic_destination: p.overlay.i2p_dest,
                                        avatar_hash: p.avatar_hash,
                                    }),
                                    MeshEvent::PeerLost(node_id) => UiEvent::PeerLost {
                                        id_hex: hex_encode(&node_id),
                                    },
                                    MeshEvent::PeerAvatarUpdated {
                                        node_id,
                                        avatar_hash,
                                        mime_type,
                                    } => UiEvent::PeerAvatarUpdated {
                                        id_hex: hex_encode(&node_id),
                                        avatar_hash,
                                        mime_type,
                                    },
                                    MeshEvent::MessageReceived { from, alias, channel, text, link_kind } => {
                                        UiEvent::Message {
                                            from_alias: alias,
                                            from_id_hex: hex_encode(&from),
                                            channel,
                                            text,
                                            link_tier: link_kind.as_u8(),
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
                                    } => UiEvent::Status {
                                        peers: nearby_peers as u32,
                                        lan_links: lan_links as u32,
                                        direct_wifi_links: wifi_p2p_links as u32,
                                        tor_links: tor_links as u32,
                                        garlic_links: i2p_links as u32,
                                        queued: queued_bundles as u32,
                                    },
                                    _ => continue,
                                };
                                if sink.add(mapped).is_err() {
                                    break;
                                }
                            }
                            cmd = ui_rx.recv() => {
                                let Ok(cmd) = cmd else { continue };
                                if sink.add(cmd).is_err() {
                                    break;
                                }
                            }
                        }
        }
    });
}

fn spawn_tor_bootstrap(rt: Arc<MeshRuntime>) {
    #[cfg(feature = "tor")]
    tokio::spawn(async move {
        let (prog_tx, mut prog_rx) = mpsc::channel::<(u8, String)>(32);
        let ui_prog = rt.ui_tx.clone();
        let prog_overlays = rt.overlays.clone();
        tokio::spawn(async move {
            while let Some((pct, msg)) = prog_rx.recv().await {
                if prog_overlays.read().await.tor_ready {
                    break;
                }
                let _ = ui_prog.send(UiEvent::TorStatus {
                    ready: false,
                    progress_pct: pct,
                    message: msg,
                    onion_address: None,
                });
            }
        });

        match TorOverlay::start(&rt.data_dir, rt.overlay_in_tx.clone(), prog_tx).await {
            Ok(tor) => {
                let onion = tor.onion_address().to_string();
                {
                    let mut slots = rt.overlays.write().await;
                    slots.tor = Some(tor);
                    slots.tor_ready = true;
                    slots.onion_address = Some(onion.clone());
                }
                let _ = rt.ui_tx.send(UiEvent::TorStatus {
                    ready: true,
                    progress_pct: 100,
                    message: "Tor v3 onion ready".into(),
                    onion_address: Some(onion),
                });
                reconnect_saved_overlay_peers(&rt).await;
                let _ = rt.engine.broadcast_beacon().await;
            }
            Err(e) => {
                let _ = rt.ui_tx.send(UiEvent::TorStatus {
                    ready: false,
                    progress_pct: 0,
                    message: format!("Tor unavailable: {e}"),
                    onion_address: None,
                });
            }
        }
    });
    #[cfg(not(feature = "tor"))]
    {
        let _ = rt.ui_tx.send(UiEvent::TorStatus {
            ready: false,
            progress_pct: 0,
            message: "Tor feature disabled at build time".into(),
            onion_address: None,
        });
    }
}

fn spawn_i2p_bootstrap(rt: Arc<MeshRuntime>) {
    #[cfg(feature = "i2p")]
    tokio::spawn(async move {
        let _ = rt.ui_tx.send(UiEvent::GarlicStatus {
            ready: false,
            message: "Bootstrapping I2P router & tunnels...".into(),
            destination: None,
        });
        match I2pOverlay::start(&rt.data_dir, rt.overlay_in_tx.clone()).await {
            Ok(i2p) => {
                let dest = i2p.local_destination().to_string();
                {
                    let mut slots = rt.overlays.write().await;
                    slots.i2p = Some(i2p);
                    slots.i2p_ready = true;
                    slots.i2p_destination = Some(dest.clone());
                }
                let _ = rt.ui_tx.send(UiEvent::GarlicStatus {
                    ready: true,
                    message: "I2P garlic tunnels ready".into(),
                    destination: Some(dest),
                });
                reconnect_saved_overlay_peers(&rt).await;
                let _ = rt.engine.broadcast_beacon().await;
            }
            Err(e) => {
                let _ = rt.ui_tx.send(UiEvent::GarlicStatus {
                    ready: false,
                    message: format!("I2P unavailable: {e}"),
                    destination: None,
                });
            }
        }
    });
    #[cfg(not(feature = "i2p"))]
    {
        let _ = rt.ui_tx.send(UiEvent::GarlicStatus {
            ready: false,
            message: "I2P feature disabled at build time".into(),
            destination: None,
        });
    }
}

async fn reconnect_saved_overlay_peers(rt: &Arc<MeshRuntime>) {
    let saved = rt
        .peer_book
        .lock()
        .await
        .sample_overlay_peers(MAX_OVERLAY_PEERS);
    for (peer_id, endpoints) in saved {
        let transport = rt.transport.clone();
        tokio::spawn(async move {
            let _ = transport.connect_overlay_peer(peer_id, endpoints).await;
        });
    }
}

pub async fn ingest_ble_chunk(bytes: Vec<u8>) -> Result<()> {
    if let Some(rt) = current_runtime().await {
        rt.engine.ingest_ble_fragment(&bytes).await?;
    }
    Ok(())
}

pub async fn send_broadcast(channel: String, text: String) -> Result<()> {
    if let Some(rt) = current_runtime().await {
        let my_id = hex_encode(&rt.engine.node_id().await);
        let stored_channel = if channel.trim().is_empty() {
            "nearby".to_string()
        } else {
            channel.trim().to_string()
        };
        let _ = rt.db.append_message(&StoredChatMessage {
            id: 0,
            channel: stored_channel.clone(),
            from_alias: "You".into(),
            sender_id_hex: Some(my_id),
            text: text.clone(),
            link_tier: 2,
            is_me: true,
            timestamp_ms: now_ms(),
        });
        rt.engine.send_text(None, stored_channel, text).await?;
    }
    Ok(())
}

pub async fn send_direct_message(peer_id_hex: String, text: String) -> Result<()> {
    let rt = current_runtime()
        .await
        .ok_or_else(|| anyhow!("mesh runtime not started"))?;
    let peer_id = rt
        .engine
        .resolve_peer_by_hex_prefix(&peer_id_hex)
        .await
        .ok_or_else(|| anyhow!("unknown peer {peer_id_hex}"))?;
    rt.engine
        .ensure_noise_session(peer_id, Duration::from_secs(3))
        .await?;
    let full_hex = hex_encode(&peer_id);
    let my_id = hex_encode(&rt.engine.node_id().await);
    let link_tier = rt
        .engine
        .peers()
        .await
        .into_iter()
        .find(|p| p.node_id == peer_id)
        .map(|p| p.link_kind.as_u8())
        .unwrap_or(3);
    let _ = rt.db.append_message(&StoredChatMessage {
        id: 0,
        channel: full_hex.clone(),
        from_alias: "You".into(),
        sender_id_hex: Some(my_id),
        text: text.clone(),
        link_tier,
        is_me: true,
        timestamp_ms: now_ms(),
    });
    rt.engine
        .send_text(Some(peer_id), full_hex.clone(), text)
        .await?;
    emit_log(
        &rt.ui_tx,
        "INFO",
        "mesh",
        format!("Sent Noise-XX DM to {}..", &full_hex[..12]),
    );
    Ok(())
}

/// Loads persisted chat messages from `<data_dir>/mesh.db` (chronological order, oldest first).
/// Reads directly via SQLite WAL so history is immediately available even before the mesh runtime finishes booting.
pub async fn get_chat_history(
    data_dir: String,
    channel: Option<String>,
    limit: u32,
) -> Result<Vec<UiChatMessage>> {
    let db = if let Some(rt) = current_runtime().await {
        if rt.data_dir == Path::new(&data_dir) {
            rt.db.clone()
        } else {
            MeshDb::open(Path::new(&data_dir))?
        }
    } else {
        MeshDb::open(Path::new(&data_dir))?
    };
    let rows = db.load_messages(channel.as_deref(), limit.clamp(1, 5000) as usize)?;
    Ok(rows
        .into_iter()
        .map(|m| UiChatMessage {
            id: m.id,
            channel: m.channel,
            from_alias: m.from_alias,
            sender_id_hex: m.sender_id_hex,
            text: m.text,
            link_tier: m.link_tier,
            is_me: m.is_me,
            timestamp_ms: m.timestamp_ms as i64,
        })
        .collect())
}

/// Clears persisted chat messages from `<data_dir>/mesh.db` (one channel or all channels).
pub async fn clear_chat_history(data_dir: String, channel: Option<String>) -> Result<()> {
    let db = if let Some(rt) = current_runtime().await {
        if rt.data_dir == Path::new(&data_dir) {
            rt.db.clone()
        } else {
            MeshDb::open(Path::new(&data_dir))?
        }
    } else {
        MeshDb::open(Path::new(&data_dir))?
    };
    db.clear_messages(channel.as_deref())
}

/// Updates this node's advertised alias at runtime and broadcasts an immediate beacon.
pub async fn set_alias(alias: String) -> Result<()> {
    let rt = current_runtime()
        .await
        .ok_or_else(|| anyhow!("mesh runtime not started"))?;
    rt.engine.set_alias(alias.clone()).await;
    emit_log(
        &rt.ui_tx,
        "INFO",
        "core",
        format!("Alias updated to {alias}"),
    );
    let _ = rt.engine.broadcast_beacon().await;
    Ok(())
}

/// Triggers an immediate presence beacon (e.g. when returning to foreground on mobile).
pub async fn trigger_beacon() -> Result<()> {
    if let Some(rt) = current_runtime().await {
        let _ = rt.engine.broadcast_beacon().await;
    }
    Ok(())
}

pub async fn request_wifi_upgrade(peer_id_hex: String) -> Result<bool> {
    let rt = current_runtime()
        .await
        .ok_or_else(|| anyhow!("mesh runtime not started"))?;
    let peer_id = rt
        .engine
        .resolve_peer_by_hex_prefix(&peer_id_hex)
        .await
        .ok_or_else(|| anyhow!("unknown peer {peer_id_hex}"))?;
    rt.engine.request_wifi_escalation(peer_id).await
}

pub async fn set_power_mode(mode: String) -> Result<()> {
    if let Some(rt) = current_runtime().await {
        let parsed = match mode.as_str() {
            "Eco" => PowerMode::Eco,
            "Boost" => PowerMode::Boost,
            _ => PowerMode::Balanced,
        };
        rt.engine.set_power_mode(parsed).await?;
    }
    Ok(())
}

pub async fn set_privacy_profile(profile: String) -> Result<()> {
    if let Some(rt) = current_runtime().await {
        let parsed = match profile.as_str() {
            "LocalOnly" => PrivacyProfile::LocalOnly,
            "HybridMax" => PrivacyProfile::HybridMax,
            _ => PrivacyProfile::AnonymousWan,
        };
        rt.engine.set_privacy_profile(parsed).await;
    }
    Ok(())
}

pub async fn set_tor_enabled(enabled: bool) -> Result<()> {
    let Some(rt) = current_runtime().await else {
        return Ok(());
    };
    let should_boot = {
        let mut slots = rt.overlays.write().await;
        slots.tor_enabled = enabled;
        #[cfg(feature = "tor")]
        {
            enabled && slots.tor.is_none()
        }
        #[cfg(not(feature = "tor"))]
        {
            false
        }
    };
    update_privacy_from_overlays(&rt).await;
    if should_boot {
        spawn_tor_bootstrap(rt);
    }
    Ok(())
}

/// Enables or disables the embedded I2P garlic routing overlay at runtime.
pub async fn set_garlic_enabled(enabled: bool) -> Result<()> {
    let Some(rt) = current_runtime().await else {
        return Ok(());
    };
    let should_boot = {
        let mut slots = rt.overlays.write().await;
        slots.i2p_enabled = enabled;
        #[cfg(feature = "i2p")]
        {
            enabled && slots.i2p.is_none()
        }
        #[cfg(not(feature = "i2p"))]
        {
            false
        }
    };
    update_privacy_from_overlays(&rt).await;
    if should_boot {
        spawn_i2p_bootstrap(rt);
    }
    Ok(())
}

async fn update_privacy_from_overlays(rt: &Arc<MeshRuntime>) {
    let slots = rt.overlays.read().await;
    let profile = if slots.tor_enabled || slots.i2p_enabled {
        PrivacyProfile::AnonymousWan
    } else {
        PrivacyProfile::LocalOnly
    };
    drop(slots);
    rt.engine.set_privacy_profile(profile).await;
}

fn is_overlay_target(trimmed: &str) -> bool {
    trimmed.starts_with("aether://")
        || trimmed.ends_with(".onion")
        || trimmed.ends_with(".b32.i2p")
        || trimmed.ends_with(".i2p")
        || trimmed.len() >= 512
}

async fn connect_direct_lan_socket(rt: &Arc<MeshRuntime>, trimmed: &str) -> Result<()> {
    let sock: SocketAddr = if let Ok(addr) = trimmed.parse() {
        addr
    } else if trimmed.contains(':') && !trimmed.starts_with('[') {
        // Bare IPv6 address without port, or IPv4:port that failed above
        format!("[{trimmed}]:{QUIC_PORT}").parse()?
    } else {
        format!("{trimmed}:{QUIC_PORT}").parse()?
    };
    emit_log(&rt.ui_tx, "INFO", "lan", format!("Manual dial to {sock}"));
    let temp_id = *blake3::hash(sock.to_string().as_bytes()).as_bytes();
    match rt
        .quic
        .ensure_connected(temp_id, &[sock], LinkKind::LanWifi)
        .await
    {
        Ok(()) => {
            emit_log(
                &rt.ui_tx,
                "INFO",
                "quic",
                format!("Manual QUIC link established to {sock}"),
            );
            rt.engine.broadcast_beacon().await?;
            Ok(())
        }
        Err(err) => {
            emit_log(
                &rt.ui_tx,
                "ERROR",
                "quic",
                format!("Manual QUIC dial to {sock} failed: {err}"),
            );
            Err(err)
        }
    }
}

async fn connect_overlay_invite(rt: &Arc<MeshRuntime>, trimmed: &str) -> Result<()> {
    let invite = MeshInvite::from_uri(trimmed)?;
    {
        let mut book = rt.peer_book.lock().await;
        book.upsert(
            invite.node_id,
            invite.alias.clone(),
            invite.endpoints.clone(),
            now_ms(),
        );
        let _ = book.save();
    }
    rt.transport
        .connect_overlay_peer(invite.node_id, invite.endpoints)
        .await?;
    let _ = rt.engine.broadcast_beacon().await;
    Ok(())
}

/// Manual peer dial accepting `ip[:port]`, `aether://...`, `*.onion`, or `*.b32.i2p`.
pub async fn connect_manual_peer(addr: String) -> Result<()> {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        bail!("empty peer address or invite URI");
    }
    let Some(rt) = current_runtime().await else {
        return Ok(());
    };
    if is_overlay_target(trimmed) {
        connect_overlay_invite(&rt, trimmed).await
    } else {
        connect_direct_lan_socket(&rt, trimmed).await
    }
}

/// Returns this node's shareable `aether://...` URI (Ed25519 ID + `.onion` + I2P dest).
pub async fn get_my_invite_uri() -> Result<String> {
    let rt = current_runtime()
        .await
        .ok_or_else(|| anyhow!("mesh runtime not started"))?;
    let node_id = rt.engine.node_id().await;
    let alias = rt.engine.alias().await;
    let endpoints = rt.transport.local_overlay_endpoints().await;
    Ok(MeshInvite {
        node_id,
        alias,
        endpoints: endpoints.sanitized_for_anonymous_egress(),
    }
    .to_uri())
}

/// Unified peer connector accepting scanned QR / pasted `aether://...`, `*.onion`, `*.b32.i2p`,
/// or direct LAN `ip[:port]` addresses.
pub async fn add_internet_peer(uri_or_address: String) -> Result<()> {
    let trimmed = uri_or_address.trim();
    if trimmed.is_empty() {
        bail!("empty peer address or invite URI");
    }
    let rt = current_runtime()
        .await
        .ok_or_else(|| anyhow!("mesh runtime not started"))?;
    if is_overlay_target(trimmed) {
        connect_overlay_invite(&rt, trimmed).await
    } else {
        connect_direct_lan_socket(&rt, trimmed).await
    }
}

/// Callback invoked by Android/iOS native radio bridge once an autonomous Wi-Fi Direct GO is ready.
pub async fn notify_wifi_host_ready(
    ssid: String,
    passphrase: String,
    host_ip: String,
) -> Result<()> {
    if let Some(rt) = current_runtime().await {
        if let Some(tx) = rt.transport.wifi_host_waiter.lock().await.take() {
            let _ = tx.send((ssid, passphrase, host_ip));
        }
    }
    Ok(())
}

/// Sets and broadcasts the active profile's avatar image (PNG/JPEG/WebP, auto-resized to <= 48 KiB).
pub async fn set_own_avatar(bytes: Vec<u8>) -> Result<UiAvatar> {
    let rt = current_runtime()
        .await
        .ok_or_else(|| anyhow!("mesh runtime not started"))?;
    let prepared = prepare_avatar_bytes(&bytes)?;
    rt.engine.set_own_avatar(prepared.clone()).await?;
    emit_log(
        &rt.ui_tx,
        "INFO",
        "avatar",
        format!(
            "Updated own avatar ({}, {} bytes, sha256={}..)",
            prepared.mime_type,
            prepared.data.len(),
            &prepared.avatar_hash[..12]
        ),
    );
    Ok(UiAvatar {
        avatar_hash: prepared.avatar_hash,
        mime_type: prepared.mime_type,
        bytes: prepared.data,
    })
}

/// Removes the active profile's avatar and notifies connected peers.
pub async fn clear_own_avatar() -> Result<()> {
    let rt = current_runtime()
        .await
        .ok_or_else(|| anyhow!("mesh runtime not started"))?;
    rt.engine.clear_own_avatar().await?;
    emit_log(&rt.ui_tx, "INFO", "avatar", "Cleared own avatar".into());
    Ok(())
}

/// Returns the active profile's stored avatar bytes + MIME type, if set.
pub async fn get_own_avatar() -> Result<Option<UiAvatar>> {
    let Some(rt) = current_runtime().await else {
        return Ok(None);
    };
    Ok(rt.engine.own_avatar().await.map(|a| UiAvatar {
        avatar_hash: a.avatar_hash,
        mime_type: a.mime_type,
        bytes: a.data,
    }))
}

/// Returns a remote peer's cached avatar bytes + MIME type from memory or SQLite `peer_avatars`.
pub async fn get_peer_avatar(peer_id_hex: String) -> Result<Option<UiAvatar>> {
    let Some(rt) = current_runtime().await else {
        return Ok(None);
    };
    let Some(peer_id) = hex_decode_32(peer_id_hex.trim()) else {
        return Ok(None);
    };
    let av = match rt.engine.get_peer_avatar(&peer_id).await {
        Some(a) => Some(a),
        None => rt.db.get_peer_avatar(&peer_id)?,
    };
    Ok(av.map(|a| UiAvatar {
        avatar_hash: a.avatar_hash,
        mime_type: a.mime_type,
        bytes: a.data,
    }))
}

fn map_profile_summary(p: ProfileSummary, active_name: Option<&str>) -> UiProfile {
    let is_active = if p.is_default {
        active_name.is_none()
    } else {
        active_name == Some(p.name.as_str())
    };
    UiProfile {
        name: p.name,
        is_default: p.is_default,
        is_active,
        data_dir: p.data_dir,
        node_id_hex: p.node_id,
        alias: p.alias,
        quic_port: p.quic_port,
        has_avatar: p.has_avatar,
        avatar_hash: p.avatar_hash,
    }
}

/// Lists all local profiles under `base_data_dir` (including legacy default if initialized).
pub async fn list_profiles(base_data_dir: String) -> Result<Vec<UiProfile>> {
    let base = Path::new(&base_data_dir);
    let active = core_get_active_profile(base);
    let list = core_list_profiles(base)?;
    Ok(list
        .into_iter()
        .map(|p| map_profile_summary(p, active.as_deref()))
        .collect())
}

/// Creates a new isolated named profile under `<base_data_dir>/profiles/<name>/`.
pub async fn create_profile(
    base_data_dir: String,
    name: String,
    alias: Option<String>,
    quic_port: Option<u16>,
) -> Result<UiProfile> {
    let base = Path::new(&base_data_dir);
    let created = core_create_profile(base, &name, alias.as_deref(), None, quic_port)?;
    let active = core_get_active_profile(base);
    Ok(map_profile_summary(created, active.as_deref()))
}

/// Deletes a named profile under `<base_data_dir>/profiles/<name>/`.
pub async fn delete_profile(base_data_dir: String, name: String) -> Result<()> {
    let base = Path::new(&base_data_dir);
    // If deleting the currently running profile, stop its runtime first.
    let target_dir = base.join("profiles").join(&name);
    if let Some(rt) = current_runtime().await {
        if rt.data_dir == target_dir {
            stop_mesh().await?;
        }
    }
    core_delete_profile(base, &name)
}

/// Returns the persisted active named profile (or `None` when using legacy default root).
pub async fn get_active_profile(base_data_dir: String) -> Result<Option<String>> {
    Ok(core_get_active_profile(Path::new(&base_data_dir)))
}

/// Persists the active profile selection (pass `None` for legacy default) and returns its directory.
pub async fn set_active_profile(base_data_dir: String, name: Option<String>) -> Result<String> {
    let dir = core_set_active_profile(Path::new(&base_data_dir), name.as_deref())?;
    Ok(dir.display().to_string())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
