use crate::frb_generated::StreamSink;
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use mesh_core::engine::{MeshEngine, MeshEvent, PowerMode, PrivacyProfile, TransportBackend};
use mesh_core::lan_discovery::{local_lan_quic_addrs, LanDiscovery};
use mesh_core::overlay::InboundOverlayPacket;
use mesh_core::quic_plane::{InboundQuicPacket, QuicPlane};
#[cfg(any(feature = "tor", feature = "i2p"))]
use mesh_core::storage::MAX_OVERLAY_PEERS;
use mesh_core::storage::{load_or_create_identity, PeerBook};
use mesh_core::wire::{
    fragment_for_ble, hex_encode, LinkKind, MeshInvite, NodeId, OverlayEndpoints, RadioCaps,
    WifiLinkMode, QUIC_PORT,
};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, mpsc, oneshot, Mutex, RwLock};

#[cfg(feature = "i2p")]
use mesh_core::i2p_overlay::I2pOverlay;
#[cfg(feature = "tor")]
use mesh_core::tor_overlay::TorOverlay;

// AP-02: the runtime is held in a plain Mutex<Option<..>> (not a OnceLock)
// so `stop_mesh` can take it back out and a later `start_mesh` can replace
// it. Every accessor clones the Arc under the lock and never holds the lock
// across an await.
static RUNTIME: std::sync::Mutex<Option<Arc<MeshRuntime>>> = std::sync::Mutex::new(None);

fn runtime() -> Option<Arc<MeshRuntime>> {
    RUNTIME.lock().ok()?.clone()
}

fn take_runtime() -> Option<Arc<MeshRuntime>> {
    RUNTIME.lock().ok()?.take()
}

/// AP-02: rejects a second `start_mesh` while a runtime is live. The old
/// code silently discarded the new runtime (`let _ = RUNTIME.set(..)`),
/// leaving duplicate engines/tasks bound to the first runtime.
fn ensure_no_live_runtime() -> Result<()> {
    if runtime().is_some() {
        bail!("mesh runtime already started; call stop_mesh first");
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct UiPeer {
    pub id_hex: String,
    pub alias: String,
    /// 0=BLE, 1=P2P Wi-Fi, 2=LAN Wi-Fi, 3=Tor v3, 4=I2P Garlic, 5=WAN Direct
    pub link_tier: u8,
    pub onion_address: Option<String>,
    pub garlic_destination: Option<String>,
}

#[derive(Debug, Clone)]
pub enum UiEvent {
    PeerUpdated(UiPeer),
    /// A peer stopped beaconing and expired from the mesh; remove it from the UI.
    PeerLost {
        id_hex: String,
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
    /// AP-05: a power-mode change forwarded to the native radio bridge
    /// (via Dart) so the BLE scan/advertise cadence actually changes.
    PowerModeChanged {
        mode: String,
    },
    /// CR-20: a peer asked to escalate to a direct Wi-Fi link. The offer is
    /// NOT honoured automatically; the user must confirm via
    /// `confirm_wifi_upgrade` before anything is hosted or joined.
    WifiUpgradeRequested {
        peer_id_hex: String,
        mode: String,
        as_host: bool,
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
    i2p_enabled: bool,
}

struct BridgeTransport {
    /// AP-20: radio commands (BLE chunks, Wi-Fi host/join, power mode) travel
    /// on a dedicated unbounded mpsc channel, never on the lossy 256-slot
    /// broadcast channel shared with debug logs.
    cmd_tx: mpsc::UnboundedSender<UiEvent>,
    /// AP-05: last requested power mode, retained so the native bridge (and
    /// tests) can observe it; the mode is also forwarded as a command below.
    power_mode: RwLock<PowerMode>,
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
            let _ = self.cmd_tx.send(UiEvent::BleOutboundChunk { bytes: chunk });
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
        // AP-12: previously both `ensure_connected` results were discarded
        // with `let _ =`, so an unreachable peer reported success. Now an
        // error is returned when every enabled overlay failed, and Ok is
        // returned only when at least one overlay actually connected.
        let slots = self.overlays.read().await;
        // Only mutated inside the feature-gated overlay blocks below.
        #[allow(unused_mut)]
        let mut attempted = 0usize;
        #[allow(unused_mut)]
        let mut failures: Vec<String> = Vec::new();
        #[cfg(feature = "tor")]
        if slots.tor_enabled {
            if let (Some(tor), Some(onion)) = (&slots.tor, endpoints.onion_v3.as_deref()) {
                attempted += 1;
                match tor.ensure_connected(peer, onion).await {
                    Ok(()) => return Ok(()),
                    Err(e) => failures.push(format!("tor: {e}")),
                }
            }
        }
        #[cfg(feature = "i2p")]
        if slots.i2p_enabled {
            if let (Some(i2p), Some(dest)) = (&slots.i2p, endpoints.i2p_dest.as_deref()) {
                attempted += 1;
                match i2p.ensure_connected(peer, dest).await {
                    Ok(()) => return Ok(()),
                    Err(e) => failures.push(format!("i2p: {e}")),
                }
            }
        }
        let _ = (&slots, peer, endpoints);
        if attempted == 0 {
            bail!("no enabled anonymous overlay available for peer (Tor/I2P disabled or no onion/I2P endpoint)");
        }
        bail!("overlay connect failed for peer: {}", failures.join("; "))
    }

    async fn local_overlay_endpoints(&self) -> OverlayEndpoints {
        let slots = self.overlays.read().await;
        #[allow(unused_mut)]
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
        self.peer_book.lock().await.sample_overlay_peers(limit)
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
            // TR-13: >=128-bit passphrase (was a single u32 — 32 bits,
            // offline-brute-forceable) with a 64-bit SSID suffix.
            let (ssid, pass) = mesh_transports::generate_wifi_host_credentials();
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
            // AP-18: iOS/macOS have no native Wi-Fi Direct host path, so fail
            // fast instead of waiting out the 10 s oneshot timeout and then
            // failing. Android reaches the oneshot wait below.
            #[cfg(any(target_os = "ios", target_os = "macos"))]
            {
                let _ = mode;
                bail!("Wi-Fi Direct hosting is not supported on this platform; join a peer-hosted link instead");
            }

            let (tx, rx) = oneshot::channel();
            *self.wifi_host_waiter.lock().await = Some(tx);
            let _ = self.cmd_tx.send(UiEvent::WifiHostCommand {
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
        let _ = self.cmd_tx.send(UiEvent::WifiJoinCommand {
            ssid: ssid.into(),
            passphrase: passphrase.into(),
            host_ip: host_ip.into(),
            port,
        });
        Ok(())
    }

    async fn set_power_mode(&self, mode: PowerMode) -> Result<()> {
        // AP-05: the old implementation was `Ok(())` with the argument
        // named `_mode`. The mode is now retained here and forwarded as a
        // radio command to the native bridge (via Dart), which applies the
        // scan/advertise cadence for the requested mode.
        *self.power_mode.write().await = mode;
        let _ = self.cmd_tx.send(UiEvent::PowerModeChanged {
            mode: format!("{mode:?}"),
        });
        Ok(())
    }
}

struct MeshRuntime {
    // Only read by the Tor/I2P bootstrap tasks; dead with no overlay feature.
    #[cfg_attr(not(any(feature = "tor", feature = "i2p")), allow(dead_code))]
    data_dir: PathBuf,
    engine: Arc<MeshEngine>,
    quic: Arc<QuicPlane>,
    transport: Arc<BridgeTransport>,
    overlays: Arc<RwLock<OverlaySlots>>,
    #[cfg_attr(not(any(feature = "tor", feature = "i2p")), allow(dead_code))]
    overlay_in_tx: mpsc::Sender<InboundOverlayPacket>,
    ui_tx: broadcast::Sender<UiEvent>,
    peer_book: Arc<Mutex<PeerBook>>,
    _lan_discovery: Option<LanDiscovery>,
    /// AP-02: handles of every background task this runtime spawned, so
    /// `stop_mesh` can abort them instead of leaking them forever.
    tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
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
    // AP-02: reject a second start while a runtime is live.
    ensure_no_live_runtime()?;

    let data_path = PathBuf::from(&data_dir);
    let identity = Arc::new(load_or_create_identity(&data_path)?);
    let peer_book = Arc::new(Mutex::new(PeerBook::load(&data_path)?));

    let (ui_tx, mut ui_rx) = broadcast::channel(256);
    // AP-20: radio commands get their own channel; the 256-slot broadcast
    // channel keeps carrying only lossy status/log events.
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<UiEvent>();
    let (quic_in_tx, mut quic_in_rx) = mpsc::channel::<InboundQuicPacket>(256);
    let (overlay_in_tx, mut overlay_in_rx) = mpsc::channel::<InboundOverlayPacket>(256);

    // Background-task handles for stop_mesh (AP-02).
    let task_handles: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>> =
        Arc::new(Mutex::new(Vec::new()));

    // Bind dual-stack QUIC endpoint on default port 41777 (fallback to ephemeral port if occupied).
    // TR-01: bind the server certificate to our Ed25519 identity so dialling
    // peers can pin the NodeId they dialled, and persist the cert (0600)
    // under the data dir so the TLS identity survives restarts.
    let quic_cert_path = data_path.join("quic_cert.der");
    let quic = QuicPlane::bind_dual_stack_with_identity(
        QUIC_PORT,
        quic_in_tx.clone(),
        identity.clone(),
        Some(quic_cert_path.clone()),
    )
    .or_else(|_| {
        QuicPlane::bind_dual_stack_with_identity(
            0,
            quic_in_tx,
            identity.clone(),
            Some(quic_cert_path),
        )
    })?;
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
        i2p_enabled: enable_garlic,
    }));

    let transport = Arc::new(BridgeTransport {
        cmd_tx: cmd_tx.clone(),
        power_mode: RwLock::new(PowerMode::Balanced),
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

    // 1. Start native Linux BlueZ dual-role BLE adapter when running on Linux desktop.
    #[cfg(target_os = "linux")]
    {
        let ble_eng = engine.clone();
        let ble_transport = transport.clone();
        let ble_log_tx = ui_tx.clone();
        let ble_handles = task_handles.clone();
        ble_handles.lock().await.push(tokio::spawn(async move {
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
        }));
    }

    // 2. Feed inbound LAN + P2P QUIC packets directly into MeshEngine.
    let quic_eng = engine.clone();
    let quic_log_tx = ui_tx.clone();
    task_handles.lock().await.push(tokio::spawn(async move {
        while let Some(pkt) = quic_in_rx.recv().await {
            if let Err(err) = quic_eng.ingest_envelope(&pkt.raw, pkt.kind).await {
                emit_log(
                    &quic_log_tx,
                    "WARN",
                    "quic",
                    format!("Rejected QUIC packet from {}: {err}", pkt.remote_addr),
                );
            }
        }
    }));

    // 3. Feed inbound Tor + I2P overlay packets directly into MeshEngine.
    let ov_eng = engine.clone();
    let ov_log_tx = ui_tx.clone();
    task_handles.lock().await.push(tokio::spawn(async move {
        while let Some(pkt) = overlay_in_rx.recv().await {
            if let Err(err) = ov_eng.ingest_envelope(&pkt.raw, pkt.kind).await {
                emit_log(
                    &ov_log_tx,
                    "WARN",
                    "overlay",
                    format!("Rejected {:?} packet: {err}", pkt.kind),
                );
            }
        }
    }));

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
    task_handles.lock().await.push(tokio::spawn(async move {
        // Peers whose dial is currently in flight, so repeated discovery of the same peer
        // (mDNS + UDP multicast + broadcast every few seconds) never stacks up duplicate dials.
        let in_flight: Arc<Mutex<std::collections::HashSet<NodeId>>> =
            Arc::new(Mutex::new(std::collections::HashSet::new()));
        while let Some(peer) = lan_rx.recv().await {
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
    }));

    let runtime = Arc::new(MeshRuntime {
        data_dir: data_path,
        engine: engine.clone(),
        quic,
        transport,
        overlays,
        overlay_in_tx,
        ui_tx: ui_tx.clone(),
        peer_book: peer_book.clone(),
        _lan_discovery: lan_discovery,
        tasks: task_handles.clone(),
    });
    *RUNTIME.lock().expect("RUNTIME mutex poisoned") = Some(runtime.clone());

    // 5. Boot enabled anonymous internet overlays asynchronously so UI opens instantly.
    if enable_tor {
        let h = spawn_tor_bootstrap(runtime.clone());
        task_handles.lock().await.push(h);
    }
    if enable_garlic {
        let h = spawn_i2p_bootstrap(runtime.clone());
        task_handles.lock().await.push(h);
    }

    // 6. Periodic 5-second presence + DTN inventory + PEX beacon.
    let beacon_eng = engine.clone();
    task_handles.lock().await.push(tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            tick.tick().await;
            let _ = beacon_eng.broadcast_beacon().await;
            // Evict peers that stopped beaconing so the UI and QUIC link table stay accurate.
            let _ = beacon_eng.prune_stale_peers().await;
        }
    }));

    // 7. Forward MeshEngine events + radio commands to Flutter StreamSink.
    let mut eng_rx = engine.subscribe();
    let book_persist = peer_book;
    task_handles.lock().await.push(tokio::spawn(async move {
        loop {
            tokio::select! {
                Ok(ev) = eng_rx.recv() => {
                    let mapped = match ev {
                        MeshEvent::PeerUpdated(p) => UiEvent::PeerUpdated(UiPeer {
                            id_hex: hex_encode(&p.node_id),
                            alias: p.alias,
                            link_tier: p.link_kind.as_u8(),
                            onion_address: p.overlay.onion_v3,
                            garlic_destination: p.overlay.i2p_dest,
                        }),
                        MeshEvent::PeerLost(node_id) => UiEvent::PeerLost {
                            id_hex: hex_encode(&node_id),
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
                        MeshEvent::OverlayPeerDiscovered { node_id, alias, endpoints } => {
                            let mut book = book_persist.lock().await;
                            book.upsert(node_id, alias, endpoints, now_ms());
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
                        MeshEvent::WifiUpgradeRequested { peer, mode, as_host } => {
                            UiEvent::WifiUpgradeRequested {
                                peer_id_hex: hex_encode(&peer),
                                mode: format!("{mode:?}"),
                                as_host,
                            }
                        }
                        _ => continue,
                    };
                    if sink.add(mapped).is_err() {
                        break;
                    }
                }
                // AP-20: radio commands arrive on their own channel, so a
                // burst of debug logs on the broadcast channel can never
                // drop a pending Wi-Fi/BLE/power command.
                Some(cmd) = cmd_rx.recv() => {
                    if sink.add(cmd).is_err() {
                        break;
                    }
                }
                Ok(cmd) = ui_rx.recv() => {
                    if sink.add(cmd).is_err() {
                        break;
                    }
                }
            }
        }
    }));

    Ok(())
}

/// AP-02: aborts every background task the runtime spawned, drops any
/// running overlays, and clears the runtime so a later `start_mesh` can
/// start clean. Returns an error when no runtime is live.
pub async fn stop_mesh() -> Result<()> {
    let rt = take_runtime().ok_or_else(|| anyhow!("mesh runtime not started"))?;
    let mut tasks = rt.tasks.lock().await;
    for handle in tasks.drain(..) {
        handle.abort();
    }
    drop(tasks);
    // AP-11 (stop path): drop running overlays so Tor/I2P stop being used
    // for mesh traffic once the runtime is gone.
    {
        let mut slots = rt.overlays.write().await;
        #[cfg(feature = "tor")]
        {
            slots.tor = None;
        }
        #[cfg(feature = "i2p")]
        {
            slots.i2p = None;
        }
        slots.tor_enabled = false;
        slots.i2p_enabled = false;
    }
    Ok(())
}

fn spawn_tor_bootstrap(rt: Arc<MeshRuntime>) -> tokio::task::JoinHandle<()> {
    #[cfg(feature = "tor")]
    {
        tokio::spawn(async move {
            let (prog_tx, mut prog_rx) = mpsc::channel::<(u8, String)>(32);
            let ui_prog = rt.ui_tx.clone();
            tokio::spawn(async move {
                while let Some((pct, msg)) = prog_rx.recv().await {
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
                    rt.overlays.write().await.tor = Some(tor);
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
        })
    }
    #[cfg(not(feature = "tor"))]
    {
        tokio::spawn(async move {
            let _ = rt.ui_tx.send(UiEvent::TorStatus {
                ready: false,
                progress_pct: 0,
                message: "Tor feature disabled at build time".into(),
                onion_address: None,
            });
        })
    }
}

fn spawn_i2p_bootstrap(rt: Arc<MeshRuntime>) -> tokio::task::JoinHandle<()> {
    #[cfg(feature = "i2p")]
    {
        tokio::spawn(async move {
            let _ = rt.ui_tx.send(UiEvent::GarlicStatus {
                ready: false,
                message: "Bootstrapping I2P router & tunnels...".into(),
                destination: None,
            });
            match I2pOverlay::start(&rt.data_dir, rt.overlay_in_tx.clone()).await {
                Ok(i2p) => {
                    let dest = i2p.local_destination().to_string();
                    rt.overlays.write().await.i2p = Some(i2p);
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
        })
    }
    #[cfg(not(feature = "i2p"))]
    {
        tokio::spawn(async move {
            let _ = rt.ui_tx.send(UiEvent::GarlicStatus {
                ready: false,
                message: "I2P feature disabled at build time".into(),
                destination: None,
            });
        })
    }
}

#[cfg(any(feature = "tor", feature = "i2p"))]
async fn reconnect_saved_overlay_peers(rt: &Arc<MeshRuntime>) {
    let saved = rt
        .peer_book
        .lock()
        .await
        .sample_overlay_peers(MAX_OVERLAY_PEERS);
    for (peer_id, endpoints) in saved {
        let _ = rt.transport.connect_overlay_peer(peer_id, endpoints).await;
    }
}

fn not_started() -> anyhow::Error {
    anyhow!("mesh runtime not started")
}

pub async fn ingest_ble_chunk(bytes: Vec<u8>) -> Result<()> {
    // AP-06: was `Ok(())` when the runtime was never started, silently
    // dropping BLE chunks arriving from the native bridge.
    let rt = runtime().ok_or_else(not_started)?;
    rt.engine.ingest_ble_fragment(&bytes).await?;
    Ok(())
}

pub async fn send_broadcast(channel: String, text: String) -> Result<()> {
    // AP-06: was `Ok(())` pre-start, so Dart showed the message as sent.
    let rt = runtime().ok_or_else(not_started)?;
    rt.engine.send_text(None, channel, text).await?;
    Ok(())
}

pub async fn send_direct_message(peer_id_hex: String, text: String) -> Result<()> {
    let rt = runtime().ok_or_else(not_started)?;
    let peer_id = rt
        .engine
        .resolve_peer_by_hex_prefix(&peer_id_hex)
        .await
        .ok_or_else(|| anyhow!("unknown peer {peer_id_hex}"))?;
    rt.engine.send_text(Some(peer_id), peer_id_hex, text).await
}

pub async fn request_wifi_upgrade(peer_id_hex: String) -> Result<bool> {
    let rt = runtime().ok_or_else(not_started)?;
    let peer_id = rt
        .engine
        .resolve_peer_by_hex_prefix(&peer_id_hex)
        .await
        .ok_or_else(|| anyhow!("unknown peer {peer_id_hex}"))?;
    rt.engine.request_wifi_escalation(peer_id).await
}

/// CR-20: confirms a pending Wi-Fi escalation offer from `peer_id_hex`
/// after the user approves the `UiEvent::WifiUpgradeRequested` prompt.
/// Returns false when there is no live offer from that peer.
pub async fn confirm_wifi_upgrade(peer_id_hex: String) -> Result<bool> {
    let rt = runtime().ok_or_else(not_started)?;
    let peer_id = rt
        .engine
        .resolve_peer_by_hex_prefix(&peer_id_hex)
        .await
        .ok_or_else(|| anyhow!("unknown peer {peer_id_hex}"))?;
    rt.engine.confirm_wifi_escalation(peer_id).await
}

fn parse_power_mode(mode: &str) -> PowerMode {
    match mode {
        "Eco" => PowerMode::Eco,
        "Boost" => PowerMode::Boost,
        _ => PowerMode::Balanced,
    }
}

pub async fn set_power_mode(mode: String) -> Result<()> {
    // AP-06: was `Ok(())` pre-start. Parse first so the call fails the
    // same way regardless of runtime state, then require a live runtime.
    let parsed = parse_power_mode(&mode);
    let rt = runtime().ok_or_else(not_started)?;
    rt.engine.set_power_mode(parsed).await?;
    Ok(())
}

/// AP-10: parses a privacy-profile string. An unrecognised value is an
/// error — the old fall-through silently enabled `AnonymousWan` (Tor/I2P)
/// for any typo or stale generated binding. Callers keep the previous
/// profile (fail-safe: local-only by default) instead of flipping to WAN.
fn parse_privacy_profile(profile: &str) -> Result<PrivacyProfile> {
    match profile {
        "LocalOnly" => Ok(PrivacyProfile::LocalOnly),
        "HybridMax" => Ok(PrivacyProfile::HybridMax),
        "AnonymousWan" => Ok(PrivacyProfile::AnonymousWan),
        other => {
            bail!("unknown privacy profile '{other}' (expected LocalOnly, HybridMax, or AnonymousWan)")
        }
    }
}

pub async fn set_privacy_profile(profile: String) -> Result<()> {
    // AP-06 + AP-10: unknown strings error out (and log via the returned
    // error) instead of silently enabling AnonymousWan; pre-start errors.
    let parsed = parse_privacy_profile(&profile)?;
    let rt = runtime().ok_or_else(not_started)?;
    rt.engine.set_privacy_profile(parsed).await;
    Ok(())
}

pub async fn set_tor_enabled(enabled: bool) -> Result<()> {
    // AP-06: was `Ok(())` pre-start, so the toggle appeared to work.
    let rt = runtime().ok_or_else(not_started)?;
    let should_boot = {
        let mut slots = rt.overlays.write().await;
        slots.tor_enabled = enabled;
        if !enabled {
            // AP-11: disabling drops the running overlay instead of only
            // flipping the flag while the Arti client keeps running.
            // NOTE: the overlay's spawned accept tasks live inside
            // mesh-core's TorOverlay (slice 2's files) and have no shutdown
            // hook yet; dropping the Arc stops all mesh use of Tor (sends
            // and endpoint advertisement) but the underlying Arti tasks are
            // only reaped when the runtime stops. See slice report.
            #[cfg(feature = "tor")]
            {
                slots.tor = None;
            }
            false
        } else {
            #[cfg(feature = "tor")]
            {
                enabled && slots.tor.is_none()
            }
            #[cfg(not(feature = "tor"))]
            {
                false
            }
        }
    };
    if !enabled {
        let _ = rt.ui_tx.send(UiEvent::TorStatus {
            ready: false,
            progress_pct: 0,
            message: "Tor disabled".into(),
            onion_address: None,
        });
    }
    update_privacy_from_overlays(&rt).await;
    if should_boot {
        let h = spawn_tor_bootstrap(rt.clone());
        rt.tasks.lock().await.push(h);
    }
    Ok(())
}

/// Enables or disables the embedded I2P garlic routing overlay at runtime.
pub async fn set_garlic_enabled(enabled: bool) -> Result<()> {
    // AP-06: was `Ok(())` pre-start.
    let rt = runtime().ok_or_else(not_started)?;
    let should_boot = {
        let mut slots = rt.overlays.write().await;
        slots.i2p_enabled = enabled;
        if !enabled {
            // AP-11: see set_tor_enabled — dropping the Arc stops all mesh
            // use of I2P; the embedded router tasks have no shutdown hook
            // yet (mesh-core, slice 2's files).
            #[cfg(feature = "i2p")]
            {
                slots.i2p = None;
            }
            false
        } else {
            #[cfg(feature = "i2p")]
            {
                enabled && slots.i2p.is_none()
            }
            #[cfg(not(feature = "i2p"))]
            {
                false
            }
        }
    };
    if !enabled {
        let _ = rt.ui_tx.send(UiEvent::GarlicStatus {
            ready: false,
            message: "I2P disabled".into(),
            destination: None,
        });
    }
    update_privacy_from_overlays(&rt).await;
    if should_boot {
        let h = spawn_i2p_bootstrap(rt.clone());
        rt.tasks.lock().await.push(h);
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

/// Manual LAN IP dial for strict VLANs or double-NAT extenders that block multicast/broadcast.
pub async fn connect_manual_peer(addr: String) -> Result<()> {
    // AP-06: was `Ok(())` pre-start, silently dropping the dial.
    let rt = runtime().ok_or_else(not_started)?;
    let trimmed = addr.trim();
    let sock: SocketAddr = if trimmed.contains(':') {
        trimmed.parse()?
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
        }
        Err(err) => {
            emit_log(
                &rt.ui_tx,
                "ERROR",
                "quic",
                format!("Manual QUIC dial to {sock} failed: {err}"),
            );
            return Err(err);
        }
    }
    Ok(())
}

/// Returns this node's shareable `aether://...` URI (Ed25519 ID + `.onion` + I2P dest).
pub async fn get_my_invite_uri() -> Result<String> {
    let rt = runtime().ok_or_else(not_started)?;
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

/// Accepts a scanned QR code or pasted `aether://...` invite, raw `.onion`, or `.b32.i2p` string.
pub async fn add_internet_peer(uri_or_address: String) -> Result<()> {
    let rt = runtime().ok_or_else(not_started)?;
    let invite = MeshInvite::from_uri(&uri_or_address)?;

    // AP-12: connect FIRST. The old code upserted the peer book and then
    // called a `connect_overlay_peer` that swallowed every error, so an
    // unreachable peer was saved and reported as success. On failure the
    // peer is not added to the book and the error propagates to Dart.
    rt.transport
        .connect_overlay_peer(invite.node_id, invite.endpoints.clone())
        .await?;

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

    let _ = rt.engine.broadcast_beacon().await;
    Ok(())
}

/// Callback invoked by Android/iOS native radio bridge once an autonomous Wi-Fi Direct GO is ready.
pub async fn notify_wifi_host_ready(
    ssid: String,
    passphrase: String,
    host_ip: String,
) -> Result<()> {
    // AP-06: was `Ok(())` pre-start, silently dropping the credentials.
    let rt = runtime().ok_or_else(not_started)?;
    if let Some(tx) = rt.transport.wifi_host_waiter.lock().await.take() {
        let _ = tx.send((ssid, passphrase, host_ip));
    }
    Ok(())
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
    use mesh_core::crypto::NodeIdentity;
    use std::time::Duration;
    use tokio::time::timeout;

    /// Serialises every test that touches the process-global RUNTIME, so a
    /// test that installs a runtime can never race a pre-start test.
    static RUNTIME_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn test_temp_dir() -> PathBuf {
        std::env::temp_dir().join(format!("aethermesh-ffi-test-{}", std::process::id()))
    }

    /// A BridgeTransport wired to fresh channels plus a real (ephemeral-port)
    /// QUIC plane, with no overlays enabled. Returns the transport, a
    /// broadcast receiver (logs/status) and the radio-command receiver.
    fn test_transport() -> (
        Arc<BridgeTransport>,
        broadcast::Sender<UiEvent>,
        broadcast::Receiver<UiEvent>,
        mpsc::UnboundedReceiver<UiEvent>,
    ) {
        let (ui_tx, ui_rx) = broadcast::channel(256);
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (quic_in_tx, _quic_in_rx) = mpsc::channel(256);
        let quic = QuicPlane::bind_dual_stack(0, quic_in_tx).expect("bind test QUIC plane");
        let peer_book = Arc::new(Mutex::new(
            PeerBook::load(&test_temp_dir()).expect("load test peer book"),
        ));
        let transport = Arc::new(BridgeTransport {
            cmd_tx,
            power_mode: RwLock::new(PowerMode::Balanced),
            quic,
            overlays: Arc::new(RwLock::new(OverlaySlots {
                #[cfg(feature = "tor")]
                tor: None,
                #[cfg(feature = "i2p")]
                i2p: None,
                tor_enabled: false,
                i2p_enabled: false,
            })),
            peer_book,
            wifi_host_waiter: Mutex::new(None),
            #[cfg(target_os = "linux")]
            linux_ble: RwLock::new(None),
            #[cfg(target_os = "windows")]
            windows_wifi: Mutex::new(None),
        });
        (transport, ui_tx, ui_rx, cmd_rx)
    }

    /// A full MeshRuntime around `transport`, installable into RUNTIME for
    /// tests of start/stop and the overlay toggles.
    fn test_runtime(transport: Arc<BridgeTransport>) -> Arc<MeshRuntime> {
        let identity = Arc::new(NodeIdentity::generate().expect("generate test identity"));
        let engine = Arc::new(MeshEngine::with_options(
            "test-node".to_string(),
            RadioCaps {
                wifi_aware: false,
                wifi_direct_go: false,
                soft_ap_client: true,
                battery_tier: 2,
            },
            identity,
            transport.clone(),
            PrivacyProfile::LocalOnly,
            0,
        ));
        let (ui_tx, _ui_rx) = broadcast::channel(256);
        let (overlay_in_tx, _overlay_in_rx) = mpsc::channel(256);
        Arc::new(MeshRuntime {
            data_dir: test_temp_dir(),
            engine,
            quic: transport.quic.clone(),
            transport: transport.clone(),
            overlays: transport.overlays.clone(),
            overlay_in_tx,
            ui_tx,
            peer_book: transport.peer_book.clone(),
            _lan_discovery: None,
            tasks: Arc::new(Mutex::new(Vec::new())),
        })
    }

    fn install_runtime(rt: &Arc<MeshRuntime>) {
        *RUNTIME.lock().expect("RUNTIME mutex poisoned") = Some(rt.clone());
    }

    #[tokio::test]
    async fn ffi_functions_error_before_start() {
        // AP-06: every FFI entry point must fail (not silently succeed)
        // when the runtime was never started.
        let _guard = RUNTIME_TEST_LOCK.lock().await;
        assert!(runtime().is_none());
        for (name, err) in [
            (
                "send_broadcast",
                send_broadcast("nearby".into(), "hi".into()).await,
            ),
            ("ingest_ble_chunk", ingest_ble_chunk(vec![0u8; 4]).await),
            ("set_tor_enabled", set_tor_enabled(true).await),
            ("set_garlic_enabled", set_garlic_enabled(true).await),
            ("set_power_mode", set_power_mode("Eco".into()).await),
            (
                "set_privacy_profile",
                set_privacy_profile("LocalOnly".into()).await,
            ),
            (
                "connect_manual_peer",
                connect_manual_peer("127.0.0.1:41777".into()).await,
            ),
            (
                "notify_wifi_host_ready",
                notify_wifi_host_ready("ssid".into(), "pass".into(), "192.168.49.1".into()).await,
            ),
        ] {
            let err = err.expect_err(&format!("{name} must fail pre-start"));
            assert!(
                err.to_string().contains("mesh runtime not started"),
                "{name} error should say the runtime is not started, got: {err}"
            );
        }
    }

    #[test]
    fn unknown_privacy_profile_is_rejected() {
        // AP-10: an unrecognised string must not silently enable AnonymousWan.
        assert_eq!(
            parse_privacy_profile("LocalOnly").unwrap(),
            PrivacyProfile::LocalOnly
        );
        assert_eq!(
            parse_privacy_profile("HybridMax").unwrap(),
            PrivacyProfile::HybridMax
        );
        assert_eq!(
            parse_privacy_profile("AnonymousWan").unwrap(),
            PrivacyProfile::AnonymousWan
        );
        let err = parse_privacy_profile("Bogus").unwrap_err();
        assert!(err.to_string().contains("unknown privacy profile"));
    }

    #[tokio::test]
    async fn unknown_privacy_profile_errors_even_before_start() {
        // AP-10: the unknown-value error takes precedence over "not started",
        // so a typo is surfaced instead of being masked by the runtime state.
        let err = set_privacy_profile("Bogus".into())
            .await
            .expect_err("unknown profile must fail");
        assert!(err.to_string().contains("unknown privacy profile"));
    }

    #[tokio::test]
    async fn second_start_guard_and_stop_clears_runtime() {
        // AP-02: a live runtime rejects a second start, and stop_mesh aborts
        // its tasks and clears the slot so a later start can proceed.
        let _guard = RUNTIME_TEST_LOCK.lock().await;
        assert!(runtime().is_none());
        assert!(ensure_no_live_runtime().is_ok());
        assert!(stop_mesh().await.is_err());

        let (transport, _ui_tx, _ui_rx, _cmd_rx) = test_transport();
        let rt = test_runtime(transport);
        // A pending task registered on the runtime must be aborted by stop.
        let pending = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(3600)).await;
        });
        let abort = pending.abort_handle();
        rt.tasks.lock().await.push(pending);
        install_runtime(&rt);

        assert!(ensure_no_live_runtime().is_err());
        let err = ensure_no_live_runtime().unwrap_err();
        assert!(err.to_string().contains("already started"));

        stop_mesh().await.expect("stop_mesh must succeed");
        // Abort is delivered at the runtime's next poll of the task, not
        // synchronously inside abort(), so wait briefly for it to land.
        timeout(Duration::from_secs(2), async {
            loop {
                if abort.is_finished() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("stop_mesh must abort runtime tasks");
        assert!(runtime().is_none());
        assert!(ensure_no_live_runtime().is_ok());
        assert!(stop_mesh().await.is_err());
    }

    #[tokio::test]
    async fn overlay_connect_errors_propagate() {
        // AP-12: with no overlay enabled (or enabled but absent), connecting
        // must fail instead of reporting success.
        let (transport, _ui_tx, _ui_rx, _cmd_rx) = test_transport();
        let endpoints = OverlayEndpoints {
            onion_v3: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion".into()),
            i2p_dest: Some("example.b32.i2p".into()),
            iroh_id: None,
        };
        let err = transport
            .connect_overlay_peer([0u8; 32], endpoints.clone())
            .await
            .expect_err("connect with no overlay enabled must fail");
        assert!(err.to_string().contains("no enabled anonymous overlay"));

        // Enabled flag but no overlay instance yet: still an error, and the
        // caller (add_internet_peer) must not upsert the peer book.
        transport.overlays.write().await.tor_enabled = true;
        let err = transport
            .connect_overlay_peer([0u8; 32], endpoints)
            .await
            .expect_err("connect with no overlay instance must fail");
        assert!(err.to_string().contains("no enabled anonymous overlay"));
    }

    #[tokio::test]
    async fn power_mode_is_forwarded_as_command() {
        // AP-05: set_power_mode must retain the mode AND emit a
        // PowerModeChanged radio command — the old code returned Ok(()) and
        // did nothing at all.
        let (transport, _ui_tx, mut ui_rx, mut cmd_rx) = test_transport();
        TransportBackend::set_power_mode(&*transport, PowerMode::Eco)
            .await
            .expect("set_power_mode");
        assert_eq!(*transport.power_mode.read().await, PowerMode::Eco);
        let cmd = timeout(Duration::from_secs(2), cmd_rx.recv())
            .await
            .expect("command must arrive promptly")
            .expect("command channel open");
        assert!(
            matches!(cmd, UiEvent::PowerModeChanged { ref mode } if mode == "Eco"),
            "expected PowerModeChanged(Eco), got {cmd:?}"
        );
        // And it must NOT have gone out on the lossy log broadcast channel.
        assert!(matches!(
            ui_rx.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn radio_commands_survive_log_burst() {
        // AP-20: >256 debug logs must not drop a pending Wi-Fi command.
        // Logs go on the broadcast channel; commands on their own channel.
        let (transport, log_tx, _ui_rx, mut cmd_rx) = test_transport();
        for i in 0..300 {
            emit_log(&log_tx, "DEBUG", "test", format!("log burst line {i}"));
        }
        TransportBackend::join_wifi_peer(
            &*transport,
            WifiLinkMode::WifiDirectGo,
            "DIRECT-TEST",
            "secret",
            "192.168.49.1",
            QUIC_PORT,
        )
        .await
        .expect("join_wifi_peer");
        let cmd = timeout(Duration::from_secs(2), cmd_rx.recv())
            .await
            .expect("command must arrive promptly")
            .expect("command channel open");
        assert!(
            matches!(cmd, UiEvent::WifiJoinCommand { ref ssid, .. } if ssid == "DIRECT-TEST"),
            "expected WifiJoinCommand after log burst, got {cmd:?}"
        );

        // BLE chunks take the same command channel.
        TransportBackend::broadcast_ble_envelope(&*transport, b"hello mesh".to_vec())
            .await
            .expect("broadcast_ble_envelope");
        let cmd = timeout(Duration::from_secs(2), cmd_rx.recv())
            .await
            .expect("BLE chunk must arrive promptly")
            .expect("command channel open");
        assert!(
            matches!(cmd, UiEvent::BleOutboundChunk { .. }),
            "expected BleOutboundChunk, got {cmd:?}"
        );
    }

    #[tokio::test]
    async fn disabling_overlay_drops_it_and_reports_status() {
        // AP-11: disabling Tor/I2P must drop the overlay handle and emit a
        // disabled status event, not just flip the enabled flag.
        let _guard = RUNTIME_TEST_LOCK.lock().await;
        let (transport, _ui_tx, _ui_rx, _cmd_rx) = test_transport();
        let rt = test_runtime(transport);
        let mut status_rx = rt.ui_tx.subscribe();
        {
            let mut slots = rt.overlays.write().await;
            slots.tor_enabled = true;
            slots.i2p_enabled = true;
        }
        install_runtime(&rt);

        set_tor_enabled(false).await.expect("disable tor");
        {
            let slots = rt.overlays.read().await;
            assert!(!slots.tor_enabled);
            #[cfg(feature = "tor")]
            assert!(slots.tor.is_none());
        }
        let ev = timeout(Duration::from_secs(2), async {
            loop {
                match status_rx.recv().await {
                    Ok(UiEvent::TorStatus {
                        ready: false,
                        message,
                        ..
                    }) => break message,
                    Ok(_) => continue,
                    Err(e) => panic!("status channel closed: {e}"),
                }
            }
        })
        .await
        .expect("Tor disabled status must arrive promptly");
        assert_eq!(ev, "Tor disabled");

        set_garlic_enabled(false).await.expect("disable i2p");
        {
            let slots = rt.overlays.read().await;
            assert!(!slots.i2p_enabled);
            #[cfg(feature = "i2p")]
            assert!(slots.i2p.is_none());
        }
        let ev = timeout(Duration::from_secs(2), async {
            loop {
                match status_rx.recv().await {
                    Ok(UiEvent::GarlicStatus {
                        ready: false,
                        message,
                        ..
                    }) => break message,
                    Ok(_) => continue,
                    Err(e) => panic!("status channel closed: {e}"),
                }
            }
        })
        .await
        .expect("I2P disabled status must arrive promptly");
        assert_eq!(ev, "I2P disabled");

        stop_mesh().await.expect("stop_mesh cleanup");
        assert!(runtime().is_none());
    }
}
