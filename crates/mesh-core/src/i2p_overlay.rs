use crate::overlay::{
    broadcast_to_streams, read_framed_bounded, remove_stream_if, spawn_overlay_reader,
    try_insert_stream, write_framed_timeout, InboundOverlayPacket, MAX_INBOUND_CONCURRENT,
    OVERLAY_TIMEOUT,
};
use crate::wire::{LinkKind, NodeId};
use anyhow::{anyhow, bail, Result};
use emissary_core::router::Router;
use emissary_core::{Config as EmissaryConfig, Ntcp2Config, SamConfig, Ssu2Config};
use emissary_util::runtime::tokio::Runtime as EmissaryRuntime;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Mutex, RwLock, Semaphore};
use yosemite::{
    style::Stream as SamStreamStyle, DestinationKind, RouterApi, Session, SessionOptions,
};

const DEFAULT_SAM_PORT: u16 = 7656;
const EMBEDDED_SAM_PORT: u16 = 17656;
/// How long to wait for a SAM router to answer `Session::new` (TR-09).
const SESSION_NEW_TIMEOUT: Duration = Duration::from_secs(60);
/// Per-attempt timeout for the async SAM port probe (TR-19).
const SAM_PROBE_TIMEOUT: Duration = Duration::from_millis(500);
/// Consecutive accept failures after which the loop is reported unhealthy (TR-21).
const ACCEPT_UNHEALTHY_AFTER: u32 = 5;

/// Exponential backoff for the accept loop (TR-21): 2 s, 4 s, 8 s, … capped
/// at 60 s.
pub fn next_accept_backoff(consecutive_failures: u32) -> Duration {
    let shift = consecutive_failures.saturating_sub(1).min(5);
    Duration::from_secs(2u64.saturating_mul(1u64 << shift).min(60))
}

/// Probes a SAM TCP port without blocking the async runtime (TR-19).
async fn sam_port_open(port: u16) -> bool {
    tokio::time::timeout(
        SAM_PROBE_TIMEOUT,
        tokio::net::TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .is_ok_and(|r| r.is_ok())
}

/// Polls until the SAM port answers or the attempts run out (TR-19).
/// Returns `true` only when the port actually opened.
async fn wait_for_sam_port(port: u16, attempts: u32, delay: Duration) -> bool {
    for _ in 0..attempts {
        if sam_port_open(port).await {
            return true;
        }
        tokio::time::sleep(delay).await;
    }
    sam_port_open(port).await
}

/// Atomically writes the I2P destination private key with mode 0600
/// (TR-03): temp file + rename, so a crash can never leave a half-written
/// `dest.key`.
fn persist_dest_key(key_path: &Path, private_key: &str) -> Result<()> {
    if let Some(parent) = key_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = key_path.with_extension("tmp");
    {
        use std::io::Write;
        #[cfg(unix)]
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts.open(&tmp)?;
        f.write_all(private_key.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, key_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Loads the persistent I2P destination key, generating and persisting one
/// first when none exists (TR-03). Uses yosemite's `RouterApi`
/// `DEST GENERATE` so the key is a real SAM destination private key, not a
/// transient identity.
async fn load_or_generate_dest_key(key_path: &Path, sam_port: u16) -> Result<DestinationKind> {
    if key_path.exists() {
        let saved = std::fs::read_to_string(key_path)?;
        if !saved.trim().is_empty() {
            return Ok(DestinationKind::Persistent {
                private_key: saved.trim().to_string(),
            });
        }
    }
    let (_destination, private_key) = RouterApi::new(sam_port)
        .generate_destination()
        .await
        .map_err(|e| anyhow!("failed to generate persistent I2P destination: {e}"))?;
    persist_dest_key(key_path, &private_key)?;
    Ok(DestinationKind::Persistent { private_key })
}

/// Embedded I2P Garlic Overlay:
/// 1. Attaches to an existing local SAMv3 bridge (`127.0.0.1:7656`) if present.
/// 2. Otherwise boots an embedded pure-Rust `emissary-core` I2P router with NTCP2 + SSU2.
pub struct I2pOverlay {
    /// Outbound dials use their own transient SAM session (TR-02). The old
    /// code shared one `Mutex<Session>` between the accept loop (which held
    /// it across `accept().await`) and `ensure_connected`, starving all
    /// outbound dials. Splitting accept and dial into two sessions removes
    /// the shared lock entirely: the accept task owns its session, and dials
    /// only ever contend with other dials.
    dial_session: Mutex<Session<SamStreamStyle>>,
    local_destination: String,
    streams: Arc<RwLock<HashMap<NodeId, Arc<Mutex<yosemite::Stream>>>>>,
    inbound_tx: mpsc::Sender<InboundOverlayPacket>,
    /// `false` after 5 consecutive accept failures (TR-21).
    accept_healthy: AtomicBool,
}

impl I2pOverlay {
    pub async fn start(
        data_dir: &Path,
        inbound_tx: mpsc::Sender<InboundOverlayPacket>,
    ) -> Result<Arc<Self>> {
        let i2p_dir = data_dir.join("i2p");
        std::fs::create_dir_all(&i2p_dir)?;

        let sam_port = if sam_port_open(DEFAULT_SAM_PORT).await {
            DEFAULT_SAM_PORT
        } else {
            spawn_embedded_emissary_router(&i2p_dir, EMBEDDED_SAM_PORT).await?;
            // TR-19: verify the embedded router actually came up instead of
            // proceeding to Session::new regardless.
            if !wait_for_sam_port(EMBEDDED_SAM_PORT, 40, Duration::from_millis(250)).await {
                bail!(
                    "I2P router did not start: SAM port {EMBEDDED_SAM_PORT} still closed after polling"
                );
            }
            EMBEDDED_SAM_PORT
        };

        // Load persistent I2P Destination private key if present; generate & persist otherwise.
        let key_path = i2p_dir.join("dest.key");
        let dest_kind = load_or_generate_dest_key(&key_path, sam_port).await?;

        let opts = SessionOptions {
            samv3_tcp_port: sam_port,
            destination: dest_kind,
            publish: true,
            ..Default::default()
        };

        // TR-09: Session::new must not hang startup forever.
        let session =
            tokio::time::timeout(SESSION_NEW_TIMEOUT, Session::<SamStreamStyle>::new(opts))
                .await
                .map_err(|_| anyhow!("I2P session creation timed out"))??;
        let local_destination = session.destination().to_string();

        // Transient outbound-only session for dials (TR-02).
        let dial_opts = SessionOptions {
            samv3_tcp_port: sam_port,
            destination: DestinationKind::Transient,
            publish: false,
            ..Default::default()
        };
        let dial_session = tokio::time::timeout(
            SESSION_NEW_TIMEOUT,
            Session::<SamStreamStyle>::new(dial_opts),
        )
        .await
        .map_err(|_| anyhow!("I2P dial session creation timed out"))??;

        let overlay = Arc::new(Self {
            dial_session: Mutex::new(dial_session),
            local_destination,
            streams: Arc::new(RwLock::new(HashMap::new())),
            inbound_tx: inbound_tx.clone(),
            accept_healthy: AtomicBool::new(true),
        });

        // Inbound accept loop owns the (published) session outright — no
        // mutex is held across accept().await (TR-02).
        let accept_overlay = overlay.clone();
        tokio::spawn(async move {
            let mut session = session;
            let inbound_sem = Arc::new(Semaphore::new(MAX_INBOUND_CONCURRENT));
            let mut consecutive_failures: u32 = 0;
            loop {
                match session.accept().await {
                    Ok(mut stream) => {
                        consecutive_failures = 0;
                        let Ok(permit) = inbound_sem.clone().try_acquire_owned() else {
                            continue;
                        };
                        let tx = accept_overlay.inbound_tx.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            while let Ok(frame) = read_framed_bounded(&mut stream).await {
                                let _ = tx
                                    .send(InboundOverlayPacket {
                                        raw: frame,
                                        kind: LinkKind::I2pGarlic,
                                        peer_hint: None,
                                    })
                                    .await;
                            }
                        });
                    }
                    Err(e) => {
                        // TR-21: exponential backoff with a cap, logging,
                        // and a visible health flag after repeated failures —
                        // not a silent fixed 2 s retry forever.
                        consecutive_failures += 1;
                        tracing::warn!(
                            consecutive_failures,
                            error = ?e,
                            "I2P accept failed; backing off"
                        );
                        if consecutive_failures >= ACCEPT_UNHEALTHY_AFTER {
                            tracing::error!(
                                consecutive_failures,
                                "I2P accept loop unhealthy after repeated failures"
                            );
                            accept_overlay.accept_healthy.store(false, Ordering::SeqCst);
                        }
                        tokio::time::sleep(next_accept_backoff(consecutive_failures)).await;
                    }
                }
            }
        });

        Ok(overlay)
    }

    pub fn local_destination(&self) -> &str {
        &self.local_destination
    }

    /// Whether the inbound accept loop is healthy (TR-21).
    pub fn accept_loop_healthy(&self) -> bool {
        self.accept_healthy.load(Ordering::SeqCst)
    }

    pub async fn active_peer_count(&self) -> usize {
        self.streams.read().await.len()
    }

    pub async fn ensure_connected(&self, peer: NodeId, remote_dest: &str) -> Result<()> {
        // Fast path: a recorded stream is alive — its reader task removes it
        // from the map the moment it dies (TR-08).
        if self.streams.read().await.contains_key(&peer) {
            return Ok(());
        }
        // TR-02/TR-09: dials use the dedicated dial session and are bounded.
        let stream = {
            let mut sess = self.dial_session.lock().await;
            tokio::time::timeout(OVERLAY_TIMEOUT, sess.connect(remote_dest))
                .await
                .map_err(|_| anyhow!("I2P connect timed out"))?
                .map_err(|e| anyhow!("I2P connect failed: {e}"))?
        };
        // TR-17: atomic check-and-insert; the losing stream is dropped
        // (closed) instead of overwriting the winner.
        let Some(shared) = try_insert_stream(&self.streams, peer, stream).await else {
            return Ok(());
        };
        spawn_overlay_reader(
            self.streams.clone(),
            peer,
            shared,
            self.inbound_tx.clone(),
            LinkKind::I2pGarlic,
        );
        Ok(())
    }

    pub async fn send_envelope(&self, peer: NodeId, raw: &[u8]) -> Result<()> {
        let stream = self
            .streams
            .read()
            .await
            .get(&peer)
            .cloned()
            .ok_or_else(|| anyhow!("no active I2P stream for peer"))?;
        let mut guard = stream.lock().await;
        // TR-09: bounded send; a dead/timed-out stream is removed so the
        // next send re-dials instead of stalling again.
        if write_framed_timeout(&mut *guard, raw).await.is_err() {
            drop(guard);
            remove_stream_if(&self.streams, peer, &stream).await;
            bail!("I2P stream closed");
        }
        Ok(())
    }

    pub async fn broadcast_envelope(&self, raw: &[u8], exclude: Option<NodeId>) {
        let targets: Vec<(NodeId, Arc<Mutex<yosemite::Stream>>)> = self
            .streams
            .read()
            .await
            .iter()
            .filter(|(id, _)| Some(**id) != exclude)
            .map(|(id, s)| (*id, s.clone()))
            .collect();

        // TR-09: broadcast concurrently with a per-peer timeout instead of
        // sequentially stalling on one slow peer.
        let dead = broadcast_to_streams(targets, raw).await;
        for (id, stream) in dead {
            remove_stream_if(&self.streams, id, &stream).await;
        }
    }
}

/// Boots an embedded pure-Rust `emissary-core` I2P router with NTCP2 + SSU2 + loopback SAMv3.
async fn spawn_embedded_emissary_router(storage_dir: &Path, sam_tcp_port: u16) -> Result<()> {
    let storage =
        emissary_util::storage::Storage::new::<EmissaryRuntime>(Some(storage_dir.to_path_buf()))
            .await?;
    let bundle = storage.load().await;
    let routers = if bundle.routers.is_empty() {
        emissary_util::reseeder::Reseeder::reseed::<EmissaryRuntime>(None, false)
            .await?
            .into_iter()
            .map(|r| r.router_info)
            .collect()
    } else {
        bundle.routers
    };

    let config = EmissaryConfig {
        ntcp2: Some(Ntcp2Config {
            ipv4: true,
            ipv4_host: None,
            ipv6: false,
            ipv6_host: None,
            iv: bundle.ntcp2_iv,
            key: bundle.ntcp2_key,
            port: 0,
            publish: false,
            ml_kem: None,
            disable_pq: false,
        }),
        ssu2: Some(Ssu2Config {
            disable_pq: false,
            intro_key: bundle.ssu2_intro_key,
            ipv4: true,
            ipv4_host: None,
            ipv4_mtu: None,
            ipv6: false,
            ipv6_host: None,
            ipv6_mtu: None,
            port: 0,
            publish: false,
            static_key: bundle.ssu2_static_key,
            ml_kem: None,
        }),
        samv3_config: Some(SamConfig {
            tcp_port: sam_tcp_port,
            udp_port: sam_tcp_port + 1,
            host: IpAddr::V4(Ipv4Addr::LOCALHOST).to_string(),
        }),
        routers,
        profiles: bundle.profiles,
        router_info: bundle.router_info,
        signing_key: Some(bundle.signing_key),
        static_key: Some(bundle.static_key),
        ..Default::default()
    };

    let (mut router, _events, _local_router_info) =
        Router::<EmissaryRuntime>::new(config, None, Some(Arc::new(storage)))
            .await
            .map_err(|e| anyhow!("emissary router init failed: {e:?}"))?;

    tokio::spawn(async move {
        let _ = (&mut router).await;
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_backoff_grows_exponentially_and_caps() {
        assert_eq!(next_accept_backoff(1), Duration::from_secs(2));
        assert_eq!(next_accept_backoff(2), Duration::from_secs(4));
        assert_eq!(next_accept_backoff(3), Duration::from_secs(8));
        assert_eq!(next_accept_backoff(4), Duration::from_secs(16));
        assert_eq!(next_accept_backoff(5), Duration::from_secs(32));
        assert_eq!(next_accept_backoff(6), Duration::from_secs(60));
        assert_eq!(next_accept_backoff(100), Duration::from_secs(60));
    }

    #[test]
    fn dest_key_is_persisted_atomically_with_mode_0600() {
        let dir = std::env::temp_dir().join(format!(
            "aethermesh-i2p-destkey-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("dest.key");
        persist_dest_key(&path, "test-private-key-material").unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "test-private-key-material"
        );
        // No temp file left behind.
        assert!(!dir.join("dest.tmp").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "dest.key must be 0600");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn sam_port_probe_detects_open_and_closed_ports() {
        // Open port: a loopback listener answers.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(sam_port_open(port).await);
        drop(listener);
        // Closed port: nothing listening.
        assert!(!sam_port_open(port).await);
        // wait_for_sam_port bails out fast on a closed port.
        let start = std::time::Instant::now();
        assert!(!wait_for_sam_port(port, 2, Duration::from_millis(10)).await);
        assert!(start.elapsed() < Duration::from_secs(5));
    }
}
