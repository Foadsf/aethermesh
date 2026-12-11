use crate::overlay::{
    broadcast_to_streams, read_framed_bounded, remove_stream_if, spawn_overlay_reader,
    try_insert_stream, write_framed_timeout, InboundOverlayPacket, MAX_INBOUND_CONCURRENT,
    OVERLAY_TIMEOUT,
};
use crate::wire::{LinkKind, NodeId, OVERLAY_VIRTUAL_PORT};
use anyhow::{anyhow, bail, Result};
use arti_client::config::TorClientConfigBuilder;
use arti_client::{DataStream, TorClient};
use futures::StreamExt;
use safelog::DisplayRedacted;
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Mutex, RwLock, Semaphore};
use tor_hsservice::config::OnionServiceConfigBuilder;
use tor_hsservice::{handle_rend_requests, RunningOnionService};

/// Embedded pure-Rust Tor v3 Onion Service & client powered by Arti (`arti-client` + `tor-hsservice`).
pub struct TorOverlay {
    client: Arc<TorClient<tor_rtcompat::PreferredRuntime>>,
    _service: Arc<RunningOnionService>,
    onion_address: String,
    streams: Arc<RwLock<HashMap<NodeId, Arc<Mutex<DataStream>>>>>,
    inbound_tx: mpsc::Sender<InboundOverlayPacket>,
    /// Set to `false` when the rendezvous accept loop ends (TR-20): the onion
    /// service then silently stops accepting inbound connections.
    accept_alive: AtomicBool,
}

impl TorOverlay {
    pub async fn start(
        data_dir: &Path,
        inbound_tx: mpsc::Sender<InboundOverlayPacket>,
        progress_tx: mpsc::Sender<(u8, String)>,
    ) -> Result<Arc<Self>> {
        let arti_state = data_dir.join("arti").join("state");
        let arti_cache = data_dir.join("arti").join("cache");
        std::fs::create_dir_all(&arti_state)?;
        std::fs::create_dir_all(&arti_cache)?;

        let config = TorClientConfigBuilder::from_directories(&arti_state, &arti_cache).build()?;

        // Create unbootstrapped first so the GUI receives live bootstrap progress percentages.
        let client = TorClient::builder()
            .config(config)
            .create_unbootstrapped()?;

        let mut boot_events = client.bootstrap_events();
        let prog = progress_tx.clone();
        tokio::spawn(async move {
            while let Some(st) = boot_events.next().await {
                let pct = (st.as_frac() * 100.0).clamp(0.0, 100.0) as u8;
                let _ = prog.send((pct, st.to_string())).await;
                if st.ready_for_traffic() {
                    break;
                }
            }
        });

        // TR-09: bootstrap must not hang startup forever on a stalled Tor network.
        tokio::time::timeout(Duration::from_secs(120), client.bootstrap())
            .await
            .map_err(|_| anyhow!("Tor bootstrap timed out after 120s"))??;

        // Launch persistent v3 Onion Service (Arti persists its Ed25519 HsId under arti/state).
        let svc_cfg = OnionServiceConfigBuilder::default()
            .nickname("aethermesh-node".parse()?)
            .build()?;

        let (service, rend_requests) = client
            .launch_onion_service(svc_cfg)?
            .ok_or_else(|| anyhow!("onion service disabled in config"))?;

        let onion_address = service
            .onion_address()
            .ok_or_else(|| anyhow!("failed to resolve v3 onion hostname"))?
            .display_unredacted()
            .to_string();

        let overlay = Arc::new(Self {
            client,
            _service: service,
            onion_address,
            streams: Arc::new(RwLock::new(HashMap::new())),
            inbound_tx: inbound_tx.clone(),
            accept_alive: AtomicBool::new(true),
        });

        // Accept incoming rendezvous streams from remote peers.
        let accept_overlay = overlay.clone();
        tokio::spawn(async move {
            let stream_requests = handle_rend_requests(rend_requests);
            tokio::pin!(stream_requests);
            let inbound_sem = Arc::new(Semaphore::new(MAX_INBOUND_CONCURRENT));

            while let Some(req) = stream_requests.next().await {
                // TR-10: cap concurrent inbound streams; at the cap the
                // rendezvous request is dropped instead of spawning unbounded
                // tasks.
                let Ok(permit) = inbound_sem.clone().try_acquire_owned() else {
                    continue;
                };
                let tx = accept_overlay.inbound_tx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Ok(mut data_stream) = req
                        .accept(tor_cell::relaycell::msg::Connected::new_empty())
                        .await
                    {
                        while let Ok(frame) = read_framed_bounded(&mut data_stream).await {
                            let _ = tx
                                .send(InboundOverlayPacket {
                                    raw: frame,
                                    kind: LinkKind::TorOnion,
                                    peer_hint: None,
                                })
                                .await;
                        }
                    }
                });
            }

            // TR-20: the accept loop used to end silently, leaving the node
            // advertising an onion address it no longer accepts on. Log loudly
            // and surface it via `inbound_accept_alive()` so the runtime can
            // restart the overlay.
            tracing::error!(
                "Tor rendezvous request stream ended; inbound Tor connections will no longer be accepted"
            );
            accept_overlay.accept_alive.store(false, Ordering::SeqCst);
        });

        Ok(overlay)
    }

    pub fn onion_address(&self) -> &str {
        &self.onion_address
    }

    /// Whether the inbound rendezvous accept loop is still running (TR-20).
    pub fn inbound_accept_alive(&self) -> bool {
        self.accept_alive.load(Ordering::SeqCst)
    }

    pub async fn active_peer_count(&self) -> usize {
        self.streams.read().await.len()
    }

    /// Dials a peer's v3 `.onion` address over an isolated Tor circuit.
    pub async fn ensure_connected(&self, peer: NodeId, onion_host: &str) -> Result<()> {
        // Fast path: a recorded stream is alive — its reader task removes it
        // from the map the moment it dies (TR-08), so presence here means
        // the link is still usable.
        if self.streams.read().await.contains_key(&peer) {
            return Ok(());
        }
        let target = (onion_host, OVERLAY_VIRTUAL_PORT);
        // TR-09: a stalled circuit build must not hang the caller forever.
        let stream = tokio::time::timeout(OVERLAY_TIMEOUT, self.client.connect(target))
            .await
            .map_err(|_| anyhow!("Tor connect timed out"))??;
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
            LinkKind::TorOnion,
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
            .ok_or_else(|| anyhow!("no active Tor stream for peer"))?;
        let mut guard = stream.lock().await;
        // TR-09: bounded send; a dead/timed-out stream is removed so the
        // next send re-dials instead of stalling again.
        if write_framed_timeout(&mut *guard, raw).await.is_err() {
            drop(guard);
            remove_stream_if(&self.streams, peer, &stream).await;
            bail!("Tor stream closed");
        }
        Ok(())
    }

    pub async fn broadcast_envelope(&self, raw: &[u8], exclude: Option<NodeId>) {
        let targets: Vec<(NodeId, Arc<Mutex<DataStream>>)> = self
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
