use crate::overlay::InboundOverlayPacket;
use crate::wire::{read_framed, write_framed, LinkKind, NodeId, OVERLAY_VIRTUAL_PORT};
use anyhow::{anyhow, bail, Result};
use arti_client::config::TorClientConfigBuilder;
use arti_client::{DataStream, TorClient};
use futures::StreamExt;
use safelog::DisplayRedacted;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex, RwLock};
use tor_hsservice::config::OnionServiceConfigBuilder;
use tor_hsservice::{handle_rend_requests, RunningOnionService};

/// Embedded pure-Rust Tor v3 Onion Service & client powered by Arti (`arti-client` + `tor-hsservice`).
pub struct TorOverlay {
    client: Arc<TorClient<tor_rtcompat::PreferredRuntime>>,
    _service: Arc<RunningOnionService>,
    onion_address: String,
    streams: RwLock<HashMap<NodeId, Arc<Mutex<DataStream>>>>,
    inbound_tx: mpsc::Sender<InboundOverlayPacket>,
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

        let mut cfg_builder = TorClientConfigBuilder::default();
        cfg_builder
            .storage()
            .state_dir(arti_state.into())
            .cache_dir(arti_cache.into());
        let config = cfg_builder.build()?;

        // Create unbootstrapped first so the GUI receives live bootstrap progress percentages.
        let client = TorClient::builder().config(config).create_unbootstrapped()?;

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

        client.bootstrap().await?;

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
            streams: RwLock::new(HashMap::new()),
            inbound_tx: inbound_tx.clone(),
        });

        // Accept incoming rendezvous streams from remote peers.
        tokio::spawn(async move {
            let stream_requests = handle_rend_requests(rend_requests);
            tokio::pin!(stream_requests);

            while let Some(req) = stream_requests.next().await {
                let tx = inbound_tx.clone();
                tokio::spawn(async move {
                    if let Ok(mut data_stream) = req
                        .accept(tor_cell::relaycell::msg::Connected::new_empty())
                        .await
                    {
                        while let Ok(frame) = read_framed(&mut data_stream).await {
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
        });

        Ok(overlay)
    }

    pub fn onion_address(&self) -> &str {
        &self.onion_address
    }

    pub async fn active_peer_count(&self) -> usize {
        self.streams.read().await.len()
    }

    /// Dials a peer's v3 `.onion` address over an isolated Tor circuit.
    pub async fn ensure_connected(&self, peer: NodeId, onion_host: &str) -> Result<()> {
        if self.streams.read().await.contains_key(&peer) {
            return Ok(());
        }
        let target = (onion_host, OVERLAY_VIRTUAL_PORT);
        let stream = self.client.connect(target).await?;
        let shared = Arc::new(Mutex::new(stream));
        self.streams.write().await.insert(peer, shared.clone());

        let tx = self.inbound_tx.clone();
        let peer_id = peer;
        tokio::spawn(async move {
            loop {
                let frame = {
                    let mut guard = shared.lock().await;
                    read_framed(&mut *guard).await
                };
                match frame {
                    Ok(raw) => {
                        let _ = tx
                            .send(InboundOverlayPacket {
                                raw,
                                kind: LinkKind::TorOnion,
                                peer_hint: Some(peer_id),
                            })
                            .await;
                    }
                    Err(_) => break,
                }
            }
        });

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
        if write_framed(&mut *guard, raw).await.is_err() {
            drop(guard);
            self.streams.write().await.remove(&peer);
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

        let mut dead = Vec::new();
        for (id, stream) in targets {
            let mut guard = stream.lock().await;
            if write_framed(&mut *guard, raw).await.is_err() {
                dead.push(id);
            }
        }
        if !dead.is_empty() {
            let mut map = self.streams.write().await;
            for id in dead {
                map.remove(&id);
            }
        }
    }
}
