use crate::overlay::InboundOverlayPacket;
use crate::wire::{read_framed, write_framed, LinkKind, NodeId, OVERLAY_VIRTUAL_PORT};
use anyhow::{anyhow, bail, Result};
use arti_client::config::TorClientConfigBuilder;
use arti_client::{DataWriter, TorClient};
use futures::StreamExt;
use safelog::DisplayRedacted;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Mutex, RwLock};
use tor_hsservice::config::OnionServiceConfigBuilder;
use tor_hsservice::{handle_rend_requests, RunningOnionService};

const TOR_DIAL_TIMEOUT: Duration = Duration::from_secs(20);
const TOR_DIAL_COOLDOWN: Duration = Duration::from_secs(60);
const TOR_DIAL_COOLDOWN_MAX: Duration = Duration::from_secs(600);
const TOR_SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// Pause after the n-th failed dial in a row: 1, 2, 4, 8, then 10 minutes.
fn dial_cooldown(failures: u32) -> Duration {
    (TOR_DIAL_COOLDOWN * (1 << failures.saturating_sub(1).min(4))).min(TOR_DIAL_COOLDOWN_MAX)
}

/// Embedded pure-Rust Tor v3 Onion Service & client powered by Arti (`arti-client` + `tor-hsservice`).
pub struct TorOverlay {
    client: Arc<TorClient<tor_rtcompat::PreferredRuntime>>,
    _service: Arc<RunningOnionService>,
    onion_address: String,
    streams: Arc<RwLock<HashMap<NodeId, Arc<Mutex<DataWriter>>>>>,
    /// Per peer: no dial before this moment, and how many failed in a row.
    dial_cooldowns: Mutex<HashMap<NodeId, (Instant, u32)>>,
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
            streams: Arc::new(RwLock::new(HashMap::new())),
            dial_cooldowns: Mutex::new(HashMap::new()),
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
    /// Deduplicates concurrent dials and applies a cooldown after failed attempts so unreachable
    /// onion addresses never storm Tor circuits on every 5-second beacon.
    pub async fn ensure_connected(&self, peer: NodeId, onion_host: &str) -> Result<()> {
        if self.streams.read().await.contains_key(&peer) {
            return Ok(());
        }
        {
            let mut cds = self.dial_cooldowns.lock().await;
            let now = Instant::now();
            let (until, failures) = cds.get(&peer).copied().unwrap_or((now, 0));
            if now < until {
                return Ok(());
            }
            // Counted as failed until it succeeds, which removes the entry.
            let failures = failures.saturating_add(1);
            cds.insert(peer, (now + dial_cooldown(failures), failures));
        }
        let target = (onion_host, OVERLAY_VIRTUAL_PORT);
        let stream = match tokio::time::timeout(TOR_DIAL_TIMEOUT, self.client.connect(target)).await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => bail!("Tor dial to {onion_host} timed out"),
        };
        self.dial_cooldowns.lock().await.remove(&peer);
        // Split into independent read/write halves so the inbound reader task never holds the
        // writer mutex (holding one Mutex across `read_framed().await` deadlocks all outbound sends).
        let (mut reader, writer) = stream.split();
        let writer = Arc::new(Mutex::new(writer));
        self.streams.write().await.insert(peer, writer.clone());

        let tx = self.inbound_tx.clone();
        let streams_ref = self.streams.clone();
        let writer_ref = writer;
        let peer_id = peer;
        tokio::spawn(async move {
            while let Ok(raw) = read_framed(&mut reader).await {
                if tx
                    .send(InboundOverlayPacket {
                        raw,
                        kind: LinkKind::TorOnion,
                        peer_hint: Some(peer_id),
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
            let mut map = streams_ref.write().await;
            if map
                .get(&peer_id)
                .is_some_and(|cur| Arc::ptr_eq(cur, &writer_ref))
            {
                map.remove(&peer_id);
            }
        });

        Ok(())
    }

    pub async fn send_envelope(&self, peer: NodeId, raw: &[u8]) -> Result<()> {
        let writer = self
            .streams
            .read()
            .await
            .get(&peer)
            .cloned()
            .ok_or_else(|| anyhow!("no active Tor stream for peer"))?;
        let res = {
            let mut guard = writer.lock().await;
            tokio::time::timeout(TOR_SEND_TIMEOUT, write_framed(&mut *guard, raw)).await
        };
        if !matches!(res, Ok(Ok(()))) {
            let mut map = self.streams.write().await;
            if map.get(&peer).is_some_and(|cur| Arc::ptr_eq(cur, &writer)) {
                map.remove(&peer);
            }
            bail!("Tor stream write failed or timed out");
        }
        Ok(())
    }

    pub async fn broadcast_envelope(&self, raw: &[u8], exclude: Option<NodeId>) {
        let targets: Vec<(NodeId, Arc<Mutex<DataWriter>>)> = self
            .streams
            .read()
            .await
            .iter()
            .filter(|(id, _)| Some(**id) != exclude)
            .map(|(id, s)| (*id, s.clone()))
            .collect();

        let results =
            futures::future::join_all(targets.into_iter().map(|(id, writer)| async move {
                let res = {
                    let mut guard = writer.lock().await;
                    tokio::time::timeout(TOR_SEND_TIMEOUT, write_framed(&mut *guard, raw)).await
                };
                (id, writer, !matches!(res, Ok(Ok(()))))
            }))
            .await;

        let dead: Vec<(NodeId, Arc<Mutex<DataWriter>>)> = results
            .into_iter()
            .filter_map(|(id, w, failed)| failed.then_some((id, w)))
            .collect();
        if !dead.is_empty() {
            let mut map = self.streams.write().await;
            for (id, writer) in dead {
                if map.get(&id).is_some_and(|cur| Arc::ptr_eq(cur, &writer)) {
                    map.remove(&id);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dial_cooldown_grows_and_is_capped() {
        let minutes: Vec<u64> = (1..=7).map(|n| dial_cooldown(n).as_secs() / 60).collect();
        assert_eq!(minutes, [1, 2, 4, 8, 10, 10, 10]);
    }
}
