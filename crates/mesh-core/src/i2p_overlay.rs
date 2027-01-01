use crate::overlay::InboundOverlayPacket;
use crate::wire::{read_framed, write_framed, LinkKind, NodeId};
use anyhow::{anyhow, bail, Result};
use emissary_core::router::Router;
use emissary_core::{Config as EmissaryConfig, Ntcp2Config, SamConfig, Ssu2Config};
use emissary_util::runtime::tokio::Runtime as EmissaryRuntime;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::WriteHalf;
use tokio::sync::{mpsc, Mutex, RwLock};
use yosemite::{style::Stream as SamStreamStyle, DestinationKind, Session, SessionOptions};

const DEFAULT_SAM_PORT: u16 = 7656;
const EMBEDDED_SAM_PORT: u16 = 17656;
const I2P_SEND_TIMEOUT: Duration = Duration::from_secs(10);

type SharedI2pWriter = Arc<Mutex<WriteHalf<yosemite::Stream>>>;
type I2pStreamMap = Arc<RwLock<HashMap<NodeId, SharedI2pWriter>>>;

/// Embedded I2P Garlic Overlay:
/// 1. Attaches to an existing local SAMv3 bridge (`127.0.0.1:7656`) if present.
/// 2. Otherwise boots an embedded pure-Rust `emissary-core` I2P router with NTCP2 + SSU2.
pub struct I2pOverlay {
    session: Mutex<Session<SamStreamStyle>>,
    local_destination: String,
    streams: I2pStreamMap,
    inbound_tx: mpsc::Sender<InboundOverlayPacket>,
}

impl I2pOverlay {
    pub async fn start(
        data_dir: &Path,
        inbound_tx: mpsc::Sender<InboundOverlayPacket>,
    ) -> Result<Arc<Self>> {
        let i2p_dir = data_dir.join("i2p");
        std::fs::create_dir_all(&i2p_dir)?;

        let sam_port = if TcpStream::connect(("127.0.0.1", DEFAULT_SAM_PORT)).is_ok() {
            DEFAULT_SAM_PORT
        } else {
            spawn_embedded_emissary_router(&i2p_dir, EMBEDDED_SAM_PORT).await?;
            for _ in 0..40 {
                if TcpStream::connect(("127.0.0.1", EMBEDDED_SAM_PORT)).is_ok() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
            EMBEDDED_SAM_PORT
        };

        // Load persistent I2P Destination private key if present; generate & persist otherwise.
        let key_path = i2p_dir.join("dest.key");
        let dest_kind = if key_path.exists() {
            let saved = std::fs::read_to_string(&key_path)?;
            DestinationKind::Persistent {
                private_key: saved.trim().to_string(),
            }
        } else {
            DestinationKind::Transient
        };

        let opts = SessionOptions {
            samv3_tcp_port: sam_port,
            destination: dest_kind,
            publish: true,
            ..Default::default()
        };

        let session = Session::<SamStreamStyle>::new(opts).await?;
        let local_destination = session.destination().to_string();

        let overlay = Arc::new(Self {
            session: Mutex::new(session),
            local_destination,
            streams: Arc::new(RwLock::new(HashMap::new())),
            inbound_tx: inbound_tx.clone(),
        });

        let accept_ref = overlay.clone();
        tokio::spawn(async move {
            loop {
                let incoming = {
                    let mut sess = accept_ref.session.lock().await;
                    sess.accept().await
                };
                match incoming {
                    Ok(mut stream) => {
                        let tx = accept_ref.inbound_tx.clone();
                        tokio::spawn(async move {
                            while let Ok(frame) = read_framed(&mut stream).await {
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
                    Err(_) => {
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    }
                }
            }
        });

        Ok(overlay)
    }

    pub fn local_destination(&self) -> &str {
        &self.local_destination
    }

    pub async fn active_peer_count(&self) -> usize {
        self.streams.read().await.len()
    }

    pub async fn ensure_connected(&self, peer: NodeId, remote_dest: &str) -> Result<()> {
        if self.streams.read().await.contains_key(&peer) {
            return Ok(());
        }
        let stream = {
            let mut sess = self.session.lock().await;
            sess.connect(remote_dest).await?
        };
        let (mut reader, writer) = tokio::io::split(stream);
        let writer = Arc::new(Mutex::new(writer));
        self.streams.write().await.insert(peer, writer.clone());

        let tx = self.inbound_tx.clone();
        let streams_ref = self.streams.clone();
        let writer_ref = writer;
        tokio::spawn(async move {
            while let Ok(raw) = read_framed(&mut reader).await {
                if tx
                    .send(InboundOverlayPacket {
                        raw,
                        kind: LinkKind::I2pGarlic,
                        peer_hint: Some(peer),
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
            let mut map = streams_ref.write().await;
            if map
                .get(&peer)
                .is_some_and(|cur| Arc::ptr_eq(cur, &writer_ref))
            {
                map.remove(&peer);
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
            .ok_or_else(|| anyhow!("no active I2P stream for peer"))?;
        let res = {
            let mut guard = writer.lock().await;
            tokio::time::timeout(I2P_SEND_TIMEOUT, write_framed(&mut *guard, raw)).await
        };
        if !matches!(res, Ok(Ok(()))) {
            let mut map = self.streams.write().await;
            if map.get(&peer).is_some_and(|cur| Arc::ptr_eq(cur, &writer)) {
                map.remove(&peer);
            }
            bail!("I2P stream write failed or timed out");
        }
        Ok(())
    }

    pub async fn broadcast_envelope(&self, raw: &[u8], exclude: Option<NodeId>) {
        let targets: Vec<(NodeId, SharedI2pWriter)> = self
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
                    tokio::time::timeout(I2P_SEND_TIMEOUT, write_framed(&mut *guard, raw)).await
                };
                (id, writer, !matches!(res, Ok(Ok(()))))
            }))
            .await;

        let dead: Vec<(NodeId, SharedI2pWriter)> = results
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
