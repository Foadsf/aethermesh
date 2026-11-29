use crate::wire::{LinkKind, NodeId, MAX_STREAM_FRAME_BYTES, QUIC_PORT};
use anyhow::{anyhow, bail, Result};
use quinn::{ClientConfig, Endpoint, ServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, RwLock};

/// Upper bound for opening a stream and flushing one frame to a peer. A peer that vanished
/// without closing its connection must never be able to stall sends to the other peers.
const SEND_TIMEOUT: Duration = Duration::from_secs(3);
/// Keep-alive pings keep healthy links open between 5 s beacons...
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(5);
/// ...while a silent peer (crash, restart, walked away) is detected and its link closed quickly,
/// instead of lingering for quinn's 30 s default and blocking reconnects.
const MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(15);

pub struct InboundQuicPacket {
    pub raw: Vec<u8>,
    pub kind: LinkKind,
    pub remote_addr: SocketAddr,
}

struct PeerConn {
    conn: quinn::Connection,
    kind: LinkKind,
    addr: SocketAddr,
}

pub struct QuicPlane {
    endpoint: Endpoint,
    client_cfg: ClientConfig,
    conns: RwLock<HashMap<NodeId, PeerConn>>,
}

impl QuicPlane {
    /// Binds a dual-stack IPv4+IPv6 UDP socket so router IPv4/IPv6 peers and Wi-Fi Aware IPv6
    /// links share a single QUIC endpoint.
    pub fn bind_dual_stack(
        port: u16,
        inbound_tx: mpsc::Sender<InboundQuicPacket>,
    ) -> Result<Arc<Self>> {
        let server_cfg = build_server_config()?;
        let client_cfg = build_client_config()?;

        let std_udp: std::net::UdpSocket = (|| -> Result<std::net::UdpSocket> {
            let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
            s.set_only_v6(false)?;
            s.set_reuse_address(true)?;
            s.bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0).into())?;
            Ok(s.into())
        })()
        .or_else(|_| std::net::UdpSocket::bind(format!("0.0.0.0:{port}")))?;

        let runtime =
            quinn::default_runtime().ok_or_else(|| anyhow!("no async runtime for quinn"))?;
        let endpoint = Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server_cfg),
            std_udp,
            runtime,
        )?;

        let plane = Arc::new(Self {
            endpoint,
            client_cfg,
            conns: RwLock::new(HashMap::new()),
        });

        let accept_plane = plane.clone();
        tokio::spawn(async move {
            while let Some(incoming) = accept_plane.endpoint.accept().await {
                let tx = inbound_tx.clone();
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
                        let remote_addr = conn.remote_address();
                        let kind = classify_link_kind(&remote_addr);
                        while let Ok((_send, mut recv)) = conn.accept_bi().await {
                            if let Ok(buf) = recv.read_to_end(MAX_STREAM_FRAME_BYTES).await {
                                let _ = tx
                                    .send(InboundQuicPacket {
                                        raw: buf,
                                        kind,
                                        remote_addr,
                                    })
                                    .await;
                            }
                        }
                    }
                });
            }
        });

        Ok(plane)
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.endpoint.local_addr()?)
    }

    /// Connects to a peer discovered via mDNS, UDP multicast/broadcast, PEX, P2P Wi-Fi, or manual IP.
    /// Avoids duplicate connections if a healthy link of equal or higher priority already exists.
    pub async fn ensure_connected(
        &self,
        peer: NodeId,
        addrs: &[SocketAddr],
        kind: LinkKind,
    ) -> Result<()> {
        if self.has_healthy_link(peer, kind).await {
            return Ok(());
        }
        for &addr in addrs {
            if let Ok(connecting) =
                self.endpoint
                    .connect_with(self.client_cfg.clone(), addr, "aethermesh.local")
            {
                if let Ok(Ok(conn)) =
                    tokio::time::timeout(std::time::Duration::from_secs(3), connecting).await
                {
                    self.conns
                        .write()
                        .await
                        .insert(peer, PeerConn { conn, kind, addr });
                    return Ok(());
                }
            }
        }
        bail!("could not establish QUIC connection to peer")
    }

    pub async fn connect_peer(
        &self,
        peer: NodeId,
        host_ip: &str,
        port: u16,
        kind: LinkKind,
    ) -> Result<()> {
        let resolved_port = if port == 0 { QUIC_PORT } else { port };
        let ip: IpAddr = host_ip.parse()?;
        let addr = SocketAddr::new(ip, resolved_port);
        self.ensure_connected(peer, &[addr], kind).await
    }

    /// True if a live link to `peer` of at least `min_kind` priority already exists.
    pub async fn has_healthy_link(&self, peer: NodeId, min_kind: LinkKind) -> bool {
        self.conns
            .read()
            .await
            .get(&peer)
            .is_some_and(|p| p.conn.close_reason().is_none() && p.kind >= min_kind)
    }

    /// Closes and forgets the link to a peer that expired or restarted under a new identity.
    pub async fn forget_peer(&self, peer: NodeId) {
        if let Some(p) = self.conns.write().await.remove(&peer) {
            p.conn.close(0u32.into(), b"peer expired");
        }
    }

    pub async fn send_envelope(&self, peer: NodeId, raw: &[u8]) -> Result<()> {
        let conn = self
            .conns
            .read()
            .await
            .get(&peer)
            .filter(|p| p.conn.close_reason().is_none())
            .map(|p| p.conn.clone())
            .ok_or_else(|| anyhow!("no active QUIC link for peer"))?;

        write_frame_bounded(&conn, raw).await
    }

    /// Broadcasts a relayed or room envelope to all live LAN + P2P QUIC peers concurrently.
    /// Each send is time-bounded; links that fail or time out are closed and dropped.
    pub async fn broadcast_envelope(&self, raw: &[u8], exclude: Option<NodeId>) {
        let targets: Vec<(NodeId, quinn::Connection)> = self
            .conns
            .read()
            .await
            .iter()
            .filter(|(id, p)| Some(**id) != exclude && p.conn.close_reason().is_none())
            .map(|(id, p)| (*id, p.conn.clone()))
            .collect();

        let results =
            futures::future::join_all(targets.into_iter().map(|(id, conn)| async move {
                (id, write_frame_bounded(&conn, raw).await.is_err())
            }))
            .await;

        let dead: Vec<NodeId> = results
            .into_iter()
            .filter_map(|(id, failed)| failed.then_some(id))
            .collect();
        if !dead.is_empty() {
            let mut guard = self.conns.write().await;
            for id in dead {
                if let Some(p) = guard.remove(&id) {
                    p.conn.close(0u32.into(), b"send failed");
                }
            }
        }
    }

    pub async fn connected_lan_peers(&self) -> Vec<(NodeId, SocketAddr)> {
        self.conns
            .read()
            .await
            .iter()
            .filter(|(_, p)| p.kind == LinkKind::LanWifi && p.conn.close_reason().is_none())
            .map(|(id, p)| (*id, p.addr))
            .collect()
    }
}

async fn write_frame(conn: &quinn::Connection, raw: &[u8]) -> Result<()> {
    let (mut send, _recv) = conn.open_bi().await?;
    send.write_all(raw).await?;
    send.finish()?;
    Ok(())
}

async fn write_frame_bounded(conn: &quinn::Connection, raw: &[u8]) -> Result<()> {
    tokio::time::timeout(SEND_TIMEOUT, write_frame(conn, raw))
        .await
        .map_err(|_| anyhow!("QUIC send timed out"))?
}

fn link_transport_config() -> Result<Arc<quinn::TransportConfig>> {
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(KEEP_ALIVE_INTERVAL));
    transport.max_idle_timeout(Some(MAX_IDLE_TIMEOUT.try_into()?));
    Ok(Arc::new(transport))
}

fn build_server_config() -> Result<ServerConfig> {
    let cert = rcgen::generate_simple_self_signed(vec!["aethermesh.local".into()])?;
    let cert_der = CertificateDer::from(cert.cert);
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));

    let mut server_crypto = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)?;
    server_crypto.alpn_protocols = vec![b"aethermesh/1".to_vec()];

    let mut cfg = ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(server_crypto)?,
    ));
    cfg.transport_config(link_transport_config()?);
    Ok(cfg)
}

fn build_client_config() -> Result<ClientConfig> {
    // Peer authentication happens inside Layer 1 (Ed25519 + Noise XX);
    // TLS here secures the link layer without requiring an internet CA.
    let mut client_crypto = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(P2pSelfSignedVerifier))
        .with_no_client_auth();
    client_crypto.alpn_protocols = vec![b"aethermesh/1".to_vec()];
    let mut cfg = ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(
        client_crypto,
    )?));
    cfg.transport_config(link_transport_config()?);
    Ok(cfg)
}

/// Distinguishes P2P Wi-Fi Direct / SoftAP subnets (192.168.49.x / 192.168.137.x) and IPv6
/// link-local Wi-Fi Aware paths from normal infrastructure router LANs.
pub fn classify_link_kind(addr: &SocketAddr) -> LinkKind {
    match addr.ip() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if o[0] == 192 && o[1] == 168 && (o[2] == 49 || o[2] == 137) {
                LinkKind::P2pWifi
            } else {
                LinkKind::LanWifi
            }
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return classify_link_kind(&SocketAddr::new(IpAddr::V4(v4), addr.port()));
            }
            if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                LinkKind::P2pWifi
            } else {
                LinkKind::LanWifi
            }
        }
    }
}

#[derive(Debug)]
struct P2pSelfSignedVerifier;

impl rustls::client::danger::ServerCertVerifier for P2pSelfSignedVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _msg: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _msg: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA256,
        ]
    }
}
