use crate::crypto::NodeIdentity;
use crate::overlay::MAX_INBOUND_CONCURRENT;
use crate::wire::{LinkKind, NodeId, MAX_STREAM_FRAME_BYTES, QUIC_PORT};
use anyhow::{anyhow, bail, Result};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use quinn::{ClientConfig, Endpoint, ServerConfig};
use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, RwLock, Semaphore};

/// Upper bound for opening a stream and flushing one frame to a peer. A peer that vanished
/// without closing its connection must never be able to stall sends to the other peers.
const SEND_TIMEOUT: Duration = Duration::from_secs(3);
/// Keep-alive pings keep healthy links open between 5 s beacons...
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(5);
/// ...while a silent peer (crash, restart, walked away) is detected and its link closed quickly,
/// instead of lingering for quinn's 30 s default and blocking reconnects.
const MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
/// Idle timeout for one inbound QUIC stream read (TR-10).
const INBOUND_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Server name every aethermesh QUIC endpoint presents and dials.
const SERVER_NAME: &str = "aethermesh.local";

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
    conns: RwLock<HashMap<NodeId, PeerConn>>,
}

impl QuicPlane {
    /// Binds a dual-stack IPv4+IPv6 UDP socket so router IPv4/IPv6 peers and Wi-Fi Aware IPv6
    /// links share a single QUIC endpoint.
    ///
    /// Authenticated variant (TR-01): binds the server certificate to `identity`
    /// (the node's Ed25519 identity) and persists the certificate at
    /// `cert_path` when given, so the same certificate — and therefore the
    /// same TLS identity — survives restarts. Clients dialling this node pin
    /// the dialled `NodeId` (see `PinnedCertVerifier`).
    pub fn bind_dual_stack_with_identity(
        port: u16,
        inbound_tx: mpsc::Sender<InboundQuicPacket>,
        identity: Arc<NodeIdentity>,
        cert_path: Option<PathBuf>,
    ) -> Result<Arc<Self>> {
        let server_cfg = build_server_config_for_identity(&identity, cert_path.as_deref())?;
        Self::bind_inner(port, inbound_tx, server_cfg)
    }

    /// Legacy binding without an identity: the server certificate is bound
    /// to a fresh ephemeral identity, so peers dialling the node's real
    /// `NodeId` cannot authenticate this endpoint. The client side still
    /// pins the dialled `NodeId`, so this endpoint only completes handshakes
    /// with peers that dial it by the ephemeral id. Prefer
    /// `bind_dual_stack_with_identity` (TR-01); this constructor is kept so
    /// existing callers keep compiling while they migrate.
    pub fn bind_dual_stack(
        port: u16,
        inbound_tx: mpsc::Sender<InboundQuicPacket>,
    ) -> Result<Arc<Self>> {
        let identity = Arc::new(NodeIdentity::generate()?);
        Self::bind_dual_stack_with_identity(port, inbound_tx, identity, None)
    }

    fn bind_inner(
        port: u16,
        inbound_tx: mpsc::Sender<InboundQuicPacket>,
        server_cfg: ServerConfig,
    ) -> Result<Arc<Self>> {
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
            conns: RwLock::new(HashMap::new()),
        });

        let accept_plane = plane.clone();
        let inbound_sem = Arc::new(Semaphore::new(MAX_INBOUND_CONCURRENT));
        tokio::spawn(async move {
            while let Some(incoming) = accept_plane.endpoint.accept().await {
                // TR-10: cap concurrent inbound connections; at the cap the
                // handshake is dropped (the peer retries) instead of spawning
                // an unbounded number of tasks.
                let Ok(permit) = inbound_sem.clone().try_acquire_owned() else {
                    continue;
                };
                let tx = inbound_tx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Ok(conn) = incoming.await {
                        let remote_addr = conn.remote_address();
                        let kind = classify_link_kind(&remote_addr);
                        while let Ok((_send, mut recv)) = conn.accept_bi().await {
                            // TR-10: an idle stream must not hold a task forever.
                            match tokio::time::timeout(
                                INBOUND_READ_TIMEOUT,
                                recv.read_to_end(MAX_STREAM_FRAME_BYTES),
                            )
                            .await
                            {
                                Ok(Ok(buf)) => {
                                    let _ = tx
                                        .send(InboundQuicPacket {
                                            raw: buf,
                                            kind,
                                            remote_addr,
                                        })
                                        .await;
                                }
                                _ => break,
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
            // TR-01: the client config is built per peer so the TLS verifier
            // pins the presented certificate to the NodeId we dialled.
            let Ok(client_cfg) = build_client_config_for_peer(peer) else {
                continue;
            };
            if let Ok(connecting) = self.endpoint.connect_with(client_cfg, addr, SERVER_NAME) {
                if let Ok(Ok(conn)) =
                    tokio::time::timeout(std::time::Duration::from_secs(3), connecting).await
                {
                    // TR-17: atomic check-and-insert under one write lock.
                    // A concurrent dial that already won keeps its connection;
                    // the losing connection is closed, never leaked.
                    let mut guard = self.conns.write().await;
                    if let Some(existing) = guard.get(&peer) {
                        if existing.conn.close_reason().is_none() && existing.kind >= kind {
                            conn.close(0u32.into(), b"duplicate connection");
                            return Ok(());
                        }
                        if let Some(old) = guard.remove(&peer) {
                            old.conn.close(0u32.into(), b"replaced");
                        }
                    }
                    guard.insert(peer, PeerConn { conn, kind, addr });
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

/// PKCS#8 DER encoding of an Ed25519 seed (RFC 8410):
/// `SEQUENCE { INTEGER 0, SEQUENCE { OID 1.3.101.112 }, OCTET STRING { OCTET STRING seed } }`.
pub fn ed25519_pkcs8_der(seed: &[u8; 32]) -> Vec<u8> {
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(seed);
    der
}

/// Extracts the 32-byte Ed25519 public key from a DER certificate's
/// SubjectPublicKeyInfo (OID 1.3.101.112 followed by a BIT STRING holding
/// `0x00 || key`). Returns `None` for non-Ed25519 or malformed certificates.
pub fn extract_ed25519_pubkey_from_cert_der(der: &[u8]) -> Option<[u8; 32]> {
    const OID: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
    if der.len() < OID.len() + 4 {
        return None;
    }
    for i in 0..der.len() - OID.len() {
        if der[i..i + OID.len()] != *OID {
            continue;
        }
        // The SPKI BIT STRING follows the OID directly; the same OID also
        // appears in signature algorithm identifiers, where it is followed
        // by NULL (0x05) instead — those occurrences are skipped here.
        let mut j = i + OID.len();
        if der.get(j) != Some(&0x03) {
            continue;
        }
        j += 1;
        match der.get(j) {
            Some(0x21) => j += 1,
            Some(0x81) => {
                j += 1;
                if der.get(j) != Some(&0x21) {
                    continue;
                }
                j += 1;
            }
            _ => continue,
        }
        if der.get(j) != Some(&0x00) {
            continue;
        }
        j += 1;
        return der.get(j..j + 32)?.try_into().ok();
    }
    None
}

fn generate_identity_cert_der(pkcs8_der: &[u8]) -> Result<CertificateDer<'static>> {
    let key_pair = KeyPair::from_pkcs8_der_and_sign_algo(
        &PrivatePkcs8KeyDer::from(pkcs8_der.to_vec()),
        &rcgen::PKCS_ED25519,
    )?;
    let params = CertificateParams::new(vec![SERVER_NAME.to_string()])?;
    let cert = params.self_signed(&key_pair)?;
    Ok(cert.der().clone())
}

fn persist_cert_der(path: &Path, der: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    {
        use std::io::Write;
        #[cfg(unix)]
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts.open(&tmp)?;
        f.write_all(der)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Builds a server config whose certificate public key is the node's Ed25519
/// `NodeId`, so a dialling peer can pin the TLS identity to the `NodeId` it
/// dialled (TR-01). When `cert_path` is given, a previously persisted
/// certificate is reused (and validated against the identity); otherwise a
/// new certificate is generated and persisted there.
pub fn build_server_config_for_identity(
    identity: &NodeIdentity,
    cert_path: Option<&Path>,
) -> Result<ServerConfig> {
    let (secret, _, _) = identity.to_secret_bytes();
    let pkcs8_der = ed25519_pkcs8_der(&secret);
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der.clone()));

    let cert_der: CertificateDer<'static> = match cert_path {
        Some(path) if path.exists() => match std::fs::read(path) {
            Ok(raw) => match extract_ed25519_pubkey_from_cert_der(&raw) {
                Some(pk) if pk == identity.node_id() => CertificateDer::from(raw),
                _ => {
                    let fresh = generate_identity_cert_der(&pkcs8_der)?;
                    persist_cert_der(path, fresh.as_ref())?;
                    fresh
                }
            },
            Err(_) => {
                let fresh = generate_identity_cert_der(&pkcs8_der)?;
                persist_cert_der(path, fresh.as_ref())?;
                fresh
            }
        },
        Some(path) => {
            let fresh = generate_identity_cert_der(&pkcs8_der)?;
            persist_cert_der(path, fresh.as_ref())?;
            fresh
        }
        None => generate_identity_cert_der(&pkcs8_der)?,
    };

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

fn build_client_config_for_peer(peer: NodeId) -> Result<ClientConfig> {
    let mut client_crypto = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier { expected: peer }))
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

/// TLS verifier that pins the presented certificate to the `NodeId` the
/// connection was dialled for (TR-01). The certificate's Ed25519 public key
/// must equal the expected `NodeId`, the SNI must be `aethermesh.local`,
/// and the handshake signature must actually verify under that key — a
/// certificate for any other identity, or with a forged signature, is
/// rejected. This is what stops a LAN attacker from MITMing QUIC links with
/// their own self-signed certificate.
#[derive(Debug)]
pub struct PinnedCertVerifier {
    pub expected: NodeId,
}

impl PinnedCertVerifier {
    fn verify_signature_bytes(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        scheme: rustls::SignatureScheme,
        signature: &[u8],
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        use rustls::client::danger::HandshakeSignatureValid;
        if scheme != rustls::SignatureScheme::ED25519 {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadSignature,
            ));
        }
        let pk = extract_ed25519_pubkey_from_cert_der(cert.as_ref()).ok_or(
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding),
        )?;
        if pk != self.expected {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ));
        }
        let sig: [u8; 64] = signature.try_into().map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature)
        })?;
        let vk = VerifyingKey::from_bytes(&pk).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        vk.verify(msg, &Signature::from_bytes(&sig))
            .map(|()| HandshakeSignatureValid::assertion())
            .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature))
    }

    fn verify_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.verify_signature_bytes(msg, cert, dss.scheme, dss.signature())
    }
}

impl rustls::client::danger::ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let name_ok =
            matches!(server_name, ServerName::DnsName(name) if name.as_ref() == SERVER_NAME);
        if !name_ok {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName,
            ));
        }
        match extract_ed25519_pubkey_from_cert_der(end_entity.as_ref()) {
            Some(pk) if pk == self.expected => {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }
            _ => Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            )),
        }
    }

    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.verify_signature(msg, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.verify_signature(msg, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![rustls::SignatureScheme::ED25519]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rustls::client::danger::ServerCertVerifier;

    fn cert_der_for(identity: &NodeIdentity) -> CertificateDer<'static> {
        let (secret, _, _) = identity.to_secret_bytes();
        generate_identity_cert_der(&ed25519_pkcs8_der(&secret)).unwrap()
    }

    #[test]
    fn ed25519_pkcs8_der_roundtrips_through_rcgen() {
        let id = NodeIdentity::generate().unwrap();
        let (secret, _, _) = id.to_secret_bytes();
        let der = ed25519_pkcs8_der(&secret);
        let kp = KeyPair::from_pkcs8_der_and_sign_algo(
            &PrivatePkcs8KeyDer::from(der),
            &rcgen::PKCS_ED25519,
        )
        .unwrap();
        assert_eq!(kp.public_key_raw(), id.node_id());
    }

    #[test]
    fn pinned_verifier_accepts_own_cert_and_rejects_others() {
        let id = NodeIdentity::generate().unwrap();
        let other = NodeIdentity::generate().unwrap();
        let cert = cert_der_for(&id);
        let verifier = PinnedCertVerifier {
            expected: id.node_id(),
        };
        let name = ServerName::try_from(SERVER_NAME).unwrap();
        assert!(verifier
            .verify_server_cert(&cert, &[], &name, &[], rustls::pki_types::UnixTime::now())
            .is_ok());

        // A certificate bound to a different NodeId must be rejected.
        let wrong = PinnedCertVerifier {
            expected: other.node_id(),
        };
        assert!(wrong
            .verify_server_cert(&cert, &[], &name, &[], rustls::pki_types::UnixTime::now())
            .is_err());

        // Garbage bytes are not a certificate at all.
        assert!(verifier
            .verify_server_cert(
                &CertificateDer::from(b"not a certificate".to_vec()),
                &[],
                &name,
                &[],
                rustls::pki_types::UnixTime::now()
            )
            .is_err());

        // Wrong SNI is rejected even for the right certificate.
        let bad_name = ServerName::try_from("evil.local").unwrap();
        assert!(verifier
            .verify_server_cert(
                &cert,
                &[],
                &bad_name,
                &[],
                rustls::pki_types::UnixTime::now()
            )
            .is_err());
    }

    #[test]
    fn pinned_verifier_really_verifies_handshake_signatures() {
        let id = NodeIdentity::generate().unwrap();
        let (secret, _, _) = id.to_secret_bytes();
        let signing = SigningKey::from_bytes(&secret);
        let cert = cert_der_for(&id);
        let verifier = PinnedCertVerifier {
            expected: id.node_id(),
        };
        let msg = b"tls13 handshake transcript";
        let sig = signing.sign(msg);
        assert!(verifier
            .verify_signature_bytes(
                msg,
                &cert,
                rustls::SignatureScheme::ED25519,
                &sig.to_bytes()
            )
            .is_ok());
        // Tampered message: the same signature must not verify.
        assert!(verifier
            .verify_signature_bytes(
                b"tampered transcript",
                &cert,
                rustls::SignatureScheme::ED25519,
                &sig.to_bytes()
            )
            .is_err());
        // A signature from a different key must not verify.
        let other = NodeIdentity::generate().unwrap();
        let (other_secret, _, _) = other.to_secret_bytes();
        let other_signing = SigningKey::from_bytes(&other_secret);
        let other_sig = other_signing.sign(msg);
        assert!(verifier
            .verify_signature_bytes(
                msg,
                &cert,
                rustls::SignatureScheme::ED25519,
                &other_sig.to_bytes()
            )
            .is_err());
        // A non-Ed25519 scheme is rejected outright.
        assert!(verifier
            .verify_signature_bytes(
                msg,
                &cert,
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                &sig.to_bytes()
            )
            .is_err());
    }

    #[test]
    fn server_cert_is_persisted_across_restarts() {
        let dir =
            std::env::temp_dir().join(format!("aethermesh-quic-cert-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("quic-cert.der");
        let id = Arc::new(NodeIdentity::generate().unwrap());
        let _first = build_server_config_for_identity(&id, Some(&path)).unwrap();
        let persisted = std::fs::read(&path).unwrap();
        assert!(!persisted.is_empty());
        assert_eq!(
            extract_ed25519_pubkey_from_cert_der(&persisted).unwrap(),
            id.node_id()
        );
        // A second build reuses the persisted certificate byte-for-byte.
        let _second = build_server_config_for_identity(&id, Some(&path)).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), persisted);
        // A different identity gets a different certificate.
        let other = Arc::new(NodeIdentity::generate().unwrap());
        let other_path = dir.join("quic-cert-other.der");
        let _third = build_server_config_for_identity(&other, Some(&other_path)).unwrap();
        assert_ne!(std::fs::read(&other_path).unwrap(), persisted);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
