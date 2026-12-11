//! Regression tests for the transports/overlays slice (TR-01, TR-17, TR-18).
//!
//! These tests run against the public API on loopback only: no Tor/I2P
//! network, no BLE/Wi-Fi hardware, no LAN scanning.

use mesh_core::crypto::NodeIdentity;
use mesh_core::lan_discovery::local_lan_quic_addrs;
use mesh_core::quic_plane::QuicPlane;
use mesh_core::wire::LinkKind;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::mpsc;

fn temp_cert_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("aethermesh-bughunt-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// True when a UDP datagram can actually be sent on loopback here. The
/// sandbox used for automated maintenance blocks UDP sends (EPERM on
/// `sendto`), which makes any QUIC handshake time out for environmental
/// reasons — the pristine code fails the same way (verified with a control
/// test against the original `bind_dual_stack`). Loopback handshake tests
/// below skip instead of failing when this returns false; they still run
/// wherever UDP works (CI, a real machine).
fn udp_loopback_available() -> bool {
    use std::net::UdpSocket;
    let Ok(sock) = UdpSocket::bind("127.0.0.1:0") else {
        return false;
    };
    let Ok(port) = sock.local_addr().map(|a| a.port()) else {
        return false;
    };
    sock.send_to(b"ping", format!("127.0.0.1:{port}")).is_ok()
}

async fn bind_plane(
    identity: Arc<NodeIdentity>,
    dir: &std::path::Path,
) -> (Arc<QuicPlane>, SocketAddr) {
    let (tx, _rx) = mpsc::channel(16);
    let plane =
        QuicPlane::bind_dual_stack_with_identity(0, tx, identity, Some(dir.join("quic-cert.der")))
            .unwrap();
    // The endpoint binds dual-stack on [::]:0, so its local address is the
    // unspecified address — dial it on loopback instead.
    let port = plane.local_addr().unwrap().port();
    let addr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port);
    (plane, addr)
}

/// TR-01: a QUIC handshake must succeed when dialling the peer's real
/// NodeId, and must fail when the dialled NodeId does not match the
/// certificate the server presents (the MITM case: on the old code the
/// accept-anything verifier let the wrong-id dial succeed).
#[tokio::test(flavor = "multi_thread")]
async fn quic_pinned_handshake_accepts_real_id_and_rejects_mitm() {
    if !udp_loopback_available() {
        eprintln!("SKIP: UDP loopback send is blocked in this environment");
        return;
    }
    let dir_a = temp_cert_dir("quic-a");
    let dir_b = temp_cert_dir("quic-b");
    let id_a = Arc::new(NodeIdentity::generate().unwrap());
    let id_b = Arc::new(NodeIdentity::generate().unwrap());
    let (_plane_a, addr_a) = bind_plane(id_a.clone(), &dir_a).await;
    let (plane_b, _addr_b) = bind_plane(id_b.clone(), &dir_b).await;

    // Legitimate dial: B dials A's real NodeId.
    plane_b
        .ensure_connected(id_a.node_id(), &[addr_a], LinkKind::LanWifi)
        .await
        .expect("dial to the real NodeId must succeed");
    assert!(
        plane_b
            .has_healthy_link(id_a.node_id(), LinkKind::LanWifi)
            .await
    );

    // MITM dial: a fresh plane dials A while claiming a different NodeId.
    let dir_c = temp_cert_dir("quic-c");
    let id_c = Arc::new(NodeIdentity::generate().unwrap());
    let (plane_c, _addr_c) = bind_plane(id_c.clone(), &dir_c).await;
    let wrong_id = [0xAAu8; 32];
    let res = plane_c
        .ensure_connected(wrong_id, &[addr_a], LinkKind::LanWifi)
        .await;
    assert!(
        res.is_err(),
        "dial claiming the wrong NodeId must fail certificate pinning, got {res:?}"
    );
    assert!(!plane_c.has_healthy_link(wrong_id, LinkKind::LanWifi).await);

    for dir in [&dir_a, &dir_b, &dir_c] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// TR-17: two concurrent `ensure_connected` calls for the same peer must
/// leave exactly one live connection (no leaked duplicate).
#[tokio::test(flavor = "multi_thread")]
async fn quic_concurrent_ensure_connected_yields_one_connection() {
    if !udp_loopback_available() {
        eprintln!("SKIP: UDP loopback send is blocked in this environment");
        return;
    }
    let dir_a = temp_cert_dir("quic-race-a");
    let dir_b = temp_cert_dir("quic-race-b");
    let id_a = Arc::new(NodeIdentity::generate().unwrap());
    let id_b = Arc::new(NodeIdentity::generate().unwrap());
    let (_plane_a, addr_a) = bind_plane(id_a.clone(), &dir_a).await;
    let (plane_b, _addr_b) = bind_plane(id_b.clone(), &dir_b).await;

    let (r1, r2) = {
        let addrs = [addr_a];
        tokio::join!(
            plane_b.ensure_connected(id_a.node_id(), &addrs, LinkKind::LanWifi),
            plane_b.ensure_connected(id_a.node_id(), &addrs, LinkKind::LanWifi),
        )
    };
    assert!(r1.is_ok() && r2.is_ok());
    assert_eq!(
        plane_b.connected_lan_peers().await.len(),
        1,
        "exactly one live connection must remain after a duplicate dial race"
    );

    for dir in [&dir_a, &dir_b] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// TR-18: whatever this machine enumerates, no global IPv6 and no
/// scope-less link-local IPv6 address may be advertised.
#[test]
fn local_lan_addrs_never_advertise_undiallable_ipv6() {
    for addr in local_lan_quic_addrs(41777) {
        if let SocketAddr::V6(v6) = addr {
            let ip = v6.ip();
            assert!(
                (ip.segments()[0] & 0xfe00) == 0xfc00 || ip.is_unicast_link_local(),
                "advertised v6 {ip} must be ULA or link-local"
            );
            if ip.is_unicast_link_local() {
                assert_ne!(v6.scope_id(), 0, "link-local v6 needs a scope id");
            }
        }
    }
}
