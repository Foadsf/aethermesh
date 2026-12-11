use crate::crypto::NodeIdentity;
use crate::wire::{
    hex_decode_32, hex_encode, LanBeaconPacket, NodeId, LAN_DISCOVERY_PORT, LAN_MULTICAST_V4,
    MDNS_SERVICE_TYPE,
};
use anyhow::Result;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use if_addrs::{IfAddr, IfOperStatus};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// Maximum age of a signed UDP LAN beacon (TR-05). The announcer broadcasts
/// every 4 s, so 60 s is generous while still bounding replays.
pub const BEACON_MAX_AGE_MS: u64 = 60_000;
/// Maximum age of a signed mDNS advertisement (TR-04). mDNS records are
/// long-lived by design and are re-registered every 15 minutes with a fresh
/// timestamp/signature; 1 h tolerates cached records and slow re-registration.
/// The signature (not the timestamp) is the authentication here — an attacker
/// cannot forge another node's record, and replaying a victim's own record
/// only re-advertises the victim.
pub const MDNS_MAX_AGE_MS: u64 = 3_600_000;
/// How often our own mDNS advertisement is re-registered with a fresh
/// timestamp/signature (TR-04).
const MDNS_REREGISTER_INTERVAL: Duration = Duration::from_secs(900);
/// Cap on remembered (node_id, timestamp) beacon pairs for replay filtering.
const BEACON_REPLAY_CAP: usize = 4096;
/// Name prefixes of virtual/tunnel interfaces whose addresses must never be
/// advertised as LAN QUIC addresses (TR-18).
const VIRTUAL_IFACE_PREFIXES: &[&str] = &[
    "docker",
    "veth",
    "br-",
    "tun",
    "tap",
    "wg",
    "tailscale",
    "virbr",
    "flannel",
    "cni",
    "kube-",
    "lo",
];

#[derive(Debug, Clone)]
pub struct DiscoveredLanPeer {
    pub node_id: NodeId,
    pub alias: String,
    pub addrs: Vec<SocketAddr>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn is_virtual_iface(name: &str) -> bool {
    VIRTUAL_IFACE_PREFIXES.iter().any(|p| name.starts_with(p))
}

/// Whether `ip` is a link-local IPv6 address (fe80::/10). `Ipv6Addr::
/// is_link_local` is still unstable on this toolchain, so the prefix is
/// checked directly.
fn is_ipv6_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

/// Whether `ip` is a CGNAT address (100.64.0.0/10). `Ipv4Addr::is_shared`
/// is still unstable on this toolchain, so the range is checked directly.
fn is_cgnat(ip: &Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (64..=127).contains(&o[1])
}

/// Whether `ip` on interface `name` may be advertised as a LAN QUIC address
/// (TR-18): private IPv4 only (no link-local, no global), ULA IPv6 only.
/// Link-local IPv6 is handled separately in `local_lan_quic_addrs`, where it
/// is only advertised with a scope id.
pub fn lan_addr_allowed(name: &str, ip: IpAddr) -> bool {
    if is_virtual_iface(name) {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => v4.is_private() || is_cgnat(&v4),
        IpAddr::V6(v6) => {
            let seg = v6.segments()[0];
            (seg & 0xfe00) == 0xfc00 // fc00::/7 ULA
        }
    }
}

/// Enumerates all active, non-loopback local addresses for QUIC reachability on router/AP/extender
/// and wired Ethernet interfaces.
///
/// TR-18: only diallable private addresses are advertised — private IPv4,
/// ULA IPv6, and link-local IPv6 *with* a scope id (the interface index).
/// Global IPv6, scope-less link-local IPv6, and addresses on virtual/tunnel
/// interfaces (Docker, VPN, tun/tap, ...) are excluded.
pub fn local_lan_quic_addrs(quic_port: u16) -> Vec<SocketAddr> {
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for iface in ifaces {
        if iface.is_loopback() {
            continue;
        }
        if matches!(iface.oper_status, IfOperStatus::Down) {
            continue;
        }
        match iface.addr {
            IfAddr::V4(v4) if lan_addr_allowed(&iface.name, IpAddr::V4(v4.ip)) => {
                out.push(SocketAddr::new(IpAddr::V4(v4.ip), quic_port));
            }
            IfAddr::V6(v6) => {
                let ip = v6.ip;
                if ip.is_unspecified() {
                    continue;
                }
                if is_virtual_iface(&iface.name) {
                    continue;
                }
                if lan_addr_allowed(&iface.name, IpAddr::V6(ip)) {
                    out.push(SocketAddr::new(IpAddr::V6(ip), quic_port));
                } else if is_ipv6_link_local(ip) {
                    // fe80::/10 is only diallable with a scope id.
                    if let Some(index) = iface.index {
                        out.push(SocketAddr::V6(SocketAddrV6::new(ip, quic_port, 0, index)));
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// Triple-redundant infrastructure Wi-Fi / LAN discovery:
/// 1. mDNS / DNS-SD (`_aethermesh._udp.local.`) with automatic interface roaming.
/// 2. UDP Multicast (`239.255.77.77:41778`) across all active non-loopback IPv4 interfaces.
/// 3. Directed Subnet Broadcast (`<iface-bcast>:41778`) for routers/extenders that drop multicast.
pub struct LanDiscovery {
    _mdns: Option<ServiceDaemon>,
}

/// Bounded set of recently seen (node_id, timestamp) beacon pairs (TR-05).
struct BeaconReplayFilter {
    seen: HashSet<(NodeId, u64)>,
    order: VecDeque<(NodeId, u64)>,
}

impl BeaconReplayFilter {
    fn new() -> Self {
        Self {
            seen: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    /// Returns `false` when this exact (node_id, timestamp) was already seen
    /// (a replay); otherwise records it and returns `true`.
    fn check_and_insert(&mut self, node_id: NodeId, timestamp_ms: u64) -> bool {
        if !self.seen.insert((node_id, timestamp_ms)) {
            return false;
        }
        self.order.push_back((node_id, timestamp_ms));
        while self.order.len() > BEACON_REPLAY_CAP {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
        true
    }
}

/// Whether a UDP beacon's source may be trusted for dialling (TR-05): the
/// source must be a private or link-local IPv4 address (the UDP socket is
/// IPv4-only) and the advertised QUIC port must be sane.
pub fn is_valid_beacon_source(src: SocketAddr, quic_port: u16) -> bool {
    if quic_port == 0 {
        return false;
    }
    match src.ip() {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local() || is_cgnat(&v4),
        IpAddr::V6(_) => false,
    }
}

fn hex_decode_vec(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

/// Builds the mDNS TXT properties for our own advertisement: `id`, `alias`,
/// plus a signature (`sig`, hex) over (node_id, alias, quic_port,
/// timestamp_ms) and the timestamp itself (`ts`) (TR-04).
fn mdns_service_info(
    identity: &NodeIdentity,
    alias: &str,
    quic_port: u16,
    timestamp_ms: u64,
) -> Result<ServiceInfo> {
    let my_id = identity.node_id();
    let my_id_hex = hex_encode(&my_id);
    let body = postcard::to_allocvec(&(&my_id, alias, quic_port, timestamp_ms))?;
    let sig_hex = hex_encode(&identity.sign_raw(&body));
    let ts_str = timestamp_ms.to_string();
    let host = format!("aether-{}.local.", &my_id_hex[..12]);
    let props = [
        ("id", my_id_hex.as_str()),
        ("alias", alias),
        ("sig", sig_hex.as_str()),
        ("ts", ts_str.as_str()),
    ];
    let info = ServiceInfo::new(
        MDNS_SERVICE_TYPE,
        &my_id_hex[..16],
        &host,
        "",
        quic_port,
        &props[..],
    )?;
    Ok(info.enable_addr_auto())
}

/// Verifies a resolved mDNS record (TR-04): the `sig` TXT property must be a
/// valid Ed25519 signature by the claimed `node_id` over
/// (node_id, alias, quic_port, timestamp), and the timestamp must be fresh.
/// Unsigned, tampered, or stale records are dropped — unlike the old code,
/// which trusted `id`/`alias`/addresses/port alone.
pub fn verify_mdns_record(
    peer_id: NodeId,
    alias: &str,
    quic_port: u16,
    ts_str: &str,
    sig_hex: &str,
    now_ms: u64,
) -> bool {
    let Ok(ts) = ts_str.parse::<u64>() else {
        return false;
    };
    if ts > now_ms.saturating_add(MDNS_MAX_AGE_MS) || now_ms.saturating_sub(ts) > MDNS_MAX_AGE_MS {
        return false;
    }
    let Some(sig_bytes) = hex_decode_vec(sig_hex) else {
        return false;
    };
    let Ok(sig_arr): std::result::Result<[u8; 64], _> = sig_bytes.as_slice().try_into() else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&peer_id) else {
        return false;
    };
    let Ok(body) = postcard::to_allocvec(&(&peer_id, alias, quic_port, ts)) else {
        return false;
    };
    vk.verify(&body, &Signature::from_bytes(&sig_arr)).is_ok()
}

impl LanDiscovery {
    pub async fn start(
        identity: Arc<NodeIdentity>,
        alias: String,
        quic_port: u16,
        discovered_tx: mpsc::Sender<DiscoveredLanPeer>,
    ) -> Result<Self> {
        let my_id = identity.node_id();

        // Channel A: mDNS / DNS-SD (_aethermesh._udp.local.)
        let mdns = match ServiceDaemon::new() {
            Ok(daemon) => {
                if let Ok(info) = mdns_service_info(&identity, &alias, quic_port, now_ms()) {
                    let _ = daemon.register(info);
                }

                // Re-register with a fresh timestamp/signature so the
                // advertisement never goes stale under TR-04's freshness
                // window (best effort: failures are ignored, the previous
                // record stays valid for up to MDNS_MAX_AGE_MS).
                {
                    let refresh_daemon = daemon.clone();
                    let refresh_id = identity.clone();
                    let refresh_alias = alias.clone();
                    tokio::spawn(async move {
                        let mut tick = tokio::time::interval(MDNS_REREGISTER_INTERVAL);
                        loop {
                            tick.tick().await;
                            let Ok(info) =
                                mdns_service_info(&refresh_id, &refresh_alias, quic_port, now_ms())
                            else {
                                continue;
                            };
                            let fullname = info.get_fullname().to_string();
                            let _ = refresh_daemon.unregister(&fullname);
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            let _ = refresh_daemon.register(info);
                        }
                    });
                }

                if let Ok(rx) = daemon.browse(MDNS_SERVICE_TYPE) {
                    let tx = discovered_tx.clone();
                    tokio::spawn(async move {
                        while let Ok(event) = rx.recv_async().await {
                            if let ServiceEvent::ServiceResolved(info) = event {
                                let Some(id_hex) = info.get_property_val_str("id") else {
                                    continue;
                                };
                                let Some(peer_id) = hex_decode_32(id_hex) else {
                                    continue;
                                };
                                if peer_id == my_id {
                                    continue;
                                }
                                let peer_alias = info
                                    .get_property_val_str("alias")
                                    .unwrap_or("lan-peer")
                                    .to_string();
                                let port = info.get_port();
                                // TR-04: unsigned or tampered mDNS records
                                // are dropped, exactly like an unsigned UDP
                                // beacon would be.
                                let (Some(sig_hex), Some(ts_str)) = (
                                    info.get_property_val_str("sig"),
                                    info.get_property_val_str("ts"),
                                ) else {
                                    continue;
                                };
                                if !verify_mdns_record(
                                    peer_id,
                                    &peer_alias,
                                    port,
                                    ts_str,
                                    sig_hex,
                                    now_ms(),
                                ) {
                                    continue;
                                }
                                let addrs: Vec<SocketAddr> = info
                                    .get_addresses()
                                    .iter()
                                    .map(|scoped| SocketAddr::new(scoped.to_ip_addr(), port))
                                    .collect();
                                if !addrs.is_empty() {
                                    let _ = tx
                                        .send(DiscoveredLanPeer {
                                            node_id: peer_id,
                                            alias: peer_alias,
                                            addrs,
                                        })
                                        .await;
                                }
                            }
                        }
                    });
                }
                Some(daemon)
            }
            Err(_) => None, // Graceful fallback if port 5353 is restricted
        };

        // Channel B: UDP Multicast (239.255.77.77:41778) + Directed Subnet Broadcast
        if let Ok(udp) = build_lan_udp_socket() {
            let udp = Arc::new(udp);

            // Receiver task
            let rx_sock = udp.clone();
            let tx_peer = discovered_tx.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 2048];
                let mut replay = BeaconReplayFilter::new();
                while let Ok((n, src)) = rx_sock.recv_from(&mut buf).await {
                    let Ok(pkt) = postcard::from_bytes::<LanBeaconPacket>(&buf[..n]) else {
                        continue;
                    };
                    if pkt.node_id == my_id {
                        continue;
                    }
                    // TR-05: signature + freshness + replay + source checks.
                    if !verify_lan_beacon_fresh(&pkt, now_ms()) {
                        continue;
                    }
                    if !is_valid_beacon_source(src, pkt.quic_port) {
                        continue;
                    }
                    if !replay.check_and_insert(pkt.node_id, pkt.timestamp_ms) {
                        continue;
                    }
                    let quic_addr = SocketAddr::new(src.ip(), pkt.quic_port);
                    let _ = tx_peer
                        .send(DiscoveredLanPeer {
                            node_id: pkt.node_id,
                            alias: pkt.alias,
                            addrs: vec![quic_addr],
                        })
                        .await;
                }
            });

            // Periodic announcer task (re-enumerates local interfaces on every tick)
            let tx_sock = udp.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(4));
                loop {
                    tick.tick().await;
                    let Ok(raw) = build_signed_lan_beacon(&identity, &alias, quic_port) else {
                        continue;
                    };

                    let mcast_dst =
                        SocketAddr::V4(SocketAddrV4::new(LAN_MULTICAST_V4, LAN_DISCOVERY_PORT));
                    let _ = tx_sock.send_to(&raw, mcast_dst).await;

                    let mut bcasts = HashSet::new();
                    bcasts.insert(Ipv4Addr::BROADCAST);
                    if let Ok(ifaces) = if_addrs::get_if_addrs() {
                        for iface in ifaces {
                            if !iface.is_loopback() {
                                if let IfAddr::V4(v4) = iface.addr {
                                    if let Some(bcast) = v4.broadcast {
                                        bcasts.insert(bcast);
                                    }
                                }
                            }
                        }
                    }
                    for bcast in bcasts {
                        let dst = SocketAddr::V4(SocketAddrV4::new(bcast, LAN_DISCOVERY_PORT));
                        let _ = tx_sock.send_to(&raw, dst).await;
                    }
                }
            });
        }

        Ok(Self { _mdns: mdns })
    }
}

fn build_lan_udp_socket() -> Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    sock.set_reuse_port(true)?;
    sock.set_broadcast(true)?;
    sock.set_nonblocking(true)?;
    sock.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, LAN_DISCOVERY_PORT).into())?;

    let mut joined = false;
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if !iface.is_loopback() {
                if let IfAddr::V4(v4) = iface.addr {
                    if sock.join_multicast_v4(&LAN_MULTICAST_V4, &v4.ip).is_ok() {
                        joined = true;
                    }
                }
            }
        }
    }
    if !joined {
        let _ = sock.join_multicast_v4(&LAN_MULTICAST_V4, &Ipv4Addr::UNSPECIFIED);
    }

    let std_udp: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_udp)?)
}

fn build_signed_lan_beacon(
    identity: &NodeIdentity,
    alias: &str,
    quic_port: u16,
) -> Result<Vec<u8>> {
    let timestamp_ms = now_ms();
    let body = postcard::to_allocvec(&(&identity.node_id(), alias, quic_port, timestamp_ms))?;
    let signature = identity.sign_raw(&body);
    Ok(postcard::to_allocvec(&LanBeaconPacket {
        node_id: identity.node_id(),
        alias: alias.to_string(),
        quic_port,
        timestamp_ms,
        signature,
    })?)
}

fn verify_lan_beacon(pkt: &LanBeaconPacket) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(&pkt.node_id) else {
        return false;
    };
    let Ok(sig_arr): std::result::Result<[u8; 64], _> = pkt.signature.as_slice().try_into() else {
        return false;
    };
    let Ok(body) =
        postcard::to_allocvec(&(&pkt.node_id, &pkt.alias, pkt.quic_port, pkt.timestamp_ms))
    else {
        return false;
    };
    vk.verify(&body, &Signature::from_bytes(&sig_arr)).is_ok()
}

/// Signature verification plus a freshness window (TR-05): beacons older
/// than `BEACON_MAX_AGE_MS`, or dated more than that in the future (beyond
/// clock skew), are rejected so a captured beacon cannot be replayed forever.
pub fn verify_lan_beacon_fresh(pkt: &LanBeaconPacket, now_ms: u64) -> bool {
    if !verify_lan_beacon(pkt) {
        return false;
    }
    if pkt.timestamp_ms > now_ms.saturating_add(BEACON_MAX_AGE_MS) {
        return false;
    }
    if now_ms.saturating_sub(pkt.timestamp_ms) > BEACON_MAX_AGE_MS {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn signed_beacon(id: &NodeIdentity, alias: &str, quic_port: u16, ts: u64) -> LanBeaconPacket {
        let body = postcard::to_allocvec(&(&id.node_id(), alias, quic_port, ts)).unwrap();
        LanBeaconPacket {
            node_id: id.node_id(),
            alias: alias.to_string(),
            quic_port,
            timestamp_ms: ts,
            signature: id.sign_raw(&body),
        }
    }

    #[test]
    fn stale_and_future_beacons_are_rejected_but_fresh_ones_pass() {
        let id = NodeIdentity::generate().unwrap();
        let now = 1_700_000_000_000u64;
        assert!(verify_lan_beacon_fresh(
            &signed_beacon(&id, "peer", 41777, now),
            now
        ));
        // 10 minutes old: replayable forever on the old code, rejected now.
        assert!(!verify_lan_beacon_fresh(
            &signed_beacon(&id, "peer", 41777, now - 600_000),
            now
        ));
        // 10 minutes in the future: beyond clock skew, rejected.
        assert!(!verify_lan_beacon_fresh(
            &signed_beacon(&id, "peer", 41777, now + 600_000),
            now
        ));
        // Tampered alias invalidates the signature.
        let mut pkt = signed_beacon(&id, "peer", 41777, now);
        pkt.alias = "attacker".to_string();
        assert!(!verify_lan_beacon_fresh(&pkt, now));
    }

    #[test]
    fn beacon_replay_filter_drops_duplicates_and_stays_bounded() {
        let mut filter = BeaconReplayFilter::new();
        let node: NodeId = [3u8; 32];
        assert!(filter.check_and_insert(node, 1000));
        assert!(!filter.check_and_insert(node, 1000), "exact replay dropped");
        assert!(
            filter.check_and_insert(node, 1001),
            "new timestamp accepted"
        );
        // Fill past the cap: the filter must stay bounded and keep working.
        for i in 0..(BEACON_REPLAY_CAP as u64 + 100) {
            assert!(filter.check_and_insert(node, 2000 + i));
        }
        assert!(filter.seen.len() <= BEACON_REPLAY_CAP);
    }

    #[test]
    fn beacon_source_validation_rejects_public_ips_and_port_zero() {
        let lan = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)), 41778);
        assert!(is_valid_beacon_source(lan, 41777));
        let link_local = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 1, 2)), 41778);
        assert!(is_valid_beacon_source(link_local, 41777));
        // Spoofed source: a public IP must never be trusted for dialling.
        let public = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 41778);
        assert!(!is_valid_beacon_source(public, 41777));
        assert!(!is_valid_beacon_source(lan, 0), "port 0 is not sane");
    }

    #[test]
    fn mdns_records_require_a_valid_signature_and_fresh_timestamp() {
        let id = NodeIdentity::generate().unwrap();
        let now = 1_700_000_000_000u64;
        let ts = now;
        let body = postcard::to_allocvec(&(&id.node_id(), "peer", 41777u16, ts)).unwrap();
        let sig_hex = hex_encode(&id.sign_raw(&body));
        assert!(verify_mdns_record(
            id.node_id(),
            "peer",
            41777,
            &ts.to_string(),
            &sig_hex,
            now
        ));
        // No signature at all (the old code trusted the record anyway).
        assert!(!verify_mdns_record(
            id.node_id(),
            "peer",
            41777,
            &ts.to_string(),
            "",
            now
        ));
        // Signature over a different alias/port does not verify.
        assert!(!verify_mdns_record(
            id.node_id(),
            "attacker-alias",
            41777,
            &ts.to_string(),
            &sig_hex,
            now
        ));
        assert!(!verify_mdns_record(
            id.node_id(),
            "peer",
            9999,
            &ts.to_string(),
            &sig_hex,
            now
        ));
        // Stale record (registered 2 h ago, never re-registered): the
        // signature is valid for that timestamp, but the record is too old.
        let old_ts = now - 2 * 3_600_000;
        let old_body = postcard::to_allocvec(&(&id.node_id(), "peer", 41777u16, old_ts)).unwrap();
        let old_sig_hex = hex_encode(&id.sign_raw(&old_body));
        assert!(!verify_mdns_record(
            id.node_id(),
            "peer",
            41777,
            &old_ts.to_string(),
            &old_sig_hex,
            now
        ));
    }

    #[test]
    fn lan_addrs_exclude_global_v6_virtual_and_link_local_without_scope() {
        // Predicate-level checks (the live enumeration test below covers the
        // real interfaces on this machine).
        assert!(!lan_addr_allowed(
            "eth0",
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))
        ));
        assert!(!lan_addr_allowed(
            "docker0",
            IpAddr::V4(Ipv4Addr::new(172, 17, 0, 1))
        ));
        assert!(!lan_addr_allowed(
            "tun0",
            IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2))
        ));
        assert!(lan_addr_allowed(
            "eth0",
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5))
        ));
        assert!(lan_addr_allowed(
            "wlan0",
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1))
        ));
        // Whatever this machine enumerates must contain no global IPv6 and
        // no scope-less link-local IPv6.
        for addr in local_lan_quic_addrs(41777) {
            if let SocketAddr::V6(v6) = addr {
                let ip = *v6.ip();
                assert!(
                    (ip.segments()[0] & 0xfe00) == 0xfc00 || is_ipv6_link_local(ip),
                    "advertised v6 {ip} must be ULA or link-local"
                );
                if is_ipv6_link_local(ip) {
                    assert_ne!(v6.scope_id(), 0, "link-local v6 needs a scope id");
                }
            }
        }
    }
}
