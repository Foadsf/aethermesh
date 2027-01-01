use crate::crypto::NodeIdentity;
use crate::wire::{
    hex_decode_32, hex_encode, LanBeaconPacket, NodeId, LAN_DISCOVERY_PORT, LAN_MULTICAST_V4,
    MDNS_SERVICE_TYPE,
};
use anyhow::Result;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use if_addrs::IfAddr;
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

#[derive(Debug, Clone)]
pub struct DiscoveredLanPeer {
    pub node_id: NodeId,
    pub alias: String,
    pub addrs: Vec<SocketAddr>,
}

/// Enumerates all active, non-loopback local addresses for QUIC reachability on router/AP/extender
/// and wired Ethernet interfaces. IPv4 comes first; unscoped IPv6 link-local (`fe80::`) is skipped
/// because a remote peer cannot dial it without knowing its local interface scope ID.
pub fn local_lan_quic_addrs(quic_port: u16) -> Vec<SocketAddr> {
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };
    let mut v4_out = Vec::new();
    let mut v6_out = Vec::new();
    for iface in ifaces {
        if iface.is_loopback() {
            continue;
        }
        match iface.addr {
            IfAddr::V4(v4) if !v4.ip.is_link_local() => {
                v4_out.push(SocketAddr::new(IpAddr::V4(v4.ip), quic_port));
            }
            IfAddr::V6(v6)
                if !v6.ip.is_unspecified() && (v6.ip.segments()[0] & 0xffc0) != 0xfe80 =>
            {
                v6_out.push(SocketAddr::new(IpAddr::V6(v6.ip), quic_port));
            }
            _ => {}
        }
    }
    v4_out.extend(v6_out);
    v4_out
}

/// Triple-redundant infrastructure Wi-Fi / LAN discovery:
/// 1. mDNS / DNS-SD (`_aethermesh._udp.local.`) with automatic interface roaming.
/// 2. UDP Multicast (`239.255.77.77:41778`) across all active non-loopback IPv4 interfaces.
/// 3. Directed Subnet Broadcast (`<iface-bcast>:41778`) for routers/extenders that drop multicast.
pub struct LanDiscovery {
    mdns: Option<ServiceDaemon>,
    tasks: Vec<tokio::task::AbortHandle>,
}

impl Drop for LanDiscovery {
    fn drop(&mut self) {
        for handle in &self.tasks {
            handle.abort();
        }
        if let Some(mdns) = self.mdns.take() {
            let _ = mdns.shutdown();
        }
    }
}

impl LanDiscovery {
    pub async fn start(
        identity: Arc<NodeIdentity>,
        alias: String,
        quic_port: u16,
        discovered_tx: mpsc::Sender<DiscoveredLanPeer>,
    ) -> Result<Self> {
        let my_id = identity.node_id();
        let my_id_hex = hex_encode(&my_id);
        let mut tasks = Vec::new();

        // Channel A: mDNS / DNS-SD (_aethermesh._udp.local.)
        let mdns = match ServiceDaemon::new() {
            Ok(daemon) => {
                let host = format!("aether-{}.local.", &my_id_hex[..12]);
                let props = [("id", my_id_hex.as_str()), ("alias", alias.as_str())];
                if let Ok(info) = ServiceInfo::new(
                    MDNS_SERVICE_TYPE,
                    &my_id_hex[..16],
                    &host,
                    "",
                    quic_port,
                    &props[..],
                ) {
                    let _ = daemon.register(info.enable_addr_auto());
                }

                if let Ok(rx) = daemon.browse(MDNS_SERVICE_TYPE) {
                    let tx = discovered_tx.clone();
                    let h = tokio::spawn(async move {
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
                                let mut raw_addrs = Vec::new();
                                for scoped in info.get_addresses() {
                                    match scoped.to_ip_addr() {
                                        IpAddr::V4(ip) if !ip.is_link_local() => {
                                            raw_addrs.push(SocketAddr::new(IpAddr::V4(ip), port));
                                        }
                                        IpAddr::V6(ip)
                                            if !ip.is_unspecified()
                                                && (ip.segments()[0] & 0xffc0) != 0xfe80 =>
                                        {
                                            raw_addrs.push(SocketAddr::new(IpAddr::V6(ip), port));
                                        }
                                        _ => {}
                                    }
                                }
                                let addrs = prioritize_lan_addrs(raw_addrs, &local_ipv4_subnets());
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
                    tasks.push(h.abort_handle());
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
            let rx_task = tokio::spawn(async move {
                let mut buf = vec![0u8; 2048];
                let mut filter = BeaconFilter::default();
                let mut local_ips = LocalIps::default();
                while let Ok((n, src)) = rx_sock.recv_from(&mut buf).await {
                    let Ok(pkt) = postcard::from_bytes::<LanBeaconPacket>(&buf[..n]) else {
                        continue;
                    };
                    if pkt.node_id == my_id || !filter.accept(&buf[..n], &pkt, src.ip()) {
                        continue;
                    }
                    let mut addrs = vec![SocketAddr::new(src.ip(), pkt.quic_port)];
                    // If the peer is another profile co-located on this same host, also offer
                    // localhost fallback in case a host firewall filters hairpin traffic on LAN IP.
                    if local_ips.contains(src.ip()) {
                        let loopback =
                            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), pkt.quic_port);
                        if !addrs.contains(&loopback) {
                            addrs.push(loopback);
                        }
                    }
                    let _ = tx_peer
                        .send(DiscoveredLanPeer {
                            node_id: pkt.node_id,
                            alias: pkt.alias,
                            addrs,
                        })
                        .await;
                }
            });
            tasks.push(rx_task.abort_handle());

            // Periodic announcer task (re-enumerates local interfaces on every tick so multi-homed
            // hosts with Ethernet + Wi-Fi emit multicast and subnet broadcasts out EVERY NIC).
            let tx_sock = udp.clone();
            let tx_task = tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(4));
                loop {
                    tick.tick().await;
                    let Ok(raw) = build_signed_lan_beacon(&identity, &alias, quic_port) else {
                        continue;
                    };

                    let mcast_dst =
                        SocketAddr::V4(SocketAddrV4::new(LAN_MULTICAST_V4, LAN_DISCOVERY_PORT));
                    let mut sent_per_iface = false;
                    let mut seen_ips = HashSet::new();
                    let mut bcasts = HashSet::new();
                    bcasts.insert(Ipv4Addr::BROADCAST);

                    if let Ok(ifaces) = if_addrs::get_if_addrs() {
                        for iface in ifaces {
                            if iface.is_loopback() {
                                continue;
                            }
                            if let IfAddr::V4(v4) = iface.addr {
                                if v4.ip.is_link_local() || !seen_ips.insert(v4.ip) {
                                    continue;
                                }
                                let (mcast_ok, bcast_ok) =
                                    send_via_ipv4_interface(v4.ip, v4.broadcast, &raw, mcast_dst);
                                sent_per_iface |= mcast_ok;
                                if let (Some(bcast), false) = (v4.broadcast, bcast_ok) {
                                    bcasts.insert(bcast);
                                }
                            }
                        }
                    }

                    // Fallback on loopback-only hosts or if per-interface sockets were restricted.
                    if !sent_per_iface {
                        let _ = tx_sock.send_to(&raw, mcast_dst).await;
                    }
                    for bcast in bcasts {
                        let dst = SocketAddr::V4(SocketAddrV4::new(bcast, LAN_DISCOVERY_PORT));
                        let _ = tx_sock.send_to(&raw, dst).await;
                    }
                }
            });
            tasks.push(tx_task.abort_handle());
        }

        Ok(Self { mdns, tasks })
    }
}

/// Sends out of one interface; returns whether the multicast and the subnet broadcast went out.
fn send_via_ipv4_interface(
    local_ip: Ipv4Addr,
    broadcast: Option<Ipv4Addr>,
    raw: &[u8],
    mcast_dst: SocketAddr,
) -> (bool, bool) {
    let Ok(sock) = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) else {
        return (false, false);
    };
    let _ = sock.set_broadcast(true);
    let _ = sock.set_multicast_loop_v4(true);
    let _ = sock.set_multicast_ttl_v4(1);
    if sock.set_multicast_if_v4(&local_ip).is_err() {
        return (false, false);
    }
    if sock.bind(&SocketAddrV4::new(local_ip, 0).into()).is_err() {
        return (false, false);
    }
    let std_udp: std::net::UdpSocket = sock.into();
    let mcast_ok = std_udp.send_to(raw, mcast_dst).is_ok();
    let bcast_ok = broadcast.is_some_and(|bcast| {
        let bcast_dst = SocketAddr::V4(SocketAddrV4::new(bcast, LAN_DISCOVERY_PORT));
        std_udp.send_to(raw, bcast_dst).is_ok()
    });
    (mcast_ok, bcast_ok)
}

/// Returns `(ip, netmask)` for every active non-loopback, non-link-local IPv4 interface.
pub fn local_ipv4_subnets() -> Vec<(Ipv4Addr, Ipv4Addr)> {
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for iface in ifaces {
        if iface.is_loopback() {
            continue;
        }
        if let IfAddr::V4(v4) = iface.addr {
            if !v4.ip.is_link_local() {
                out.push((v4.ip, v4.netmask));
            }
        }
    }
    out
}

/// Sorts discovered LAN peer addresses so IPv4 addresses sharing a local interface subnet
/// (exact netmask match first, then `/24` prefix match) come ahead of unreachable RFC1918
/// interfaces (such as container bridges or unrelated point-to-point Ethernet links) and IPv6.
pub fn prioritize_lan_addrs(
    addrs: Vec<SocketAddr>,
    local_subnets: &[(Ipv4Addr, Ipv4Addr)],
) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    let mut deduped: Vec<SocketAddr> = addrs.into_iter().filter(|a| seen.insert(*a)).collect();

    deduped.sort_by_key(|addr| match addr.ip() {
        IpAddr::V4(ip) => {
            let ip_u32 = u32::from(ip);
            let exact_subnet = local_subnets.iter().any(|&(local_ip, mask)| {
                let mask_u32 = u32::from(mask);
                mask_u32 != 0 && (ip_u32 & mask_u32) == (u32::from(local_ip) & mask_u32)
            });
            if exact_subnet {
                0u8
            } else {
                let same_24 = local_subnets
                    .iter()
                    .any(|&(local_ip, _)| ip.octets()[..3] == local_ip.octets()[..3]);
                if same_24 {
                    1u8
                } else {
                    2u8
                }
            }
        }
        IpAddr::V6(_) => 3u8,
    });
    deduped
}

/// Drops the copies of a beacon that arrive over several interfaces, by multicast and by broadcast,
/// before the signature check. Only verified beacons are remembered, so a forged one cannot
/// suppress the real one.
#[derive(Default)]
struct BeaconFilter {
    last: HashMap<NodeId, (Vec<u8>, HashSet<IpAddr>)>,
}

impl BeaconFilter {
    const MAX_NODES: usize = 256;
    const MAX_SOURCES: usize = 16;

    /// True if this beacon is authentic and new, or known but seen from a new source address.
    fn accept(&mut self, raw: &[u8], pkt: &LanBeaconPacket, src: IpAddr) -> bool {
        if let Some((known, sources)) = self.last.get_mut(&pkt.node_id) {
            if known == raw {
                return sources.len() < Self::MAX_SOURCES && sources.insert(src);
            }
        }
        if !verify_lan_beacon(pkt) {
            return false;
        }
        if self.last.len() >= Self::MAX_NODES {
            self.last.clear();
        }
        self.last
            .insert(pkt.node_id, (raw.to_vec(), HashSet::from([src])));
        true
    }
}

/// This host's addresses, listed again at most every `REFRESH`.
#[derive(Default)]
struct LocalIps {
    listed: Option<(Instant, HashSet<IpAddr>)>,
}

impl LocalIps {
    const REFRESH: Duration = Duration::from_secs(10);

    fn contains(&mut self, ip: IpAddr) -> bool {
        if ip.is_loopback() {
            return true;
        }
        if !matches!(&self.listed, Some((at, _)) if at.elapsed() < Self::REFRESH) {
            let ips = if_addrs::get_if_addrs()
                .map(|ifaces| ifaces.into_iter().map(|i| i.ip()).collect())
                .unwrap_or_default();
            self.listed = Some((Instant::now(), ips));
        }
        matches!(&self.listed, Some((_, ips)) if ips.contains(&ip))
    }
}

fn build_lan_udp_socket() -> Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    sock.set_reuse_port(true)?;
    sock.set_broadcast(true)?;
    let _ = sock.set_multicast_loop_v4(true);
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
        let _ = sock.join_multicast_v4(&LAN_MULTICAST_V4, &Ipv4Addr::LOCALHOST);
    }

    let std_udp: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_udp)?)
}

fn build_signed_lan_beacon(
    identity: &NodeIdentity,
    alias: &str,
    quic_port: u16,
) -> Result<Vec<u8>> {
    let timestamp_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn beacon_copies_are_dropped_and_forgeries_cannot_block_the_real_one() {
        let id = NodeIdentity::generate().unwrap();
        let raw = build_signed_lan_beacon(&id, "a", 41777).unwrap();
        let pkt: LanBeaconPacket = postcard::from_bytes(&raw).unwrap();
        let (eth, wifi): (IpAddr, IpAddr) =
            ("10.0.0.2".parse().unwrap(), "10.0.1.2".parse().unwrap());
        let mut filter = BeaconFilter::default();

        let mut forged = pkt.clone();
        forged.quic_port = 1;
        let forged_raw = postcard::to_allocvec(&forged).unwrap();
        assert!(!filter.accept(&forged_raw, &forged, eth));
        assert!(!filter.accept(&forged_raw, &forged, eth), "still refused");

        assert!(filter.accept(&raw, &pkt, eth));
        assert!(!filter.accept(&raw, &pkt, eth), "a copy");
        assert!(filter.accept(&raw, &pkt, wifi), "another route to the peer");
        assert!(!filter.accept(&forged_raw, &forged, eth));

        let moved = build_signed_lan_beacon(&id, "a", 41999).unwrap();
        let moved_pkt: LanBeaconPacket = postcard::from_bytes(&moved).unwrap();
        assert!(filter.accept(&moved, &moved_pkt, eth), "changed beacon");
    }

    #[test]
    fn prioritize_lan_addrs_prefers_shared_subnet_over_docker_and_p2p_nics() {
        let local = vec![(
            Ipv4Addr::new(192, 168, 2, 15),
            Ipv4Addr::new(255, 255, 255, 0),
        )];
        let candidates: Vec<SocketAddr> = vec![
            "[2001:db8::5]:41777".parse().unwrap(),
            "172.17.0.1:41777".parse().unwrap(),
            "10.42.0.1:41777".parse().unwrap(),
            "192.168.2.44:41777".parse().unwrap(),
            "192.168.2.44:41777".parse().unwrap(), // duplicate
        ];
        let ordered = prioritize_lan_addrs(candidates, &local);
        assert_eq!(ordered.len(), 4);
        assert_eq!(ordered[0], "192.168.2.44:41777".parse().unwrap());
        assert_eq!(ordered[3], "[2001:db8::5]:41777".parse().unwrap());
    }
}
