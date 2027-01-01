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
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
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
                                let mut v4_addrs = Vec::new();
                                let mut v6_addrs = Vec::new();
                                for scoped in info.get_addresses() {
                                    match scoped.to_ip_addr() {
                                        IpAddr::V4(ip) if !ip.is_link_local() => {
                                            v4_addrs.push(SocketAddr::new(IpAddr::V4(ip), port));
                                        }
                                        IpAddr::V6(ip)
                                            if !ip.is_unspecified()
                                                && (ip.segments()[0] & 0xffc0) != 0xfe80 =>
                                        {
                                            v6_addrs.push(SocketAddr::new(IpAddr::V6(ip), port));
                                        }
                                        _ => {}
                                    }
                                }
                                v4_addrs.extend(v6_addrs);
                                let addrs = v4_addrs;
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
                while let Ok((n, src)) = rx_sock.recv_from(&mut buf).await {
                    let Ok(pkt) = postcard::from_bytes::<LanBeaconPacket>(&buf[..n]) else {
                        continue;
                    };
                    if pkt.node_id == my_id || !verify_lan_beacon(&pkt) {
                        continue;
                    }
                    let mut addrs = vec![SocketAddr::new(src.ip(), pkt.quic_port)];
                    // If the peer is another profile co-located on this same host, also offer
                    // localhost fallback in case a host firewall filters hairpin traffic on LAN IP.
                    if is_local_ip(src.ip()) {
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

            // Periodic announcer task (re-enumerates local interfaces on every tick)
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
            tasks.push(tx_task.abort_handle());
        }

        Ok(Self { mdns, tasks })
    }
}

fn is_local_ip(ip: IpAddr) -> bool {
    if ip.is_loopback() {
        return true;
    }
    if_addrs::get_if_addrs()
        .map(|ifaces| ifaces.into_iter().any(|i| i.ip() == ip))
        .unwrap_or(false)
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
