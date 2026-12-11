use anyhow::{anyhow, Result};
use if_addrs::{IfAddr, Interface};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Duration;
use zbus::zvariant::{OwnedObjectPath, Value};
use zbus::{Connection, Proxy};

const WPA_DEST: &str = "fi.w1.wpa_supplicant1";
const WPA_ROOT_PATH: &str = "/fi/w1/wpa_supplicant1";
const WPA_ROOT_IFACE: &str = "fi.w1.wpa_supplicant1";
const WPA_P2P_IFACE: &str = "fi.w1.wpa_supplicant1.Interface.P2PDevice";
const WPA_GROUP_IFACE: &str = "fi.w1.wpa_supplicant1.Group";
/// How long to wait for the new group object to materialise (TR-12).
const GROUP_POLL_TIMEOUT: Duration = Duration::from_secs(5);
const GROUP_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Selects the P2P Group Owner's real IPv4 address from the local interfaces
/// (TR-12): prefer an interface created for the P2P group (`p2p-*`, the name
/// wpa_supplicant assigns), then any address in the usual GO subnet
/// 192.168.49.0/24, then any other private IPv4 address. Never returns a
/// hardcoded address — `None` means the caller must fail, not guess.
pub fn select_go_ipv4(ifaces: &[Interface]) -> Option<Ipv4Addr> {
    let is_p2p_iface = |name: &str| name.starts_with("p2p-") || name.contains("p2p");
    // 1. A P2P interface with a private address.
    for iface in ifaces {
        if is_p2p_iface(&iface.name) {
            if let IfAddr::V4(v4) = &iface.addr {
                if !iface.is_loopback() && v4.ip.is_private() {
                    return Some(v4.ip);
                }
            }
        }
    }
    // 2. Any address in the usual GO subnet 192.168.49.0/24.
    for iface in ifaces {
        if let IfAddr::V4(v4) = &iface.addr {
            let ip = v4.ip;
            let o = ip.octets();
            if !iface.is_loopback() && ip.is_private() && o[0] == 192 && o[1] == 168 && o[2] == 49 {
                return Some(ip);
            }
        }
    }
    // 3. Any other private address.
    for iface in ifaces {
        if let IfAddr::V4(v4) = &iface.addr {
            if !iface.is_loopback() && v4.ip.is_private() {
                return Some(v4.ip);
            }
        }
    }
    None
}

async fn current_group(conn: &Connection, iface_path: &OwnedObjectPath) -> Result<OwnedObjectPath> {
    let iface_proxy = Proxy::new(
        conn,
        WPA_DEST,
        iface_path.clone(),
        "fi.w1.wpa_supplicant1.Interface",
    )
    .await?;
    let group_path: OwnedObjectPath = iface_proxy.get_property("CurrentGroup").await?;
    Ok(group_path)
}

async fn remove_group(
    conn: &Connection,
    iface_path: &OwnedObjectPath,
    group_path: &OwnedObjectPath,
) {
    if let Ok(p2p) = Proxy::new(conn, WPA_DEST, iface_path.clone(), WPA_P2P_IFACE).await {
        let _ = p2p.call_method("GroupRemove", &(group_path,)).await;
    }
}

/// Creates an Autonomous Wi-Fi Direct Group Owner (P2P-GO) on Linux via `wpa_supplicant` D-Bus.
/// Any OS (Android, iOS via NEHotspotConfigurationManager, Windows, macOS, Linux) can join
/// using the returned `(ssid, passphrase, host_ip)`.
pub async fn start_linux_p2p_go() -> Result<(String, String, String)> {
    let conn = Connection::system().await?;
    let root = Proxy::new(&conn, WPA_DEST, WPA_ROOT_PATH, WPA_ROOT_IFACE).await?;
    let ifaces: Vec<OwnedObjectPath> = root
        .get_property("Interfaces")
        .await
        .map_err(|e| anyhow!("failed to query wpa_supplicant interfaces: {e}"))?;
    if ifaces.is_empty() {
        return Err(anyhow!("no Wi-Fi interfaces managed by wpa_supplicant"));
    }

    // TR-12: try each interface in turn instead of blindly using the first
    // one — the first interface may not be P2P-capable.
    let mut last_err: Option<anyhow::Error> = None;
    let mut created: Option<(OwnedObjectPath, OwnedObjectPath)> = None;
    for iface_path in &ifaces {
        // Remember the group that was active before GroupAdd, so the poll
        // below can tell the new group apart from a stale previous one.
        let prev_group = current_group(&conn, iface_path).await.ok();
        let p2p = match Proxy::new(&conn, WPA_DEST, iface_path.clone(), WPA_P2P_IFACE).await {
            Ok(p) => p,
            Err(e) => {
                last_err = Some(anyhow!("{e}"));
                continue;
            }
        };
        let mut args: HashMap<&str, Value<'_>> = HashMap::new();
        args.insert("persistent", Value::from(false));
        match p2p.call_method("GroupAdd", &(args,)).await {
            Ok(_) => {
                // TR-12: poll CurrentGroup until it changes to a new group
                // object instead of guessing with a fixed 600 ms sleep.
                let deadline = tokio::time::Instant::now() + GROUP_POLL_TIMEOUT;
                loop {
                    match current_group(&conn, iface_path).await {
                        Ok(group_path)
                            if group_path.as_str() != "/"
                                && Some(&group_path) != prev_group.as_ref() =>
                        {
                            created = Some((iface_path.clone(), group_path));
                            break;
                        }
                        _ => {
                            if tokio::time::Instant::now() >= deadline {
                                break;
                            }
                            tokio::time::sleep(GROUP_POLL_INTERVAL).await;
                        }
                    }
                }
                if created.is_some() {
                    break;
                }
                // GroupAdd succeeded but no new group appeared: try once
                // more to read the group, and remove it if it did show up
                // late, instead of leaking it on the next interface.
                if let Ok(late) = current_group(&conn, iface_path).await {
                    if late.as_str() != "/" && Some(&late) != prev_group.as_ref() {
                        remove_group(&conn, iface_path, &late).await;
                    }
                }
                last_err = Some(anyhow!(
                    "P2P group did not materialise within {GROUP_POLL_TIMEOUT:?}"
                ));
            }
            Err(e) => {
                last_err = Some(anyhow!("wpa_supplicant P2P GroupAdd failed: {e}"));
                continue;
            }
        }
    }
    let Some((iface_path, group_path)) = created else {
        return Err(last_err.unwrap_or_else(|| anyhow!("no P2P-capable Wi-Fi interface found")));
    };

    let group = Proxy::new(&conn, WPA_DEST, group_path.clone(), WPA_GROUP_IFACE).await?;
    let ssid_bytes: Vec<u8> = group.get_property("SSID").await.unwrap_or_default();
    let passphrase: String = group.get_property("Passphrase").await.unwrap_or_default();

    let ssid = String::from_utf8_lossy(&ssid_bytes).into_owned();
    if ssid.is_empty() || passphrase.is_empty() {
        // TR-12: remove the group on error instead of leaking it.
        remove_group(&conn, &iface_path, &group_path).await;
        return Err(anyhow!(
            "P2P-GO started but SSID/Passphrase unavailable on D-Bus"
        ));
    }

    // TR-12: return the group interface's real IPv4 address, never the
    // hardcoded 192.168.49.1 — wpa_supplicant may assign a different subnet.
    let host_ip = match if_addrs::get_if_addrs() {
        Ok(ifaces) => select_go_ipv4(&ifaces),
        Err(_) => None,
    };
    let Some(host_ip) = host_ip else {
        remove_group(&conn, &iface_path, &group_path).await;
        return Err(anyhow!(
            "P2P-GO started but no group IPv4 address found on any interface"
        ));
    };

    Ok((ssid, passphrase, host_ip.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use if_addrs::{IfOperStatus, Ifv4Addr};

    fn iface(name: &str, ip: Ipv4Addr) -> Interface {
        Interface {
            name: name.to_string(),
            addr: IfAddr::V4(Ifv4Addr {
                ip,
                netmask: Ipv4Addr::new(255, 255, 255, 0),
                prefixlen: 24,
                broadcast: Some(Ipv4Addr::new(192, 168, 49, 255)),
            }),
            index: Some(2),
            oper_status: IfOperStatus::Up,
            is_p2p: false,
        }
    }

    #[test]
    fn go_ip_prefers_the_p2p_interface_then_the_go_subnet() {
        let ifaces = vec![
            iface("wlan0", Ipv4Addr::new(192, 168, 1, 10)),
            iface("p2p-wlan0-0", Ipv4Addr::new(192, 168, 49, 1)),
        ];
        assert_eq!(
            select_go_ipv4(&ifaces),
            Some(Ipv4Addr::new(192, 168, 49, 1))
        );
        // Without a p2p-* interface, the 192.168.49.0/24 address still wins
        // over an unrelated private address.
        let ifaces = vec![
            iface("wlan0", Ipv4Addr::new(192, 168, 1, 10)),
            iface("eth0", Ipv4Addr::new(192, 168, 49, 7)),
        ];
        assert_eq!(
            select_go_ipv4(&ifaces),
            Some(Ipv4Addr::new(192, 168, 49, 7))
        );
        // A non-default GO subnet (e.g. 192.168.43.x) is returned as-is —
        // never replaced by the hardcoded 192.168.49.1.
        let ifaces = vec![iface("p2p-wlan0-0", Ipv4Addr::new(192, 168, 43, 5))];
        assert_eq!(
            select_go_ipv4(&ifaces),
            Some(Ipv4Addr::new(192, 168, 43, 5))
        );
        // No private address at all: fail instead of guessing.
        assert_eq!(select_go_ipv4(&[]), None);
    }
}
