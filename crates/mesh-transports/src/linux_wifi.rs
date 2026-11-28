use anyhow::{anyhow, Result};
use std::collections::HashMap;
use zbus::zvariant::{OwnedObjectPath, Value};
use zbus::{Connection, Proxy};

const WPA_DEST: &str = "fi.w1.wpa_supplicant1";
const WPA_ROOT_PATH: &str = "/fi/w1/wpa_supplicant1";
const WPA_ROOT_IFACE: &str = "fi.w1.wpa_supplicant1";
const WPA_P2P_IFACE: &str = "fi.w1.wpa_supplicant1.Interface.P2PDevice";
const WPA_GROUP_IFACE: &str = "fi.w1.wpa_supplicant1.Group";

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

    let iface_path = ifaces
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("no Wi-Fi interfaces managed by wpa_supplicant"))?;

    let p2p = Proxy::new(&conn, WPA_DEST, iface_path.clone(), WPA_P2P_IFACE).await?;
    let mut args: HashMap<&str, Value<'_>> = HashMap::new();
    args.insert("persistent", Value::from(false));

    p2p.call_method("GroupAdd", &(args,))
        .await
        .map_err(|e| anyhow!("wpa_supplicant P2P GroupAdd failed: {e}"))?;

    // Allow wpa_supplicant a short window to materialize the autonomous group object.
    tokio::time::sleep(std::time::Duration::from_millis(600)).await;

    let iface_proxy = Proxy::new(
        &conn,
        WPA_DEST,
        iface_path,
        "fi.w1.wpa_supplicant1.Interface",
    )
    .await?;

    let group_path: OwnedObjectPath = iface_proxy
        .get_property("CurrentGroup")
        .await
        .map_err(|e| anyhow!("failed to read active P2P group: {e}"))?;

    let group = Proxy::new(&conn, WPA_DEST, group_path, WPA_GROUP_IFACE).await?;
    let ssid_bytes: Vec<u8> = group.get_property("SSID").await.unwrap_or_default();
    let passphrase: String = group.get_property("Passphrase").await.unwrap_or_default();

    let ssid = String::from_utf8_lossy(&ssid_bytes).into_owned();
    if ssid.is_empty() || passphrase.is_empty() {
        return Err(anyhow!(
            "P2P-GO started but SSID/Passphrase unavailable on D-Bus"
        ));
    }

    Ok((ssid, passphrase, "192.168.49.1".to_string()))
}
