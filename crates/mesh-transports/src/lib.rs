use mesh_core::wire::RadioCaps;

#[cfg(target_os = "linux")]
pub mod linux_ble;

#[cfg(target_os = "linux")]
pub mod linux_wifi;

#[cfg(target_os = "windows")]
pub mod windows_wifi;

/// Minimum WPA2 passphrase length, and the maximum a WPA2 passphrase may
/// have (TR-13).
pub const MIN_WIFI_PASSPHRASE_LEN: usize = 8;
pub const MAX_WIFI_PASSPHRASE_LEN: usize = 63;
/// SSID length bounds (TR-13).
pub const MAX_WIFI_SSID_LEN: usize = 32;
/// Minimum number of distinct characters in a host passphrase, so a
/// passphrase is not trivially brute-forceable (TR-13).
pub const MIN_WIFI_PASSPHRASE_DISTINCT_CHARS: usize = 4;

/// Validates Wi-Fi host credentials (TR-13): a non-empty SSID of at most 32
/// characters, and a passphrase of 8–63 characters with at least
/// `MIN_WIFI_PASSPHRASE_DISTINCT_CHARS` distinct characters. Called by
/// `WindowsWifiHost::start` (and available to the Linux P2P-GO path); the
/// Linux path reads its credentials from wpa_supplicant instead.
pub fn validate_wifi_host_credentials(ssid: &str, passphrase: &str) -> anyhow::Result<()> {
    if ssid.is_empty() || ssid.chars().count() > MAX_WIFI_SSID_LEN {
        return Err(anyhow::anyhow!(
            "Wi-Fi SSID must be 1..={MAX_WIFI_SSID_LEN} characters"
        ));
    }
    let len = passphrase.chars().count();
    if !(MIN_WIFI_PASSPHRASE_LEN..=MAX_WIFI_PASSPHRASE_LEN).contains(&len) {
        return Err(anyhow::anyhow!(
            "Wi-Fi passphrase must be {MIN_WIFI_PASSPHRASE_LEN}..={MAX_WIFI_PASSPHRASE_LEN} characters"
        ));
    }
    let distinct: std::collections::HashSet<char> = passphrase.chars().collect();
    if distinct.len() < MIN_WIFI_PASSPHRASE_DISTINCT_CHARS {
        return Err(anyhow::anyhow!(
            "Wi-Fi passphrase has too little entropy (fewer than {MIN_WIFI_PASSPHRASE_DISTINCT_CHARS} distinct characters)"
        ));
    }
    Ok(())
}

/// Generates Wi-Fi host credentials with at least 128 bits of entropy
/// (TR-13): a 64-bit SSID suffix and a 128-bit passphrase (32 hex chars).
/// Callers must use this instead of a single `rand::random::<u32>()`
/// passphrase (32 bits of entropy, offline-brute-forceable) — the production
/// caller in `mesh-ffi` currently generates the latter and must switch.
pub fn generate_wifi_host_credentials() -> (String, String) {
    let suffix: u64 = rand::random();
    let pass: [u8; 16] = rand::random();
    let passphrase: String = pass.iter().map(|b| format!("{b:02x}")).collect();
    (format!("DIRECT-AETHER-{suffix:016X}"), passphrase)
}

/// Probes desktop OS radio capabilities with safe defaults.
pub fn detect_desktop_caps() -> RadioCaps {
    #[cfg(target_os = "linux")]
    {
        RadioCaps {
            wifi_aware: false,
            wifi_direct_go: true,
            soft_ap_client: true,
            battery_tier: 2,
        }
    }
    #[cfg(target_os = "windows")]
    {
        RadioCaps {
            wifi_aware: false,
            wifi_direct_go: true,
            soft_ap_client: true,
            battery_tier: 2,
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        RadioCaps {
            wifi_aware: false,
            wifi_direct_go: false,
            soft_ap_client: true,
            battery_tier: 2,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_credential_validation_rejects_weak_credentials() {
        assert!(validate_wifi_host_credentials("DIRECT-AETHER-01", "a1b2c3d4e5").is_ok());
        // Empty / too-long SSID.
        assert!(validate_wifi_host_credentials("", "a1b2c3d4e5").is_err());
        assert!(validate_wifi_host_credentials(&"x".repeat(33), "a1b2c3d4e5").is_err());
        // Passphrase too short (the old caller generated "aether-{:08x}",
        // 15 chars — long enough, but see the entropy test below; a 7-char
        // passphrase must be rejected).
        assert!(validate_wifi_host_credentials("ssid", "short").is_err());
        assert!(validate_wifi_host_credentials("ssid", "1234567").is_err());
        // Too long for WPA2.
        assert!(validate_wifi_host_credentials("ssid", &"a1".repeat(40)).is_err());
        // Low entropy: one distinct character repeated.
        assert!(validate_wifi_host_credentials("ssid", "aaaaaaaa").is_err());
        assert!(validate_wifi_host_credentials("ssid", "abababab").is_err());
    }

    #[test]
    fn generated_host_credentials_carry_at_least_128_bits() {
        let (ssid1, pass1) = generate_wifi_host_credentials();
        let (ssid2, pass2) = generate_wifi_host_credentials();
        // 32 hex chars = 128 bits.
        assert_eq!(pass1.len(), 32);
        assert!(pass1.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(pass1, pass2, "passphrases must differ between calls");
        assert_ne!(ssid1, ssid2, "SSID suffixes must differ between calls");
        assert!(validate_wifi_host_credentials(&ssid1, &pass1).is_ok());
    }
}
