use mesh_core::wire::RadioCaps;

#[cfg(target_os = "linux")]
pub mod linux_ble;

#[cfg(target_os = "linux")]
pub mod linux_wifi;

#[cfg(target_os = "windows")]
pub mod windows_wifi;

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
