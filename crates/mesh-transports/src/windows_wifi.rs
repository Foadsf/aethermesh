use crate::validate_wifi_host_credentials;
use anyhow::{anyhow, bail, Result};
use std::time::Duration;
use windows::core::HSTRING;
use windows::Devices::WiFiDirect::{
    WiFiDirectAdvertisementListenStateDiscoverability, WiFiDirectAdvertisementPublisher,
    WiFiDirectAdvertisementPublisherStatus,
};
use windows::Security::Credentials::PasswordCredential;

/// How long to wait for the Legacy AP publisher to report `Started` (TR-13).
const START_TIMEOUT: Duration = Duration::from_secs(5);

/// Holds the active WinRT Autonomous P2P Legacy AP publisher alive until dropped.
pub struct WindowsWifiHost {
    publisher: WiFiDirectAdvertisementPublisher,
    pub ssid: String,
    pub passphrase: String,
    pub host_ip: String,
}

impl WindowsWifiHost {
    pub fn start(ssid: &str, passphrase: &str) -> Result<Self> {
        // TR-13: reject weak credentials instead of starting an AP with them.
        // (The sole production caller must also generate >=128-bit
        // credentials — see `mesh_transports::generate_wifi_host_credentials`
        // — a single `rand::random::<u32>()` passphrase is 32 bits and is
        // offline-brute-forceable.)
        validate_wifi_host_credentials(ssid, passphrase)?;

        let publisher = WiFiDirectAdvertisementPublisher::new()?;
        let adv = publisher.Advertisement()?;
        adv.SetIsAutonomousGroupOwnerEnabled(true)?;
        adv.SetListenStateDiscoverability(
            WiFiDirectAdvertisementListenStateDiscoverability::Normal,
        )?;

        let legacy = adv.LegacySettings()?;
        legacy.SetIsEnabled(true)?;
        legacy.SetSsid(&HSTRING::from(ssid))?;

        let cred = PasswordCredential::new()?;
        cred.SetPassword(&HSTRING::from(passphrase))?;
        legacy.SetPassphrase(&cred)?;

        publisher.Start()?;

        // TR-13: `Start()` is fire-and-forget; verify the publisher actually
        // reaches `Started` (polling with a timeout) instead of assuming the
        // AP is up, and tear it down on failure.
        let deadline = std::time::Instant::now() + START_TIMEOUT;
        loop {
            match publisher.Status() {
                Ok(WiFiDirectAdvertisementPublisherStatus::Started) => break,
                Ok(WiFiDirectAdvertisementPublisherStatus::Aborted) => {
                    let _ = publisher.Stop();
                    bail!("Wi-Fi Direct Legacy AP aborted while starting");
                }
                Ok(_) => {
                    if std::time::Instant::now() >= deadline {
                        let _ = publisher.Stop();
                        bail!(
                            "Wi-Fi Direct Legacy AP did not reach Started within {START_TIMEOUT:?}"
                        );
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) => {
                    let _ = publisher.Stop();
                    return Err(anyhow!("could not read Wi-Fi Direct publisher status: {e}"));
                }
            }
        }

        Ok(Self {
            publisher,
            ssid: ssid.to_string(),
            passphrase: passphrase.to_string(),
            // NOTE (TR-13, residual): 192.168.137.1 is the Windows ICS
            // default for the hosted network, but it is still not verified
            // against the adapter here — this crate does not enable the
            // WinRT Networking APIs needed to read the AP interface address.
            // Callers must treat it as a default, not a verified address.
            host_ip: "192.168.137.1".to_string(),
        })
    }
}

impl Drop for WindowsWifiHost {
    fn drop(&mut self) {
        let _ = self.publisher.Stop();
    }
}
