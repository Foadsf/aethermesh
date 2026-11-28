use anyhow::Result;
use windows::core::HSTRING;
use windows::Devices::WiFiDirect::{
    WiFiDirectAdvertisementListenStateDiscoverability, WiFiDirectAdvertisementPublisher,
};
use windows::Security::Credentials::PasswordCredential;

/// Holds the active WinRT Autonomous P2P Legacy AP publisher alive until dropped.
pub struct WindowsWifiHost {
    publisher: WiFiDirectAdvertisementPublisher,
    pub ssid: String,
    pub passphrase: String,
    pub host_ip: String,
}

impl WindowsWifiHost {
    pub fn start(ssid: &str, passphrase: &str) -> Result<Self> {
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

        Ok(Self {
            publisher,
            ssid: ssid.to_string(),
            passphrase: passphrase.to_string(),
            host_ip: "192.168.137.1".to_string(),
        })
    }
}

impl Drop for WindowsWifiHost {
    fn drop(&mut self) {
        let _ = self.publisher.Stop();
    }
}
