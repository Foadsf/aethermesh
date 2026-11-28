use anyhow::Result;
use bluer::adv::{Advertisement, AdvertisementHandle};
use bluer::gatt::local::{
    Application, ApplicationHandle, Characteristic, CharacteristicWrite, CharacteristicWriteMethod,
    Service,
};
use bluer::{Adapter, AdapterEvent, Address};
use futures::StreamExt;
use mesh_core::wire::{MESH_RX_CHAR_UUID, MESH_SERVICE_UUID};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use uuid::Uuid;

/// Keeps BlueZ GATT server, advertising handle, and central peer connections alive on Linux.
pub struct LinuxBleHandle {
    adapter: Adapter,
    _gatt_handle: ApplicationHandle,
    _adv_handle: AdvertisementHandle,
    peers: Arc<RwLock<HashMap<Address, bluer::gatt::remote::Characteristic>>>,
}

impl LinuxBleHandle {
    pub async fn start(on_rx: impl Fn(Vec<u8>) + Send + Sync + 'static) -> Result<Arc<Self>> {
        let session = bluer::Session::new().await?;
        let adapter = session.default_adapter().await?;
        adapter.set_powered(true).await?;

        let svc_uuid = Uuid::parse_str(MESH_SERVICE_UUID)?;
        let rx_uuid = Uuid::parse_str(MESH_RX_CHAR_UUID)?;
        let cb = Arc::new(on_rx);

        // 1. Peripheral role: register GATT server & start BLE advertising.
        let app = Application {
            services: vec![Service {
                uuid: svc_uuid,
                primary: true,
                characteristics: vec![Characteristic {
                    uuid: rx_uuid,
                    write: Some(CharacteristicWrite {
                        write_without_response: true,
                        method: CharacteristicWriteMethod::Fun(Box::new(move |val, _| {
                            let cb = cb.clone();
                            Box::pin(async move {
                                cb(val);
                                Ok(())
                            })
                        })),
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        };

        let gatt_handle = adapter.serve_gatt_application(app).await?;
        let adv_handle = adapter
            .advertise(Advertisement {
                service_uuids: [svc_uuid].into_iter().collect(),
                discoverable: Some(true),
                ..Default::default()
            })
            .await?;

        let peers: Arc<RwLock<HashMap<Address, bluer::gatt::remote::Characteristic>>> =
            Arc::new(RwLock::new(HashMap::new()));

        // 2. Central role: discover nearby AetherMesh peripherals and cache their RX characteristic.
        let scan_adapter = adapter.clone();
        let scan_peers = peers.clone();
        tokio::spawn(async move {
            if let Ok(mut events) = scan_adapter.discover_devices().await {
                while let Some(evt) = events.next().await {
                    if let AdapterEvent::DeviceAdded(addr) = evt {
                        if scan_peers.read().await.contains_key(&addr) {
                            continue;
                        }
                        let Ok(dev) = scan_adapter.device(addr) else {
                            continue;
                        };
                        let uuids = dev.uuids().await.ok().flatten().unwrap_or_default();
                        if !uuids.contains(&svc_uuid) {
                            continue;
                        }
                        if !dev.is_connected().await.unwrap_or(false)
                            && dev.connect().await.is_err()
                        {
                            continue;
                        }
                        if let Ok(services) = dev.services().await {
                            for svc in services {
                                if svc.uuid().await.ok() == Some(svc_uuid) {
                                    if let Ok(chars) = svc.characteristics().await {
                                        for ch in chars {
                                            if ch.uuid().await.ok() == Some(rx_uuid) {
                                                scan_peers.write().await.insert(addr, ch);
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });

        Ok(Arc::new(Self {
            adapter,
            _gatt_handle: gatt_handle,
            _adv_handle: adv_handle,
            peers,
        }))
    }

    pub fn adapter(&self) -> &Adapter {
        &self.adapter
    }

    /// Writes a framed BLE chunk (Write Without Response) to every connected AetherMesh peer.
    pub async fn broadcast_chunk(&self, chunk: &[u8]) {
        let targets: Vec<(Address, bluer::gatt::remote::Characteristic)> = self
            .peers
            .read()
            .await
            .iter()
            .map(|(a, c)| (*a, c.clone()))
            .collect();

        let mut stale = Vec::new();
        for (addr, ch) in targets {
            if ch.write(chunk).await.is_err() {
                stale.push(addr);
            }
        }
        if !stale.is_empty() {
            let mut map = self.peers.write().await;
            for addr in stale {
                map.remove(&addr);
            }
        }
    }
}
