use anyhow::Result;
use bluer::adv::{Advertisement, AdvertisementHandle};
use bluer::gatt::local::{
    Application, ApplicationHandle, Characteristic, CharacteristicWrite, CharacteristicWriteMethod,
    ReqError, Service,
};
use bluer::{Adapter, AdapterEvent, Address};
use futures::StreamExt;
use mesh_core::wire::{MESH_RX_CHAR_UUID, MESH_SERVICE_UUID};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, RwLock};
use uuid::Uuid;

/// Maximum number of cached BLE peers (TR-14). The old code grew the map
/// with every new BLE address (address rotation creates new entries) and
/// pruned only on write failure.
pub const MAX_BLE_PEERS: usize = 64;
/// Peer entries idle longer than this are pruned (TR-14).
const BLE_PEER_TTL: Duration = Duration::from_secs(300);
/// Largest single GATT write accepted (TR-14). Mesh BLE frames are at most a
/// few hundred bytes; anything larger is abuse, not a frame.
pub const MAX_BLE_WRITE_BYTES: usize = 1024;
/// Consecutive failed writes before a peer is evicted (TR-16). A single
/// failure — a transient radio error, or a chunk larger than the peer's
/// negotiated MTU — must not evict a healthy peer.
const MAX_WRITE_FAILURES: u32 = 3;
/// Write rate limit (TR-14): burst allowance plus sustained writes/second.
const WRITE_BURST: u32 = 50;
const WRITE_RATE_PER_SEC: f64 = 20.0;

struct BlePeer {
    ch: bluer::gatt::remote::Characteristic,
    /// Negotiated ATT MTU learned from the peer's inbound writes, if any.
    mtu: Option<usize>,
    consecutive_failures: u32,
    last_seen: Instant,
}

/// Usable ATT payload for a negotiated MTU: the ATT header is 3 bytes (TR-16).
pub fn payload_capacity_for_mtu(mtu: usize) -> usize {
    mtu.saturating_sub(3)
}

/// Whether a chunk fits the peer's negotiated MTU (TR-16).
pub fn chunk_fits_mtu(chunk_len: usize, mtu: usize) -> bool {
    chunk_len <= payload_capacity_for_mtu(mtu)
}

/// Per-peer write rate limiter (TR-14): token bucket with a burst allowance,
/// refilled at `rate_per_sec`. Flooding unauthenticated writes must not be
/// able to spawn unbounded engine ingest work.
pub struct BleWriteGate {
    burst: f64,
    rate_per_sec: f64,
    peers: HashMap<Address, (f64, Instant)>,
}

impl BleWriteGate {
    pub fn new(burst: u32, rate_per_sec: f64) -> Self {
        Self {
            burst: burst as f64,
            rate_per_sec,
            peers: HashMap::new(),
        }
    }

    pub fn allow(&mut self, peer: Address, now: Instant) -> bool {
        let (tokens, last) = self.peers.entry(peer).or_insert((self.burst, now));
        let elapsed = now.duration_since(*last).as_secs_f64();
        *tokens = (*tokens + elapsed * self.rate_per_sec).min(self.burst);
        *last = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }
}

/// Keeps BlueZ GATT server, advertising handle, and central peer connections alive on Linux.
pub struct LinuxBleHandle {
    adapter: Adapter,
    _gatt_handle: ApplicationHandle,
    _adv_handle: AdvertisementHandle,
    peers: Arc<RwLock<HashMap<Address, BlePeer>>>,
}

impl LinuxBleHandle {
    pub async fn start(on_rx: impl Fn(Vec<u8>) + Send + Sync + 'static) -> Result<Arc<Self>> {
        let session = bluer::Session::new().await?;
        let adapter = session.default_adapter().await?;
        adapter.set_powered(true).await?;

        let svc_uuid = Uuid::parse_str(MESH_SERVICE_UUID)?;
        let rx_uuid = Uuid::parse_str(MESH_RX_CHAR_UUID)?;
        let cb = Arc::new(on_rx);

        let peers: Arc<RwLock<HashMap<Address, BlePeer>>> = Arc::new(RwLock::new(HashMap::new()));
        let write_gate = Arc::new(Mutex::new(BleWriteGate::new(
            WRITE_BURST,
            WRITE_RATE_PER_SEC,
        )));

        // 1. Peripheral role: register GATT server & start BLE advertising.
        //
        // TR-14: writes to the RX characteristic now require encrypted,
        // authenticated LE Secure Connections pairing
        // (`encrypt_authenticated_write`). The old code accepted writes from
        // any nearby device with no authentication at all. Note this is a
        // deliberate interop change: unpaired peers can no longer write;
        // envelope-level Ed25519 verification still applies on top.
        let gate_cb = write_gate.clone();
        let peers_cb = peers.clone();
        let app = Application {
            services: vec![Service {
                uuid: svc_uuid,
                primary: true,
                characteristics: vec![Characteristic {
                    uuid: rx_uuid,
                    write: Some(CharacteristicWrite {
                        write_without_response: true,
                        encrypt_authenticated_write: true,
                        method: CharacteristicWriteMethod::Fun(Box::new(move |val, req| {
                            let cb = cb.clone();
                            let gate_cb = gate_cb.clone();
                            let peers_cb = peers_cb.clone();
                            Box::pin(async move {
                                let addr = req.device_address;
                                // TR-16: learn the peer's negotiated MTU from
                                // its writes so outbound chunks can be sized
                                // (and oversized chunks skipped, not treated
                                // as peer loss).
                                let mtu = req.mtu as usize;
                                {
                                    let mut map = peers_cb.write().await;
                                    if let Some(peer) = map.get_mut(&addr) {
                                        peer.mtu = Some(mtu);
                                        peer.last_seen = Instant::now();
                                    }
                                }
                                // TR-14: size + rate limits on unauthenticated
                                // (pre-envelope) writes.
                                if val.len() > MAX_BLE_WRITE_BYTES {
                                    return Err(ReqError::InvalidValueLength);
                                }
                                let allowed = {
                                    let mut gate = gate_cb.lock().await;
                                    gate.allow(addr, Instant::now())
                                };
                                if !allowed {
                                    return Err(ReqError::Failed);
                                }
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

        // 2. Central role: discover nearby AetherMesh peripherals and cache their RX characteristic.
        let scan_adapter = adapter.clone();
        let scan_peers = peers.clone();
        tokio::spawn(async move {
            if let Ok(mut events) = scan_adapter.discover_devices().await {
                while let Some(evt) = events.next().await {
                    if let AdapterEvent::DeviceAdded(addr) = evt {
                        {
                            let map = scan_peers.read().await;
                            if map.contains_key(&addr) {
                                continue;
                            }
                            // TR-14: bound the peer map; do not connect to
                            // yet another device once it is full.
                            if map.len() >= MAX_BLE_PEERS {
                                continue;
                            }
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
                                                let mut map = scan_peers.write().await;
                                                // TR-14: expire stale entries
                                                // and enforce the cap on insert.
                                                map.retain(|_, p| {
                                                    p.last_seen.elapsed() < BLE_PEER_TTL
                                                });
                                                if map.len() >= MAX_BLE_PEERS {
                                                    break;
                                                }
                                                map.insert(
                                                    addr,
                                                    BlePeer {
                                                        ch,
                                                        mtu: None,
                                                        consecutive_failures: 0,
                                                        last_seen: Instant::now(),
                                                    },
                                                );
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

    pub async fn peer_count(&self) -> usize {
        self.peers.read().await.len()
    }

    /// Writes a framed BLE chunk (Write Without Response) to every connected AetherMesh peer.
    pub async fn broadcast_chunk(&self, chunk: &[u8]) {
        // Prune stale peers first (TR-14).
        {
            let mut map = self.peers.write().await;
            map.retain(|_, p| p.last_seen.elapsed() < BLE_PEER_TTL);
        }
        let targets: Vec<(Address, bluer::gatt::remote::Characteristic, Option<usize>)> = self
            .peers
            .read()
            .await
            .iter()
            .map(|(a, p)| (*a, p.ch.clone(), p.mtu))
            .collect();

        // TR-16: a chunk larger than a peer's negotiated MTU is skipped for
        // that peer (it would fail the write) without counting as a failure
        // or evicting the peer; only repeated genuine write failures evict.
        let mut failed: Vec<(Address, bool)> = Vec::new();
        for (addr, ch, mtu) in targets {
            if let Some(mtu) = mtu {
                if !chunk_fits_mtu(chunk.len(), mtu) {
                    continue;
                }
            }
            if ch.write(chunk).await.is_err() {
                failed.push((addr, true));
            } else {
                failed.push((addr, false));
            }
        }
        if !failed.is_empty() {
            let mut map = self.peers.write().await;
            for (addr, is_err) in failed {
                if let Some(peer) = map.get_mut(&addr) {
                    if is_err {
                        peer.consecutive_failures += 1;
                        if peer.consecutive_failures >= MAX_WRITE_FAILURES {
                            map.remove(&addr);
                        }
                    } else {
                        peer.consecutive_failures = 0;
                        peer.last_seen = Instant::now();
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bluer::Address;

    #[test]
    fn write_gate_limits_floods_and_refills() {
        let mut gate = BleWriteGate::new(5, 20.0);
        let addr = Address::from([0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);
        let now = Instant::now();
        for _ in 0..5 {
            assert!(gate.allow(addr, now), "burst allowance");
        }
        assert!(!gate.allow(addr, now), "burst exhausted");
        // After 1 s at 20/s the bucket refills past the burst cap.
        assert!(gate.allow(addr, now + Duration::from_secs(1)));
        // A different peer has its own budget.
        let other = Address::from([0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f]);
        assert!(gate.allow(other, now));
    }

    #[test]
    fn mtu_capacity_accounts_for_the_att_header() {
        assert_eq!(payload_capacity_for_mtu(23), 20);
        assert_eq!(payload_capacity_for_mtu(517), 514);
        assert_eq!(payload_capacity_for_mtu(0), 0);
        // A 180-byte chunk + frame header does not fit a default-MTU peer.
        assert!(!chunk_fits_mtu(188, 23));
        assert!(chunk_fits_mtu(188, 517));
        assert!(chunk_fits_mtu(20, 23));
    }
}
