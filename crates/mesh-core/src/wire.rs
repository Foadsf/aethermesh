use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MESH_SERVICE_UUID: &str = "7A4E0001-9F1C-4B2A-8C3D-E1F2A3B4C5D6";
pub const MESH_RX_CHAR_UUID: &str = "7A4E0002-9F1C-4B2A-8C3D-E1F2A3B4C5D6";
pub const MESH_TX_CHAR_UUID: &str = "7A4E0003-9F1C-4B2A-8C3D-E1F2A3B4C5D6";
pub const WIFI_AWARE_SERVICE: &str = "_aethermesh._udp";
pub const MDNS_SERVICE_TYPE: &str = "_aethermesh._udp.local.";
pub const LAN_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 77, 77);
pub const QUIC_PORT: u16 = 41777;
pub const LAN_DISCOVERY_PORT: u16 = 41778;
pub const OVERLAY_VIRTUAL_PORT: u16 = 41777;
pub const DEFAULT_TTL: u8 = 7;
pub const BLE_CHUNK_BYTES: usize = 180;
pub const FILE_CHUNK_BYTES: usize = 32 * 1024;
pub const MAX_STREAM_FRAME_BYTES: usize = 16 * 1024 * 1024; // 16 MiB cap

pub type NodeId = [u8; 32]; // Ed25519 public key bytes
pub type MsgId = [u8; 16]; // Truncated BLAKE3 hash of canonical envelope

/// Transport tier over which a packet arrived or a peer is reachable.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum LinkKind {
    Ble = 0,
    P2pWifi = 1, // Wi-Fi Aware (NAN), Wi-Fi Direct, or Ephemeral SoftAP
    LanWifi = 2, // Router, modem, AP, extender, or wired Ethernet
    TorOnion = 3,
    I2pGarlic = 4,
    WanDirect = 5,
}

impl LinkKind {
    pub fn is_anonymous_overlay(self) -> bool {
        matches!(self, Self::TorOnion | Self::I2pGarlic)
    }

    pub fn is_local(self) -> bool {
        matches!(self, Self::Ble | Self::P2pWifi | Self::LanWifi)
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::P2pWifi,
            2 => Self::LanWifi,
            3 => Self::TorOnion,
            4 => Self::I2pGarlic,
            5 => Self::WanDirect,
            _ => Self::Ble,
        }
    }
}

/// Radio capabilities advertised during peer discovery.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct RadioCaps {
    pub wifi_aware: bool,     // Android 8+, iOS 26+, Linux NAN
    pub wifi_direct_go: bool, // Android, Windows, Linux autonomous Group Owner
    pub soft_ap_client: bool, // All platforms (incl. iOS NEHotspotConfigurationManager)
    pub battery_tier: u8,     // 0=low, 1=normal, 2=plugged-in/desktop
}

impl RadioCaps {
    /// Deterministic score for deciding which peer hosts an ephemeral P2P Wi-Fi group.
    pub fn host_score(&self) -> u16 {
        if !self.wifi_direct_go {
            return 0; // e.g., iOS cannot programmatically host a SoftAP/P2P GO
        }
        100 + (self.battery_tier as u16) * 25 + if self.wifi_aware { 10 } else { 0 }
    }
}

/// Reachable internet overlay addresses advertised by a node.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OverlayEndpoints {
    /// 56-character v3 onion hostname (e.g. "abcd...xyz.onion").
    pub onion_v3: Option<String>,
    /// Full base64 I2P Destination or ".b32.i2p" address.
    pub i2p_dest: Option<String>,
    /// Optional clearnet Iroh NodeId (ALWAYS omitted on Tor/I2P egress).
    pub iroh_id: Option<String>,
}

impl OverlayEndpoints {
    pub fn is_empty(&self) -> bool {
        self.onion_v3.is_none() && self.i2p_dest.is_none() && self.iroh_id.is_none()
    }

    /// Strips clearnet identifiers before transmitting over Tor or I2P.
    pub fn sanitized_for_anonymous_egress(&self) -> Self {
        Self {
            onion_v3: self.onion_v3.clone(),
            i2p_dest: self.i2p_dest.clone(),
            iroh_id: None,
        }
    }
}

/// Compact invite URI for QR scanning or clipboard sharing:
/// `aether://<node_id_hex>?alias=<name>&onion=<v3>&i2p=<dest>`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshInvite {
    pub node_id: NodeId,
    pub alias: String,
    pub endpoints: OverlayEndpoints,
}

impl MeshInvite {
    pub fn to_uri(&self) -> String {
        let mut qs = vec![format!("alias={}", percent_encode_simple(&self.alias))];
        if let Some(o) = &self.endpoints.onion_v3 {
            qs.push(format!("onion={o}"));
        }
        if let Some(i) = &self.endpoints.i2p_dest {
            qs.push(format!("i2p={}", percent_encode_simple(i)));
        }
        let hex_id = hex_encode(&self.node_id);
        format!("aether://{hex_id}?{}", qs.join("&"))
    }

    /// Parses `aether://...`, raw `*.onion`, or raw `*.b32.i2p` / base64 I2P destination strings.
    ///
    /// Raw `.onion` / `.b32.i2p` addresses carry NO cryptographic binding to
    /// an Ed25519 identity, so the returned `node_id` is a BLAKE3 hash of the
    /// address string — a placeholder, not the peer's real identity (CR-22).
    /// Callers must re-key the peer entry to the real `NodeId` from the
    /// peer's first signed beacon/handshake over the link; see
    /// [`MeshInvite::node_id_is_unverified_placeholder`]. Only `aether://`
    /// URIs carry a verified identity.
    pub fn from_uri(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            bail!("empty peer invite or address");
        }

        if let Some(rest) = trimmed.strip_prefix("aether://") {
            let (id_part, query_part) = match rest.split_once('?') {
                Some((id, q)) => (id, Some(q)),
                None => (rest, None),
            };
            let node_id = hex_decode_32(id_part)
                .ok_or_else(|| anyhow!("invalid 32-byte hex node id in aether:// URI"))?;
            let mut alias = hex_short(&node_id);
            let mut endpoints = OverlayEndpoints::default();

            if let Some(q) = query_part {
                for pair in q.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        let decoded = percent_decode_simple(v);
                        match k {
                            "alias" if !decoded.is_empty() => alias = decoded,
                            "onion" if !decoded.is_empty() => endpoints.onion_v3 = Some(decoded),
                            "i2p" if !decoded.is_empty() => endpoints.i2p_dest = Some(decoded),
                            "iroh" if !decoded.is_empty() => endpoints.iroh_id = Some(decoded),
                            _ => {}
                        }
                    }
                }
            }

            if endpoints.is_empty() {
                bail!("aether:// URI contains no reachable overlay endpoint");
            }
            return Ok(Self {
                node_id,
                alias,
                endpoints,
            });
        }

        // Raw Tor v3 .onion address. The node_id is a BLAKE3 placeholder
        // (CR-22): no binding exists between an onion address and an Ed25519
        // identity until the peer's first signed envelope arrives over the link.
        if trimmed.ends_with(".onion") {
            let node_id = *blake3::hash(trimmed.as_bytes()).as_bytes();
            let alias_prefix: String = trimmed.chars().take(8).collect();
            return Ok(Self {
                node_id,
                alias: format!("onion-{alias_prefix}"),
                endpoints: OverlayEndpoints {
                    onion_v3: Some(trimmed.to_string()),
                    ..Default::default()
                },
            });
        }

        // Raw I2P .b32.i2p or full base64 I2P destination (>= 512 chars).
        // Same placeholder-node_id caveat as the raw .onion branch (CR-22).
        if trimmed.ends_with(".b32.i2p") || trimmed.ends_with(".i2p") || trimmed.len() >= 512 {
            let node_id = *blake3::hash(trimmed.as_bytes()).as_bytes();
            let alias_prefix: String = trimmed.chars().take(8).collect();
            return Ok(Self {
                node_id,
                alias: format!("i2p-{alias_prefix}"),
                endpoints: OverlayEndpoints {
                    i2p_dest: Some(trimmed.to_string()),
                    ..Default::default()
                },
            });
        }

        bail!("unrecognized invite format: expected aether://..., *.onion, or *.b32.i2p")
    }

    /// True when this invite's `node_id` is the unverified BLAKE3-of-address
    /// placeholder produced for a raw `.onion` / `.b32.i2p` invite (CR-22).
    /// Such an id must never be trusted as the peer's identity: re-key the
    /// peer entry from the sender id of the peer's first signed envelope.
    pub fn node_id_is_unverified_placeholder(&self) -> bool {
        if let Some(o) = &self.endpoints.onion_v3 {
            return self.node_id == *blake3::hash(o.as_bytes()).as_bytes();
        }
        if let Some(i) = &self.endpoints.i2p_dest {
            return self.node_id == *blake3::hash(i.as_bytes()).as_bytes();
        }
        false
    }
}

/// Signed UDP multicast/broadcast announcement for routers/extenders that drop mDNS (port 5353).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanBeaconPacket {
    pub node_id: NodeId,
    pub alias: String,
    pub quic_port: u16,
    pub timestamp_ms: u64,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum WifiLinkMode {
    WifiAwareNan,
    WifiDirectGo,
    EphemeralSoftAp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Payload {
    /// Periodic presence beacon + DTN inventory + LAN/Overlay PEX.
    Beacon {
        alias: String,
        caps: RadioCaps,
        known_bundles: Vec<MsgId>,
        /// Local non-loopback IPv4/IPv6 QUIC addresses (stripped on Tor/I2P egress).
        lan_addrs: Vec<SocketAddr>,
        /// Peer Exchange (PEX): other LAN peers this node can currently reach over QUIC.
        known_lan_peers: Vec<(NodeId, SocketAddr)>,
        /// Node's own Tor/I2P endpoints (sanitized before anonymous egress).
        overlay: OverlayEndpoints,
        /// Overlay PEX: other reachable Tor/I2P peers known to this node.
        known_overlay_peers: Vec<(NodeId, OverlayEndpoints)>,
    },
    /// Noise XX handshake step (1, 2, or 3).
    NoiseHandshake { step: u8, data: Vec<u8> },
    /// End-to-end encrypted direct message or signed public mesh room payload.
    /// For a direct message (`recipient.is_some()`), `channel` MUST be empty:
    /// the real channel travels inside the Noise ciphertext as
    /// `postcard::to_allocvec(&(channel, text))` (CR-17). For a public
    /// broadcast the channel is public by design and `ciphertext` is raw text.
    EncryptedMessage {
        channel: String,
        ciphertext: Vec<u8>,
    },
    /// BLE control request asking a peer to escalate to direct P2P Wi-Fi.
    WifiUpgradeOffer {
        session_id: u64,
        prefer_aware: bool,
        host_score: u16,
    },
    /// Wi-Fi credentials for SoftAP/Direct fallback (encrypted in Noise session when established).
    ///
    /// LEGACY / UNSAFE: this variant carries the SSID/passphrase in cleartext
    /// inside a merely-signed envelope. It is retained only so old envelopes
    /// still decode; the engine NEVER sends it and NEVER acts on a received
    /// one (CR-01/CR-19). Use `WifiCredentialsEncrypted` instead.
    WifiCredentials {
        session_id: u64,
        mode: WifiLinkMode,
        ssid: String,
        passphrase: String,
        host_ip: String,
        quic_port: u16,
    },
    /// Request specific missing bundles advertised in a peer's Beacon.
    BundleRequest { ids: Vec<MsgId> },
    /// Content-addressed BLAKE3 file chunk for resumable DTN / QUIC file transfer.
    FileChunk {
        file_hash: [u8; 32],
        file_name: String,
        chunk_index: u32,
        total_chunks: u32,
        data: Vec<u8>,
    },
    /// Wi-Fi credentials encrypted with the recipient's established Noise
    /// session (CR-01). `ciphertext` is the Noise encryption of
    /// `postcard::to_allocvec(&(mode, ssid, passphrase, host_ip, quic_port))`.
    /// Senders must refuse to send this without an established session and
    /// must never fall back to BLE broadcast for it.
    WifiCredentialsEncrypted {
        session_id: u64,
        ciphertext: Vec<u8>,
    },
    /// Direct (non-broadcast) file chunk encrypted with the recipient's
    /// established Noise session (CR-02/CR-17). `ciphertext` is the Noise
    /// encryption of `postcard::to_allocvec(&(file_name, data))`, so neither
    /// file contents nor the file name are visible to relays.
    EncryptedFileChunk {
        file_hash: [u8; 32],
        chunk_index: u32,
        total_chunks: u32,
        ciphertext: Vec<u8>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshEnvelope {
    pub id: MsgId,
    pub sender: NodeId,
    pub recipient: Option<NodeId>, // None = mesh-wide flood
    pub ttl: u8,
    pub timestamp_ms: u64,
    pub payload: Payload,
    pub signature: Vec<u8>, // 64-byte Ed25519 signature over canonical fields
}

impl MeshEnvelope {
    pub fn encode(&self) -> Result<Vec<u8>> {
        Ok(postcard::to_allocvec(self)?)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Ok(postcard::from_bytes(bytes)?)
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        // Excludes ttl (mutates per hop) and signature itself.
        Ok(postcard::to_allocvec(&(
            &self.id,
            &self.sender,
            &self.recipient,
            self.timestamp_ms,
            &self.payload,
        ))?)
    }
}

/// Compact header per BLE GATT write for reliable chunk reassembly.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BleFrame {
    pub transfer_id: u32,
    pub seq: u16,
    pub total: u16,
    pub data: Vec<u8>,
}

pub fn fragment_for_ble(transfer_id: u32, raw: &[u8]) -> Vec<Vec<u8>> {
    if raw.is_empty() {
        return postcard::to_allocvec(&BleFrame {
            transfer_id,
            seq: 0,
            total: 1,
            data: Vec::new(),
        })
        .into_iter()
        .collect();
    }
    let chunks: Vec<&[u8]> = raw.chunks(BLE_CHUNK_BYTES).collect();
    let total = chunks.len() as u16;
    chunks
        .into_iter()
        .enumerate()
        .filter_map(|(i, c)| {
            postcard::to_allocvec(&BleFrame {
                transfer_id,
                seq: i as u16,
                total,
                data: c.to_vec(),
            })
            .ok()
        })
        .collect()
}

struct PendingBleTransfer {
    total: u16,
    parts: Vec<Option<Vec<u8>>>,
    updated_at: Instant,
}

/// Maximum number of distinct in-flight BLE transfers (CR-08). Any peer can
/// mint cheap identities, so this map must stay bounded; the oldest partial
/// transfer is evicted when full.
pub const MAX_PENDING_BLE_TRANSFERS: usize = 64;

pub struct BleReassembler {
    pending: HashMap<u32, PendingBleTransfer>,
}

impl Default for BleReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl BleReassembler {
    pub fn new() -> Self {
        Self {
            pending: HashMap::new(),
        }
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub fn push(&mut self, raw_frame: &[u8]) -> Result<Option<Vec<u8>>> {
        let frame: BleFrame = postcard::from_bytes(raw_frame)?;
        if frame.total == 0 || frame.seq >= frame.total {
            bail!("malformed BLE fragment header");
        }
        // Evict stale partial transfers older than 20 seconds.
        self.pending
            .retain(|_, tr| tr.updated_at.elapsed().as_secs() < 20);

        // Bound distinct in-flight transfers (CR-08): evict the stalest entry
        // when a new transfer_id arrives at capacity.
        if !self.pending.contains_key(&frame.transfer_id)
            && self.pending.len() >= MAX_PENDING_BLE_TRANSFERS
        {
            if let Some(oldest) = self
                .pending
                .iter()
                .min_by_key(|(_, tr)| tr.updated_at)
                .map(|(id, _)| *id)
            {
                self.pending.remove(&oldest);
            }
        }

        let entry = self
            .pending
            .entry(frame.transfer_id)
            .or_insert_with(|| PendingBleTransfer {
                total: frame.total,
                parts: vec![None; frame.total as usize],
                updated_at: Instant::now(),
            });
        if entry.total != frame.total {
            bail!("inconsistent BLE fragment total for transfer_id");
        }
        entry.parts[frame.seq as usize] = Some(frame.data);
        entry.updated_at = Instant::now();

        if entry.parts.iter().all(Option::is_some) {
            let finished = self.pending.remove(&frame.transfer_id).unwrap();
            let mut full = Vec::new();
            for p in finished.parts.into_iter().flatten() {
                full.extend_from_slice(&p);
            }
            return Ok(Some(full));
        }
        Ok(None)
    }
}

/// Shared 4-byte length-prefixed framing for Tor DataStream and I2P Yosemite Stream.
pub async fn write_framed<W: AsyncWrite + Unpin>(stream: &mut W, payload: &[u8]) -> Result<()> {
    if payload.len() > MAX_STREAM_FRAME_BYTES {
        bail!("frame exceeds max limit ({} bytes)", payload.len());
    }
    stream
        .write_all(&(payload.len() as u32).to_be_bytes())
        .await?;
    stream.write_all(payload).await?;
    stream.flush().await?;
    Ok(())
}

pub async fn read_framed<R: AsyncRead + Unpin>(stream: &mut R) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_STREAM_FRAME_BYTES {
        bail!("invalid stream frame length: {len}");
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    // CR-14: byte-index slicing below panics on non-ASCII input; reject it first.
    if !s.is_ascii() || s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

pub fn hex_short(id: &NodeId) -> String {
    format!("node-{:02x}{:02x}", id[0], id[1])
}

fn percent_encode_simple(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode_simple(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ble_fragment_and_reassemble_out_of_order() {
        let payload: Vec<u8> = (0..1024).map(|i| (i % 251) as u8).collect();
        let mut frames = fragment_for_ble(42, &payload);
        assert!(frames.len() > 1);
        frames.reverse();

        let mut reassembler = BleReassembler::new();
        let mut result = None;
        for f in frames {
            result = reassembler.push(&f).unwrap();
        }
        assert_eq!(result.unwrap(), payload);
    }

    #[test]
    fn ble_rejects_malformed_header() {
        let bad = postcard::to_allocvec(&BleFrame {
            transfer_id: 1,
            seq: 2,
            total: 2,
            data: vec![1, 2, 3],
        })
        .unwrap();
        let mut reassembler = BleReassembler::new();
        assert!(reassembler.push(&bad).is_err());
    }

    #[test]
    fn invite_uri_roundtrip_and_raw_parsing() {
        let node_id = [0xABu8; 32];
        let invite = MeshInvite {
            node_id,
            alias: "foad laptop".into(),
            endpoints: OverlayEndpoints {
                onion_v3: Some(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion".into(),
                ),
                i2p_dest: Some("exampledest.b32.i2p".into()),
                iroh_id: None,
            },
        };
        let uri = invite.to_uri();
        let parsed = MeshInvite::from_uri(&uri).unwrap();
        assert_eq!(parsed, invite);

        let raw_onion =
            MeshInvite::from_uri("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.onion")
                .unwrap();
        assert!(raw_onion.endpoints.onion_v3.is_some());

        let raw_i2p = MeshInvite::from_uri("abcdef123456.b32.i2p").unwrap();
        assert!(raw_i2p.endpoints.i2p_dest.is_some());
    }

    #[test]
    fn overlay_sanitization_strips_iroh() {
        let ep = OverlayEndpoints {
            onion_v3: Some("test.onion".into()),
            i2p_dest: Some("test.b32.i2p".into()),
            iroh_id: Some("clearnet-iroh-node".into()),
        };
        let sanitized = ep.sanitized_for_anonymous_egress();
        assert_eq!(sanitized.onion_v3.as_deref(), Some("test.onion"));
        assert_eq!(sanitized.i2p_dest.as_deref(), Some("test.b32.i2p"));
        assert!(sanitized.iroh_id.is_none());
    }

    #[test]
    fn host_score_ranks_desktop_over_mobile_and_excludes_ios() {
        let ios = RadioCaps {
            wifi_aware: true,
            wifi_direct_go: false,
            soft_ap_client: true,
            battery_tier: 1,
        };
        let android = RadioCaps {
            wifi_aware: true,
            wifi_direct_go: true,
            soft_ap_client: true,
            battery_tier: 1,
        };
        let desktop = RadioCaps {
            wifi_aware: false,
            wifi_direct_go: true,
            soft_ap_client: true,
            battery_tier: 2,
        };
        assert_eq!(ios.host_score(), 0);
        assert!(desktop.host_score() > android.host_score());
    }
}
