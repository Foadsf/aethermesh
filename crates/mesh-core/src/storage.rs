use crate::crypto::NodeIdentity;
use crate::wire::{hex_decode_32, hex_encode, NodeId, OverlayEndpoints};
use anyhow::{bail, Result};
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

pub const MAX_OVERLAY_PEERS: usize = 8;
const MAX_STORED_PEERS: usize = 256;
/// Maximum accepted `identity.bin` size (CR-11). A real identity is ~100 bytes.
const MAX_IDENTITY_FILE_BYTES: u64 = 8192;
/// Maximum accepted `peers.json` size (CR-18).
const MAX_PEERS_JSON_BYTES: u64 = 1024 * 1024;
/// Maximum stored alias / endpoint string lengths (CR-18).
const MAX_PEER_ALIAS_LEN: usize = 128;
const MAX_ONION_LEN: usize = 128;
const MAX_I2P_DEST_LEN: usize = 2048;

#[derive(Serialize, Deserialize)]
struct PersistedIdentity {
    ed_secret: [u8; 32],
    noise_priv: Vec<u8>,
    noise_pub: Vec<u8>,
}

/// Loads an existing identity from `<data_dir>/identity.bin` or generates and persists a new one.
pub fn load_or_create_identity(data_dir: &Path) -> Result<NodeIdentity> {
    fs::create_dir_all(data_dir)?;
    let path = data_dir.join("identity.bin");

    if path.exists() {
        // CR-11: cap the file size before reading, validate Noise key lengths,
        // and verify the loaded identity can actually build Noise states.
        // A corrupt file is rejected, never silently accepted or half-loaded.
        let size = fs::metadata(&path)?.len();
        if size > MAX_IDENTITY_FILE_BYTES {
            bail!("identity.bin too large ({size} bytes)");
        }
        let raw = fs::read(&path)?;
        let saved: PersistedIdentity = postcard::from_bytes(&raw)?;
        if saved.noise_priv.len() != 32 || saved.noise_pub.len() != 32 {
            bail!("identity.bin has invalid Noise key lengths");
        }
        let identity =
            NodeIdentity::from_secret_bytes(saved.ed_secret, saved.noise_priv, saved.noise_pub);
        identity.validate()?;
        return Ok(identity);
    }

    let identity = NodeIdentity::generate()?;
    let (ed_secret, noise_priv, noise_pub) = identity.to_secret_bytes();
    let mut saved = PersistedIdentity {
        ed_secret,
        noise_priv,
        noise_pub,
    };
    let raw = postcard::to_allocvec(&saved)?;
    // CR-12: clear the in-memory secret copies once serialized.
    saved.ed_secret.zeroize();
    saved.noise_priv.zeroize();
    saved.noise_pub.zeroize();

    atomic_write(&path, &raw)?;
    // The temp file is already created 0600 (see atomic_write); keep the
    // post-rename chmod as belt-and-braces for filesystems that ignore it.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }

    Ok(identity)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredPeer {
    pub alias: String,
    pub endpoints: OverlayEndpoints,
    pub last_seen_ms: u64,
}

/// Persistent overlay PEX peer book stored at `<data_dir>/peers.json`.
#[derive(Debug, Clone)]
pub struct PeerBook {
    path: PathBuf,
    peers: HashMap<NodeId, StoredPeer>,
}

impl PeerBook {
    pub fn load(data_dir: &Path) -> Result<Self> {
        fs::create_dir_all(data_dir)?;
        let path = data_dir.join("peers.json");
        let mut peers = HashMap::new();

        if path.exists() {
            // CR-18: a corrupt peers.json must surface an error and be
            // preserved for recovery, never silently discarded.
            let size = fs::metadata(&path)?.len();
            if size > MAX_PEERS_JSON_BYTES {
                bail!("peers.json too large ({size} bytes)");
            }
            let text = fs::read_to_string(&path)?;
            let raw_map: HashMap<String, StoredPeer> = match serde_json::from_str(&text) {
                Ok(map) => map,
                Err(e) => {
                    let backup = path.with_file_name(format!("peers.json.corrupt-{}", now_ms()));
                    // Best-effort preservation; the error is returned regardless.
                    let _ = fs::rename(&path, &backup);
                    bail!(
                        "peers.json is corrupt (preserved at {}): {e}",
                        backup.display()
                    );
                }
            };
            // Validate + bound every entry (CR-18): sanitize endpoints,
            // cap string lengths, clamp far-future timestamps, cap the map.
            let now = now_ms();
            let mut entries: Vec<(NodeId, StoredPeer)> = Vec::new();
            for (hex_id, mut entry) in raw_map {
                let Some(id) = hex_decode_32(&hex_id) else {
                    continue;
                };
                if entry.alias.chars().count() > MAX_PEER_ALIAS_LEN {
                    entry.alias = entry.alias.chars().take(MAX_PEER_ALIAS_LEN).collect();
                }
                if let Some(o) = &entry.endpoints.onion_v3 {
                    if o.len() > MAX_ONION_LEN {
                        entry.endpoints.onion_v3 = None;
                    }
                }
                if let Some(i) = &entry.endpoints.i2p_dest {
                    if i.len() > MAX_I2P_DEST_LEN {
                        entry.endpoints.i2p_dest = None;
                    }
                }
                entry.endpoints = entry.endpoints.sanitized_for_anonymous_egress();
                if entry.endpoints.is_empty() {
                    continue;
                }
                if entry.last_seen_ms > now.saturating_add(86_400_000) {
                    entry.last_seen_ms = now;
                }
                entries.push((id, entry));
            }
            // Keep the most recently seen entries when over the cap.
            entries.sort_by_key(|(_, e)| std::cmp::Reverse(e.last_seen_ms));
            entries.truncate(MAX_STORED_PEERS);
            for (id, entry) in entries {
                peers.insert(id, entry);
            }
        }

        Ok(Self { path, peers })
    }

    pub fn upsert(
        &mut self,
        node_id: NodeId,
        alias: String,
        endpoints: OverlayEndpoints,
        now_ms: u64,
    ) {
        let sanitized = endpoints.sanitized_for_anonymous_egress();
        if sanitized.is_empty() {
            return;
        }
        self.peers.insert(
            node_id,
            StoredPeer {
                alias,
                endpoints: sanitized,
                last_seen_ms: now_ms,
            },
        );
        if self.peers.len() > MAX_STORED_PEERS {
            if let Some(oldest_id) = self
                .peers
                .iter()
                .min_by_key(|(_, v)| v.last_seen_ms)
                .map(|(k, _)| *k)
            {
                self.peers.remove(&oldest_id);
            }
        }
    }

    pub fn save(&self) -> Result<()> {
        let raw_map: HashMap<String, &StoredPeer> =
            self.peers.iter().map(|(k, v)| (hex_encode(k), v)).collect();
        let json = serde_json::to_vec_pretty(&raw_map)?;
        atomic_write(&self.path, &json)
    }

    /// Samples up to `limit` overlay peers randomly for organic k-regular mesh growth.
    pub fn sample_overlay_peers(&self, limit: usize) -> Vec<(NodeId, OverlayEndpoints)> {
        let mut all: Vec<(NodeId, OverlayEndpoints)> = self
            .peers
            .iter()
            .map(|(id, p)| (*id, p.endpoints.sanitized_for_anonymous_egress()))
            .collect();
        let mut rng = rand::thread_rng();
        all.shuffle(&mut rng);
        all.truncate(limit);
        all
    }

    pub fn all_peers(&self) -> Vec<(NodeId, StoredPeer)> {
        self.peers.iter().map(|(id, p)| (*id, p.clone())).collect()
    }
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    // CR-10: the temp file is created with O_EXCL, a random name, and mode
    // 0600 *before* any secret bytes are written, so private key material is
    // never observable at default (0644) permissions — not even briefly.
    // (No restrictive Windows ACL exists yet; see the report.)
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let tmp = path.with_file_name(format!(".{file_name}.tmp-{:016x}", rand::random::<u64>()));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(bytes)?;
    // Best-effort durability so a crash mid-write cannot leave a torn file
    // that the next load silently discards (CR-18).
    let _ = f.sync_all();
    drop(f);
    fs::rename(&tmp, path)?;
    Ok(())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_and_peerbook_persist_across_reloads() {
        let dir = std::env::temp_dir().join(format!("aethermesh-test-{}", rand::random::<u64>()));
        let id1 = load_or_create_identity(&dir).unwrap();
        let id2 = load_or_create_identity(&dir).unwrap();
        assert_eq!(id1.node_id(), id2.node_id());
        assert_eq!(id1.noise_public(), id2.noise_public());

        let mut book = PeerBook::load(&dir).unwrap();
        let peer_id = [0x33u8; 32];
        book.upsert(
            peer_id,
            "remote-node".into(),
            OverlayEndpoints {
                onion_v3: Some("testnode.onion".into()),
                i2p_dest: None,
                iroh_id: Some("should-be-stripped".into()),
            },
            1000,
        );
        book.save().unwrap();

        let reloaded = PeerBook::load(&dir).unwrap();
        let sample = reloaded.sample_overlay_peers(MAX_OVERLAY_PEERS);
        assert_eq!(sample.len(), 1);
        assert_eq!(sample[0].0, peer_id);
        assert_eq!(sample[0].1.onion_v3.as_deref(), Some("testnode.onion"));
        assert!(sample[0].1.iroh_id.is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
