use crate::crypto::NodeIdentity;
use crate::wire::{hex_decode_32, hex_encode, NodeId, OverlayEndpoints};
use anyhow::Result;
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const MAX_OVERLAY_PEERS: usize = 8;
const MAX_STORED_PEERS: usize = 256;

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
        let raw = fs::read(&path)?;
        let saved: PersistedIdentity = postcard::from_bytes(&raw)?;
        return Ok(NodeIdentity::from_secret_bytes(
            saved.ed_secret,
            saved.noise_priv,
            saved.noise_pub,
        ));
    }

    let identity = NodeIdentity::generate()?;
    let (ed_secret, noise_priv, noise_pub) = identity.to_secret_bytes();
    let raw = postcard::to_allocvec(&PersistedIdentity {
        ed_secret,
        noise_priv,
        noise_pub,
    })?;

    atomic_write(&path, &raw)?;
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
            if let Ok(text) = fs::read_to_string(&path) {
                if let Ok(raw_map) = serde_json::from_str::<HashMap<String, StoredPeer>>(&text) {
                    for (hex_id, entry) in raw_map {
                        if let Some(id) = hex_decode_32(&hex_id) {
                            peers.insert(id, entry);
                        }
                    }
                }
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
        let raw_map: HashMap<String, &StoredPeer> = self
            .peers
            .iter()
            .map(|(k, v)| (hex_encode(k), v))
            .collect();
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
        self.peers
            .iter()
            .map(|(id, p)| (*id, p.clone()))
            .collect()
    }
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)?;
    Ok(())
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
