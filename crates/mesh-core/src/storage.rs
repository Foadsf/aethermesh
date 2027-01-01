use crate::avatar::{extension_for_mime, AvatarData};
use crate::crypto::NodeIdentity;
use crate::wire::{hex_decode_32, hex_encode, NodeId, OverlayEndpoints};
use anyhow::Result;
use rand::seq::SliceRandom;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_OVERLAY_PEERS: usize = 8;
const MAX_STORED_PEERS: usize = 256;

#[derive(Serialize, Deserialize)]
struct PersistedIdentity {
    ed_secret: [u8; 32],
    noise_priv: Vec<u8>,
    noise_pub: Vec<u8>,
}

/// Loads an existing identity from `<data_dir>/identity.bin` without creating one if absent.
pub fn load_existing_identity(data_dir: &Path) -> Result<Option<NodeIdentity>> {
    let path = data_dir.join("identity.bin");
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read(&path)?;
    let saved: PersistedIdentity = postcard::from_bytes(&raw)?;
    Ok(Some(NodeIdentity::from_secret_bytes(
        saved.ed_secret,
        saved.noise_priv,
        saved.noise_pub,
    )))
}

/// Loads an existing identity from `<data_dir>/identity.bin` or generates and persists a new one.
pub fn load_or_create_identity(data_dir: &Path) -> Result<NodeIdentity> {
    fs::create_dir_all(data_dir)?;
    if let Some(existing) = load_existing_identity(data_dir)? {
        return Ok(existing);
    }
    let path = data_dir.join("identity.bin");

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

/// Per-profile SQLite store (`<data_dir>/mesh.db`) for local profile metadata/avatar and
/// synced `peer_avatars` cache.
#[derive(Clone)]
pub struct MeshDb {
    data_dir: PathBuf,
    conn: Arc<Mutex<Connection>>,
}

impl MeshDb {
    /// Opens or creates `<data_dir>/mesh.db` with WAL journaling and initializes schema.
    pub fn open(data_dir: &Path) -> Result<Self> {
        fs::create_dir_all(data_dir)?;
        let db_path = data_dir.join("mesh.db");
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS local_profile (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 alias TEXT,
                 avatar_hash TEXT,
                 avatar_mime TEXT,
                 avatar_data BLOB,
                 updated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS peer_avatars (
                 node_id TEXT PRIMARY KEY,
                 avatar_hash TEXT NOT NULL,
                 mime_type TEXT NOT NULL,
                 data BLOB NOT NULL,
                 updated_at INTEGER NOT NULL
             );",
        )?;
        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn set_own_avatar(&self, avatar: &AvatarData) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("mesh.db mutex poisoned"))?;
        conn.execute(
            "INSERT INTO local_profile (id, avatar_hash, avatar_mime, avatar_data, updated_at)
             VALUES (1, ?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
                 avatar_hash = excluded.avatar_hash,
                 avatar_mime = excluded.avatar_mime,
                 avatar_data = excluded.avatar_data,
                 updated_at = excluded.updated_at",
            params![
                avatar.avatar_hash,
                avatar.mime_type,
                avatar.data,
                avatar.updated_at_ms as i64
            ],
        )?;
        drop(conn);

        // Also mirror a clean avatar.<ext> file in the profile directory.
        clear_avatar_files(&self.data_dir);
        let ext = extension_for_mime(&avatar.mime_type);
        let avatar_file = self.data_dir.join(format!("avatar.{ext}"));
        let _ = atomic_write(&avatar_file, &avatar.data);
        Ok(())
    }

    pub fn clear_own_avatar(&self) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("mesh.db mutex poisoned"))?;
        conn.execute(
            "INSERT INTO local_profile (id, avatar_hash, avatar_mime, avatar_data, updated_at)
             VALUES (1, NULL, NULL, NULL, ?1)
             ON CONFLICT(id) DO UPDATE SET
                 avatar_hash = NULL,
                 avatar_mime = NULL,
                 avatar_data = NULL,
                 updated_at = excluded.updated_at",
            params![now_ms() as i64],
        )?;
        drop(conn);
        clear_avatar_files(&self.data_dir);
        Ok(())
    }

    pub fn get_own_avatar(&self) -> Result<Option<AvatarData>> {
        type OwnAvatarRow = (Option<String>, Option<String>, Option<Vec<u8>>, i64);
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("mesh.db mutex poisoned"))?;
        let row: Option<OwnAvatarRow> = conn
            .query_row(
                "SELECT avatar_hash, avatar_mime, avatar_data, updated_at
                 FROM local_profile WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        Ok(match row {
            Some((Some(hash), Some(mime), Some(data), updated)) if !data.is_empty() => {
                Some(AvatarData {
                    avatar_hash: hash,
                    mime_type: mime,
                    data,
                    updated_at_ms: updated.max(0) as u64,
                })
            }
            _ => None,
        })
    }

    pub fn get_own_avatar_hash(&self) -> Result<Option<String>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("mesh.db mutex poisoned"))?;
        let row: Option<Option<String>> = conn
            .query_row(
                "SELECT avatar_hash FROM local_profile WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(row.flatten().filter(|h| !h.is_empty()))
    }

    pub fn upsert_peer_avatar(&self, node_id: &NodeId, avatar: &AvatarData) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("mesh.db mutex poisoned"))?;
        let id_hex = hex_encode(node_id);
        conn.execute(
            "INSERT INTO peer_avatars (node_id, avatar_hash, mime_type, data, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(node_id) DO UPDATE SET
                 avatar_hash = excluded.avatar_hash,
                 mime_type = excluded.mime_type,
                 data = excluded.data,
                 updated_at = excluded.updated_at",
            params![
                id_hex,
                avatar.avatar_hash,
                avatar.mime_type,
                avatar.data,
                avatar.updated_at_ms as i64
            ],
        )?;
        Ok(())
    }

    pub fn get_peer_avatar(&self, node_id: &NodeId) -> Result<Option<AvatarData>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("mesh.db mutex poisoned"))?;
        let id_hex = hex_encode(node_id);
        let row: Option<(String, String, Vec<u8>, i64)> = conn
            .query_row(
                "SELECT avatar_hash, mime_type, data, updated_at
                 FROM peer_avatars WHERE node_id = ?1",
                params![id_hex],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        Ok(row.map(|(hash, mime, data, updated)| AvatarData {
            avatar_hash: hash,
            mime_type: mime,
            data,
            updated_at_ms: updated.max(0) as u64,
        }))
    }

    pub fn get_peer_avatar_hash(&self, node_id: &NodeId) -> Result<Option<String>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("mesh.db mutex poisoned"))?;
        let id_hex = hex_encode(node_id);
        let row: Option<String> = conn
            .query_row(
                "SELECT avatar_hash FROM peer_avatars WHERE node_id = ?1",
                params![id_hex],
                |r| r.get(0),
            )
            .optional()?;
        Ok(row)
    }

    pub fn has_peer_avatar_hash(&self, node_id: &NodeId, expected_hash: &str) -> Result<bool> {
        Ok(self
            .get_peer_avatar_hash(node_id)?
            .is_some_and(|h| h.eq_ignore_ascii_case(expected_hash)))
    }
}

fn clear_avatar_files(data_dir: &Path) {
    for ext in ["png", "jpg", "jpeg", "webp", "bin"] {
        let p = data_dir.join(format!("avatar.{ext}"));
        if p.exists() {
            let _ = fs::remove_file(p);
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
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
