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
const MAX_STORED_MESSAGES: i64 = 5000;

/// Persisted chat message stored in per-profile `<data_dir>/mesh.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredChatMessage {
    pub id: i64,
    pub channel: String,
    pub from_alias: String,
    pub sender_id_hex: Option<String>,
    pub text: String,
    pub link_tier: u8,
    pub is_me: bool,
    pub timestamp_ms: u64,
}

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
    /// When the peer itself was last heard from; 0 if known only through other peers.
    pub last_seen_ms: u64,
}

/// Only peers heard from directly within this time are passed on to others. Without a limit, nodes
/// kept handing each other the addresses of devices that no longer exist.
const SHARE_MAX_AGE_MS: u64 = 7 * 24 * 60 * 60_000;

/// Persistent overlay PEX peer book stored at `<data_dir>/peers.json`.
#[derive(Debug, Clone)]
pub struct PeerBook {
    path: PathBuf,
    peers: HashMap<NodeId, StoredPeer>,
    /// Something worth a disk write changed since the last `save`.
    dirty: bool,
}

/// `last_seen_ms` only orders eviction, so on its own it is persisted at most this often. Every
/// beacon updates it; writing the file each time cost flash-based nodes gigabytes a day.
const LAST_SEEN_PERSIST_MS: u64 = 60 * 60_000;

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

        Ok(Self {
            path,
            peers,
            dirty: false,
        })
    }

    /// Records a peer another node told us about. What the peer said about itself wins: only its
    /// addresses are updated, never its name or `last_seen_ms`.
    pub fn upsert_hearsay(&mut self, node_id: NodeId, alias: String, endpoints: OverlayEndpoints) {
        let (alias, last_seen_ms) = match self.peers.get(&node_id) {
            Some(known) if known.endpoints == endpoints.sanitized_for_anonymous_egress() => return,
            Some(known) => (known.alias.clone(), known.last_seen_ms),
            None => (alias, 0),
        };
        self.upsert(node_id, alias, endpoints, last_seen_ms);
    }

    /// Records what a peer said about itself (its beacon or its invite).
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
        if let Some(known) = self.peers.get_mut(&node_id) {
            if known.alias == alias
                && known.endpoints == sanitized
                && now_ms.saturating_sub(known.last_seen_ms) < LAST_SEEN_PERSIST_MS
            {
                return;
            }
        }
        self.dirty = true;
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

    /// Writes the book if it changed; otherwise does nothing.
    pub fn save(&mut self) -> Result<()> {
        if !self.dirty {
            return Ok(());
        }
        let raw_map: HashMap<String, &StoredPeer> =
            self.peers.iter().map(|(k, v)| (hex_encode(k), v)).collect();
        let json = serde_json::to_vec_pretty(&raw_map)?;
        atomic_write(&self.path, &json)?;
        self.dirty = false;
        Ok(())
    }

    /// Like `sample_overlay_peers`, limited to peers this node can vouch for.
    pub fn peers_to_share(&self, limit: usize, now_ms: u64) -> Vec<(NodeId, OverlayEndpoints)> {
        let mut recent = self.clone();
        recent
            .peers
            .retain(|_, p| now_ms.saturating_sub(p.last_seen_ms) <= SHARE_MAX_AGE_MS);
        recent.sample_overlay_peers(limit)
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
             );
             CREATE TABLE IF NOT EXISTS chat_messages (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 channel TEXT NOT NULL,
                 from_alias TEXT NOT NULL,
                 sender_id_hex TEXT,
                 text TEXT NOT NULL,
                 link_tier INTEGER NOT NULL,
                 is_me INTEGER NOT NULL,
                 timestamp_ms INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_chat_messages_channel_id
                 ON chat_messages (channel, id);",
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

    /// Appends a chat message into per-profile SQLite `chat_messages` and prunes beyond the cap.
    pub fn append_message(&self, msg: &StoredChatMessage) -> Result<i64> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("mesh.db mutex poisoned"))?;
        let ts = if msg.timestamp_ms == 0 {
            now_ms()
        } else {
            msg.timestamp_ms
        };
        conn.execute(
            "INSERT INTO chat_messages
                 (channel, from_alias, sender_id_hex, text, link_tier, is_me, timestamp_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                msg.channel,
                msg.from_alias,
                msg.sender_id_hex,
                msg.text,
                i64::from(msg.link_tier),
                if msg.is_me { 1i64 } else { 0i64 },
                ts as i64,
            ],
        )?;
        let row_id = conn.last_insert_rowid();
        // Keep storage bounded while preserving the most recent MAX_STORED_MESSAGES entries.
        let _ = conn.execute(
            "DELETE FROM chat_messages
             WHERE id <= (SELECT id FROM chat_messages ORDER BY id DESC LIMIT 1 OFFSET ?1)",
            params![MAX_STORED_MESSAGES],
        );
        Ok(row_id)
    }

    /// Loads up to `limit` most recent messages (all channels or one specific channel),
    /// returned in chronological order (oldest first).
    pub fn load_messages(
        &self,
        channel: Option<&str>,
        limit: usize,
    ) -> Result<Vec<StoredChatMessage>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("mesh.db mutex poisoned"))?;
        let lim = limit.clamp(1, MAX_STORED_MESSAGES as usize) as i64;
        let mut rows_out = Vec::new();
        if let Some(ch) = channel {
            let mut stmt = conn.prepare(
                "SELECT id, channel, from_alias, sender_id_hex, text, link_tier, is_me, timestamp_ms
                 FROM (
                     SELECT id, channel, from_alias, sender_id_hex, text, link_tier, is_me, timestamp_ms
                     FROM chat_messages
                     WHERE channel = ?1
                     ORDER BY id DESC
                     LIMIT ?2
                 )
                 ORDER BY id ASC",
            )?;
            let mapped = stmt.query_map(params![ch, lim], |r| {
                let tier: i64 = r.get(5)?;
                let is_me: i64 = r.get(6)?;
                let ts: i64 = r.get(7)?;
                Ok(StoredChatMessage {
                    id: r.get(0)?,
                    channel: r.get(1)?,
                    from_alias: r.get(2)?,
                    sender_id_hex: r.get(3)?,
                    text: r.get(4)?,
                    link_tier: tier.clamp(0, 255) as u8,
                    is_me: is_me != 0,
                    timestamp_ms: ts.max(0) as u64,
                })
            })?;
            for item in mapped {
                rows_out.push(item?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, channel, from_alias, sender_id_hex, text, link_tier, is_me, timestamp_ms
                 FROM (
                     SELECT id, channel, from_alias, sender_id_hex, text, link_tier, is_me, timestamp_ms
                     FROM chat_messages
                     ORDER BY id DESC
                     LIMIT ?1
                 )
                 ORDER BY id ASC",
            )?;
            let mapped = stmt.query_map(params![lim], |r| {
                let tier: i64 = r.get(5)?;
                let is_me: i64 = r.get(6)?;
                let ts: i64 = r.get(7)?;
                Ok(StoredChatMessage {
                    id: r.get(0)?,
                    channel: r.get(1)?,
                    from_alias: r.get(2)?,
                    sender_id_hex: r.get(3)?,
                    text: r.get(4)?,
                    link_tier: tier.clamp(0, 255) as u8,
                    is_me: is_me != 0,
                    timestamp_ms: ts.max(0) as u64,
                })
            })?;
            for item in mapped {
                rows_out.push(item?);
            }
        }
        Ok(rows_out)
    }

    /// Clears stored messages for a single channel or all channels when `channel` is `None`.
    pub fn clear_messages(&self, channel: Option<&str>) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("mesh.db mutex poisoned"))?;
        if let Some(ch) = channel {
            conn.execute("DELETE FROM chat_messages WHERE channel = ?1", params![ch])?;
        } else {
            conn.execute("DELETE FROM chat_messages", [])?;
        }
        Ok(())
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
    fn peer_book_is_written_only_when_something_changed() {
        let dir = std::env::temp_dir().join(format!("aethermesh-test-{}", rand::random::<u64>()));
        let mut book = PeerBook::load(&dir).unwrap();
        let onion = |s: &str| OverlayEndpoints {
            onion_v3: Some(format!("{s}.onion")),
            ..Default::default()
        };
        let file = dir.join("peers.json");
        book.upsert([1; 32], "a".into(), onion("x"), 1_000);
        book.save().unwrap();
        fs::remove_file(&file).unwrap();

        book.upsert([1; 32], "a".into(), onion("x"), 6_000);
        book.save().unwrap();
        assert!(!file.exists(), "a repeated beacon must not touch the disk");

        book.upsert([1; 32], "a".into(), onion("y"), 7_000);
        book.save().unwrap();
        assert!(file.exists(), "a new address must be saved");
        fs::remove_file(&file).unwrap();

        book.upsert(
            [1; 32],
            "a".into(),
            onion("y"),
            7_000 + LAST_SEEN_PERSIST_MS,
        );
        book.save().unwrap();
        assert!(file.exists(), "last_seen is refreshed once an hour");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn hearsay_never_overrides_the_peer_and_is_not_passed_on() {
        let dir = std::env::temp_dir().join(format!("aethermesh-test-{}", rand::random::<u64>()));
        let mut book = PeerBook::load(&dir).unwrap();
        let onion = |s: &str| OverlayEndpoints {
            onion_v3: Some(format!("{s}.onion")),
            ..Default::default()
        };
        let now = 10 * SHARE_MAX_AGE_MS;
        book.upsert([1; 32], "Bob".into(), onion("bob"), now);
        book.save().unwrap();
        book.upsert_hearsay([1; 32], "node-0101".into(), onion("bob"));
        assert!(!book.dirty, "nothing new, nothing to write");
        assert_eq!(book.peers[&[1; 32]].alias, "Bob");

        book.upsert_hearsay([2; 32], "node-0202".into(), onion("carol"));
        assert_eq!(book.sample_overlay_peers(9).len(), 2, "both can be dialed");
        let shared = book.peers_to_share(9, now);
        assert_eq!(shared.len(), 1);
        assert_eq!(shared[0].0, [1; 32]);
        assert!(book
            .peers_to_share(9, now + SHARE_MAX_AGE_MS + 1)
            .is_empty());
        let _ = fs::remove_dir_all(dir);
    }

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

    #[test]
    fn chat_messages_persist_across_db_reopen_and_channel_filter() {
        let dir = std::env::temp_dir().join(format!("aethermesh-chat-{}", rand::random::<u64>()));
        let peer_ch = "2d9034d369effb3a4e0799e29315e36f536ca6c0776d79bef4a08e058d649819";
        {
            let db = MeshDb::open(&dir).unwrap();
            db.append_message(&StoredChatMessage {
                id: 0,
                channel: "nearby".into(),
                from_alias: "You".into(),
                sender_id_hex: Some("aa".repeat(32)),
                text: "hello nearby".into(),
                link_tier: 2,
                is_me: true,
                timestamp_ms: 1000,
            })
            .unwrap();
            db.append_message(&StoredChatMessage {
                id: 0,
                channel: peer_ch.into(),
                from_alias: "You".into(),
                sender_id_hex: Some("aa".repeat(32)),
                text: "hi Liana".into(),
                link_tier: 3,
                is_me: true,
                timestamp_ms: 2000,
            })
            .unwrap();
            db.append_message(&StoredChatMessage {
                id: 0,
                channel: peer_ch.into(),
                from_alias: "Liana School".into(),
                sender_id_hex: Some(peer_ch.into()),
                text: "Gym moves to Mon/Thu".into(),
                link_tier: 3,
                is_me: false,
                timestamp_ms: 3000,
            })
            .unwrap();
        }

        // Reopen from scratch (simulates app force-stop / restart)
        let db2 = MeshDb::open(&dir).unwrap();
        let all = db2.load_messages(None, 100).unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].text, "hello nearby");
        assert_eq!(all[1].text, "hi Liana");
        assert!(all[1].is_me);
        assert_eq!(all[2].text, "Gym moves to Mon/Thu");
        assert!(!all[2].is_me);

        let dm_only = db2.load_messages(Some(peer_ch), 100).unwrap();
        assert_eq!(dm_only.len(), 2);
        assert_eq!(dm_only[0].text, "hi Liana");
        assert_eq!(dm_only[1].text, "Gym moves to Mon/Thu");

        // Isolation: a second profile directory has zero messages from the first
        let dir_b =
            std::env::temp_dir().join(format!("aethermesh-chat-b-{}", rand::random::<u64>()));
        let db_b = MeshDb::open(&dir_b).unwrap();
        assert!(db_b.load_messages(None, 100).unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir_b);
    }
}
