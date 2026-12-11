use crate::wire::{LinkKind, NodeId, MAX_STREAM_FRAME_BYTES};
use anyhow::{anyhow, bail, Result};
use futures::future::join_all;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::{mpsc, Mutex, RwLock};

/// Inbound packet received from an internet anonymity overlay (Tor v3 or I2P).
pub struct InboundOverlayPacket {
    pub raw: Vec<u8>,
    pub kind: LinkKind,
    pub peer_hint: Option<NodeId>,
}

/// Upper bound for one overlay send / connect / dial step, mirroring the QUIC
/// 3 s `SEND_TIMEOUT` in `quic_plane.rs`. No overlay operation may stall the
/// caller (or a broadcast to every other peer) indefinitely (TR-09).
pub const OVERLAY_TIMEOUT: Duration = Duration::from_secs(3);
/// Idle timeout for a single inbound overlay frame read (TR-10).
pub const OVERLAY_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Cap on concurrent inbound overlay streams/connections (TR-10).
pub const MAX_INBOUND_CONCURRENT: usize = 32;
/// Frame bodies are read in chunks of at most this size, never in one
/// attacker-sized allocation (TR-10).
const FRAME_CHUNK_BYTES: usize = 64 * 1024;

/// Reads one length-prefixed frame, like `wire::read_framed`, but reads the
/// body in bounded chunks and applies an idle timeout to every chunk, so a
/// peer that advertises a 16 MiB frame and then stalls cannot hold a task
/// (and its memory) forever (TR-10).
pub async fn read_framed_bounded<R: AsyncRead + Unpin>(stream: &mut R) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    tokio::time::timeout(OVERLAY_IDLE_TIMEOUT, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| anyhow!("overlay frame read timed out"))??;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_STREAM_FRAME_BYTES {
        bail!("invalid stream frame length: {len}");
    }
    let mut buf = Vec::with_capacity(len.min(FRAME_CHUNK_BYTES));
    let mut remaining = len;
    while remaining > 0 {
        let take = remaining.min(FRAME_CHUNK_BYTES);
        let start = buf.len();
        buf.resize(start + take, 0);
        tokio::time::timeout(
            OVERLAY_IDLE_TIMEOUT,
            stream.read_exact(&mut buf[start..start + take]),
        )
        .await
        .map_err(|_| anyhow!("overlay frame read timed out"))??;
        remaining -= take;
    }
    Ok(buf)
}

/// Atomically inserts `stream` for `peer` if no stream is recorded yet
/// (TR-17). Returns the shared handle on success; returns `None` when
/// another connection already won the race — the caller must drop the losing
/// stream (dropping closes it) instead of overwriting the winner.
pub async fn try_insert_stream<S>(
    map: &RwLock<HashMap<NodeId, Arc<Mutex<S>>>>,
    peer: NodeId,
    stream: S,
) -> Option<Arc<Mutex<S>>> {
    let mut guard = map.write().await;
    if guard.contains_key(&peer) {
        return None;
    }
    let shared = Arc::new(Mutex::new(stream));
    guard.insert(peer, shared.clone());
    Some(shared)
}

/// Removes `peer` from `map` only if the recorded stream is still `shared`
/// (a newer winning connection must not be evicted by an old reader exiting).
pub async fn remove_stream_if<S>(
    map: &RwLock<HashMap<NodeId, Arc<Mutex<S>>>>,
    peer: NodeId,
    shared: &Arc<Mutex<S>>,
) {
    let mut guard = map.write().await;
    if let Some(cur) = guard.get(&peer) {
        if Arc::ptr_eq(cur, shared) {
            guard.remove(&peer);
        }
    }
}

/// Spawned reader for one outbound overlay stream. Forwards frames to the
/// engine until the stream ends or errors, then removes the dead stream from
/// the map so `ensure_connected` can re-dial the peer (TR-08).
pub fn spawn_overlay_reader<S: AsyncRead + Unpin + Send + 'static>(
    streams: Arc<RwLock<HashMap<NodeId, Arc<Mutex<S>>>>>,
    peer: NodeId,
    shared: Arc<Mutex<S>>,
    tx: mpsc::Sender<InboundOverlayPacket>,
    kind: LinkKind,
) {
    tokio::spawn(async move {
        loop {
            let frame = {
                let mut guard = shared.lock().await;
                read_framed_bounded(&mut *guard).await
            };
            match frame {
                Ok(raw) => {
                    if tx
                        .send(InboundOverlayPacket {
                            raw,
                            kind,
                            peer_hint: Some(peer),
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        remove_stream_if(&streams, peer, &shared).await;
    });
}

/// Broadcasts one frame to every target concurrently, each write bounded by
/// `OVERLAY_TIMEOUT` (TR-09). Returns the (peer, stream) pairs that failed
/// or timed out; the caller removes exactly those streams from its map.
pub async fn broadcast_to_streams<S: AsyncWrite + Unpin + Send>(
    targets: Vec<(NodeId, Arc<Mutex<S>>)>,
    raw: &[u8],
) -> Vec<(NodeId, Arc<Mutex<S>>)> {
    let results = join_all(targets.into_iter().map(|(id, stream)| async move {
        let failed = {
            let mut guard = stream.lock().await;
            let r =
                tokio::time::timeout(OVERLAY_TIMEOUT, crate::wire::write_framed(&mut *guard, raw))
                    .await;
            !matches!(r, Ok(Ok(())))
        };
        (id, stream, failed)
    }))
    .await;
    results
        .into_iter()
        .filter_map(|(id, stream, failed)| failed.then_some((id, stream)))
        .collect()
}

/// Writes one frame with the overlay timeout applied (TR-09).
pub async fn write_framed_timeout<S: AsyncWrite + Unpin>(stream: &mut S, raw: &[u8]) -> Result<()> {
    tokio::time::timeout(OVERLAY_TIMEOUT, crate::wire::write_framed(stream, raw))
        .await
        .map_err(|_| anyhow!("overlay send timed out"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncWriteExt};

    #[tokio::test]
    async fn read_framed_bounded_roundtrip_and_rejects_huge_length() {
        // Valid frame via the shared writer.
        let (mut a, mut b) = duplex(64 * 1024);
        crate::wire::write_framed(&mut a, b"hello overlay")
            .await
            .unwrap();
        let got = read_framed_bounded(&mut b).await.unwrap();
        assert_eq!(got, b"hello overlay");

        // A header advertising 16 MiB must be rejected without allocating it.
        let (mut a, mut b) = duplex(64);
        a.write_all(&(16 * 1024 * 1024u32).to_be_bytes())
            .await
            .unwrap();
        assert!(read_framed_bounded(&mut b).await.is_err());
    }

    #[tokio::test]
    async fn read_framed_bounded_waits_for_a_stalled_body() {
        let (mut a, mut b) = duplex(64);
        // Advertise 100 bytes, then send nothing while keeping the writer
        // alive: the reader must wait (not return a partial frame, not spin)
        // instead of holding the task forever without a bound. Its internal
        // idle timeout is 30 s, so the 200 ms outer race must fire first.
        a.write_all(&100u32.to_be_bytes()).await.unwrap();
        let res =
            tokio::time::timeout(Duration::from_millis(200), read_framed_bounded(&mut b)).await;
        assert!(
            res.is_err(),
            "reader must still be waiting on the stalled body"
        );
        drop(a);
    }

    #[tokio::test]
    async fn broadcast_to_blackholed_peer_times_out_without_stalling_healthy_peer() {
        let (mut healthy_a, healthy_b) = duplex(64 * 1024);
        // Black-holed peer: a 1-byte channel buffer whose read end is never
        // read, so the 8-byte frame write pends forever.
        let (_dead_a, dead_b) = duplex(1);
        let peer_ok: NodeId = [1u8; 32];
        let peer_dead: NodeId = [2u8; 32];
        let targets = vec![
            (peer_ok, Arc::new(Mutex::new(healthy_b))),
            (peer_dead, Arc::new(Mutex::new(dead_b))),
        ];
        let start = std::time::Instant::now();
        let dead = broadcast_to_streams(targets, b"ping").await;
        // Must finish in ~OVERLAY_TIMEOUT, not hang on the black hole.
        assert!(start.elapsed() < Duration::from_secs(10));
        assert_eq!(dead.len(), 1);
        assert_eq!(dead[0].0, peer_dead);
        // The healthy peer actually received the frame.
        let mut buf = vec![0u8; 8];
        healthy_a.read_exact(&mut buf).await.unwrap();
        assert_eq!(u32::from_be_bytes(buf[..4].try_into().unwrap()), 4);
    }

    #[tokio::test]
    async fn try_insert_stream_is_atomic_and_loser_is_dropped() {
        let map: RwLock<HashMap<NodeId, Arc<Mutex<tokio::io::DuplexStream>>>> =
            RwLock::new(HashMap::new());
        let peer: NodeId = [9u8; 32];
        let (_, s1) = duplex(64);
        let (_, s2) = duplex(64);
        let first = try_insert_stream(&map, peer, s1).await;
        assert!(first.is_some());
        let second = try_insert_stream(&map, peer, s2).await;
        assert!(second.is_none(), "loser must not overwrite the winner");
        assert_eq!(map.read().await.len(), 1);
    }

    #[tokio::test]
    async fn reader_removes_dead_stream_so_peer_can_redial() {
        let (a, b) = duplex(64 * 1024);
        let peer: NodeId = [5u8; 32];
        let streams: Arc<RwLock<HashMap<NodeId, Arc<Mutex<tokio::io::DuplexStream>>>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let shared = try_insert_stream(&streams, peer, b).await.unwrap();
        let (tx, _rx) = mpsc::channel(8);
        spawn_overlay_reader(streams.clone(), peer, shared, tx, LinkKind::TorOnion);
        // Kill the remote end: the reader must exit and remove the entry.
        drop(a);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !streams.read().await.contains_key(&peer),
            "dead stream must be removed so ensure_connected can re-dial"
        );
    }
}
