//! Regression tests for the aethermesh core bug hunt (CR-01–CR-23, slice 1).
//!
//! Each test exercises the security property end-to-end through `MeshEngine`
//! with a recording fake transport — never a helper in isolation — and was
//! verified to fail on the pristine base (see the slice report for the
//! per-test base results).

use anyhow::Result;
use async_trait::async_trait;
use mesh_core::crypto::{CryptoManager, NodeIdentity};
use mesh_core::engine::{MeshEngine, MeshEvent, TransportBackend};
use mesh_core::file_transfer::{FileReassembler, MAX_TOTAL_CHUNKS};
use mesh_core::storage::{load_or_create_identity, PeerBook};
use mesh_core::wire::RadioCaps;
use mesh_core::wire::*;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast;
use zeroize::ZeroizeOnDrop;

// ---------------------------------------------------------------------------
// Fake transport
// ---------------------------------------------------------------------------

#[derive(Default)]
struct RecTransport {
    ble_out: StdMutex<Vec<Vec<u8>>>,
    quic_directed: StdMutex<Vec<(NodeId, Vec<u8>)>>,
    quic_bcast: StdMutex<Vec<Vec<u8>>>,
    overlay_directed: StdMutex<Vec<(NodeId, Vec<u8>)>>,
    overlay_bcast: StdMutex<Vec<Vec<u8>>>,
    wifi_joins: StdMutex<Vec<(String, String)>>,
    wifi_hosts: AtomicUsize,
}

impl RecTransport {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn drain_ble(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *self.ble_out.lock().unwrap())
    }

    fn drain_quic_directed(&self) -> Vec<(NodeId, Vec<u8>)> {
        std::mem::take(&mut *self.quic_directed.lock().unwrap())
    }

    fn drain_overlay_directed(&self) -> Vec<(NodeId, Vec<u8>)> {
        std::mem::take(&mut *self.overlay_directed.lock().unwrap())
    }

    fn drain_all(&self) {
        self.drain_ble();
        self.drain_quic_directed();
        self.drain_overlay_directed();
        *self.quic_bcast.lock().unwrap() = Vec::new();
        *self.overlay_bcast.lock().unwrap() = Vec::new();
    }

    /// Every outbound byte this transport ever recorded, across all channels.
    fn all_outbound(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        out.extend(self.ble_out.lock().unwrap().iter().cloned());
        out.extend(
            self.quic_directed
                .lock()
                .unwrap()
                .iter()
                .map(|(_, raw)| raw.clone()),
        );
        out.extend(self.quic_bcast.lock().unwrap().iter().cloned());
        out.extend(
            self.overlay_directed
                .lock()
                .unwrap()
                .iter()
                .map(|(_, raw)| raw.clone()),
        );
        out.extend(self.overlay_bcast.lock().unwrap().iter().cloned());
        out
    }

    fn wifi_join_count(&self) -> usize {
        self.wifi_joins.lock().unwrap().len()
    }

    fn wifi_host_count(&self) -> usize {
        self.wifi_hosts.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl TransportBackend for RecTransport {
    async fn broadcast_ble_envelope(&self, raw: Vec<u8>) -> Result<()> {
        self.ble_out.lock().unwrap().push(raw);
        Ok(())
    }
    async fn send_quic_envelope(&self, peer: NodeId, raw: Vec<u8>) -> Result<()> {
        self.quic_directed.lock().unwrap().push((peer, raw));
        Ok(())
    }
    async fn broadcast_quic_envelope(&self, raw: Vec<u8>, _exclude: Option<NodeId>) {
        self.quic_bcast.lock().unwrap().push(raw);
    }
    async fn connect_lan_peer(&self, _peer: NodeId, _addrs: Vec<SocketAddr>) -> Result<()> {
        Ok(())
    }
    async fn connected_lan_peers(&self) -> Vec<(NodeId, SocketAddr)> {
        Vec::new()
    }
    async fn send_overlay_envelope(&self, peer: NodeId, raw: Vec<u8>) -> Result<()> {
        self.overlay_directed.lock().unwrap().push((peer, raw));
        Ok(())
    }
    async fn broadcast_overlay_envelope(&self, raw: Vec<u8>, _exclude: Option<NodeId>) {
        self.overlay_bcast.lock().unwrap().push(raw);
    }
    async fn connect_overlay_peer(
        &self,
        _peer: NodeId,
        _endpoints: OverlayEndpoints,
    ) -> Result<()> {
        Ok(())
    }
    async fn local_overlay_endpoints(&self) -> OverlayEndpoints {
        OverlayEndpoints::default()
    }
    async fn known_overlay_peers(&self, _limit: usize) -> Vec<(NodeId, OverlayEndpoints)> {
        Vec::new()
    }
    async fn start_wifi_host(&self, _mode: WifiLinkMode) -> Result<(String, String, String)> {
        self.wifi_hosts.fetch_add(1, Ordering::SeqCst);
        Ok((
            "SECRET-SSID-1234".into(),
            "SECRET-PASS-9876".into(),
            "192.168.49.1".into(),
        ))
    }
    async fn join_wifi_peer(
        &self,
        _mode: WifiLinkMode,
        ssid: &str,
        passphrase: &str,
        _host_ip: &str,
        _port: u16,
    ) -> Result<()> {
        self.wifi_joins
            .lock()
            .unwrap()
            .push((ssid.to_string(), passphrase.to_string()));
        Ok(())
    }
    async fn set_power_mode(&self, _mode: mesh_core::engine::PowerMode) -> Result<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn caps() -> RadioCaps {
    RadioCaps {
        wifi_aware: true,
        wifi_direct_go: true,
        soft_ap_client: true,
        battery_tier: 2,
    }
}

fn caps_with_tier(tier: u8) -> RadioCaps {
    RadioCaps {
        wifi_aware: true,
        wifi_direct_go: true,
        soft_ap_client: true,
        battery_tier: tier,
    }
}

fn new_engine(
    alias: &str,
    caps: RadioCaps,
    transport: Arc<RecTransport>,
) -> (MeshEngine, Arc<NodeIdentity>) {
    let identity = Arc::new(NodeIdentity::generate().unwrap());
    let engine = MeshEngine::new(alias.into(), caps, identity.clone(), transport);
    (engine, identity)
}

fn beacon_payload(alias: &str) -> Payload {
    Payload::Beacon {
        alias: alias.into(),
        caps: caps(),
        known_bundles: Vec::new(),
        lan_addrs: Vec::new(),
        known_lan_peers: Vec::new(),
        overlay: OverlayEndpoints::default(),
        known_overlay_peers: Vec::new(),
    }
}

/// Builds a signed envelope from an arbitrary sender identity.
fn signed_env(
    sender: &NodeIdentity,
    recipient: Option<NodeId>,
    ttl: u8,
    timestamp_ms: u64,
    payload: Payload,
) -> Vec<u8> {
    let id_hash = blake3::hash(&rand::random::<[u8; 32]>());
    let mut id = [0u8; 16];
    id.copy_from_slice(&id_hash.as_bytes()[..16]);
    let mut env = MeshEnvelope {
        id,
        sender: sender.node_id(),
        recipient,
        ttl,
        timestamp_ms,
        payload,
        signature: Vec::new(),
    };
    sender.sign_envelope(&mut env).unwrap();
    env.encode().unwrap()
}

/// Moves directed QUIC/overlay traffic between two engines until quiescent.
async fn pump(a: &MeshEngine, b: &MeshEngine, ta: &Arc<RecTransport>, tb: &Arc<RecTransport>) {
    for (_, raw) in ta.drain_quic_directed() {
        let _ = b.ingest_envelope(&raw, LinkKind::LanWifi).await;
    }
    for (_, raw) in tb.drain_quic_directed() {
        let _ = a.ingest_envelope(&raw, LinkKind::LanWifi).await;
    }
    for (_, raw) in ta.drain_overlay_directed() {
        let _ = b.ingest_envelope(&raw, LinkKind::TorOnion).await;
    }
    for (_, raw) in tb.drain_overlay_directed() {
        let _ = a.ingest_envelope(&raw, LinkKind::TorOnion).await;
    }
}

/// Exchanges beacons and pumps the Noise handshake until both directions
/// can send direct (encrypted) messages.
async fn establish(a: &MeshEngine, b: &MeshEngine, ta: &Arc<RecTransport>, tb: &Arc<RecTransport>) {
    let a_id = a.node_id().await;
    let b_id = b.node_id().await;
    b.broadcast_beacon().await.unwrap();
    for pkt in tb.drain_ble() {
        a.ingest_envelope(&pkt, LinkKind::Ble).await.unwrap();
    }
    a.broadcast_beacon().await.unwrap();
    for pkt in ta.drain_ble() {
        b.ingest_envelope(&pkt, LinkKind::Ble).await.unwrap();
    }
    for _ in 0..30 {
        pump(a, b, ta, tb).await;
        if a.send_text(Some(b_id), "probe".into(), "probe".into())
            .await
            .is_ok()
            && b.send_text(Some(a_id), "probe".into(), "probe".into())
                .await
                .is_ok()
        {
            break;
        }
    }
    assert!(
        a.send_text(Some(b_id), "probe".into(), "probe".into())
            .await
            .is_ok(),
        "Noise session A->B was not established"
    );
    assert!(
        b.send_text(Some(a_id), "probe".into(), "probe".into())
            .await
            .is_ok(),
        "Noise session B->A was not established"
    );
    // Deliver the queued probes instead of dropping them: Noise nonces are
    // strictly ordered, so a sent-but-never-decrypted probe would desync
    // every later direct message/credential/file chunk. Only then discard
    // any leftovers.
    pump(a, b, ta, tb).await;
    pump(a, b, ta, tb).await;
    ta.drain_all();
    tb.drain_all();
}

fn payload_of(raw: &[u8]) -> Payload {
    MeshEnvelope::decode(raw).unwrap().payload
}

fn contains_bytes(haystacks: &[Vec<u8>], needle: &[u8]) -> bool {
    haystacks
        .iter()
        .any(|h| h.windows(needle.len()).any(|w| w == needle))
}

// ---------------------------------------------------------------------------
// CR-01 — Wi-Fi credentials must never appear in plaintext on the wire
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cr01_wifi_credentials_never_appear_in_plaintext() {
    // A (low host score) requests escalation from B (high host score, hosts).
    let ta = RecTransport::new();
    let tb = RecTransport::new();
    let (a, a_id) = new_engine("alice", caps_with_tier(0), ta.clone());
    let (b, _b_id) = new_engine("bob", caps_with_tier(2), tb.clone());
    establish(&a, &b, &ta, &tb).await;

    assert!(a.request_wifi_escalation(b.node_id().await).await.unwrap());
    pump(&a, &b, &ta, &tb).await; // deliver A's offer to B
    assert!(b.confirm_wifi_escalation(a_id.node_id()).await.unwrap());

    // Capture B's credential envelope BEFORE it is delivered: this is the
    // exact byte stream a relay/BLE sniffer would see. It must be the
    // encrypted variant and contain neither credential in any form.
    let cred_raw = tb
        .drain_quic_directed()
        .into_iter()
        .map(|(_, raw)| raw)
        .find(|raw| {
            matches!(
                payload_of(raw),
                Payload::WifiCredentials { .. } | Payload::WifiCredentialsEncrypted { .. }
            )
        })
        .expect("B sent no credentials envelope");
    assert!(
        matches!(
            payload_of(&cred_raw),
            Payload::WifiCredentialsEncrypted { .. }
        ),
        "credentials were sent in the plaintext legacy variant"
    );
    assert!(
        !contains_bytes(std::slice::from_ref(&cred_raw), b"SECRET-SSID-1234"),
        "credential envelope leaks the SSID"
    );
    assert!(
        !contains_bytes(std::slice::from_ref(&cred_raw), b"SECRET-PASS-9876"),
        "credential envelope leaks the passphrase"
    );
    // No BLE broadcast carried credentials at all.
    assert!(
        tb.drain_ble().iter().all(|raw| !matches!(
            payload_of(raw),
            Payload::WifiCredentials { .. } | Payload::WifiCredentialsEncrypted { .. }
        )),
        "B BLE-broadcast credentials"
    );

    // Deliver the credentials to A; A must join with B's real credentials.
    a.ingest_envelope(&cred_raw, LinkKind::LanWifi)
        .await
        .unwrap();
    assert_eq!(tb.wifi_host_count(), 1, "B should have hosted once");
    assert_eq!(ta.wifi_join_count(), 1, "A should have joined once");
    assert_eq!(
        ta.wifi_joins.lock().unwrap()[0],
        (
            "SECRET-SSID-1234".to_string(),
            "SECRET-PASS-9876".to_string()
        ),
        "A must join with B's real credentials"
    );

    // No outbound byte stream from either side may contain the credentials.
    for (name, t) in [("A", &ta), ("B", &tb)] {
        let out = t.all_outbound();
        assert!(
            !contains_bytes(&out, b"SECRET-SSID-1234"),
            "{name} leaked the SSID on the wire"
        );
        assert!(
            !contains_bytes(&out, b"SECRET-PASS-9876"),
            "{name} leaked the passphrase on the wire"
        );
    }

    // The credential bundle must not be advertised in B's beacon inventory:
    // no advertised bundle may be served to a stranger.
    b.broadcast_beacon().await.unwrap();
    let beacon_raw = tb.drain_ble().remove(0);
    let beacon = MeshEnvelope::decode(&beacon_raw).unwrap();
    if let Payload::Beacon { known_bundles, .. } = beacon.payload {
        assert!(
            known_bundles.len() <= 32,
            "beacon advertises a bounded inventory"
        );
        for id in known_bundles {
            let stranger = NodeIdentity::generate().unwrap();
            let req = signed_env(
                &stranger,
                Some(b.node_id().await),
                1,
                now_ms(),
                Payload::BundleRequest { ids: vec![id] },
            );
            tb.drain_all();
            b.ingest_envelope(&req, LinkKind::Ble).await.unwrap();
            assert!(
                tb.drain_quic_directed().is_empty() && tb.drain_ble().is_empty(),
                "B served an advertised bundle to a stranger"
            );
        }
    } else {
        panic!("expected beacon");
    }
}

// ---------------------------------------------------------------------------
// CR-19 — unsolicited WifiCredentials must not force a Wi-Fi join
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cr19_unsolicited_wifi_credentials_are_ignored() {
    let ta = RecTransport::new();
    let tb = RecTransport::new();
    let (a, _a_id) = new_engine("alice", caps(), ta.clone());
    let (b, b_id) = new_engine("bob", caps(), tb.clone());
    let attacker = NodeIdentity::generate().unwrap();
    establish(&a, &b, &ta, &tb).await;
    let mut rx = a.subscribe();

    // Legacy plaintext credentials from a stranger: ignored.
    let creds = signed_env(
        &attacker,
        Some(a.node_id().await),
        1,
        now_ms(),
        Payload::WifiCredentials {
            session_id: 12345,
            mode: WifiLinkMode::EphemeralSoftAp,
            ssid: "EVIL-AP".into(),
            passphrase: "evil-pass".into(),
            host_ip: "192.168.49.1".into(),
            quic_port: QUIC_PORT,
        },
    );
    a.ingest_envelope(&creds, LinkKind::Ble).await.unwrap();
    assert_eq!(
        ta.wifi_join_count(),
        0,
        "joined on unsolicited plaintext creds"
    );

    // Encrypted-variant credentials with a session id we never requested.
    let enc_creds = signed_env(
        &attacker,
        Some(a.node_id().await),
        1,
        now_ms(),
        Payload::WifiCredentialsEncrypted {
            session_id: 99999,
            ciphertext: vec![1, 2, 3, 4],
        },
    );
    a.ingest_envelope(&enc_creds, LinkKind::Ble).await.unwrap();
    assert_eq!(
        ta.wifi_join_count(),
        0,
        "joined on unsolicited encrypted creds"
    );

    // Even from the real peer B, with no pending escalation: ignored.
    let enc_from_b = signed_env(
        &b_id,
        Some(a.node_id().await),
        1,
        now_ms(),
        Payload::WifiCredentialsEncrypted {
            session_id: 424242,
            ciphertext: vec![9, 9, 9],
        },
    );
    a.ingest_envelope(&enc_from_b, LinkKind::Ble).await.unwrap();
    assert_eq!(
        ta.wifi_join_count(),
        0,
        "joined on creds with no pending session"
    );
    assert!(rx.try_recv().is_err());
}

// ---------------------------------------------------------------------------
// CR-20 — unsolicited WifiUpgradeOffer must not force SoftAP hosting
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cr20_unsolicited_wifi_offer_does_not_host() {
    let ta = RecTransport::new();
    let tb = RecTransport::new();
    // Victim wins the host score, so an honoured offer WOULD host.
    let (victim, victim_id) = new_engine("victim", caps_with_tier(2), ta.clone());
    let (attacker, attacker_id) = new_engine("attacker", caps_with_tier(0), tb.clone());
    establish(&victim, &attacker, &ta, &tb).await;
    let mut rx = victim.subscribe();

    // Unsolicited offer: no hosting, no credentials reply — only the event.
    let offer = signed_env(
        &attacker_id,
        Some(victim_id.node_id()),
        1,
        now_ms(),
        Payload::WifiUpgradeOffer {
            session_id: 777,
            prefer_aware: true,
            host_score: 0,
        },
    );
    victim.ingest_envelope(&offer, LinkKind::Ble).await.unwrap();
    assert_eq!(ta.wifi_host_count(), 0, "hosted a SoftAP for a stranger");
    assert!(
        !ta.all_outbound().iter().any(|raw| matches!(
            payload_of(raw),
            Payload::WifiCredentials { .. } | Payload::WifiCredentialsEncrypted { .. }
        )),
        "sent credentials to an unsolicited offerer"
    );
    // The UI is still told, so the user can confirm (confirm path below).
    assert!(matches!(
        rx.try_recv().unwrap(),
        MeshEvent::WifiUpgradeRequested { .. }
    ));

    // A second immediate offer is rate-limited (no second event).
    victim.ingest_envelope(&offer, LinkKind::Ble).await.unwrap();
    assert!(rx.try_recv().is_err(), "repeat offer was not rate-limited");

    // Solicited flow, with a fresh peer (rate-limiting is per-peer): victim
    // requests escalation, attacker offers, victim hosts.
    let tb2 = RecTransport::new();
    let (attacker2, attacker2_id) = new_engine("attacker2", caps_with_tier(0), tb2.clone());
    establish(&victim, &attacker2, &ta, &tb2).await;
    assert!(victim
        .request_wifi_escalation(attacker2_id.node_id())
        .await
        .unwrap());
    // Read the session id from the victim's outbound offer before pumping.
    let session_id = ta
        .drain_quic_directed()
        .into_iter()
        .map(|(_, raw)| MeshEnvelope::decode(&raw).unwrap())
        .find_map(|env| match env.payload {
            Payload::WifiUpgradeOffer { session_id, .. } => Some(session_id),
            _ => None,
        })
        .expect("victim's offer not captured");
    let solicited_offer = signed_env(
        &attacker2_id,
        Some(victim_id.node_id()),
        1,
        now_ms(),
        Payload::WifiUpgradeOffer {
            session_id,
            prefer_aware: true,
            host_score: 0,
        },
    );
    victim
        .ingest_envelope(&solicited_offer, LinkKind::Ble)
        .await
        .unwrap();
    assert_eq!(ta.wifi_host_count(), 1, "solicited offer was not honoured");
    assert!(
        ta.all_outbound()
            .iter()
            .any(|raw| matches!(payload_of(raw), Payload::WifiCredentialsEncrypted { .. })),
        "solicited host did not send encrypted credentials"
    );
}

// ---------------------------------------------------------------------------
// CR-02 — direct file transfers must be encrypted to relays
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cr02_direct_file_transfer_is_encrypted() {
    let ta = RecTransport::new();
    let tb = RecTransport::new();
    let (a, _a_id) = new_engine("alice", caps(), ta.clone());
    let (b, b_id) = new_engine("bob", caps(), tb.clone());
    establish(&a, &b, &ta, &tb).await;
    let mut b_rx = b.subscribe();

    let content = b"TOPSECRET-FILE-CONTENT-7f3a9-donot-leak";
    a.send_file(Some(b_id.node_id()), "secret-plans.txt", content)
        .await
        .unwrap();

    // A relay capturing every outbound byte learns neither content nor name.
    let out = ta.all_outbound();
    assert!(!out.is_empty(), "nothing was sent");
    assert!(
        !contains_bytes(&out, b"TOPSECRET-FILE-CONTENT"),
        "relay can read direct file contents"
    );
    assert!(
        !contains_bytes(&out, b"secret-plans.txt"),
        "relay can read the direct file name"
    );
    assert!(
        out.iter()
            .all(|raw| !matches!(payload_of(raw), Payload::FileChunk { .. })),
        "direct transfer used the plaintext FileChunk variant"
    );

    // …but the intended recipient still gets the intact file.
    for (_, raw) in ta.drain_quic_directed() {
        b.ingest_envelope(&raw, LinkKind::LanWifi).await.unwrap();
    }
    match b_rx.recv().await.unwrap() {
        MeshEvent::FileReceived { file, .. } => {
            assert_eq!(file.file_name, "secret-plans.txt");
            assert_eq!(file.bytes, content);
        }
        other => panic!("unexpected event: {other:?}"),
    }
}

#[tokio::test]
async fn cr02_direct_file_transfer_refuses_without_noise_session() {
    let ta = RecTransport::new();
    let tb = RecTransport::new();
    let (a, _a_id) = new_engine("alice", caps(), ta.clone());
    let (_b, b_id) = new_engine("bob", caps(), tb.clone());
    // No beacon exchange / handshake: no Noise session exists.
    let err = a
        .send_file(Some(b_id.node_id()), "x.bin", b"data")
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("Noise session"),
        "unexpected error: {err}"
    );
    assert!(ta.all_outbound().is_empty(), "plaintext was sent anyway");
}

// ---------------------------------------------------------------------------
// CR-03 — stale/future envelopes are dropped; dedup still works
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cr03_stale_and_future_envelopes_are_dropped() {
    let t = RecTransport::new();
    let (victim, _id) = new_engine("victim", caps(), t.clone());
    let attacker = NodeIdentity::generate().unwrap();
    let mut rx = victim.subscribe();

    let msg = |ts: u64| {
        signed_env(
            &attacker,
            None,
            DEFAULT_TTL,
            ts,
            Payload::EncryptedMessage {
                channel: "nearby".into(),
                ciphertext: b"hello".to_vec(),
            },
        )
    };

    // 20 minutes old: dropped (no event, no relay).
    victim
        .ingest_envelope(&msg(now_ms() - 20 * 60 * 1000), LinkKind::Ble)
        .await
        .unwrap();
    assert!(rx.try_recv().is_err(), "stale envelope was delivered");
    assert!(t.drain_ble().is_empty(), "stale envelope was relayed");

    // 10 minutes in the future: dropped.
    victim
        .ingest_envelope(&msg(now_ms() + 10 * 60 * 1000), LinkKind::Ble)
        .await
        .unwrap();
    assert!(rx.try_recv().is_err(), "future envelope was delivered");

    // Fresh: delivered once, replay deduped while in the cache.
    let fresh = msg(now_ms());
    victim.ingest_envelope(&fresh, LinkKind::Ble).await.unwrap();
    match rx.recv().await.unwrap() {
        MeshEvent::MessageReceived { text, .. } => assert_eq!(text, "hello"),
        other => panic!("unexpected event: {other:?}"),
    }
    victim.ingest_envelope(&fresh, LinkKind::Ble).await.unwrap();
    assert!(rx.try_recv().is_err(), "replay was not deduped");
}

// ---------------------------------------------------------------------------
// CR-04 — own echoed envelopes are ignored for every payload type
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cr04_self_echo_is_ignored_for_all_payloads() {
    let t = RecTransport::new();
    let identity = Arc::new(NodeIdentity::generate().unwrap());
    let a = MeshEngine::new("alice".into(), caps(), identity.clone(), t.clone());
    a.send_text(None, "nearby".into(), "my own words".into())
        .await
        .unwrap();
    let own_text = t.drain_ble().remove(0);
    a.broadcast_beacon().await.unwrap();
    let own_beacon = t.drain_ble().remove(0);
    let file_data = b"hello";
    a.send_file(None, "own.txt", file_data).await.unwrap();
    let own_file = t.drain_ble().remove(0);

    // A restart keeps the identity but loses the in-memory dedup cache.
    let restarted = MeshEngine::new("alice".into(), caps(), identity.clone(), t.clone());
    let mut rx = restarted.subscribe();
    for raw in [&own_text, &own_beacon, &own_file] {
        restarted
            .ingest_envelope(raw, LinkKind::LanWifi)
            .await
            .unwrap();
    }
    // Self Noise handshake and self plaintext credentials must also be inert.
    let self_hs = signed_env(
        &identity,
        Some(identity.node_id()),
        DEFAULT_TTL,
        now_ms(),
        Payload::NoiseHandshake {
            step: 1,
            data: vec![0u8; 64],
        },
    );
    restarted
        .ingest_envelope(&self_hs, LinkKind::LanWifi)
        .await
        .unwrap();
    let self_creds = signed_env(
        &identity,
        Some(identity.node_id()),
        1,
        now_ms(),
        Payload::WifiCredentials {
            session_id: 1,
            mode: WifiLinkMode::EphemeralSoftAp,
            ssid: "OWN-SSID".into(),
            passphrase: "own-pass".into(),
            host_ip: "192.168.49.1".into(),
            quic_port: QUIC_PORT,
        },
    );
    restarted
        .ingest_envelope(&self_creds, LinkKind::LanWifi)
        .await
        .unwrap();

    assert!(
        rx.try_recv().is_err(),
        "own echoed envelope produced an event"
    );
    assert_eq!(t.wifi_join_count(), 0, "own credentials triggered a join");
    assert!(
        t.drain_quic_directed().is_empty(),
        "own handshake produced a reply"
    );
    // Ourselves must not appear in the peer table.
    assert!(
        restarted
            .resolve_peer_by_hex_prefix(&hex_encode(&identity.node_id())[..16])
            .await
            .is_none(),
        "self was inserted into the peer table"
    );
}

// ---------------------------------------------------------------------------
// CR-05 — BundleRequest serves only the intended recipient, capped at 32
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cr05_bundle_request_serves_only_intended_recipient() {
    let ta = RecTransport::new();
    let tb = RecTransport::new();
    let tc = RecTransport::new();
    let (a, _a_id) = new_engine("alice", caps(), ta.clone());
    let (b, b_id) = new_engine("bob", caps(), tb.clone());
    let (_c, c_id) = new_engine("carol", caps(), tc.clone());
    establish(&a, &b, &ta, &tb).await;

    // A sends a direct message to B; A retains it in its DTN store.
    a.send_text(Some(b_id.node_id()), "dm".into(), "for bob only".into())
        .await
        .unwrap();
    let dm_raw = ta.drain_quic_directed().remove(0).1;
    let dm_id = MeshEnvelope::decode(&dm_raw).unwrap().id;

    // Carol (not the recipient) asks for it: nothing is served.
    let req_from_c = signed_env(
        &c_id,
        Some(a.node_id().await),
        1,
        now_ms(),
        Payload::BundleRequest { ids: vec![dm_id] },
    );
    a.ingest_envelope(&req_from_c, LinkKind::Ble).await.unwrap();
    assert!(
        ta.drain_quic_directed().is_empty() && ta.drain_ble().is_empty(),
        "direct bundle was served to a non-recipient"
    );

    // Bob (the recipient) asks for it: served.
    let req_from_b = signed_env(
        &b_id,
        Some(a.node_id().await),
        1,
        now_ms(),
        Payload::BundleRequest { ids: vec![dm_id] },
    );
    a.ingest_envelope(&req_from_b, LinkKind::Ble).await.unwrap();
    let served = ta.drain_quic_directed();
    assert_eq!(served.len(), 1, "recipient was not served its bundle");
    assert_eq!(MeshEnvelope::decode(&served[0].1).unwrap().id, dm_id);

    // Cap: 40 public bundles exist; a 10k-id request serves at most 32.
    let mut public_ids = Vec::new();
    for i in 0..40 {
        a.send_text(None, "nearby".into(), format!("public {i}"))
            .await
            .unwrap();
    }
    for raw in ta.drain_ble() {
        public_ids.push(MeshEnvelope::decode(&raw).unwrap().id);
    }
    let mut huge = public_ids.clone();
    huge.extend((0..10_000).map(|_| [0xAAu8; 16]));
    let req_huge = signed_env(
        &b_id,
        Some(a.node_id().await),
        1,
        now_ms(),
        Payload::BundleRequest { ids: huge },
    );
    ta.drain_all();
    a.ingest_envelope(&req_huge, LinkKind::Ble).await.unwrap();
    let served_huge = ta.drain_quic_directed();
    assert_eq!(served_huge.len(), 32, "BundleRequest cap was not enforced");
}

// ---------------------------------------------------------------------------
// CR-06 — inbound TTL is clamped to DEFAULT_TTL
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cr06_inbound_ttl_is_clamped() {
    let t = RecTransport::new();
    let (victim, _id) = new_engine("victim", caps(), t.clone());
    let attacker = NodeIdentity::generate().unwrap();
    let raw = signed_env(
        &attacker,
        None,
        255,
        now_ms(),
        Payload::EncryptedMessage {
            channel: "nearby".into(),
            ciphertext: b"flood".to_vec(),
        },
    );
    victim.ingest_envelope(&raw, LinkKind::Ble).await.unwrap();
    let relayed = t.drain_ble();
    assert_eq!(relayed.len(), 1, "expected exactly one relayed copy");
    let env = MeshEnvelope::decode(&relayed[0]).unwrap();
    assert!(
        env.ttl < DEFAULT_TTL,
        "relayed TTL {} exceeds DEFAULT_TTL - 1",
        env.ttl
    );
}

// ---------------------------------------------------------------------------
// CR-07 — FileReassembler caps and expiry
// ---------------------------------------------------------------------------

#[test]
fn cr07_file_reassembler_rejects_attacker_controlled_sizes() {
    let mut r = FileReassembler::new();
    let hash = [7u8; 32];
    assert!(r.push_chunk(hash, "x.bin", 0, u32::MAX, vec![1]).is_err());
    assert!(r.push_chunk(hash, "x.bin", 0, 1_000_000, vec![1]).is_err());
    assert!(r
        .push_chunk(hash, "x.bin", 0, MAX_TOTAL_CHUNKS + 1, vec![1])
        .is_err());
    assert!(r
        .push_chunk(hash, "x.bin", 0, 2, vec![0u8; 33 * 1024])
        .is_err());
    assert_eq!(r.in_flight_count(), 0, "rejected chunk left state behind");

    // Many distinct partial transfers stay bounded.
    for i in 0..40u8 {
        let h = [i; 32];
        r.push_chunk(h, "x.bin", 0, 4, vec![1]).unwrap();
    }
    assert!(
        r.in_flight_count() <= 16,
        "in-flight partials unbounded: {}",
        r.in_flight_count()
    );

    // A legitimate transfer still completes.
    let data: Vec<u8> = (0..100_000).map(|i| (i % 253) as u8).collect();
    let (_hash, chunks) = mesh_core::file_transfer::chunk_file("report.bin", &data);
    let mut completed = None;
    for chunk in chunks {
        if let Payload::FileChunk {
            file_hash,
            file_name,
            chunk_index,
            total_chunks,
            data,
        } = chunk
        {
            completed = r
                .push_chunk(file_hash, &file_name, chunk_index, total_chunks, data)
                .unwrap();
        }
    }
    assert_eq!(completed.unwrap().bytes, data);
}

// ---------------------------------------------------------------------------
// CR-08 — peer table, Noise sessions, BLE pending transfers are bounded
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cr08_peer_table_is_bounded() {
    let t = RecTransport::new();
    let (victim, _id) = new_engine("victim", caps(), t.clone());
    let mut rx = victim.subscribe();
    for i in 0..1100 {
        let peer = NodeIdentity::generate().unwrap();
        let raw = signed_env(
            &peer,
            None,
            1,
            now_ms(),
            beacon_payload(&format!("peer-{i}")),
        );
        victim.ingest_envelope(&raw, LinkKind::Ble).await.unwrap();
    }
    // Drain events; the last StatusChanged must show the capped table.
    // (The broadcast channel lags under 2200 events; skip lag gaps.)
    let mut last_status = None;
    let mut max_seen = 0usize;
    loop {
        match rx.try_recv() {
            Ok(ev) => {
                if let MeshEvent::StatusChanged { nearby_peers, .. } = ev {
                    max_seen = max_seen.max(nearby_peers);
                    last_status = Some(nearby_peers);
                }
            }
            Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
            Err(_) => break,
        }
    }
    assert!(max_seen <= 1024, "peer table grew past the cap: {max_seen}");
    assert_eq!(
        last_status,
        Some(1024),
        "peer table did not fill to the cap"
    );
}

#[test]
fn cr08_noise_sessions_are_bounded() {
    let id = Arc::new(NodeIdentity::generate().unwrap());
    let mut mgr = CryptoManager::new(id);
    for i in 0..1050u16 {
        // Distinct peers (1050 > 1024 cap regardless of wrapping).
        let mut peer = [0u8; 32];
        peer[0] = i as u8;
        peer[1] = (i >> 8) as u8;
        let _ = mgr.start_handshake(peer);
    }
    assert!(
        mgr.session_count() <= 1024,
        "sessions unbounded: {}",
        mgr.session_count()
    );
}

#[test]
fn cr08_ble_pending_transfers_are_bounded() {
    let mut reasm = BleReassembler::new();
    for transfer_id in 0..100u32 {
        let frame = postcard::to_allocvec(&BleFrame {
            transfer_id,
            seq: 0,
            total: 2,
            data: vec![1, 2, 3],
        })
        .unwrap();
        reasm.push(&frame).unwrap();
    }
    assert!(
        reasm.pending_count() <= 64,
        "BLE pending transfers unbounded: {}",
        reasm.pending_count()
    );
}

// ---------------------------------------------------------------------------
// CR-10 — identity.bin is created 0600
// ---------------------------------------------------------------------------

#[test]
fn cr10_identity_file_is_created_0600() {
    let dir = std::env::temp_dir().join(format!("aethermesh-cr10-{}", rand::random::<u64>()));
    let _ = load_or_create_identity(&dir).unwrap();
    let path = dir.join("identity.bin");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "identity.bin has mode {mode:o}, not 0600");
    }
    // No predictable temp file is left behind.
    assert!(
        !dir.join("identity.tmp").exists(),
        "predictable identity.tmp left behind"
    );
    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        1,
        "unexpected files in the identity dir"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cr10_predictable_temp_symlink_cannot_clobber_a_victim_file() {
    // CR-10's discriminating property: the old code wrote through the
    // predictable `identity.tmp` path with plain fs::write, so a planted
    // symlink there let an attacker overwrite an arbitrary file with key
    // material (and read it back). The fixed writer uses O_EXCL + a random
    // temp name and never follows that path.
    let dir = std::env::temp_dir().join(format!("aethermesh-cr10b-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    let victim = dir.join("victim.txt");
    std::fs::write(&victim, b"do-not-touch").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&victim, dir.join("identity.tmp")).unwrap();
    let _ = load_or_create_identity(&dir).unwrap();
    assert_eq!(
        std::fs::read(&victim).unwrap(),
        b"do-not-touch",
        "identity creation wrote through the planted identity.tmp symlink"
    );
    assert!(
        dir.join("identity.bin").exists(),
        "identity was not created"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// CR-11 — corrupt identity.bin is rejected
// ---------------------------------------------------------------------------

#[test]
fn cr11_corrupt_identity_is_rejected() {
    // Truncated file.
    let dir = std::env::temp_dir().join(format!("aethermesh-cr11a-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("identity.bin"), b"\x01\x02\x03").unwrap();
    assert!(
        load_or_create_identity(&dir).is_err(),
        "truncated identity accepted"
    );
    let _ = std::fs::remove_dir_all(&dir);

    // Oversized file (100 KiB of zeros).
    let dir = std::env::temp_dir().join(format!("aethermesh-cr11b-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("identity.bin"), vec![0u8; 100 * 1024]).unwrap();
    assert!(
        load_or_create_identity(&dir).is_err(),
        "oversized identity accepted"
    );
    let _ = std::fs::remove_dir_all(&dir);

    // Well-formed postcard but a 5-byte Noise private key (hand-built:
    // 32-byte ed_secret, varint len 5 + 5 bytes, varint len 32 + 32 bytes).
    let dir = std::env::temp_dir().join(format!("aethermesh-cr11c-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut raw = vec![0xAAu8; 32];
    raw.push(5);
    raw.extend_from_slice(&[0xBBu8; 5]);
    raw.push(32);
    raw.extend_from_slice(&[0xCCu8; 32]);
    std::fs::write(dir.join("identity.bin"), raw).unwrap();
    assert!(
        load_or_create_identity(&dir).is_err(),
        "identity with a short Noise key was accepted"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// CR-12 — secrets are zeroized (compile-time trait bound + round-trip)
// ---------------------------------------------------------------------------

#[test]
fn cr12_identity_zeroizes_on_drop() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<NodeIdentity>();
    // And secrets still round-trip through storage.
    let id = NodeIdentity::generate().unwrap();
    let (ed, priv_k, pub_k) = id.to_secret_bytes();
    assert_eq!(priv_k.len(), 32);
    assert_eq!(pub_k.len(), 32);
    let restored = NodeIdentity::from_secret_bytes(ed, priv_k, pub_k);
    assert_eq!(restored.node_id(), id.node_id());
}

// ---------------------------------------------------------------------------
// CR-13 — failed handshake keeps the session; step is validated
// ---------------------------------------------------------------------------

#[test]
fn cr13_failed_handshake_keeps_the_session() {
    let a_id = Arc::new(NodeIdentity::generate().unwrap());
    let b_id = Arc::new(NodeIdentity::generate().unwrap());
    let mut a = CryptoManager::new(a_id.clone());
    let mut b = CryptoManager::new(b_id.clone());

    let m1 = a.start_handshake(b_id.node_id()).unwrap();
    // Garbage mid-handshake must not destroy B's session.
    assert!(b.process_handshake(a_id.node_id(), b"garbage").is_err());
    assert!(
        b.has_session(&a_id.node_id()),
        "session destroyed by bad step"
    );
    // The real step 1 still works afterwards.
    let m2 = b
        .process_handshake(a_id.node_id(), &m1)
        .unwrap()
        .expect("step 2 reply");
    let m3 = a
        .process_handshake(b_id.node_id(), &m2)
        .unwrap()
        .expect("step 3");
    assert!(b.process_handshake(a_id.node_id(), &m3).unwrap().is_none());
    assert!(a.is_established(&b_id.node_id()));
    assert!(b.is_established(&a_id.node_id()));
}

#[tokio::test]
async fn cr13_handshake_step_is_validated() {
    let t = RecTransport::new();
    let (victim, _id) = new_engine("victim", caps(), t.clone());
    let attacker = NodeIdentity::generate().unwrap();
    for step in [0u8, 4, 255] {
        let raw = signed_env(
            &attacker,
            Some(victim.node_id().await),
            DEFAULT_TTL,
            now_ms(),
            Payload::NoiseHandshake {
                step,
                data: vec![0u8; 32],
            },
        );
        // Must not panic (step 255 used to overflow step + 1) and must not
        // produce a reply.
        victim.ingest_envelope(&raw, LinkKind::Ble).await.unwrap();
    }
    assert!(
        t.drain_quic_directed().is_empty(),
        "invalid handshake step produced a reply"
    );
}

// ---------------------------------------------------------------------------
// CR-14 — invite parsing never panics on non-ASCII input
// ---------------------------------------------------------------------------

#[test]
fn cr14_invite_parsing_never_panics_on_non_ascii() {
    // Multi-byte characters in the first 8 bytes of a raw .onion invite.
    let invite = MeshInvite::from_uri("éééééééé.onion").unwrap();
    assert!(invite.alias.starts_with("onion-"));
    assert_eq!(invite.alias.chars().count(), 6 + 8);
    // "€" is 3 bytes, so byte index 8 lands inside a character: base's
    // byte-index slicing panicked here.
    let invite = MeshInvite::from_uri("€€€.onion").unwrap();
    assert!(invite.alias.starts_with("onion-"));
    assert_eq!(invite.alias.chars().count(), 6 + 8);
    let invite = MeshInvite::from_uri("λambda-test.b32.i2p").unwrap();
    assert!(invite.alias.starts_with("i2p-"));
    // Non-ASCII 64-byte string is not a valid 32-byte hex id.
    assert!(hex_decode_32(&"é".repeat(32)).is_none());
    assert!(hex_decode_32(&"ß".repeat(64)).is_none());
    assert!(hex_decode_32("zz".repeat(32).as_str()).is_none());
    assert_eq!(hex_decode_32(&"ab".repeat(32)).unwrap(), [0xABu8; 32]);
}

// ---------------------------------------------------------------------------
// CR-17 — direct-message channel is not visible to relays
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cr17_direct_message_channel_is_not_visible_to_relays() {
    let ta = RecTransport::new();
    let tb = RecTransport::new();
    let (a, _a_id) = new_engine("alice", caps(), ta.clone());
    let (b, b_id) = new_engine("bob", caps(), tb.clone());
    establish(&a, &b, &ta, &tb).await;
    let mut b_rx = b.subscribe();

    a.send_text(
        Some(b_id.node_id()),
        "secret-channel-xyz".into(),
        "hello bob".into(),
    )
    .await
    .unwrap();
    let out = ta.all_outbound();
    assert!(
        !contains_bytes(&out, b"secret-channel-xyz"),
        "relay can read the direct-message channel"
    );
    for raw in &out {
        if let Payload::EncryptedMessage { channel, .. } = payload_of(raw) {
            assert!(channel.is_empty(), "envelope channel leaked for a DM");
        }
    }
    for (_, raw) in ta.drain_quic_directed() {
        b.ingest_envelope(&raw, LinkKind::LanWifi).await.unwrap();
    }
    match b_rx.recv().await.unwrap() {
        MeshEvent::MessageReceived { channel, text, .. } => {
            assert_eq!(channel, "secret-channel-xyz");
            assert_eq!(text, "hello bob");
        }
        other => panic!("unexpected event: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// CR-18 — corrupt peers.json is preserved and reported; entries validated
// ---------------------------------------------------------------------------

#[test]
fn cr18_corrupt_peers_json_is_preserved_and_reported() {
    let dir = std::env::temp_dir().join(format!("aethermesh-cr18a-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("peers.json"), b"{ truncated json").unwrap();
    let err = PeerBook::load(&dir).unwrap_err();
    assert!(
        err.to_string().contains("corrupt"),
        "unexpected error: {err}"
    );
    assert!(
        !dir.join("peers.json").exists(),
        "corrupt file was left in place"
    );
    let backups: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("peers.json.corrupt-"))
        .collect();
    assert_eq!(
        backups.len(),
        1,
        "corrupt file was not preserved: {backups:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);

    // Oversized peers.json is rejected, not read unboundedly.
    let dir = std::env::temp_dir().join(format!("aethermesh-cr18b-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("peers.json"), vec![b'x'; 2 * 1024 * 1024]).unwrap();
    assert!(PeerBook::load(&dir).is_err());
    let _ = std::fs::remove_dir_all(&dir);

    // Over-long alias / far-future timestamp are validated on load.
    let dir = std::env::temp_dir().join(format!("aethermesh-cr18c-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut book = PeerBook::load(&dir).unwrap();
    book.upsert(
        [0x33u8; 32],
        "x".repeat(500),
        OverlayEndpoints {
            onion_v3: Some("testnode.onion".into()),
            i2p_dest: None,
            iroh_id: None,
        },
        now_ms() + 30 * 86_400_000, // 30 days in the future
    );
    book.save().unwrap();
    let reloaded = PeerBook::load(&dir).unwrap();
    let peers = reloaded.all_peers();
    assert_eq!(peers.len(), 1);
    assert!(peers[0].1.alias.chars().count() <= 128, "alias not capped");
    assert!(
        peers[0].1.last_seen_ms <= now_ms() + 1_000,
        "far-future last_seen_ms not clamped"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// CR-21 — hex-prefix resolution needs a long, unique prefix
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cr21_hex_prefix_resolution_requires_long_unique_prefix() {
    let t = RecTransport::new();
    let (victim, _id) = new_engine("victim", caps(), t.clone());
    let peer_a = NodeIdentity::generate().unwrap();
    let peer_b = NodeIdentity::generate().unwrap();
    for (peer, name) in [(&peer_a, "a"), (&peer_b, "b")] {
        let raw = signed_env(peer, None, 1, now_ms(), beacon_payload(name));
        victim.ingest_envelope(&raw, LinkKind::Ble).await.unwrap();
    }
    assert!(victim.resolve_peer_by_hex_prefix("").await.is_none());
    assert!(victim.resolve_peer_by_hex_prefix("a").await.is_none());
    let hex_a = hex_encode(&peer_a.node_id());
    assert!(victim
        .resolve_peer_by_hex_prefix(&hex_a[..4])
        .await
        .is_none());
    assert!(victim
        .resolve_peer_by_hex_prefix(&hex_a[..7])
        .await
        .is_none());
    assert_eq!(
        victim.resolve_peer_by_hex_prefix(&hex_a[..8]).await,
        Some(peer_a.node_id()),
        "unique 8-char prefix did not resolve"
    );
    assert_eq!(
        victim.resolve_peer_by_hex_prefix(&hex_a).await,
        Some(peer_a.node_id()),
        "full hex id did not resolve"
    );
    assert!(victim.resolve_peer_by_hex_prefix("zz").await.is_none());
    assert!(victim
        .resolve_peer_by_hex_prefix("00000000")
        .await
        .is_none());
}

// ---------------------------------------------------------------------------
// CR-22 — raw invite node ids are flagged as unverified placeholders
// ---------------------------------------------------------------------------

#[test]
fn cr22_raw_invite_node_id_is_flagged_unverified() {
    let raw_onion =
        MeshInvite::from_uri("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.onion")
            .unwrap();
    assert!(raw_onion.node_id_is_unverified_placeholder());
    let raw_i2p = MeshInvite::from_uri("abcdef123456.b32.i2p").unwrap();
    assert!(raw_i2p.node_id_is_unverified_placeholder());
    let real = MeshInvite {
        node_id: [0xABu8; 32],
        alias: "foad laptop".into(),
        endpoints: OverlayEndpoints {
            onion_v3: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion".into()),
            i2p_dest: None,
            iroh_id: None,
        },
    };
    assert!(!real.node_id_is_unverified_placeholder());
    assert_eq!(MeshInvite::from_uri(&real.to_uri()).unwrap(), real);
}

// ---------------------------------------------------------------------------
// CR-23 — DTN store evicts the oldest bundle when full
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cr23_dtn_store_evicts_oldest_when_full() {
    let ta = RecTransport::new();
    let tb = RecTransport::new();
    let (a, _a_id) = new_engine("alice", caps(), ta.clone());
    let (b, b_id) = new_engine("bob", caps(), tb.clone());
    establish(&a, &b, &ta, &tb).await;

    // Fill the store past its 512-bundle cap with public broadcasts.
    let mut ids = Vec::new();
    for i in 0..600 {
        a.send_text(None, "nearby".into(), format!("public {i}"))
            .await
            .unwrap();
    }
    for raw in ta.drain_ble() {
        ids.push(MeshEnvelope::decode(&raw).unwrap().id);
    }
    assert_eq!(ids.len(), 600);

    // The oldest bundle must have been evicted; the newest must be served.
    let oldest = ids[0];
    let newest = ids[599];
    let req_oldest = signed_env(
        &b_id,
        Some(a.node_id().await),
        1,
        now_ms(),
        Payload::BundleRequest { ids: vec![oldest] },
    );
    a.ingest_envelope(&req_oldest, LinkKind::Ble).await.unwrap();
    assert!(
        ta.drain_quic_directed().is_empty() && ta.drain_ble().is_empty(),
        "evicted oldest bundle was still served"
    );
    let req_newest = signed_env(
        &b_id,
        Some(a.node_id().await),
        1,
        now_ms(),
        Payload::BundleRequest { ids: vec![newest] },
    );
    a.ingest_envelope(&req_newest, LinkKind::Ble).await.unwrap();
    let served = ta.drain_quic_directed();
    assert_eq!(
        served.len(),
        1,
        "newest bundle was not served after eviction"
    );
    assert_eq!(MeshEnvelope::decode(&served[0].1).unwrap().id, newest);
}
