use crate::wire::{MeshEnvelope, NodeId};
use anyhow::{anyhow, bail, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use snow::{Builder, HandshakeState, TransportState};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
const NOISE_HANDSHAKE_BUF: usize = 2048;

/// Maximum concurrent Noise sessions (CR-08). Any peer can mint cheap Ed25519
/// identities and handshake-flood; the oldest session is evicted when full.
pub const MAX_NOISE_SESSIONS: usize = 1024;

pub struct NodeIdentity {
    signing_key: SigningKey,
    noise_static: snow::Keypair,
}

impl NodeIdentity {
    pub fn generate() -> Result<Self> {
        // CR-12: the Ed25519 secret is zeroized when this buffer drops.
        let mut ed_secret = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *ed_secret);
        let signing_key = SigningKey::from_bytes(&ed_secret);
        let noise_static = Builder::new(NOISE_PATTERN.parse()?).generate_keypair()?;
        Ok(Self {
            signing_key,
            noise_static,
        })
    }

    /// Validates a loaded identity (CR-11): Noise keys must be 32 bytes each
    /// and must actually build Noise initiator/responder states.
    pub fn validate(&self) -> Result<()> {
        if self.noise_static.private.len() != 32 || self.noise_static.public.len() != 32 {
            bail!("invalid Noise static key length");
        }
        Builder::new(NOISE_PATTERN.parse()?)
            .local_private_key(self.noise_private())?
            .build_initiator()?;
        Builder::new(NOISE_PATTERN.parse()?)
            .local_private_key(self.noise_private())?
            .build_responder()?;
        Ok(())
    }

    pub fn from_secret_bytes(ed_secret: [u8; 32], noise_priv: Vec<u8>, noise_pub: Vec<u8>) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&ed_secret),
            noise_static: snow::Keypair {
                private: noise_priv,
                public: noise_pub,
            },
        }
    }

    pub fn to_secret_bytes(&self) -> ([u8; 32], Vec<u8>, Vec<u8>) {
        (
            self.signing_key.to_bytes(),
            self.noise_static.private.clone(),
            self.noise_static.public.clone(),
        )
    }

    pub fn node_id(&self) -> NodeId {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn sign_raw(&self, data: &[u8]) -> Vec<u8> {
        self.signing_key.sign(data).to_bytes().to_vec()
    }

    pub fn sign_envelope(&self, env: &mut MeshEnvelope) -> Result<()> {
        let bytes = env.signing_bytes()?;
        env.signature = self.sign_raw(&bytes);
        Ok(())
    }

    pub fn verify_envelope(env: &MeshEnvelope) -> Result<()> {
        let vk = VerifyingKey::from_bytes(&env.sender)?;
        let sig_arr: [u8; 64] = env
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("invalid signature length"))?;
        let sig = Signature::from_bytes(&sig_arr);
        let bytes = env.signing_bytes()?;
        vk.verify(&bytes, &sig)
            .map_err(|e| anyhow!("signature verification failed: {e}"))
    }

    pub fn noise_private(&self) -> &[u8] {
        &self.noise_static.private
    }

    pub fn noise_public(&self) -> &[u8] {
        &self.noise_static.public
    }
}

// CR-12: private key material is zeroized when the identity drops instead of
// lingering in heap memory after use. Note ed25519-dalek 3 implements
// `ZeroizeOnDrop` (not `Zeroize`) for `SigningKey`: replacing the key drops
// the live one, and its `Drop` impl zeroizes the secret.
impl Zeroize for NodeIdentity {
    fn zeroize(&mut self) {
        self.signing_key = SigningKey::from_bytes(&[0u8; 32]);
        self.noise_static.private.zeroize();
        self.noise_static.public.zeroize();
    }
}

impl ZeroizeOnDrop for NodeIdentity {}

pub enum PeerSession {
    Handshaking(Box<HandshakeState>),
    Established(Box<TransportState>),
}

pub struct CryptoManager {
    pub identity: Arc<NodeIdentity>,
    sessions: HashMap<NodeId, PeerSession>,
    /// Insertion order of `sessions`, for oldest-first eviction at the cap.
    session_order: VecDeque<NodeId>,
}

impl CryptoManager {
    pub fn new(identity: Arc<NodeIdentity>) -> Self {
        Self {
            identity,
            sessions: HashMap::new(),
            session_order: VecDeque::new(),
        }
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Inserts a session, evicting the oldest one when at `MAX_NOISE_SESSIONS`
    /// (CR-08). Re-inserting an existing peer keeps its original order slot.
    fn insert_session(&mut self, peer: NodeId, session: PeerSession) {
        // Keep `session_order` in sync: a peer re-inserted (e.g. after a
        // failed handshake read in process_handshake) moves to the back.
        self.session_order.retain(|p| *p != peer);
        if self.sessions.len() >= MAX_NOISE_SESSIONS && !self.sessions.contains_key(&peer) {
            if let Some(oldest) = self.session_order.pop_front() {
                self.sessions.remove(&oldest);
            }
        }
        self.session_order.push_back(peer);
        self.sessions.insert(peer, session);
    }

    /// Deterministic initiator rule prevents dual-initiator race conditions.
    pub fn is_initiator_for(&self, peer: &NodeId) -> bool {
        self.identity.node_id() < *peer
    }

    pub fn has_session(&self, peer: &NodeId) -> bool {
        self.sessions.contains_key(peer)
    }

    pub fn is_established(&self, peer: &NodeId) -> bool {
        matches!(self.sessions.get(peer), Some(PeerSession::Established(_)))
    }

    pub fn start_handshake(&mut self, peer: NodeId) -> Result<Vec<u8>> {
        let mut hs = Builder::new(NOISE_PATTERN.parse()?)
            .local_private_key(self.identity.noise_private())?
            .build_initiator()?;
        let mut buf = vec![0u8; NOISE_HANDSHAKE_BUF];
        let len = hs.write_message(&[], &mut buf)?;
        buf.truncate(len);
        self.insert_session(peer, PeerSession::Handshaking(Box::new(hs)));
        Ok(buf)
    }

    pub fn process_handshake(&mut self, peer: NodeId, incoming: &[u8]) -> Result<Option<Vec<u8>>> {
        if !self.sessions.contains_key(&peer) {
            let hs = Builder::new(NOISE_PATTERN.parse()?)
                .local_private_key(self.identity.noise_private())?
                .build_responder()?;
            self.insert_session(peer, PeerSession::Handshaking(Box::new(hs)));
        }

        let session = self.sessions.remove(&peer).unwrap();
        let mut hs = match session {
            PeerSession::Handshaking(h) => h,
            PeerSession::Established(t) => {
                self.insert_session(peer, PeerSession::Established(t));
                return Ok(None);
            }
        };

        // CR-13: a failed read/write must NOT destroy the in-progress session;
        // re-insert the Handshaking state so the handshake can be retried.
        let mut read_buf = vec![0u8; NOISE_HANDSHAKE_BUF];
        if let Err(e) = hs.read_message(incoming, &mut read_buf) {
            self.insert_session(peer, PeerSession::Handshaking(hs));
            return Err(e.into());
        }

        let reply = if !hs.is_handshake_finished() {
            let mut out = vec![0u8; NOISE_HANDSHAKE_BUF];
            match hs.write_message(&[], &mut out) {
                Ok(len) => {
                    out.truncate(len);
                    Some(out)
                }
                Err(e) => {
                    self.insert_session(peer, PeerSession::Handshaking(hs));
                    return Err(e.into());
                }
            }
        } else {
            None
        };

        if hs.is_handshake_finished() {
            let transport = match hs.into_transport_mode() {
                Ok(t) => t,
                Err(e) => {
                    // into_transport_mode consumes `hs`; nothing to restore.
                    return Err(e.into());
                }
            };
            self.insert_session(peer, PeerSession::Established(Box::new(transport)));
        } else {
            self.insert_session(peer, PeerSession::Handshaking(hs));
        }

        Ok(reply)
    }

    pub fn encrypt_for(&mut self, peer: &NodeId, plaintext: &[u8]) -> Result<Vec<u8>> {
        match self.sessions.get_mut(peer) {
            Some(PeerSession::Established(t)) => {
                let mut out = vec![0u8; plaintext.len() + 64];
                let len = t.write_message(plaintext, &mut out)?;
                out.truncate(len);
                Ok(out)
            }
            _ => bail!("no established Noise session for peer"),
        }
    }

    pub fn decrypt_from(&mut self, peer: &NodeId, ciphertext: &[u8]) -> Result<Vec<u8>> {
        match self.sessions.get_mut(peer) {
            Some(PeerSession::Established(t)) => {
                let mut out = vec![0u8; ciphertext.len()];
                let len = t.read_message(ciphertext, &mut out)?;
                out.truncate(len);
                Ok(out)
            }
            _ => bail!("no established Noise session for peer"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{Payload, DEFAULT_TTL};

    #[test]
    fn ed25519_signing_survives_ttl_decrement_and_rejects_tampering() {
        let id = NodeIdentity::generate().unwrap();
        let mut env = MeshEnvelope {
            id: [7u8; 16],
            sender: id.node_id(),
            recipient: None,
            ttl: DEFAULT_TTL,
            timestamp_ms: 1_700_000_000_000,
            payload: Payload::EncryptedMessage {
                channel: "nearby".into(),
                ciphertext: b"hello mesh".to_vec(),
            },
            signature: Vec::new(),
        };
        id.sign_envelope(&mut env).unwrap();
        assert!(NodeIdentity::verify_envelope(&env).is_ok());

        // Hop relay decrements TTL — signature must remain valid.
        env.ttl -= 1;
        assert!(NodeIdentity::verify_envelope(&env).is_ok());

        // Tampering payload invalidates signature.
        env.payload = Payload::EncryptedMessage {
            channel: "nearby".into(),
            ciphertext: b"tampered".to_vec(),
        };
        assert!(NodeIdentity::verify_envelope(&env).is_err());
    }

    #[test]
    fn noise_xx_handshake_and_e2e_encryption() {
        let a_id = Arc::new(NodeIdentity::generate().unwrap());
        let b_id = Arc::new(NodeIdentity::generate().unwrap());
        let mut a = CryptoManager::new(a_id.clone());
        let mut b = CryptoManager::new(b_id.clone());

        let m1 = a.start_handshake(b_id.node_id()).unwrap();
        let m2 = b
            .process_handshake(a_id.node_id(), &m1)
            .unwrap()
            .expect("step 2 reply");
        let m3 = a
            .process_handshake(b_id.node_id(), &m2)
            .unwrap()
            .expect("step 3 reply");
        let done = b.process_handshake(a_id.node_id(), &m3).unwrap();
        assert!(done.is_none());
        assert!(a.is_established(&b_id.node_id()));
        assert!(b.is_established(&a_id.node_id()));

        let secret = b"end-to-end encrypted payload";
        let ct = a.encrypt_for(&b_id.node_id(), secret).unwrap();
        assert_ne!(ct, secret);
        let pt = b.decrypt_from(&a_id.node_id(), &ct).unwrap();
        assert_eq!(pt, secret);
    }
}
