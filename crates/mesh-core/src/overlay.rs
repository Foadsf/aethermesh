use crate::wire::{LinkKind, NodeId};

/// Inbound packet received from an internet anonymity overlay (Tor v3 or I2P).
pub struct InboundOverlayPacket {
    pub raw: Vec<u8>,
    pub kind: LinkKind,
    pub peer_hint: Option<NodeId>,
}
