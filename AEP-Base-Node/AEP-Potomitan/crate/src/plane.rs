//! POTOMITAN mesh packet plane: inject, forward and deliver.

use crate::packet::{hop_limit_allows_forward, MeshPacket, PacketError};
use crate::peer::MeshPeer;
use crate::routing::RoutingTable;
use crate::transport::MeshTransport;
use crate::PlaneProof;
use aep_lattice_crypto::SignKeypair;
use std::collections::{BTreeMap, BTreeSet};

pub use crate::transport::PlaneError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardOutcome {
    DeliveredLocal,
    Forwarded { next_hop: String, endpoint: String },
    DroppedHopLimit,
}

impl From<PacketError> for PlaneError {
    fn from(e: PacketError) -> Self {
        PlaneError::Packet(e.to_string())
    }
}

/// 64-sequence sliding replay window per source node (AEP-SEC-010 WP2).
#[derive(Debug, Default, Clone, Copy)]
struct ReplayWindow {
    highest: u64,
    mask: u64,
}

impl ReplayWindow {
    fn check_and_record(&mut self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        if self.highest == 0 {
            self.highest = seq;
            self.mask = 1;
            return true;
        }
        if seq > self.highest {
            let shift = seq - self.highest;
            self.mask = if shift >= 64 {
                1
            } else {
                (self.mask << shift) | 1
            };
            self.highest = seq;
            return true;
        }
        let delta = self.highest - seq;
        if delta >= 64 {
            return false;
        }
        let bit = 1u64 << delta;
        if (self.mask & bit) != 0 {
            return false;
        }
        self.mask |= bit;
        true
    }
}

pub struct MeshPacketPlane<T: MeshTransport> {
    pub local_node_id: String,
    pub routing: RoutingTable,
    pub transport: T,
    next_seq: u64,
    inbox: Vec<MeshPacket>,
    /// Optional local ML-DSA-65 signing keypair used to authenticate outbound packets.
    signer: Option<SignKeypair>,
    /// Registered peer ML-DSA-65 public keys keyed by peer `node_id`.
    peer_keys: BTreeMap<String, Vec<u8>>,
    /// Per-source replay windows blocking duplicate or stale sequence numbers.
    replay: BTreeMap<String, ReplayWindow>,
    /// Endpoints of known peers whose ML-DSA-65 signatures this plane cryptographically verified.
    proven_senders: BTreeSet<String>,
    /// Datagrams dropped because the sender is not a known peer.
    dropped_unknown_sender: u64,
    /// Datagrams dropped because ML-DSA-65 signature verification failed.
    dropped_unauthenticated: u64,
    /// Datagrams dropped because their sequence number failed replay checks.
    dropped_replay: u64,
}

impl<T: MeshTransport> MeshPacketPlane<T> {
    pub fn new(local_node_id: String, transport: T, routing: RoutingTable) -> Self {
        Self {
            local_node_id,
            routing,
            transport,
            next_seq: 1,
            inbox: Vec::new(),
            signer: None,
            peer_keys: BTreeMap::new(),
            replay: BTreeMap::new(),
            proven_senders: BTreeSet::new(),
            dropped_unknown_sender: 0,
            dropped_unauthenticated: 0,
            dropped_replay: 0,
        }
    }

    /// Attach a local ML-DSA-65 signing keypair for outbound packet authentication.
    pub fn with_signer(mut self, signer: SignKeypair) -> Self {
        self.signer = Some(signer);
        self
    }

    /// Replace the local ML-DSA-65 signing keypair on an already-bound plane.
    pub fn set_signer(&mut self, signer: SignKeypair) {
        self.signer = Some(signer);
    }

    /// Register a peer's ML-DSA-65 public key (raw bytes) for inbound signature verification.
    pub fn register_peer_key(&mut self, node_id: impl Into<String>, public_key: Vec<u8>) {
        self.peer_keys.insert(node_id.into(), public_key);
    }

    /// Register every peer's hex-encoded ML-DSA-65 public key from a peer list.
    pub fn register_peers(&mut self, peers: &[MeshPeer]) {
        for p in peers {
            if let Some(ref hex_pk) = p.public_key_hex {
                if let Ok(pk) = hex::decode(hex_pk.trim()) {
                    if !pk.is_empty() {
                        self.peer_keys.insert(p.node_id.clone(), pk);
                    }
                }
            }
        }
    }

    /// What this plane proved: it is bound, how many known peers passed ML-DSA-65
    /// verification and how many routes it holds. A peer that left the routing table
    /// no longer counts.
    pub fn proof(&self) -> PlaneProof {
        let proven = self
            .proven_senders
            .iter()
            .filter(|endpoint| self.routing.knows_endpoint(endpoint))
            .count();
        PlaneProof {
            bound: true,
            proven_peers: u32::try_from(proven).unwrap_or(u32::MAX),
            routes: self.routing.reachable_destinations(),
        }
    }

    /// Datagrams dropped because the sender is not a known peer.
    pub fn dropped_unknown_sender(&self) -> u64 {
        self.dropped_unknown_sender
    }

    /// Datagrams dropped because ML-DSA-65 signature verification failed.
    pub fn dropped_unauthenticated(&self) -> u64 {
        self.dropped_unauthenticated
    }

    /// Datagrams dropped by the per-source replay window.
    pub fn dropped_replay(&self) -> u64 {
        self.dropped_replay
    }

    pub fn set_routing(&mut self, routing: RoutingTable) {
        self.routing = routing;
    }

    pub fn send(&mut self, dst: &str, payload: Vec<u8>) -> Result<u64, PlaneError> {
        let mut pkt = MeshPacket::new(self.local_node_id.clone(), dst, payload)?;
        pkt.seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        if let Some(ref signer) = self.signer {
            pkt.sign_with(signer)?;
        }
        let seq = pkt.seq;
        if dst == self.local_node_id {
            self.inbox.push(pkt);
            return Ok(seq);
        }
        self.dispatch(pkt)?;
        Ok(seq)
    }

    /// Next packet for this node. Enforces known peer endpoint, ML-DSA-65 signature
    /// verification against registered peer public keys and a 64-slot replay window.
    /// Only cryptographically verified ML-DSA-65 peers increment `proven_peers`.
    pub fn poll(&mut self) -> Result<Option<MeshPacket>, PlaneError> {
        if !self.inbox.is_empty() {
            return Ok(Some(self.inbox.remove(0)));
        }
        match self.transport.recv_datagram()? {
            None => Ok(None),
            Some((from, bytes)) => {
                if !self.routing.knows_endpoint(&from) {
                    self.dropped_unknown_sender = self.dropped_unknown_sender.saturating_add(1);
                    return Ok(None);
                }
                let pkt = MeshPacket::decode(&bytes)?;
                let mut crypto_verified = false;
                if let Some(pk) = self.peer_keys.get(&pkt.src) {
                    if !pkt.verify_with(pk) {
                        self.dropped_unauthenticated =
                            self.dropped_unauthenticated.saturating_add(1);
                        return Ok(None);
                    }
                    crypto_verified = true;
                }
                if !self
                    .replay
                    .entry(pkt.src.clone())
                    .or_default()
                    .check_and_record(pkt.seq)
                {
                    self.dropped_replay = self.dropped_replay.saturating_add(1);
                    return Ok(None);
                }
                let outcome = self.ingest(pkt)?;
                if crypto_verified {
                    self.proven_senders.insert(from);
                }
                match outcome {
                    ForwardOutcome::DeliveredLocal => Ok(self.inbox.pop()),
                    ForwardOutcome::DroppedHopLimit => Ok(None),
                    ForwardOutcome::Forwarded { .. } => Ok(None),
                }
            }
        }
    }

    pub fn recv_local(&mut self) -> Option<MeshPacket> {
        if self.inbox.is_empty() {
            None
        } else {
            Some(self.inbox.remove(0))
        }
    }

    fn ingest(&mut self, pkt: MeshPacket) -> Result<ForwardOutcome, PlaneError> {
        if pkt.dst == self.local_node_id {
            self.inbox.push(pkt);
            return Ok(ForwardOutcome::DeliveredLocal);
        }
        if !hop_limit_allows_forward(pkt.hop_limit) {
            return Ok(ForwardOutcome::DroppedHopLimit);
        }
        let mut fwd = pkt;
        if fwd.decrement_hop().is_err() {
            return Err(PlaneError::HopLimit);
        }
        self.dispatch(fwd)
    }

    fn dispatch(&mut self, pkt: MeshPacket) -> Result<ForwardOutcome, PlaneError> {
        let route = self
            .routing
            .route_to(&pkt.dst)
            .cloned()
            .ok_or(PlaneError::UnknownDestination)?;
        let wire = pkt.encode()?;
        self.transport.send_datagram(&route.via_endpoint, &wire)?;
        Ok(ForwardOutcome::Forwarded {
            next_hop: route.next_hop,
            endpoint: route.via_endpoint,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer::MeshPeer;
    use crate::routing::RoutingTable;
    use crate::transport::{MemoryFabric, MemoryTransport, MeshTransport};

    fn peer(id: &str) -> MeshPeer {
        MeshPeer {
            node_id: id.into(),
            endpoint: format!("mem://{id}"),
            public_key_hex: None,
            active: true,
        }
    }

    #[test]
    fn memory_plane_delivers_between_two_nodes() {
        let fabric = MemoryFabric::new();
        let peers_a = vec![peer("b")];
        let peers_b = vec![peer("a")];
        let mut a = MeshPacketPlane::new(
            "a".into(),
            MemoryTransport::bind(fabric.clone(), "a"),
            RoutingTable::rebuild_from_peers(&peers_a),
        );
        let mut b = MeshPacketPlane::new(
            "b".into(),
            MemoryTransport::bind(fabric, "b"),
            RoutingTable::rebuild_from_peers(&peers_b),
        );
        let seq = a.send("b", b"ping".to_vec()).expect("send");
        assert!(seq >= 1);
        let got = b.poll().expect("poll").expect("pkt");
        assert_eq!(got.src, "a");
        assert_eq!(got.dst, "b");
        assert_eq!(got.payload, b"ping");
    }

    #[test]
    fn datagram_from_unknown_sender_is_dropped() {
        let fabric = MemoryFabric::new();
        // b knows a only. x is in nobody's peer list.
        let mut b = MeshPacketPlane::new(
            "b".into(),
            MemoryTransport::bind(fabric.clone(), "b"),
            RoutingTable::rebuild_from_peers(&[peer("a")]),
        );
        let mut x = MemoryTransport::bind(fabric, "x");
        let pkt = MeshPacket::new("x", "b", b"intruder".to_vec()).expect("pkt");
        x.send_datagram("mem://b", &pkt.encode().expect("encode"))
            .expect("send");
        assert!(
            b.poll().expect("poll").is_none(),
            "unknown sender delivered"
        );
        assert!(b.recv_local().is_none(), "unknown sender queued");
        assert_eq!(b.dropped_unknown_sender(), 1);
        assert!(
            !b.proof().authenticated(),
            "unknown sender proved the plane"
        );
    }

    #[test]
    fn known_peer_proves_the_plane_until_it_leaves() {
        let fabric = MemoryFabric::new();
        let kp_a = aep_lattice_crypto::generate_sign_keypair();
        let mut peer_a = peer("a");
        peer_a.public_key_hex = Some(hex::encode(&kp_a.public));
        let mut a = MeshPacketPlane::new(
            "a".into(),
            MemoryTransport::bind(fabric.clone(), "a"),
            RoutingTable::rebuild_from_peers(&[peer("b")]),
        )
        .with_signer(kp_a);
        let mut b = MeshPacketPlane::new(
            "b".into(),
            MemoryTransport::bind(fabric, "b"),
            RoutingTable::rebuild_from_peers(&[peer_a.clone()]),
        );
        b.register_peers(&[peer_a]);
        let before = b.proof();
        assert!(before.bound);
        assert_eq!(before.proven_peers, 0);
        assert_eq!(before.routes, 1);
        a.send("b", b"hello".to_vec()).expect("send");
        b.poll().expect("poll").expect("pkt");
        assert!(b.proof().authenticated());
        assert_eq!(b.proof().proven_peers, 1);
        b.set_routing(RoutingTable::new());
        assert!(!b.proof().authenticated(), "a left the peer list");
    }

    #[test]
    fn unsigned_forged_and_replayed_packets_never_authenticate_plane() {
        let fabric = MemoryFabric::new();
        let kp_a = aep_lattice_crypto::generate_sign_keypair();
        let kp_evil = aep_lattice_crypto::generate_sign_keypair();

        // 1. Unsigned packet from known endpoint never counts as authenticated.
        let mut raw_a = MeshPacketPlane::new(
            "a".into(),
            MemoryTransport::bind(fabric.clone(), "a"),
            RoutingTable::rebuild_from_peers(&[peer("b")]),
        );
        let mut b_unkeyed = MeshPacketPlane::new(
            "b".into(),
            MemoryTransport::bind(fabric.clone(), "b"),
            RoutingTable::rebuild_from_peers(&[peer("a")]),
        );
        raw_a.send("b", b"unsigned".to_vec()).expect("send");
        let _ = b_unkeyed.poll().expect("poll");
        assert!(
            !b_unkeyed.proof().authenticated(),
            "unsigned UDP source match must never report authenticated"
        );

        // 2. Registered peer key refuses forged signatures and replayed sequence numbers.
        let fabric2 = MemoryFabric::new();
        let mut peer_a = peer("a");
        peer_a.public_key_hex = Some(hex::encode(&kp_a.public));
        let mut b_strict = MeshPacketPlane::new(
            "b".into(),
            MemoryTransport::bind(fabric2.clone(), "b"),
            RoutingTable::rebuild_from_peers(&[peer_a.clone()]),
        );
        b_strict.register_peers(&[peer_a]);

        let mut spoof = MemoryTransport::bind(fabric2.clone(), "a");
        let mut forged = MeshPacket::new("a", "b", b"forged".to_vec()).expect("pkt");
        forged.seq = 1;
        forged.sign_with(&kp_evil).expect("sign evil");
        spoof
            .send_datagram("mem://b", &forged.encode().expect("enc"))
            .expect("send forged");
        assert!(b_strict.poll().expect("poll").is_none());
        assert_eq!(b_strict.dropped_unauthenticated(), 1);
        assert!(!b_strict.proof().authenticated());

        let mut valid = MeshPacket::new("a", "b", b"legit".to_vec()).expect("pkt");
        valid.seq = 2;
        valid.sign_with(&kp_a).expect("sign a");
        let wire = valid.encode().expect("enc");
        spoof.send_datagram("mem://b", &wire).expect("send legit");
        assert_eq!(
            b_strict.poll().expect("poll").expect("pkt").payload,
            b"legit"
        );
        assert!(b_strict.proof().authenticated());

        // Exact replay of seq=2 must be dropped.
        spoof.send_datagram("mem://b", &wire).expect("replay");
        assert!(b_strict.poll().expect("poll").is_none());
        assert_eq!(b_strict.dropped_replay(), 1);
    }

    #[test]
    fn unknown_destination_is_error() {
        let fabric = MemoryFabric::new();
        let mut a = MeshPacketPlane::new(
            "a".into(),
            MemoryTransport::bind(fabric, "a"),
            RoutingTable::new(),
        );
        let err = a.send("missing", b"x".to_vec()).expect_err("unknown");
        assert_eq!(err, PlaneError::UnknownDestination);
    }

    #[test]
    fn hop_limit_zero_drops_transit() {
        let fabric = MemoryFabric::new();
        let mut b = MeshPacketPlane::new(
            "b".into(),
            MemoryTransport::bind(fabric.clone(), "b"),
            RoutingTable::rebuild_from_peers(&[peer("c")]),
        );
        let mut pkt = MeshPacket::new("a", "c", b"x".to_vec()).expect("pkt");
        pkt.hop_limit = 0;
        let out = b.ingest(pkt).expect("ingest");
        assert_eq!(out, ForwardOutcome::DroppedHopLimit);
    }

    #[test]
    fn memory_plane_forwards_via_insert() {
        let fabric = MemoryFabric::new();
        let mut table_a = RoutingTable::new();
        table_a.insert(crate::routing::RouteEntry {
            destination: "c".into(),
            next_hop: "b".into(),
            cost: 2,
            via_endpoint: "mem://b".into(),
        });
        let mut table_b = RoutingTable::new();
        table_b.insert(crate::routing::RouteEntry {
            destination: "c".into(),
            next_hop: "c".into(),
            cost: 1,
            via_endpoint: "mem://c".into(),
        });
        // b accepts the transit datagram only because a is a known peer of b.
        table_b.insert(crate::routing::RouteEntry {
            destination: "a".into(),
            next_hop: "a".into(),
            cost: 1,
            via_endpoint: "mem://a".into(),
        });
        let mut a = MeshPacketPlane::new(
            "a".into(),
            MemoryTransport::bind(fabric.clone(), "a"),
            table_a,
        );
        let mut b = MeshPacketPlane::new(
            "b".into(),
            MemoryTransport::bind(fabric.clone(), "b"),
            table_b,
        );
        let mut c = MeshPacketPlane::new(
            "c".into(),
            MemoryTransport::bind(fabric, "c"),
            RoutingTable::rebuild_from_peers(&[peer("b")]),
        );
        a.send("c", b"via-b".to_vec()).expect("send");
        must_none(b.poll().expect("b poll"));
        let got = c.poll().expect("c poll").expect("pkt");
        assert_eq!(got.payload, b"via-b");
        assert_eq!(got.src, "a");
        assert_eq!(got.dst, "c");
    }

    fn must_none(v: Option<MeshPacket>) {
        assert!(v.is_none());
    }

    #[test]
    fn udp_plane_delivers_localhost() {
        use crate::routing::RouteEntry;
        use crate::transport::UdpTransport;
        let ta = UdpTransport::bind("127.0.0.1:0").expect("bind a");
        let tb = UdpTransport::bind("127.0.0.1:0").expect("bind b");
        let ea = ta.local_udp_endpoint().to_string();
        let eb = tb.local_udp_endpoint().to_string();
        let mut ra = RoutingTable::new();
        ra.insert(RouteEntry {
            destination: "b".into(),
            next_hop: "b".into(),
            cost: 1,
            via_endpoint: eb,
        });
        let mut rb = RoutingTable::new();
        rb.insert(RouteEntry {
            destination: "a".into(),
            next_hop: "a".into(),
            cost: 1,
            via_endpoint: ea,
        });
        let mut a = MeshPacketPlane::new("a".into(), ta, ra);
        let mut b = MeshPacketPlane::new("b".into(), tb, rb);
        a.send("b", b"udp-hi".to_vec()).expect("send");
        let mut got = None;
        let mut i = 0u8;
        while i < 40 {
            if let Some(p) = b.poll().expect("poll") {
                got = Some(p);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
            i = i.saturating_add(1);
        }
        let got = got.expect("udp pkt");
        assert_eq!(got.payload, b"udp-hi");
        assert_eq!(got.src, "a");
    }
}
