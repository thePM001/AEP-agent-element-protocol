//! POTOMITAN mesh packet plane: inject, forward and deliver.

use crate::packet::{hop_limit_allows_forward, MeshPacket, PacketError, PACKET_VERSION_SEALED};
use crate::peer::MeshPeer;
use crate::routing::RoutingTable;
use crate::transport::{datagram_target, MeshTransport};
use crate::PlaneProof;
use aep_lattice_crypto::SignKeypair;
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroize;

pub use crate::transport::PlaneError;

/// Maximum distinct registered-peer replay windows tracked concurrently.
pub const MAX_REPLAY_PEERS: usize = 4096;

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

/// 64-sequence sliding replay window per source node.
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
    /// Per-peer AES-256-GCM keys keyed by peer `node_id`.
    peer_aead_keys: BTreeMap<String, [u8; 32]>,
    /// Optional shared mesh AES-256-GCM key used when no per-peer key is configured.
    network_key: Option<[u8; 32]>,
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

impl<T: MeshTransport> Drop for MeshPacketPlane<T> {
    fn drop(&mut self) {
        for key in self.peer_aead_keys.values_mut() {
            key.zeroize();
        }
        if let Some(ref mut key) = self.network_key {
            key.zeroize();
        }
    }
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
            peer_aead_keys: BTreeMap::new(),
            network_key: None,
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

    /// Attach a per-peer AES-256-GCM key for end-to-end sealed v3 payloads.
    pub fn with_peer_aead_key(mut self, peer_id: impl Into<String>, key: [u8; 32]) -> Self {
        self.set_peer_aead_key(peer_id, key);
        self
    }

    /// Insert or replace a per-peer AES-256-GCM key on an already-bound plane.
    pub fn set_peer_aead_key(&mut self, peer_id: impl Into<String>, key: [u8; 32]) {
        if let Some(mut old) = self.peer_aead_keys.insert(peer_id.into(), key) {
            old.zeroize();
        }
    }

    /// Attach a shared mesh AES-256-GCM key for end-to-end sealed v3 payloads.
    pub fn with_network_key(mut self, key: [u8; 32]) -> Self {
        self.set_network_key(key);
        self
    }

    /// Replace the shared mesh AES-256-GCM key on an already-bound plane.
    pub fn set_network_key(&mut self, key: [u8; 32]) {
        if let Some(mut old) = self.network_key.replace(key) {
            old.zeroize();
        }
    }

    fn aead_key_for(&self, peer_id: &str) -> Option<&[u8; 32]> {
        self.peer_aead_keys
            .get(peer_id)
            .or(self.network_key.as_ref())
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
        let signer = self.signer.as_ref().ok_or_else(|| {
            PlaneError::Packet("unauthenticated: signer and AEAD key required".into())
        })?;
        let mut pkt = MeshPacket::new(self.local_node_id.clone(), dst, payload)?;
        pkt.seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        if dst != self.local_node_id {
            let key = *self.aead_key_for(dst).ok_or_else(|| {
                PlaneError::Packet("unauthenticated: signer and AEAD key required".into())
            })?;
            pkt.seal_aead(&key)?;
        }
        pkt.sign_with(signer)?;
        let seq = pkt.seq;
        if dst == self.local_node_id {
            self.inbox.push(pkt);
            return Ok(seq);
        }
        self.dispatch(pkt)?;
        Ok(seq)
    }

    /// Next packet for this node. Enforces known peer endpoint, sealed v3 AEAD payloads,
    /// ML-DSA-65 signature verification against registered peer public keys, reverse-path
    /// endpoint binding and a bounded 64-slot replay window per registered source.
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
                let Ok(mut pkt) = MeshPacket::decode(&bytes) else {
                    self.dropped_unauthenticated = self.dropped_unauthenticated.saturating_add(1);
                    return Ok(None);
                };
                if pkt.version != PACKET_VERSION_SEALED {
                    self.dropped_unauthenticated = self.dropped_unauthenticated.saturating_add(1);
                    return Ok(None);
                }
                let Some(pk) = self.peer_keys.get(&pkt.src) else {
                    self.dropped_unauthenticated = self.dropped_unauthenticated.saturating_add(1);
                    return Ok(None);
                };
                if !pkt.verify_with(pk) {
                    self.dropped_unauthenticated = self.dropped_unauthenticated.saturating_add(1);
                    return Ok(None);
                }
                let expected_via = self
                    .routing
                    .route_to(&pkt.src)
                    .and_then(|r| datagram_target(&r.via_endpoint).ok());
                let actual_from = datagram_target(&from).ok();
                if expected_via.is_none() || expected_via != actual_from {
                    self.dropped_unauthenticated = self.dropped_unauthenticated.saturating_add(1);
                    return Ok(None);
                }
                if !self.replay.contains_key(&pkt.src) && self.replay.len() >= MAX_REPLAY_PEERS {
                    let keys = &self.peer_keys;
                    self.replay.retain(|id, _| keys.contains_key(id));
                    if self.replay.len() >= MAX_REPLAY_PEERS {
                        self.dropped_replay = self.dropped_replay.saturating_add(1);
                        return Ok(None);
                    }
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
                if pkt.dst == self.local_node_id {
                    let Some(key) = self.aead_key_for(&pkt.src).copied() else {
                        self.dropped_unauthenticated =
                            self.dropped_unauthenticated.saturating_add(1);
                        return Ok(None);
                    };
                    if pkt.open_aead(&key).is_err() {
                        self.dropped_unauthenticated =
                            self.dropped_unauthenticated.saturating_add(1);
                        return Ok(None);
                    }
                }
                let outcome = self.ingest(pkt)?;
                self.proven_senders.insert(from);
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

    const TEST_KEY: [u8; 32] = [7u8; 32];

    #[test]
    fn memory_plane_delivers_between_two_nodes() {
        let fabric = MemoryFabric::new();
        let kp_a = aep_lattice_crypto::generate_sign_keypair();
        let mut peer_a = peer("a");
        peer_a.public_key_hex = Some(hex::encode(&kp_a.public));
        let peers_a = vec![peer("b")];
        let peers_b = vec![peer_a.clone()];
        let mut a = MeshPacketPlane::new(
            "a".into(),
            MemoryTransport::bind(fabric.clone(), "a"),
            RoutingTable::rebuild_from_peers(&peers_a),
        )
        .with_signer(kp_a)
        .with_network_key(TEST_KEY);
        let mut b = MeshPacketPlane::new(
            "b".into(),
            MemoryTransport::bind(fabric, "b"),
            RoutingTable::rebuild_from_peers(&peers_b),
        )
        .with_network_key(TEST_KEY);
        b.register_peers(&[peer_a]);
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
        .with_signer(kp_a)
        .with_network_key(TEST_KEY);
        let mut b = MeshPacketPlane::new(
            "b".into(),
            MemoryTransport::bind(fabric, "b"),
            RoutingTable::rebuild_from_peers(&[peer_a.clone()]),
        )
        .with_network_key(TEST_KEY);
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

        // 1. Unkeyed plane refuses send; raw unsigned v1 from known endpoint is dropped.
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
        assert!(raw_a.send("b", b"unsigned".to_vec()).is_err());
        let mut wire_v1 = MeshPacket::new("a", "b", b"unsigned".to_vec()).expect("pkt");
        wire_v1.seq = 1;
        raw_a
            .transport
            .send_datagram("mem://b", &wire_v1.encode().expect("enc"))
            .expect("send raw v1");
        assert!(b_unkeyed.poll().expect("poll").is_none());
        assert_eq!(b_unkeyed.dropped_unauthenticated(), 1);
        assert!(
            !b_unkeyed.proof().authenticated(),
            "unsigned UDP source match must never report authenticated"
        );

        // 2. Registered peer key refuses unencrypted v2, forged signatures and replays.
        let fabric2 = MemoryFabric::new();
        let mut peer_a = peer("a");
        peer_a.public_key_hex = Some(hex::encode(&kp_a.public));
        let mut b_strict = MeshPacketPlane::new(
            "b".into(),
            MemoryTransport::bind(fabric2.clone(), "b"),
            RoutingTable::rebuild_from_peers(&[peer_a.clone()]),
        )
        .with_network_key(TEST_KEY);
        b_strict.register_peers(&[peer_a]);

        let mut spoof = MemoryTransport::bind(fabric2.clone(), "a");
        let mut clear_v2 = MeshPacket::new("a", "b", b"clear".to_vec()).expect("pkt");
        clear_v2.seq = 1;
        clear_v2.sign_with(&kp_a).expect("sign v2");
        spoof
            .send_datagram("mem://b", &clear_v2.encode().expect("enc"))
            .expect("send v2");
        assert!(b_strict.poll().expect("poll").is_none());
        assert_eq!(b_strict.dropped_unauthenticated(), 1);

        let mut forged = MeshPacket::new("a", "b", b"forged".to_vec()).expect("pkt");
        forged.seq = 1;
        forged.seal_aead(&TEST_KEY).expect("seal");
        forged.sign_with(&kp_evil).expect("sign evil");
        spoof
            .send_datagram("mem://b", &forged.encode().expect("enc"))
            .expect("send forged");
        assert!(b_strict.poll().expect("poll").is_none());
        assert_eq!(b_strict.dropped_unauthenticated(), 2);
        assert!(!b_strict.proof().authenticated());

        let mut valid = MeshPacket::new("a", "b", b"legit".to_vec()).expect("pkt");
        valid.seq = 2;
        valid.seal_aead(&TEST_KEY).expect("seal");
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
        let kp_a = aep_lattice_crypto::generate_sign_keypair();
        let mut a = MeshPacketPlane::new(
            "a".into(),
            MemoryTransport::bind(fabric, "a"),
            RoutingTable::new(),
        )
        .with_signer(kp_a)
        .with_network_key(TEST_KEY);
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
        let kp_a = aep_lattice_crypto::generate_sign_keypair();
        let mut a = MeshPacketPlane::new(
            "a".into(),
            MemoryTransport::bind(fabric.clone(), "a"),
            table_a,
        )
        .with_signer(kp_a.clone())
        .with_network_key(TEST_KEY);
        let mut b = MeshPacketPlane::new(
            "b".into(),
            MemoryTransport::bind(fabric.clone(), "b"),
            table_b,
        );
        b.register_peer_key("a", kp_a.public.clone());
        let mut table_c = RoutingTable::rebuild_from_peers(&[peer("b")]);
        table_c.insert(crate::routing::RouteEntry {
            destination: "a".into(),
            next_hop: "b".into(),
            cost: 2,
            via_endpoint: "mem://b".into(),
        });
        let mut c = MeshPacketPlane::new("c".into(), MemoryTransport::bind(fabric, "c"), table_c)
            .with_network_key(TEST_KEY);
        c.register_peer_key("a", kp_a.public.clone());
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
        let kp_a = aep_lattice_crypto::generate_sign_keypair();
        let mut a = MeshPacketPlane::new("a".into(), ta, ra)
            .with_signer(kp_a.clone())
            .with_network_key(TEST_KEY);
        let mut b = MeshPacketPlane::new("b".into(), tb, rb).with_network_key(TEST_KEY);
        b.register_peer_key("a", kp_a.public.clone());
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

    #[test]
    fn aep_sec_040_potomitan_rejects_unsigned_cleartext_and_rpf_spoof() {
        let fault = std::env::var("AEP_SEC040_FAULT").as_deref() == Ok("1");
        let fabric = MemoryFabric::new();
        let kp_a = aep_lattice_crypto::generate_sign_keypair();
        let mut peer_a = peer("a");
        peer_a.public_key_hex = Some(hex::encode(&kp_a.public));
        let peer_c = peer("c");
        let mut b = MeshPacketPlane::new(
            "b".into(),
            MemoryTransport::bind(fabric.clone(), "b"),
            RoutingTable::rebuild_from_peers(&[peer_a.clone(), peer_c]),
        )
        .with_network_key(TEST_KEY);
        b.register_peers(&[peer_a]);
        // Validly sealed+signed by a, but injected from known peer endpoint mem://c (RPF spoof).
        let mut spoofed = MeshPacket::new("a", "b", b"rpf".to_vec()).expect("pkt");
        spoofed.seq = 1;
        spoofed.seal_aead(&TEST_KEY).expect("seal");
        spoofed.sign_with(&kp_a).expect("sign");
        let wire = spoofed.encode().expect("enc");
        let mut from_c = MemoryTransport::bind(fabric.clone(), "c");
        from_c.send_datagram("mem://b", &wire).expect("send");
        let delivered = b.poll().expect("poll").is_some();
        assert_eq!(
            delivered, fault,
            "RPF spoofed source endpoint must be denied"
        );
        assert_eq!(b.dropped_unauthenticated(), 1);
        // Wrong AEAD key must return DENY on miss.
        let mut b_wrong = MeshPacketPlane::new(
            "b2".into(),
            MemoryTransport::bind(fabric.clone(), "b2"),
            RoutingTable::rebuild_from_peers(&[peer("a")]),
        )
        .with_network_key([9u8; 32]);
        b_wrong.register_peer_key("a", kp_a.public.clone());
        let mut bad_key = MeshPacket::new("a", "b2", b"secret".to_vec()).expect("pkt");
        bad_key.seq = 1;
        bad_key.seal_aead(&TEST_KEY).expect("seal");
        bad_key.sign_with(&kp_a).expect("sign");
        let mut from_a = MemoryTransport::bind(fabric, "a");
        from_a
            .send_datagram("mem://b2", &bad_key.encode().expect("enc"))
            .expect("send");
        assert!(b_wrong.poll().expect("poll").is_none());
        assert_eq!(b_wrong.dropped_unauthenticated(), 1);
    }

    #[test]
    fn potomitan_prunes_unregistered_replay_entries_at_cap() {
        let fabric = MemoryFabric::new();
        let kp_a = aep_lattice_crypto::generate_sign_keypair();
        let mut peer_a = peer("a");
        peer_a.public_key_hex = Some(hex::encode(&kp_a.public));
        let mut b = MeshPacketPlane::new(
            "b".into(),
            MemoryTransport::bind(fabric.clone(), "b"),
            RoutingTable::rebuild_from_peers(&[peer_a.clone()]),
        )
        .with_network_key(TEST_KEY);
        b.register_peers(&[peer_a]);
        for i in 0..MAX_REPLAY_PEERS {
            b.replay
                .insert(format!("stale-{i}"), ReplayWindow::default());
        }
        let mut pkt = MeshPacket::new("a", "b", b"ok".to_vec()).expect("pkt");
        pkt.seq = 1;
        pkt.seal_aead(&TEST_KEY).expect("seal");
        pkt.sign_with(&kp_a).expect("sign");
        let mut from_a = MemoryTransport::bind(fabric.clone(), "a");
        from_a
            .send_datagram("mem://b", &pkt.encode().expect("enc"))
            .expect("send");
        let got = b.poll().expect("poll");
        assert!(got.is_some());
        assert_eq!(b.replay.len(), 1);

        // When all MAX_REPLAY_PEERS slots belong to registered peers, a new peer is dropped.
        let mut b_full = MeshPacketPlane::new(
            "b3".into(),
            MemoryTransport::bind(fabric.clone(), "b3"),
            RoutingTable::rebuild_from_peers(&[peer("a")]),
        )
        .with_network_key(TEST_KEY);
        b_full.register_peer_key("a", kp_a.public.clone());
        for i in 0..MAX_REPLAY_PEERS {
            let id = format!("reg-{i}");
            b_full.peer_keys.insert(id.clone(), vec![1u8; 4]);
            b_full.replay.insert(id, ReplayWindow::default());
        }
        let mut pkt2 = MeshPacket::new("a", "b3", b"drop".to_vec()).expect("pkt2");
        pkt2.seq = 2;
        pkt2.seal_aead(&TEST_KEY).expect("seal");
        pkt2.sign_with(&kp_a).expect("sign");
        from_a
            .send_datagram("mem://b3", &pkt2.encode().expect("enc"))
            .expect("send");
        assert!(b_full.poll().expect("poll").is_none());
        assert_eq!(b_full.dropped_replay(), 1);
    }
}
