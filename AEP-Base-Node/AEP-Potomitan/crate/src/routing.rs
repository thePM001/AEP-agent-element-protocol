//! Simplified Yggdrasil-style routing table for POTOMITAN mesh fallback.

use crate::peer::MeshPeer;
use crate::transport::{datagram_target, DatagramTarget};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

/// Adapted from Yggdrasil routing concepts: node key -> next hop + path cost.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteEntry {
    pub destination: String,
    pub next_hop: String,
    pub cost: u32,
    pub via_endpoint: String,
}

#[derive(Debug, Default, Clone)]
pub struct RoutingTable {
    routes: BTreeMap<String, RouteEntry>,
    endpoints: HashSet<DatagramTarget>,
}

impl RoutingTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, entry: RouteEntry) {
        if let Ok(target) = datagram_target(&entry.via_endpoint) {
            self.endpoints.insert(target);
        }
        if let Some(prev) = self.routes.insert(entry.destination.clone(), entry) {
            if let Ok(old_target) = datagram_target(&prev.via_endpoint) {
                if !self
                    .routes
                    .values()
                    .any(|r| datagram_target(&r.via_endpoint).ok().as_ref() == Some(&old_target))
                {
                    self.endpoints.remove(&old_target);
                }
            }
        }
    }

    pub fn rebuild_from_peers(peers: &[MeshPeer]) -> Self {
        let mut table = Self::new();
        for peer in peers.iter().filter(|p| p.active) {
            table.insert(RouteEntry {
                destination: peer.node_id.clone(),
                next_hop: peer.node_id.clone(),
                cost: 1,
                via_endpoint: peer.endpoint.clone(),
            });
        }
        table
    }

    pub fn route_to(&self, destination: &str) -> Option<&RouteEntry> {
        self.routes.get(destination)
    }

    pub fn routes(&self) -> Vec<RouteEntry> {
        self.routes.values().cloned().collect()
    }

    pub fn reachable_destinations(&self) -> u32 {
        self.routes.len() as u32
    }

    /// True when `endpoint` is the next hop endpoint of a route, so a datagram from it
    /// comes from a known peer. Endpoints compare by their datagram target, so
    /// `udp://10.0.0.2:1` and `10.0.0.2:1` are the same sender. A UDP peer must be
    /// listed by the address its datagrams arrive from: a host name never matches.
    pub fn knows_endpoint(&self, endpoint: &str) -> bool {
        let Ok(sender) = datagram_target(endpoint) else {
            return false;
        };
        self.endpoints.contains(&sender)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer::MeshPeer;

    #[test]
    fn builds_direct_routes_for_active_peers() {
        let peers = vec![MeshPeer {
            node_id: "pot-01".into(),
            endpoint: "udp://10.0.0.2:12345".into(),
            public_key_hex: None,
            active: true,
        }];
        let table = RoutingTable::rebuild_from_peers(&peers);
        assert_eq!(table.reachable_destinations(), 1);
        assert_eq!(
            table.route_to("pot-01").unwrap().via_endpoint,
            "udp://10.0.0.2:12345"
        );
        assert!(table.knows_endpoint("udp://10.0.0.2:12345"));
        assert!(table.knows_endpoint("10.0.0.2:12345"));
        assert!(!table.knows_endpoint("udp://10.0.0.3:12345"));
        assert!(!table.knows_endpoint("mem://pot-01"));
    }

    #[test]
    fn inactive_peers_are_not_routed() {
        let peers = vec![
            MeshPeer {
                node_id: "live".into(),
                endpoint: "mem://live".into(),
                public_key_hex: None,
                active: true,
            },
            MeshPeer {
                node_id: "dead".into(),
                endpoint: "mem://dead".into(),
                public_key_hex: None,
                active: false,
            },
        ];
        let table = RoutingTable::rebuild_from_peers(&peers);
        assert_eq!(table.reachable_destinations(), 1);
        assert!(table.route_to("live").is_some());
        assert!(table.route_to("dead").is_none());
    }

    #[test]
    fn unknown_destination_is_none() {
        let table = RoutingTable::new();
        assert!(table.route_to("no-such-node").is_none());
    }

    #[test]
    fn insert_multi_hop_route() {
        let mut table = RoutingTable::new();
        table.insert(RouteEntry {
            destination: "c".into(),
            next_hop: "b".into(),
            cost: 2,
            via_endpoint: "mem://b".into(),
        });
        let r = table.route_to("c").expect("route");
        assert_eq!(r.next_hop, "b");
        assert_eq!(r.cost, 2);
    }

    #[test]
    fn aep_perf_001_knows_endpoint_hashset_parity() {
        let mut table = RoutingTable::new();
        assert!(!table.knows_endpoint("mem://peer-a"));
        table.insert(RouteEntry {
            destination: "peer-a".into(),
            next_hop: "peer-a".into(),
            cost: 1,
            via_endpoint: "mem://peer-a".into(),
        });
        assert!(table.knows_endpoint("mem://peer-a"));
        assert!(!table.knows_endpoint("mem://peer-b"));
        table.insert(RouteEntry {
            destination: "peer-a".into(),
            next_hop: "peer-a".into(),
            cost: 1,
            via_endpoint: "mem://peer-c".into(),
        });
        assert!(table.knows_endpoint("mem://peer-c"));
    }
}
