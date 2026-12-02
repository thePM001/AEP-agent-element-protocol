//! Tropical (min, +) dependency metric and Alexandrov 0-th Betti connectedness.
//!
//! Models component dependencies as a weighted finite graph:
//! - Tropical shortest-path distance computes exact integer dependency steps
//!   under the `(min, +)` semiring (`None` represents `+\infty`).
//! - `betti_0(subset)` counts connected components of the induced subgraph of
//!   touched components, surfacing split-cluster commits that touch unrelated
//!   subsystems under a single intent.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Directed weighted edge in the repository component dependency graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyEdge {
    pub from: String,
    pub to: String,
    #[serde(default = "default_weight")]
    pub weight: u32,
}

fn default_weight() -> u32 {
    1
}

/// Finite component dependency graph with exact integer tropical distances.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DependencyGraph {
    /// Forward weighted adjacency: `u -> { v: weight }`.
    forward: BTreeMap<String, BTreeMap<String, u32>>,
    /// Undirected neighbor sets for Alexandrov connectedness (`betti_0`).
    undirected: BTreeMap<String, BTreeSet<String>>,
    /// All known nodes in the universe.
    nodes: BTreeSet<String>,
}

impl DependencyGraph {
    /// Empty dependency graph.
    pub fn new() -> Self {
        Self::default()
    }

    /// Build a graph from explicit node names and weighted edges.
    pub fn from_edges(nodes: impl IntoIterator<Item = String>, edges: &[DependencyEdge]) -> Self {
        let mut g = Self::new();
        for n in nodes {
            g.add_node(&n);
        }
        for e in edges {
            g.add_edge(&e.from, &e.to, e.weight.max(1));
        }
        g
    }

    /// Default AEP 2.9 component dependency topology used when no custom graph is supplied.
    pub fn aep_default() -> Self {
        let edges = [
            ("intent-ledger", "intent"),
            ("intent-ledger", "lattice-memory"),
            ("intent-ledger", "evidence-ledger"),
            ("intent-ledger", "hyperlattice"),
            ("intent-ledger", "conformance"),
            ("intent-ledger", "registry"),
            ("intent-ledger", "user-experience"),
            ("intent-ledger", "root"),
            ("intent", "policy-engine"),
            ("intent", "registry"),
            ("agentmesh", "identity"),
            ("agentmesh", "lattice-channels"),
            ("agentmesh", "lattice-crypto"),
            ("agentmesh", "base-node"),
            ("agentmesh", "conformance"),
            ("identity", "proof-bundle"),
            ("identity", "verification"),
            ("base-node", "admit"),
            ("base-node", "envelope"),
            ("base-node", "evidence-ledger"),
            ("base-node", "lattice-memory"),
            ("base-node", "lattice-channels"),
            ("base-node", "conformance"),
            ("base-node", "dock:ucb"),
            ("graph-engine", "envelope"),
            ("graph-engine", "lattice-memory"),
            ("model-gateway", "economics"),
            ("model-gateway", "scanners"),
            ("caw", "base-node"),
            ("caw", "gap"),
            ("conformance", "user-experience"),
            ("registry", "root"),
        ];
        let mut g = Self::new();
        for (a, b) in edges {
            g.add_undirected_edge(a, b, 1);
        }
        g
    }

    pub fn add_node(&mut self, node: &str) {
        self.nodes.insert(node.to_string());
        self.forward.entry(node.to_string()).or_default();
        self.undirected.entry(node.to_string()).or_default();
    }

    /// Add a directed weighted edge `from -> to` (also connects undirected adjacency for Betti-0).
    pub fn add_edge(&mut self, from: &str, to: &str, weight: u32) {
        let w = weight.max(1);
        self.add_node(from);
        self.add_node(to);
        if let Some(adj) = self.forward.get_mut(from) {
            let entry = adj.entry(to.to_string()).or_insert(w);
            if w < *entry {
                *entry = w;
            }
        }
        if let Some(u) = self.undirected.get_mut(from) {
            u.insert(to.to_string());
        }
        if let Some(v) = self.undirected.get_mut(to) {
            v.insert(from.to_string());
        }
    }

    /// Add a symmetric weighted edge `a <-> b`.
    pub fn add_undirected_edge(&mut self, a: &str, b: &str, weight: u32) {
        self.add_edge(a, b, weight);
        self.add_edge(b, a, weight);
    }

    pub fn nodes(&self) -> &BTreeSet<String> {
        &self.nodes
    }

    /// Outgoing neighbors of `node` (directed adjacency).
    pub fn out_neighbors(&self, node: &str) -> BTreeSet<String> {
        self.forward
            .get(node)
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Exact tropical `(min, +)` shortest-path distances from `source` to all reachable nodes.
    /// Deterministic Dijkstra over `BTreeMap` with integer weights >= 1.
    pub fn tropical_distances_from(&self, source: &str) -> BTreeMap<String, u32> {
        let mut dist: BTreeMap<String, u32> = BTreeMap::new();
        if !self.nodes.contains(source) {
            return dist;
        }
        dist.insert(source.to_string(), 0);
        let mut unvisited: BTreeSet<String> = self.nodes.clone();

        while !unvisited.is_empty() {
            let mut next_node: Option<(String, u32)> = None;
            for n in &unvisited {
                if let Some(&d) = dist.get(n) {
                    match &next_node {
                        None => next_node = Some((n.clone(), d)),
                        Some((_, best_d)) if d < *best_d => next_node = Some((n.clone(), d)),
                        _ => {}
                    }
                }
            }
            let Some((u, du)) = next_node else {
                break;
            };
            unvisited.remove(&u);
            if let Some(adj) = self.forward.get(&u) {
                for (v, &w) in adj {
                    let cand = du.saturating_add(w);
                    let improve = dist.get(v).map(|&cur| cand < cur).unwrap_or(true);
                    if improve {
                        dist.insert(v.clone(), cand);
                    }
                }
            }
        }
        dist
    }

    /// Shortest tropical `(min, +)` distance from `src` to `dst`, or `None` if unreachable.
    pub fn tropical_distance(&self, src: &str, dst: &str) -> Option<u32> {
        if src == dst {
            return Some(0);
        }
        self.tropical_distances_from(src).get(dst).copied()
    }

    /// Minimum tropical distance from any seed node in `sources` to `target`.
    pub fn min_tropical_distance_from_set(
        &self,
        sources: &BTreeSet<String>,
        target: &str,
    ) -> Option<u32> {
        if sources.contains(target) {
            return Some(0);
        }
        let mut best: Option<u32> = None;
        for src in sources {
            if let Some(d) = self.tropical_distance(src, target) {
                best = Some(best.map(|b| b.min(d)).unwrap_or(d));
            }
        }
        best
    }

    /// 0-th Betti number `beta_0` of the induced undirected subgraph over `subset`:
    /// counts connected components of `subset` (or `0` when `subset` is empty).
    /// When `subset` touches two unrelated subsystems with no path inside `subset`,
    /// `betti_0` is >= 2.
    pub fn betti_0(&self, subset: &BTreeSet<String>) -> usize {
        if subset.is_empty() {
            return 0;
        }
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut components = 0usize;
        for node in subset {
            if visited.contains(node) {
                continue;
            }
            components += 1;
            let mut queue = VecDeque::new();
            queue.push_back(node.clone());
            visited.insert(node.clone());
            while let Some(cur) = queue.pop_front() {
                if let Some(neighbors) = self.undirected.get(&cur) {
                    for nb in neighbors {
                        if subset.contains(nb) && visited.insert(nb.clone()) {
                            queue.push_back(nb.clone());
                        }
                    }
                }
            }
        }
        components
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tropical_distances_and_betti_zero_work_on_default_graph() {
        let g = DependencyGraph::aep_default();
        assert_eq!(g.tropical_distance("intent-ledger", "intent"), Some(1));
        assert_eq!(
            g.tropical_distance("intent-ledger", "policy-engine"),
            Some(2)
        );
        let coherent: BTreeSet<String> = ["intent-ledger", "intent"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(g.betti_0(&coherent), 1);

        let split: BTreeSet<String> = ["intent-ledger", "economics"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(g.betti_0(&split), 2);
    }
}
