//! Public Complete-Lattice Morpho-Logic Engine (Matheron, Serra, Bloch & Lang).
//!
//! Defines exact discrete mathematical morphology on the complete Boolean lattice
//! `(P(U), subseteq, cap, cup)` of a finite universe `U` with structuring relation
//! `B subseteq U x U`:
//!
//! - Dilation: `delta_B(X) = { y in U | exists x in X: (x, y) in B }`
//! - Erosion:  `epsilon_B(Y) = { x in U | forall y in U: (x, y) in B => y in Y }`
//! - Closing:  `phi_B(X) = epsilon_B(delta_B(X))`  (extensive, monotone, idempotent)
//! - Opening:  `gamma_B(X) = delta_B(epsilon_B(X))` (anti-extensive, monotone, idempotent)
//!
//! By construction, `(delta_B, epsilon_B)` forms an exact Galois adjunction:
//!   `delta_B(X) subseteq Y  <=>  X subseteq epsilon_B(Y)`
//! for every structuring relation `B` (directed or symmetric).

use crate::topology::DependencyGraph;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Structuring element `B subseteq U x U` over finite universe `U`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuringElement {
    /// Finite lattice universe `U`.
    pub universe: BTreeSet<String>,
    /// Relation `x -> { y | (x, y) in B }`.
    pub relation: BTreeMap<String, BTreeSet<String>>,
}

/// Complete morphological evaluation of an actual commit set `C` against declared intent `I`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MorphoVerdict {
    pub declared: Vec<String>,
    pub actual: Vec<String>,
    pub allowance_steps: u32,
    pub dilated_envelope: Vec<String>,
    pub eroded_core: Vec<String>,
    pub closed_hull: Vec<String>,
    pub opened_core: Vec<String>,
    pub breached: Vec<String>,
    pub within_envelope: bool,
    /// Exact integer morphological drift steps `min { k <= max_steps | C <= delta^k(I) }`.
    pub morphological_distance: Option<u32>,
}

impl StructuringElement {
    /// Build a structuring element directly from a universe and relation map.
    /// Every element mentioned in keys or targets is added to `universe`.
    pub fn new(
        mut universe: BTreeSet<String>,
        relation: BTreeMap<String, BTreeSet<String>>,
    ) -> Self {
        for (k, vs) in &relation {
            universe.insert(k.clone());
            for v in vs {
                universe.insert(v.clone());
            }
        }
        let mut normalized = BTreeMap::new();
        for u in &universe {
            let targets = relation.get(u).cloned().unwrap_or_default();
            normalized.insert(u.clone(), targets);
        }
        Self {
            universe,
            relation: normalized,
        }
    }

    /// Build a structuring element from a `DependencyGraph`:
    /// `(x, y) in B` iff `tropical_distance(x, y) <= step_radius` (and `x == y` when `reflexive`).
    pub fn from_graph(
        graph: &DependencyGraph,
        extra_nodes: &BTreeSet<String>,
        step_radius: u32,
        reflexive: bool,
    ) -> Self {
        let mut universe: BTreeSet<String> = graph.nodes().clone();
        for n in extra_nodes {
            universe.insert(n.clone());
        }
        let mut relation: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for u in &universe {
            let mut targets = BTreeSet::new();
            if reflexive {
                targets.insert(u.clone());
            }
            if step_radius > 0 {
                for (v, dist) in graph.tropical_distances_from(u) {
                    if dist <= step_radius && (reflexive || dist > 0) {
                        targets.insert(v);
                    }
                }
            }
            relation.insert(u.clone(), targets);
        }
        Self { universe, relation }
    }

    /// Dilation `delta_B(X) = union_{x in X} B(x)`.
    pub fn dilate(&self, x: &BTreeSet<String>) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for elem in x {
            if let Some(targets) = self.relation.get(elem) {
                for y in targets {
                    out.insert(y.clone());
                }
            }
        }
        out
    }

    /// Erosion `epsilon_B(Y) = { x in U | B(x) subseteq Y }` (exact upper adjoint of `dilate`).
    pub fn erode(&self, y: &BTreeSet<String>) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for x in &self.universe {
            let ok = self
                .relation
                .get(x)
                .map(|targets| targets.iter().all(|t| y.contains(t)))
                .unwrap_or(true);
            if ok {
                out.insert(x.clone());
            }
        }
        out
    }

    /// Closing `phi_B(X) = epsilon_B(delta_B(X))` (extensive, monotone, idempotent hull).
    pub fn close(&self, x: &BTreeSet<String>) -> BTreeSet<String> {
        self.erode(&self.dilate(x))
    }

    /// Opening `gamma_B(X) = delta_B(epsilon_B(X))` (anti-extensive, monotone, idempotent core).
    pub fn open(&self, x: &BTreeSet<String>) -> BTreeSet<String> {
        self.dilate(&self.erode(x))
    }

    /// Iterated `k`-step dilation `delta_B^k(X)` (`k = 0` returns `X intersect U`).
    pub fn dilate_steps(&self, x: &BTreeSet<String>, steps: u32) -> BTreeSet<String> {
        let mut cur: BTreeSet<String> = x
            .iter()
            .filter(|e| self.universe.contains(*e))
            .cloned()
            .collect();
        for _ in 0..steps {
            let next = self.dilate(&cur);
            if next == cur {
                break;
            }
            cur = next;
        }
        cur
    }

    /// External morphological boundary `delta_B(X) \ X`.
    pub fn external_boundary(&self, x: &BTreeSet<String>) -> BTreeSet<String> {
        self.dilate(x).difference(x).cloned().collect()
    }

    /// Internal morphological boundary `X \ epsilon_B(X)`.
    pub fn internal_boundary(&self, x: &BTreeSet<String>) -> BTreeSet<String> {
        let eroded = self.erode(x);
        x.difference(&eroded).cloned().collect()
    }

    /// Exact integer morphological drift distance `min { k <= max_steps | actual <= delta^k(declared) }`.
    pub fn morphological_distance(
        &self,
        declared: &BTreeSet<String>,
        actual: &BTreeSet<String>,
        max_steps: u32,
    ) -> Option<u32> {
        if actual.is_empty() {
            return Some(0);
        }
        if declared.is_empty() {
            return None;
        }
        let mut frontier: BTreeSet<String> = declared
            .iter()
            .filter(|e| self.universe.contains(*e))
            .cloned()
            .collect();
        if actual.is_subset(&frontier) {
            return Some(0);
        }
        for step in 1..=max_steps {
            let next = self.dilate(&frontier);
            if actual.is_subset(&next) {
                return Some(step);
            }
            if next == frontier {
                return None;
            }
            frontier = next;
        }
        None
    }

    /// Full morphological evaluation of actual components `C` against declared components `I`.
    pub fn evaluate(
        &self,
        declared: &BTreeSet<String>,
        actual: &BTreeSet<String>,
        allowance_steps: u32,
        max_distance_steps: u32,
    ) -> MorphoVerdict {
        let envelope = self.dilate_steps(declared, allowance_steps);
        let eroded = self.erode(declared);
        let closed = self.close(declared);
        let opened = self.open(declared);
        let breached: Vec<String> = actual.difference(&envelope).cloned().collect();
        let within_envelope = breached.is_empty();
        let distance =
            self.morphological_distance(declared, actual, max_distance_steps.max(allowance_steps));

        MorphoVerdict {
            declared: declared.iter().cloned().collect(),
            actual: actual.iter().cloned().collect(),
            allowance_steps,
            dilated_envelope: envelope.into_iter().collect(),
            eroded_core: eroded.into_iter().collect(),
            closed_hull: closed.into_iter().collect(),
            opened_core: opened.into_iter().collect(),
            breached,
            within_envelope,
            morphological_distance: distance,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adjunction_and_breach_detection_hold_on_aep_graph() {
        let g = DependencyGraph::aep_default();
        let b = StructuringElement::from_graph(&g, &BTreeSet::new(), 1, true);
        let declared: BTreeSet<String> = ["intent-ledger"].into_iter().map(String::from).collect();
        let valid_actual: BTreeSet<String> = ["intent-ledger", "intent"]
            .into_iter()
            .map(String::from)
            .collect();
        let v_ok = b.evaluate(&declared, &valid_actual, 1, 6);
        assert!(v_ok.within_envelope);
        assert_eq!(v_ok.morphological_distance, Some(1));
        assert!(v_ok.breached.is_empty());

        let breach_actual: BTreeSet<String> = ["intent-ledger", "economics"]
            .into_iter()
            .map(String::from)
            .collect();
        let v_bad = b.evaluate(&declared, &breach_actual, 1, 6);
        assert!(!v_bad.within_envelope);
        assert_eq!(v_bad.breached, vec![String::from("economics")]);
        assert_eq!(v_bad.morphological_distance, None);

        let ext_boundary = b.external_boundary(&declared);
        assert!(ext_boundary.contains("intent"));
        assert!(!ext_boundary.contains("intent-ledger"));
        let int_boundary = b.internal_boundary(&declared);
        assert!(int_boundary.contains("intent-ledger"));
    }
}
