//! Bounded-Window Formal Concept Analysis (Ganter & Wille 1999).
//!
//! Constructs a formal context `K = (G, M, R)` over a bounded rolling window of
//! historical solidified intents `G` (`|G| <= max_window`, default 256) and
//! canonical touched artifact/component attributes `M`.
//!
//! Derivation operators `(.)^up` (intent) and `(.)^down` (extent) form an
//! antitone Galois connection:
//!   `A <= B^down  <=>  B <= A^up`
//! enabling:
//! 1. Deterministic formal concept extraction via Ganter's NextClosure algorithm
//!    (capped at `max_concepts` for strict polynomial runtime).
//! 2. Exact missing-artifact implication closures `C => C^(down, up) \ C`,
//!    flagging historically co-modified components omitted from a new commit.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const DEFAULT_FCA_WINDOW: usize = 256;
pub const DEFAULT_FCA_MAX_CONCEPTS: usize = 256;

/// One formal concept `(extent, intent)` satisfying `extent^up = intent` and `intent^down = extent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormalConcept {
    pub extent: Vec<String>,
    pub intent: Vec<String>,
}

/// Explainable FCA implication and nearest-concept audit result for an attribute set `C`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FcaImplicationReport {
    pub observed: Vec<String>,
    pub closure: Vec<String>,
    pub missing_implied: Vec<String>,
    pub supporting_intents: Vec<String>,
    pub support_count: usize,
    pub nearest_concept_intent: Vec<String>,
    pub concept_jaccard_distance: f64,
    pub context_size: usize,
}

/// Bounded formal context `K = (G, M, R)` over intent IDs and attribute names.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FormalContext {
    /// Ordered object IDs (most recent `max_window` intents).
    objects: Vec<String>,
    /// Sorted attribute universe `M`.
    attributes: Vec<String>,
    /// Incidence matrix: row `i` is the set of attributes held by `objects[i]`.
    rows: Vec<BTreeSet<String>>,
    /// Window cap.
    max_window: usize,
}

impl FormalContext {
    pub fn with_window(max_window: usize) -> Self {
        Self {
            objects: Vec::new(),
            attributes: Vec::new(),
            rows: Vec::new(),
            max_window: max_window.max(1),
        }
    }

    /// Add one intent object and its attribute set into the bounded window.
    pub fn add_object(&mut self, object_id: impl Into<String>, attrs: BTreeSet<String>) {
        if self.objects.len() >= self.max_window {
            self.objects.remove(0);
            self.rows.remove(0);
        }
        self.objects.push(object_id.into());
        self.rows.push(attrs);
        self.rebuild_attributes();
    }

    fn rebuild_attributes(&mut self) {
        let mut all = BTreeSet::new();
        for row in &self.rows {
            for a in row {
                all.insert(a.clone());
            }
        }
        self.attributes = all.into_iter().collect();
    }

    pub fn objects(&self) -> &[String] {
        &self.objects
    }

    pub fn attributes(&self) -> &[String] {
        &self.attributes
    }

    /// Extent operator `B^down = { g in G | forall m in B: (g, m) in R }` (object indices).
    pub fn extent_indices(&self, attrs: &BTreeSet<String>) -> BTreeSet<usize> {
        let mut out = BTreeSet::new();
        for (idx, row) in self.rows.iter().enumerate() {
            if attrs.is_subset(row) {
                out.insert(idx);
            }
        }
        out
    }

    /// Intent operator `A^up = { m in M | forall g in A: (g, m) in R }`.
    pub fn intent_of_indices(&self, obj_indices: &BTreeSet<usize>) -> BTreeSet<String> {
        if obj_indices.is_empty() {
            return self.attributes.iter().cloned().collect();
        }
        let mut iter = obj_indices.iter();
        let Some(&first) = iter.next() else {
            return BTreeSet::new();
        };
        let mut acc = self.rows.get(first).cloned().unwrap_or_default();
        for &idx in iter {
            if let Some(row) = self.rows.get(idx) {
                acc = acc.intersection(row).cloned().collect();
            } else {
                acc.clear();
                break;
            }
        }
        acc
    }

    /// Closure on attributes `B^(down, up)`.
    pub fn close_attributes(&self, attrs: &BTreeSet<String>) -> BTreeSet<String> {
        let ext = self.extent_indices(attrs);
        self.intent_of_indices(&ext)
    }

    /// Closure on objects `A^(up, down)`.
    pub fn close_object_indices(&self, obj_indices: &BTreeSet<usize>) -> BTreeSet<usize> {
        let int = self.intent_of_indices(obj_indices);
        self.extent_indices(&int)
    }

    /// Deterministic formal concept extraction via Ganter's NextClosure algorithm,
    /// bounded to at most `max_concepts` concepts in lectic order.
    pub fn extract_concepts(&self, max_concepts: usize) -> Vec<FormalConcept> {
        let cap = max_concepts.max(1);
        let m_len = self.attributes.len();
        let mut concepts = Vec::new();
        if self.objects.is_empty() {
            return concepts;
        }

        let mut current = self.close_attributes(&BTreeSet::new());
        loop {
            let ext_idx = self.extent_indices(&current);
            let extent = ext_idx
                .iter()
                .filter_map(|&i| self.objects.get(i).cloned())
                .collect();
            concepts.push(FormalConcept {
                extent,
                intent: current.iter().cloned().collect(),
            });
            if concepts.len() >= cap || current.len() == m_len {
                break;
            }
            match self.next_closed_set(&current) {
                Some(next) => current = next,
                None => break,
            }
        }
        concepts
    }

    /// Ganter's NextClosure step: smallest closed attribute set lectically greater than `a`.
    fn next_closed_set(&self, a: &BTreeSet<String>) -> Option<BTreeSet<String>> {
        let m_len = self.attributes.len();
        for i in (0..m_len).rev() {
            let attr_i = &self.attributes[i];
            if a.contains(attr_i) {
                continue;
            }
            // A_i = (A intersect {m_0 .. m_{i-1}}) union {m_i}
            let mut candidate = BTreeSet::new();
            for m in self.attributes.iter().take(i) {
                if a.contains(m) {
                    candidate.insert(m.clone());
                }
            }
            candidate.insert(attr_i.clone());
            let closed = self.close_attributes(&candidate);
            // Check lectic condition: no attribute < i in `closed \ candidate`.
            let valid = self
                .attributes
                .iter()
                .take(i)
                .all(|m| !(closed.contains(m) && !candidate.contains(m)));
            if valid {
                return Some(closed);
            }
        }
        None
    }

    /// Evaluate missing-artifact implications and nearest formal concept for an observed commit.
    pub fn evaluate_implications(
        &self,
        observed: &BTreeSet<String>,
        min_support: usize,
        max_concepts: usize,
    ) -> FcaImplicationReport {
        if self.objects.is_empty() || observed.is_empty() {
            return FcaImplicationReport {
                observed: observed.iter().cloned().collect(),
                closure: observed.iter().cloned().collect(),
                missing_implied: Vec::new(),
                supporting_intents: Vec::new(),
                support_count: 0,
                nearest_concept_intent: Vec::new(),
                concept_jaccard_distance: if self.objects.is_empty() { 0.0 } else { 1.0 },
                context_size: self.objects.len(),
            };
        }

        // First try full observed set `C`; if `C` is novel (`|C^down| < min_support`),
        // aggregate single-attribute closures `a^(down, up)` over attributes `a in C`
        // that have at least `min_support` historical intents.
        let direct_ext = self.extent_indices(observed);
        let (closure, support_ext) = if direct_ext.len() >= min_support {
            (self.intent_of_indices(&direct_ext), direct_ext)
        } else {
            let mut union_closure: BTreeSet<String> = observed.clone();
            let mut union_support: BTreeSet<usize> = BTreeSet::new();
            for attr in observed {
                let single: BTreeSet<String> = [attr.clone()].into_iter().collect();
                let ext = self.extent_indices(&single);
                if ext.len() >= min_support {
                    let cl = self.intent_of_indices(&ext);
                    for m in cl {
                        union_closure.insert(m);
                    }
                    for idx in ext {
                        union_support.insert(idx);
                    }
                }
            }
            (union_closure, union_support)
        };

        let missing_implied: Vec<String> = closure.difference(observed).cloned().collect();
        let supporting_intents: Vec<String> = support_ext
            .iter()
            .filter_map(|&i| self.objects.get(i).cloned())
            .collect();
        let support_count = supporting_intents.len();

        let concepts = self.extract_concepts(max_concepts);
        let mut best_dist = 1.0_f64;
        let mut best_intent: Vec<String> = Vec::new();
        for c in &concepts {
            if c.intent.is_empty() {
                continue;
            }
            let c_set: BTreeSet<String> = c.intent.iter().cloned().collect();
            let inter = observed.intersection(&c_set).count();
            let uni = observed.union(&c_set).count();
            let dist = if uni == 0 {
                0.0
            } else {
                1.0 - (inter as f64 / uni as f64)
            };
            if dist < best_dist
                || ((dist - best_dist).abs() < f64::EPSILON && c.intent < best_intent)
            {
                best_dist = dist;
                best_intent = c.intent.clone();
            }
        }

        FcaImplicationReport {
            observed: observed.iter().cloned().collect(),
            closure: closure.into_iter().collect(),
            missing_implied,
            supporting_intents,
            support_count,
            nearest_concept_intent: best_intent,
            concept_jaccard_distance: best_dist,
            context_size: self.objects.len(),
        }
    }

    /// Direct implication rules `m -> ( {m}^(down,up) \ {m} )` with support >= `min_support`.
    pub fn single_attribute_implications(
        &self,
        min_support: usize,
    ) -> BTreeMap<String, Vec<String>> {
        let mut rules = BTreeMap::new();
        for attr in &self.attributes {
            let single: BTreeSet<String> = [attr.clone()].into_iter().collect();
            let ext = self.extent_indices(&single);
            if ext.len() >= min_support {
                let cl = self.intent_of_indices(&ext);
                let implied: Vec<String> = cl.difference(&single).cloned().collect();
                if !implied.is_empty() {
                    rules.insert(attr.clone(), implied);
                }
            }
        }
        rules
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fca_detects_missing_conformance_implication() {
        let mut ctx = FormalContext::with_window(64);
        ctx.add_object(
            "INT-1",
            ["agentmesh", "conformance"]
                .into_iter()
                .map(String::from)
                .collect(),
        );
        ctx.add_object(
            "INT-2",
            ["agentmesh", "conformance", "identity"]
                .into_iter()
                .map(String::from)
                .collect(),
        );
        ctx.add_object(
            "INT-3",
            ["graph-engine", "envelope"]
                .into_iter()
                .map(String::from)
                .collect(),
        );

        let observed: BTreeSet<String> = ["agentmesh"].into_iter().map(String::from).collect();
        let report = ctx.evaluate_implications(&observed, 2, 64);
        assert_eq!(report.missing_implied, vec![String::from("conformance")]);
        assert_eq!(report.support_count, 2);

        let concepts = ctx.extract_concepts(64);
        assert!(concepts
            .iter()
            .any(|c| c.intent == vec!["agentmesh", "conformance"]));
    }
}
