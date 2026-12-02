//! Bounded Bitset Formal Concept Analysis (Galois Lattice) in pure discrete integer math.
//!
//! Models up to 256 objects (accepted attractors or recent denial clusters) and up to
//! 256 canonical discrete structural attributes per domain as `[u64; 4]` bitsets.
//! Computes exact Galois derivation operators (`extent_to_intent`, `intent_to_extent`),
//! Galois closure (`closure`), deterministic Ganter `NextClosure` formal concepts and
//! attribute implication rules (`P => closure(P) \ P`).
//!
//! Zero floating-point arithmetic, zero hyperbolic geometry and zero I/O: native builds,
//! `wasm32-wasip2` components and TypeScript parity produce bit-identical concept lattices.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Upper bound of objects in one bounded Formal Concept Analysis context.
pub const MAX_FCA_OBJECTS: usize = 256;
/// Upper bound of discrete attributes in one bounded Formal Concept Analysis context.
pub const MAX_FCA_ATTRS: usize = 256;
/// Default cap on extracted formal concepts returned in one summary.
pub const DEFAULT_MAX_CONCEPTS: usize = 64;

/// A subset of up to 256 discrete attributes or objects stored in four 64 bit words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Bitset256(pub [u64; 4]);

impl Bitset256 {
    pub const EMPTY: Self = Bitset256([0; 4]);

    /// All bits `0..len` set to 1 (`len` clamped to 256).
    pub fn universal(len: usize) -> Self {
        let clamped = len.min(256);
        let mut words = [0u64; 4];
        let full_words = clamped / 64;
        for word in words.iter_mut().take(full_words) {
            *word = u64::MAX;
        }
        let rem = clamped % 64;
        if rem > 0 && full_words < 4 {
            words[full_words] = (1u64 << rem) - 1;
        }
        Bitset256(words)
    }

    pub fn is_empty(&self) -> bool {
        self.0 == [0; 4]
    }

    pub fn insert(&mut self, index: usize) {
        if index < 256 {
            self.0[index / 64] |= 1u64 << (index % 64);
        }
    }

    pub fn remove(&mut self, index: usize) {
        if index < 256 {
            self.0[index / 64] &= !(1u64 << (index % 64));
        }
    }

    pub fn contains(&self, index: usize) -> bool {
        if index >= 256 {
            return false;
        }
        (self.0[index / 64] & (1u64 << (index % 64))) != 0
    }

    pub fn count_ones(&self) -> u32 {
        self.0[0].count_ones()
            + self.0[1].count_ones()
            + self.0[2].count_ones()
            + self.0[3].count_ones()
    }

    pub fn intersect(&self, other: &Self) -> Self {
        Bitset256([
            self.0[0] & other.0[0],
            self.0[1] & other.0[1],
            self.0[2] & other.0[2],
            self.0[3] & other.0[3],
        ])
    }

    pub fn union(&self, other: &Self) -> Self {
        Bitset256([
            self.0[0] | other.0[0],
            self.0[1] | other.0[1],
            self.0[2] | other.0[2],
            self.0[3] | other.0[3],
        ])
    }

    pub fn difference(&self, other: &Self) -> Self {
        Bitset256([
            self.0[0] & !other.0[0],
            self.0[1] & !other.0[1],
            self.0[2] & !other.0[2],
            self.0[3] & !other.0[3],
        ])
    }

    pub fn is_subset_of(&self, other: &Self) -> bool {
        self.difference(other).is_empty()
    }

    /// Mask to keep only indices strictly below `limit`.
    pub fn prefix(&self, limit: usize) -> Self {
        self.intersect(&Self::universal(limit))
    }

    /// Indices of all set bits in ascending order.
    pub fn indices(&self) -> Vec<usize> {
        let mut out = Vec::with_capacity(self.count_ones() as usize);
        for (word_idx, &word) in self.0.iter().enumerate() {
            let mut w = word;
            while w != 0 {
                let tz = w.trailing_zeros() as usize;
                out.push(word_idx * 64 + tz);
                w &= w - 1;
            }
        }
        out
    }
}

/// One formal concept `(A, B)` where `A^up == B` and `B^down == A`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormalConcept {
    pub extent: Bitset256,
    pub intent: Bitset256,
    pub extent_ids: Vec<String>,
    pub intent_attrs: Vec<String>,
    pub support: u64,
}

/// Deterministic implication `premise => conclusion` supported by `support` objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConceptImplication {
    pub premise: Vec<String>,
    pub conclusion: Vec<String>,
    pub object_count: u32,
    pub support: u64,
}

/// Bounded Formal Concept Analysis context `(G, M, I)` with integer object weights.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormalContext {
    objects: Vec<String>,
    weights: Vec<u64>,
    attrs: Vec<String>,
    attr_index: BTreeMap<String, usize>,
    object_rows: Vec<Bitset256>,
    attr_cols: Vec<Bitset256>,
}

impl Default for FormalContext {
    fn default() -> Self {
        Self::new()
    }
}

impl FormalContext {
    pub fn new() -> Self {
        FormalContext {
            objects: Vec::new(),
            weights: Vec::new(),
            attrs: Vec::new(),
            attr_index: BTreeMap::new(),
            object_rows: Vec::new(),
            attr_cols: Vec::new(),
        }
    }

    /// Build a canonical context from `(object_id, support_weight, attribute_names)` triples.
    /// Attributes are sorted in canonical byte order so attribute bit indices never depend
    /// on insertion order.
    pub fn from_observations(items: &[(String, u64, Vec<String>)]) -> Self {
        let mut all_attrs = BTreeSet::new();
        for (_, _, list) in items.iter().take(MAX_FCA_OBJECTS) {
            for attr in list {
                let trimmed = attr.trim();
                if !trimmed.is_empty() {
                    all_attrs.insert(trimmed.to_string());
                }
            }
        }
        let attrs: Vec<String> = all_attrs.into_iter().take(MAX_FCA_ATTRS).collect();
        let mut attr_index = BTreeMap::new();
        for (idx, name) in attrs.iter().enumerate() {
            attr_index.insert(name.clone(), idx);
        }
        let mut objects = Vec::new();
        let mut weights = Vec::new();
        let mut object_rows = Vec::new();
        let mut attr_cols = vec![Bitset256::EMPTY; attrs.len()];

        for (obj_idx, (id, weight, list)) in items.iter().take(MAX_FCA_OBJECTS).enumerate() {
            objects.push(id.clone());
            weights.push((*weight).max(1));
            let mut row = Bitset256::EMPTY;
            for name in list {
                if let Some(&a_idx) = attr_index.get(name.trim()) {
                    row.insert(a_idx);
                    attr_cols[a_idx].insert(obj_idx);
                }
            }
            object_rows.push(row);
        }

        FormalContext {
            objects,
            weights,
            attrs,
            attr_index,
            object_rows,
            attr_cols,
        }
    }

    pub fn object_count(&self) -> usize {
        self.objects.len()
    }

    pub fn attr_count(&self) -> usize {
        self.attrs.len()
    }

    pub fn attributes(&self) -> &[String] {
        &self.attrs
    }

    pub fn objects(&self) -> &[String] {
        &self.objects
    }

    /// Encode named attributes into a bitset over this context. Unknown names are ignored.
    pub fn encode_attrs<S: AsRef<str>>(&self, names: &[S]) -> Bitset256 {
        let mut bits = Bitset256::EMPTY;
        for name in names {
            if let Some(&idx) = self.attr_index.get(name.as_ref().trim()) {
                bits.insert(idx);
            }
        }
        bits
    }

    /// Decode an attribute bitset into canonical sorted attribute names.
    pub fn decode_attrs(&self, bits: &Bitset256) -> Vec<String> {
        bits.indices()
            .into_iter()
            .filter_map(|i| self.attrs.get(i).cloned())
            .collect()
    }

    /// Decode an extent bitset into object IDs.
    pub fn decode_extent(&self, bits: &Bitset256) -> Vec<String> {
        bits.indices()
            .into_iter()
            .filter_map(|i| self.objects.get(i).cloned())
            .collect()
    }

    /// Sum of object support weights in `extent`.
    pub fn extent_support(&self, extent: &Bitset256) -> u64 {
        let mut sum = 0u64;
        for idx in extent.indices() {
            if let Some(&w) = self.weights.get(idx) {
                sum = sum.saturating_add(w);
            }
        }
        sum
    }

    /// Galois derivation `A^up`: attributes common to every object in `extent`.
    /// By complete-lattice convention, the empty extent maps to all attributes `M`.
    pub fn extent_to_intent(&self, extent: &Bitset256) -> Bitset256 {
        let masked = extent.prefix(self.objects.len());
        let mut current = Bitset256::universal(self.attrs.len());
        for obj_idx in masked.indices() {
            if let Some(row) = self.object_rows.get(obj_idx) {
                current = current.intersect(row);
            }
        }
        current
    }

    /// Galois derivation `B^down`: objects possessing every attribute in `intent`.
    /// By complete-lattice convention, the empty intent maps to all objects `G`.
    pub fn intent_to_extent(&self, intent: &Bitset256) -> Bitset256 {
        let masked = intent.prefix(self.attrs.len());
        let mut current = Bitset256::universal(self.objects.len());
        for attr_idx in masked.indices() {
            if let Some(col) = self.attr_cols.get(attr_idx) {
                current = current.intersect(col);
            }
        }
        current
    }

    /// Galois attribute closure `B^{down up}`.
    pub fn closure(&self, attrs: &Bitset256) -> Bitset256 {
        let ext = self.intent_to_extent(attrs);
        self.extent_to_intent(&ext)
    }

    /// Ganter's NextClosure step: returns the lectically next closed attribute set after `a`,
    /// or `None` when `a` is already the top intent `M`.
    pub fn next_closure(&self, a: &Bitset256) -> Option<Bitset256> {
        let m = self.attrs.len();
        for i in (0..m).rev() {
            if a.contains(i) {
                continue;
            }
            let mut candidate = a.prefix(i);
            candidate.insert(i);
            let closed = self.closure(&candidate);
            // Lectic canonicality check: `closed \ candidate` holds no element `< i`.
            if closed.prefix(i) == a.prefix(i) {
                return Some(closed);
            }
        }
        None
    }

    /// Extract formal concepts in deterministic Ganter NextClosure lectic order, bounded by
    /// `max_concepts`. Non-empty extents with higher support are prioritized when truncated.
    pub fn concepts(&self, max_concepts: usize) -> Vec<FormalConcept> {
        if max_concepts == 0 || (self.objects.is_empty() && self.attrs.is_empty()) {
            return Vec::new();
        }
        let hard_step_cap = max_concepts.saturating_mul(4).clamp(16, 1024);
        let mut raw = Vec::new();
        let mut current = self.closure(&Bitset256::EMPTY);
        for _ in 0..hard_step_cap {
            let extent = self.intent_to_extent(&current);
            let support = self.extent_support(&extent);
            raw.push(FormalConcept {
                extent,
                intent: current,
                extent_ids: self.decode_extent(&extent),
                intent_attrs: self.decode_attrs(&current),
                support,
            });
            match self.next_closure(&current) {
                Some(next) => current = next,
                None => break,
            }
        }
        if raw.len() > max_concepts {
            raw.sort_by(|a, b| {
                b.support
                    .cmp(&a.support)
                    .then(b.intent.count_ones().cmp(&a.intent.count_ones()))
                    .then(a.intent_attrs.cmp(&b.intent_attrs))
            });
            raw.truncate(max_concepts);
        }
        raw
    }

    /// Single-attribute co-closure implications `{attr} => closure({attr}) \ {attr}`
    /// supported by at least `min_objects` objects.
    pub fn implications(&self, min_objects: u32) -> Vec<ConceptImplication> {
        let threshold = min_objects.max(1);
        let mut out = Vec::new();
        for idx in 0..self.attrs.len() {
            let mut single = Bitset256::EMPTY;
            single.insert(idx);
            let ext = self.intent_to_extent(&single);
            let obj_count = ext.count_ones();
            if obj_count < threshold {
                continue;
            }
            let closed = self.extent_to_intent(&ext);
            let implied = closed.difference(&single);
            if implied.is_empty() {
                continue;
            }
            if let Some(premise_name) = self.attrs.get(idx) {
                out.push(ConceptImplication {
                    premise: vec![premise_name.clone()],
                    conclusion: self.decode_attrs(&implied),
                    object_count: obj_count,
                    support: self.extent_support(&ext),
                });
            }
        }
        out.sort_by(|a, b| b.support.cmp(&a.support).then(a.premise.cmp(&b.premise)));
        out
    }
}

/// Extract canonical structural FCA attributes from record metadata and optional shape JSON.
/// Proposal bodies and free-form note strings are excluded so only bounded discrete labels
/// enter the concept lattice.
pub fn extract_structural_attrs(
    domain: &str,
    element_id: &str,
    accepted: bool,
    labels: &BTreeMap<String, String>,
    shape_json: Option<&Value>,
) -> Vec<String> {
    let mut set = BTreeSet::new();
    if !domain.is_empty() {
        set.insert(format!("domain:{domain}"));
    }
    if !element_id.is_empty() {
        set.insert(format!("element:{element_id}"));
    }
    set.insert(format!(
        "verdict:{}",
        if accepted { "allow" } else { "deny" }
    ));
    for (k, v) in labels {
        if k == "closed" {
            for wall in v.split(',').map(str::trim).filter(|w| !w.is_empty()) {
                set.insert(format!("wall:{wall}"));
            }
        } else if !v.is_empty() && v.len() <= 96 {
            set.insert(format!("label:{k}={v}"));
        }
    }
    if let Some(Value::Object(map)) = shape_json {
        for key in [
            "type",
            "dynaep_type",
            "action_path",
            "tool",
            "dest_dock",
            "docking_port",
            "contract_id",
            "kind",
        ] {
            if let Some(Value::String(val)) = map.get(key) {
                if !val.is_empty() && val.len() <= 96 {
                    set.insert(format!("shape:{key}={val}"));
                }
            }
        }
        if let Some(Value::Array(comps)) = map.get("components") {
            for comp in comps.iter().filter_map(Value::as_str).take(16) {
                if !comp.is_empty() && comp.len() <= 96 {
                    set.insert(format!("component:{comp}"));
                }
            }
        }
    }
    set.into_iter().take(MAX_FCA_ATTRS).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn galois_adjunction_and_closure_idempotence_hold() {
        let obs = vec![
            (
                String::from("att-1"),
                10,
                vec![
                    String::from("port:validation_engine"),
                    String::from("action:write"),
                    String::from("tool:editor"),
                ],
            ),
            (
                String::from("att-2"),
                6,
                vec![
                    String::from("port:validation_engine"),
                    String::from("action:write"),
                    String::from("tool:shell"),
                ],
            ),
            (
                String::from("att-3"),
                4,
                vec![
                    String::from("port:inference_engine"),
                    String::from("action:read"),
                    String::from("tool:viewer"),
                ],
            ),
        ];
        let ctx = FormalContext::from_observations(&obs);
        assert_eq!(ctx.object_count(), 3);
        assert_eq!(ctx.attr_count(), 7);

        // Check Galois adjunction: A subseteq B^down <=> B subseteq A^up for all A, B.
        for a_bits in 0u8..8 {
            let mut a = Bitset256::EMPTY;
            for i in 0..3 {
                if (a_bits & (1 << i)) != 0 {
                    a.insert(i);
                }
            }
            let a_up = ctx.extent_to_intent(&a);
            for b_bits in 0u8..128 {
                let mut b = Bitset256::EMPTY;
                for j in 0..7 {
                    if (b_bits & (1 << j)) != 0 {
                        b.insert(j);
                    }
                }
                let b_down = ctx.intent_to_extent(&b);
                assert_eq!(a.is_subset_of(&b_down), b.is_subset_of(&a_up));
                // Closure extensivity and idempotence.
                let cl = ctx.closure(&b);
                assert!(b.is_subset_of(&cl));
                assert_eq!(ctx.closure(&cl), cl);
            }
        }

        let concepts = ctx.concepts(32);
        assert!(concepts.iter().any(|c| {
            c.extent_ids == vec!["att-1", "att-2"]
                && c.intent_attrs == vec!["action:write", "port:validation_engine"]
                && c.support == 16
        }));

        let impls = ctx.implications(2);
        assert!(impls.iter().any(|imp| {
            imp.premise == vec!["action:write"]
                && imp.conclusion == vec!["port:validation_engine"]
                && imp.support == 16
        }));
    }

    #[test]
    fn denial_wall_co_closures_surface_coupled_failures() {
        let mut labels_a = BTreeMap::new();
        labels_a.insert(
            String::from("closed"),
            String::from("writing:em_dash,writing:oxford_comma"),
        );
        let mut labels_b = BTreeMap::new();
        labels_b.insert(
            String::from("closed"),
            String::from("writing:em_dash,writing:oxford_comma,policy:gap"),
        );
        let obs = vec![
            (
                String::from("deny-1"),
                1,
                extract_structural_attrs(
                    "admit.validation_engine",
                    "agent-1",
                    false,
                    &labels_a,
                    None,
                ),
            ),
            (
                String::from("deny-2"),
                1,
                extract_structural_attrs(
                    "admit.validation_engine",
                    "agent-2",
                    false,
                    &labels_b,
                    None,
                ),
            ),
        ];
        let ctx = FormalContext::from_observations(&obs);
        let impls = ctx.implications(2);
        assert!(impls.iter().any(|imp| {
            imp.premise == vec!["wall:writing:em_dash"]
                && imp
                    .conclusion
                    .contains(&String::from("wall:writing:oxford_comma"))
        }));
    }
}
