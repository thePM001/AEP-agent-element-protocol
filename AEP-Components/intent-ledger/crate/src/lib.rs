//! AEP 2.9 Component 16: Intent Ledger.
//!
//! Pure-Rust, zero-unsafe provenance ledger and Dual-Galois discrete geometry engine:
//! 1. **Public Complete-Lattice Morpho-Logic** (`morpho`): dilation, erosion, closing,
//!    opening, exact boundary breach and integer morphological drift steps.
//! 2. **Bounded-Window Formal Concept Analysis** (`fca`): Galois derivation, NextClosure
//!    concept lattice and missing-artifact implication closures.
//! 3. **Ultrametric Path Tree** (`path_metric`): DENY-on-miss canonical path containment
//!    and exact `2^(-lca_depth)` ultrametric tree distance.
//! 4. **Tropical Dependency Distance and Betti-0 Connectedness** (`topology`): `(min, +)`
//!    shortest dependency paths and split-cluster detection.
//! 5. **Signed Canonical-JSON Hash Chain and Git Capture** (`chain`, `git`).
//!
//! Zero hyperbolic geometry, zero LLM calls and zero external non-Rust runtime dependencies.

pub mod chain;
pub mod error;
pub mod fca;
pub mod git;
pub mod morpho;
pub mod path_metric;
pub mod topology;

use crate::error::IntentLedgerError;
use crate::fca::{FcaImplicationReport, FormalContext, DEFAULT_FCA_MAX_CONCEPTS};
use crate::morpho::{MorphoVerdict, StructuringElement};
use crate::path_metric::{min_ultrametric_distance, normalize_repo_path, path_to_component};
use crate::topology::DependencyGraph;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

/// Policy parameters governing geometric intent-to-commit verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeometryPolicy {
    /// Permitted morphological dilation radius (in structuring steps).
    pub allowance_steps: u32,
    /// Maximum dilation search depth for reporting drift distance.
    pub max_distance_steps: u32,
    /// Maximum allowed 0-th Betti number (connected clusters) for actual touched components.
    pub max_betti_0: usize,
    /// Minimum historical intent support for FCA implication warnings.
    pub fca_min_support: usize,
    /// Maximum FCA concepts extracted per evaluation.
    pub fca_max_concepts: usize,
}

impl Default for GeometryPolicy {
    fn default() -> Self {
        Self {
            allowance_steps: 1,
            max_distance_steps: 6,
            max_betti_0: 1,
            fca_min_support: 2,
            fca_max_concepts: DEFAULT_FCA_MAX_CONCEPTS,
        }
    }
}

/// Complete Dual-Galois geometric verification verdict for a commit against declared intent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntentGeometryVerdict {
    pub geometry: String,
    pub allowed: bool,
    pub reasons: Vec<String>,
    pub normalized_declared_paths: Vec<String>,
    pub normalized_actual_paths: Vec<String>,
    pub denied_paths: Vec<String>,
    pub max_ultrametric_distance: f64,
    pub betti_0: usize,
    pub morpho: MorphoVerdict,
    pub fca: FcaImplicationReport,
}

/// Verify actual changed paths against declared intent paths/components under
/// Morpho-Logic + Ultrametric + Tropical + Betti-0 + Bounded-Window FCA.
pub fn evaluate_commit_geometry(
    declared_paths: &[String],
    declared_components: &[String],
    actual_paths: &[String],
    repo_root: Option<&Path>,
    graph: &DependencyGraph,
    fca_context: &FormalContext,
    policy: &GeometryPolicy,
) -> Result<IntentGeometryVerdict, IntentLedgerError> {
    let mut norm_declared = Vec::new();
    let mut declared_set: BTreeSet<String> = declared_components.iter().cloned().collect();
    for p in declared_paths {
        let norm = normalize_repo_path(p, repo_root)?;
        declared_set.insert(path_to_component(&norm));
        norm_declared.push(norm);
    }

    let mut norm_actual = Vec::new();
    let mut denied_paths = Vec::new();
    let mut actual_set: BTreeSet<String> = BTreeSet::new();
    for p in actual_paths {
        match normalize_repo_path(p, repo_root) {
            Ok(norm) => {
                actual_set.insert(path_to_component(&norm));
                norm_actual.push(norm);
            }
            Err(_) => {
                denied_paths.push(p.clone());
            }
        }
    }

    let mut max_ultra = 0.0_f64;
    if !denied_paths.is_empty() {
        max_ultra = 1.0;
    } else {
        for p in &norm_actual {
            let d = min_ultrametric_distance(p, &norm_declared);
            if d > max_ultra {
                max_ultra = d;
            }
        }
    }

    let mut extra_nodes = declared_set.clone();
    for a in &actual_set {
        extra_nodes.insert(a.clone());
    }
    let se = StructuringElement::from_graph(graph, &extra_nodes, 1, true);
    let morpho = se.evaluate(
        &declared_set,
        &actual_set,
        policy.allowance_steps,
        policy.max_distance_steps,
    );
    let betti_0 = graph.betti_0(&actual_set);
    let fca = fca_context.evaluate_implications(
        &actual_set,
        policy.fca_min_support,
        policy.fca_max_concepts,
    );

    let mut reasons = Vec::new();
    if !denied_paths.is_empty() {
        reasons.push(format!("path containment DENY on miss: {:?}", denied_paths));
    }
    if !morpho.within_envelope {
        reasons.push(format!(
            "morpho-logic envelope breach: {:?} outside delta^{}(I)",
            morpho.breached, policy.allowance_steps
        ));
    }
    if betti_0 > policy.max_betti_0 {
        reasons.push(format!(
            "split-cluster commit detected: betti_0={} exceeds max_betti_0={}",
            betti_0, policy.max_betti_0
        ));
    }

    let allowed = reasons.is_empty();
    Ok(IntentGeometryVerdict {
        geometry: String::from("dual-galois-morpho-fca-ultrametric-v1"),
        allowed,
        reasons,
        normalized_declared_paths: norm_declared,
        normalized_actual_paths: norm_actual,
        denied_paths,
        max_ultrametric_distance: max_ultra,
        betti_0,
        morpho,
        fca,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commit_geometry_refuses_breach_and_escape_and_admits_coherent_change() {
        let graph = DependencyGraph::aep_default();
        let mut fca = FormalContext::with_window(64);
        fca.add_object(
            "INT-HIST-1",
            ["intent-ledger", "intent"]
                .into_iter()
                .map(String::from)
                .collect(),
        );
        fca.add_object(
            "INT-HIST-2",
            ["intent-ledger", "intent", "conformance"]
                .into_iter()
                .map(String::from)
                .collect(),
        );
        let policy = GeometryPolicy::default();

        // Coherent in-envelope commit (1 step to companion `intent`).
        let ok = evaluate_commit_geometry(
            &[String::from("AEP-Components/intent-ledger")],
            &[],
            &[
                String::from("AEP-Components/intent-ledger/crate/src/lib.rs"),
                String::from("AEP-Components/intent/lib/detector.ts"),
            ],
            None,
            &graph,
            &fca,
            &policy,
        );
        let Ok(ok) = ok else {
            panic!("expected ok verdict");
        };
        assert!(ok.allowed, "{:?}", ok.reasons);
        assert_eq!(ok.betti_0, 1);
        assert_eq!(ok.morpho.morphological_distance, Some(1));

        // Breach + split cluster (`economics` unrelated to `intent-ledger`).
        let bad = evaluate_commit_geometry(
            &[String::from("AEP-Components/intent-ledger")],
            &[],
            &[
                String::from("AEP-Components/intent-ledger/crate/src/lib.rs"),
                String::from("AEP-Components/economics/lib/x402.ts"),
            ],
            None,
            &graph,
            &fca,
            &policy,
        );
        let Ok(bad) = bad else {
            panic!("expected bad verdict");
        };
        assert!(!bad.allowed);
        assert_eq!(bad.betti_0, 2);
        assert_eq!(bad.morpho.breached, vec![String::from("economics")]);

        // Path escape denied.
        let esc = evaluate_commit_geometry(
            &[String::from("AEP-Components/intent-ledger")],
            &[],
            &[String::from("/etc/passwd")],
            None,
            &graph,
            &fca,
            &policy,
        );
        let Ok(esc) = esc else {
            panic!("expected escape verdict");
        };
        assert!(!esc.allowed);
        assert_eq!(esc.denied_paths, vec![String::from("/etc/passwd")]);
    }
}
