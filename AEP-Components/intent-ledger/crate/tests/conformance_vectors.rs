//! Cross-language conformance vector test for `intent-ledger-geometry.json`.

use aep_intent_ledger::chain::hash_record_canonical;
use aep_intent_ledger::fca::FormalContext;
use aep_intent_ledger::path_metric::{
    lca_depth, normalize_repo_path, path_to_component, ultrametric_distance,
};
use aep_intent_ledger::topology::DependencyGraph;
use aep_intent_ledger::{evaluate_commit_geometry, GeometryPolicy};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::PathBuf;

#[test]
fn intent_ledger_geometry_vectors_all_pass() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let vec_path = manifest_dir.join("../../conformance/vectors/v1/intent-ledger-geometry.json");
    let raw = match std::fs::read_to_string(&vec_path) {
        Ok(s) => s,
        Err(e) => panic!("read vectors {}: {e}", vec_path.display()),
    };
    let doc: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => panic!("parse vectors: {e}"),
    };
    let cases = match doc.get("cases").and_then(|v| v.as_array()) {
        Some(c) => c,
        None => panic!("missing cases array"),
    };
    assert!(cases.len() >= 8);

    for case in cases {
        let id = case
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("<unknown>");
        let input = &case["input"];
        let expect = &case["expect"];
        let kind = input.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        match kind {
            "path_normalize" => {
                let p = input["path"].as_str().unwrap_or("");
                let res = normalize_repo_path(p, None);
                let want_ok = expect["ok"].as_bool().unwrap_or(false);
                assert_eq!(res.is_ok(), want_ok, "case {id}");
                if let Ok(norm) = res {
                    assert_eq!(
                        norm,
                        expect["normalized"].as_str().unwrap_or(""),
                        "case {id}"
                    );
                    assert_eq!(
                        path_to_component(&norm),
                        expect["component"].as_str().unwrap_or(""),
                        "case {id}"
                    );
                }
            }
            "ultrametric" => {
                let a = input["a"].as_str().unwrap_or("");
                let b = input["b"].as_str().unwrap_or("");
                assert_eq!(
                    lca_depth(a, b) as u64,
                    expect["lca_depth"].as_u64().unwrap_or(99),
                    "case {id}"
                );
                let d = ultrametric_distance(a, b);
                let want_d = expect["distance"].as_f64().unwrap_or(-1.0);
                assert!(
                    (d - want_d).abs() < 1e-12,
                    "case {id}: got {d} want {want_d}"
                );
            }
            "commit_geometry" => {
                let declared: Vec<String> = input["declared_paths"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                let actual: Vec<String> = input["actual_paths"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                let mut fca = FormalContext::with_window(64);
                if let Some(hist) = input["history"].as_array() {
                    for h in hist {
                        let hid = h["intent_id"].as_str().unwrap_or("INT-H");
                        let comps: BTreeSet<String> = h["components"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|v| v.as_str().map(String::from))
                                    .collect()
                            })
                            .unwrap_or_default();
                        fca.add_object(hid, comps);
                    }
                }
                let policy = GeometryPolicy {
                    allowance_steps: input["allowance_steps"].as_u64().unwrap_or(1) as u32,
                    max_betti_0: input["max_betti_0"].as_u64().unwrap_or(1) as usize,
                    ..GeometryPolicy::default()
                };
                let verdict = match evaluate_commit_geometry(
                    &declared,
                    &[],
                    &actual,
                    None,
                    &DependencyGraph::aep_default(),
                    &fca,
                    &policy,
                ) {
                    Ok(v) => v,
                    Err(e) => panic!("case {id} failed: {e}"),
                };
                assert_eq!(
                    verdict.allowed,
                    expect["allowed"].as_bool().unwrap_or(false),
                    "case {id}"
                );
                assert_eq!(
                    verdict.betti_0 as u64,
                    expect["betti_0"].as_u64().unwrap_or(99),
                    "case {id}"
                );
                let want_dist = expect["morphological_distance"].as_u64().map(|n| n as u32);
                assert_eq!(
                    verdict.morpho.morphological_distance, want_dist,
                    "case {id}"
                );
                let want_breached: Vec<String> = expect["breached"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                assert_eq!(verdict.morpho.breached, want_breached, "case {id}");
                let want_missing: Vec<String> = expect["missing_implied"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                assert_eq!(verdict.fca.missing_implied, want_missing, "case {id}");
            }
            "canonical_hash" => {
                let rec = &input["record"];
                let prev = input["prev_hash"].as_str().unwrap_or("");
                let h1 = match hash_record_canonical(rec, prev) {
                    Ok(h) => h,
                    Err(e) => panic!("hash1: {e}"),
                };
                let reordered = serde_json::json!({
                    "intent_id": "INT-VEC-1",
                    "nested": { "a": [1, 2], "b": true },
                    "a_field": "alpha",
                    "z_field": 2
                });
                let h2 = match hash_record_canonical(&reordered, prev) {
                    Ok(h) => h,
                    Err(e) => panic!("hash2: {e}"),
                };
                assert_eq!(h1.len(), 64, "case {id}");
                assert_eq!(h1, h2, "case {id}");
            }
            other => panic!("unknown vector kind '{other}' in {id}"),
        }
    }
}
