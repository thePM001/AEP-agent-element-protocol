//! Cross-language golden conformance test suite validating
//! `AEP-Components/dynAEP/vectors/dynaep-temporal-causal.json`.

use aep_dynaep::{
    evaluate_system1_walls, wall_perception, DeterministicStubEvaluator, LatticeEvent, LatticeNode,
    Perception, Snapshot, System1Rule, System1Task, VectorClock,
};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};

#[derive(Deserialize)]
struct GoldenFile {
    vector_clock_cases: Vec<VcCase>,
    perception_cases: Vec<PercCase>,
    system1_cases: Vec<S1Case>,
}

#[derive(Deserialize)]
struct VcCase {
    id: String,
    local: BTreeMap<String, u64>,
    event: BTreeMap<String, u64>,
    source: String,
    expect_ready: bool,
    expect_replay: bool,
}

#[derive(Deserialize)]
struct PercCase {
    id: String,
    perception: Perception,
    expect_allow: bool,
}

#[derive(Deserialize)]
struct S1Case {
    id: String,
    model_id: String,
    pinned_sha256: String,
    returned_sha256: String,
    text: String,
    deny_labels: Vec<String>,
    min_confidence: f64,
    max_latency_ms: u64,
    expect_allow: bool,
}

#[test]
fn golden_vectors_match_rust_engine() {
    let raw = include_str!("../../vectors/dynaep-temporal-causal.json");
    let golden: GoldenFile =
        serde_json::from_str(raw).unwrap_or_else(|e| panic!("bad golden json: {e}"));

    for vc in &golden.vector_clock_cases {
        let local = VectorClock::from_entries(vc.local.clone());
        let ev = VectorClock::from_entries(vc.event.clone());
        assert_eq!(
            local.is_causally_ready(&ev, &vc.source),
            vc.expect_ready,
            "vc ready mismatch on {}",
            vc.id
        );
        assert_eq!(
            local.is_replay(&ev, &vc.source),
            vc.expect_replay,
            "vc replay mismatch on {}",
            vc.id
        );
    }

    for pc in &golden.perception_cases {
        let ev = LatticeEvent {
            source: String::from("golden"),
            action_path: String::from("output:ui_mutation"),
            agent_id: String::from("agent-a"),
            payload: serde_json::Value::Null,
            agent_ts_ms: 1000,
            sender_clock_offset_ms: Some(0),
            perception: pc.perception.clone(),
            causal: None,
        };
        let w = wall_perception(&ev);
        assert_eq!(
            !w.closed, pc.expect_allow,
            "perception mismatch on {}",
            pc.id
        );
    }

    for s1 in &golden.system1_cases {
        let mut nodes = HashMap::new();
        nodes.insert(
            String::from("agent:check"),
            LatticeNode {
                action_path: String::from("agent:check"),
                parents: Vec::new(),
                children: Vec::new(),
                agent_permission: vec![String::from("*")],
                category: String::from("agent_action"),
                constraints: Vec::new(),
                temporal_rules: Vec::new(),
                system1_rules: vec![System1Rule {
                    rule_id: s1.id.clone(),
                    model_id: s1.model_id.clone(),
                    model_sha256: s1.pinned_sha256.clone(),
                    task: System1Task::Classify,
                    input_fields: vec![String::from("text")],
                    labels: vec![
                        String::from("normal_business"),
                        String::from("prompt_injection"),
                        String::from("phishing_lure"),
                    ],
                    deny_labels: s1.deny_labels.clone(),
                    require_labels: Vec::new(),
                    min_confidence: s1.min_confidence,
                    max_latency_ms: s1.max_latency_ms,
                    on_timeout: Default::default(),
                    on_unavailable: Default::default(),
                    on_low_confidence: Default::default(),
                }],
                consume_parents: false,
            },
        );
        let snap = Snapshot {
            lattice_nodes: nodes,
            bridge_ts_ms: 1000,
            ..Default::default()
        };
        let ev = LatticeEvent {
            source: String::from("golden"),
            action_path: String::from("agent:check"),
            agent_id: String::from("agent-a"),
            payload: serde_json::json!({ "text": s1.text }),
            agent_ts_ms: 1000,
            sender_clock_offset_ms: Some(0),
            perception: Perception::default(),
            causal: None,
        };
        let stub = DeterministicStubEvaluator::gliner2_decide_stub(s1.returned_sha256.clone());
        let (walls, _) = evaluate_system1_walls(&ev, &snap, Some(&stub), None);
        let allow = walls.iter().all(|w| !w.closed);
        assert_eq!(allow, s1.expect_allow, "system1 mismatch on {}", s1.id);
    }
}
