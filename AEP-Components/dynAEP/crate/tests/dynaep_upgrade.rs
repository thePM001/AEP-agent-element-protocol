use aep_dynaep::{
    admit, apply_admit, compute_lattice_digest, plan_apply, record_satisfied, BufferDropPolicy,
    CausalMetadata, ConflictResolutionMode, DynAepEngine, FileCausalStore, FixedTimeSource,
    ForecastConfig, LatticeChangeProposal, LatticeConstraint, LatticeEvent, LatticeMutation,
    LatticeNode, Snapshot, SqliteCausalStore, VectorClock,
};
use std::collections::{BTreeMap, HashMap};

fn node(
    path: &str,
    parents: &[&str],
    category: &str,
    perms: &[&str],
    consume_parents: bool,
) -> (String, LatticeNode) {
    (
        path.to_string(),
        LatticeNode {
            action_path: path.to_string(),
            parents: parents.iter().map(|s| (*s).to_string()).collect(),
            children: Vec::new(),
            agent_permission: perms.iter().map(|s| (*s).to_string()).collect(),
            category: category.to_string(),
            constraints: Vec::new(),
            temporal_rules: Vec::new(),
            system1_rules: Vec::new(),
            consume_parents,
        },
    )
}

fn ev(action_path: &str, agent_id: &str, ts: i64, payload: serde_json::Value) -> LatticeEvent {
    LatticeEvent {
        source: String::from("test"),
        action_path: action_path.to_string(),
        agent_id: agent_id.to_string(),
        payload,
        agent_ts_ms: ts,
        sender_clock_offset_ms: None,
        perception: Default::default(),
        causal: None,
    }
}

#[test]
fn durable_order_state_survives_restart_and_compacts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = FileCausalStore::open_path(dir.path().join("state.jsonl")).expect("open store");
    let ts = FixedTimeSource::new(10_000);

    let mut eng1 = DynAepEngine::new("node-1", 10_000);
    eng1.snap.session_id = String::from("ses-1");
    eng1.snap.lattice_nodes.extend([
        node("root:a", &[], "system_event", &["unbound", "system"], false),
        node("mid:b", &["root:a"], "agent_action", &["*"], false),
        node("leaf:c", &["mid:b"], "agent_action", &["*"], false),
    ]);

    assert!(
        eng1.process(&ev("root:a", "system", 10_000, serde_json::json!({})), &ts)
            .allow
    );
    store
        .append_checkpoint(&eng1.checkpoint(10_000))
        .expect("cp1");
    assert!(
        eng1.process(&ev("mid:b", "alice", 10_000, serde_json::json!({})), &ts)
            .allow
    );
    store
        .append_checkpoint(&eng1.checkpoint(10_005))
        .expect("cp2");

    // Compact JSONL log down to one verified snapshot.
    let compacted = store.compact().expect("compact").expect("latest");
    assert_eq!(store.load_all_strict().expect("strict").len(), 1);

    // Restart fresh engine and restore from compacted store.
    let mut eng2 = DynAepEngine::new("node-1", 10_010);
    eng2.snap.lattice_nodes = eng1.snap.lattice_nodes.clone();
    eng2.restore_from_checkpoint(&compacted).expect("restore");

    let ts2 = FixedTimeSource::new(10_010);
    assert!(
        eng2.process(&ev("leaf:c", "alice", 10_010, serde_json::json!({})), &ts2)
            .allow
    );
    assert!(
        !eng2
            .process(&ev("leaf:c", "bob", 10_010, serde_json::json!({})), &ts2)
            .allow
    );

    // SQLite compaction retains latest checkpoint cleanly.
    let mut sql = SqliteCausalStore::open_in_memory().expect("sql");
    sql.save_checkpoint(&eng1.checkpoint(10_000)).expect("s1");
    sql.save_checkpoint(&eng2.checkpoint(10_010)).expect("s2");
    assert_eq!(sql.compact().expect("sql compact"), 1);
    assert!(sql.load_latest_strict().expect("load").is_some());
}

#[test]
fn transitive_ancestor_closure_refuses_child_when_grandparent_never_ran() {
    let mut snap = Snapshot {
        bridge_ts_ms: 10_000,
        ..Default::default()
    };
    snap.lattice_nodes.extend([
        node(
            "gp:init",
            &[],
            "system_event",
            &["unbound", "system"],
            false,
        ),
        node("p:check", &["gp:init"], "agent_action", &["*"], false),
        node("c:run", &["p:check"], "agent_action", &["*"], false),
    ]);
    // Seed only direct parent without grandparent.
    record_satisfied(&mut snap, "p:check", "alice");
    let res = admit(&ev("c:run", "alice", 10_000, serde_json::json!({})), &snap);
    assert!(!res.allow);
    assert!(res
        .closed
        .iter()
        .any(|w| w.id == "dag.parents" && w.reason.contains("gp:init")));

    // Once grandparent is satisfied, full ancestor closure passes.
    record_satisfied(&mut snap, "gp:init", "system");
    assert!(admit(&ev("c:run", "alice", 10_000, serde_json::json!({})), &snap).allow);
}

#[test]
fn consumable_parent_edge_unlocks_child_once_per_parent_event() {
    let mut snap = Snapshot {
        bridge_ts_ms: 10_000,
        ..Default::default()
    };
    snap.lattice_nodes.extend([
        node(
            "trade:validate",
            &[],
            "system_event",
            &["unbound", "system"],
            false,
        ),
        node(
            "trade:execute",
            &["trade:validate"],
            "agent_action",
            &["*"],
            true,
        ),
    ]);
    record_satisfied(&mut snap, "trade:validate", "system");

    let e = ev("trade:execute", "alice", 10_000, serde_json::json!({}));
    let r1 = admit(&e, &snap);
    assert!(r1.allow);
    apply_admit(&mut snap, &e, &plan_apply(&r1));

    // Second execution without a new parent event is refused.
    let r2 = admit(&e, &snap);
    assert!(!r2.allow);
    assert!(r2.closed.iter().any(|w| w.id == "dag.parents"));
}

#[test]
fn within_range_reads_constraint_bounds_and_ignores_untrusted_payload_bounds() {
    let mut snap = Snapshot {
        bridge_ts_ms: 10_000,
        ..Default::default()
    };
    let mut sensor = node(
        "sensor:reading",
        &[],
        "external_event",
        &["unbound", "system"],
        false,
    )
    .1;
    sensor.constraints.push(LatticeConstraint {
        kind: String::from("threshold"),
        field: Some(String::from("value")),
        condition: Some(String::from("within_range")),
        min: Some(0.0),
        max: Some(100.0),
        ..Default::default()
    });
    snap.lattice_nodes
        .insert(String::from("sensor:reading"), sensor);

    assert!(
        admit(
            &ev(
                "sensor:reading",
                "",
                10_000,
                serde_json::json!({"value": 42})
            ),
            &snap
        )
        .allow
    );
    // Out-of-range value with spoofed wide min/max in payload must still be refused.
    let spoofed = ev(
        "sensor:reading",
        "",
        10_000,
        serde_json::json!({"value": 9999, "min": 0, "max": 100000}),
    );
    assert!(!admit(&spoofed, &snap).allow);
}

#[test]
fn governed_lattice_change_applies_additive_live_and_stages_destructive_for_restart() {
    let mut eng = DynAepEngine::new("node-gov", 10_000);
    eng.snap.lattice_nodes.extend([
        node("root:a", &[], "system_event", &["unbound", "system"], false),
        node("leaf:b", &["root:a"], "agent_action", &["*"], false),
    ]);
    let d0 = compute_lattice_digest(&eng.snap.lattice_nodes);

    // Additive proposal applies live and logs before/after digests.
    let add_prop = LatticeChangeProposal {
        proposal_id: String::from("prop-1"),
        proposer: String::from("ops"),
        authority: String::from("operator"),
        mutations: vec![LatticeMutation::AddAction {
            id: String::from("leaf:c"),
            node: node("leaf:c", &["root:a"], "agent_action", &["*"], false).1,
        }],
        reason: String::from("add new governed action"),
        submitted_at_ms: 10_000,
        seal_sha256: String::new(),
    }
    .seal();
    let d_add = eng.propose_lattice_change(&add_prop, 10_001);
    assert!(d_add.allow);
    assert!(d_add.applied_live);
    assert!(!d_add.staged_for_restart);
    assert_eq!(d_add.before_digest, d0);
    assert_ne!(d_add.after_digest, d0);
    assert!(eng.snap.lattice_nodes.contains_key("leaf:c"));

    // Destructive proposal is staged for restart and does not remove live action.
    let rem_prop = LatticeChangeProposal {
        proposal_id: String::from("prop-2"),
        proposer: String::from("ops"),
        authority: String::from("operator"),
        mutations: vec![LatticeMutation::RemoveAction {
            id: String::from("leaf:c"),
        }],
        reason: String::from("retire leaf:c on next restart"),
        submitted_at_ms: 10_002,
        seal_sha256: String::new(),
    }
    .seal();
    let d_rem = eng.propose_lattice_change(&rem_prop, 10_003);
    assert!(d_rem.allow);
    assert!(!d_rem.applied_live);
    assert!(d_rem.staged_for_restart);
    assert!(eng.snap.lattice_nodes.contains_key("leaf:c"));
    assert!(eng
        .governor
        .staged_restart_nodes
        .as_ref()
        .is_some_and(|m| !m.contains_key("leaf:c")));
    assert_eq!(eng.governor.audit_log.len(), 2);
}

#[test]
fn causal_drop_policies_and_conflict_modes_work_under_burst_and_concurrent_writes() {
    let ts = FixedTimeSource::new(10_000);
    let make_future = |seq: u64, prio: i32| {
        let mut e = ev("root:a", "alice", 10_000, serde_json::json!({"seq": seq}));
        e.causal = Some(CausalMetadata {
            source_node: String::from("alice"),
            vector_clock: VectorClock::from_entries(BTreeMap::from([(String::from("alice"), seq)])),
            priority: prio,
            ..Default::default()
        });
        e
    };

    for policy in [
        BufferDropPolicy::OldestFirst,
        BufferDropPolicy::LowestPriority,
        BufferDropPolicy::SpillDurable,
    ] {
        let mut eng = DynAepEngine::new("node-buf", 10_000);
        eng.snap.lattice_nodes.insert(
            String::from("root:a"),
            node("root:a", &[], "agent_action", &["*"], false).1,
        );
        eng.causal.max_reorder_buffer_size = 2;
        eng.causal.drop_policy = policy;

        assert!(eng.process(&make_future(2, 1), &ts).buffered);
        assert!(eng.process(&make_future(3, 5), &ts).buffered);
        let third = eng.process(&make_future(4, 10), &ts);
        assert!(third.buffered);
        match policy {
            BufferDropPolicy::OldestFirst | BufferDropPolicy::LowestPriority => {
                assert_eq!(eng.causal.buffer_drops, 1);
                assert_eq!(eng.causal.reorder_buffer.len(), 2);
            }
            BufferDropPolicy::SpillDurable => {
                assert_eq!(eng.causal.buffer_spills, 1);
                assert_eq!(eng.causal.spilled_events.len(), 1);
            }
            BufferDropPolicy::Reject => {}
        }
    }

    // Concurrent writes under Error and Merge modes.
    let mut nodes: HashMap<String, LatticeNode> = HashMap::new();
    nodes.insert(
        String::from("doc:edit"),
        node("doc:edit", &[], "agent_action", &["*"], false).1,
    );
    for mode in [ConflictResolutionMode::Error, ConflictResolutionMode::Merge] {
        let mut eng = DynAepEngine::new("node-conf", 10_000);
        eng.snap.lattice_nodes = nodes.clone();
        eng.causal.conflict_mode = mode;

        let mut e1 = ev("doc:edit", "alice", 10_000, serde_json::json!({"a": 1}));
        e1.causal = Some(CausalMetadata {
            source_node: String::from("alice"),
            vector_clock: VectorClock::from_entries(BTreeMap::from([(String::from("alice"), 1)])),
            target_id: String::from("doc-1"),
            ..Default::default()
        });
        assert!(eng.process(&e1, &ts).allow);

        let mut e2 = ev("doc:edit", "bob", 10_000, serde_json::json!({"b": 2}));
        e2.causal = Some(CausalMetadata {
            source_node: String::from("bob"),
            vector_clock: VectorClock::from_entries(BTreeMap::from([(String::from("bob"), 1)])),
            target_id: String::from("doc-1"),
            ..Default::default()
        });
        let r2 = eng.process(&e2, &ts);
        if mode == ConflictResolutionMode::Error {
            assert!(!r2.allow);
        } else {
            assert!(r2.allow);
            let merged = &eng.causal.target_states["doc-1"].last_payload;
            assert_eq!(merged.get("a").and_then(|v| v.as_i64()), Some(1));
            assert_eq!(merged.get("b").and_then(|v| v.as_i64()), Some(2));
        }
    }
}

#[test]
fn forecast_anomaly_is_strictly_advisory_and_health_reaches_ledger() {
    let ts = FixedTimeSource::new(10_000);
    let mut eng = DynAepEngine::new("node-health", 10_000);
    eng.snap.lattice_nodes.insert(
        String::from("metric:tick"),
        node("metric:tick", &[], "agent_action", &["*"], false).1,
    );
    eng.forecast = aep_dynaep::StreamingForecastStage::new(ForecastConfig {
        enabled: true,
        context_window: 16,
        anomaly_threshold: 3.0,
        anomaly_action: String::from("warn"),
        max_tracked_actions: 64,
    });

    for v in [10.0, 10.1, 9.9, 10.0, 10.2] {
        let out = eng.process(
            &ev(
                "metric:tick",
                "alice",
                10_000,
                serde_json::json!({"value": v}),
            ),
            &ts,
        );
        assert!(out.allow);
        assert!(!out.forecast_advisory.as_ref().is_some_and(|a| a.anomalous));
    }

    // Spike triggers advisory anomaly WITHOUT changing Admit verdict (still allow=true).
    let spike = eng.process(
        &ev(
            "metric:tick",
            "alice",
            10_000,
            serde_json::json!({"value": 500.0}),
        ),
        &ts,
    );
    assert!(spike.allow);
    assert!(spike
        .forecast_advisory
        .as_ref()
        .is_some_and(|a| a.anomalous));

    let ledger_rec = eng.flush_health_to_ledger(10_050);
    assert_eq!(ledger_rec.kind, "dynaep:lattice_health");
    assert_eq!(ledger_rec.figures.events_admitted, 6);
    assert_eq!(ledger_rec.figures.forecast_anomalies, 1);
    assert_eq!(eng.health.ledger_records.len(), 1);
}
