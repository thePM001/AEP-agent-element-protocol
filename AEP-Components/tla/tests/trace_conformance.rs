//! Live Rust-to-TLA+ trace conformance tests (WP2).
//!
//! Exercises the real Rust crates (`aep-base-node-pulse`, `aep-admit`,
//! `aep-envelope`) across adversarial and nominal execution traces and asserts
//! that every observed transition satisfies the safety invariants formalized in
//! `PulseQueueBounds`, `TemporalBounds`, `AdmitConjunction` and `DockPulse`.

use aep_admit::{admit_collect_all, AdmitWall};
use aep_base_node_pulse::{
    age_against_freeze, check_stamp_window, drift_against_freeze, fate_at,
    freeze_temporal_snapshot, freeze_temporal_snapshot_dual, CapsuleFate, EnqueueDeny, PulseQueue,
    QueuedCapsule, MAX_AGE_MS, MAX_DRIFT_MS, PULSE_MS, QUEUE_CAP_BYTES, QUEUE_CAP_CAPSULES,
    QUEUE_SIGNER_SHARE_BYTES, QUEUE_SIGNER_SHARE_CAPSULES,
};
use aep_envelope::{admit, apply, plan_apply, EnvelopeAction, LatticeNode, Snapshot};

fn make_capsule(digest: &str, agent: &str, seq: i64, bridge_ts_ms: i64) -> QueuedCapsule {
    QueuedCapsule {
        digest: digest.to_string(),
        agent_id: agent.to_string(),
        sequence_number: seq,
        byte_len: 64,
        freeze: freeze_temporal_snapshot(bridge_ts_ms, 1),
    }
}

#[test]
fn pulse_queue_trace_obeys_pulse_queue_bounds_invariants() {
    let mut q = PulseQueue::new();
    let t0 = 10_000_i64;

    // Signer s1 fills its share cap; the next capsule from s1 denies with SignerShareCapsules.
    for i in 0..QUEUE_SIGNER_SHARE_CAPSULES {
        let cap = make_capsule(&format!("s1-d{i}"), "s1", i as i64 + 1, t0);
        assert_eq!(q.enqueue(cap), Ok(()));
        assert!(q.len() <= QUEUE_CAP_CAPSULES);
        assert!(q.signer_load("s1").0 <= QUEUE_SIGNER_SHARE_CAPSULES);
    }
    assert_eq!(
        q.enqueue(make_capsule("s1-over", "s1", 999, t0)),
        Err(EnqueueDeny::SignerShareCapsules)
    );
    // Duplicate digest is always refused.
    assert_eq!(
        q.enqueue(make_capsule("s1-d0", "s2", 1, t0)),
        Err(EnqueueDeny::DuplicateDigest)
    );
    // Signer s2 fills its share up to the queue cap.
    for i in 0..QUEUE_SIGNER_SHARE_CAPSULES {
        let cap = make_capsule(&format!("s2-d{i}"), "s2", i as i64 + 1, t0);
        assert_eq!(q.enqueue(cap), Ok(()));
        assert!(q.len() <= QUEUE_CAP_CAPSULES);
        assert!(q.signer_load("s2").0 <= QUEUE_SIGNER_SHARE_CAPSULES);
    }
    assert_eq!(q.len(), QUEUE_CAP_CAPSULES);
    assert_eq!(
        q.enqueue(make_capsule("s3-overflow", "s3", 1, t0)),
        Err(EnqueueDeny::OverflowCapsules)
    );

    // Beat before PULSE_MS keeps all capsules held (Wait).
    let early = q.beat(t0 + PULSE_MS - 1);
    assert!(early.ready.is_empty());
    assert!(early.aged.is_empty());
    assert_eq!(q.len(), QUEUE_CAP_CAPSULES);

    // Beat at t0 + PULSE_MS releases every ready capsule and empties the queue (QueueReturnsEmpty).
    let released = q.beat(t0 + PULSE_MS);
    assert_eq!(released.ready.len(), QUEUE_CAP_CAPSULES);
    assert!(released.aged.is_empty());
    assert!(q.is_empty());

    // A capsule held past MAX_AGE_MS transitions strictly to Aged.
    let stale_cap = make_capsule("stale-1", "s1", 1, t0);
    assert_eq!(q.enqueue(stale_cap), Ok(()));
    let aged_beat = q.beat(t0 + MAX_AGE_MS + 1);
    assert!(aged_beat.ready.is_empty());
    assert_eq!(aged_beat.aged.len(), 1);
    assert!(q.is_empty());

    // Byte capacity and per-signer byte half-share invariants (BytesBounded / SignerBytesBounded).
    let mut qb = PulseQueue::new();
    let big = |digest: &str, agent: &str, bytes: usize| QueuedCapsule {
        digest: digest.to_string(),
        agent_id: agent.to_string(),
        sequence_number: 1,
        byte_len: bytes,
        freeze: freeze_temporal_snapshot_dual(1_700_000_000_000, t0, 1, 1000, 300_000),
    };
    assert_eq!(
        qb.enqueue(big("b-s1", "s1", QUEUE_SIGNER_SHARE_BYTES)),
        Ok(())
    );
    assert_eq!(
        qb.enqueue(big("b-s1-over", "s1", 1)),
        Err(EnqueueDeny::SignerShareBytes)
    );
    assert_eq!(
        qb.enqueue(big("b-s2", "s2", QUEUE_SIGNER_SHARE_BYTES)),
        Ok(())
    );
    assert_eq!(qb.bytes(), QUEUE_CAP_BYTES);
    assert_eq!(
        qb.enqueue(big("b-s3-over", "s3", 1)),
        Err(EnqueueDeny::OverflowBytes)
    );
    assert!(check_stamp_window(1_000_051, 1_000_000, 1000, 300_000).is_some());
    let rel_b = qb.beat(t0 + PULSE_MS);
    assert_eq!(rel_b.ready.len(), 2);
    assert_eq!(qb.bytes(), 0);
}

#[test]
fn temporal_bounds_trace_matches_tla_boundary_offsets() {
    let bridge = 1_000_000_i64;
    let freeze = freeze_temporal_snapshot(bridge, 1);
    let boundary_offsets: [i64; 7] = [
        -(MAX_AGE_MS + 1),
        -MAX_AGE_MS,
        -1,
        0,
        1,
        MAX_DRIFT_MS,
        MAX_DRIFT_MS + 1,
    ];
    for offset in boundary_offsets {
        let agent_ts = bridge + offset;
        let drift = drift_against_freeze(agent_ts, &freeze);
        let age = age_against_freeze(agent_ts, &freeze);
        let in_window = offset <= MAX_DRIFT_MS && -offset <= MAX_AGE_MS;
        let future_skew = offset > MAX_DRIFT_MS;
        let stale = age > MAX_AGE_MS;
        assert_eq!(in_window, !future_skew && !stale, "offset={offset}");
        if offset == MAX_DRIFT_MS {
            assert_eq!(drift, MAX_DRIFT_MS);
        }
        if offset == MAX_DRIFT_MS + 1 {
            assert!(drift > MAX_DRIFT_MS);
        }
    }
    assert_eq!(fate_at(bridge + PULSE_MS - 1, &freeze), CapsuleFate::Wait);
    assert_eq!(fate_at(bridge + PULSE_MS, &freeze), CapsuleFate::Ready);
    assert_eq!(fate_at(bridge + MAX_AGE_MS + 1, &freeze), CapsuleFate::Aged);
}

#[test]
fn admit_conjunction_trace_reads_every_wall_and_never_short_circuits() {
    for mask in 0u8..8u8 {
        let w1_ok = (mask & 1) != 0;
        let w2_ok = (mask & 2) != 0;
        let w3_ok = (mask & 4) != 0;
        let walls = vec![
            if w1_ok {
                AdmitWall::open("w1")
            } else {
                AdmitWall::close("w1", "closed w1")
            },
            if w2_ok {
                AdmitWall::open("w2")
            } else {
                AdmitWall::close("w2", "closed w2")
            },
            if w3_ok {
                AdmitWall::open("w3")
            } else {
                AdmitWall::close("w3", "closed w3")
            },
        ];
        let res = admit_collect_all(&walls);
        let expected_closed = usize::from(!w1_ok) + usize::from(!w2_ok) + usize::from(!w3_ok);
        assert_eq!(
            res.allow,
            expected_closed == 0,
            "AllowIsConjunction violated for mask {mask}"
        );
        assert_eq!(
            res.closed.len(),
            expected_closed,
            "CollectAll violated for mask {mask}"
        );
        assert_eq!(res.closed.len() + res.open.len(), 3);
    }
    // Empty wall set under strict gate closes (DENY on miss).
    let empty = aep_admit::admit_collect_all_strict(&[]);
    assert!(!empty.allow);
    assert!(empty
        .closed
        .iter()
        .any(|w| w.id == aep_admit::WALL_ADMIT_EMPTY_SET));
}

#[test]
fn dock_pulse_envelope_never_applies_when_admit_denies() {
    let mut snap = Snapshot::default();
    snap.proven_scene_ids.insert(String::from("scene-1"));
    snap.allowed_docks.insert(String::from("validation_engine"));
    snap.bridge_ts_ms = 50_000;
    snap.lattice_nodes.insert(
        String::from("root:ping"),
        LatticeNode {
            action_path: String::from("root:ping"),
            category: String::from("system_event"),
            parents: vec![],
            agent_permission: vec![String::from("agent-ok")],
            wrap: String::new(),
        },
    );

    let denied_action = EnvelopeAction {
        action_path: String::from("root:ping"),
        agent_id: String::from("agent-rogue"),
        scene_id: String::from("scene-1"),
        dest_dock: String::from("validation_engine"),
        agent_ts_ms: 50_000,
        sequence_number: 1,
        ..EnvelopeAction::default()
    };
    let deny_res = admit(&denied_action, &snap);
    assert!(!deny_res.allow);
    let before = snap.clone();
    let plan = plan_apply(&deny_res, &snap);
    apply(&mut snap, &plan);
    assert_eq!(
        snap, before,
        "ApplyOnDeny violated: snapshot mutated after Deny"
    );

    let allowed_action = EnvelopeAction {
        action_path: String::from("root:ping"),
        agent_id: String::from("agent-ok"),
        scene_id: String::from("scene-1"),
        dest_dock: String::from("validation_engine"),
        agent_ts_ms: 50_000,
        sequence_number: 1,
        ..EnvelopeAction::default()
    };
    let allow_res = admit(&allowed_action, &snap);
    assert!(allow_res.allow);
}

#[test]
fn ucb_airlock_trace_obeys_paper005_invariants_s1_through_s5() {
    use aep_ucb::egress::is_allowed_caller_header;
    use aep_ucb::journal::{DiffJournal, ReplayIndex};
    use aep_ucb::store::{ManifestStore, TaskManifestV1};
    use aep_ucb_perimeter_v1::{
        validate_ingest, DefaultScannerPack, IngestView, PredicateProfile, Provenance,
    };

    let Ok(dir) = tempfile::tempdir() else {
        panic!("tempdir");
    };

    // S1: collect-all perimeter refuses hostile multi-violation payloads before Admit.
    let hostile = serde_json::json!({
        "note": "AWS_SECRET_ACCESS_KEY=abcd and <script>document.cookie</script>"
    });
    let hostile_view = IngestView {
        provenance: None,
        payload: &hostile,
        content_type: Some("text/plain"),
        body_len: hostile.to_string().len(),
        prior_fingerprints: &[],
    };
    let verdict = validate_ingest(
        PredicateProfile::PerimeterV1,
        &hostile_view,
        &DefaultScannerPack,
    );
    assert!(!verdict.ok, "S1 violated: hostile payload admitted");
    let preds: Vec<&str> = verdict
        .failures
        .iter()
        .map(|f| f.predicate.as_str())
        .collect();
    assert!(preds.contains(&"P_P") && preds.contains(&"P_S") && preds.contains(&"P_C"));

    // S4: isolated .staging/ manifest lease remains invisible until commit after Admit ALLOW.
    let Ok(store) = ManifestStore::new(dir.path().join("manifests")) else {
        panic!("manifest store");
    };
    let manifest = TaskManifestV1 {
        manifest_version: String::from("1"),
        id: String::from("m-trace-1"),
        agent_id: String::from("agent-trace"),
        session_id: Some(String::from("sess-trace")),
        intent: serde_json::json!({"allowed_operations": ["ingest", "egress"]}),
        agentmesh: None,
        egress: None,
        mcp: None,
        provisional: false,
        synthesized_by: String::from("provided"),
        promotion_required: vec![],
        created_at_unix: 0,
        manifest_digest: String::new(),
        signature: None,
        computed_fields: vec![],
    };
    let Ok(denied_lease) = store.stage(&manifest) else {
        panic!("stage lease");
    };
    assert!(
        store.load("agent-trace").is_none(),
        "S4 violated: staged manifest visible before Admit"
    );
    drop(denied_lease);
    assert!(
        store.load("agent-trace").is_none(),
        "S4 violated: denied lease leaked into ManifestStore"
    );

    // S5: atomic replay reservation blocks concurrent duplicates and survives rotation.
    let replay = ReplayIndex::open(dir.path());
    let clean = serde_json::json!({"subject": "a", "predicate": "b", "object": "c"});
    let fp = aep_ucb_perimeter_v1::predicates::binding_fingerprint(&clean);
    let Ok(r1) = replay.reserve(&fp) else {
        panic!("first reservation");
    };
    assert!(
        replay.reserve(&fp).is_err(),
        "S5 violated: concurrent duplicate allowed"
    );

    // Nominal Admit ALLOW path commits manifest lease, keyed HMAC journal and replay index.
    let Ok(allowed_lease) = store.stage(&manifest) else {
        panic!("stage allow lease");
    };
    if let Err(e) = allowed_lease.commit() {
        panic!("commit after Admit ALLOW: {e}");
    }
    assert!(store.load("agent-trace").is_some());

    let journal = DiffJournal::with_max_bytes(dir.path(), 120);
    let Ok(d1) = journal.append(serde_json::json!({
        "operation": "extend_write",
        "binding_fingerprint": fp,
        "snapshot": {"agent_id": "agent-trace", "n": 1}
    })) else {
        panic!("append d1");
    };
    let Ok(d2) = journal.append(serde_json::json!({
        "operation": "extend_write",
        "snapshot": {"agent_id": "agent-trace", "n": 2}
    })) else {
        panic!("append d2 across rotation");
    };
    if let Err(e) = r1.commit() {
        panic!("commit replay: {e}");
    }
    if let Err(e) = journal.verify_chain() {
        panic!("S2 keyed chain across rotation: {e}");
    }

    // S5 across rotation: duplicate payload still rejected by persistent ReplayIndex.
    let prior = replay.snapshot(200);
    let clean_prov = Provenance::bound("lg", "1.0", "sess-trace");
    let replay_view = IngestView {
        provenance: Some(&clean_prov),
        payload: &clean,
        content_type: Some("application/json"),
        body_len: clean.to_string().len(),
        prior_fingerprints: &prior,
    };
    let replay_verdict = validate_ingest(
        PredicateProfile::PerimeterV1,
        &replay_view,
        &DefaultScannerPack,
    );
    assert!(!replay_verdict.ok && replay_verdict.predicate == Some("P_R"));

    // S2: non-tail rollback refused, tail rollback succeeds and preserves chain validity.
    assert!(journal.rollback_tail(&d1.diff_id).is_err());
    let Ok(popped) = journal.rollback_tail(&d2.diff_id) else {
        panic!("rollback tail");
    };
    assert_eq!(popped.diff_id, d2.diff_id);
    if let Err(e) = journal.verify_chain() {
        panic!("S2 chain after rollback: {e}");
    }

    // S3: strict egress header allowlist strips bridge credentials and cookies.
    assert!(!is_allowed_caller_header("x-ucb-api-key"));
    assert!(!is_allowed_caller_header("authorization"));
    assert!(!is_allowed_caller_header("cookie"));
    assert!(is_allowed_caller_header("content-type"));
}

#[test]
fn lattice_memory_trace_obeys_safety_invariants() {
    use aep_lattice_memory::core::{
        CoreConfig, Fingerprint, FrameContext, MemoKey, MemoPolicyScope, ProposalShape,
        ShardedExactMemo, SimHash, WallRow,
    };
    use aep_lattice_memory::{
        DomainAnchor, LogBackend, MemoryBackend, MemoryError, NewRecord, OpenOptionsLog,
    };
    use std::collections::BTreeMap;

    let Ok(dir) = tempfile::tempdir() else {
        panic!("tempdir");
    };
    let store_path = dir.path().join("lm");
    let opts = OpenOptionsLog::new(CoreConfig {
        capacity_per_domain: 2,
        ..CoreConfig::default()
    });
    let Ok(mut backend) = LogBackend::open(&store_path, opts) else {
        panic!("open log backend");
    };

    let ctx = FrameContext {
        agent_id: "agent-tla",
        docking_port: "inference_engine",
        contract_id: "c-1",
    };

    // DenyNeverFormsAttractor: a denied record appends to the log without forming any attractor.
    let deny_ev = serde_json::json!({
        "action_path": "ucb:ingest",
        "payload": {"step": "deny-1"}
    });
    let deny_shape = ProposalShape::from_event(&deny_ev, &ctx);
    let deny_sim = SimHash::of_shape(&deny_shape);
    let deny_rec = NewRecord {
        entry_id: String::from("e-deny-1"),
        domain: String::from("admit.inference_engine"),
        element_id: String::from("agent-tla"),
        accepted: false,
        recorded_at_unix: 1_700_000_001,
        shape_digest: deny_shape.digest(),
        fingerprint: Fingerprint::SimHash(deny_sim),
        labels: BTreeMap::from([(String::from("wall"), String::from("gap:agent_permission"))]),
        body: None,
    };
    let Ok(out_deny) = backend.record(&deny_rec) else {
        panic!("record deny");
    };
    assert!(out_deny.attractor_key.is_none());
    let Ok(counts0) = backend.counts() else {
        panic!("counts after deny");
    };
    assert_eq!(counts0.attractors, 0);

    // AttractorCountBounded: inserting 3 distinct accepted shapes under cap=2 bounds attractors <= 2.
    let mut last_head_hash = [0u8; 32];
    let mut last_seq = 0u64;
    for step in 1..=3u64 {
        let ev = serde_json::json!({
            "action_path": format!("ucb:allow-{step}"),
            "payload": {"distinct_branch": format!("branch-{step}"), "seq": step}
        });
        let shape = ProposalShape::from_event(&ev, &ctx);
        let sim = SimHash::of_shape(&shape);
        let rec = NewRecord {
            entry_id: format!("e-allow-{step}"),
            domain: String::from("admit.inference_engine"),
            element_id: String::from("agent-tla"),
            accepted: true,
            recorded_at_unix: 1_700_000_010 + step as i64,
            shape_digest: shape.digest(),
            fingerprint: Fingerprint::SimHash(sim),
            labels: BTreeMap::new(),
            body: None,
        };
        let Ok(out) = backend.record(&rec) else {
            panic!("record allow {step}");
        };
        assert!(out.attractor_key.is_some());
        let Ok(st) = backend.counts() else {
            panic!("counts {step}");
        };
        assert!(
            st.attractors <= 2,
            "AttractorCountBounded violated: {}",
            st.attractors
        );
        last_head_hash = out.hash;
        last_seq = out.key as u64;
    }
    let anchor = DomainAnchor {
        domain: String::from("admit.inference_engine"),
        records: last_seq,
        head_hash: last_head_hash,
    };
    assert!(LogBackend::check_anchor(&store_path, &anchor).is_ok());

    // AnchorPrefixIntegrity: deleting the first frame from .lmlog while keeping the tail frame
    // must be refused by full-chain check_anchor.
    drop(backend);
    let log_file = store_path.join("admit.inference_engine.lmlog");
    let raw = std::fs::read(&log_file).expect("read lmlog");
    let first_body_len = u32::from_le_bytes(raw[16..20].try_into().unwrap()) as usize;
    let first_frame_end = 16 + 4 + first_body_len + 32;
    let mut tampered = Vec::new();
    tampered.extend_from_slice(&raw[..16]);
    tampered.extend_from_slice(&raw[first_frame_end..]);
    std::fs::write(&log_file, tampered).expect("write prefix-deleted lmlog");
    assert!(matches!(
        LogBackend::check_anchor(&store_path, &anchor),
        Err(MemoryError::Corrupt(_))
    ));

    // StaleMemoNeverReplayed: rotating GAP policy scope clears cached shards and isolates MemoKey.
    let scope_1 = MemoPolicyScope::from_walls([0x11; 32], &[String::from("w1")]);
    let scope_2 = MemoPolicyScope::from_walls([0x22; 32], &[String::from("w1")]);
    let memo = ShardedExactMemo::with_scope(64, 8192, scope_1);
    let old_key = MemoKey::of_scoped(
        "writing",
        &scope_1.gap_policy_digest,
        &scope_1.wall_set_digest,
        b"hello world",
    );
    assert!(memo.insert_scoped(
        "writing",
        b"hello world",
        vec![WallRow {
            id: String::from("w1"),
            family: String::from("writing"),
            closed: false,
            reason: String::new(),
        }],
    ));
    assert!(memo.get(&old_key).is_some());
    memo.set_policy_scope(scope_2);
    assert!(memo.get(&old_key).is_none());
    assert!(memo.get_scoped("writing", b"hello world").is_none());
}
