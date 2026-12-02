//! Live Rust-to-TLA+ trace conformance tests (WP2).
//!
//! Exercises the real Rust crates (`aep-base-node-pulse`, `aep-admit`,
//! `aep-envelope`) across adversarial and nominal execution traces and asserts
//! that every observed transition satisfies the safety invariants formalized in
//! `PulseQueueBounds`, `TemporalBounds`, `AdmitConjunction` and `DockPulse`.

use aep_admit::{admit_collect_all, AdmitWall};
use aep_base_node_pulse::{
    age_against_freeze, drift_against_freeze, fate_at, freeze_temporal_snapshot, CapsuleFate,
    EnqueueDeny, PulseQueue, QueuedCapsule, MAX_AGE_MS, MAX_DRIFT_MS, PULSE_MS, QUEUE_CAP_CAPSULES,
    QUEUE_SIGNER_SHARE_CAPSULES,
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
