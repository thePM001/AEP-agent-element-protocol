//! Property-based tests for `aep-envelope` (`VER-03`):
//! proves JSON round-trip stability, temporal window enforcement and
//! apply-after-deny safety matching `TemporalBounds.tla` and `DockPulse.tla`.

use aep_envelope::{admit, apply, closed_names, plan_apply, EnvelopeAction, LatticeNode, Snapshot};
use proptest::prelude::*;

fn base_snapshot(bridge_ts_ms: i64) -> Snapshot {
    let mut snap = Snapshot::default();
    snap.proven_scene_ids.insert(String::from("scene-prop"));
    snap.allowed_docks.insert(String::from("validation_engine"));
    snap.bridge_ts_ms = bridge_ts_ms;
    snap.lattice_nodes.insert(
        String::from("root:ping"),
        LatticeNode {
            action_path: String::from("root:ping"),
            category: String::from("system_event"),
            parents: vec![],
            agent_permission: vec![String::from("agent-prop")],
            wrap: String::new(),
        },
    );
    snap
}

proptest! {
    #[test]
    fn envelope_json_roundtrip_preserves_admit_verdict(
        offset_ms in -10_000i64..10_000i64,
        seq in 1i64..1000i64,
        allowed_agent in any::<bool>()
    ) {
        let bridge = 1_000_000_i64;
        let snap = base_snapshot(bridge);
        let action = EnvelopeAction {
            action_path: String::from("root:ping"),
            agent_id: if allowed_agent { String::from("agent-prop") } else { String::from("agent-other") },
            scene_id: String::from("scene-prop"),
            dest_dock: String::from("validation_engine"),
            agent_ts_ms: bridge + offset_ms,
            sequence_number: seq,
            ..EnvelopeAction::default()
        };
        let encoded = match serde_json::to_string(&action) {
            Ok(s) => s,
            Err(e) => panic!("serialize failed: {e}"),
        };
        let decoded: EnvelopeAction = match serde_json::from_str(&encoded) {
            Ok(v) => v,
            Err(e) => panic!("deserialize failed: {e}"),
        };
        let r1 = admit(&action, &snap);
        let r2 = admit(&decoded, &snap);
        prop_assert_eq!(r1.allow, r2.allow);
        prop_assert_eq!(closed_names(&r1), closed_names(&r2));
    }

    #[test]
    fn denied_admit_never_mutates_snapshot_on_apply(
        offset_ms in prop_oneof![-20_000i64..-5_001i64, 51i64..20_000i64],
        seq in 1i64..500i64
    ) {
        let bridge = 1_000_000_i64;
        let mut snap = base_snapshot(bridge);
        let before = snap.clone();
        let action = EnvelopeAction {
            action_path: String::from("root:ping"),
            agent_id: String::from("agent-prop"),
            scene_id: String::from("scene-prop"),
            dest_dock: String::from("validation_engine"),
            agent_ts_ms: bridge + offset_ms,
            sequence_number: seq,
            ..EnvelopeAction::default()
        };
        let res = admit(&action, &snap);
        prop_assert!(!res.allow);
        let plan = plan_apply(&res, &snap);
        apply(&mut snap, &plan);
        prop_assert_eq!(snap, before);
    }
}
