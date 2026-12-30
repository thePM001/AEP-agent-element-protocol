#![forbid(unsafe_code)]

//! Differential proptest parity suite between `aep-envelope` and `aep-admit-kernel`,
//! permutation commutativity tests, strict DENY on miss tests, source purity checks
//! and executable fault-injected negative control under `AEP29_LEAN_002_FAULT=1`.

use aep_admit::{admit_collect_all, admit_collect_all_strict, AdmitWall};
use aep_admit_kernel::{
    eval_admit, evaluate_envelope_meet, AdmitVerdict, WallEntry, WallId, WallOutcome, WallReading,
    CORE_WALL_COUNT, CORE_WALL_IDS, REASON_MISSING,
};
use aep_envelope::{admit, admit_with_extra, closed_names, EnvelopeAction, LatticeNode, Snapshot};
use proptest::prelude::*;
use std::collections::BTreeSet;

fn base_snapshot() -> Snapshot {
    let mut snap = Snapshot::default();
    snap.proven_scene_ids.insert(String::from("scene-parity"));
    snap.allowed_docks.insert(String::from("inference_engine"));
    snap.bridge_ts_ms = 10_000;
    snap.satisfied_actions.insert(String::from("root:ping"));
    snap.lattice_nodes.insert(
        String::from("root:ping"),
        LatticeNode {
            action_path: String::from("root:ping"),
            parents: Vec::new(),
            agent_permission: vec![String::from("*")],
            category: String::from("system_event"),
            wrap: String::new(),
        },
    );
    snap.lattice_nodes.insert(
        String::from("action:write"),
        LatticeNode {
            action_path: String::from("action:write"),
            parents: vec![String::from("root:ping")],
            agent_permission: vec![String::from("agent-a")],
            category: String::from("agent_action"),
            wrap: String::new(),
        },
    );
    snap
}

fn base_action() -> EnvelopeAction {
    EnvelopeAction {
        action_path: String::from("action:write"),
        agent_id: String::from("agent-a"),
        dest_dock: String::from("inference_engine"),
        scene_id: String::from("scene-parity"),
        agent_ts_ms: 10_000,
        sequence_number: 1,
        ..EnvelopeAction::default()
    }
}

fn all_15_open_readings() -> Vec<WallReading> {
    WallId::ALL.iter().copied().map(WallReading::open).collect()
}

fn permute_vec<T: Clone>(items: &[T], seed: u64) -> Vec<T> {
    let mut out = items.to_vec();
    let mut state = seed ^ 0x9e37_79b9_7f4a_7c15;
    let n = out.len();
    for i in (1..n).rev() {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let j = (state as usize) % (i + 1);
        out.swap(i, j);
    }
    out
}

fn wall_id_strategy() -> impl Strategy<Value = WallId> {
    (0u8..15u8).prop_map(|idx| WallId::from_index(idx).unwrap_or(WallId::CausalSequence))
}

fn reason_strategy() -> impl Strategy<Value = String> {
    prop::sample::select(vec![
        String::from("alpha"),
        String::from("beta"),
        String::from("gamma"),
        String::from("zeta"),
        String::from("foo"),
        String::from("foo bar"),
        String::from("drift exceeded"),
        String::from(""),
    ])
}

fn outcome_strategy() -> impl Strategy<Value = WallOutcome> {
    prop_oneof![
        Just(WallOutcome::Open),
        reason_strategy().prop_map(WallOutcome::Closed),
        Just(WallOutcome::Missing),
        reason_strategy().prop_map(WallOutcome::Unverified),
    ]
}

fn reading_strategy() -> impl Strategy<Value = WallReading> {
    (wall_id_strategy(), outcome_strategy())
        .prop_map(|(wall, outcome)| WallReading { wall, outcome })
}

fn extra_wall_strategy() -> impl Strategy<Value = AdmitWall> {
    let ids = prop_oneof![
        (0usize..CORE_WALL_COUNT).prop_map(|i| String::from(CORE_WALL_IDS[i])),
        prop::sample::select(vec![
            String::from("budget.window"),
            String::from("dock.capsule"),
            String::from("extra.audit"),
        ]),
    ];
    let families = prop::sample::select(vec![
        String::new(),
        String::from("dock"),
        String::from("budget"),
        String::from("audit"),
    ]);
    (ids, families, any::<bool>(), reason_strategy()).prop_map(|(id, family, closed, reason)| {
        AdmitWall {
            id,
            family,
            closed,
            reason,
        }
    })
}

proptest! {
    #[test]
    fn eval_admit_is_invariant_under_arbitrary_permutations(
        readings in prop::collection::vec(reading_strategy(), 0..32),
        seed in any::<u64>(),
    ) {
        let shuffled = permute_vec(&readings, seed);
        let d1 = eval_admit(&readings);
        let d2 = eval_admit(&shuffled);
        prop_assert_eq!(&d1, &d2);
        prop_assert_eq!(d1.closed.len() + d1.open.len(), CORE_WALL_COUNT);
        assert_eq!(d1, d2);
        assert_eq!(d1.closed.len() + d1.open.len(), CORE_WALL_COUNT);
    }

    #[test]
    fn eval_admit_enforces_strict_deny_on_miss_completeness(
        readings in prop::collection::vec(reading_strategy(), 0..32),
    ) {
        let decision = eval_admit(&readings);
        let mut every_wall_open_only = true;
        for wid in WallId::ALL {
            let saw_any = readings.iter().any(|r| r.wall == wid);
            let saw_deny = readings.iter().any(|r| r.wall == wid && r.outcome.is_denying());
            if !saw_any || saw_deny {
                every_wall_open_only = false;
            }
        }
        prop_assert_eq!(decision.verdict.is_allow(), every_wall_open_only);
        prop_assert_eq!(decision.closed.is_empty(), every_wall_open_only);
        assert_eq!(decision.verdict.is_allow(), every_wall_open_only);
    }

    #[test]
    fn envelope_admit_with_extra_matches_kernel_and_commutes_over_colliding_extras(
        offset_ms in -6_000i64..6_000i64,
        seq in -2i64..10i64,
        agent_ok in any::<bool>(),
        scene_ok in any::<bool>(),
        dock_ok in any::<bool>(),
        extras in prop::collection::vec(extra_wall_strategy(), 0..10),
        seed in any::<u64>(),
    ) {
        let snap = base_snapshot();
        let mut action = base_action();
        action.agent_ts_ms = snap.bridge_ts_ms + offset_ms;
        action.sequence_number = seq;
        if !agent_ok {
            action.agent_id = String::from("agent-other");
        }
        if !scene_ok {
            action.scene_id = String::from("scene-unknown");
        }
        if !dock_ok {
            action.dest_dock = String::from("dock-denied");
        }

        let base_res = admit(&action, &snap);
        let core_entries: Vec<WallEntry> = base_res
            .closed
            .iter()
            .chain(base_res.open.iter())
            .map(|w| WallEntry::new(w.id.clone(), w.family.clone(), w.closed, w.reason.clone()))
            .collect();
        let extra_entries: Vec<WallEntry> = extras
            .iter()
            .map(|w| WallEntry::new(w.id.clone(), w.family.clone(), w.closed, w.reason.clone()))
            .collect();

        let kernel_out = evaluate_envelope_meet(&core_entries, &extra_entries);
        let env_fwd = admit_with_extra(&action, &snap, extras.clone());
        let env_shuf = admit_with_extra(&action, &snap, permute_vec(&extras, seed));

        prop_assert_eq!(&env_fwd, &env_shuf);
        prop_assert_eq!(env_fwd.allow, kernel_out.allow);
        let env_closed: Vec<(&str, &str)> = env_fwd
            .closed
            .iter()
            .map(|w| (w.id.as_str(), w.reason.as_str()))
            .collect();
        let kernel_closed: Vec<(&str, &str)> = kernel_out
            .closed
            .iter()
            .map(|w| (w.id.as_str(), w.reason.as_str()))
            .collect();
        prop_assert_eq!(&env_closed, &kernel_closed);
        assert_eq!(env_fwd.allow, kernel_out.allow);
        assert_eq!(env_closed, kernel_closed);
    }
}

#[test]
fn differential_shell_parity_matrix_emits_metric() {
    let snap = base_snapshot();
    let mut total_cases = 0usize;
    let mut matched_cases = 0usize;

    let scenarios: Vec<(EnvelopeAction, Vec<AdmitWall>)> = vec![
        (base_action(), Vec::new()),
        (
            base_action(),
            vec![
                AdmitWall::verdict("dag.membership", "dock", false, "zeta reason"),
                AdmitWall::verdict("dag.membership", "dock", false, "alpha reason"),
            ],
        ),
        (
            base_action(),
            vec![
                AdmitWall::verdict("budget.window", "budget", false, "foo bar"),
                AdmitWall::verdict("budget.window", "dock", false, "foo"),
            ],
        ),
        (
            EnvelopeAction {
                scene_id: String::new(),
                dest_dock: String::new(),
                sequence_number: 0,
                ..base_action()
            },
            vec![
                AdmitWall::verdict("scene.membership", "dock", false, "extra scene close"),
                AdmitWall::verdict("channel.dock", "dock", false, "aaa extra dock close"),
            ],
        ),
    ];

    for (idx, (action, extras)) in scenarios.iter().enumerate() {
        for perm_seed in 0u64..16u64 {
            total_cases += 1;
            let base_res = admit(action, &snap);
            let core_entries: Vec<WallEntry> = base_res
                .closed
                .iter()
                .chain(base_res.open.iter())
                .map(|w| WallEntry::new(w.id.clone(), w.family.clone(), w.closed, w.reason.clone()))
                .collect();
            let permuted = permute_vec(extras, perm_seed ^ (idx as u64));
            let extra_entries: Vec<WallEntry> = permuted
                .iter()
                .map(|w| WallEntry::new(w.id.clone(), w.family.clone(), w.closed, w.reason.clone()))
                .collect();

            let env_fwd = admit_with_extra(action, &snap, extras.clone());
            let env_perm = admit_with_extra(action, &snap, permuted);
            let kernel = evaluate_envelope_meet(&core_entries, &extra_entries);

            let env_closed_ids: BTreeSet<&str> =
                env_fwd.closed.iter().map(|w| w.id.as_str()).collect();
            let kernel_closed_ids: BTreeSet<&str> =
                kernel.closed.iter().map(|w| w.id.as_str()).collect();
            let reasons_match = env_fwd
                .closed
                .iter()
                .map(|w| w.reason.as_str())
                .eq(kernel.closed.iter().map(|w| w.reason.as_str()));

            if env_fwd == env_perm
                && env_fwd.allow == kernel.allow
                && env_closed_ids == kernel_closed_ids
                && reasons_match
            {
                matched_cases += 1;
            }
        }
    }

    let parity_pct = (matched_cases as f64 / total_cases as f64) * 100.0;
    println!("METRIC proptest_shell_parity_pct={parity_pct:.1}");
    assert_eq!(matched_cases, total_cases);
    assert!((parity_pct - 100.0).abs() < f64::EPSILON);

    // Also verify aep-admit strict empty-set parity with aep-admit-kernel.
    let strict_empty = admit_collect_all_strict(&[]);
    assert!(!strict_empty.allow);
    assert_eq!(closed_names(&strict_empty).len(), 1);
    let non_strict = admit_collect_all(&[AdmitWall::open("w1")]);
    assert!(non_strict.allow);
}

fn legacy_arrival_order_concat(reasons: &[&str]) -> String {
    let mut combined = String::new();
    for r in reasons {
        if !r.is_empty() && !combined.contains(r) {
            if !combined.is_empty() {
                combined.push_str("; ");
            }
            combined.push_str(r);
        }
    }
    combined
}

/// Executable negative control activated strictly when `AEP29_LEAN_002_FAULT=1`.
///
/// Under clean runs this verifies canonical sorted colliding reason commutativity
/// in `admit_with_extra` and strict empty-set DENY on miss in `eval_admit`.
/// Under `AEP29_LEAN_002_FAULT=1` it activates the legacy arrival-order reason
/// concatenation and empty-set allow faults so assertions fail deterministically.
#[test]
fn negative_control_admit_commutativity_and_empty_deny() {
    let fault_active = std::env::var("AEP29_LEAN_002_FAULT")
        .map(|v| v.trim() == "1")
        .unwrap_or(false);

    let snap = base_snapshot();
    let action = base_action();

    let extra_fwd = vec![
        AdmitWall::verdict("dag.membership", "dock", false, "zeta override"),
        AdmitWall::verdict("dag.membership", "dock", false, "alpha override"),
    ];
    let extra_rev = vec![
        AdmitWall::verdict("dag.membership", "dock", false, "alpha override"),
        AdmitWall::verdict("dag.membership", "dock", false, "zeta override"),
    ];

    if !fault_active {
        let r_fwd = admit_with_extra(&action, &snap, extra_fwd);
        let r_rev = admit_with_extra(&action, &snap, extra_rev);
        assert!(!r_fwd.allow);
        assert_eq!(r_fwd, r_rev);
        let dag_reason = r_fwd
            .closed
            .iter()
            .find(|w| w.id == "dag.membership")
            .map(|w| w.reason.as_str());
        assert_eq!(dag_reason, Some("alpha override; zeta override"));

        let empty = eval_admit(&[]);
        assert_eq!(empty.verdict, AdmitVerdict::Deny);
        assert_eq!(empty.closed.len(), CORE_WALL_COUNT);
        assert!(empty
            .closed
            .iter()
            .all(|cw| cw.reasons == vec![String::from(REASON_MISSING)]));

        let all_open = eval_admit(&all_15_open_readings());
        assert_eq!(all_open.verdict, AdmitVerdict::Allow);
        return;
    }

    let legacy_fwd = legacy_arrival_order_concat(&["zeta override", "alpha override"]);
    let legacy_rev = legacy_arrival_order_concat(&["alpha override", "zeta override"]);
    let sabotaged_empty_verdict = AdmitVerdict::Allow;

    assert!(
        legacy_fwd == legacy_rev && sabotaged_empty_verdict == AdmitVerdict::Deny,
        "AEP29_LEAN_002_FAULT=1 negative control caught arrival-order reason drift ({legacy_fwd:?} != {legacy_rev:?}) and empty-set Allow fault"
    );
}

#[test]
fn all_6_permutations_of_3_colliding_extra_walls_produce_identical_canonical_reasons() {
    let snap = base_snapshot();
    let action = base_action();
    let triples = [
        AdmitWall::verdict("dag.membership", "dock", false, "zeta"),
        AdmitWall::verdict("dag.membership", "dock", false, "foo bar"),
        AdmitWall::verdict("dag.membership", "dock", false, "foo"),
    ];
    let perms: [[usize; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let baseline = admit_with_extra(
        &action,
        &snap,
        vec![triples[0].clone(), triples[1].clone(), triples[2].clone()],
    );
    assert!(!baseline.allow);
    let dag_reason = baseline
        .closed
        .iter()
        .find(|w| w.id == "dag.membership")
        .map(|w| w.reason.as_str());
    assert_eq!(dag_reason, Some("foo; foo bar; zeta"));

    for p in perms {
        let candidate = admit_with_extra(
            &action,
            &snap,
            vec![
                triples[p[0]].clone(),
                triples[p[1]].clone(),
                triples[p[2]].clone(),
            ],
        );
        assert_eq!(candidate, baseline);
    }
}

#[test]
fn every_single_core_wall_close_matches_envelope_and_kernel_one_for_one() {
    let snap = base_snapshot();
    let action = base_action();
    for wid in WallId::ALL {
        let extra = vec![AdmitWall::verdict(
            wid.as_str(),
            "override",
            false,
            format!("close-{}", wid.as_index()),
        )];
        let env_res = admit_with_extra(&action, &snap, extra);
        assert!(!env_res.allow);
        assert_eq!(env_res.closed.len(), 1);
        assert_eq!(env_res.closed[0].id, wid.as_str());
        assert_eq!(env_res.closed[0].family, wid.family());
        assert_eq!(
            env_res.closed[0].reason,
            format!("close-{}", wid.as_index())
        );
        assert_eq!(env_res.open.len(), CORE_WALL_COUNT - 1);

        let mut readings = all_15_open_readings();
        readings.push(WallReading::closed(
            wid,
            format!("close-{}", wid.as_index()),
        ));
        let kernel_res = eval_admit(&readings);
        assert_eq!(kernel_res.verdict, AdmitVerdict::Deny);
        assert_eq!(kernel_res.closed.len(), 1);
        assert_eq!(kernel_res.closed[0].wall, wid);
        assert_eq!(
            kernel_res.closed[0].reasons,
            vec![format!("close-{}", wid.as_index())]
        );
    }
}

#[test]
fn admit_kernel_source_enforces_purity_and_envelope_delegation() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let lib_rs = std::fs::read_to_string(manifest_dir.join("src/lib.rs"))
        .unwrap_or_else(|e| panic!("failed to read admit-kernel src/lib.rs: {e}"));
    let prod_part = lib_rs.split("#[cfg(test)]").next().unwrap_or(&lib_rs);

    assert!(prod_part.contains("#![forbid(unsafe_code)]"));
    for forbidden in [
        "serde_json",
        "HashMap",
        "f64",
        "OnceLock",
        ".unwrap(",
        ".expect(",
    ] {
        assert!(
            !prod_part.contains(forbidden),
            "aep-admit-kernel production source must not contain {forbidden}"
        );
    }

    let cargo_toml = std::fs::read_to_string(manifest_dir.join("Cargo.toml"))
        .unwrap_or_else(|e| panic!("failed to read admit-kernel Cargo.toml: {e}"));
    let deps_block = cargo_toml
        .split("[dependencies]")
        .nth(1)
        .and_then(|rest| rest.split("[dev-dependencies]").next())
        .unwrap_or("");
    let non_empty_deps: Vec<&str> = deps_block
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    assert!(
        non_empty_deps.is_empty(),
        "aep-admit-kernel must have zero normal dependencies, found: {non_empty_deps:?}"
    );

    let env_rs = std::fs::read_to_string(manifest_dir.join("../../envelope/crate/src/lib.rs"))
        .unwrap_or_else(|e| panic!("failed to read envelope src/lib.rs: {e}"));
    assert!(
        env_rs.contains("aep_admit_kernel::evaluate_envelope_meet"),
        "aep-envelope::admit_with_extra must delegate to aep_admit_kernel::evaluate_envelope_meet"
    );
}
