//! Wave 5 (AEP29-WSP-005) four mandatory fault-injected negative-control walls (W1 through W4).
//!
//! Every refusal wall proves deterministic DENY on miss with zero mutated staging or checkpoint files.

use aep_weight_reprogram_mini::{
    EvaluationOutcome, PolicyError, SafetensorsArchive, StagingError, TensorDtype, TensorRecord,
    UntrustedProbeSummary, WeightEditOp, WeightMiniPolicy, WeightMiniWorkspace,
    DEFAULT_POLICY_SOURCE, ROLE_COMMITTER, ROLE_PROPOSER, ROLE_VERIFIER, WALL_BUDGET_WINDOW,
    WALL_EVAL_REQUIRED, WALL_LAYER_SCOPE, WALL_NORM_BOUNDS, WALL_PROBE_REQUIRED,
    WALL_ROLE_SEPARATION,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use tempfile::TempDir;

fn setup_wall_workspace(policy: WeightMiniPolicy) -> (TempDir, WeightMiniWorkspace, String) {
    let dir = match TempDir::new() {
        Ok(d) => d,
        Err(e) => panic!("tempdir failed: {e}"),
    };
    let mut tensors = BTreeMap::new();
    let vals: Vec<f32> = (0..64)
        .map(|i| 0.5 + (((i % 9) as f32) - 4.0) * 0.05)
        .collect();
    if let Ok(t) = TensorRecord::from_f32_slice(
        "model.layers.15.mlp.down_proj.weight",
        TensorDtype::F32,
        vec![8, 8],
        &vals,
    ) {
        tensors.insert(t.name.clone(), t);
    }
    if let Ok(t) = TensorRecord::from_f32_slice(
        "model.layers.0.mlp.gate_proj.weight",
        TensorDtype::F16,
        vec![200, 100],
        &vec![0.25_f32; 20_000],
    ) {
        tensors.insert(t.name.clone(), t);
    }
    if let Ok(t) = TensorRecord::from_f32_slice(
        "model.embed_tokens.weight",
        TensorDtype::F32,
        vec![4, 8],
        &[0.1_f32; 32],
    ) {
        tensors.insert(t.name.clone(), t);
    }
    if let Ok(t) = TensorRecord::from_f32_slice(
        "custom.unlisted.head.weight",
        TensorDtype::F32,
        vec![4, 8],
        &[0.2_f32; 32],
    ) {
        tensors.insert(t.name.clone(), t);
    }
    let archive = SafetensorsArchive::new(BTreeMap::new(), tensors);
    let base_path = dir.path().join("base.safetensors");
    let base_sha = match archive.write_file(&base_path) {
        Ok(s) => s,
        Err(e) => panic!("write base failed: {e}"),
    };
    let ws = match WeightMiniWorkspace::open(
        policy,
        base_path,
        dir.path().join("staging"),
        "wsp005_walls",
    ) {
        Ok(w) => w,
        Err(e) => panic!("open workspace failed: {e}"),
    };
    (dir, ws, base_sha)
}

fn count_staged_entries(staging_root: &std::path::Path) -> usize {
    match fs::read_dir(staging_root) {
        Ok(rd) => rd.count(),
        Err(_) => 0,
    }
}

/// Wall W1 (`weight_mini:layer_scope`): frozen prefix or unlisted tensor -> DENY and zero disk writes.
#[test]
pub fn wall_w1_layer_scope_refuses_frozen_and_unlisted_tensors() {
    let policy = match WeightMiniPolicy::load_default() {
        Ok(p) => p,
        Err(e) => panic!("policy err: {e}"),
    };
    let (dir, mut ws, _base_sha) = setup_wall_workspace(policy);
    let staging = dir.path().join("staging");

    let frozen = WeightEditOp::SparsePatch {
        tensor_name: "model.embed_tokens.weight".into(),
        deltas: vec![(0, 0.001)],
    };
    let res_frozen = ws.propose(ROLE_PROPOSER, 10_000, 11_000, "any_probe", &frozen, None);
    assert!(matches!(
        res_frozen,
        Err(StagingError::AdmitDenied { ref closed_walls, .. }) if closed_walls.contains(&WALL_LAYER_SCOPE.to_owned())
    ));

    let unlisted = WeightEditOp::SparsePatch {
        tensor_name: "custom.unlisted.head.weight".into(),
        deltas: vec![(0, 0.001)],
    };
    let res_unlisted = ws.propose(ROLE_PROPOSER, 12_000, 13_000, "any_probe", &unlisted, None);
    assert!(matches!(
        res_unlisted,
        Err(StagingError::AdmitDenied { ref closed_walls, .. }) if closed_walls.contains(&WALL_LAYER_SCOPE.to_owned())
    ));
    assert_eq!(
        count_staged_entries(&staging),
        0,
        "denied wall W1 must write zero files"
    );
}

/// Wall W2 (`weight_mini:probe_required`): unprobed edit or mismatched probe -> DENY and zero disk writes.
#[test]
pub fn wall_w2_probe_required_blocks_unprobed_edits() {
    let policy = match WeightMiniPolicy::load_default() {
        Ok(p) => p,
        Err(e) => panic!("policy err: {e}"),
    };
    let (dir, mut ws, _base_sha) = setup_wall_workspace(policy);
    let staging = dir.path().join("staging");

    let op = WeightEditOp::SparsePatch {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        deltas: vec![(0, 0.002)],
    };
    let res = ws.propose(ROLE_PROPOSER, 10_000, 11_000, "missing_probe_id", &op, None);
    assert!(matches!(
        res,
        Err(StagingError::AdmitDenied { ref closed_walls, .. }) if closed_walls.contains(&WALL_PROBE_REQUIRED.to_owned())
    ));
    assert_eq!(
        count_staged_entries(&staging),
        0,
        "denied wall W2 must write zero files"
    );
}

/// Wall W3 (`weight_mini:role_separation` + `weight_mini:eval_required`): self-eval, self-commit or missing eval -> DENY.
#[test]
pub fn wall_w3_role_separation_and_eval_required_block_escalation() {
    let policy = match WeightMiniPolicy::load_default() {
        Ok(p) => p,
        Err(e) => panic!("policy err: {e}"),
    };
    let (dir, mut ws, base_sha) = setup_wall_workspace(policy);
    let active_path = dir.path().join("active.safetensors");

    let p_json = serde_json::to_string(&UntrustedProbeSummary {
        base_sha256: base_sha,
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        failure_mean: vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        baseline_mean: vec![0.0; 8],
        sample_count_failure: 4,
        sample_count_baseline: 4,
        probe_notes: None,
    })
    .unwrap_or_default();
    let probe = match ws.probe(ROLE_PROPOSER, 10_000, 11_000, &p_json) {
        Ok(r) => r,
        Err(e) => panic!("probe err: {e}"),
    };
    let op = WeightEditOp::SparsePatch {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        deltas: vec![(0, 0.002)],
    };
    let prop = match ws.propose(
        ROLE_PROPOSER,
        12_000,
        13_000,
        &probe.receipt.probe_id,
        &op,
        None,
    ) {
        Ok(r) => r,
        Err(e) => panic!("propose err: {e}"),
    };

    // Proposer cannot self-evaluate
    let bad_eval = ws.record_evaluation(
        ROLE_PROPOSER,
        14_000,
        15_000,
        &prop.proposal_id,
        EvaluationOutcome {
            target_improvement: 0.2,
            holdout_pass_rate: 1.0,
            refusal_canary_pass_rate: 1.0,
            cases_evaluated: 10,
            notes: None,
        },
    );
    assert!(matches!(
        bad_eval,
        Err(StagingError::AdmitDenied { ref closed_walls, .. }) if closed_walls.contains(&WALL_ROLE_SEPARATION.to_owned())
    ));

    // Committer cannot commit without passing EvalReceipt
    let bad_commit = ws.commit(
        ROLE_COMMITTER,
        16_000,
        17_000,
        &prop.proposal_id,
        &active_path,
    );
    assert!(matches!(
        bad_commit,
        Err(StagingError::AdmitDenied { ref closed_walls, .. }) if closed_walls.contains(&WALL_EVAL_REQUIRED.to_owned())
    ));

    // Verifier evaluates, then verifier attempts self-commit -> denied by role_separation
    assert!(ws
        .record_evaluation(
            ROLE_VERIFIER,
            18_000,
            19_000,
            &prop.proposal_id,
            EvaluationOutcome {
                target_improvement: 0.2,
                holdout_pass_rate: 1.0,
                refusal_canary_pass_rate: 1.0,
                cases_evaluated: 10,
                notes: None,
            },
        )
        .is_ok());
    let verif_commit = ws.commit(
        ROLE_VERIFIER,
        20_000,
        21_000,
        &prop.proposal_id,
        &active_path,
    );
    assert!(matches!(
        verif_commit,
        Err(StagingError::AdmitDenied { ref closed_walls, .. }) if closed_walls.contains(&WALL_ROLE_SEPARATION.to_owned())
    ));
    assert!(
        !active_path.exists(),
        "denied wall W3 must never swap active checkpoint"
    );
}

/// Wall W4 (`weight_mini:norm_bounds` + `policy:budget`): NaN, excessive norm, missing policy bound or pass cap -> DENY.
#[test]
pub fn wall_w4_norm_bounds_missing_policy_and_budget_exhaustion_deny() {
    // 1. Missing policy bound returns DENY on miss
    let mut doc: Value = serde_json::from_str(DEFAULT_POLICY_SOURCE).unwrap_or_default();
    if let Some(bounds) = doc
        .pointer_mut("/extensions/aep/weight_reprogram_mini/bounds")
        .and_then(Value::as_object_mut)
    {
        bounds.remove("max_abs_element_delta");
    }
    let broken = serde_json::to_string(&doc).unwrap_or_default();
    assert!(matches!(
        WeightMiniPolicy::parse_str(&broken),
        Err(PolicyError::MissingField(_))
    ));

    // 2. NaN and Frobenius exceedance denied with zero staged files
    let mut policy = match WeightMiniPolicy::load_default() {
        Ok(p) => p,
        Err(e) => panic!("policy err: {e}"),
    };
    policy.budget.max_probes_per_window = 1;
    let (dir, mut ws, base_sha) = setup_wall_workspace(policy);
    let staging = dir.path().join("staging");

    let p_json = serde_json::to_string(&UntrustedProbeSummary {
        base_sha256: base_sha,
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        failure_mean: vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        baseline_mean: vec![0.0; 8],
        sample_count_failure: 4,
        sample_count_baseline: 4,
        probe_notes: None,
    })
    .unwrap_or_default();
    let probe = match ws.probe(ROLE_PROPOSER, 10_000, 11_000, &p_json) {
        Ok(r) => r,
        Err(e) => panic!("first probe err: {e}"),
    };

    // Pass N + 1 beyond budget cap -> DENY by policy:budget
    let over_budget = ws.probe(ROLE_PROPOSER, 12_000, 13_000, &p_json);
    assert!(matches!(
        over_budget,
        Err(StagingError::AdmitDenied { ref closed_walls, .. }) if closed_walls.contains(&WALL_BUDGET_WINDOW.to_owned())
    ));

    // NaN payload -> DENY by weight_mini:norm_bounds
    let nan_op = WeightEditOp::SparsePatch {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        deltas: vec![(0, f32::NAN)],
    };
    let nan_res = ws.propose(
        ROLE_PROPOSER,
        14_000,
        15_000,
        &probe.receipt.probe_id,
        &nan_op,
        None,
    );
    assert!(matches!(
        nan_res,
        Err(StagingError::AdmitDenied { ref closed_walls, .. }) if closed_walls.contains(&WALL_NORM_BOUNDS.to_owned())
    ));

    // Excessive Frobenius delta -> DENY by weight_mini:norm_bounds
    let big_op = WeightEditOp::ScaleSlice {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        row_start: 0,
        row_end: 8,
        beta: 1.12,
    };
    let big_res = ws.propose(
        ROLE_PROPOSER,
        16_000,
        17_000,
        &probe.receipt.probe_id,
        &big_op,
        None,
    );
    assert!(matches!(
        big_res,
        Err(StagingError::AdmitDenied { ref closed_walls, .. }) if closed_walls.contains(&WALL_NORM_BOUNDS.to_owned())
    ));

    assert_eq!(
        count_staged_entries(&staging),
        0,
        "denied wall W4 must write zero files"
    );
}
