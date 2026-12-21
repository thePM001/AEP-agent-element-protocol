//! Direction-binding verification test for Wave 3 (AEP29-WSP-003).
//! Proves that `SubtractDirection` proposals cannot swap in unprobed orthogonal vectors.

use aep_weight_reprogram_mini::{
    SafetensorsArchive, StagingError, TensorDtype, TensorRecord, UntrustedProbeSummary,
    WeightEditOp, WeightMiniPolicy, WeightMiniWorkspace, ROLE_PROPOSER, WALL_PROBE_REQUIRED,
};
use std::collections::BTreeMap;
use tempfile::TempDir;

#[test]
fn subtract_direction_swap_mismatching_probe_receipt_is_denied() {
    let policy = match WeightMiniPolicy::load_default() {
        Ok(p) => p,
        Err(e) => panic!("policy err: {e}"),
    };
    let dir = match TempDir::new() {
        Ok(d) => d,
        Err(e) => panic!("tempdir err: {e}"),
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
    let archive = SafetensorsArchive::new(BTreeMap::new(), tensors);
    let base_path = dir.path().join("base.safetensors");
    let base_sha = match archive.write_file(&base_path) {
        Ok(s) => s,
        Err(e) => panic!("write base err: {e}"),
    };
    let mut ws = match WeightMiniWorkspace::open(
        policy,
        base_path,
        dir.path().join("staging"),
        "sess_wsp003_dirbind",
    ) {
        Ok(w) => w,
        Err(e) => panic!("open err: {e}"),
    };

    let summary = UntrustedProbeSummary {
        base_sha256: base_sha,
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        failure_mean: vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        baseline_mean: vec![0.0; 8],
        sample_count_failure: 6,
        sample_count_baseline: 6,
        probe_notes: None,
    };
    let p_json = match serde_json::to_string(&summary) {
        Ok(s) => s,
        Err(e) => panic!("json err: {e}"),
    };
    let probe_rec = match ws.probe(ROLE_PROPOSER, 10_000, 11_000, &p_json) {
        Ok(r) => r,
        Err(e) => panic!("probe err: {e}"),
    };

    // Swapping an unprobed orthogonal direction must DENY on weight_mini:probe_required.
    let swapped = WeightEditOp::SubtractDirection {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        direction: vec![0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        alpha: 0.01,
    };
    let res = ws.propose(
        ROLE_PROPOSER,
        12_000,
        13_000,
        &probe_rec.receipt.probe_id,
        &swapped,
        None,
    );
    assert!(matches!(
        res,
        Err(StagingError::AdmitDenied { ref closed_walls, .. }) if closed_walls.contains(&WALL_PROBE_REQUIRED.to_owned())
    ));
}
