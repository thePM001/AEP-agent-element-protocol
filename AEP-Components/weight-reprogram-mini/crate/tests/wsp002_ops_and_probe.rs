//! Wave 2 (AEP29-WSP-002) conformance tests:
//! Classical CPU operators (`subtract_direction`, `subtract_outer_product`, `scale_slice`, `sparse_patch`),
//! policy-driven `weight_mini:norm_bounds` guards and untrusted JSON activation probe validation.

use aep_weight_reprogram_mini::ops::{apply_edit_with_bounds, OpsError, WeightEditOp};
use aep_weight_reprogram_mini::policy::WeightMiniPolicy;
use aep_weight_reprogram_mini::precision::TensorDtype;
use aep_weight_reprogram_mini::probe::{
    validate_and_seal_probe, validate_and_seal_probe_json, ProbeError, UntrustedProbeSummary,
};
use aep_weight_reprogram_mini::safetensors::{SafetensorsArchive, TensorRecord};
use std::collections::BTreeMap;

fn large_fixture_archive() -> SafetensorsArchive {
    let mut tensors = BTreeMap::new();

    // 8x8 F32 projection matrix (64 elements)
    let f32_vals: Vec<f32> = (0..64)
        .map(|i| 0.5 + (((i % 9) as f32) - 4.0) * 0.05)
        .collect();
    if let Ok(t) = TensorRecord::from_f32_slice(
        "model.layers.15.mlp.down_proj.weight",
        TensorDtype::F32,
        vec![8, 8],
        &f32_vals,
    ) {
        tensors.insert(t.name.clone(), t);
    }

    // 8x8 F16 projection matrix (64 elements)
    let f16_vals: Vec<f32> = (0..64)
        .map(|i| 1.0 + (((i % 7) as f32) - 3.0) * 0.0625)
        .collect();
    if let Ok(t) = TensorRecord::from_f32_slice(
        "model.layers.15.mlp.up_proj.weight",
        TensorDtype::F16,
        vec![8, 8],
        &f16_vals,
    ) {
        tensors.insert(t.name.clone(), t);
    }

    // 8x8 BF16 output projection matrix (64 elements)
    let bf16_vals: Vec<f32> = (0..64)
        .map(|i| 1.0 + (((i % 5) as f32) - 2.0) * 0.125)
        .collect();
    if let Ok(t) = TensorRecord::from_f32_slice(
        "model.layers.15.self_attn.o_proj.weight",
        TensorDtype::BF16,
        vec![8, 8],
        &bf16_vals,
    ) {
        tensors.insert(t.name.clone(), t);
    }

    // Large background tensor so total model params >= 20,000 (keeps 0.5 % ratio realistic)
    let bg: Vec<f32> = vec![0.25; 20_000];
    if let Ok(t) = TensorRecord::from_f32_slice(
        "model.layers.0.mlp.gate_proj.weight",
        TensorDtype::F16,
        vec![200, 100],
        &bg,
    ) {
        tensors.insert(t.name.clone(), t);
    }

    // Frozen embedding tensor
    let emb: Vec<f32> = vec![0.1; 32];
    if let Ok(t) = TensorRecord::from_f32_slice(
        "model.embed_tokens.weight",
        TensorDtype::F32,
        vec![4, 8],
        &emb,
    ) {
        tensors.insert(t.name.clone(), t);
    }

    SafetensorsArchive::new(BTreeMap::new(), tensors)
}

fn default_policy() -> WeightMiniPolicy {
    match WeightMiniPolicy::load_default() {
        Ok(p) => p,
        Err(e) => panic!("default policy failed: {e}"),
    }
}

#[test]
fn probe_validator_normalizes_direction_and_seals_host_receipt() {
    let policy = default_policy();
    let archive = large_fixture_archive();
    let base_sha = match archive.sha256_hex() {
        Ok(s) => s,
        Err(e) => panic!("sha failed: {e}"),
    };
    let summary = UntrustedProbeSummary {
        base_sha256: base_sha.clone(),
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        failure_mean: vec![3.0, 4.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        baseline_mean: vec![0.0; 8],
        sample_count_failure: 12,
        sample_count_baseline: 12,
        probe_notes: Some("loop-suppression probe".into()),
    };
    let json = match serde_json::to_string(&summary) {
        Ok(s) => s,
        Err(e) => panic!("json err: {e}"),
    };
    let receipt = match validate_and_seal_probe_json(&policy, &archive, &json) {
        Ok(r) => r,
        Err(e) => panic!("probe failed: {e}"),
    };
    assert_eq!(receipt.base_sha256, base_sha);
    assert!((receipt.direction_norm_raw - 5.0).abs() < 1e-6);
    assert!((receipt.unit_direction[0] - 0.6).abs() < 1e-6);
    assert!((receipt.unit_direction[1] - 0.8).abs() < 1e-6);
    assert_eq!(receipt.probe_id.len(), 64);
}

#[test]
fn probe_validator_rejects_frozen_tensor_mismatch_zero_signal_and_non_finite() {
    let policy = default_policy();
    let archive = large_fixture_archive();
    let base_sha = match archive.sha256_hex() {
        Ok(s) => s,
        Err(e) => panic!("sha failed: {e}"),
    };

    // Frozen tensor denied
    let frozen = UntrustedProbeSummary {
        base_sha256: base_sha.clone(),
        tensor_name: "model.embed_tokens.weight".into(),
        failure_mean: vec![1.0; 8],
        baseline_mean: vec![0.0; 8],
        sample_count_failure: 4,
        sample_count_baseline: 4,
        probe_notes: None,
    };
    assert!(matches!(
        validate_and_seal_probe(&policy, &archive, &frozen),
        Err(ProbeError::TensorNotAllowed(_))
    ));

    // Wrong base_sha256 denied
    let bad_hash = UntrustedProbeSummary {
        base_sha256: "0".repeat(64),
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        failure_mean: vec![1.0; 8],
        baseline_mean: vec![0.0; 8],
        sample_count_failure: 4,
        sample_count_baseline: 4,
        probe_notes: None,
    };
    assert!(matches!(
        validate_and_seal_probe(&policy, &archive, &bad_hash),
        Err(ProbeError::BaseDigestMismatch { .. })
    ));

    // Zero-signal identical means denied
    let zero_sig = UntrustedProbeSummary {
        base_sha256: base_sha.clone(),
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        failure_mean: vec![0.5; 8],
        baseline_mean: vec![0.5; 8],
        sample_count_failure: 4,
        sample_count_baseline: 4,
        probe_notes: None,
    };
    assert!(matches!(
        validate_and_seal_probe(&policy, &archive, &zero_sig),
        Err(ProbeError::ZeroSignalDirection { .. })
    ));

    // Non-finite Inf activation denied
    let inf_act = UntrustedProbeSummary {
        base_sha256: base_sha,
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        failure_mean: vec![f32::INFINITY, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        baseline_mean: vec![0.0; 8],
        sample_count_failure: 4,
        sample_count_baseline: 4,
        probe_notes: None,
    };
    assert!(matches!(
        validate_and_seal_probe(&policy, &archive, &inf_act),
        Err(ProbeError::NonFiniteActivation { index: 0 })
    ));
}

#[test]
fn subtract_direction_reduces_projection_along_failure_axis() {
    let policy = default_policy();
    let archive = large_fixture_archive();
    let mut dir = vec![0.0_f32; 8];
    dir[0] = 1.0;

    let op = WeightEditOp::SubtractDirection {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        direction: dir,
        alpha: 0.02,
    };
    let (cand, report) = match apply_edit_with_bounds(&policy, &archive, &op) {
        Ok(res) => res,
        Err(e) => panic!("subtract_direction failed: {e}"),
    };
    assert_eq!(report.op_name, "subtract_direction");
    assert_eq!(report.modified_elements, 8);
    assert!(report.relative_frobenius <= policy.bounds.max_relative_frobenius);
    assert!(report.max_abs_element_delta <= policy.bounds.max_abs_element_delta);

    let orig_vals = match archive.tensor("model.layers.15.mlp.down_proj.weight") {
        Ok(t) => t.to_f32_vec(),
        Err(e) => panic!("orig lookup: {e}"),
    };
    let cand_vals = match cand.tensor("model.layers.15.mlp.down_proj.weight") {
        Ok(t) => t.to_f32_vec(),
        Err(e) => panic!("cand lookup: {e}"),
    };
    // Column 0 scaled by (1 - 0.02), column 1 unchanged
    assert!((cand_vals[0] - orig_vals[0] * 0.98).abs() < 1e-6);
    assert_eq!(cand_vals[1], orig_vals[1]);
}

#[test]
fn subtract_outer_product_applies_rank1_edit() {
    let policy = default_policy();
    let archive = large_fixture_archive();
    let op = WeightEditOp::SubtractOuterProduct {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        u: vec![0.05; 8],
        v: vec![0.05; 8],
        alpha: 0.2,
    };
    let (_cand, report) = match apply_edit_with_bounds(&policy, &archive, &op) {
        Ok(res) => res,
        Err(e) => panic!("subtract_outer_product failed: {e}"),
    };
    assert_eq!(report.modified_elements, 64);
    assert!((report.max_abs_element_delta - 0.0005).abs() < 1e-5);
}

#[test]
fn scale_slice_dampens_selected_rows_in_f16_and_bf16() {
    let policy = default_policy();
    let archive = large_fixture_archive();

    let op_f16 = WeightEditOp::ScaleSlice {
        tensor_name: "model.layers.15.mlp.up_proj.weight".into(),
        row_start: 1,
        row_end: 3,
        beta: 0.98,
    };
    let (cand_f16, rep_f16) = match apply_edit_with_bounds(&policy, &archive, &op_f16) {
        Ok(res) => res,
        Err(e) => panic!("scale_slice f16 failed: {e}"),
    };
    assert_eq!(rep_f16.modified_elements, 16);
    let orig_f16 = match archive.tensor("model.layers.15.mlp.up_proj.weight") {
        Ok(t) => t.to_f32_vec(),
        Err(e) => panic!("orig lookup: {e}"),
    };
    let new_f16 = match cand_f16.tensor("model.layers.15.mlp.up_proj.weight") {
        Ok(t) => t.to_f32_vec(),
        Err(e) => panic!("cand lookup: {e}"),
    };
    // Row 0 untouched; row 1 scaled by ~0.98
    assert_eq!(new_f16[0], orig_f16[0]);
    assert!(new_f16[8] < orig_f16[8]);

    let op_bf16 = WeightEditOp::ScaleSlice {
        tensor_name: "model.layers.15.self_attn.o_proj.weight".into(),
        row_start: 0,
        row_end: 1,
        beta: 0.99,
    };
    assert!(apply_edit_with_bounds(&policy, &archive, &op_bf16).is_ok());
}

#[test]
fn sparse_patch_applies_coordinate_deltas_and_rejects_duplicates() {
    let policy = default_policy();
    let archive = large_fixture_archive();

    let op = WeightEditOp::SparsePatch {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        deltas: vec![(0, 0.01), (9, -0.02), (63, 0.005)],
    };
    let (_cand, rep) = match apply_edit_with_bounds(&policy, &archive, &op) {
        Ok(res) => res,
        Err(e) => panic!("sparse_patch failed: {e}"),
    };
    assert_eq!(rep.modified_elements, 3);
    assert!((rep.max_abs_element_delta - 0.02).abs() < 1e-6);

    let dup = WeightEditOp::SparsePatch {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        deltas: vec![(2, 0.01), (2, 0.01)],
    };
    assert!(matches!(
        apply_edit_with_bounds(&policy, &archive, &dup),
        Err(OpsError::DuplicateSparseIndex(2))
    ));
}

#[test]
fn norm_bounds_guard_rejects_nan_excess_alpha_beta_and_frobenius_overrun() {
    let policy = default_policy();
    let archive = large_fixture_archive();

    // NaN sparse delta denied
    let nan_op = WeightEditOp::SparsePatch {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        deltas: vec![(0, f32::NAN)],
    };
    assert!(matches!(
        apply_edit_with_bounds(&policy, &archive, &nan_op),
        Err(OpsError::NonFiniteValue(_))
    ));

    // alpha > policy max (0.25) denied
    let mut dir = vec![0.0_f32; 8];
    dir[0] = 1.0;
    let bad_alpha = WeightEditOp::SubtractDirection {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        direction: dir,
        alpha: 0.9,
    };
    assert!(matches!(
        apply_edit_with_bounds(&policy, &archive, &bad_alpha),
        Err(OpsError::ParamOutOfBounds { .. })
    ));

    // beta > policy max (1.15) denied
    let bad_beta = WeightEditOp::ScaleSlice {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        row_start: 0,
        row_end: 2,
        beta: 1.5,
    };
    assert!(matches!(
        apply_edit_with_bounds(&policy, &archive, &bad_beta),
        Err(OpsError::ParamOutOfBounds { .. })
    ));

    // Element delta exceeding max_abs_element_delta (0.05) denied
    let big_delta = WeightEditOp::SparsePatch {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        deltas: vec![(0, 0.25)],
    };
    assert!(matches!(
        apply_edit_with_bounds(&policy, &archive, &big_delta),
        Err(OpsError::NormBoundExceeded { metric, .. }) if metric == "max_abs_element_delta"
    ));

    // Relative Frobenius exceeding 0.02 denied (beta=1.10 on all 8 rows -> 10 % relative Frobenius!)
    let big_frob = WeightEditOp::ScaleSlice {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        row_start: 0,
        row_end: 8,
        beta: 1.10,
    };
    assert!(matches!(
        apply_edit_with_bounds(&policy, &archive, &big_frob),
        Err(OpsError::NormBoundExceeded { .. })
    ));

    // User widens policy bounds -> same beta=1.10 edit is now admitted under user's own policy!
    let mut custom = policy;
    custom.bounds.max_relative_frobenius = 0.20;
    custom.bounds.max_abs_element_delta = 0.20;
    assert!(apply_edit_with_bounds(&custom, &archive, &big_frob).is_ok());
}

#[test]
fn probe_rejects_oversized_notes_zero_samples_and_dim_mismatch() {
    let policy = default_policy();
    let archive = large_fixture_archive();
    let base_sha = match archive.sha256_hex() {
        Ok(s) => s,
        Err(e) => panic!("sha failed: {e}"),
    };

    let long_notes = UntrustedProbeSummary {
        base_sha256: base_sha.clone(),
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        failure_mean: vec![1.0; 8],
        baseline_mean: vec![0.0; 8],
        sample_count_failure: 4,
        sample_count_baseline: 4,
        probe_notes: Some("x".repeat(600)),
    };
    assert!(matches!(
        validate_and_seal_probe(&policy, &archive, &long_notes),
        Err(ProbeError::NotesTooLong)
    ));

    let zero_samples = UntrustedProbeSummary {
        base_sha256: base_sha.clone(),
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        failure_mean: vec![1.0; 8],
        baseline_mean: vec![0.0; 8],
        sample_count_failure: 0,
        sample_count_baseline: 4,
        probe_notes: None,
    };
    assert!(matches!(
        validate_and_seal_probe(&policy, &archive, &zero_samples),
        Err(ProbeError::ZeroSamples { .. })
    ));

    let bad_dim = UntrustedProbeSummary {
        base_sha256: base_sha,
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        failure_mean: vec![1.0; 3],
        baseline_mean: vec![0.0; 3],
        sample_count_failure: 2,
        sample_count_baseline: 2,
        probe_notes: None,
    };
    assert!(matches!(
        validate_and_seal_probe(&policy, &archive, &bad_dim),
        Err(ProbeError::InvalidDimensions(_))
    ));
}

#[test]
fn probe_receipt_matches_direction_verifies_exact_vector() {
    let policy = default_policy();
    let archive = large_fixture_archive();
    let base_sha = match archive.sha256_hex() {
        Ok(s) => s,
        Err(e) => panic!("sha failed: {e}"),
    };
    let summary = UntrustedProbeSummary {
        base_sha256: base_sha,
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        failure_mean: vec![0.0, 2.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        baseline_mean: vec![0.0; 8],
        sample_count_failure: 5,
        sample_count_baseline: 5,
        probe_notes: None,
    };
    let receipt = match validate_and_seal_probe(&policy, &archive, &summary) {
        Ok(r) => r,
        Err(e) => panic!("probe failed: {e}"),
    };
    assert!(receipt.matches_direction(&receipt.unit_direction));
    let mut tampered = receipt.unit_direction.clone();
    tampered[0] = 0.5;
    assert!(!receipt.matches_direction(&tampered));
}

#[test]
fn ops_reject_non_unit_direction_bad_slice_and_element_ratio_caps() {
    let mut policy = default_policy();
    let archive = large_fixture_archive();

    // Non-unit direction denied
    let bad_dir = WeightEditOp::SubtractDirection {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        direction: vec![2.0; 8],
        alpha: 0.01,
    };
    assert!(matches!(
        apply_edit_with_bounds(&policy, &archive, &bad_dir),
        Err(OpsError::ParamOutOfBounds { .. })
    ));

    // Inverted row slice denied
    let bad_slice = WeightEditOp::ScaleSlice {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        row_start: 4,
        row_end: 2,
        beta: 0.99,
    };
    assert!(matches!(
        apply_edit_with_bounds(&policy, &archive, &bad_slice),
        Err(OpsError::ParamOutOfBounds { .. })
    ));

    // Frozen tensor denied
    let frozen_op = WeightEditOp::SparsePatch {
        tensor_name: "model.embed_tokens.weight".into(),
        deltas: vec![(0, 0.001)],
    };
    assert!(matches!(
        apply_edit_with_bounds(&policy, &archive, &frozen_op),
        Err(OpsError::TensorNotAllowed(_))
    ));

    // Tight user policy max_modified_elements=2 refuses 3-element sparse patch
    policy.bounds.max_modified_elements = 2;
    let three = WeightEditOp::SparsePatch {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        deltas: vec![(0, 0.001), (1, 0.001), (2, 0.001)],
    };
    assert!(matches!(
        apply_edit_with_bounds(&policy, &archive, &three),
        Err(OpsError::NormBoundExceeded { metric, .. }) if metric == "max_modified_elements"
    ));

    // Tight user policy max_modified_ratio refuses patch exceeding ratio
    policy.bounds.max_modified_elements = 100;
    policy.bounds.max_modified_ratio = 0.00001;
    assert!(matches!(
        apply_edit_with_bounds(&policy, &archive, &three),
        Err(OpsError::NormBoundExceeded { metric, .. }) if metric == "max_modified_ratio"
    ));
}

#[test]
fn ops_outer_product_shape_mismatch_and_non_finite_rejected() {
    let policy = default_policy();
    let archive = large_fixture_archive();

    let bad_shape = WeightEditOp::SubtractOuterProduct {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        u: vec![0.01; 4],
        v: vec![0.01; 8],
        alpha: 0.1,
    };
    assert!(matches!(
        apply_edit_with_bounds(&policy, &archive, &bad_shape),
        Err(OpsError::InvalidShape { .. })
    ));

    let bad_inf = WeightEditOp::SubtractOuterProduct {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        u: vec![f32::INFINITY; 8],
        v: vec![0.01; 8],
        alpha: 0.1,
    };
    assert!(matches!(
        apply_edit_with_bounds(&policy, &archive, &bad_inf),
        Err(OpsError::NonFiniteValue(_))
    ));
}

#[test]
fn ops_subtract_direction_f16_and_bf16_roundtrip_with_rollback_journal() {
    let policy = default_policy();
    let archive = large_fixture_archive();
    let mut dir = vec![0.0_f32; 8];
    dir[3] = 1.0;

    for tensor_name in [
        "model.layers.15.mlp.up_proj.weight",
        "model.layers.15.self_attn.o_proj.weight",
    ] {
        let op = WeightEditOp::SubtractDirection {
            tensor_name: tensor_name.into(),
            direction: dir.clone(),
            alpha: 0.01,
        };
        let (mut cand, rep) = match apply_edit_with_bounds(&policy, &archive, &op) {
            Ok(r) => r,
            Err(e) => panic!("op on {tensor_name} failed: {e}"),
        };
        assert!(rep.modified_elements <= 8);
        let j = match aep_weight_reprogram_mini::RollbackJournal::diff(
            &archive,
            &cand,
            policy.journal.dense_snapshot_ratio_threshold,
        ) {
            Ok(j) => j,
            Err(e) => panic!("journal diff failed: {e}"),
        };
        assert!(j.rollback(&mut cand).is_ok());
        assert_eq!(cand, archive);
    }
}

#[test]
fn ops_combined_edit_and_journal_roundtrip_proves_zero_drift() {
    let policy = default_policy();
    let archive = large_fixture_archive();
    let op = WeightEditOp::SparsePatch {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        deltas: vec![(0, 0.005), (7, -0.005)],
    };
    let (mut cand, rep, journal) =
        match aep_weight_reprogram_mini::ops::apply_edit_with_bounds_and_journal(
            &policy, &archive, &op,
        ) {
            Ok(v) => v,
            Err(e) => panic!("combined apply failed: {e}"),
        };
    assert_eq!(rep.modified_elements, 2);
    assert_eq!(journal.total_modified_elements(), 2);
    assert!(journal.rollback(&mut cand).is_ok());
    assert_eq!(cand, archive);
}

#[test]
fn wsp002_negative_control_probe() {
    let fault = std::env::var("AEP29_WSP002_FAULT").ok().as_deref() == Some("1");
    let policy = default_policy();
    let archive = large_fixture_archive();
    let bad_op = WeightEditOp::SparsePatch {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        deltas: vec![(0, f32::NAN)],
    };
    let res = apply_edit_with_bounds(&policy, &archive, &bad_op);
    if fault {
        assert!(
            res.is_ok(),
            "FAULT INJECTION: expected NaN rejection to fail"
        );
    } else {
        assert!(res.is_err(), "NaN delta must DENY on miss");
    }
}
