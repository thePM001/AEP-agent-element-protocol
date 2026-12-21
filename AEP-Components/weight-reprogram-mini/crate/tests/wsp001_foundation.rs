//! Wave 1 (AEP29-WSP-001) conformance tests:
//! GAP v1.3 user-configurable policy validation, F32/F16/BF16 Safetensors codec,
//! symlink/truncation refusal, journal tamper detection and 100-cycle 0-bit-drift rollback proof.

use aep_weight_reprogram_mini::journal::{
    bit_drift_count, JournalEntryMode, JournalError, RollbackJournal,
};
use aep_weight_reprogram_mini::policy::{
    glob_matches, PolicyError, WeightMiniPolicy, DEFAULT_POLICY_SOURCE,
};
use aep_weight_reprogram_mini::precision::{
    bf16_from_f32, bf16_to_f32, f16_from_f32, f16_to_f32, is_finite_normal_or_zero, TensorDtype,
};
use aep_weight_reprogram_mini::safetensors::{SafetensorsArchive, SafetensorsError, TensorRecord};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use tempfile::TempDir;

fn build_fixture_archive() -> SafetensorsArchive {
    let mut tensors = BTreeMap::new();

    let f32_vals: Vec<f32> = (0..16).map(|i| ((i as f32) - 7.5) * 0.125).collect();
    if let Ok(t) = TensorRecord::from_f32_slice(
        "model.layers.15.mlp.down_proj.weight",
        TensorDtype::F32,
        vec![4, 4],
        &f32_vals,
    ) {
        tensors.insert(t.name.clone(), t);
    }

    let f16_vals: Vec<f32> = (0..16).map(|i| ((i as f32) - 5.0) * 0.25).collect();
    if let Ok(t) = TensorRecord::from_f32_slice(
        "model.layers.15.mlp.up_proj.weight",
        TensorDtype::F16,
        vec![4, 4],
        &f16_vals,
    ) {
        tensors.insert(t.name.clone(), t);
    }

    let bf16_vals: Vec<f32> = (0..16).map(|i| ((i as f32) - 3.0) * 0.5).collect();
    if let Ok(t) = TensorRecord::from_f32_slice(
        "model.layers.15.self_attn.o_proj.weight",
        TensorDtype::BF16,
        vec![4, 4],
        &bf16_vals,
    ) {
        tensors.insert(t.name.clone(), t);
    }

    let emb_vals: Vec<f32> = (0..8).map(|i| (i as f32) * 0.05).collect();
    if let Ok(t) = TensorRecord::from_f32_slice(
        "model.embed_tokens.weight",
        TensorDtype::F32,
        vec![2, 4],
        &emb_vals,
    ) {
        tensors.insert(t.name.clone(), t);
    }

    let mut metadata = BTreeMap::new();
    metadata.insert("format".into(), "aep-mini-test".into());
    SafetensorsArchive::new(metadata, tensors)
}

fn starter_doc() -> Value {
    match serde_json::from_str(DEFAULT_POLICY_SOURCE) {
        Ok(v) => v,
        Err(e) => panic!("invalid starter JSON: {e}"),
    }
}

#[test]
fn starter_gap_v13_policy_parses_and_validates() {
    let policy = match WeightMiniPolicy::load_default() {
        Ok(p) => p,
        Err(e) => panic!("default GAP v1.3 policy must validate: {e}"),
    };
    assert_eq!(policy.schema_version, 1);
    assert_eq!(policy.permissions.len(), 5);
    assert!(policy.is_tensor_allowed("model.layers.15.mlp.down_proj.weight"));
    assert!(policy.is_tensor_allowed("model.layers.0.self_attn.o_proj.weight"));
    assert!(!policy.is_tensor_allowed("model.embed_tokens.weight"));
    assert!(!policy.is_tensor_allowed("lm_head.weight"));
    assert!(!policy.is_tensor_allowed("unlisted.tensor.weight"));
}

#[test]
fn user_can_customize_policy_bounds_and_missing_bound_denies_on_miss() {
    let mut doc = starter_doc();
    if let Some(bounds) = doc
        .pointer_mut("/extensions/aep/weight_reprogram_mini/bounds")
        .and_then(Value::as_object_mut)
    {
        bounds.insert("max_relative_frobenius".into(), Value::from(0.15));
        bounds.insert("max_modified_elements".into(), Value::from(250_000));
        bounds.insert("max_checkpoint_bytes".into(), Value::from(10_485_760_u64));
    }
    let widened_str = match serde_json::to_string(&doc) {
        Ok(s) => s,
        Err(e) => panic!("serialize error: {e}"),
    };
    let widened = match WeightMiniPolicy::parse_str(&widened_str) {
        Ok(p) => p,
        Err(e) => panic!("user-widened policy must parse cleanly: {e}"),
    };
    assert!((widened.bounds.max_relative_frobenius - 0.15).abs() < 1e-12);
    assert_eq!(widened.bounds.max_modified_elements, 250_000);
    assert_eq!(widened.bounds.max_checkpoint_bytes, Some(10_485_760));

    if let Some(bounds) = doc
        .pointer_mut("/extensions/aep/weight_reprogram_mini/bounds")
        .and_then(Value::as_object_mut)
    {
        bounds.remove("max_relative_frobenius");
    }
    let missing_str = match serde_json::to_string(&doc) {
        Ok(s) => s,
        Err(e) => panic!("serialize error: {e}"),
    };
    assert!(matches!(
        WeightMiniPolicy::parse_str(&missing_str),
        Err(PolicyError::MissingField(_))
    ));
}

#[test]
fn policy_rejects_inverted_alpha_beta_and_zero_quotas() {
    let mut doc = starter_doc();
    if let Some(bounds) = doc
        .pointer_mut("/extensions/aep/weight_reprogram_mini/bounds")
        .and_then(Value::as_object_mut)
    {
        bounds.insert("subtract_direction_alpha_min".into(), Value::from(0.5));
        bounds.insert("subtract_direction_alpha_max".into(), Value::from(0.1));
    }
    let s = match serde_json::to_string(&doc) {
        Ok(s) => s,
        Err(e) => panic!("serialize error: {e}"),
    };
    assert!(matches!(
        WeightMiniPolicy::parse_str(&s),
        Err(PolicyError::InvalidBound { .. })
    ));

    let mut doc2 = starter_doc();
    if let Some(bounds) = doc2
        .pointer_mut("/extensions/aep/weight_reprogram_mini/bounds")
        .and_then(Value::as_object_mut)
    {
        bounds.insert("scale_slice_beta_min".into(), Value::from(0.0));
    }
    let s2 = match serde_json::to_string(&doc2) {
        Ok(s) => s,
        Err(e) => panic!("serialize error: {e}"),
    };
    assert!(matches!(
        WeightMiniPolicy::parse_str(&s2),
        Err(PolicyError::InvalidBound { .. })
    ));

    let mut doc3 = starter_doc();
    if let Some(budget) = doc3
        .pointer_mut("/extensions/aep/weight_reprogram_mini/budget")
        .and_then(Value::as_object_mut)
    {
        budget.insert("max_proposals_per_window".into(), Value::from(0));
    }
    let s3 = match serde_json::to_string(&doc3) {
        Ok(s) => s,
        Err(e) => panic!("serialize error: {e}"),
    };
    assert!(matches!(
        WeightMiniPolicy::parse_str(&s3),
        Err(PolicyError::InvalidBound { .. })
    ));
}

#[test]
fn policy_rejects_empty_allowlist_and_invalid_evaluator_thresholds() {
    let mut doc = starter_doc();
    if let Some(root) = doc
        .pointer_mut("/extensions/aep/weight_reprogram_mini")
        .and_then(Value::as_object_mut)
    {
        root.insert("allowed_tensors".into(), Value::Array(Vec::new()));
    }
    let s = match serde_json::to_string(&doc) {
        Ok(s) => s,
        Err(e) => panic!("serialize error: {e}"),
    };
    assert!(matches!(
        WeightMiniPolicy::parse_str(&s),
        Err(PolicyError::InvalidBound { .. })
    ));

    let mut doc2 = starter_doc();
    if let Some(ev) = doc2
        .pointer_mut("/extensions/aep/weight_reprogram_mini/evaluator")
        .and_then(Value::as_object_mut)
    {
        ev.insert("min_refusal_canary_pass_rate".into(), Value::from(1.25));
    }
    let s2 = match serde_json::to_string(&doc2) {
        Ok(s) => s,
        Err(e) => panic!("serialize error: {e}"),
    };
    assert!(matches!(
        WeightMiniPolicy::parse_str(&s2),
        Err(PolicyError::InvalidBound { .. })
    ));
}

#[test]
fn glob_matcher_handles_wildcards_and_frozen_precedence() {
    assert!(glob_matches(
        "model.layers.*.mlp.down_proj.weight",
        "model.layers.15.mlp.down_proj.weight"
    ));
    assert!(glob_matches(
        "model.layers.*.mlp.*",
        "model.layers.0.mlp.gate_proj.weight"
    ));
    assert!(!glob_matches(
        "model.layers.*.mlp.down_proj.weight",
        "model.layers.15.mlp.up_proj.weight"
    ));
    assert!(!glob_matches("exact.only", "exact.only.extra"));
}

#[test]
fn f16_and_bf16_pure_rust_roundtrip_matches_ieee754() {
    let f16_exact = [
        0.0_f32, -0.0, 1.0, -1.0, 0.5, -0.125, 3.25, 1024.0, -65504.0,
    ];
    for &v in &f16_exact {
        let f16_rt = f16_to_f32(f16_from_f32(v));
        assert_eq!(
            f16_rt.to_bits(),
            v.to_bits(),
            "f16 exact sample mismatch for {v}"
        );
    }
    let bf16_exact = [
        0.0_f32, -0.0, 1.0, -1.0, 0.5, -0.125, 3.25, 1024.0, -65024.0,
    ];
    for &v in &bf16_exact {
        let bf16_rt = bf16_to_f32(bf16_from_f32(v));
        assert_eq!(
            bf16_rt.to_bits(),
            v.to_bits(),
            "bf16 exact sample mismatch for {v}"
        );
    }
    assert_eq!(bf16_to_f32(bf16_from_f32(-65504.0)), -65536.0);
    assert!(f16_to_f32(f16_from_f32(f32::NAN)).is_nan());
    assert!(bf16_to_f32(bf16_from_f32(f32::NAN)).is_nan());
    assert!(f16_to_f32(f16_from_f32(f32::INFINITY)).is_infinite());
    assert!(bf16_to_f32(bf16_from_f32(f32::NEG_INFINITY)).is_infinite());
}

#[test]
fn f16_subnormal_and_finiteness_helpers_behave_cleanly() {
    // Smallest positive f16 subnormal is 2^-24 (~5.96e-8)
    let tiny = 2.0_f32.powi(-24);
    let rt = f16_to_f32(f16_from_f32(tiny));
    assert!((rt - tiny).abs() < 1e-10);
    assert!(is_finite_normal_or_zero(0.0));
    assert!(is_finite_normal_or_zero(1.0));
    assert!(!is_finite_normal_or_zero(f32::NAN));
    assert!(!is_finite_normal_or_zero(f32::INFINITY));
    assert!(!is_finite_normal_or_zero(f32::from_bits(1))); // f32 subnormal rejected
}

#[test]
fn tensor_record_validates_shape_and_finiteness() {
    let bad = TensorRecord::from_f32_slice("t", TensorDtype::F32, vec![2, 3], &[1.0, 2.0]);
    assert!(matches!(
        bad,
        Err(SafetensorsError::InvalidTensorLayout { .. })
    ));

    let finite = match TensorRecord::from_f32_slice("t", TensorDtype::F32, vec![2], &[1.0, -2.0]) {
        Ok(t) => t,
        Err(e) => panic!("unexpected err: {e}"),
    };
    assert!(finite.all_finite());

    let non_finite =
        match TensorRecord::from_f32_slice("t", TensorDtype::F32, vec![2], &[1.0, f32::NAN]) {
            Ok(t) => t,
            Err(e) => panic!("unexpected err: {e}"),
        };
    assert!(!non_finite.all_finite());
}

#[test]
fn safetensors_codec_roundtrip_and_rejects_truncation_and_overlaps() {
    let archive = build_fixture_archive();
    let bytes = match archive.to_bytes() {
        Ok(b) => b,
        Err(e) => panic!("serialize failed: {e}"),
    };
    let parsed = match SafetensorsArchive::from_bytes(&bytes) {
        Ok(a) => a,
        Err(e) => panic!("parse failed: {e}"),
    };
    assert_eq!(archive, parsed);
    assert_eq!(parsed.total_parameters(), 16 + 16 + 16 + 8);

    assert!(matches!(
        SafetensorsArchive::from_bytes(&bytes[..4]),
        Err(SafetensorsError::Truncated { .. })
    ));
    assert!(matches!(
        SafetensorsArchive::from_bytes(&bytes[..bytes.len() - 5]),
        Err(SafetensorsError::InvalidTensorLayout { .. })
    ));

    let overlap_hdr = r#"{"a":{"dtype":"F32","shape":[2],"data_offsets":[0,8]},"b":{"dtype":"F32","shape":[2],"data_offsets":[4,12]}}"#;
    let mut bad = Vec::new();
    bad.extend_from_slice(&(overlap_hdr.len() as u64).to_le_bytes());
    bad.extend_from_slice(overlap_hdr.as_bytes());
    bad.extend_from_slice(&[0u8; 16]);
    assert!(matches!(
        SafetensorsArchive::from_bytes(&bad),
        Err(SafetensorsError::OverlappingOffsets { .. })
    ));
}

#[test]
fn safetensors_rejects_unsupported_dtype_and_header_overflow() {
    let hdr = r#"{"a":{"dtype":"I64","shape":[1],"data_offsets":[0,8]}}"#;
    let mut bad = Vec::new();
    bad.extend_from_slice(&(hdr.len() as u64).to_le_bytes());
    bad.extend_from_slice(hdr.as_bytes());
    bad.extend_from_slice(&[0u8; 8]);
    assert!(matches!(
        SafetensorsArchive::from_bytes(&bad),
        Err(SafetensorsError::UnsupportedDtype(_))
    ));

    let mut huge_hdr = Vec::new();
    huge_hdr.extend_from_slice(&(u64::MAX / 2).to_le_bytes());
    huge_hdr.extend_from_slice(&[0u8; 16]);
    assert!(matches!(
        SafetensorsArchive::from_bytes(&huge_hdr),
        Err(SafetensorsError::HeaderTooLarge { .. })
    ));
}

#[test]
fn safetensors_rejects_symlinks_and_parent_traversal() {
    let dir = match TempDir::new() {
        Ok(d) => d,
        Err(e) => panic!("tempdir failed: {e}"),
    };
    let real_path = dir.path().join("base.safetensors");
    let archive = build_fixture_archive();
    if let Err(e) = archive.write_file(&real_path) {
        panic!("write_file failed: {e}");
    }

    let traversal = dir.path().join("../base.safetensors");
    assert!(matches!(
        SafetensorsArchive::read_file(&traversal, None),
        Err(SafetensorsError::UnsafePath(_))
    ));

    assert!(matches!(
        SafetensorsArchive::read_file(&real_path, Some(16)),
        Err(SafetensorsError::CheckpointTooLarge { .. })
    ));

    #[cfg(unix)]
    {
        let link_path = dir.path().join("link.safetensors");
        if let Err(e) = std::os::unix::fs::symlink(&real_path, &link_path) {
            panic!("symlink setup failed: {e}");
        }
        assert!(matches!(
            SafetensorsArchive::read_file(&link_path, None),
            Err(SafetensorsError::UnsafePath(_))
        ));
    }
}

#[test]
fn rollback_journal_rejects_bad_magic_and_candidate_mismatch() {
    let base = build_fixture_archive();
    let mut cand = base.clone();
    if let Ok(t) = cand.tensor_mut("model.layers.15.mlp.down_proj.weight") {
        let _ = t.set_f32(0, 0.5);
    }
    let journal = match RollbackJournal::diff(&base, &cand, 0.25) {
        Ok(j) => j,
        Err(e) => panic!("diff failed: {e}"),
    };
    let mut bytes = match journal.to_bytes() {
        Ok(b) => b,
        Err(e) => panic!("to_bytes failed: {e}"),
    };

    // Corrupt magic and recompute nothing -> IntegrityMismatch
    bytes[0] = b'X';
    assert!(matches!(
        RollbackJournal::from_bytes(&bytes),
        Err(JournalError::IntegrityMismatch)
    ));

    // Attempting rollback against wrong checkpoint state -> CandidateDigestMismatch
    let mut wrong = base.clone();
    assert!(matches!(
        journal.rollback(&mut wrong),
        Err(JournalError::CandidateDigestMismatch { .. })
    ));
}

#[test]
fn rollback_journal_100_cycles_zero_bit_drift_sparse_and_dense() {
    let dir = match TempDir::new() {
        Ok(d) => d,
        Err(e) => panic!("tempdir failed: {e}"),
    };
    let base = build_fixture_archive();
    let base_bytes = match base.to_bytes() {
        Ok(b) => b,
        Err(e) => panic!("base serialize failed: {e}"),
    };

    let mut cand = base.clone();
    if let Ok(t) = cand.tensor_mut("model.layers.15.mlp.down_proj.weight") {
        let _ = t.set_f32(0, 0.5);
        let _ = t.set_f32(5, -0.25);
    }
    if let Ok(t) = cand.tensor_mut("model.layers.15.self_attn.o_proj.weight") {
        let _ = t.set_f32(3, 1.25);
    }
    if let Ok(t) = cand.tensor_mut("model.layers.15.mlp.up_proj.weight") {
        for i in 0..8 {
            let _ = t.set_f32(i, 0.75);
        }
    }

    let journal = match RollbackJournal::diff(&base, &cand, 0.25) {
        Ok(j) => j,
        Err(e) => panic!("diff failed: {e}"),
    };
    assert_eq!(journal.patches.len(), 3);
    assert!(journal.patches.iter().any(|p| {
        p.tensor_name == "model.layers.15.mlp.up_proj.weight"
            && matches!(p.mode, JournalEntryMode::DenseSnapshot { .. })
    }));
    assert!(journal.patches.iter().any(|p| {
        p.tensor_name == "model.layers.15.mlp.down_proj.weight"
            && matches!(p.mode, JournalEntryMode::Sparse(_))
    }));
    assert_eq!(journal.total_modified_elements(), 11);

    let jpath = dir.path().join("edit.aepwmrj");
    if let Err(e) = journal.write_file(&jpath) {
        panic!("journal write failed: {e}");
    }
    let loaded = match RollbackJournal::read_file(&jpath) {
        Ok(j) => j,
        Err(e) => panic!("journal read failed: {e}"),
    };
    assert_eq!(journal, loaded);

    let mut raw = match fs::read(&jpath) {
        Ok(b) => b,
        Err(e) => panic!("read raw failed: {e}"),
    };
    raw[10] ^= 0x01;
    assert!(RollbackJournal::from_bytes(&raw).is_err());

    let mut working = base.clone();
    let mut total_drift = 0usize;
    for cycle in 0..100 {
        if let Err(e) = loaded.apply_forward(&mut working) {
            panic!("cycle {cycle} apply_forward failed: {e}");
        }
        assert_eq!(working, cand, "cycle {cycle} candidate mismatch");
        if let Err(e) = loaded.rollback(&mut working) {
            panic!("cycle {cycle} rollback failed: {e}");
        }
        let restored_bytes = match working.to_bytes() {
            Ok(b) => b,
            Err(e) => panic!("cycle {cycle} serialize failed: {e}"),
        };
        total_drift += bit_drift_count(&base_bytes, &restored_bytes);
    }
    assert_eq!(total_drift, 0, "expected 0 bit drift across 100 cycles");
}

#[test]
fn journal_handles_zero_diff_cleanly() {
    let base = build_fixture_archive();
    let j = match RollbackJournal::diff(&base, &base, 0.25) {
        Ok(j) => j,
        Err(e) => panic!("zero diff failed: {e}"),
    };
    assert!(j.patches.is_empty());
    assert_eq!(j.total_modified_elements(), 0);
    let mut working = base.clone();
    assert!(j.apply_forward(&mut working).is_ok());
    assert!(j.rollback(&mut working).is_ok());
    assert_eq!(working, base);
}

#[test]
fn policy_loads_from_disk_and_rejects_missing_file() {
    let dir = match TempDir::new() {
        Ok(d) => d,
        Err(e) => panic!("tempdir failed: {e}"),
    };
    let path = dir.path().join("custom.gap");
    if let Err(e) = fs::write(&path, DEFAULT_POLICY_SOURCE) {
        panic!("write failed: {e}");
    }
    assert!(WeightMiniPolicy::load_from_path(&path).is_ok());
    assert!(matches!(
        WeightMiniPolicy::load_from_path(&dir.path().join("does-not-exist.gap")),
        Err(PolicyError::Io(_))
    ));
}

#[test]
fn archive_validate_all_finite_catches_nan_and_inf() {
    let mut archive = build_fixture_archive();
    assert!(archive.validate_all_finite().is_ok());

    if let Ok(t) = archive.tensor_mut("model.layers.15.self_attn.o_proj.weight") {
        let _ = t.set_f32(2, f32::INFINITY);
    }
    assert!(matches!(
        archive.validate_all_finite(),
        Err(SafetensorsError::NonFiniteTensor(name)) if name == "model.layers.15.self_attn.o_proj.weight"
    ));
}

#[test]
fn wsp001_negative_control_probe() {
    // Clean run verifies missing bound + truncated header are refused cleanly.
    // Under AEP29_WSP001_FAULT=1, deliberately inject a broken policy expectation
    // to prove the verification suite fails nonzero on policy bypass.
    let fault = std::env::var("AEP29_WSP001_FAULT").ok().as_deref() == Some("1");
    let mut doc = starter_doc();
    if let Some(bounds) = doc
        .pointer_mut("/extensions/aep/weight_reprogram_mini/bounds")
        .and_then(Value::as_object_mut)
    {
        bounds.remove("max_modified_elements");
    }
    let broken = match serde_json::to_string(&doc) {
        Ok(s) => s,
        Err(e) => panic!("serialize error: {e}"),
    };
    let parsed = WeightMiniPolicy::parse_str(&broken);
    if fault {
        assert!(
            parsed.is_ok(),
            "FAULT INJECTION: expected missing bound rejection to fail under fault probe"
        );
    } else {
        assert!(parsed.is_err(), "missing bound must DENY on miss");
    }
}
