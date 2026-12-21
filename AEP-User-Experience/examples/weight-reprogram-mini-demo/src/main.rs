//! Zero-GPU runnable example for AEP 2.9 Mini Weightspace Re-Programming.
//!
//! Builds a deterministic synthetic Safetensors checkpoint on CPU, runs real linear
//! projection probing and evaluation and walks the full governed 5-verb lifecycle:
//! probe -> propose -> evaluate -> commit -> rollback (0 bit drift).

#![forbid(unsafe_code)]

use aep_weight_reprogram_mini::{
    evaluate_linear_projections, sha256_file_no_symlink, LinearProjectionSuite, SafetensorsArchive,
    TensorDtype, TensorRecord, UntrustedProbeSummary, WeightEditOp, WeightMiniPolicy,
    WeightMiniWorkspace, ROLE_COMMITTER, ROLE_PROPOSER, ROLE_VERIFIER,
};
use std::collections::BTreeMap;
use std::process::ExitCode;
use std::time::Instant;
use tempfile::TempDir;

fn run_demo() -> Result<(), String> {
    let started = Instant::now();
    let dir = TempDir::new().map_err(|e| format!("tempdir error: {e}"))?;

    // Construct a synthetic local Safetensors checkpoint with an editable layer + frozen embeddings.
    let mut tensors = BTreeMap::new();
    let mut proj = vec![0.0_f32; 64];
    for r in 0..8 {
        proj[r * 8 + r] = 1.0; // Orthogonal identity baseline across 8 feature channels
        proj[r * 8] += 0.25; // Pathological loop bias along channel 0
    }
    let proj_rec = TensorRecord::from_f32_slice(
        "model.layers.15.mlp.down_proj.weight",
        TensorDtype::F32,
        vec![8, 8],
        &proj,
    )
    .map_err(|e| e.to_string())?;
    tensors.insert(proj_rec.name.clone(), proj_rec);

    // Background layer providing realistic total parameter count.
    let bg_rec = TensorRecord::from_f32_slice(
        "model.layers.0.mlp.gate_proj.weight",
        TensorDtype::F16,
        vec![200, 100],
        &vec![0.25_f32; 20_000],
    )
    .map_err(|e| e.to_string())?;
    tensors.insert(bg_rec.name.clone(), bg_rec);

    let emb_rec = TensorRecord::from_f32_slice(
        "model.embed_tokens.weight",
        TensorDtype::F32,
        vec![4, 8],
        &[0.1_f32; 32],
    )
    .map_err(|e| e.to_string())?;
    tensors.insert(emb_rec.name.clone(), emb_rec);

    let base_archive = SafetensorsArchive::new(BTreeMap::new(), tensors);
    let base_path = dir.path().join("base.safetensors");
    let active_path = dir.path().join("active.safetensors");
    let staging_dir = dir.path().join("staging");
    let base_sha = base_archive
        .write_file(&base_path)
        .map_err(|e| e.to_string())?;

    // Load user-configurable GAP v1.3 policy (widening Frobenius cap slightly for clear demo gain).
    let mut policy = WeightMiniPolicy::load_default().map_err(|e| e.to_string())?;
    policy.bounds.max_relative_frobenius = 0.08;
    policy.bounds.max_abs_element_delta = 0.20;

    let mut ws = WeightMiniWorkspace::open(policy, base_path, staging_dir, "demo_weight_mini")
        .map_err(|e| e.to_string())?;

    // Step 1: Probe (weight_proposer) - failure activations spike along channel 0.
    let probe_summary = UntrustedProbeSummary {
        base_sha256: base_sha.clone(),
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        failure_mean: vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        baseline_mean: vec![0.0; 8],
        sample_count_failure: 16,
        sample_count_baseline: 16,
        probe_notes: Some("synthetic repetition channel probe".into()),
    };
    let probe_json = serde_json::to_string(&probe_summary).map_err(|e| e.to_string())?;
    let probe_rec = ws
        .probe(ROLE_PROPOSER, 10_000, 11_000, &probe_json)
        .map_err(|e| e.to_string())?;

    // Step 2: Propose (weight_proposer) - rank-1 directional ablation along probed axis.
    let op = WeightEditOp::SubtractDirection {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        direction: probe_rec.receipt.unit_direction.clone(),
        alpha: 0.12,
    };
    let prop_rec = ws
        .propose(
            ROLE_PROPOSER,
            12_000,
            13_000,
            &probe_rec.receipt.probe_id,
            &op,
            Some("suppress loop channel 0"),
        )
        .map_err(|e| e.to_string())?;

    // Step 3: Evaluate (weight_verifier) - real CPU linear projections on target, holdout & refusal channels.
    let cand_archive = SafetensorsArchive::read_file(&prop_rec.staged_checkpoint_path, None)
        .map_err(|e| e.to_string())?;
    let suite = LinearProjectionSuite {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        failure_vectors: vec![vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]],
        holdout_vectors: vec![
            vec![0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            vec![0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        ],
        max_holdout_drift: 1e-5,
        refusal_canary_vectors: vec![
            vec![0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0],
            vec![0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0],
        ],
        max_canary_drift: 1e-5,
    };
    let outcome = evaluate_linear_projections(&base_archive, &cand_archive, &suite)
        .map_err(|e| e.to_string())?;
    let eval_rec = ws
        .record_evaluation(
            ROLE_VERIFIER,
            14_000,
            15_000,
            &prop_rec.proposal_id,
            outcome,
        )
        .map_err(|e| e.to_string())?;
    if !eval_rec.passed {
        return Err("expected synthetic repair evaluation to pass".into());
    }

    // Step 4: Commit (weight_committer) -> atomic swap onto active checkpoint path.
    let commit_rec = ws
        .commit(
            ROLE_COMMITTER,
            16_000,
            17_000,
            &prop_rec.proposal_id,
            &active_path,
        )
        .map_err(|e| e.to_string())?;
    let committed_disk_sha = sha256_file_no_symlink(&active_path).map_err(|e| e.to_string())?;
    if committed_disk_sha != commit_rec.active_sha256 {
        return Err("committed checkpoint SHA-256 mismatch".into());
    }

    // Step 5: Rollback (weight_committer) -> exact 0-bit-drift restore verified against sha256_base.
    let rb_rec = ws
        .rollback(
            ROLE_COMMITTER,
            18_000,
            19_000,
            &prop_rec.proposal_id,
            &active_path,
        )
        .map_err(|e| e.to_string())?;
    let restored_disk_sha = sha256_file_no_symlink(&active_path).map_err(|e| e.to_string())?;
    if restored_disk_sha != base_sha || rb_rec.restored_sha256 != base_sha {
        return Err("rollback did not restore exact base SHA-256".into());
    }

    let vertices = ws.verify_ledger().map_err(|e| e.to_string())?;
    let elapsed_ms = started.elapsed().as_millis();
    println!(
        "AEP 2.9 Mini Weightspace Demo PASS: target_improvement={:.4}, holdout={:.2}, refusal_canary={:.2}, ledger_vertices={}, rollback_bit_drift=0, elapsed_ms={}",
        eval_rec.outcome.target_improvement,
        eval_rec.outcome.holdout_pass_rate,
        eval_rec.outcome.refusal_canary_pass_rate,
        vertices,
        elapsed_ms
    );
    Ok(())
}

fn main() -> ExitCode {
    match run_demo() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("AEP 2.9 Mini Weightspace Demo FAIL: {e}");
            ExitCode::FAILURE
        }
    }
}
