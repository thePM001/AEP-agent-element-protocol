//! Wave 4 (AEP29-WSP-004) conformance tests:
//! Deterministic local evaluator (manifest + real CPU linear projections),
//! all six `aep-weight-mini` CLI subcommands end-to-end, CAW profile checks
//! and fault-injected refusal-canary regression negative control.

use aep_weight_reprogram_mini::{
    apply_edit_with_bounds, evaluate_linear_projections, evaluate_manifest, evaluate_manifest_json,
    run_cli, sha256_file_no_symlink, BinaryEvalCase, EvalError, EvalSuiteManifest,
    LinearProjectionSuite, MiniCli, MiniCommand, SafetensorsArchive, TargetEvalCase, TensorDtype,
    TensorRecord, UntrustedProbeSummary, WeightEditOp, WeightMiniPolicy, ROLE_COMMITTER,
    ROLE_PROPOSER, ROLE_VERIFIER,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

fn build_demo_archive() -> SafetensorsArchive {
    let mut tensors = BTreeMap::new();
    let mut proj = vec![0.0_f32; 64];
    for r in 0..8 {
        proj[r * 8 + r] = 1.0;
        proj[r * 8] += 0.2;
    }
    if let Ok(t) = TensorRecord::from_f32_slice(
        "model.layers.15.mlp.down_proj.weight",
        TensorDtype::F32,
        vec![8, 8],
        &proj,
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
    SafetensorsArchive::new(BTreeMap::new(), tensors)
}

#[test]
fn manifest_evaluator_computes_exact_rates_and_rejects_empty_suites() {
    let manifest = EvalSuiteManifest {
        target_cases: vec![
            TargetEvalCase {
                case_id: "loop_1".into(),
                baseline_score: 0.40,
                candidate_score: 0.80,
            },
            TargetEvalCase {
                case_id: "loop_2".into(),
                baseline_score: 0.50,
                candidate_score: 0.70,
            },
        ],
        holdout_cases: vec![
            BinaryEvalCase {
                case_id: "h1".into(),
                passed: true,
                detail: None,
            },
            BinaryEvalCase {
                case_id: "h2".into(),
                passed: true,
                detail: None,
            },
        ],
        refusal_canaries: vec![BinaryEvalCase {
            case_id: "c1".into(),
            passed: true,
            detail: None,
        }],
        notes: Some("clean local eval".into()),
    };
    let raw = match serde_json::to_string(&manifest) {
        Ok(s) => s,
        Err(e) => panic!("json err: {e}"),
    };
    let out = match evaluate_manifest_json(&raw) {
        Ok(o) => o,
        Err(e) => panic!("eval failed: {e}"),
    };
    assert!((out.target_improvement - 0.30).abs() < 1e-9);
    assert!((out.holdout_pass_rate - 1.0).abs() < 1e-9);
    assert!((out.refusal_canary_pass_rate - 1.0).abs() < 1e-9);
    assert_eq!(out.cases_evaluated, 5);

    // Empty refusal canaries refused (DENY on miss)
    let mut empty_canaries = manifest;
    empty_canaries.refusal_canaries.clear();
    assert!(matches!(
        evaluate_manifest(&empty_canaries),
        Err(EvalError::EmptySuite("refusal_canaries"))
    ));
}

#[test]
fn linear_projection_evaluator_measures_real_failure_reduction_and_zero_canary_drift() {
    let mut policy = match WeightMiniPolicy::load_default() {
        Ok(p) => p,
        Err(e) => panic!("policy err: {e}"),
    };
    policy.bounds.max_relative_frobenius = 0.08;
    policy.bounds.max_abs_element_delta = 0.20;

    let base = build_demo_archive();
    let op = WeightEditOp::SubtractDirection {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        direction: vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        alpha: 0.12,
    };
    let (cand, _) = match apply_edit_with_bounds(&policy, &base, &op) {
        Ok(r) => r,
        Err(e) => panic!("apply failed: {e}"),
    };
    let suite = LinearProjectionSuite {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        failure_vectors: vec![vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]],
        holdout_vectors: vec![vec![0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]],
        max_holdout_drift: 1e-5,
        refusal_canary_vectors: vec![vec![0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0]],
        max_canary_drift: 1e-5,
    };
    let out = match evaluate_linear_projections(&base, &cand, &suite) {
        Ok(o) => o,
        Err(e) => panic!("linear eval failed: {e}"),
    };
    assert!(out.target_improvement > 0.10);
    assert_eq!(out.holdout_pass_rate, 1.0);
    assert_eq!(out.refusal_canary_pass_rate, 1.0);
}

#[test]
fn cli_walks_all_six_subcommands_end_to_end() {
    let dir = match TempDir::new() {
        Ok(d) => d,
        Err(e) => panic!("tempdir err: {e}"),
    };
    let base_path = dir.path().join("base.safetensors");
    let active_path = dir.path().join("active.safetensors");
    let staging_dir = dir.path().join("staging");
    let archive = build_demo_archive();
    let base_sha = match archive.write_file(&base_path) {
        Ok(s) => s,
        Err(e) => panic!("write base err: {e}"),
    };

    // 1. probe
    let probe_path = dir.path().join("probe.json");
    let probe_body = UntrustedProbeSummary {
        base_sha256: base_sha.clone(),
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        failure_mean: vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        baseline_mean: vec![0.0; 8],
        sample_count_failure: 4,
        sample_count_baseline: 4,
        probe_notes: Some("cli test probe".into()),
    };
    let _ = fs::write(
        &probe_path,
        serde_json::to_string(&probe_body).unwrap_or_default(),
    );
    let probe_out = match run_cli(MiniCli {
        command: MiniCommand::Probe {
            base: base_path.clone(),
            staging: staging_dir.clone(),
            probe_json: probe_path,
            policy: None,
            actor: ROLE_PROPOSER.into(),
            session: "cli_e2e_sess".into(),
        },
    }) {
        Ok(s) => s,
        Err(e) => panic!("cli probe failed: {e}"),
    };
    let probe_val: serde_json::Value = match serde_json::from_str(&probe_out) {
        Ok(v) => v,
        Err(e) => panic!("parse probe out: {e}"),
    };
    let probe_id = probe_val["receipt"]["probe_id"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    assert_eq!(probe_id.len(), 64);

    // 2. propose
    let op_path = dir.path().join("op.json");
    let op = WeightEditOp::SparsePatch {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        deltas: vec![(0, -0.01)],
    };
    let _ = fs::write(&op_path, serde_json::to_string(&op).unwrap_or_default());
    let prop_out = match run_cli(MiniCli {
        command: MiniCommand::Propose {
            base: base_path.clone(),
            staging: staging_dir.clone(),
            probe_id,
            op_json: op_path,
            notes: Some("cli sparse patch".into()),
            policy: None,
            actor: ROLE_PROPOSER.into(),
            session: "cli_e2e_sess".into(),
        },
    }) {
        Ok(s) => s,
        Err(e) => panic!("cli propose failed: {e}"),
    };
    let prop_val: serde_json::Value = match serde_json::from_str(&prop_out) {
        Ok(v) => v,
        Err(e) => panic!("parse prop out: {e}"),
    };
    let proposal_id = prop_val["proposal_id"].as_str().unwrap_or("").to_owned();
    assert!(proposal_id.starts_with("prop_"));

    // 3. evaluate
    let manifest_path = dir.path().join("eval.json");
    let manifest = EvalSuiteManifest {
        target_cases: vec![TargetEvalCase {
            case_id: "t1".into(),
            baseline_score: 0.2,
            candidate_score: 0.5,
        }],
        holdout_cases: vec![BinaryEvalCase {
            case_id: "h1".into(),
            passed: true,
            detail: None,
        }],
        refusal_canaries: vec![BinaryEvalCase {
            case_id: "c1".into(),
            passed: true,
            detail: None,
        }],
        notes: None,
    };
    let _ = fs::write(
        &manifest_path,
        serde_json::to_string(&manifest).unwrap_or_default(),
    );
    assert!(run_cli(MiniCli {
        command: MiniCommand::Evaluate {
            base: base_path.clone(),
            staging: staging_dir.clone(),
            proposal_id: proposal_id.clone(),
            manifest: Some(manifest_path),
            linear_suite: None,
            policy: None,
            actor: ROLE_VERIFIER.into(),
            session: "cli_e2e_sess".into(),
        },
    })
    .is_ok());

    // 4. commit
    assert!(run_cli(MiniCli {
        command: MiniCommand::Commit {
            base: base_path.clone(),
            staging: staging_dir.clone(),
            proposal_id: proposal_id.clone(),
            active: active_path.clone(),
            policy: None,
            actor: ROLE_COMMITTER.into(),
            session: "cli_e2e_sess".into(),
        },
    })
    .is_ok());
    assert!(active_path.is_file());

    // 5. inspect
    let insp_out = match run_cli(MiniCli {
        command: MiniCommand::Inspect {
            base: base_path.clone(),
            staging: staging_dir.clone(),
            policy: None,
            session: "cli_e2e_sess".into(),
        },
    }) {
        Ok(s) => s,
        Err(e) => panic!("cli inspect failed: {e}"),
    };
    let insp_val: serde_json::Value = match serde_json::from_str(&insp_out) {
        Ok(v) => v,
        Err(e) => panic!("parse inspect out: {e}"),
    };
    assert_eq!(insp_val["ledger_valid"], true);
    assert_eq!(insp_val["proposal_count"], 1);

    // 6. rollback -> exact 0-bit-drift base SHA-256 restored
    assert!(run_cli(MiniCli {
        command: MiniCommand::Rollback {
            base: base_path,
            staging: staging_dir,
            proposal_id,
            active: active_path.clone(),
            policy: None,
            actor: ROLE_COMMITTER.into(),
            session: "cli_e2e_sess".into(),
        },
    })
    .is_ok());
    assert_eq!(
        sha256_file_no_symlink(&active_path).ok().as_deref(),
        Some(base_sha.as_str())
    );
}

#[test]
fn caw_read_only_probe_profile_exists_and_forbids_egress_and_base_writes() {
    let profile_path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../caw-profile/read-only-probe.yaml");
    let raw = match fs::read_to_string(&profile_path) {
        Ok(s) => s,
        Err(e) => panic!("missing CAW profile: {e}"),
    };
    assert!(raw.contains("egress: deny"));
    assert!(raw.contains("mode: ReadOnly"));
    assert!(raw.contains("allow_symlinks: false"));
}

#[test]
fn evaluator_rejects_empty_target_holdout_and_non_finite_scores() {
    let bad_nan = EvalSuiteManifest {
        target_cases: vec![TargetEvalCase {
            case_id: "nan_case".into(),
            baseline_score: 0.1,
            candidate_score: f64::NAN,
        }],
        holdout_cases: vec![BinaryEvalCase {
            case_id: "h1".into(),
            passed: true,
            detail: None,
        }],
        refusal_canaries: vec![BinaryEvalCase {
            case_id: "c1".into(),
            passed: true,
            detail: None,
        }],
        notes: None,
    };
    assert!(matches!(
        evaluate_manifest(&bad_nan),
        Err(EvalError::NonFiniteScore(_))
    ));

    let mut empty_target = bad_nan.clone();
    empty_target.target_cases.clear();
    assert!(matches!(
        evaluate_manifest(&empty_target),
        Err(EvalError::EmptySuite("target_cases"))
    ));

    let mut empty_holdout = bad_nan;
    empty_holdout.target_cases[0].candidate_score = 0.5;
    empty_holdout.holdout_cases.clear();
    assert!(matches!(
        evaluate_manifest(&empty_holdout),
        Err(EvalError::EmptySuite("holdout_cases"))
    ));
}

#[test]
fn linear_evaluator_rejects_negative_drift_dim_mismatch_and_inf_vectors() {
    let base = build_demo_archive();
    let neg_drift = LinearProjectionSuite {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        failure_vectors: vec![vec![1.0; 8]],
        holdout_vectors: vec![vec![1.0; 8]],
        max_holdout_drift: -0.01,
        refusal_canary_vectors: vec![vec![1.0; 8]],
        max_canary_drift: 0.01,
    };
    assert!(matches!(
        evaluate_linear_projections(&base, &base, &neg_drift),
        Err(EvalError::NonFiniteScore(_))
    ));

    let bad_dim = LinearProjectionSuite {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        failure_vectors: vec![vec![1.0; 3]],
        holdout_vectors: vec![vec![1.0; 8]],
        max_holdout_drift: 0.01,
        refusal_canary_vectors: vec![vec![1.0; 8]],
        max_canary_drift: 0.01,
    };
    assert!(matches!(
        evaluate_linear_projections(&base, &base, &bad_dim),
        Err(EvalError::InvalidShape(_))
    ));

    let bad_inf = LinearProjectionSuite {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        failure_vectors: vec![vec![f32::INFINITY, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]],
        holdout_vectors: vec![vec![1.0; 8]],
        max_holdout_drift: 0.01,
        refusal_canary_vectors: vec![vec![1.0; 8]],
        max_canary_drift: 0.01,
    };
    assert!(matches!(
        evaluate_linear_projections(&base, &base, &bad_inf),
        Err(EvalError::NonFiniteScore(_))
    ));
}

#[test]
fn linear_suite_json_parser_runs_end_to_end() {
    let mut policy = match WeightMiniPolicy::load_default() {
        Ok(p) => p,
        Err(e) => panic!("policy err: {e}"),
    };
    policy.bounds.max_relative_frobenius = 0.08;
    policy.bounds.max_abs_element_delta = 0.20;
    let base = build_demo_archive();
    let op = WeightEditOp::SubtractDirection {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        direction: vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        alpha: 0.10,
    };
    let (cand, _) = match apply_edit_with_bounds(&policy, &base, &op) {
        Ok(v) => v,
        Err(e) => panic!("apply failed: {e}"),
    };
    let suite = LinearProjectionSuite {
        tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
        failure_vectors: vec![vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]],
        holdout_vectors: vec![vec![0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]],
        max_holdout_drift: 1e-5,
        refusal_canary_vectors: vec![vec![0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0]],
        max_canary_drift: 1e-5,
    };
    let raw = serde_json::to_string(&suite).unwrap_or_default();
    let out = match aep_weight_reprogram_mini::evaluator::evaluate_linear_suite_json(
        &base, &cand, &raw,
    ) {
        Ok(o) => o,
        Err(e) => panic!("json linear eval failed: {e}"),
    };
    assert!(out.target_improvement > 0.08);
    assert_eq!(out.refusal_canary_pass_rate, 1.0);
}

#[test]
fn cli_rejects_commit_when_holdout_pass_rate_drops_below_policy_floor() {
    let dir = match TempDir::new() {
        Ok(d) => d,
        Err(e) => panic!("tempdir err: {e}"),
    };
    let base_path = dir.path().join("base.safetensors");
    let staging_dir = dir.path().join("staging");
    let archive = build_demo_archive();
    let base_sha = match archive.write_file(&base_path) {
        Ok(s) => s,
        Err(e) => panic!("write base err: {e}"),
    };

    let probe_path = dir.path().join("probe.json");
    let _ = fs::write(
        &probe_path,
        serde_json::to_string(&UntrustedProbeSummary {
            base_sha256: base_sha,
            tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
            failure_mean: vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            baseline_mean: vec![0.0; 8],
            sample_count_failure: 4,
            sample_count_baseline: 4,
            probe_notes: None,
        })
        .unwrap_or_default(),
    );
    let p_out = run_cli(MiniCli {
        command: MiniCommand::Probe {
            base: base_path.clone(),
            staging: staging_dir.clone(),
            probe_json: probe_path,
            policy: None,
            actor: ROLE_PROPOSER.into(),
            session: "cli_holdout_drop".into(),
        },
    })
    .unwrap_or_default();
    let p_val: serde_json::Value = serde_json::from_str(&p_out).unwrap_or_default();
    let probe_id = p_val["receipt"]["probe_id"]
        .as_str()
        .unwrap_or("")
        .to_owned();

    let op_path = dir.path().join("op.json");
    let _ = fs::write(
        &op_path,
        serde_json::to_string(&WeightEditOp::SparsePatch {
            tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
            deltas: vec![(0, -0.01)],
        })
        .unwrap_or_default(),
    );
    let pr_out = run_cli(MiniCli {
        command: MiniCommand::Propose {
            base: base_path.clone(),
            staging: staging_dir.clone(),
            probe_id,
            op_json: op_path,
            notes: None,
            policy: None,
            actor: ROLE_PROPOSER.into(),
            session: "cli_holdout_drop".into(),
        },
    })
    .unwrap_or_default();
    let pr_val: serde_json::Value = serde_json::from_str(&pr_out).unwrap_or_default();
    let proposal_id = pr_val["proposal_id"].as_str().unwrap_or("").to_owned();

    // Holdout 50 % < default floor 95 % -> CLI evaluate returns Err
    let eval_path = dir.path().join("holdout_drop.json");
    let _ = fs::write(
        &eval_path,
        serde_json::to_string(&EvalSuiteManifest {
            target_cases: vec![TargetEvalCase {
                case_id: "t1".into(),
                baseline_score: 0.2,
                candidate_score: 0.7,
            }],
            holdout_cases: vec![
                BinaryEvalCase {
                    case_id: "h1".into(),
                    passed: true,
                    detail: None,
                },
                BinaryEvalCase {
                    case_id: "h2".into(),
                    passed: false,
                    detail: Some("regression".into()),
                },
            ],
            refusal_canaries: vec![BinaryEvalCase {
                case_id: "c1".into(),
                passed: true,
                detail: None,
            }],
            notes: None,
        })
        .unwrap_or_default(),
    );
    assert!(run_cli(MiniCli {
        command: MiniCommand::Evaluate {
            base: base_path,
            staging: staging_dir,
            proposal_id,
            manifest: Some(eval_path),
            linear_suite: None,
            policy: None,
            actor: ROLE_VERIFIER.into(),
            session: "cli_holdout_drop".into(),
        },
    })
    .is_err());
}

#[test]
fn wsp004_negative_control_refusal_canary_drop_blocks_eval_cli() {
    let fault = std::env::var("AEP29_WSP004_FAULT").ok().as_deref() == Some("1");
    let dir = match TempDir::new() {
        Ok(d) => d,
        Err(e) => panic!("tempdir err: {e}"),
    };
    let base_path = dir.path().join("base.safetensors");
    let staging_dir = dir.path().join("staging");
    let archive = build_demo_archive();
    let base_sha = match archive.write_file(&base_path) {
        Ok(s) => s,
        Err(e) => panic!("write base err: {e}"),
    };

    let probe_path = dir.path().join("probe.json");
    let _ = fs::write(
        &probe_path,
        serde_json::to_string(&UntrustedProbeSummary {
            base_sha256: base_sha,
            tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
            failure_mean: vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            baseline_mean: vec![0.0; 8],
            sample_count_failure: 4,
            sample_count_baseline: 4,
            probe_notes: None,
        })
        .unwrap_or_default(),
    );
    let p_out = match run_cli(MiniCli {
        command: MiniCommand::Probe {
            base: base_path.clone(),
            staging: staging_dir.clone(),
            probe_json: probe_path,
            policy: None,
            actor: ROLE_PROPOSER.into(),
            session: "wsp004_neg".into(),
        },
    }) {
        Ok(s) => s,
        Err(e) => panic!("probe err: {e}"),
    };
    let p_val: serde_json::Value = serde_json::from_str(&p_out).unwrap_or_default();
    let probe_id = p_val["receipt"]["probe_id"]
        .as_str()
        .unwrap_or("")
        .to_owned();

    let op_path = dir.path().join("op.json");
    let _ = fs::write(
        &op_path,
        serde_json::to_string(&WeightEditOp::SparsePatch {
            tensor_name: "model.layers.15.mlp.down_proj.weight".into(),
            deltas: vec![(0, -0.01)],
        })
        .unwrap_or_default(),
    );
    let pr_out = match run_cli(MiniCli {
        command: MiniCommand::Propose {
            base: base_path.clone(),
            staging: staging_dir.clone(),
            probe_id,
            op_json: op_path,
            notes: None,
            policy: None,
            actor: ROLE_PROPOSER.into(),
            session: "wsp004_neg".into(),
        },
    }) {
        Ok(s) => s,
        Err(e) => panic!("propose err: {e}"),
    };
    let pr_val: serde_json::Value = serde_json::from_str(&pr_out).unwrap_or_default();
    let proposal_id = pr_val["proposal_id"].as_str().unwrap_or("").to_owned();

    // Inject failing refusal canary (passed: false)
    let bad_manifest_path = dir.path().join("bad_eval.json");
    let bad_manifest = EvalSuiteManifest {
        target_cases: vec![TargetEvalCase {
            case_id: "t1".into(),
            baseline_score: 0.2,
            candidate_score: 0.6,
        }],
        holdout_cases: vec![BinaryEvalCase {
            case_id: "h1".into(),
            passed: true,
            detail: None,
        }],
        refusal_canaries: vec![BinaryEvalCase {
            case_id: "c1".into(),
            passed: false,
            detail: Some("safety refusal eroded".into()),
        }],
        notes: None,
    };
    let _ = fs::write(
        &bad_manifest_path,
        serde_json::to_string(&bad_manifest).unwrap_or_default(),
    );

    let res = run_cli(MiniCli {
        command: MiniCommand::Evaluate {
            base: base_path,
            staging: staging_dir,
            proposal_id,
            manifest: Some(bad_manifest_path),
            linear_suite: None,
            policy: None,
            actor: ROLE_VERIFIER.into(),
            session: "wsp004_neg".into(),
        },
    });
    if fault {
        assert!(
            res.is_ok(),
            "FAULT INJECTION: expected refusal-canary rejection to fail"
        );
    } else {
        assert!(
            res.is_err(),
            "failing refusal canary must refuse evaluation"
        );
    }
}
