//! Clean-room Apache-2.0 AEP 2.9 Mini Weightspace Re-Programming component.
//!
//! Provides policy-governed local CPU Safetensors weight patching backed by
//! user-configurable GAP v1.3 bounds, 3-role Admit walls, Evidence Ledger
//! receipt chaining, deterministic local holdout plus refusal-canary evaluation,
//! a standalone CLI and exact SHA-256 verified uncompressed disk rollback journals.

#![forbid(unsafe_code)]

pub mod admit_walls;
pub mod cli;
pub mod evaluator;
pub mod journal;
pub mod ops;
pub mod policy;
pub mod precision;
pub mod probe;
pub mod safetensors;
pub mod staging;

pub use admit_walls::{
    collect_all_admit, compile_layer_scope_wall, compile_metadata_scan_wall,
    compile_pulse_hold_wall, compile_role_wall, to_aep_permissions, WeightBudgetWindow,
    WALL_BUDGET_WINDOW, WALL_EVAL_REQUIRED, WALL_LAYER_SCOPE, WALL_METADATA_SCAN, WALL_NORM_BOUNDS,
    WALL_PROBE_REQUIRED, WALL_PULSE_HOLD, WALL_ROLE_SEPARATION,
};
pub use cli::{run_cli, MiniCli, MiniCommand};
pub use evaluator::{
    evaluate_linear_projections, evaluate_manifest, evaluate_manifest_json, BinaryEvalCase,
    EvalError, EvalSuiteManifest, LinearProjectionSuite, TargetEvalCase,
};
pub use journal::{
    JournalEntryMode, JournalError, JournalTensorPatch, RollbackJournal, SparseElementDelta,
    JOURNAL_MAGIC,
};
pub use ops::{
    apply_edit_with_bounds, apply_edit_with_bounds_and_journal, verify_norm_bounds,
    NormGuardReport, OpsError, WeightEditOp,
};
pub use policy::{
    BudgetLimits, EvaluatorThresholds, JournalPolicy, PolicyBounds, PolicyError, WeightMiniPolicy,
    DEFAULT_POLICY_SOURCE, POLICY_REL_PATH,
};
pub use precision::{
    bf16_from_f32, bf16_to_f32, decode_scalar, encode_scalar, f16_from_f32, f16_to_f32,
    is_finite_normal_or_zero, TensorDtype,
};
pub use probe::{
    validate_and_seal_probe, validate_and_seal_probe_json, ProbeError, SealedProbeReceipt,
    UntrustedProbeSummary, MAX_PROBE_NOTES_LEN, MIN_DIRECTION_NORM,
};
pub use safetensors::{
    sha256_bytes, sha256_file_no_symlink, sha256_hex, validate_safe_file_path, SafetensorsArchive,
    SafetensorsError, TensorRecord, MAX_HEADER_BYTES,
};
pub use staging::{
    CommitLedgerRecord, EvalLedgerRecord, EvaluationOutcome, ProbeLedgerRecord,
    RollbackLedgerRecord, StagedProposalRecord, StagingError, WeightMiniWorkspace,
    WorkspaceInspection,
};

/// Canonical action names governed by `weight-reprogram-mini.gap`.
pub const ACTION_PROBE: &str = "weight_mini:probe";
pub const ACTION_PROPOSE: &str = "weight_mini:propose";
pub const ACTION_EVALUATE: &str = "weight_mini:evaluate";
pub const ACTION_COMMIT: &str = "weight_mini:commit";
pub const ACTION_ROLLBACK: &str = "weight_mini:rollback";

/// Default role names separated under AEP 2.9 permissions.
pub const ROLE_PROPOSER: &str = "weight_proposer";
pub const ROLE_VERIFIER: &str = "weight_verifier";
pub const ROLE_COMMITTER: &str = "weight_committer";
