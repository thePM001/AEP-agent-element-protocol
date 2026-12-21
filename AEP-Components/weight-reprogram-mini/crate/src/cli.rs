//! Standalone `aep-weight-mini` CLI driving all five governed verbs plus workspace inspection.

use crate::evaluator::{evaluate_linear_suite_json, evaluate_manifest_json};
use crate::ops::WeightEditOp;
use crate::policy::WeightMiniPolicy;
use crate::safetensors::SafetensorsArchive;
use crate::staging::WeightMiniWorkspace;
use crate::{ROLE_COMMITTER, ROLE_PROPOSER, ROLE_VERIFIER};
use aep_admit::PULSE_MS;
use clap::{Parser, Subcommand};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Parser)]
#[command(
    name = "aep-weight-mini",
    version,
    about = "AEP 2.9 clean-room local Safetensors weight editing governed by user GAP v1.3 policies"
)]
pub struct MiniCli {
    #[command(subcommand)]
    pub command: MiniCommand,
}

#[derive(Debug, Subcommand)]
pub enum MiniCommand {
    /// Validate an untrusted JSON activation probe and seal a ProbeReceipt.
    Probe {
        #[arg(long)]
        base: PathBuf,
        #[arg(long)]
        staging: PathBuf,
        #[arg(long)]
        probe_json: PathBuf,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long, default_value = ROLE_PROPOSER)]
        actor: String,
        #[arg(long, default_value = "aep_weight_mini_cli")]
        session: String,
    },
    /// Propose a bounded CPU weight edit linked to a sealed ProbeReceipt.
    Propose {
        #[arg(long)]
        base: PathBuf,
        #[arg(long)]
        staging: PathBuf,
        #[arg(long)]
        probe_id: String,
        #[arg(long)]
        op_json: PathBuf,
        #[arg(long)]
        notes: Option<String>,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long, default_value = ROLE_PROPOSER)]
        actor: String,
        #[arg(long, default_value = "aep_weight_mini_cli")]
        session: String,
    },
    /// Evaluate a staged candidate against a deterministic holdout and refusal-canary manifest.
    Evaluate {
        #[arg(long)]
        base: PathBuf,
        #[arg(long)]
        staging: PathBuf,
        #[arg(long)]
        proposal_id: String,
        #[arg(long)]
        manifest: Option<PathBuf>,
        #[arg(long)]
        linear_suite: Option<PathBuf>,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long, default_value = ROLE_VERIFIER)]
        actor: String,
        #[arg(long, default_value = "aep_weight_mini_cli")]
        session: String,
    },
    /// Atomically promote an evaluated candidate checkpoint onto an active path.
    Commit {
        #[arg(long)]
        base: PathBuf,
        #[arg(long)]
        staging: PathBuf,
        #[arg(long)]
        proposal_id: String,
        #[arg(long)]
        active: PathBuf,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long, default_value = ROLE_COMMITTER)]
        actor: String,
        #[arg(long, default_value = "aep_weight_mini_cli")]
        session: String,
    },
    /// Restore an active checkpoint to exact base SHA-256 bytes using the rollback journal.
    Rollback {
        #[arg(long)]
        base: PathBuf,
        #[arg(long)]
        staging: PathBuf,
        #[arg(long)]
        proposal_id: String,
        #[arg(long)]
        active: PathBuf,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long, default_value = ROLE_COMMITTER)]
        actor: String,
        #[arg(long, default_value = "aep_weight_mini_cli")]
        session: String,
    },
    /// Inspect staged receipts, sliding-window quotas and Evidence Ledger integrity.
    Inspect {
        #[arg(long)]
        base: PathBuf,
        #[arg(long)]
        staging: PathBuf,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long, default_value = "aep_weight_mini_cli")]
        session: String,
    },
}

/// Execute one parsed CLI command and return canonical JSON stdout string on success.
pub fn run_cli(cli: MiniCli) -> Result<String, String> {
    let now_ms = current_unix_ms();
    let sealed_ms = now_ms.saturating_sub(PULSE_MS);

    match cli.command {
        MiniCommand::Probe {
            base,
            staging,
            probe_json,
            policy,
            actor,
            session,
        } => {
            let pol = load_policy(policy.as_deref())?;
            let raw = fs::read_to_string(&probe_json)
                .map_err(|e| format!("failed to read probe JSON: {e}"))?;
            let mut ws = WeightMiniWorkspace::open_or_load(pol, base, staging, &session)
                .map_err(|e| e.to_string())?;
            let rec = ws
                .probe(&actor, sealed_ms, now_ms, &raw)
                .map_err(|e| e.to_string())?;
            ws.save_state().map_err(|e| e.to_string())?;
            serde_json::to_string_pretty(&rec).map_err(|e| e.to_string())
        }
        MiniCommand::Propose {
            base,
            staging,
            probe_id,
            op_json,
            notes,
            policy,
            actor,
            session,
        } => {
            let pol = load_policy(policy.as_deref())?;
            let raw =
                fs::read_to_string(&op_json).map_err(|e| format!("failed to read op JSON: {e}"))?;
            let op: WeightEditOp =
                serde_json::from_str(&raw).map_err(|e| format!("invalid op JSON: {e}"))?;
            let mut ws = WeightMiniWorkspace::open_or_load(pol, base, staging, &session)
                .map_err(|e| e.to_string())?;
            let rec = ws
                .propose(&actor, sealed_ms, now_ms, &probe_id, &op, notes.as_deref())
                .map_err(|e| e.to_string())?;
            ws.save_state().map_err(|e| e.to_string())?;
            serde_json::to_string_pretty(&rec).map_err(|e| e.to_string())
        }
        MiniCommand::Evaluate {
            base,
            staging,
            proposal_id,
            manifest,
            linear_suite,
            policy,
            actor,
            session,
        } => {
            let pol = load_policy(policy.as_deref())?;
            let max_bytes = pol.bounds.max_checkpoint_bytes;
            let mut ws = WeightMiniWorkspace::open_or_load(pol, base.clone(), staging, &session)
                .map_err(|e| e.to_string())?;
            let outcome = match (manifest, linear_suite) {
                (Some(m_path), None) => {
                    let raw = fs::read_to_string(&m_path)
                        .map_err(|e| format!("failed to read evaluation manifest: {e}"))?;
                    evaluate_manifest_json(&raw).map_err(|e| e.to_string())?
                }
                (None, Some(l_path)) => {
                    let raw = fs::read_to_string(&l_path)
                        .map_err(|e| format!("failed to read linear suite JSON: {e}"))?;
                    let base_arch = SafetensorsArchive::read_file(&base, max_bytes)
                        .map_err(|e| e.to_string())?;
                    let cand_path = ws
                        .inspect_summary()
                        .staged_proposal_ids
                        .iter()
                        .find(|id| id.as_str() == proposal_id)
                        .and_then(|id| {
                            ws.save_state().ok().and_then(|p| {
                                p.parent().map(|d| d.join(id).join("candidate.safetensors"))
                            })
                        })
                        .ok_or_else(|| format!("unknown proposal `{proposal_id}`"))?;
                    let cand_arch = SafetensorsArchive::read_file(&cand_path, max_bytes)
                        .map_err(|e| e.to_string())?;
                    evaluate_linear_suite_json(&base_arch, &cand_arch, &raw)
                        .map_err(|e| e.to_string())?
                }
                _ => {
                    return Err(
                        "DENY on miss: provide exactly one of --manifest or --linear-suite".into(),
                    );
                }
            };
            let rec = ws
                .record_evaluation(&actor, sealed_ms, now_ms, &proposal_id, outcome)
                .map_err(|e| e.to_string())?;
            ws.save_state().map_err(|e| e.to_string())?;
            if !rec.passed {
                return Err(format!(
                    "DENY on miss: evaluation failed for proposal `{}` (holdout={:.3}, refusal_canary={:.3}, target_improvement={:.3})",
                    rec.proposal_id,
                    rec.outcome.holdout_pass_rate,
                    rec.outcome.refusal_canary_pass_rate,
                    rec.outcome.target_improvement
                ));
            }
            serde_json::to_string_pretty(&rec).map_err(|e| e.to_string())
        }
        MiniCommand::Commit {
            base,
            staging,
            proposal_id,
            active,
            policy,
            actor,
            session,
        } => {
            let pol = load_policy(policy.as_deref())?;
            let mut ws = WeightMiniWorkspace::open_or_load(pol, base, staging, &session)
                .map_err(|e| e.to_string())?;
            let rec = ws
                .commit(&actor, sealed_ms, now_ms, &proposal_id, &active)
                .map_err(|e| e.to_string())?;
            ws.save_state().map_err(|e| e.to_string())?;
            serde_json::to_string_pretty(&rec).map_err(|e| e.to_string())
        }
        MiniCommand::Rollback {
            base,
            staging,
            proposal_id,
            active,
            policy,
            actor,
            session,
        } => {
            let pol = load_policy(policy.as_deref())?;
            let mut ws = WeightMiniWorkspace::open_or_load(pol, base, staging, &session)
                .map_err(|e| e.to_string())?;
            let rec = ws
                .rollback(&actor, sealed_ms, now_ms, &proposal_id, &active)
                .map_err(|e| e.to_string())?;
            ws.save_state().map_err(|e| e.to_string())?;
            serde_json::to_string_pretty(&rec).map_err(|e| e.to_string())
        }
        MiniCommand::Inspect {
            base,
            staging,
            policy,
            session,
        } => {
            let pol = load_policy(policy.as_deref())?;
            let ws = WeightMiniWorkspace::open_or_load(pol, base, staging, &session)
                .map_err(|e| e.to_string())?;
            let summary = ws.inspect_summary();
            serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())
        }
    }
}

fn load_policy(path: Option<&std::path::Path>) -> Result<WeightMiniPolicy, String> {
    match path {
        Some(p) => WeightMiniPolicy::load_from_path(p).map_err(|e| e.to_string()),
        None => WeightMiniPolicy::load_default().map_err(|e| e.to_string()),
    }
}

fn current_unix_ms() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_millis()).unwrap_or(10_000)
}
