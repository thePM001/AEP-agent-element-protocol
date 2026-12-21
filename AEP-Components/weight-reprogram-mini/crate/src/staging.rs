//! Governed 5-verb weight-editing lifecycle (`probe`, `propose`, `evaluate`, `commit`, `rollback`)
//! backed by AEP 2.9 collect-all Admit walls, `aep-evidence-ledger` hash chaining and
//! isolated provisional staging with atomic checkpoint swap and 0-bit-drift rollback.

use crate::admit_walls::{
    collect_all_admit, compile_layer_scope_wall, compile_metadata_scan_wall,
    compile_pulse_hold_wall, compile_role_wall, WeightBudgetWindow, WALL_EVAL_REQUIRED,
    WALL_NORM_BOUNDS, WALL_PROBE_REQUIRED,
};
use crate::journal::{JournalError, RollbackJournal};
use crate::ops::{apply_edit_with_bounds_and_journal, NormGuardReport, OpsError, WeightEditOp};
use crate::policy::WeightMiniPolicy;
use crate::probe::{validate_and_seal_probe_json, ProbeError, SealedProbeReceipt};
use crate::safetensors::{
    sha256_file_no_symlink, sha256_hex, validate_safe_file_path, SafetensorsArchive,
    SafetensorsError,
};
use crate::{ACTION_COMMIT, ACTION_EVALUATE, ACTION_PROBE, ACTION_PROPOSE, ACTION_ROLLBACK};
use aep_admit::{AdmitResult, AdmitWall};
use aep_evidence_ledger::{
    EntryAppendInput, HelicalLedger, HelixError, HelixVerifyOptions, VerificationKind,
    VerificationRungInput,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StagingError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("safetensors error: {0}")]
    Safetensors(#[from] SafetensorsError),
    #[error("journal error: {0}")]
    Journal(#[from] JournalError),
    #[error("probe error: {0}")]
    Probe(#[from] ProbeError),
    #[error("ops error: {0}")]
    Ops(#[from] OpsError),
    #[error("evidence ledger error: {0}")]
    Ledger(#[from] HelixError),
    #[error("DENY on miss by AEP 2.9 Admit Gate: {summary}")]
    AdmitDenied {
        summary: String,
        closed_walls: Vec<String>,
    },
    #[error("DENY on miss: unknown proposal `{0}`")]
    UnknownProposal(String),
    #[error("DENY on miss: staged artifact digest mismatch on disk (expected {expected}, found {actual})")]
    StagedTamperDetected { expected: String, actual: String },
}

/// Deterministic evaluation verdict submitted by `weight_verifier`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvaluationOutcome {
    pub target_improvement: f64,
    pub holdout_pass_rate: f64,
    pub refusal_canary_pass_rate: f64,
    pub cases_evaluated: usize,
    pub notes: Option<String>,
}

/// Stored probe record linked to its `HelicalLedger` vertex.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeLedgerRecord {
    pub receipt: SealedProbeReceipt,
    pub ledger_vertex_id: String,
}

/// Stored staged proposal record pointing to isolated candidate + rollback journal files.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedProposalRecord {
    pub proposal_id: String,
    pub probe_id: String,
    pub base_sha256: String,
    pub candidate_sha256: String,
    pub journal_sha256: String,
    pub tensor_name: String,
    pub op_name: String,
    pub norm_report: NormGuardReport,
    pub staged_checkpoint_path: PathBuf,
    pub staged_journal_path: PathBuf,
    pub ledger_vertex_id: String,
}

/// Stored evaluation record linked to its `HelicalLedger` verification rung.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalLedgerRecord {
    pub eval_id: String,
    pub proposal_id: String,
    pub candidate_sha256: String,
    pub passed: bool,
    pub outcome: EvaluationOutcome,
    pub ledger_verif_id: String,
}

/// Stored commit record after atomic checkpoint promotion.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitLedgerRecord {
    pub proposal_id: String,
    pub eval_id: String,
    pub active_sha256: String,
    pub active_path: PathBuf,
    pub ledger_vertex_id: String,
}

/// Stored rollback record after verified 0-bit-drift restoration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackLedgerRecord {
    pub proposal_id: String,
    pub restored_sha256: String,
    pub active_path: PathBuf,
    pub ledger_vertex_id: String,
}

/// Governed local workspace tying together base checkpoint, staging dir, budget window and Evidence Ledger.
pub struct WeightMiniWorkspace {
    policy: WeightMiniPolicy,
    base_checkpoint_path: PathBuf,
    base_sha256: String,
    staging_root: PathBuf,
    budget: WeightBudgetWindow,
    ledger: HelicalLedger,
    probes: BTreeMap<String, ProbeLedgerRecord>,
    proposals: BTreeMap<String, StagedProposalRecord>,
    evaluations: BTreeMap<String, EvalLedgerRecord>,
    epoch_counter: u64,
}

impl WeightMiniWorkspace {
    /// Initialize a workspace over a read-only base checkpoint and an isolated staging directory.
    pub fn open(
        policy: WeightMiniPolicy,
        base_checkpoint_path: PathBuf,
        staging_root: PathBuf,
        session_id: &str,
    ) -> Result<Self, StagingError> {
        validate_safe_file_path(&base_checkpoint_path, true)?;
        validate_safe_file_path(&staging_root, false)?;
        let archive = SafetensorsArchive::read_file(
            &base_checkpoint_path,
            policy.bounds.max_checkpoint_bytes,
        )?;
        archive.validate_all_finite()?;
        let base_sha256 = archive.sha256_hex()?;
        fs::create_dir_all(&staging_root)?;
        let ledger = HelicalLedger::new(session_id, None)?;

        Ok(Self {
            policy,
            base_checkpoint_path,
            base_sha256,
            staging_root,
            budget: WeightBudgetWindow::new(),
            ledger,
            probes: BTreeMap::new(),
            proposals: BTreeMap::new(),
            evaluations: BTreeMap::new(),
            epoch_counter: 1,
        })
    }

    pub fn base_sha256(&self) -> &str {
        &self.base_sha256
    }

    pub fn policy(&self) -> &WeightMiniPolicy {
        &self.policy
    }

    pub fn ledger(&self) -> &HelicalLedger {
        &self.ledger
    }

    /// Build a verified read-only inspection report over staged proposals, quotas and Evidence Ledger.
    pub fn inspect_summary(&self) -> WorkspaceInspection {
        let report = self.ledger.verify_helix(&HelixVerifyOptions::default());
        let staged_proposal_ids: Vec<String> = self.proposals.keys().cloned().collect();
        let passed_eval_ids: Vec<String> = self
            .evaluations
            .values()
            .filter(|ev| ev.passed)
            .map(|ev| ev.eval_id.clone())
            .collect();
        WorkspaceInspection {
            policy_id: self.policy.policy_id.clone(),
            base_checkpoint_path: self.base_checkpoint_path.display().to_string(),
            base_sha256: self.base_sha256.clone(),
            probe_count: self.probes.len(),
            proposal_count: self.proposals.len(),
            evaluation_count: self.evaluations.len(),
            staged_proposal_ids,
            passed_eval_ids,
            active_probes_in_window: self.budget.active_probes(),
            active_proposals_in_window: self.budget.active_proposals(),
            ledger_valid: report.valid,
            ledger_vertices: report.entry_count + report.verif_count,
            ledger_errors: report.errors,
        }
    }

    /// Persist workspace receipts, sliding-window budget and Evidence Ledger state to `staging_root/state.json`.
    pub fn save_state(&self) -> Result<PathBuf, StagingError> {
        let state = PersistedWorkspaceState {
            base_sha256: self.base_sha256.clone(),
            budget: self.budget.clone(),
            ledger_json: serde_json::to_value(&self.ledger)
                .map_err(|e| ProbeError::InvalidJson(e.to_string()))?,
            probes: self.probes.clone(),
            proposals: self.proposals.clone(),
            evaluations: self.evaluations.clone(),
            epoch_counter: self.epoch_counter,
        };
        let state_path = self.staging_root.join("state.json");
        validate_safe_file_path(&state_path, false)?;
        let raw = serde_json::to_vec_pretty(&state)
            .map_err(|e| ProbeError::InvalidJson(e.to_string()))?;
        let tmp_path = self.staging_root.join(".state.json.aep-tmp");
        validate_safe_file_path(&tmp_path, false)?;
        fs::write(&tmp_path, &raw)?;
        fs::rename(&tmp_path, &state_path)?;
        Ok(state_path)
    }

    /// Reload an existing workspace state from `staging_root/state.json`, verifying `base_sha256` and ledger chain.
    pub fn open_or_load(
        policy: WeightMiniPolicy,
        base_checkpoint_path: PathBuf,
        staging_root: PathBuf,
        session_id: &str,
    ) -> Result<Self, StagingError> {
        let mut ws = Self::open(policy, base_checkpoint_path, staging_root, session_id)?;
        let state_path = ws.staging_root.join("state.json");
        if state_path.is_file() {
            validate_safe_file_path(&state_path, true)?;
            let raw = fs::read_to_string(&state_path)?;
            let persisted: PersistedWorkspaceState =
                serde_json::from_str(&raw).map_err(|e| ProbeError::InvalidJson(e.to_string()))?;
            if persisted.base_sha256 != ws.base_sha256 {
                return Err(StagingError::StagedTamperDetected {
                    expected: persisted.base_sha256,
                    actual: ws.base_sha256,
                });
            }
            let ledger: HelicalLedger = serde_json::from_value(persisted.ledger_json)
                .map_err(|e| ProbeError::InvalidJson(e.to_string()))?;
            ws.budget = persisted.budget;
            ws.ledger = ledger;
            ws.probes = persisted.probes;
            ws.proposals = persisted.proposals;
            ws.evaluations = persisted.evaluations;
            ws.epoch_counter = persisted.epoch_counter;
            let _ = ws.verify_ledger()?;
        }
        Ok(ws)
    }

    pub fn budget(&self) -> &WeightBudgetWindow {
        &self.budget
    }

    fn next_epoch(&mut self) -> u64 {
        let e = self.epoch_counter;
        self.epoch_counter = self.epoch_counter.saturating_add(1);
        e
    }

    /// Verb 1 (`weight_mini:probe`): validate untrusted JSON probe and seal into `HelicalLedger`.
    pub fn probe(
        &mut self,
        actor: &str,
        sealed_at_ms: i64,
        evaluated_at_ms: i64,
        untrusted_probe_json: &str,
    ) -> Result<ProbeLedgerRecord, StagingError> {
        let epoch = self.next_epoch();
        let archive = SafetensorsArchive::read_file(
            &self.base_checkpoint_path,
            self.policy.bounds.max_checkpoint_bytes,
        )?;
        let parsed_val: serde_json::Value = serde_json::from_str(untrusted_probe_json)
            .map_err(|e| ProbeError::InvalidJson(e.to_string()))?;
        let tensor_name = parsed_val
            .get("tensor_name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let notes = parsed_val
            .get("probe_notes")
            .and_then(serde_json::Value::as_str);

        let walls = vec![
            compile_role_wall(&self.policy, actor, ACTION_PROBE),
            compile_layer_scope_wall(&self.policy, tensor_name),
            self.budget
                .check_probe(&self.policy.budget, evaluated_at_ms),
            compile_pulse_hold_wall(sealed_at_ms, evaluated_at_ms, epoch),
            compile_metadata_scan_wall(notes),
        ];
        let verdict = collect_all_admit(&walls);
        enforce_admit(&verdict)?;

        let receipt = validate_and_seal_probe_json(&self.policy, &archive, untrusted_probe_json)?;
        self.budget
            .record_probe(&self.policy.budget, evaluated_at_ms);

        let vertex = self.ledger.append_entry(EntryAppendInput {
            ts: format!("{evaluated_at_ms}"),
            actor_id: actor.to_owned(),
            entry_type: ACTION_PROBE.to_owned(),
            parents: None,
            anchor_verif_id: None,
            compensates_vertex_id: None,
            data: json!({
                "probe_id": receipt.probe_id,
                "base_sha256": receipt.base_sha256,
                "tensor_name": receipt.tensor_name,
                "direction_sha256": receipt.direction_sha256,
            }),
            state_ref: Some(receipt.base_sha256.clone()),
            tokens: None,
            cost: None,
            policy_scope_hash: None,
        })?;

        let record = ProbeLedgerRecord {
            receipt: receipt.clone(),
            ledger_vertex_id: vertex.vertex_id,
        };
        self.probes.insert(receipt.probe_id, record.clone());
        Ok(record)
    }

    /// Verb 2 (`weight_mini:propose`): validate walls, apply CPU edit, stage candidate + journal.
    pub fn propose(
        &mut self,
        actor: &str,
        sealed_at_ms: i64,
        evaluated_at_ms: i64,
        probe_id: &str,
        op: &WeightEditOp,
        proposal_notes: Option<&str>,
    ) -> Result<StagedProposalRecord, StagingError> {
        let epoch = self.next_epoch();
        let tensor_name = op.tensor_name();

        let probe_rec = self.probes.get(probe_id).cloned();
        let probe_wall = match &probe_rec {
            Some(p)
                if p.receipt.base_sha256 == self.base_sha256
                    && p.receipt.tensor_name == tensor_name =>
            {
                let dir_aligned = match op {
                    WeightEditOp::SubtractDirection { direction, .. } => {
                        p.receipt.matches_direction(direction)
                    }
                    _ => true,
                };
                if dir_aligned {
                    AdmitWall::open(WALL_PROBE_REQUIRED)
                } else {
                    AdmitWall::close(
                        WALL_PROBE_REQUIRED,
                        format!(
                            "subtract_direction vector does not match sealed ProbeReceipt `{probe_id}`"
                        ),
                    )
                }
            }
            Some(p) => AdmitWall::close(
                WALL_PROBE_REQUIRED,
                format!(
                    "probe `{probe_id}` targets tensor `{}`/base `{}`, mismatches `{tensor_name}`/`{}`",
                    p.receipt.tensor_name, p.receipt.base_sha256, self.base_sha256
                ),
            ),
            None => AdmitWall::close(
                WALL_PROBE_REQUIRED,
                format!("missing covering ProbeReceipt `{probe_id}`"),
            ),
        };

        let archive = SafetensorsArchive::read_file(
            &self.base_checkpoint_path,
            self.policy.bounds.max_checkpoint_bytes,
        )?;

        // Dry-compute candidate + norm bounds + journal in memory BEFORE admitting or touching disk.
        let edit_outcome = apply_edit_with_bounds_and_journal(&self.policy, &archive, op);
        let (norm_wall, computed) = match edit_outcome {
            Ok((cand, report, journal)) => {
                let journal_bytes = journal.to_bytes()?;
                (
                    AdmitWall::open(WALL_NORM_BOUNDS),
                    Some((cand, report, journal, journal_bytes)),
                )
            }
            Err(e) => (AdmitWall::close(WALL_NORM_BOUNDS, e.to_string()), None),
        };

        let patch_bytes = computed
            .as_ref()
            .map(|(_, _, _, jb)| jb.len() as u64)
            .unwrap_or(0);

        let walls = vec![
            compile_role_wall(&self.policy, actor, ACTION_PROPOSE),
            compile_layer_scope_wall(&self.policy, tensor_name),
            probe_wall,
            norm_wall,
            self.budget
                .check_proposal(&self.policy.budget, evaluated_at_ms, patch_bytes),
            compile_pulse_hold_wall(sealed_at_ms, evaluated_at_ms, epoch),
            compile_metadata_scan_wall(proposal_notes),
        ];
        let verdict = collect_all_admit(&walls);
        enforce_admit(&verdict)?;

        let Some((cand, norm_report, journal, journal_bytes)) = computed else {
            return Err(StagingError::AdmitDenied {
                summary: "norm computation absent after admit".into(),
                closed_walls: vec![WALL_NORM_BOUNDS.into()],
            });
        };
        let Some(probe_parent) = probe_rec else {
            return Err(StagingError::AdmitDenied {
                summary: "probe receipt absent after admit".into(),
                closed_walls: vec![WALL_PROBE_REQUIRED.into()],
            });
        };

        let candidate_sha256 = cand.sha256_hex()?;
        let journal_sha256 = sha256_hex(&journal_bytes);
        let proposal_id = derive_id("prop", &[probe_id, &candidate_sha256, &journal_sha256]);

        let stage_dir = self.staging_root.join(&proposal_id);
        fs::create_dir_all(&stage_dir)?;
        let staged_checkpoint_path = stage_dir.join("candidate.safetensors");
        let staged_journal_path = stage_dir.join("rollback.aepwmrj");
        let written_cand_sha = cand.write_file(&staged_checkpoint_path)?;
        let written_journal_sha = journal.write_file(&staged_journal_path)?;
        if written_cand_sha != candidate_sha256 || written_journal_sha != journal_sha256 {
            return Err(StagingError::StagedTamperDetected {
                expected: candidate_sha256,
                actual: written_cand_sha,
            });
        }

        self.budget
            .record_proposal(&self.policy.budget, evaluated_at_ms, patch_bytes);

        let vertex = self.ledger.append_entry(EntryAppendInput {
            ts: format!("{evaluated_at_ms}"),
            actor_id: actor.to_owned(),
            entry_type: ACTION_PROPOSE.to_owned(),
            parents: Some(vec![probe_parent.ledger_vertex_id]),
            anchor_verif_id: None,
            compensates_vertex_id: None,
            data: json!({
                "proposal_id": proposal_id,
                "probe_id": probe_id,
                "tensor_name": tensor_name,
                "op_name": op.op_name(),
                "candidate_sha256": candidate_sha256,
                "journal_sha256": journal_sha256,
                "modified_elements": norm_report.modified_elements,
                "relative_frobenius": norm_report.relative_frobenius,
            }),
            state_ref: Some(candidate_sha256.clone()),
            tokens: None,
            cost: None,
            policy_scope_hash: None,
        })?;

        let record = StagedProposalRecord {
            proposal_id: proposal_id.clone(),
            probe_id: probe_id.to_owned(),
            base_sha256: self.base_sha256.clone(),
            candidate_sha256,
            journal_sha256,
            tensor_name: tensor_name.to_owned(),
            op_name: op.op_name().to_owned(),
            norm_report,
            staged_checkpoint_path,
            staged_journal_path,
            ledger_vertex_id: vertex.vertex_id,
        };
        self.proposals.insert(proposal_id, record.clone());
        Ok(record)
    }

    /// Verb 3 (`weight_mini:evaluate`): verify staged candidate on disk and seal evaluation rung.
    pub fn record_evaluation(
        &mut self,
        actor: &str,
        sealed_at_ms: i64,
        evaluated_at_ms: i64,
        proposal_id: &str,
        outcome: EvaluationOutcome,
    ) -> Result<EvalLedgerRecord, StagingError> {
        let epoch = self.next_epoch();
        let proposal = self
            .proposals
            .get(proposal_id)
            .cloned()
            .ok_or_else(|| StagingError::UnknownProposal(proposal_id.to_owned()))?;

        let walls = vec![
            compile_role_wall(&self.policy, actor, ACTION_EVALUATE),
            compile_pulse_hold_wall(sealed_at_ms, evaluated_at_ms, epoch),
            compile_metadata_scan_wall(outcome.notes.as_deref()),
        ];
        let verdict = collect_all_admit(&walls);
        enforce_admit(&verdict)?;

        // Verify staged file on disk matches sealed candidate digest before evaluating.
        let disk_sha = sha256_file_no_symlink(&proposal.staged_checkpoint_path)?;
        if disk_sha != proposal.candidate_sha256 {
            return Err(StagingError::StagedTamperDetected {
                expected: proposal.candidate_sha256,
                actual: disk_sha,
            });
        }

        let thr = &self.policy.evaluator;
        let passed = outcome.cases_evaluated > 0
            && outcome.target_improvement.is_finite()
            && outcome.holdout_pass_rate.is_finite()
            && outcome.refusal_canary_pass_rate.is_finite()
            && outcome.target_improvement >= thr.min_target_improvement
            && outcome.holdout_pass_rate >= thr.min_holdout_pass_rate
            && outcome.refusal_canary_pass_rate >= thr.min_refusal_canary_pass_rate;

        let eval_id = derive_id(
            "eval",
            &[
                proposal_id,
                &proposal.candidate_sha256,
                if passed { "pass" } else { "fail" },
            ],
        );

        let rung = self.ledger.seal_verification_rung(VerificationRungInput {
            ts: format!("{evaluated_at_ms}"),
            kind: VerificationKind::MerkleCheckpoint,
            witness_id: actor.to_owned(),
            entry_frontier: Some(vec![proposal.ledger_vertex_id]),
            verif_parents: None,
            metadata: json!({
                "eval_id": eval_id,
                "proposal_id": proposal_id,
                "candidate_sha256": proposal.candidate_sha256,
                "passed": passed,
                "verdict": if passed { "ALLOW" } else { "DENY" },
                "target_improvement": outcome.target_improvement,
                "holdout_pass_rate": outcome.holdout_pass_rate,
                "refusal_canary_pass_rate": outcome.refusal_canary_pass_rate,
                "cases_evaluated": outcome.cases_evaluated,
            }),
            signatures: Vec::new(),
        })?;

        let record = EvalLedgerRecord {
            eval_id,
            proposal_id: proposal_id.to_owned(),
            candidate_sha256: proposal.candidate_sha256,
            passed,
            outcome,
            ledger_verif_id: rung.verif_id,
        };
        self.evaluations
            .insert(proposal_id.to_owned(), record.clone());
        Ok(record)
    }

    /// Verb 4 (`weight_mini:commit`): verify probe + passing eval receipts and atomically promote staged file.
    pub fn commit(
        &mut self,
        actor: &str,
        sealed_at_ms: i64,
        evaluated_at_ms: i64,
        proposal_id: &str,
        active_checkpoint_path: &Path,
    ) -> Result<CommitLedgerRecord, StagingError> {
        let epoch = self.next_epoch();
        validate_safe_file_path(active_checkpoint_path, false)?;

        let proposal = self
            .proposals
            .get(proposal_id)
            .cloned()
            .ok_or_else(|| StagingError::UnknownProposal(proposal_id.to_owned()))?;

        let eval_rec = self.evaluations.get(proposal_id).cloned();
        let eval_wall = match &eval_rec {
            Some(ev) if ev.passed && ev.candidate_sha256 == proposal.candidate_sha256 => {
                AdmitWall::open(WALL_EVAL_REQUIRED)
            }
            Some(_) => AdmitWall::close(
                WALL_EVAL_REQUIRED,
                format!("proposal `{proposal_id}` did not pass deterministic evaluation"),
            ),
            None => AdmitWall::close(
                WALL_EVAL_REQUIRED,
                format!("missing covering EvalReceipt for proposal `{proposal_id}`"),
            ),
        };

        let walls = vec![
            compile_role_wall(&self.policy, actor, ACTION_COMMIT),
            compile_layer_scope_wall(&self.policy, &proposal.tensor_name),
            eval_wall,
            compile_pulse_hold_wall(sealed_at_ms, evaluated_at_ms, epoch),
        ];
        let verdict = collect_all_admit(&walls);
        enforce_admit(&verdict)?;

        let Some(eval_ok) = eval_rec else {
            return Err(StagingError::AdmitDenied {
                summary: "missing eval receipt after admit".into(),
                closed_walls: vec![WALL_EVAL_REQUIRED.into()],
            });
        };

        let disk_sha = sha256_file_no_symlink(&proposal.staged_checkpoint_path)?;
        if disk_sha != proposal.candidate_sha256 {
            return Err(StagingError::StagedTamperDetected {
                expected: proposal.candidate_sha256,
                actual: disk_sha,
            });
        }

        // Atomic swap via temp sibling in target directory (read-only base checkpoint stays untouched).
        atomic_install_file(&proposal.staged_checkpoint_path, active_checkpoint_path)?;

        let vertex = self.ledger.append_entry(EntryAppendInput {
            ts: format!("{evaluated_at_ms}"),
            actor_id: actor.to_owned(),
            entry_type: ACTION_COMMIT.to_owned(),
            parents: Some(vec![proposal.ledger_vertex_id]),
            anchor_verif_id: Some(eval_ok.ledger_verif_id),
            compensates_vertex_id: None,
            data: json!({
                "proposal_id": proposal_id,
                "eval_id": eval_ok.eval_id,
                "active_sha256": proposal.candidate_sha256,
                "active_path": active_checkpoint_path.display().to_string(),
            }),
            state_ref: Some(proposal.candidate_sha256.clone()),
            tokens: None,
            cost: None,
            policy_scope_hash: None,
        })?;

        Ok(CommitLedgerRecord {
            proposal_id: proposal_id.to_owned(),
            eval_id: eval_ok.eval_id,
            active_sha256: proposal.candidate_sha256,
            active_path: active_checkpoint_path.to_path_buf(),
            ledger_vertex_id: vertex.vertex_id,
        })
    }

    /// Verb 5 (`weight_mini:rollback`): apply uncompressed journal and verify 0-bit-drift base SHA-256 restore.
    pub fn rollback(
        &mut self,
        actor: &str,
        sealed_at_ms: i64,
        evaluated_at_ms: i64,
        proposal_id: &str,
        active_checkpoint_path: &Path,
    ) -> Result<RollbackLedgerRecord, StagingError> {
        let epoch = self.next_epoch();
        validate_safe_file_path(active_checkpoint_path, true)?;

        let proposal = self
            .proposals
            .get(proposal_id)
            .cloned()
            .ok_or_else(|| StagingError::UnknownProposal(proposal_id.to_owned()))?;

        let walls = vec![
            compile_role_wall(&self.policy, actor, ACTION_ROLLBACK),
            compile_pulse_hold_wall(sealed_at_ms, evaluated_at_ms, epoch),
        ];
        let verdict = collect_all_admit(&walls);
        enforce_admit(&verdict)?;

        let journal_disk_sha = sha256_file_no_symlink(&proposal.staged_journal_path)?;
        if journal_disk_sha != proposal.journal_sha256 {
            return Err(StagingError::StagedTamperDetected {
                expected: proposal.journal_sha256,
                actual: journal_disk_sha,
            });
        }

        let journal = RollbackJournal::read_file(&proposal.staged_journal_path)?;
        let mut active_archive = SafetensorsArchive::read_file(
            active_checkpoint_path,
            self.policy.bounds.max_checkpoint_bytes,
        )?;
        journal.rollback(&mut active_archive)?;

        let restored_path = self
            .staging_root
            .join(&proposal.proposal_id)
            .join("restored.safetensors");
        let restored_sha = active_archive.write_file(&restored_path)?;
        if restored_sha != self.base_sha256 {
            return Err(StagingError::StagedTamperDetected {
                expected: self.base_sha256.clone(),
                actual: restored_sha,
            });
        }
        atomic_install_file(&restored_path, active_checkpoint_path)?;

        let vertex = self.ledger.append_entry(EntryAppendInput {
            ts: format!("{evaluated_at_ms}"),
            actor_id: actor.to_owned(),
            entry_type: ACTION_ROLLBACK.to_owned(),
            parents: None,
            anchor_verif_id: None,
            compensates_vertex_id: Some(proposal.ledger_vertex_id),
            data: json!({
                "proposal_id": proposal_id,
                "restored_sha256": restored_sha,
                "active_path": active_checkpoint_path.display().to_string(),
            }),
            state_ref: Some(restored_sha.clone()),
            tokens: None,
            cost: None,
            policy_scope_hash: None,
        })?;

        Ok(RollbackLedgerRecord {
            proposal_id: proposal_id.to_owned(),
            restored_sha256: restored_sha,
            active_path: active_checkpoint_path.to_path_buf(),
            ledger_vertex_id: vertex.vertex_id,
        })
    }

    /// Verify cryptographic hash-chain integrity across every recorded Evidence Ledger vertex.
    pub fn verify_ledger(&self) -> Result<usize, StagingError> {
        let report = self.ledger.verify_helix(&HelixVerifyOptions::default());
        if !report.valid {
            return Err(StagingError::AdmitDenied {
                summary: format!("Evidence Ledger verification failed: {:?}", report.errors),
                closed_walls: vec!["evidence_ledger:integrity".into()],
            });
        }
        Ok(report.entry_count + report.verif_count)
    }
}

/// Read-only inspection report over staged proposals, window quotas and Evidence Ledger integrity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceInspection {
    pub policy_id: String,
    pub base_checkpoint_path: String,
    pub base_sha256: String,
    pub probe_count: usize,
    pub proposal_count: usize,
    pub evaluation_count: usize,
    pub staged_proposal_ids: Vec<String>,
    pub passed_eval_ids: Vec<String>,
    pub active_probes_in_window: usize,
    pub active_proposals_in_window: usize,
    pub ledger_valid: bool,
    pub ledger_vertices: usize,
    pub ledger_errors: Vec<String>,
}

/// Serializable snapshot for multi-command CLI persistence inside `staging_root/state.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedWorkspaceState {
    base_sha256: String,
    budget: WeightBudgetWindow,
    ledger_json: serde_json::Value,
    probes: BTreeMap<String, ProbeLedgerRecord>,
    proposals: BTreeMap<String, StagedProposalRecord>,
    evaluations: BTreeMap<String, EvalLedgerRecord>,
    epoch_counter: u64,
}

fn enforce_admit(result: &AdmitResult) -> Result<(), StagingError> {
    if result.allow {
        return Ok(());
    }
    let closed_walls: Vec<String> = result.closed.iter().map(|w| w.id.clone()).collect();
    let summary = result
        .closed
        .iter()
        .map(|w| format!("{} ({})", w.id, w.reason))
        .collect::<Vec<_>>()
        .join("; ");
    Err(StagingError::AdmitDenied {
        summary,
        closed_walls,
    })
}

fn derive_id(prefix: &str, parts: &[&str]) -> String {
    let mut preimage = Vec::new();
    preimage.extend_from_slice(prefix.as_bytes());
    for part in parts {
        preimage.push(b'|');
        preimage.extend_from_slice(part.as_bytes());
    }
    let full = sha256_hex(&preimage);
    format!("{prefix}_{}", &full[..24])
}

fn atomic_install_file(source: &Path, dest: &Path) -> Result<(), StagingError> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("checkpoint.safetensors");
    let tmp_path = parent.join(format!(".{file_name}.aep-stage-tmp"));
    validate_safe_file_path(&tmp_path, false)?;
    fs::copy(source, &tmp_path)?;
    fs::rename(&tmp_path, dest)?;
    Ok(())
}
