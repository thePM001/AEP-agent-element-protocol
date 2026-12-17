//! Minimal bounded session cell manager for COSHELL Basic.
//!
//! Coordinates cell lifecycle (`spawn`, `exec`, `deliver`, `status`, `terminate`)
//! across `workspace`, `dynaep`, `caw` and `audit` with clean teardown guarantees.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::audit::{
    append_audit_entry, append_escalation_audit_entry, verify_audit_chain, GENESIS_HASH,
};
use crate::caw::{
    authorize_exec_escalation, copy_tree_clean, create_caw_session, evaluate_escalation_gate,
    exec_in_caw_sandbox, load_pinned_pubkey_hex, normalize_sha256_hex_64,
    open_regular_readonly_nofollow, resolve_escalation_verdict, restore_tree_from_snapshot,
    scan_text_admit, validate_var_name, verify_signed_ocap_lease, write_atomic_locked,
    write_file_nofollow, EscalationVerdict, SignedOcapLease, APPROVER_PUBKEY_FILE,
    OCAP_ISSUER_PUBKEY_FILE,
};
use crate::dynaep::{
    evaluate_and_advance, PersistedDynAepState, ACT_DELIVER, ACT_EXEC, ACT_SPAWN, ACT_TERMINATE,
};
use crate::workspace::{validate_and_bind_workspace, validate_cell_id, WorkspaceBinding};
use crate::{CoshellError, Result};

/// Lifecycle phase of a bounded COSHELL Basic session cell.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CellPhase {
    /// Active cell ready for bounded execution and artifact delivery.
    Active,
    /// Cell frozen prior to side-effect commit pending signed ESCALATE approval.
    /// Unresolved ESCALATE NEVER falls through to Allow (`DENY on miss`).
    Frozen,
    /// Terminated cell whose execution plane is closed.
    Terminated,
}

/// Resolution status of one hash-chained COSHELL Basic ESCALATE checkpoint.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointLifecycle {
    /// Cell execution halted prior to side-effect commit; awaiting signed approval.
    FrozenPending,
    /// Verified signed approval resumed the cell with one scoped OCap lease.
    ApprovedResumed,
    /// Explicit denial or invalid approval rolled back staged mutations cleanly.
    RolledBackDenied,
    /// Checkpoint deadline expired and rolled back staged mutations cleanly.
    RolledBackTimeout,
}

/// Hash-chained ESCALATE checkpoint persisted under `<cell_dir>/checkpoints/<id>.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CellCheckpoint {
    /// Unique checkpoint identifier (slug-validated).
    pub checkpoint_id: String,
    /// Owning cell identifier.
    pub cell_id: String,
    /// Action path halted at the ESCALATE wall.
    pub action_path: String,
    /// Rationale for freezing execution.
    pub reason: String,
    /// Pinned SHA-256 of the dry-run mutation diff presented to human approvers.
    pub dry_run_diff_sha256: String,
    /// Clean workspace tree SHA-256 snapshotted immediately prior to freeze.
    pub pre_freeze_tree_digest_sha256: String,
    /// Snapshot directory path preserving pre-freeze workspace files for clean rollback.
    pub snapshot_dir: PathBuf,
    /// Unix epoch seconds when the checkpoint was created.
    pub created_at_unix: u64,
    /// Unix epoch seconds after which the checkpoint rolls back deterministically.
    pub expires_at_unix: u64,
    /// Predecessor checkpoint SHA-256 (`GENESIS_HASH` for the first checkpoint in a cell).
    pub prev_checkpoint_sha256: String,
    /// Canonical SHA-256 covering immutable checkpoint bindings.
    pub checkpoint_sha256: String,
    /// Current checkpoint lifecycle status.
    pub status: CheckpointLifecycle,
    /// Verified approval digest recorded on resume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_digest: Option<String>,
    /// Single-call opaque OCap lease identifier granted on valid resume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ocap_lease_id: Option<String>,
}

impl CellCheckpoint {
    fn compute_digest(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"aep-coshell-checkpoint-v1\0");
        for part in [
            self.checkpoint_id.as_str(),
            self.cell_id.as_str(),
            self.action_path.as_str(),
            self.reason.as_str(),
            self.dry_run_diff_sha256.as_str(),
            self.pre_freeze_tree_digest_sha256.as_str(),
            self.prev_checkpoint_sha256.as_str(),
        ] {
            h.update(u64::try_from(part.len()).unwrap_or(u64::MAX).to_be_bytes());
            h.update(part.as_bytes());
        }
        h.update(self.created_at_unix.to_be_bytes());
        h.update(self.expires_at_unix.to_be_bytes());
        hex::encode(h.finalize())
    }

    /// Verifies `checkpoint_sha256` against immutable bindings (`DENY on miss`).
    pub fn verify_integrity(&self) -> Result<()> {
        if self.compute_digest() != self.checkpoint_sha256 {
            return Err(CoshellError::AuditCorrupt(format!(
                "checkpoint {} integrity mismatch",
                self.checkpoint_id
            )));
        }
        Ok(())
    }
}

/// Receipt emitted after rolling back a frozen cell to its pre-freeze snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RollbackReceipt {
    /// Owning cell identifier.
    pub cell_id: String,
    /// Checkpoint rolled back.
    pub checkpoint_id: String,
    /// Resulting checkpoint lifecycle (`rolled_back_denied` or `rolled_back_timeout`).
    pub status: CheckpointLifecycle,
    /// Verified workspace tree SHA-256 matching the pre-freeze snapshot.
    pub restored_tree_digest_sha256: String,
    /// Count of pre-freeze files restored into the workspace.
    pub restored_files: usize,
    /// Count of committed mutations after rollback (always 0).
    pub committed_mutations: usize,
    /// Audit sequence number binding this rollback in the session hash chain.
    pub audit_seq: u64,
    /// Rollback reason recorded in the hash-chained audit trail.
    pub reason: String,
}

/// Persisted manifest for one COSHELL Basic session cell.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CellRecord {
    /// Stable cell identifier (validated with `aep-workspaces`).
    pub cell_id: String,
    /// Owning agent identifier governed by dynAEP.
    pub agent_id: String,
    /// GAP CAW profile identifier (for example `restricted` or `coding-agent`).
    pub caw_profile: String,
    /// Optional CAW session identifier created inside `aep-caw-runtime`.
    pub caw_session_id: Option<String>,
    /// Optional CAW data directory recorded at spawn for branched sibling cells.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caw_data_dir: Option<PathBuf>,
    /// Current lifecycle phase.
    pub phase: CellPhase,
    /// Bound isolated workspace metadata and initial tree digest.
    pub workspace: WorkspaceBinding,
    /// Embedded dynAEP 2.0 persisted state (parent closure + vector clock).
    pub dynaep: PersistedDynAepState,
    /// Creation timestamp (Unix epoch milliseconds).
    pub created_at_ms: u64,
    /// Termination timestamp when terminated.
    pub terminated_at_ms: Option<u64>,
    /// Count of admitted command executions in this cell.
    pub exec_count: u64,
    /// Count of admitted artifact deliveries out of this cell.
    pub deliver_count: u64,
    /// Currently frozen ESCALATE checkpoint identifier when `phase == CellPhase::Frozen`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_checkpoint_id: Option<String>,
    /// Hash-chain tip across checkpoints minted for this cell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checkpoint_sha256: Option<String>,
    /// Scoped single-call opaque OCap lease handle granted by the most recent valid resume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_ocap_lease_id: Option<String>,
    /// Expiry Unix timestamp of `active_ocap_lease_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_ocap_expires_at_unix: Option<u64>,
    /// Action path authorized by the most recent valid resume for single-call escalation exec.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_action_path: Option<String>,
}

/// Receipt emitted after an admitted artifact delivery out of a cell.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeliveryReceipt {
    /// Owning cell identifier.
    pub cell_id: String,
    /// Relative artifact path inside the cell workspace.
    pub artifact_path: String,
    /// Destination path written outside the cell.
    pub destination: PathBuf,
    /// SHA-256 hex of delivered bytes.
    pub sha256: String,
    /// Delivered byte length.
    pub bytes: usize,
    /// Audit sequence number binding this delivery in the session hash chain.
    pub audit_seq: u64,
}

/// Options for spawning a new COSHELL Basic cell.
#[derive(Debug, Clone)]
pub struct SpawnOptions {
    /// Unique cell identifier.
    pub cell_id: String,
    /// Agent identifier authorized inside the cell's dynAEP lattice.
    pub agent_id: String,
    /// GAP CAW profile identifier.
    pub caw_profile: String,
    /// Isolated workspace directory (must contain no `.git` or private keys).
    pub workspace: PathBuf,
    /// Optional AEP Workspace lane name.
    pub workspace_lane: Option<String>,
    /// Optional CAW data directory (when provided and configured, mints a CAW session).
    pub caw_data_dir: Option<PathBuf>,
    /// Explicit `--var NAME=VALUE` bindings forwarded to CAW session creation.
    pub caw_vars: Vec<(String, String)>,
}

/// Manages bounded COSHELL Basic session cells rooted at `state_root`.
#[derive(Debug, Clone)]
pub struct CellManager {
    state_root: PathBuf,
    approver_public_key_hex: Option<String>,
    ocap_issuer_public_key_hex: Option<String>,
}

impl CellManager {
    /// Opens or initializes a `CellManager` under `state_root`.
    pub fn new(state_root: impl Into<PathBuf>) -> Self {
        Self {
            state_root: state_root.into(),
            approver_public_key_hex: None,
            ocap_issuer_public_key_hex: None,
        }
    }

    /// Configures pinned FIPS 204 ML-DSA-65 verifying keys for ESCALATE approvals and OCap leases.
    pub fn with_verifying_keys(
        mut self,
        approver_public_key_hex: impl Into<String>,
        ocap_issuer_public_key_hex: impl Into<String>,
    ) -> Self {
        self.approver_public_key_hex = Some(approver_public_key_hex.into());
        self.ocap_issuer_public_key_hex = Some(ocap_issuer_public_key_hex.into());
        self
    }

    /// Root state directory path.
    pub fn state_root(&self) -> &Path {
        &self.state_root
    }

    fn cell_dir(&self, cell_id: &str) -> PathBuf {
        self.state_root.join("cells").join(cell_id)
    }

    fn manifest_path(&self, cell_id: &str) -> PathBuf {
        self.cell_dir(cell_id).join("cell.json")
    }

    /// Path to the session's hash-chained audit log.
    pub fn audit_path(&self, cell_id: &str) -> PathBuf {
        self.cell_dir(cell_id).join("audit.jsonl")
    }

    fn save_record(&self, record: &CellRecord) -> Result<()> {
        let dir = self.cell_dir(&record.cell_id);
        let bytes = serde_json::to_vec_pretty(record)?;
        write_atomic_locked(&dir, "cell.json", ".cell.lock", &bytes)
    }

    /// Loads an existing cell manifest.
    pub fn status(&self, cell_id: &str) -> Result<CellRecord> {
        validate_cell_id(cell_id)?;
        let path = self.manifest_path(cell_id);
        if !path.exists() {
            return Err(CoshellError::CellNotFound(cell_id.to_string()));
        }
        let raw = fs::read_to_string(&path).map_err(|source| CoshellError::Io {
            path: path.display().to_string(),
            source,
        })?;
        let record: CellRecord = serde_json::from_str(&raw)?;
        Ok(record)
    }

    /// Spawns a new bounded session cell:
    /// 1. Validates cell id and workspace boundary (no `.git`, no private keys, no symlinks).
    /// 2. Evaluates `coshell:cell:spawn` through embedded `aep-dynaep` 2.0.
    /// 3. Optionally binds an `aep-caw` session when `caw_data_dir` holds compiled profiles.
    /// 4. Persists the cell manifest and appends entry 1 of the SHA-256 audit chain.
    pub fn spawn(&self, opts: SpawnOptions) -> Result<CellRecord> {
        validate_cell_id(&opts.cell_id)?;
        validate_cell_id(&opts.agent_id)?;
        for (k, _) in &opts.caw_vars {
            validate_var_name(k)?;
        }
        if self.manifest_path(&opts.cell_id).exists() {
            return Err(CoshellError::InvalidInput(format!(
                "cell already exists: {}",
                opts.cell_id
            )));
        }

        let binding = validate_and_bind_workspace(&opts.workspace, opts.workspace_lane)?;

        let mut dynaep_state = PersistedDynAepState::default();
        evaluate_and_advance(
            &opts.cell_id,
            &opts.agent_id,
            ACT_SPAWN,
            serde_json::json!({
                "profile": opts.caw_profile,
                "tree_digest": binding.tree_digest_sha256,
            }),
            &mut dynaep_state,
        )?;

        let caw_session_id = if let Some(ref caw_dir) = opts.caw_data_dir {
            if caw_dir.join("profiles").exists() {
                Some(create_caw_session(
                    caw_dir,
                    &opts.caw_profile,
                    &binding.workspace_root,
                    &opts.caw_vars,
                )?)
            } else {
                None
            }
        } else {
            None
        };

        let record = CellRecord {
            cell_id: opts.cell_id.clone(),
            agent_id: opts.agent_id,
            caw_profile: opts.caw_profile,
            caw_session_id,
            caw_data_dir: opts.caw_data_dir,
            phase: CellPhase::Active,
            workspace: binding,
            dynaep: dynaep_state,
            created_at_ms: now_ms(),
            terminated_at_ms: None,
            exec_count: 0,
            deliver_count: 0,
            active_checkpoint_id: None,
            last_checkpoint_sha256: None,
            active_ocap_lease_id: None,
            active_ocap_expires_at_unix: None,
            approved_action_path: None,
        };
        self.save_record(&record)?;
        append_audit_entry(
            &self.audit_path(&record.cell_id),
            &record.cell_id,
            "cell.spawn",
            "allow",
            &format!(
                "profile={} files={} digest={}",
                record.caw_profile,
                record.workspace.file_count,
                record.workspace.tree_digest_sha256
            ),
        )?;
        Ok(record)
    }

    /// Executes a command inside the cell's Rust and gVisor CAW sandbox after passing
    /// workspace re-validation, `aep-scanners` content scanning, embedded `aep-dynaep`
    /// parent closure and `aep-caw-dock` Base Node kernel admission.
    pub fn exec(
        &self,
        cell_id: &str,
        caw_data_dir: &Path,
        base_node_data_dir: &Path,
        command: &[String],
        time_limit: Option<Duration>,
    ) -> Result<i32> {
        let mut record = self.status(cell_id)?;
        if record.phase == CellPhase::Frozen || record.active_checkpoint_id.is_some() {
            let err = CoshellError::PolicyDenied(format!(
                "cell {cell_id} is frozen pending ESCALATE checkpoint approval - unresolved ESCALATE collapses to Deny"
            ));
            let _ = append_audit_entry(
                &self.audit_path(cell_id),
                cell_id,
                "cell.exec",
                "deny",
                &err.to_string(),
            );
            return Err(err);
        }
        if record.phase != CellPhase::Active {
            return Err(CoshellError::PolicyDenied(format!(
                "cell {cell_id} is terminated"
            )));
        }

        // Evaluate pre-execution escalation gate (DENY on miss).
        let decision = evaluate_escalation_gate(command, &[]);
        let consumed_lease = match authorize_exec_escalation(
            &decision,
            command,
            record.active_ocap_lease_id.as_deref(),
            record.active_ocap_expires_at_unix,
            record.approved_action_path.as_deref(),
            now_ms() / 1000,
        ) {
            Ok(consumed) => consumed,
            Err(err) => {
                let _ = append_audit_entry(
                    &self.audit_path(cell_id),
                    cell_id,
                    "cell.exec",
                    "deny",
                    &err.to_string(),
                );
                return Err(err);
            }
        };
        if consumed_lease {
            record.active_ocap_lease_id = None;
            record.active_ocap_expires_at_unix = None;
            record.approved_action_path = None;
            self.save_record(&record)?;
        }

        // Re-check workspace boundary before every execution.
        let _ = validate_and_bind_workspace(
            &record.workspace.workspace_root,
            record.workspace.workspace_lane.clone(),
        )?;

        // Check embedded dynAEP 2.0 action lattice and causal vector clock.
        if let Err(err) = evaluate_and_advance(
            &record.cell_id,
            &record.agent_id,
            ACT_EXEC,
            serde_json::json!({ "command": command }),
            &mut record.dynaep,
        ) {
            let _ = append_audit_entry(
                &self.audit_path(cell_id),
                cell_id,
                "cell.exec",
                "deny",
                &err.to_string(),
            );
            return Err(err);
        }

        let caw_session_id = record.caw_session_id.clone().ok_or_else(|| {
            CoshellError::CawRuntime(format!(
                "cell {cell_id} has no bound CAW session; initialize CAW profiles under {}",
                caw_data_dir.display()
            ))
        })?;

        let res = exec_in_caw_sandbox(
            caw_data_dir,
            base_node_data_dir,
            &caw_session_id,
            command,
            time_limit,
        );

        match res {
            Ok(code) => {
                record.exec_count += 1;
                self.save_record(&record)?;
                append_audit_entry(
                    &self.audit_path(cell_id),
                    cell_id,
                    "cell.exec",
                    "allow",
                    &format!("exit_code={code} cmd={}", command.join(" ")),
                )?;
                Ok(code)
            }
            Err(err) => {
                let _ = append_audit_entry(
                    &self.audit_path(cell_id),
                    cell_id,
                    "cell.exec",
                    "deny",
                    &err.to_string(),
                );
                Err(err)
            }
        }
    }

    /// Delivers a verified file artifact from inside the cell workspace to `destination`.
    /// Enforces:
    /// - active cell and clean workspace boundary
    /// - dynAEP 2.0 parent closure (`coshell:cell:deliver` requires prior `coshell:cell:exec`)
    /// - `aep-scanners` content scanning on UTF-8 text (refuses leaked credentials or PII)
    /// - path traversal rejection (artifact must sit strictly inside the cell workspace)
    /// - SHA-256 hash-chained audit receipt.
    pub fn deliver(
        &self,
        cell_id: &str,
        relative_artifact: &str,
        destination: &Path,
    ) -> Result<DeliveryReceipt> {
        let mut record = self.status(cell_id)?;
        if record.phase == CellPhase::Frozen || record.active_checkpoint_id.is_some() {
            let err = CoshellError::PolicyDenied(format!(
                "cell {cell_id} is frozen pending ESCALATE checkpoint approval - unresolved ESCALATE collapses to Deny"
            ));
            let _ = append_audit_entry(
                &self.audit_path(cell_id),
                cell_id,
                "cell.deliver",
                "deny",
                &err.to_string(),
            );
            return Err(err);
        }
        if record.phase != CellPhase::Active {
            return Err(CoshellError::PolicyDenied(format!(
                "cell {cell_id} is terminated"
            )));
        }

        let rel_path = Path::new(relative_artifact);
        if rel_path.is_absolute()
            || rel_path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(CoshellError::WorkspaceViolation(format!(
                "artifact path escapes workspace: {relative_artifact}"
            )));
        }

        let candidate = record.workspace.workspace_root.join(rel_path);
        if fs::symlink_metadata(&candidate).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(CoshellError::WorkspaceViolation(format!(
                "artifact symlink forbidden: {relative_artifact}"
            )));
        }
        let canonical = fs::canonicalize(&candidate).map_err(|source| CoshellError::Io {
            path: candidate.display().to_string(),
            source,
        })?;
        if !canonical.starts_with(&record.workspace.workspace_root) {
            return Err(CoshellError::WorkspaceViolation(format!(
                "artifact resolves outside workspace: {}",
                canonical.display()
            )));
        }

        let mut bytes = Vec::new();
        open_regular_readonly_nofollow(&canonical)?
            .read_to_end(&mut bytes)
            .map_err(|source| CoshellError::Io {
                path: canonical.display().to_string(),
                source,
            })?;
        let lossy_text = String::from_utf8_lossy(&bytes);
        if let Err(err) = scan_text_admit(&lossy_text) {
            let _ = append_audit_entry(
                &self.audit_path(cell_id),
                cell_id,
                "cell.deliver",
                "deny",
                &err.to_string(),
            );
            return Err(err);
        }

        let sha256 = hex::encode(Sha256::digest(&bytes));
        if let Err(err) = evaluate_and_advance(
            &record.cell_id,
            &record.agent_id,
            ACT_DELIVER,
            serde_json::json!({
                "artifact": relative_artifact,
                "sha256": sha256,
            }),
            &mut record.dynaep,
        ) {
            let _ = append_audit_entry(
                &self.audit_path(cell_id),
                cell_id,
                "cell.deliver",
                "deny",
                &err.to_string(),
            );
            return Err(err);
        }

        write_file_nofollow(destination, &bytes)?;

        record.deliver_count += 1;
        self.save_record(&record)?;
        let audit = append_audit_entry(
            &self.audit_path(cell_id),
            cell_id,
            "cell.deliver",
            "allow",
            &format!(
                "artifact={relative_artifact} sha256={sha256} bytes={}",
                bytes.len()
            ),
        )?;

        Ok(DeliveryReceipt {
            cell_id: record.cell_id,
            artifact_path: relative_artifact.to_string(),
            destination: destination.to_path_buf(),
            sha256,
            bytes: bytes.len(),
            audit_seq: audit.seq,
        })
    }

    /// Terminates a session cell cleanly, sealing its dynAEP lifecycle and hash-chained audit log.
    pub fn terminate(&self, cell_id: &str) -> Result<CellRecord> {
        let mut record = self.status(cell_id)?;
        if record.phase == CellPhase::Terminated {
            return Ok(record);
        }

        evaluate_and_advance(
            &record.cell_id,
            &record.agent_id,
            ACT_TERMINATE,
            serde_json::json!({ "reason": "operator_terminate" }),
            &mut record.dynaep,
        )?;

        record.phase = CellPhase::Terminated;
        record.terminated_at_ms = Some(now_ms());
        self.save_record(&record)?;
        append_audit_entry(
            &self.audit_path(cell_id),
            cell_id,
            "cell.terminate",
            "allow",
            "cell terminated cleanly",
        )?;
        Ok(record)
    }

    /// Verifies the full SHA-256 hash chain for `cell_id`.
    pub fn verify_audit(&self, cell_id: &str) -> Result<usize> {
        validate_cell_id(cell_id)?;
        verify_audit_chain(&self.audit_path(cell_id))
    }

    fn checkpoint_dir(&self, cell_id: &str) -> PathBuf {
        self.cell_dir(cell_id).join("checkpoints")
    }

    fn checkpoint_path(&self, cell_id: &str, checkpoint_id: &str) -> PathBuf {
        self.checkpoint_dir(cell_id)
            .join(format!("{checkpoint_id}.json"))
    }

    fn snapshot_dir(&self, cell_id: &str, checkpoint_id: &str) -> PathBuf {
        self.cell_dir(cell_id).join("snapshots").join(checkpoint_id)
    }

    fn save_checkpoint(&self, cp: &CellCheckpoint) -> Result<()> {
        let dir = self.checkpoint_dir(&cp.cell_id);
        let bytes = serde_json::to_vec_pretty(cp)?;
        write_atomic_locked(
            &dir,
            &format!("{}.json", cp.checkpoint_id),
            ".checkpoint.lock",
            &bytes,
        )
    }

    /// Freezes an active cell prior to side-effect commit, snapshots its clean workspace
    /// tree and persists a hash-chained `CellCheckpoint`.
    /// While frozen, `exec` and `deliver` refuse execution (`DENY on miss`).
    #[allow(clippy::too_many_arguments)]
    pub fn freeze(
        &self,
        cell_id: &str,
        checkpoint_id: &str,
        action_path: &str,
        reason: &str,
        dry_run_diff_sha256: &str,
        ttl_secs: u64,
        now_unix_opt: Option<u64>,
    ) -> Result<CellCheckpoint> {
        validate_cell_id(cell_id)?;
        validate_cell_id(checkpoint_id)?;
        if action_path.trim().is_empty() {
            return Err(CoshellError::InvalidInput(
                "action_path must not be empty".to_string(),
            ));
        }
        if ttl_secs == 0 {
            return Err(CoshellError::InvalidInput(
                "ttl_secs must be > 0".to_string(),
            ));
        }
        let diff_hex = normalize_sha256_hex_64("dry_run_diff_sha256", dry_run_diff_sha256)?;
        let mut record = self.status(cell_id)?;
        if record.phase != CellPhase::Active {
            return Err(CoshellError::PolicyDenied(format!(
                "cell {cell_id} cannot be frozen in phase {:?}",
                record.phase
            )));
        }
        if self.checkpoint_path(cell_id, checkpoint_id).exists() {
            return Err(CoshellError::InvalidInput(format!(
                "checkpoint already exists: {checkpoint_id}"
            )));
        }

        let binding = validate_and_bind_workspace(
            &record.workspace.workspace_root,
            record.workspace.workspace_lane.clone(),
        )?;
        let snap_dir = self.snapshot_dir(cell_id, checkpoint_id);
        copy_tree_clean(&binding.workspace_root, &snap_dir)?;

        let created_at_unix = now_unix_opt.unwrap_or_else(|| now_ms() / 1000);
        let expires_at_unix = created_at_unix
            .checked_add(ttl_secs)
            .ok_or_else(|| CoshellError::InvalidInput("checkpoint ttl overflow".to_string()))?;
        let prev_hash = record
            .last_checkpoint_sha256
            .clone()
            .unwrap_or_else(|| GENESIS_HASH.to_string());

        let mut cp = CellCheckpoint {
            checkpoint_id: checkpoint_id.to_string(),
            cell_id: cell_id.to_string(),
            action_path: action_path.trim().to_string(),
            reason: reason.trim().to_string(),
            dry_run_diff_sha256: diff_hex.clone(),
            pre_freeze_tree_digest_sha256: binding.tree_digest_sha256,
            snapshot_dir: snap_dir,
            created_at_unix,
            expires_at_unix,
            prev_checkpoint_sha256: prev_hash,
            checkpoint_sha256: String::new(),
            status: CheckpointLifecycle::FrozenPending,
            approval_digest: None,
            ocap_lease_id: None,
        };
        cp.checkpoint_sha256 = cp.compute_digest();
        self.save_checkpoint(&cp)?;

        record.phase = CellPhase::Frozen;
        record.active_checkpoint_id = Some(cp.checkpoint_id.clone());
        record.last_checkpoint_sha256 = Some(cp.checkpoint_sha256.clone());
        record.active_ocap_lease_id = None;
        record.active_ocap_expires_at_unix = None;
        record.approved_action_path = None;
        self.save_record(&record)?;

        append_escalation_audit_entry(
            &self.audit_path(cell_id),
            cell_id,
            "cell.freeze",
            "escalate",
            &cp.checkpoint_id,
            &diff_hex,
            &format!(
                "action={} expires_at={}",
                cp.action_path, cp.expires_at_unix
            ),
        )?;
        Ok(cp)
    }

    /// Loads and verifies the canonical SHA-256 integrity of a persisted checkpoint.
    /// Defaults to the cell's active frozen checkpoint when `checkpoint_id` is `None`.
    pub fn checkpoint(&self, cell_id: &str, checkpoint_id: Option<&str>) -> Result<CellCheckpoint> {
        let record = self.status(cell_id)?;
        let id = match checkpoint_id {
            Some(explicit) => {
                validate_cell_id(explicit)?;
                explicit.to_string()
            }
            None => record.active_checkpoint_id.ok_or_else(|| {
                CoshellError::InvalidInput(format!("cell {cell_id} has no active checkpoint"))
            })?,
        };
        let path = self.checkpoint_path(cell_id, &id);
        if !path.exists() {
            return Err(CoshellError::InvalidInput(format!(
                "checkpoint not found: {id}"
            )));
        }
        let raw = fs::read_to_string(&path).map_err(|source| CoshellError::Io {
            path: path.display().to_string(),
            source,
        })?;
        let cp: CellCheckpoint = serde_json::from_str(&raw)?;
        cp.verify_integrity()?;
        Ok(cp)
    }

    /// Resumes a frozen cell strictly when the FIPS 204 ML-DSA-65 approval signature,
    /// `dry_run_diff_sha256`, checkpoint deadline and signed Base Node OCap lease all verify
    /// against pinned verifying keys (`DENY on miss`). Automatically rolls back on any failure.
    #[allow(clippy::too_many_arguments)]
    pub fn resume(
        &self,
        cell_id: &str,
        checkpoint_id: &str,
        approval_signature_hex: &str,
        presented_diff_sha256: &str,
        ocap_lease: &SignedOcapLease,
        now_unix_opt: Option<u64>,
    ) -> Result<CellRecord> {
        let mut record = self.status(cell_id)?;
        if record.phase != CellPhase::Frozen {
            return Err(CoshellError::PolicyDenied(format!(
                "cell {cell_id} is not frozen"
            )));
        }
        if record.active_checkpoint_id.as_deref() != Some(checkpoint_id) {
            return Err(CoshellError::PolicyDenied(format!(
                "checkpoint_id '{checkpoint_id}' does not match active frozen checkpoint"
            )));
        }
        let mut cp = self.checkpoint(cell_id, Some(checkpoint_id))?;
        if cp.status != CheckpointLifecycle::FrozenPending {
            return Err(CoshellError::PolicyDenied(format!(
                "checkpoint {checkpoint_id} is already resolved ({:?})",
                cp.status
            )));
        }

        let now_unix = now_unix_opt.unwrap_or_else(|| now_ms() / 1000);
        let verified = (|| -> Result<(String, String)> {
            let approver_pk = load_pinned_pubkey_hex(
                &self.state_root,
                self.approver_public_key_hex.as_deref(),
                APPROVER_PUBKEY_FILE,
                "approver",
            )?;
            let issuer_pk = load_pinned_pubkey_hex(
                &self.state_root,
                self.ocap_issuer_public_key_hex.as_deref(),
                OCAP_ISSUER_PUBKEY_FILE,
                "ocap-issuer",
            )?;
            let sig_digest = resolve_escalation_verdict(
                EscalationVerdict::Escalate,
                Some(&approver_pk),
                cell_id,
                checkpoint_id,
                Some(approval_signature_hex),
                &cp.dry_run_diff_sha256,
                Some(presented_diff_sha256),
                cp.expires_at_unix,
                now_unix,
            )?
            .ok_or_else(|| {
                CoshellError::PolicyDenied("missing verified approval digest".to_string())
            })?;
            let clean_lease =
                verify_signed_ocap_lease(&issuer_pk, cell_id, checkpoint_id, ocap_lease, now_unix)?;
            Ok((sig_digest, clean_lease))
        })();

        let (clean_approval, clean_lease) = match verified {
            Ok(pair) => pair,
            Err(err) => {
                let timed_out = now_unix >= cp.expires_at_unix;
                let _ = self.rollback(
                    cell_id,
                    checkpoint_id,
                    &err.to_string(),
                    timed_out,
                    Some(now_unix),
                )?;
                return Err(err);
            }
        };

        cp.status = CheckpointLifecycle::ApprovedResumed;
        cp.approval_digest = Some(clean_approval.clone());
        cp.ocap_lease_id = Some(clean_lease.clone());
        self.save_checkpoint(&cp)?;

        record.phase = CellPhase::Active;
        record.active_checkpoint_id = None;
        record.active_ocap_lease_id = Some(clean_lease.clone());
        record.active_ocap_expires_at_unix = Some(ocap_lease.expires_at_unix);
        record.approved_action_path = Some(cp.action_path.clone());
        self.save_record(&record)?;

        append_escalation_audit_entry(
            &self.audit_path(cell_id),
            cell_id,
            "cell.resume",
            "allow",
            &cp.checkpoint_id,
            &cp.dry_run_diff_sha256,
            &format!("ocap_lease={clean_lease} approval={clean_approval}"),
        )?;
        Ok(record)
    }

    /// Rolls back a frozen checkpoint cleanly to its pre-freeze workspace snapshot,
    /// guaranteeing 0 committed mutations and appending a hash-chained `cell.rollback` entry.
    pub fn rollback(
        &self,
        cell_id: &str,
        checkpoint_id: &str,
        reason: &str,
        timed_out: bool,
        _now_unix_opt: Option<u64>,
    ) -> Result<RollbackReceipt> {
        let mut record = self.status(cell_id)?;
        let mut cp = self.checkpoint(cell_id, Some(checkpoint_id))?;
        if cp.status != CheckpointLifecycle::FrozenPending {
            return Err(CoshellError::PolicyDenied(format!(
                "checkpoint {checkpoint_id} is already resolved ({:?})",
                cp.status
            )));
        }

        let restored_files =
            restore_tree_from_snapshot(&cp.snapshot_dir, &record.workspace.workspace_root)?;
        let post_binding = validate_and_bind_workspace(
            &record.workspace.workspace_root,
            record.workspace.workspace_lane.clone(),
        )?;
        if post_binding.tree_digest_sha256 != cp.pre_freeze_tree_digest_sha256 {
            return Err(CoshellError::WorkspaceViolation(format!(
                "rollback tree digest mismatch for checkpoint {checkpoint_id}"
            )));
        }

        let next_status = if timed_out {
            CheckpointLifecycle::RolledBackTimeout
        } else {
            CheckpointLifecycle::RolledBackDenied
        };
        cp.status = next_status;
        self.save_checkpoint(&cp)?;

        record.phase = CellPhase::Active;
        record.active_checkpoint_id = None;
        record.active_ocap_lease_id = None;
        record.active_ocap_expires_at_unix = None;
        record.approved_action_path = None;
        record.workspace = post_binding.clone();
        self.save_record(&record)?;

        let audit = append_escalation_audit_entry(
            &self.audit_path(cell_id),
            cell_id,
            "cell.rollback",
            "deny",
            &cp.checkpoint_id,
            &cp.dry_run_diff_sha256,
            reason,
        )?;
        Ok(RollbackReceipt {
            cell_id: record.cell_id,
            checkpoint_id: cp.checkpoint_id,
            status: next_status,
            restored_tree_digest_sha256: post_binding.tree_digest_sha256,
            restored_files,
            committed_mutations: 0,
            audit_seq: audit.seq,
            reason: reason.to_string(),
        })
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spawn_refuses_premature_deliver_and_verifies_audit_chain_on_terminate() -> Result<()> {
        let root = tempfile::tempdir().map_err(|source| CoshellError::Io {
            path: "tempdir".into(),
            source,
        })?;
        let ws = root.path().join("workspace");
        fs::create_dir_all(&ws).map_err(|source| CoshellError::Io {
            path: ws.display().to_string(),
            source,
        })?;
        fs::write(ws.join("out.txt"), b"clean artifact").map_err(|source| CoshellError::Io {
            path: "out.txt".into(),
            source,
        })?;

        let mgr = CellManager::new(root.path().join("state"));
        let cell = mgr.spawn(SpawnOptions {
            cell_id: "cell-alpha".into(),
            agent_id: "coder-1".into(),
            caw_profile: "restricted".into(),
            workspace: ws.clone(),
            workspace_lane: Some("dev".into()),
            caw_data_dir: None,
            caw_vars: Vec::new(),
        })?;
        assert_eq!(cell.phase, CellPhase::Active);

        // Deliver before any exec must be denied by embedded dynAEP parent closure.
        let out_dest = root.path().join("delivered/out.txt");
        let premature = mgr.deliver("cell-alpha", "out.txt", &out_dest);
        assert!(premature.is_err());
        assert!(!out_dest.exists());

        // Terminate succeeds and audit chain verifies cleanly (spawn + deny + terminate = 3).
        let terminated = mgr.terminate("cell-alpha")?;
        assert_eq!(terminated.phase, CellPhase::Terminated);
        let verified_count = mgr.verify_audit("cell-alpha")?;
        assert_eq!(verified_count, 3);
        Ok(())
    }

    #[test]
    fn deliver_rejects_parent_traversal() -> Result<()> {
        let root = tempfile::tempdir().map_err(|source| CoshellError::Io {
            path: "tempdir".into(),
            source,
        })?;
        let ws = root.path().join("workspace");
        fs::create_dir_all(&ws).map_err(|source| CoshellError::Io {
            path: ws.display().to_string(),
            source,
        })?;
        let mgr = CellManager::new(root.path().join("state"));
        let _ = mgr.spawn(SpawnOptions {
            cell_id: "cell-beta".into(),
            agent_id: "coder-1".into(),
            caw_profile: "restricted".into(),
            workspace: ws,
            workspace_lane: None,
            caw_data_dir: None,
            caw_vars: Vec::new(),
        })?;
        let escape = mgr.deliver("cell-beta", "../etc/passwd", &root.path().join("out"));
        assert!(escape.is_err());
        Ok(())
    }

    #[test]
    fn freeze_blocks_exec_and_deliver_until_signed_resume_or_clean_rollback() -> Result<()> {
        use crate::caw::{approval_transcript, ocap_lease_transcript};
        use aep_caw_dock::MlDsa65CheckpointSigner;
        use aep_caw_runtime::checkpoint::CheckpointSigner;

        let root = tempfile::tempdir().map_err(|source| CoshellError::Io {
            path: "tempdir".into(),
            source,
        })?;
        let ws = root.path().join("workspace");
        fs::create_dir_all(&ws).map_err(|source| CoshellError::Io {
            path: ws.display().to_string(),
            source,
        })?;
        fs::write(ws.join("config.txt"), b"v1=clean").map_err(|source| CoshellError::Io {
            path: "config.txt".into(),
            source,
        })?;

        let approver = MlDsa65CheckpointSigner::generate();
        let issuer = MlDsa65CheckpointSigner::generate();
        let mgr = CellManager::new(root.path().join("state"))
            .with_verifying_keys(approver.public_key_hex(), issuer.public_key_hex());
        let _ = mgr.spawn(SpawnOptions {
            cell_id: "cell-esc".into(),
            agent_id: "deployer-1".into(),
            caw_profile: "restricted".into(),
            workspace: ws.clone(),
            workspace_lane: Some("prod".into()),
            caw_data_dir: None,
            caw_vars: Vec::new(),
        })?;

        let diff_sha = "2".repeat(64);
        let cp = mgr.freeze(
            "cell-esc",
            "chk-prod-1",
            "deploy:prod:apply",
            "high-risk production deploy",
            &diff_sha,
            300,
            Some(1_796_200_000),
        )?;
        assert_eq!(cp.status, CheckpointLifecycle::FrozenPending);
        assert_eq!(mgr.status("cell-esc")?.phase, CellPhase::Frozen);

        // Frozen cell MUST deny exec and deliver (unresolved ESCALATE never falls through to Allow).
        let exec_res = mgr.exec(
            "cell-esc",
            &root.path().join("caw"),
            &root.path().join("base"),
            &["echo".into(), "hi".into()],
            None,
        );
        assert!(exec_res.is_err());
        let deliver_res = mgr.deliver("cell-esc", "config.txt", &root.path().join("out.txt"));
        assert!(deliver_res.is_err());

        // Checkpoint inspection verifies integrity.
        let inspected = mgr.checkpoint("cell-esc", None)?;
        assert_eq!(inspected.checkpoint_sha256, cp.checkpoint_sha256);

        // Simulate staged side-effect mutation, then fail resume with mismatched diff -> automatic rollback!
        fs::write(ws.join("config.txt"), b"v2=mutated").map_err(|source| CoshellError::Io {
            path: "config.txt".into(),
            source,
        })?;
        fs::write(ws.join("staged-extra.txt"), b"uncommitted").map_err(|source| {
            CoshellError::Io {
                path: "staged-extra.txt".into(),
                source,
            }
        })?;
        let sig1 = approver
            .sign(&approval_transcript(
                "cell-esc",
                "chk-prod-1",
                &diff_sha,
                cp.expires_at_unix,
            ))
            .map_err(|e| CoshellError::AuditCorrupt(e.to_string()))?;
        let lease1_sig = issuer
            .sign(&ocap_lease_transcript(
                "cell-esc",
                "chk-prod-1",
                "ocap-lease-0001",
                1_796_200_200,
            ))
            .map_err(|e| CoshellError::AuditCorrupt(e.to_string()))?;
        let bad_resume = mgr.resume(
            "cell-esc",
            "chk-prod-1",
            &sig1,
            &"9".repeat(64),
            &SignedOcapLease {
                lease_id: "ocap-lease-0001".to_string(),
                signature_hex: lease1_sig,
                expires_at_unix: 1_796_200_200,
            },
            Some(1_796_200_010),
        );
        assert!(bad_resume.is_err());
        assert_eq!(
            fs::read(ws.join("config.txt")).map_err(|source| CoshellError::Io {
                path: "config.txt".into(),
                source,
            })?,
            b"v1=clean"
        );
        assert!(!ws.join("staged-extra.txt").exists());
        assert_eq!(
            mgr.checkpoint("cell-esc", Some("chk-prod-1"))?.status,
            CheckpointLifecycle::RolledBackDenied
        );

        // Freeze a second checkpoint and resume cleanly with signed approval + matching diff + signed OCap lease.
        let cp2 = mgr.freeze(
            "cell-esc",
            "chk-prod-2",
            "deploy:prod:apply",
            "approved production deploy",
            &diff_sha,
            300,
            Some(1_796_200_020),
        )?;
        assert_eq!(cp2.prev_checkpoint_sha256, cp.checkpoint_sha256);
        let sig2 = approver
            .sign(&approval_transcript(
                "cell-esc",
                "chk-prod-2",
                &diff_sha,
                cp2.expires_at_unix,
            ))
            .map_err(|e| CoshellError::AuditCorrupt(e.to_string()))?;
        let lease2_sig = issuer
            .sign(&ocap_lease_transcript(
                "cell-esc",
                "chk-prod-2",
                "ocap-lease-0002",
                1_796_200_220,
            ))
            .map_err(|e| CoshellError::AuditCorrupt(e.to_string()))?;
        let resumed = mgr.resume(
            "cell-esc",
            "chk-prod-2",
            &sig2,
            &diff_sha,
            &SignedOcapLease {
                lease_id: "ocap-lease-0002".to_string(),
                signature_hex: lease2_sig,
                expires_at_unix: 1_796_200_220,
            },
            Some(1_796_200_025),
        )?;
        assert_eq!(resumed.phase, CellPhase::Active);
        assert_eq!(
            resumed.active_ocap_lease_id.as_deref(),
            Some("ocap-lease-0002")
        );
        assert_eq!(
            mgr.checkpoint("cell-esc", Some("chk-prod-2"))?.status,
            CheckpointLifecycle::ApprovedResumed
        );

        // Audit chain remains 100 percent intact and frozen deliver logged cell.deliver.
        let (verified, counts) =
            crate::audit::verify_and_count_escalation_events(&mgr.audit_path("cell-esc"))?;
        assert!(verified >= 6);
        assert_eq!(counts.get("cell.freeze"), Some(&2));
        assert_eq!(counts.get("cell.rollback"), Some(&1));
        assert_eq!(counts.get("cell.resume"), Some(&1));
        assert_eq!(counts.get("cell.deliver"), Some(&1));
        Ok(())
    }

    #[test]
    fn aep_sec_050_synthetic_approval_rejected() -> Result<()> {
        let fault = std::env::var("AEP_SEC050_FAULT").as_deref() == Ok("1");
        let root = tempfile::tempdir().map_err(|source| CoshellError::Io {
            path: "tempdir".into(),
            source,
        })?;
        let ws = root.path().join("ws");
        fs::create_dir_all(&ws).map_err(|source| CoshellError::Io {
            path: "ws".into(),
            source,
        })?;
        let approver = aep_caw_dock::MlDsa65CheckpointSigner::generate();
        let issuer = aep_caw_dock::MlDsa65CheckpointSigner::generate();
        use aep_caw_runtime::checkpoint::CheckpointSigner;
        let mgr = CellManager::new(root.path().join("state"))
            .with_verifying_keys(approver.public_key_hex(), issuer.public_key_hex());
        mgr.spawn(SpawnOptions {
            cell_id: "cell-syn".into(),
            agent_id: "agent-1".into(),
            caw_profile: "restricted".into(),
            workspace: ws,
            workspace_lane: None,
            caw_data_dir: None,
            caw_vars: Vec::new(),
        })?;
        let diff = "4".repeat(64);
        mgr.freeze(
            "cell-syn",
            "chk-syn",
            "deploy:prod",
            "test",
            &diff,
            300,
            Some(100),
        )?;
        let res = mgr.resume(
            "cell-syn",
            "chk-syn",
            &"a".repeat(64),
            &diff,
            &SignedOcapLease {
                lease_id: "ocap-fake-0001".to_string(),
                signature_hex: "b".repeat(64),
                expires_at_unix: 200,
            },
            Some(110),
        );
        assert_eq!(matches!(res, Err(CoshellError::PolicyDenied(_))), !fault);
        Ok(())
    }

    #[test]
    fn aep_sec_050_unapproved_kubectl_delete_blocked() -> Result<()> {
        let fault = std::env::var("AEP_SEC050_FAULT").as_deref() == Ok("1");
        let root = tempfile::tempdir().map_err(|source| CoshellError::Io {
            path: "tempdir".into(),
            source,
        })?;
        let ws = root.path().join("ws");
        fs::create_dir_all(&ws).map_err(|source| CoshellError::Io {
            path: "ws".into(),
            source,
        })?;
        let mgr = CellManager::new(root.path().join("state"));
        mgr.spawn(SpawnOptions {
            cell_id: "cell-k8s".into(),
            agent_id: "agent-1".into(),
            caw_profile: "restricted".into(),
            workspace: ws,
            workspace_lane: None,
            caw_data_dir: None,
            caw_vars: Vec::new(),
        })?;
        let res = mgr.exec(
            "cell-k8s",
            &root.path().join("caw"),
            &root.path().join("base"),
            &["kubectl".into(), "delete".into(), "pod".into(), "x".into()],
            None,
        );
        assert_eq!(matches!(res, Err(CoshellError::PolicyDenied(_))), !fault);
        Ok(())
    }

    #[test]
    fn aep_sec_050_non_utf8_deliver_secret_blocked() -> Result<()> {
        let fault = std::env::var("AEP_SEC050_FAULT").as_deref() == Ok("1");
        let root = tempfile::tempdir().map_err(|source| CoshellError::Io {
            path: "tempdir".into(),
            source,
        })?;
        let ws = root.path().join("ws");
        fs::create_dir_all(&ws).map_err(|source| CoshellError::Io {
            path: "ws".into(),
            source,
        })?;
        let parts = ["AK", "IA", "IOSF", "ODNN", "7EXA", "MPLE"];
        let mut payload = vec![0xffu8, 0xfeu8];
        payload.extend_from_slice(format!("token={}", parts.concat()).as_bytes());
        fs::write(ws.join("leak.bin"), &payload).map_err(|source| CoshellError::Io {
            path: "leak.bin".into(),
            source,
        })?;
        let mgr = CellManager::new(root.path().join("state"));
        mgr.spawn(SpawnOptions {
            cell_id: "cell-bin".into(),
            agent_id: "agent-1".into(),
            caw_profile: "restricted".into(),
            workspace: ws,
            workspace_lane: None,
            caw_data_dir: None,
            caw_vars: Vec::new(),
        })?;
        let dest = root.path().join("out.bin");
        let res = mgr.deliver("cell-bin", "leak.bin", &dest);
        let blocked_by_scanner = matches!(
            &res,
            Err(CoshellError::PolicyDenied(msg)) if msg.contains("content scanner")
        );
        assert_eq!(blocked_by_scanner, !fault);
        assert!(!dest.exists());
        Ok(())
    }

    #[test]
    fn aep_sec_050_deliver_destination_symlink_rejected() -> Result<()> {
        let fault = std::env::var("AEP_SEC050_FAULT").as_deref() == Ok("1");
        let root = tempfile::tempdir().map_err(|source| CoshellError::Io {
            path: "tempdir".into(),
            source,
        })?;
        let ws = root.path().join("ws");
        fs::create_dir_all(&ws).map_err(|source| CoshellError::Io {
            path: "ws".into(),
            source,
        })?;
        fs::write(ws.join("clean.txt"), b"hello clean").map_err(|source| CoshellError::Io {
            path: "clean.txt".into(),
            source,
        })?;
        let mgr = CellManager::new(root.path().join("state"));
        let mut rec = mgr.spawn(SpawnOptions {
            cell_id: "cell-sym".into(),
            agent_id: "agent-1".into(),
            caw_profile: "restricted".into(),
            workspace: ws,
            workspace_lane: None,
            caw_data_dir: None,
            caw_vars: Vec::new(),
        })?;
        evaluate_and_advance(
            &rec.cell_id,
            &rec.agent_id,
            ACT_EXEC,
            serde_json::json!({ "command": ["true"] }),
            &mut rec.dynaep,
        )?;
        mgr.save_record(&rec)?;

        let victim = root.path().join("victim.txt");
        fs::write(&victim, b"untouched").map_err(|source| CoshellError::Io {
            path: "victim.txt".into(),
            source,
        })?;
        let link = root.path().join("dest-link.txt");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&victim, &link).map_err(|source| CoshellError::Io {
            path: "dest-link.txt".into(),
            source,
        })?;
        let res = mgr.deliver("cell-sym", "clean.txt", &link);
        #[cfg(unix)]
        {
            assert_eq!(
                matches!(res, Err(CoshellError::WorkspaceViolation(_))),
                !fault
            );
            assert_eq!(fs::read(&victim).unwrap_or_default(), b"untouched");
        }
        Ok(())
    }

    #[test]
    fn aep_sec_050_cross_action_replay_wrong_key_and_symlink_artifact_rejected() -> Result<()> {
        use crate::caw::{approval_transcript, ocap_lease_transcript};
        use aep_caw_dock::MlDsa65CheckpointSigner;
        use aep_caw_runtime::checkpoint::CheckpointSigner;

        let root = tempfile::tempdir().map_err(|source| CoshellError::Io {
            path: "tempdir".into(),
            source,
        })?;
        let ws = root.path().join("ws");
        fs::create_dir_all(&ws).map_err(|source| CoshellError::Io {
            path: "ws".into(),
            source,
        })?;
        fs::write(ws.join("real.txt"), b"ok").map_err(|source| CoshellError::Io {
            path: "real.txt".into(),
            source,
        })?;
        let approver = MlDsa65CheckpointSigner::generate();
        let rogue = MlDsa65CheckpointSigner::generate();
        let issuer = MlDsa65CheckpointSigner::generate();
        let mgr = CellManager::new(root.path().join("state"))
            .with_verifying_keys(approver.public_key_hex(), issuer.public_key_hex());

        // Forbidden LD_PRELOAD variable is refused on spawn.
        assert!(matches!(
            mgr.spawn(SpawnOptions {
                cell_id: "cell-badvar".into(),
                agent_id: "agent-1".into(),
                caw_profile: "restricted".into(),
                workspace: ws.clone(),
                workspace_lane: None,
                caw_data_dir: None,
                caw_vars: vec![("LD_PRELOAD".into(), "/tmp/evil.so".into())],
            }),
            Err(CoshellError::PolicyDenied(_))
        ));

        mgr.spawn(SpawnOptions {
            cell_id: "cell-r2".into(),
            agent_id: "agent-1".into(),
            caw_profile: "restricted".into(),
            workspace: ws.clone(),
            workspace_lane: None,
            caw_data_dir: None,
            caw_vars: Vec::new(),
        })?;

        let now = now_ms() / 1000;
        let diff = "5".repeat(64);
        let cp_rogue = mgr.freeze(
            "cell-r2",
            "chk-rogue",
            "deploy:prod",
            "t",
            &diff,
            300,
            Some(now),
        )?;
        let rogue_sig = rogue
            .sign(&approval_transcript(
                "cell-r2",
                "chk-rogue",
                &diff,
                cp_rogue.expires_at_unix,
            ))
            .map_err(|e| CoshellError::AuditCorrupt(e.to_string()))?;
        let good_lease_sig = issuer
            .sign(&ocap_lease_transcript(
                "cell-r2",
                "chk-rogue",
                "ocap-r2-0001",
                now + 200,
            ))
            .map_err(|e| CoshellError::AuditCorrupt(e.to_string()))?;
        assert!(matches!(
            mgr.resume(
                "cell-r2",
                "chk-rogue",
                &rogue_sig,
                &diff,
                &SignedOcapLease {
                    lease_id: "ocap-r2-0001".into(),
                    signature_hex: good_lease_sig,
                    expires_at_unix: now + 200,
                },
                Some(now + 1),
            ),
            Err(CoshellError::PolicyDenied(_))
        ));

        // Valid signed deploy approval must not authorize kubectl delete, and consumes on one deploy.
        let cp_ok = mgr.freeze(
            "cell-r2",
            "chk-ok",
            "deploy:prod:apply",
            "t",
            &diff,
            300,
            Some(now + 2),
        )?;
        let ok_sig = approver
            .sign(&approval_transcript(
                "cell-r2",
                "chk-ok",
                &diff,
                cp_ok.expires_at_unix,
            ))
            .map_err(|e| CoshellError::AuditCorrupt(e.to_string()))?;
        let ok_lease_sig = issuer
            .sign(&ocap_lease_transcript(
                "cell-r2",
                "chk-ok",
                "ocap-r2-0002",
                now + 250,
            ))
            .map_err(|e| CoshellError::AuditCorrupt(e.to_string()))?;
        mgr.resume(
            "cell-r2",
            "chk-ok",
            &ok_sig,
            &diff,
            &SignedOcapLease {
                lease_id: "ocap-r2-0002".into(),
                signature_hex: ok_lease_sig,
                expires_at_unix: now + 250,
            },
            Some(now + 3),
        )?;
        assert!(matches!(
            mgr.exec(
                "cell-r2",
                &root.path().join("caw"),
                &root.path().join("base"),
                &["kubectl".into(), "delete".into(), "pod".into(), "p".into()],
                None,
            ),
            Err(CoshellError::PolicyDenied(_))
        ));
        assert!(mgr.status("cell-r2")?.active_ocap_lease_id.is_some());
        assert!(matches!(
            mgr.exec(
                "cell-r2",
                &root.path().join("caw"),
                &root.path().join("base"),
                &["deploy".into(), "prod".into()],
                None,
            ),
            Err(CoshellError::CawRuntime(_))
        ));
        assert!(mgr.status("cell-r2")?.active_ocap_lease_id.is_none());
        assert!(matches!(
            mgr.exec(
                "cell-r2",
                &root.path().join("caw"),
                &root.path().join("base"),
                &["deploy".into(), "prod".into()],
                None,
            ),
            Err(CoshellError::PolicyDenied(_))
        ));

        // Symlink artifact inside workspace pointing to real.txt is also refused by deliver.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(ws.join("real.txt"), ws.join("alias.txt")).map_err(
                |source| CoshellError::Io {
                    path: "alias.txt".into(),
                    source,
                },
            )?;
            assert!(matches!(
                mgr.deliver("cell-r2", "alias.txt", &root.path().join("out.txt")),
                Err(CoshellError::WorkspaceViolation(_))
            ));
        }

        // Unpinned manager without state_root key files denies resume (DENY on miss).
        let unpinned = CellManager::new(root.path().join("state"));
        #[cfg(unix)]
        let _ = fs::remove_file(ws.join("alias.txt"));
        mgr.freeze(
            "cell-r2",
            "chk-nokey",
            "deploy:prod",
            "t",
            &diff,
            300,
            Some(now + 4),
        )?;
        assert!(matches!(
            unpinned.resume(
                "cell-r2",
                "chk-nokey",
                &ok_sig,
                &diff,
                &SignedOcapLease {
                    lease_id: "ocap-r2-0003".into(),
                    signature_hex: "c".repeat(128),
                    expires_at_unix: now + 260,
                },
                Some(now + 5),
            ),
            Err(CoshellError::PolicyDenied(_))
        ));
        Ok(())
    }
}
