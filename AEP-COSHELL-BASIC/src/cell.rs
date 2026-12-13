//! Minimal bounded session cell manager for COSHELL Basic.
//!
//! Coordinates cell lifecycle (`spawn`, `exec`, `deliver`, `status`, `terminate`)
//! across `workspace`, `dynaep`, `caw` and `audit` with clean teardown guarantees.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::audit::{
    append_audit_entry, append_escalation_audit_entry, verify_audit_chain, GENESIS_HASH,
};
use crate::caw::{
    copy_tree_clean, create_caw_session, exec_in_caw_sandbox, normalize_sha256_hex_64,
    resolve_escalation_verdict, restore_tree_from_snapshot, scan_text_admit,
    validate_ocap_lease_handle, EscalationVerdict,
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
}

impl CellManager {
    /// Opens or initializes a `CellManager` under `state_root`.
    pub fn new(state_root: impl Into<PathBuf>) -> Self {
        Self {
            state_root: state_root.into(),
        }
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
        fs::create_dir_all(&dir).map_err(|source| CoshellError::Io {
            path: dir.display().to_string(),
            source,
        })?;
        let path = self.manifest_path(&record.cell_id);
        let bytes = serde_json::to_vec_pretty(record)?;
        let tmp = dir.join("cell.json.tmp");
        fs::write(&tmp, bytes).map_err(|source| CoshellError::Io {
            path: tmp.display().to_string(),
            source,
        })?;
        fs::rename(&tmp, &path).map_err(|source| CoshellError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Ok(())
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

        let bytes = fs::read(&canonical).map_err(|source| CoshellError::Io {
            path: canonical.display().to_string(),
            source,
        })?;
        if let Ok(text) = std::str::from_utf8(&bytes) {
            if let Err(err) = scan_text_admit(text) {
                let _ = append_audit_entry(
                    &self.audit_path(cell_id),
                    cell_id,
                    "cell.deliver",
                    "deny",
                    &err.to_string(),
                );
                return Err(err);
            }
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

        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent).map_err(|source| CoshellError::Io {
                path: parent.display().to_string(),
                source,
            })?;
        }
        fs::write(destination, &bytes).map_err(|source| CoshellError::Io {
            path: destination.display().to_string(),
            source,
        })?;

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
        fs::create_dir_all(&dir).map_err(|source| CoshellError::Io {
            path: dir.display().to_string(),
            source,
        })?;
        let path = self.checkpoint_path(&cp.cell_id, &cp.checkpoint_id);
        let tmp = dir.join(format!("{}.json.tmp", cp.checkpoint_id));
        let bytes = serde_json::to_vec_pretty(cp)?;
        fs::write(&tmp, bytes).map_err(|source| CoshellError::Io {
            path: tmp.display().to_string(),
            source,
        })?;
        fs::rename(&tmp, &path).map_err(|source| CoshellError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Ok(())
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

    /// Resumes a frozen cell with one scoped opaque OCap lease handle strictly when the
    /// verified human approval digest, `dry_run_diff_sha256` and deadline all pass.
    /// On expiry, diff mismatch or invalid approval, automatically rolls back to the
    /// pre-freeze snapshot with 0 committed mutations and returns `PolicyDenied`.
    #[allow(clippy::too_many_arguments)]
    pub fn resume(
        &self,
        cell_id: &str,
        checkpoint_id: &str,
        approval_digest: &str,
        presented_diff_sha256: &str,
        ocap_lease_id: &str,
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
        let gate_check = resolve_escalation_verdict(
            EscalationVerdict::Escalate,
            Some(approval_digest),
            &cp.dry_run_diff_sha256,
            Some(presented_diff_sha256),
            cp.expires_at_unix,
            now_unix,
        );
        let lease_check = validate_ocap_lease_handle(ocap_lease_id);

        if let Err(err) = gate_check.and_then(|()| lease_check.map(|_| ())) {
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

        let clean_approval = normalize_sha256_hex_64("approval_digest", approval_digest)?;
        let clean_lease = validate_ocap_lease_handle(ocap_lease_id)?;

        cp.status = CheckpointLifecycle::ApprovedResumed;
        cp.approval_digest = Some(clean_approval.clone());
        cp.ocap_lease_id = Some(clean_lease.clone());
        self.save_checkpoint(&cp)?;

        record.phase = CellPhase::Active;
        record.active_checkpoint_id = None;
        record.active_ocap_lease_id = Some(clean_lease.clone());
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

        let mgr = CellManager::new(root.path().join("state"));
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
        let approval_sha = "a".repeat(64);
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
        let bad_resume = mgr.resume(
            "cell-esc",
            "chk-prod-1",
            &approval_sha,
            &"9".repeat(64),
            "ocap-lease-0001",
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

        // Freeze a second checkpoint and resume cleanly with valid approval + matching diff + OCap lease.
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
        let resumed = mgr.resume(
            "cell-esc",
            "chk-prod-2",
            &approval_sha,
            &diff_sha,
            "ocap-lease-0002",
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

        // Audit chain remains 100 percent intact across all freeze/deny/rollback/resume events.
        let (verified, counts) =
            crate::audit::verify_and_count_escalation_events(&mgr.audit_path("cell-esc"))?;
        assert!(verified >= 6);
        assert_eq!(counts.get("cell.freeze"), Some(&2));
        assert_eq!(counts.get("cell.rollback"), Some(&1));
        assert_eq!(counts.get("cell.resume"), Some(&1));
        Ok(())
    }
}
