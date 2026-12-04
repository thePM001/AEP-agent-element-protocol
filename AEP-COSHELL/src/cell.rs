//! Minimal bounded session cell manager for Basic COSHELL.
//!
//! Coordinates cell lifecycle (`spawn`, `exec`, `deliver`, `status`, `terminate`)
//! across `workspace`, `dynaep`, `caw` and `audit` with clean teardown guarantees.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::audit::{append_audit_entry, verify_audit_chain};
use crate::caw::{create_caw_session, exec_in_caw_sandbox, scan_text_admit};
use crate::dynaep::{
    evaluate_and_advance, PersistedDynAepState, ACT_DELIVER, ACT_EXEC, ACT_SPAWN, ACT_TERMINATE,
};
use crate::workspace::{validate_and_bind_workspace, validate_cell_id, WorkspaceBinding};
use crate::{CoshellError, Result};

/// Lifecycle phase of a bounded Basic COSHELL session cell.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CellPhase {
    /// Active cell ready for bounded execution and artifact delivery.
    Active,
    /// Terminated cell whose execution plane is closed.
    Terminated,
}

/// Persisted manifest for one Basic COSHELL session cell.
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

/// Options for spawning a new Basic COSHELL cell.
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

/// Manages bounded Basic COSHELL session cells rooted at `state_root`.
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
}
