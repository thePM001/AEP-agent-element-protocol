//! Disk-backed durable rollback compensation journal coupled to Strand A and Strand B.
//!
//! Persists `CompensationPlan` records to disk with canonical snapshot digests, emits
//! explicit `action:rollback` vertices on Strand A linked via `compensates_vertex_id`
//! and seals verified rollbacks with a Strand B `rollback_audit` vertex.

use crate::canonical::{canonical_json_string, sha256_hex};
use crate::crypto::WitnessSignature;
use crate::helix::{
    EntryAppendInput, HelicalLedger, HelixError, VerificationKind, VerificationRungInput,
    VerificationVertex,
};
use crate::store::{resolve_contained_path, StoreError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;

static ROLLBACK_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Error)]
pub enum RollbackError {
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("helix error: {0}")]
    Helix(#[from] HelixError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("no compensation plan found for action {0}")]
    PlanNotFound(String),
    #[error("no compensation action defined for tool {0}")]
    NoCompensationAction(String),
    #[error("compensation executor failed for action {0} (DENY on miss)")]
    ExecutorFailed(String),
    #[error("snapshot digest mismatch for action {0} (DENY on miss)")]
    SnapshotMismatch(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompensationBackup {
    pub path: String,
    pub content: String,
    pub snapshot_hash: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompensationPlan {
    pub action_id: String,
    pub tool: String,
    pub target_vertex_id: String,
    pub original_input: Value,
    pub compensation_action: Option<Value>,
    pub backup: CompensationBackup,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RollbackReceipt {
    pub action_id: String,
    pub compensated_vertex_id: String,
    pub rollback_vertex_id: String,
    pub audit_verif_id: String,
    pub snapshot_hash: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedPlans {
    plans: BTreeMap<String, CompensationPlan>,
    order: Vec<String>,
}

/// Execution options for a durable rollback coupled to Strand A and Strand B.
#[derive(Debug, Clone)]
pub struct RollbackExecutionOptions {
    pub actor_id: String,
    pub witness_id: String,
    pub ts: String,
    pub signatures: Vec<WitnessSignature>,
}

/// Disk-backed compensation journal per session.
#[derive(Debug, Clone)]
pub struct DurableRollbackJournal {
    file_path: PathBuf,
}

impl DurableRollbackJournal {
    pub fn open(dir: impl AsRef<Path>, session_id: &str) -> Result<Self, RollbackError> {
        let file_path = resolve_contained_path(dir.as_ref(), session_id, ".rollback.json")?;
        Ok(Self { file_path })
    }

    fn lock_journal(&self) -> Result<File, RollbackError> {
        let name = self
            .file_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("rollback");
        let lock_path = self.file_path.with_file_name(format!(".{name}.lock"));
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .mode(0o600);
        }
        let file = opts.open(&lock_path)?;
        file.lock()?;
        Ok(file)
    }

    fn load_state(&self) -> Result<PersistedPlans, RollbackError> {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let mut file = match opts.open(&self.file_path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(PersistedPlans::default());
            }
            Err(e) => return Err(RollbackError::Io(e)),
        };
        if !file.metadata()?.is_file() {
            return Err(RollbackError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "rollback journal path is not a regular file",
            )));
        }
        let mut raw = String::new();
        file.read_to_string(&mut raw)?;
        if raw.trim().is_empty() {
            return Ok(PersistedPlans::default());
        }
        Ok(serde_json::from_str(&raw)?)
    }

    fn save_state(&self, state: &PersistedPlans) -> Result<(), RollbackError> {
        if let Ok(meta) = fs::symlink_metadata(&self.file_path) {
            if meta.file_type().is_symlink() {
                return Err(RollbackError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "refusing to overwrite symlink rollback journal",
                )));
            }
        }
        let name = self
            .file_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("rollback");
        let seq = ROLLBACK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = self
            .file_path
            .with_file_name(format!(".{name}.tmp.{}.{seq}", std::process::id()));
        let body = serde_json::to_string_pretty(state)?;
        let write_res = (|| -> std::io::Result<()> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                f.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            writeln!(f, "{body}")?;
            f.sync_all()
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(RollbackError::Io(e));
        }
        if let Err(e) = fs::rename(&tmp, &self.file_path) {
            let _ = fs::remove_file(&tmp);
            return Err(RollbackError::Io(e));
        }
        Ok(())
    }

    /// Build a canonical AEP compensation plan bound to a specific Strand A `target_vertex_id`.
    pub fn build_plan(
        action_id: impl Into<String>,
        tool: impl Into<String>,
        target_vertex_id: impl Into<String>,
        original_input: Value,
        compensation_action: Option<Value>,
        backup_path: impl Into<String>,
        backup_payload: &Value,
    ) -> Result<CompensationPlan, RollbackError> {
        let content = canonical_json_string(backup_payload)?;
        let snapshot_hash = sha256_hex(content.as_bytes());
        Ok(CompensationPlan {
            action_id: action_id.into(),
            tool: tool.into(),
            target_vertex_id: target_vertex_id.into(),
            original_input,
            compensation_action,
            backup: CompensationBackup {
                path: backup_path.into(),
                content,
                snapshot_hash,
            },
        })
    }

    /// Persist a compensation plan durably to disk under an exclusive advisory lock.
    pub fn record_plan(&self, plan: CompensationPlan) -> Result<(), RollbackError> {
        let _guard = self.lock_journal()?;
        let mut state = self.load_state()?;
        let id = plan.action_id.clone();
        state.plans.insert(id.clone(), plan);
        if !state.order.iter().any(|x| x == &id) {
            state.order.push(id);
        }
        self.save_state(&state)
    }

    pub fn get_plan(&self, action_id: &str) -> Result<Option<CompensationPlan>, RollbackError> {
        let state = self.load_state()?;
        Ok(state.plans.get(action_id).cloned())
    }

    pub fn pending_count(&self) -> Result<usize, RollbackError> {
        Ok(self.load_state()?.plans.len())
    }

    /// Execute a compensation via an explicit caller executor (DENY on miss: zero silent no-op success),
    /// verify the snapshot digest, append a causal Strand A `action:rollback` vertex and seal a
    /// Strand B `rollback_audit` vertex.
    pub fn execute_rollback<F>(
        &self,
        action_id: &str,
        ledger: &mut HelicalLedger,
        opts: RollbackExecutionOptions,
        executor: F,
    ) -> Result<(RollbackReceipt, VerificationVertex), RollbackError>
    where
        F: FnOnce(&Value, &CompensationPlan) -> bool,
    {
        let _guard = self.lock_journal()?;
        let mut state = self.load_state()?;
        let Some(plan) = state.plans.get(action_id).cloned() else {
            return Err(RollbackError::PlanNotFound(action_id.to_string()));
        };
        let Some(ref comp_action) = plan.compensation_action else {
            return Err(RollbackError::NoCompensationAction(plan.tool.clone()));
        };

        // Verify snapshot digest integrity before executing compensation.
        let recomputed = sha256_hex(plan.backup.content.as_bytes());
        if recomputed != plan.backup.snapshot_hash {
            return Err(RollbackError::SnapshotMismatch(action_id.to_string()));
        }

        if !executor(comp_action, &plan) {
            return Err(RollbackError::ExecutorFailed(action_id.to_string()));
        }

        let ts_str = opts.ts;
        let mut parents = ledger.entry_tips();
        if !parents.contains(&plan.target_vertex_id) {
            parents.push(plan.target_vertex_id.clone());
        }
        let rollback_entry = ledger.append_entry(EntryAppendInput {
            ts: ts_str.clone(),
            actor_id: opts.actor_id,
            entry_type: "action:rollback".into(),
            parents: Some(parents),
            anchor_verif_id: None,
            compensates_vertex_id: Some(plan.target_vertex_id.clone()),
            data: json!({
                "action_id": plan.action_id,
                "compensation_action": comp_action,
                "compensation_executed": true,
                "snapshot_hash": plan.backup.snapshot_hash,
                "tool": plan.tool,
            }),
            state_ref: None,
            tokens: None,
            cost: None,
            policy_scope_hash: None,
        })?;

        let audit_verif = ledger.seal_verification_rung(VerificationRungInput {
            ts: ts_str,
            kind: VerificationKind::RollbackAudit,
            witness_id: opts.witness_id,
            entry_frontier: None,
            verif_parents: None,
            metadata: json!({
                "action_id": plan.action_id,
                "compensated_vertex_id": plan.target_vertex_id,
                "rollback_vertex_id": rollback_entry.vertex_id,
                "snapshot_hash": plan.backup.snapshot_hash,
            }),
            signatures: opts.signatures,
        })?;

        state.plans.remove(action_id);
        state.order.retain(|x| x != action_id);
        self.save_state(&state)?;

        let receipt = RollbackReceipt {
            action_id: plan.action_id,
            compensated_vertex_id: plan.target_vertex_id,
            rollback_vertex_id: rollback_entry.vertex_id,
            audit_verif_id: audit_verif.verif_id.clone(),
            snapshot_hash: plan.backup.snapshot_hash,
        };
        Ok((receipt, audit_verif))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helix::HelixVerifyOptions;

    #[test]
    fn durable_rollback_persists_across_reopen_and_seals_audit_rung() {
        let tmp = tempfile::tempdir().ok();
        assert!(tmp.is_some());
        let Some(td) = tmp else { return };

        let mut ledger = HelicalLedger::new("sess-rb", None).ok();
        assert!(ledger.is_some());
        let Some(ref mut l) = ledger else { return };

        let target = l
            .append_entry(EntryAppendInput {
                ts: "2026-12-02T08:00:00.000Z".into(),
                actor_id: "agent-rb".into(),
                entry_type: "action:result".into(),
                parents: None,
                anchor_verif_id: None,
                compensates_vertex_id: None,
                data: json!({"created": "EL-1"}),
                state_ref: None,
                tokens: None,
                cost: None,
                policy_scope_hash: None,
            })
            .ok();
        assert!(target.is_some());
        let Some(tv) = target else { return };

        let j1 = DurableRollbackJournal::open(td.path(), "sess-rb").ok();
        assert!(j1.is_some());
        if let Some(j) = j1 {
            let plan = DurableRollbackJournal::build_plan(
                "act-1",
                "aep:create_element",
                tv.vertex_id.clone(),
                json!({"id": "EL-1"}),
                Some(json!({"tool": "aep:delete_element", "input": {"id": "EL-1"}})),
                "aep:element:EL-1",
                &json!({"id": "EL-1"}),
            );
            assert!(plan.is_ok());
            if let Ok(p) = plan {
                assert!(j.record_plan(p).is_ok());
            }
        }

        // Re-open journal from disk (proving crash durability).
        let j2 = DurableRollbackJournal::open(td.path(), "sess-rb").ok();
        assert!(j2.is_some());
        if let Some(j) = j2 {
            assert_eq!(j.pending_count().ok(), Some(1));
            let res = j.execute_rollback(
                "act-1",
                l,
                RollbackExecutionOptions {
                    actor_id: "agent-rb".into(),
                    witness_id: "rollback-auditor".into(),
                    ts: "2026-12-02T08:01:00.000Z".into(),
                    signatures: Vec::new(),
                },
                |_action, _plan| true,
            );
            assert!(res.is_ok());
            assert_eq!(j.pending_count().ok(), Some(0));
            assert!(l.verify_helix(&HelixVerifyOptions::default()).valid);
        }
    }

    #[cfg(unix)]
    #[test]
    fn aep_sec_060_symlink_rollback_refused() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let Ok(td) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let victim = td.path().join("victim.json");
        assert!(fs::write(&victim, b"{\"plans\":{}}").is_ok());
        assert!(fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).is_ok());
        let Ok(journal) = DurableRollbackJournal::open(td.path(), "sess-link") else {
            panic!("open journal");
        };
        let target = td.path().join("sess-link.rollback.json");
        assert!(symlink(&victim, &target).is_ok());
        assert!(journal.pending_count().is_err());
    }
}
