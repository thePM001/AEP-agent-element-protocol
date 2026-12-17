//! Signed gVisor pause-resume hibernation (`0.0` MiB live sandbox RAM while ESCALATE-frozen)
//! and isolated one-to-many parallel branching for COSHELL Basic cells backed by real
//! FIPS 204 ML-DSA-65 signatures (`aep_caw_dock::MlDsa65CheckpointSigner`).

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use aep_caw_dock::MlDsa65CheckpointSigner;
use aep_caw_runtime::checkpoint::{
    branch_from_snapshot, pause_session, resume_session, snapshot_session,
    verify_checkpoint_bundle, BranchReceipt, CheckpointManifest, CheckpointSigner, ResumeReceipt,
};
use serde::{Deserialize, Serialize};

use crate::audit::append_audit_entry;
use crate::cell::{CellManager, CellPhase, CellRecord, SpawnOptions};
use crate::workspace::validate_cell_id;
use crate::{CoshellError, Result};

/// Receipt emitted after hibernating an active or ESCALATE-frozen cell to `0.0` MiB sandbox RAM.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HibernationReceipt {
    /// Hibernated cell identifier.
    pub cell_id: String,
    /// Checkpoint identifier under `<cell_dir>/hibernated/<checkpoint_id>`.
    pub checkpoint_id: String,
    /// Signed bundle directory persisted on disk.
    pub bundle_dir: PathBuf,
    /// Resident live sandbox RAM after pause (strictly `0.0` MiB).
    pub live_sandbox_ram_mib: f64,
    /// Deterministic SHA-256 over the captured workspace tree.
    pub workspace_tree_sha256: String,
    /// Pinned FIPS 204 ML-DSA-65 verifying key hex.
    pub signer_public_key_hex: String,
    /// Audit sequence number binding this hibernation in the hash chain.
    pub audit_seq: u64,
}

/// Receipt emitted after spawning a new governed COSHELL cell from an immutable signed snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchedCellReceipt {
    /// Parent source cell identifier.
    pub parent_cell_id: String,
    /// Parent immutable snapshot identifier.
    pub parent_snapshot_id: String,
    /// Newly spawned isolated branch cell record.
    pub branch_cell: CellRecord,
    /// Underlying signed branch lineage receipt from `aep-caw-runtime`.
    pub branch_receipt: BranchReceipt,
    /// Audit sequence number recorded on the parent cell's hash-chained audit trail.
    pub parent_audit_seq: u64,
}

/// Hibernation and one-to-many parallel branch coordinator bound to a [`CellManager`].
#[derive(Debug, Clone)]
pub struct CoshellHibernator<'a> {
    manager: &'a CellManager,
}

impl<'a> CoshellHibernator<'a> {
    /// Creates a hibernator coordinator for `manager`.
    pub fn new(manager: &'a CellManager) -> Self {
        Self { manager }
    }

    fn cell_root(&self, cell_id: &str) -> PathBuf {
        self.manager.state_root().join("cells").join(cell_id)
    }

    fn load_signer(&self, cell_id: &str) -> Result<MlDsa65CheckpointSigner> {
        MlDsa65CheckpointSigner::load_or_create(&self.cell_root(cell_id), "hibernate-signer.seed")
            .map_err(|e| CoshellError::AuditCorrupt(e.to_string()))
    }

    /// Hibernates an active or ESCALATE-frozen cell into a signed FIPS 204 ML-DSA-65 bundle
    /// consuming `0.0` MiB live sandbox RAM while waiting for human approval or resume.
    pub fn hibernate_cell(&self, cell_id: &str, checkpoint_id: &str) -> Result<HibernationReceipt> {
        validate_cell_id(cell_id)?;
        validate_cell_id(checkpoint_id)?;
        let record = self.manager.status(cell_id)?;
        if record.phase == CellPhase::Terminated {
            return Err(CoshellError::PolicyDenied(format!(
                "cell {cell_id} is terminated and cannot be hibernated"
            )));
        }

        let signer = self.load_signer(cell_id)?;
        let bundle_dir = self
            .cell_root(cell_id)
            .join("hibernated")
            .join(checkpoint_id);
        let pause = pause_session(
            cell_id,
            checkpoint_id,
            &record.workspace.tree_digest_sha256,
            &record.workspace.workspace_root,
            &bundle_dir,
            None,
            &signer,
            None,
        )
        .map_err(|e| CoshellError::CawRuntime(e.to_string()))?;

        let audit = append_audit_entry(
            &self.manager.audit_path(cell_id),
            cell_id,
            "cell.hibernate",
            "allow",
            &format!(
                "checkpoint={checkpoint_id} sha256={} live_sandbox_ram_mib={:.1}",
                pause.manifest.workspace_tree_sha256, pause.live_sandbox_ram_mib
            ),
        )?;

        Ok(HibernationReceipt {
            cell_id: cell_id.to_string(),
            checkpoint_id: checkpoint_id.to_string(),
            bundle_dir,
            live_sandbox_ram_mib: pause.live_sandbox_ram_mib,
            workspace_tree_sha256: pause.manifest.workspace_tree_sha256,
            signer_public_key_hex: pause.manifest.signer_public_key_hex,
            audit_seq: audit.seq,
        })
    }

    /// Verifies SHA-256 tree digests and FIPS 204 ML-DSA-65 signature BEFORE restoring a cell.
    pub fn resume_hibernated_cell(
        &self,
        cell_id: &str,
        checkpoint_id: &str,
    ) -> Result<ResumeReceipt> {
        validate_cell_id(cell_id)?;
        validate_cell_id(checkpoint_id)?;
        let record = self.manager.status(cell_id)?;
        if record.phase == CellPhase::Terminated {
            return Err(CoshellError::PolicyDenied(format!(
                "cell {cell_id} is terminated and cannot be resumed"
            )));
        }
        let signer = self.load_signer(cell_id)?;
        let bundle_dir = self
            .cell_root(cell_id)
            .join("hibernated")
            .join(checkpoint_id);
        let receipt = resume_session(
            &bundle_dir,
            &record.workspace.workspace_root,
            Some(signer.public_key_hex()),
            &signer,
            None,
            None,
        )
        .map_err(|e| CoshellError::AuditCorrupt(e.to_string()))?;

        append_audit_entry(
            &self.manager.audit_path(cell_id),
            cell_id,
            "cell.hibernate_resume",
            "allow",
            &format!(
                "checkpoint={checkpoint_id} sha256={} files={}",
                receipt.restored_tree_sha256, receipt.restored_files
            ),
        )?;
        Ok(receipt)
    }

    /// Captures a signed immutable snapshot of a cell for one-to-many parallel branching.
    pub fn snapshot_cell(&self, cell_id: &str, snapshot_id: &str) -> Result<CheckpointManifest> {
        validate_cell_id(cell_id)?;
        validate_cell_id(snapshot_id)?;
        let record = self.manager.status(cell_id)?;
        if record.phase == CellPhase::Terminated {
            return Err(CoshellError::PolicyDenied(format!(
                "cell {cell_id} is terminated and cannot be snapshotted"
            )));
        }
        let signer = self.load_signer(cell_id)?;
        let snap_dir = self
            .cell_root(cell_id)
            .join("immutable-snapshots")
            .join(snapshot_id);
        let manifest = snapshot_session(
            cell_id,
            snapshot_id,
            &record.workspace.tree_digest_sha256,
            &record.workspace.workspace_root,
            &snap_dir,
            None,
            &signer,
            None,
        )
        .map_err(|e| CoshellError::CawRuntime(e.to_string()))?;

        append_audit_entry(
            &self.manager.audit_path(cell_id),
            cell_id,
            "cell.snapshot",
            "allow",
            &format!(
                "snapshot={snapshot_id} sha256={} alg={}",
                manifest.workspace_tree_sha256, manifest.signer_algorithm
            ),
        )?;
        Ok(manifest)
    }

    /// Spawns a brand-new isolated COSHELL cell branched from a verified immutable snapshot.
    /// Leaves the immutable parent snapshot 100% untouched for parallel sibling branches.
    pub fn branch_cell(
        &self,
        parent_cell_id: &str,
        snapshot_id: &str,
        new_cell_id: &str,
        new_workspace: &Path,
        caw_data_dir: Option<&Path>,
    ) -> Result<BranchedCellReceipt> {
        validate_cell_id(parent_cell_id)?;
        validate_cell_id(snapshot_id)?;
        validate_cell_id(new_cell_id)?;

        let parent = self.manager.status(parent_cell_id)?;
        let signer = self.load_signer(parent_cell_id)?;
        let snap_dir = self
            .cell_root(parent_cell_id)
            .join("immutable-snapshots")
            .join(snapshot_id);
        let branch_meta = self
            .cell_root(parent_cell_id)
            .join("branches")
            .join(new_cell_id);

        let branch_receipt = branch_from_snapshot(
            &snap_dir,
            new_cell_id,
            new_workspace,
            &branch_meta,
            Some(signer.public_key_hex()),
            &signer,
            None,
        )
        .map_err(|e| CoshellError::AuditCorrupt(e.to_string()))?;

        let branch_cell = self.manager.spawn(SpawnOptions {
            cell_id: new_cell_id.to_string(),
            agent_id: parent.agent_id.clone(),
            caw_profile: parent.caw_profile.clone(),
            workspace: new_workspace.to_path_buf(),
            workspace_lane: Some(format!("branch-{new_cell_id}")),
            caw_data_dir: caw_data_dir
                .map(Path::to_path_buf)
                .or_else(|| parent.caw_data_dir.clone()),
            caw_vars: Vec::new(),
        })?;

        let parent_audit = append_audit_entry(
            &self.manager.audit_path(parent_cell_id),
            parent_cell_id,
            "cell.branch",
            "allow",
            &format!(
                "snapshot={snapshot_id} branch_cell={new_cell_id} sha256={}",
                branch_receipt.parent_snapshot_tree_sha256
            ),
        )?;

        Ok(BranchedCellReceipt {
            parent_cell_id: parent_cell_id.to_string(),
            parent_snapshot_id: snapshot_id.to_string(),
            branch_cell,
            branch_receipt,
            parent_audit_seq: parent_audit.seq,
        })
    }

    /// Re-verifies a stored immutable snapshot bundle against the cell's pinned ML-DSA-65 key.
    pub fn verify_snapshot(&self, cell_id: &str, snapshot_id: &str) -> Result<CheckpointManifest> {
        validate_cell_id(cell_id)?;
        validate_cell_id(snapshot_id)?;
        let signer = self.load_signer(cell_id)?;
        let snap_dir = self
            .cell_root(cell_id)
            .join("immutable-snapshots")
            .join(snapshot_id);
        verify_checkpoint_bundle(&snap_dir, Some(signer.public_key_hex()), &signer)
            .map_err(|e| CoshellError::AuditCorrupt(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn escalate_frozen_cell_hibernates_at_zero_ram_and_refuses_tamper() {
        let tmp = TempDir::new();
        assert!(tmp.is_ok());
        let Ok(tmp) = tmp else { return };
        let state = tmp.path().join("state");
        let ws = tmp.path().join("ws-main");
        let _ = fs::create_dir_all(&ws);
        let _ = fs::write(ws.join("draft.rs"), b"pub fn answer() -> u32 { 42 }\n");

        let mgr = CellManager::new(&state);
        let spawned = mgr.spawn(SpawnOptions {
            cell_id: "cell-esc-01".to_string(),
            agent_id: "agent-01".to_string(),
            caw_profile: "restricted".to_string(),
            workspace: ws.clone(),
            workspace_lane: None,
            caw_data_dir: None,
            caw_vars: Vec::new(),
        });
        assert!(spawned.is_ok());

        let diff_hex = "a".repeat(64);
        let frozen = mgr.freeze(
            "cell-esc-01",
            "esc-cp-1",
            "repo.deploy",
            "ESCALATE waiting human sign-off",
            &diff_hex,
            600,
            Some(1_700_000_000),
        );
        assert!(frozen.is_ok());

        let hib = CoshellHibernator::new(&mgr);
        let paused = hib.hibernate_cell("cell-esc-01", "hib-01");
        assert!(paused.is_ok());
        let Ok(paused) = paused else { return };
        assert_eq!(paused.live_sandbox_ram_mib, 0.0);

        let _ = fs::write(ws.join("draft.rs"), b"corrupted uncommitted scratch\n");
        let resumed = hib.resume_hibernated_cell("cell-esc-01", "hib-01");
        assert!(resumed.is_ok());
        if let Ok(r) = resumed {
            assert_eq!(r.manifest.signer_algorithm, "ML-DSA-65");
        }
        assert_eq!(
            fs::read(ws.join("draft.rs")).unwrap_or_default(),
            b"pub fn answer() -> u32 { 42 }\n"
        );
        assert!(mgr.verify_audit("cell-esc-01").is_ok());

        let bundle_file = paused.bundle_dir.join("workspace/draft.rs");
        let mut bytes = fs::read(&bundle_file).unwrap_or_default();
        if let Some(b) = bytes.first_mut() {
            *b ^= 0xFF;
        }
        let _ = fs::write(&bundle_file, &bytes);
        assert!(hib.resume_hibernated_cell("cell-esc-01", "hib-01").is_err());
    }

    #[test]
    fn immutable_snapshot_spawns_three_isolated_parallel_cells() {
        let tmp = TempDir::new();
        assert!(tmp.is_ok());
        let Ok(tmp) = tmp else { return };
        let state = tmp.path().join("state");
        let ws = tmp.path().join("ws-origin");
        let _ = fs::create_dir_all(&ws);
        let _ = fs::write(ws.join("plan.txt"), b"baseline-state\n");

        let mgr = CellManager::new(&state);
        assert!(mgr
            .spawn(SpawnOptions {
                cell_id: "cell-origin".to_string(),
                agent_id: "agent-01".to_string(),
                caw_profile: "restricted".to_string(),
                workspace: ws,
                workspace_lane: None,
                caw_data_dir: None,
                caw_vars: Vec::new(),
            })
            .is_ok());

        let hib = CoshellHibernator::new(&mgr);
        let snap = hib.snapshot_cell("cell-origin", "snap-base");
        assert!(snap.is_ok());
        let Ok(snap) = snap else { return };
        assert_eq!(snap.signer_algorithm, "ML-DSA-65");

        let b1_ws = tmp.path().join("ws-branch-1");
        let b2_ws = tmp.path().join("ws-branch-2");
        let b3_ws = tmp.path().join("ws-branch-3");

        assert!(hib
            .branch_cell("cell-origin", "snap-base", "cell-br-1", &b1_ws, None)
            .is_ok());
        assert!(hib
            .branch_cell("cell-origin", "snap-base", "cell-br-2", &b2_ws, None)
            .is_ok());
        assert!(hib
            .branch_cell("cell-origin", "snap-base", "cell-br-3", &b3_ws, None)
            .is_ok());

        let _ = fs::write(b1_ws.join("plan.txt"), b"strategy-alpha\n");
        let _ = fs::write(b2_ws.join("plan.txt"), b"strategy-beta\n");
        assert_eq!(
            fs::read(b3_ws.join("plan.txt")).unwrap_or_default(),
            b"baseline-state\n"
        );
        let verified = hib.verify_snapshot("cell-origin", "snap-base");
        assert!(verified.is_ok());
        if let Ok(m) = verified {
            assert_eq!(m.workspace_tree_sha256, snap.workspace_tree_sha256);
        }
        let custom_caw = tmp.path().join("custom-caw");
        let b4_ws = tmp.path().join("ws-branch-4");
        let b4 = hib.branch_cell(
            "cell-origin",
            "snap-base",
            "cell-br-4",
            &b4_ws,
            Some(&custom_caw),
        );
        assert!(b4.is_ok());
        if let Ok(r) = b4 {
            assert_eq!(
                r.branch_cell.caw_data_dir.as_deref(),
                Some(custom_caw.as_path())
            );
        }
        assert!(mgr.verify_audit("cell-origin").is_ok());
        assert!(mgr.verify_audit("cell-br-1").is_ok());
        assert!(mgr.verify_audit("cell-br-2").is_ok());
        assert!(mgr.verify_audit("cell-br-3").is_ok());
    }
}
