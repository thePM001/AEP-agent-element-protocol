//! Runtime of the CAW of AEP.
//!
//! The CAW runs every agent command in its own gVisor sandbox. This crate grows with
//! the work packages of the Rust CAW. Its parts today:
//!
//! - [`trace`] and [`trace_listener`]: the wire format of the gVisor `remote` trace
//!   sink and a listener for it. The events of that sink are the source of the deny
//!   events of the CAW.
//! - [`elf`]: reads which loader and which shared libraries a program needs.
//! - [`rootfs`]: pins the programs of a toolset with their libraries and builds the
//!   root folder of a session from the pinned copies.
//! - [`bundle`]: writes the OCI configuration of one command from a sandbox plan.
//! - [`sandbox`]: starts runsc for one command and collects its deny events.
//! - [`session`]: the session folder and the one gate that starts a sandbox.
//! - [`audit`]: the append only audit log of a session with its hash chain.
//! - [`checkpoint`]: pure-Rust signed gVisor pause-resume hibernation (0.0 MiB live
//!   sandbox RAM) and immutable one-to-many parallel branch snapshots with SHA-256
//!   plus pluggable FIPS 204 ML-DSA-65 verification.

pub mod audit;
pub mod bundle;
pub mod checkpoint;
pub mod elf;
pub mod rootfs;
pub mod sandbox;
pub mod session;
pub mod trace;
pub mod trace_listener;

use std::path::Path;

use crate::checkpoint::{
    branch_from_snapshot, pause_session, resume_session, snapshot_session, validate_checkpoint_id,
    BranchReceipt, CheckpointManifest, CheckpointSigner, PauseReceipt, ResumeReceipt,
};
use crate::session::{load as load_session, Layout, SessionError};

/// High-level session-scoped coordinator binding [`Layout`] sessions to signed
/// pause-resume hibernation bundles and immutable branch snapshots.
#[derive(Debug, Clone)]
pub struct CawCheckpointStore {
    layout: Layout,
}

impl CawCheckpointStore {
    /// Creates a store rooted at a CAW [`Layout`].
    pub fn new(layout: Layout) -> Self {
        Self { layout }
    }

    /// Pauses a CAW session into a signed checkpoint bundle with 0.0 MiB live sandbox RAM.
    pub fn pause(
        &self,
        session_id: &str,
        checkpoint_id: &str,
        signer: &dyn CheckpointSigner,
    ) -> Result<PauseReceipt, SessionError> {
        let session = load_session(&self.layout, session_id)?;
        let session_dir = self.layout.session(session_id);
        let bundle_dir = session_dir.join("checkpoints").join(checkpoint_id);
        let audit_path = session_dir.join("audit.log");
        pause_session(
            session_id,
            checkpoint_id,
            &session.plan.digest,
            Path::new(&session.workspace),
            &bundle_dir,
            None,
            signer,
            Some(&audit_path),
        )
        .map_err(|e| SessionError::Egress(e.to_string()))
    }

    /// Verifies and resumes a CAW session workspace from its signed checkpoint bundle.
    pub fn resume(
        &self,
        session_id: &str,
        checkpoint_id: &str,
        target_workspace: Option<&Path>,
        verifier: &dyn CheckpointSigner,
    ) -> Result<ResumeReceipt, SessionError> {
        let session = load_session(&self.layout, session_id)?;
        validate_checkpoint_id("checkpoint_id", checkpoint_id)
            .map_err(|e| SessionError::Egress(e.to_string()))?;
        let session_dir = self.layout.session(session_id);
        let bundle_dir = session_dir.join("checkpoints").join(checkpoint_id);
        let audit_path = session_dir.join("audit.log");
        let dest = target_workspace.unwrap_or_else(|| Path::new(&session.workspace));
        resume_session(
            &bundle_dir,
            dest,
            Some(verifier.public_key_hex()),
            verifier,
            None,
            Some(&audit_path),
        )
        .map_err(|e| SessionError::Egress(e.to_string()))
    }

    /// Captures an immutable signed snapshot of a CAW session for one-to-many branching.
    pub fn snapshot(
        &self,
        session_id: &str,
        snapshot_id: &str,
        signer: &dyn CheckpointSigner,
    ) -> Result<CheckpointManifest, SessionError> {
        let session = load_session(&self.layout, session_id)?;
        let session_dir = self.layout.session(session_id);
        let snap_dir = session_dir.join("snapshots").join(snapshot_id);
        let audit_path = session_dir.join("audit.log");
        snapshot_session(
            session_id,
            snapshot_id,
            &session.plan.digest,
            Path::new(&session.workspace),
            &snap_dir,
            None,
            signer,
            Some(&audit_path),
        )
        .map_err(|e| SessionError::Egress(e.to_string()))
    }

    /// Spawns one isolated branch workspace from an immutable signed snapshot.
    pub fn branch(
        &self,
        session_id: &str,
        snapshot_id: &str,
        branch_id: &str,
        branch_workspace: &Path,
        signer: &dyn CheckpointSigner,
    ) -> Result<BranchReceipt, SessionError> {
        let _session = load_session(&self.layout, session_id)?;
        validate_checkpoint_id("snapshot_id", snapshot_id)
            .map_err(|e| SessionError::Egress(e.to_string()))?;
        let session_dir = self.layout.session(session_id);
        let snap_dir = session_dir.join("snapshots").join(snapshot_id);
        let branch_meta = session_dir.join("branches").join(branch_id);
        let audit_path = session_dir.join("audit.log");
        branch_from_snapshot(
            &snap_dir,
            branch_id,
            branch_workspace,
            &branch_meta,
            Some(signer.public_key_hex()),
            signer,
            Some(&audit_path),
        )
        .map_err(|e| SessionError::Egress(e.to_string()))
    }
}
