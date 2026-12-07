//! AEP 2.9 deterministic verifiable checkpoint indexing and rollback executor.
//!
//! Enforces `AEP-Components/gap/policies/reference/ux-checkpoint-rollback.gap`:
//! captures byte-exact workspace tree manifests bound to Evidence Ledger sequence
//! numbers, verifies Evidence Ledger chain continuity and optional host-drift
//! bounds before restoring exact pre-mutation bytes and appends a signed
//! `ROLLBACK` receipt without ever rewriting or truncating prior ledger entries.

use aep_evidence_ledger::{
    canonical_json_string, sha256_prefixed, Ed25519WitnessKey, EntryAppendInput, HelicalLedger,
    HelixVerifyOptions, WitnessSignature,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Backing GAP v1.3 instruction address for deterministic checkpoint rollback.
pub const ROLLBACK_POLICY_ADDRESS: &str = "dev.aep.ux/checkpoint-rollback.v1";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RecoveryError {
    #[error("DENY: empty field '{0}'")]
    EmptyField(&'static str),
    #[error("DENY: workspace root '{0}' is missing or not a directory")]
    InvalidWorkspaceRoot(String),
    #[error("DENY: symlink escape detected at '{0}'")]
    SymlinkEscape(String),
    #[error("DENY: unknown checkpoint sequence {0}")]
    UnknownSequence(u64),
    #[error("DENY: checkpoint sequence {0} snapshot integrity mismatch")]
    TamperedCheckpoint(u64),
    #[error("DENY: expected tree digest {expected} does not match checkpoint digest {actual}")]
    TreeDigestMismatch { expected: String, actual: String },
    #[error("DENY: evidence ledger chain continuity verification failed: {0}")]
    InvalidLedgerChain(String),
    #[error("DENY: unverified host drift detected (expected latest manifest {expected}, found {actual})")]
    UnverifiedHostDrift { expected: String, actual: String },
    #[error("DENY: filesystem IO failure: {0}")]
    Io(String),
    #[error("DENY: evidence ledger error: {0}")]
    EvidenceLedger(String),
}

/// Public summary of one indexed workspace checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointSummary {
    pub seq: u64,
    pub workspace_id: String,
    pub created_at: String,
    pub tree_digest: String,
    pub file_count: usize,
    pub evidence_vertex_id: String,
}

/// Stored deterministic checkpoint capturing byte-exact pre-mutation state.
#[derive(Debug, Clone)]
pub struct CheckpointSnapshot {
    pub summary: CheckpointSummary,
    pub files: BTreeMap<String, Vec<u8>>,
    pub file_digests: BTreeMap<String, String>,
}

/// Signed receipt emitted after a verifiable rollback completes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointRollbackReceipt {
    pub target_seq: u64,
    pub workspace_id: String,
    pub restored_tree_digest: String,
    pub files_restored: usize,
    pub files_removed: usize,
    pub operator_did: String,
    pub rollback_evidence_vertex_id: String,
    pub ledger_entry_count: usize,
    pub receipt_signature: WitnessSignature,
}

/// Deterministic snapshot scan tuple: `(relative_path -> bytes, relative_path -> sha256, manifest_sha256)`.
pub type ScannedWorkspace = (BTreeMap<String, Vec<u8>>, BTreeMap<String, String>, String);

/// Compute a deterministic SHA-256 manifest digest and file map for a workspace directory.
/// Rejects symlinks pointing outside the canonical workspace root.
pub fn scan_workspace_tree(workspace_root: &Path) -> Result<ScannedWorkspace, RecoveryError> {
    if !workspace_root.is_dir() {
        return Err(RecoveryError::InvalidWorkspaceRoot(
            workspace_root.display().to_string(),
        ));
    }
    let canonical_root = fs::canonicalize(workspace_root)
        .map_err(|e| RecoveryError::Io(format!("canonicalize root: {e}")))?;

    let mut files = BTreeMap::new();
    let mut digests = BTreeMap::new();
    walk_dir(&canonical_root, &canonical_root, &mut files, &mut digests)?;
    let tree_digest = compute_manifest_digest(&digests);
    Ok((files, digests, tree_digest))
}

/// Compute only the canonical SHA-256 directory manifest digest for a workspace tree.
pub fn compute_workspace_manifest_digest(workspace_root: &Path) -> Result<String, RecoveryError> {
    let (_, _, digest) = scan_workspace_tree(workspace_root)?;
    Ok(digest)
}

/// Compute canonical SHA-256 digest over a sorted relative-path -> sha256 map.
pub fn compute_manifest_digest(file_digests: &BTreeMap<String, String>) -> String {
    let value = json!(file_digests);
    let canon = canonical_json_string(&value).unwrap_or_else(|_| value.to_string());
    sha256_prefixed(canon.as_bytes())
}

fn walk_dir(
    root: &Path,
    dir: &Path,
    files: &mut BTreeMap<String, Vec<u8>>,
    digests: &mut BTreeMap<String, String>,
) -> Result<(), RecoveryError> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| RecoveryError::Io(format!("read_dir {}: {e}", dir.display())))?
        .filter_map(|res| res.ok().map(|e| e.path()))
        .collect();
    entries.sort();

    for path in entries {
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| RecoveryError::Io(format!("symlink_metadata {}: {e}", path.display())))?;
        if meta.file_type().is_symlink() {
            let target = fs::canonicalize(&path)
                .map_err(|_| RecoveryError::SymlinkEscape(path.display().to_string()))?;
            if !target.starts_with(root) {
                return Err(RecoveryError::SymlinkEscape(path.display().to_string()));
            }
            if target.is_dir() {
                walk_dir(root, &target, files, digests)?;
            } else if target.is_file() {
                record_file(root, &path, &target, files, digests)?;
            }
            continue;
        }
        if meta.is_dir() {
            walk_dir(root, &path, files, digests)?;
        } else if meta.is_file() {
            record_file(root, &path, &path, files, digests)?;
        }
    }
    Ok(())
}

fn record_file(
    root: &Path,
    logical_path: &Path,
    read_path: &Path,
    files: &mut BTreeMap<String, Vec<u8>>,
    digests: &mut BTreeMap<String, String>,
) -> Result<(), RecoveryError> {
    let rel = logical_path
        .strip_prefix(root)
        .map_err(|e| RecoveryError::Io(format!("strip_prefix: {e}")))?;
    let key = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<String>>()
        .join("/");
    let bytes = fs::read(read_path)
        .map_err(|e| RecoveryError::Io(format!("read {}: {e}", read_path.display())))?;
    let digest = sha256_prefixed(&bytes);
    files.insert(key.clone(), bytes);
    digests.insert(key, digest);
    Ok(())
}

/// Deterministic checkpoint indexer and rollback executor backed by `HelicalLedger`.
pub struct CheckpointManager {
    checkpoints: BTreeMap<u64, CheckpointSnapshot>,
    next_seq: u64,
    latest_admitted_manifest: BTreeMap<String, String>,
    refuse_on_unverified_host_drift: bool,
    ledger: HelicalLedger,
    witness: Ed25519WitnessKey,
}

impl CheckpointManager {
    pub fn new(
        session_id: impl Into<String>,
        witness: Ed25519WitnessKey,
        refuse_on_unverified_host_drift: bool,
    ) -> Result<Self, RecoveryError> {
        let ledger = HelicalLedger::new(session_id, None)
            .map_err(|e| RecoveryError::EvidenceLedger(e.to_string()))?;
        Ok(Self {
            checkpoints: BTreeMap::new(),
            next_seq: 1,
            latest_admitted_manifest: BTreeMap::new(),
            refuse_on_unverified_host_drift,
            ledger,
            witness,
        })
    }

    pub fn ledger(&self) -> &HelicalLedger {
        &self.ledger
    }

    pub fn list_checkpoints(&self) -> Vec<CheckpointSummary> {
        self.checkpoints
            .values()
            .map(|c| c.summary.clone())
            .collect()
    }

    pub fn get_checkpoint(&self, seq: u64) -> Option<&CheckpointSnapshot> {
        self.checkpoints.get(&seq)
    }

    /// Capture a deterministic checkpoint of `workspace_root` and bind it to an
    /// immutable Evidence Ledger entry.
    pub fn create_checkpoint(
        &mut self,
        workspace_id: impl Into<String>,
        workspace_root: &Path,
        actor_id: impl Into<String>,
        ts: impl Into<String>,
    ) -> Result<CheckpointSummary, RecoveryError> {
        let workspace_id = workspace_id.into();
        let actor_id = actor_id.into();
        let ts = ts.into();
        if workspace_id.trim().is_empty() {
            return Err(RecoveryError::EmptyField("workspace_id"));
        }
        if actor_id.trim().is_empty() {
            return Err(RecoveryError::EmptyField("actor_id"));
        }

        let (files, file_digests, tree_digest) = scan_workspace_tree(workspace_root)?;
        let seq = self.next_seq;
        let vertex = self
            .ledger
            .append_entry(EntryAppendInput {
                ts: ts.clone(),
                actor_id,
                entry_type: String::from("workspace.checkpoint"),
                parents: None,
                anchor_verif_id: None,
                compensates_vertex_id: None,
                data: json!({
                    "seq": seq,
                    "workspace_id": workspace_id,
                    "tree_digest": tree_digest,
                    "file_count": files.len(),
                }),
                state_ref: Some(String::from(ROLLBACK_POLICY_ADDRESS)),
                tokens: None,
                cost: None,
                policy_scope_hash: None,
            })
            .map_err(|e| RecoveryError::EvidenceLedger(e.to_string()))?;

        let summary = CheckpointSummary {
            seq,
            workspace_id: workspace_id.clone(),
            created_at: ts,
            tree_digest: tree_digest.clone(),
            file_count: files.len(),
            evidence_vertex_id: vertex.vertex_id,
        };
        let snap = CheckpointSnapshot {
            summary: summary.clone(),
            files,
            file_digests,
        };
        self.checkpoints.insert(seq, snap);
        self.next_seq = seq.saturating_add(1);
        self.latest_admitted_manifest
            .insert(workspace_id, tree_digest);
        Ok(summary)
    }

    /// Mutate an indexed snapshot's stored bytes (test-only helper for tamper tests).
    #[cfg(test)]
    pub(crate) fn tamper_snapshot_bytes_for_test(&mut self, seq: u64, rel: &str, bad: Vec<u8>) {
        if let Some(snap) = self.checkpoints.get_mut(&seq) {
            snap.files.insert(rel.to_string(), bad);
        }
    }

    /// Deterministically roll back `workspace_root` to `target_seq`, restoring exact
    /// pre-mutation bytes and appending a signed `ROLLBACK` Evidence Ledger receipt.
    pub fn rollback_to_seq(
        &mut self,
        target_seq: u64,
        workspace_root: &Path,
        operator_did: &str,
        expected_tree_digest: Option<&str>,
        ts: impl Into<String>,
    ) -> Result<CheckpointRollbackReceipt, RecoveryError> {
        if operator_did.trim().is_empty() {
            return Err(RecoveryError::EmptyField("operator_did"));
        }
        let ts = ts.into();

        // 1. Verify Evidence Ledger chain continuity before mutating disk.
        let verify = self.ledger.verify_helix(&HelixVerifyOptions::default());
        if !verify.valid {
            return Err(RecoveryError::InvalidLedgerChain(verify.errors.join("; ")));
        }

        // 2. Look up target checkpoint (DENY on miss).
        let snap = self
            .checkpoints
            .get(&target_seq)
            .cloned()
            .ok_or(RecoveryError::UnknownSequence(target_seq))?;

        // 3. Recompute snapshot integrity against its pinned tree_digest.
        let mut recomputed = BTreeMap::new();
        for (rel, bytes) in &snap.files {
            recomputed.insert(rel.clone(), sha256_prefixed(bytes));
        }
        let recomputed_tree = compute_manifest_digest(&recomputed);
        if recomputed_tree != snap.summary.tree_digest {
            return Err(RecoveryError::TamperedCheckpoint(target_seq));
        }

        if let Some(expected) = expected_tree_digest {
            if expected != snap.summary.tree_digest {
                return Err(RecoveryError::TreeDigestMismatch {
                    expected: expected.to_string(),
                    actual: snap.summary.tree_digest.clone(),
                });
            }
        }

        // 4. Inspect current workspace tree and enforce host-drift check if configured.
        let (current_files, _, current_tree_digest) = scan_workspace_tree(workspace_root)?;
        if self.refuse_on_unverified_host_drift {
            if let Some(expected_head) = self
                .latest_admitted_manifest
                .get(&snap.summary.workspace_id)
            {
                if &current_tree_digest != expected_head {
                    return Err(RecoveryError::UnverifiedHostDrift {
                        expected: expected_head.clone(),
                        actual: current_tree_digest,
                    });
                }
            }
        }

        let canonical_root = fs::canonicalize(workspace_root)
            .map_err(|e| RecoveryError::Io(format!("canonicalize root: {e}")))?;

        // 5. Remove files added after target_seq.
        let mut files_removed = 0usize;
        for rel in current_files.keys() {
            if !snap.files.contains_key(rel) {
                let target_path = canonical_root.join(rel);
                if target_path.exists() {
                    fs::remove_file(&target_path).map_err(|e| {
                        RecoveryError::Io(format!("remove {}: {e}", target_path.display()))
                    })?;
                    files_removed += 1;
                }
            }
        }

        // 6. Restore exact pre-mutation bytes for every file in target_seq.
        let mut files_restored = 0usize;
        for (rel, bytes) in &snap.files {
            let target_path = canonical_root.join(rel);
            if let Some(parent) = target_path.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    RecoveryError::Io(format!("create_dir_all {}: {e}", parent.display()))
                })?;
            }
            fs::write(&target_path, bytes)
                .map_err(|e| RecoveryError::Io(format!("write {}: {e}", target_path.display())))?;
            files_restored += 1;
        }

        // 7. Re-verify resulting workspace directory manifest matches target_seq byte-for-byte.
        let restored_tree_digest = compute_workspace_manifest_digest(&canonical_root)?;
        if restored_tree_digest != snap.summary.tree_digest {
            return Err(RecoveryError::TreeDigestMismatch {
                expected: snap.summary.tree_digest,
                actual: restored_tree_digest,
            });
        }

        // 8. Append signed ROLLBACK receipt to Evidence Ledger (strictly append-only).
        let receipt_payload = json!({
            "action": "ROLLBACK",
            "target_seq": target_seq,
            "workspace_id": snap.summary.workspace_id,
            "restored_tree_digest": restored_tree_digest,
            "files_restored": files_restored,
            "files_removed": files_removed,
            "operator_did": operator_did,
        });
        let rollback_vertex = self
            .ledger
            .append_entry(EntryAppendInput {
                ts,
                actor_id: operator_did.to_string(),
                entry_type: String::from("workspace.rollback"),
                parents: None,
                anchor_verif_id: None,
                compensates_vertex_id: Some(snap.summary.evidence_vertex_id.clone()),
                data: receipt_payload.clone(),
                state_ref: Some(String::from(ROLLBACK_POLICY_ADDRESS)),
                tokens: None,
                cost: None,
                policy_scope_hash: None,
            })
            .map_err(|e| RecoveryError::EvidenceLedger(e.to_string()))?;

        let canon_receipt = canonical_json_string(&receipt_payload)
            .map_err(|e| RecoveryError::EvidenceLedger(e.to_string()))?;
        let sig = self
            .witness
            .sign(canon_receipt.as_bytes())
            .map_err(|e| RecoveryError::EvidenceLedger(e.to_string()))?;

        self.latest_admitted_manifest.insert(
            snap.summary.workspace_id.clone(),
            restored_tree_digest.clone(),
        );

        Ok(CheckpointRollbackReceipt {
            target_seq,
            workspace_id: snap.summary.workspace_id,
            restored_tree_digest,
            files_restored,
            files_removed,
            operator_did: operator_did.to_string(),
            rollback_evidence_vertex_id: rollback_vertex.vertex_id,
            ledger_entry_count: self.ledger.entries.len(),
            receipt_signature: sig,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aep_evidence_ledger::verify_witness_signature;
    use tempfile::tempdir;

    #[test]
    fn rollback_restores_exact_pre_mutation_bytes_and_appends_signed_ledger_receipt() {
        let dir = match tempdir() {
            Ok(d) => d,
            Err(e) => panic!("tempdir: {e}"),
        };
        let ws = dir.path();
        if let Err(e) = fs::write(ws.join("alpha.txt"), b"original-alpha-bytes\n") {
            panic!("write alpha: {e}");
        }
        if let Err(e) = fs::create_dir_all(ws.join("sub")) {
            panic!("mkdir sub: {e}");
        }
        if let Err(e) = fs::write(ws.join("sub/beta.txt"), b"beta-v1\n") {
            panic!("write beta: {e}");
        }

        let witness = match Ed25519WitnessKey::generate("did:aep:base-node") {
            Ok(k) => k,
            Err(e) => panic!("witness key: {e}"),
        };
        let mut mgr = match CheckpointManager::new("sess-rb-1", witness, true) {
            Ok(m) => m,
            Err(e) => panic!("mgr init: {e}"),
        };

        let cp1 = match mgr.create_checkpoint("ws-1", ws, "agent-a", "2026-12-06T12:00:00Z") {
            Ok(c) => c,
            Err(e) => panic!("cp1: {e}"),
        };
        assert_eq!(cp1.seq, 1);

        // Mutate existing file, delete another, create a new file, then checkpoint seq 2.
        if let Err(e) = fs::write(ws.join("alpha.txt"), b"mutated-alpha-bytes\n") {
            panic!("mutate alpha: {e}");
        }
        if let Err(e) = fs::remove_file(ws.join("sub/beta.txt")) {
            panic!("remove beta: {e}");
        }
        if let Err(e) = fs::write(ws.join("gamma.txt"), b"unwanted-new-file\n") {
            panic!("write gamma: {e}");
        }
        let cp2 = match mgr.create_checkpoint("ws-1", ws, "agent-a", "2026-12-06T12:01:00Z") {
            Ok(c) => c,
            Err(e) => panic!("cp2: {e}"),
        };
        assert_eq!(cp2.seq, 2);
        assert_ne!(cp1.tree_digest, cp2.tree_digest);
        let entries_before = mgr.ledger().entries.len();
        assert_eq!(entries_before, 2);

        // Roll back to checkpoint seq 1.
        let receipt = match mgr.rollback_to_seq(
            1,
            ws,
            "did:aep:operator-1",
            Some(&cp1.tree_digest),
            "2026-12-06T12:02:00Z",
        ) {
            Ok(r) => r,
            Err(e) => panic!("rollback: {e}"),
        };
        assert_eq!(receipt.target_seq, 1);
        assert_eq!(receipt.restored_tree_digest, cp1.tree_digest);
        assert_eq!(receipt.files_removed, 1);
        assert_eq!(receipt.files_restored, 2);
        assert_eq!(receipt.ledger_entry_count, 3);
        assert!(!ws.join("gamma.txt").exists());
        assert_eq!(
            fs::read(ws.join("alpha.txt")).ok(),
            Some(b"original-alpha-bytes\n".to_vec())
        );
        assert_eq!(
            fs::read(ws.join("sub/beta.txt")).ok(),
            Some(b"beta-v1\n".to_vec())
        );

        let verify = mgr.ledger().verify_helix(&HelixVerifyOptions::default());
        assert!(verify.valid, "ledger chain must stay valid and append-only");
        let payload = json!({
            "action": "ROLLBACK",
            "target_seq": receipt.target_seq,
            "workspace_id": receipt.workspace_id,
            "restored_tree_digest": receipt.restored_tree_digest,
            "files_restored": receipt.files_restored,
            "files_removed": receipt.files_removed,
            "operator_did": receipt.operator_did,
        });
        let canon = canonical_json_string(&payload).unwrap_or_else(|_| payload.to_string());
        assert!(verify_witness_signature(
            canon.as_bytes(),
            &receipt.receipt_signature
        ));
    }

    #[test]
    fn rollback_refuses_unknown_sequence_tampered_snapshot_and_unverified_host_drift() {
        let dir = match tempdir() {
            Ok(d) => d,
            Err(e) => panic!("tempdir: {e}"),
        };
        let ws = dir.path();
        if let Err(e) = fs::write(ws.join("a.txt"), b"v1") {
            panic!("write a: {e}");
        }
        let witness = match Ed25519WitnessKey::generate("did:aep:base-node") {
            Ok(k) => k,
            Err(e) => panic!("witness key: {e}"),
        };
        let mut mgr = match CheckpointManager::new("sess-rb-2", witness, true) {
            Ok(m) => m,
            Err(e) => panic!("mgr init: {e}"),
        };
        let cp1 = match mgr.create_checkpoint("ws-2", ws, "agent-a", "2026-12-06T12:00:00Z") {
            Ok(c) => c,
            Err(e) => panic!("cp1: {e}"),
        };

        // Unknown sequence => DENY.
        assert_eq!(
            mgr.rollback_to_seq(99, ws, "did:aep:operator-1", None, "2026-12-06T12:00:01Z")
                .err(),
            Some(RecoveryError::UnknownSequence(99))
        );

        // Unverified external host drift (mutated without checkpoint) => DENY.
        if let Err(e) = fs::write(ws.join("a.txt"), b"external-untracked-drift") {
            panic!("drift write: {e}");
        }
        assert!(matches!(
            mgr.rollback_to_seq(
                cp1.seq,
                ws,
                "did:aep:operator-1",
                None,
                "2026-12-06T12:00:02Z"
            ),
            Err(RecoveryError::UnverifiedHostDrift { .. })
        ));

        // Tampered snapshot bytes => DENY.
        mgr.tamper_snapshot_bytes_for_test(cp1.seq, "a.txt", b"tampered".to_vec());
        assert_eq!(
            mgr.rollback_to_seq(
                cp1.seq,
                ws,
                "did:aep:operator-1",
                None,
                "2026-12-06T12:00:03Z"
            )
            .err(),
            Some(RecoveryError::TamperedCheckpoint(cp1.seq))
        );
    }
}
