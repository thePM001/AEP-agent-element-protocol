//! Persistent offline branch store with canonical local hash chain and explicit 2-parent
//! merge into Strand A + Strand B reconciliation rung.

use crate::canonical::{canonical_json_string, sha256_hex};
use crate::crypto::WitnessSignature;
use crate::helix::{
    EntryAppendInput, HelicalLedger, HelixError, VerificationKind, VerificationRungInput,
    VerificationVertex,
};
use crate::store::{resolve_contained_path, StoreError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const OFFLINE_GENESIS: &str = "offline:0000";

#[derive(Debug, Error)]
pub enum OfflineError {
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("helix error: {0}")]
    Helix(#[from] HelixError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("offline branch integrity failed at seq {seq} (DENY on miss)")]
    IntegrityFailed { seq: u64 },
    #[error("corrupt offline line {line}: {reason} (DENY on miss)")]
    CorruptLine { line: usize, reason: String },
    #[error("offline branch is empty")]
    EmptyBranch,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OfflineBranchEntry {
    pub seq: u64,
    pub ts: String,
    pub device_id: String,
    pub entry_type: String,
    pub data: Value,
    pub prev_local_hash: String,
    pub local_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineMergeReport {
    pub merged_count: usize,
    pub branch_tip_vertex_id: String,
    pub merge_vertex_id: String,
    pub reconciliation_verif_id: String,
}

pub fn compute_offline_local_hash(
    prev_local_hash: &str,
    ts: &str,
    device_id: &str,
    entry_type: &str,
    data: &Value,
) -> Result<String, OfflineError> {
    let canon = canonical_json_string(&json!({
        "data": data,
        "device_id": device_id,
        "entry_type": entry_type,
        "prev_local_hash": prev_local_hash,
        "ts": ts,
    }))?;
    Ok(format!("offline:{}", sha256_hex(canon.as_bytes())))
}

/// Disk-backed offline branch store.
#[derive(Debug, Clone)]
pub struct PersistentOfflineBranch {
    file_path: PathBuf,
    device_id: String,
}

impl PersistentOfflineBranch {
    pub fn open(
        dir: impl AsRef<Path>,
        branch_id: &str,
        device_id: impl Into<String>,
    ) -> Result<Self, OfflineError> {
        let file_path = resolve_contained_path(dir.as_ref(), branch_id, ".offline.jsonl")?;
        Ok(Self {
            file_path,
            device_id: device_id.into(),
        })
    }

    fn lock_branch(&self) -> Result<File, OfflineError> {
        let name = self
            .file_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("offline");
        let lock_path = self.file_path.with_file_name(format!(".{name}.lock"));
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)?;
        }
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

    pub fn load_entries(&self) -> Result<Vec<OfflineBranchEntry>, OfflineError> {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = match opts.open(&self.file_path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(OfflineError::from(e)),
        };
        let reader = BufReader::new(file);
        let mut out = Vec::new();
        for (idx, line_res) in reader.lines().enumerate() {
            let raw = line_res?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let entry: OfflineBranchEntry =
                serde_json::from_str(trimmed).map_err(|e| OfflineError::CorruptLine {
                    line: idx + 1,
                    reason: e.to_string(),
                })?;
            out.push(entry);
        }
        Ok(out)
    }

    pub fn verify_entries(entries: &[OfflineBranchEntry]) -> Result<(), OfflineError> {
        let mut expected_prev = OFFLINE_GENESIS.to_string();
        for (idx, e) in entries.iter().enumerate() {
            let expected_seq = (idx as u64).saturating_add(1);
            if e.seq != expected_seq || e.prev_local_hash != expected_prev {
                return Err(OfflineError::IntegrityFailed { seq: e.seq });
            }
            let recomputed = compute_offline_local_hash(
                &e.prev_local_hash,
                &e.ts,
                &e.device_id,
                &e.entry_type,
                &e.data,
            )?;
            if e.local_hash != recomputed {
                return Err(OfflineError::IntegrityFailed { seq: e.seq });
            }
            expected_prev = e.local_hash.clone();
        }
        Ok(())
    }

    pub fn append(
        &self,
        ts: impl Into<String>,
        entry_type: impl Into<String>,
        data: Value,
    ) -> Result<OfflineBranchEntry, OfflineError> {
        let _lock = self.lock_branch()?;
        let existing = self.load_entries()?;
        Self::verify_entries(&existing)?;

        let seq = (existing.len() as u64).saturating_add(1);
        let prev_local_hash = existing
            .last()
            .map(|e| e.local_hash.clone())
            .unwrap_or_else(|| OFFLINE_GENESIS.to_string());
        let ts_s = ts.into();
        let ty_s = entry_type.into();
        let local_hash =
            compute_offline_local_hash(&prev_local_hash, &ts_s, &self.device_id, &ty_s, &data)?;
        let entry = OfflineBranchEntry {
            seq,
            ts: ts_s,
            device_id: self.device_id.clone(),
            entry_type: ty_s,
            data,
            prev_local_hash,
            local_hash,
        };

        let mut f_opts = OpenOptions::new();
        f_opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            f_opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
        }
        let mut f = f_opts.open(&self.file_path)?;
        let line = serde_json::to_string(&entry)?;
        writeln!(f, "{line}")?;
        f.sync_all()?;
        Ok(entry)
    }

    /// Merge verified offline entries into Strand A while preserving original timestamps and
    /// canonical local provenance, emitting a 2-parent `offline:merge` vertex when main-strand
    /// tips exist and sealing a Strand B reconciliation rung.
    pub fn merge_into_helix(
        &self,
        ledger: &mut HelicalLedger,
        merge_ts: impl Into<String>,
        witness_id: impl Into<String>,
        signatures: Vec<WitnessSignature>,
    ) -> Result<(OfflineMergeReport, VerificationVertex), OfflineError> {
        let _lock = self.lock_branch()?;
        let entries = self.load_entries()?;
        if entries.is_empty() {
            return Err(OfflineError::EmptyBranch);
        }
        Self::verify_entries(&entries)?;

        let prior_main_tips = ledger.entry_tips();
        let fork_base: Vec<String> = prior_main_tips.first().cloned().into_iter().collect();
        let mut branch_parent = fork_base;
        let mut last_branch_vid = String::new();

        for item in &entries {
            let v = ledger.append_entry(EntryAppendInput {
                ts: item.ts.clone(),
                actor_id: format!("offline:{}", item.device_id),
                entry_type: item.entry_type.clone(),
                parents: Some(branch_parent.clone()),
                anchor_verif_id: None,
                compensates_vertex_id: None,
                data: json!({
                    "offline_device_id": item.device_id,
                    "offline_local_hash": item.local_hash,
                    "offline_prev_local_hash": item.prev_local_hash,
                    "offline_seq": item.seq,
                    "offline_ts": item.ts,
                    "payload": item.data,
                }),
                state_ref: None,
                tokens: None,
                cost: None,
                policy_scope_hash: None,
            })?;
            last_branch_vid = v.vertex_id.clone();
            branch_parent = vec![v.vertex_id];
        }

        let mut merge_parents = prior_main_tips;
        if !merge_parents.contains(&last_branch_vid) {
            merge_parents.push(last_branch_vid.clone());
        }
        let ts_s = merge_ts.into();
        let merge_vertex = ledger.append_entry(EntryAppendInput {
            ts: ts_s.clone(),
            actor_id: format!("reconciler:{}", self.device_id),
            entry_type: "offline:merge".into(),
            parents: Some(merge_parents),
            anchor_verif_id: None,
            compensates_vertex_id: None,
            data: json!({
                "branch_tip_vertex_id": last_branch_vid,
                "device_id": self.device_id,
                "merged_count": entries.len(),
            }),
            state_ref: None,
            tokens: None,
            cost: None,
            policy_scope_hash: None,
        })?;

        let verif = ledger.seal_verification_rung(VerificationRungInput {
            ts: ts_s,
            kind: VerificationKind::MerkleCheckpoint,
            witness_id: witness_id.into(),
            entry_frontier: None,
            verif_parents: None,
            metadata: json!({
                "offline_device_id": self.device_id,
                "offline_merge_vertex_id": merge_vertex.vertex_id,
                "offline_merged_count": entries.len(),
            }),
            signatures,
        })?;

        // Clear persisted offline branch file after verified merge + reconciliation rung.
        if self.file_path.exists() {
            fs::remove_file(&self.file_path)?;
        }

        Ok((
            OfflineMergeReport {
                merged_count: entries.len(),
                branch_tip_vertex_id: last_branch_vid,
                merge_vertex_id: merge_vertex.vertex_id,
                reconciliation_verif_id: verif.verif_id.clone(),
            },
            verif,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helix::HelixVerifyOptions;

    #[test]
    fn offline_branch_persists_and_merges_with_two_parent_dag_join() {
        let tmp = tempfile::tempdir().ok();
        assert!(tmp.is_some());
        let Some(td) = tmp else { return };

        let mut ledger = HelicalLedger::new("sess-off", None).ok();
        assert!(ledger.is_some());
        let Some(ref mut l) = ledger else { return };

        let _ = l.append_entry(EntryAppendInput {
            ts: "2026-12-02T08:00:00.000Z".into(),
            actor_id: "online-agent".into(),
            entry_type: "session:start".into(),
            parents: None,
            anchor_verif_id: None,
            compensates_vertex_id: None,
            data: json!({}),
            state_ref: None,
            tokens: None,
            cost: None,
            policy_scope_hash: None,
        });
        let _ = l.append_entry(EntryAppendInput {
            ts: "2026-12-02T08:00:01.000Z".into(),
            actor_id: "online-agent".into(),
            entry_type: "action:evaluate".into(),
            parents: None,
            anchor_verif_id: None,
            compensates_vertex_id: None,
            data: json!({"decision": "allow"}),
            state_ref: None,
            tokens: None,
            cost: None,
            policy_scope_hash: None,
        });

        let branch = PersistentOfflineBranch::open(td.path(), "branch-1", "edge-device-1").ok();
        assert!(branch.is_some());
        if let Some(b) = branch {
            assert!(b
                .append(
                    "2026-12-02T08:00:00.500Z",
                    "action:result",
                    json!({"offline": true})
                )
                .is_ok());
            let merged =
                b.merge_into_helix(l, "2026-12-02T08:00:05.000Z", "reconciler", Vec::new());
            assert!(merged.is_ok());
            let report = l.verify_helix(&HelixVerifyOptions::default());
            assert!(report.valid, "errors: {:?}", report.errors);
        }
    }

    #[cfg(unix)]
    #[test]
    fn aep_perf_001_offline_branch_refuses_symlink() {
        let Ok(td) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let victim = td.path().join("victim.jsonl");
        assert!(std::fs::write(&victim, b"keep\n").is_ok());
        let Ok(b) = PersistentOfflineBranch::open(td.path(), "branch-sym", "edge-1") else {
            panic!("open branch");
        };
        assert!(b
            .append("2026-12-17T00:00:00Z", "action:ok", json!({}))
            .is_ok());
        let path = b.file_path.clone();
        assert!(std::fs::remove_file(&path).is_ok());
        assert!(std::os::unix::fs::symlink(&victim, &path).is_ok());
        assert!(
            b.load_entries().is_err(),
            "load_entries must refuse symlink"
        );
        assert!(
            b.append("2026-12-17T00:00:01Z", "action:bad", json!({}))
                .is_err(),
            "append must refuse symlink"
        );
        assert_eq!(std::fs::read(&victim).ok().as_deref(), Some(&b"keep\n"[..]));
    }
}
