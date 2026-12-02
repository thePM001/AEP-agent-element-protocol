//! Advisory-locked, durable, symlink-safe JSONL store for Coupled Double-Helix Dual-DAG ledgers.
//!
//! Enforces strict DENY on miss for corrupt JSONL lines, dot-segment or symlink escapes,
//! and writes atomically with `sync_all`.

use crate::helix::{
    validate_session_id, EntryVertex, HelicalLedger, HelixError, VerificationVertex,
};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("helix error: {0}")]
    Helix(#[from] HelixError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("path escape refused (DENY on miss): {0}")]
    PathEscape(String),
    #[error("corrupt JSONL line {line} in {path}: {reason} (DENY on miss)")]
    CorruptLine {
        path: String,
        line: usize,
        reason: String,
    },
    #[error("lock file contention for {0}")]
    LockBusy(String),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "strand", rename_all = "snake_case")]
pub enum HelixRecord {
    Entry(EntryVertex),
    Verification(VerificationVertex),
}

/// Acquire an atomic exclusive side-lock file (`.lock`) using `create_new` with bounded retries.
struct FileGuard {
    lock_path: PathBuf,
}

impl FileGuard {
    fn acquire(target: &Path) -> Result<Self, StoreError> {
        let mut lock_name = target
            .file_name()
            .map(|n| n.to_os_string())
            .unwrap_or_default();
        lock_name.push(".lock");
        let lock_path = target.with_file_name(lock_name);

        for attempt in 0..50 {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut f) => {
                    let _ = writeln!(f, "pid={}", std::process::id());
                    let _ = f.sync_all();
                    return Ok(Self { lock_path });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if attempt == 49 {
                        return Err(StoreError::LockBusy(lock_path.display().to_string()));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(e) => return Err(StoreError::Io(e)),
            }
        }
        Err(StoreError::LockBusy(lock_path.display().to_string()))
    }
}

impl Drop for FileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

/// Resolve and contain a session file path strictly inside `dir` (DENY on miss for symlink or `..` escapes).
pub fn resolve_contained_path(
    dir: &Path,
    session_id: &str,
    suffix: &str,
) -> Result<PathBuf, StoreError> {
    validate_session_id(session_id)?;
    fs::create_dir_all(dir)?;
    let canon_dir = fs::canonicalize(dir)?;
    let candidate = canon_dir.join(format!("{session_id}{suffix}"));
    if candidate.exists() {
        let meta = fs::symlink_metadata(&candidate)?;
        if meta.file_type().is_symlink() {
            return Err(StoreError::PathEscape(format!(
                "symlink ledger file refused: {}",
                candidate.display()
            )));
        }
        let canon_cand = fs::canonicalize(&candidate)?;
        if !canon_cand.starts_with(&canon_dir) {
            return Err(StoreError::PathEscape(candidate.display().to_string()));
        }
    }
    Ok(candidate)
}

/// Persistent disk-backed store for a Coupled Double-Helix Dual-DAG session.
#[derive(Debug, Clone)]
pub struct HelicalLedgerStore {
    dir: PathBuf,
    session_id: String,
    file_path: PathBuf,
}

impl HelicalLedgerStore {
    pub fn open(dir: impl AsRef<Path>, session_id: impl Into<String>) -> Result<Self, StoreError> {
        let sid = session_id.into();
        let file_path = resolve_contained_path(dir.as_ref(), &sid, ".helix.jsonl")?;
        Ok(Self {
            dir: dir.as_ref().to_path_buf(),
            session_id: sid,
            file_path,
        })
    }

    pub fn path(&self) -> &Path {
        &self.file_path
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Strict load: refuses any corrupt or truncated JSONL line with `StoreError::CorruptLine` (DENY on miss).
    pub fn load(&self, max_unverified_pitch: Option<usize>) -> Result<HelicalLedger, StoreError> {
        let mut ledger = HelicalLedger::new(&self.session_id, max_unverified_pitch)?;
        if !self.file_path.exists() {
            return Ok(ledger);
        }
        let file = File::open(&self.file_path)?;
        let reader = BufReader::new(file);
        for (idx, line_res) in reader.lines().enumerate() {
            let line_no = idx + 1;
            let raw = line_res?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let rec: HelixRecord =
                serde_json::from_str(trimmed).map_err(|e| StoreError::CorruptLine {
                    path: self.file_path.display().to_string(),
                    line: line_no,
                    reason: e.to_string(),
                })?;
            match rec {
                HelixRecord::Entry(e) => ledger.entries.push(e),
                HelixRecord::Verification(v) => ledger.verifications.push(v),
            }
        }
        Ok(ledger)
    }

    /// Atomically rewrite the full helical ledger using temp-file + `sync_all` + rename under advisory lock.
    pub fn save_atomic(&self, ledger: &HelicalLedger) -> Result<(), StoreError> {
        let _guard = FileGuard::acquire(&self.file_path)?;
        let tmp_path = self.file_path.with_extension("helix.jsonl.tmp");
        let mut out = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)?;

        for e in &ledger.entries {
            let line = serde_json::to_string(&HelixRecord::Entry(e.clone()))?;
            writeln!(out, "{line}")?;
        }
        for v in &ledger.verifications {
            let line = serde_json::to_string(&HelixRecord::Verification(v.clone()))?;
            writeln!(out, "{line}")?;
        }
        out.sync_all()?;
        drop(out);
        fs::rename(&tmp_path, &self.file_path)?;
        Ok(())
    }

    /// Append a single record under advisory lock with `sync_all`.
    pub fn append_record(&self, record: &HelixRecord) -> Result<(), StoreError> {
        let _guard = FileGuard::acquire(&self.file_path)?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.file_path)?;
        let line = serde_json::to_string(record)?;
        writeln!(f, "{line}")?;
        f.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helix::{EntryAppendInput, HelixVerifyOptions};
    use serde_json::json;

    #[test]
    fn store_persists_and_denies_corrupt_lines() {
        let tmp = tempfile::tempdir().ok();
        assert!(tmp.is_some());
        let Some(td) = tmp else { return };

        assert!(HelicalLedgerStore::open(td.path(), "..").is_err());
        assert!(HelicalLedgerStore::open(td.path(), ".").is_err());

        let store = HelicalLedgerStore::open(td.path(), "sess-store-1").ok();
        assert!(store.is_some());
        let Some(st) = store else { return };

        let mut ledger = HelicalLedger::new("sess-store-1", None).ok();
        assert!(ledger.is_some());
        let Some(ref mut l) = ledger else { return };

        let e1 = l
            .append_entry(EntryAppendInput {
                ts: "2026-12-02T08:00:00.000Z".into(),
                actor_id: "agent-1".into(),
                entry_type: "session:start".into(),
                parents: None,
                anchor_verif_id: None,
                compensates_vertex_id: None,
                data: json!({"ok": true}),
                state_ref: None,
                tokens: None,
                cost: None,
                policy_scope_hash: None,
            })
            .ok();
        assert!(e1.is_some());
        assert!(st.save_atomic(l).is_ok());

        let reloaded = st.load(None).ok();
        assert!(reloaded.is_some());
        if let Some(rl) = reloaded {
            assert!(rl.verify_helix(&HelixVerifyOptions::default()).valid);
        }

        // Inject a corrupt line and confirm DENY on miss.
        let append_res = OpenOptions::new()
            .append(true)
            .open(st.path())
            .and_then(|mut f| writeln!(f, "{{corrupt_json"));
        assert!(append_res.is_ok());
        assert!(matches!(st.load(None), Err(StoreError::CorruptLine { .. })));
    }
}
