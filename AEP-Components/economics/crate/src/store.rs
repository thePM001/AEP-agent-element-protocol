//! Durable advisory-locked, path-contained append-only JSONL WAL for Economics
//! budget balances, velocity windows, x402 sessions and replay-protected nonces.
//!
//! Enforces strict DENY on miss for corrupt JSONL lines and dot-segment/symlink escapes.

use crate::types::{BudgetScope, EconomicsError, MicroUsd};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WalRecord {
    BudgetReserve {
        ts_ms: i64,
        scope: BudgetScope,
        scope_key: String,
        amount_micro_usd: MicroUsd,
    },
    BudgetRelease {
        ts_ms: i64,
        scope: BudgetScope,
        scope_key: String,
        amount_micro_usd: MicroUsd,
    },
    BudgetSettle {
        ts_ms: i64,
        scope: BudgetScope,
        scope_key: String,
        reserved_micro_usd: MicroUsd,
        actual_micro_usd: MicroUsd,
    },
    BudgetReset {
        ts_ms: i64,
        scope: Option<BudgetScope>,
        scope_key: Option<String>,
    },
    X402SessionOpen {
        ts_ms: i64,
        session_id: String,
        agent_id: String,
        scheme: String,
    },
    X402NonceUsed {
        ts_ms: i64,
        session_id: String,
        nonce: String,
        expires_at_ms: i64,
    },
    X402Verified {
        ts_ms: i64,
        session_id: String,
        agent_id: String,
        payment_id: String,
        amount_micro_usd: MicroUsd,
        max_authorized_micro_usd: MicroUsd,
    },
    X402Settled {
        ts_ms: i64,
        session_id: String,
        agent_id: String,
        settlement_id: String,
        amount_micro_usd: MicroUsd,
    },
    X402Closed {
        ts_ms: i64,
        session_id: String,
        agent_id: String,
    },
}

/// Validate that `filename` stays strictly inside `base_dir` (zero `..`, root or symlink escape).
pub fn resolve_contained_wal_path(
    base_dir: &Path,
    filename: &str,
) -> Result<PathBuf, EconomicsError> {
    if filename.trim().is_empty() || filename.contains('\0') {
        return Err(EconomicsError::Storage(String::from(
            "WAL filename must be non-empty without NUL",
        )));
    }
    let rel = Path::new(filename);
    for comp in rel.components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(EconomicsError::Storage(format!(
                    "WAL filename '{filename}' escapes base directory (DENY on miss)"
                )));
            }
        }
    }
    fs::create_dir_all(base_dir)
        .map_err(|e| EconomicsError::Storage(format!("create WAL dir failed: {e}")))?;
    let canon_base = fs::canonicalize(base_dir)
        .map_err(|e| EconomicsError::Storage(format!("canonicalize WAL dir failed: {e}")))?;
    let candidate = canon_base.join(rel);
    if candidate.exists() {
        let meta = fs::symlink_metadata(&candidate)
            .map_err(|e| EconomicsError::Storage(format!("stat WAL path failed: {e}")))?;
        if meta.file_type().is_symlink() {
            return Err(EconomicsError::Storage(format!(
                "WAL path '{}' is a symlink (DENY on miss)",
                candidate.display()
            )));
        }
        let canon_cand = fs::canonicalize(&candidate)
            .map_err(|e| EconomicsError::Storage(format!("canonicalize WAL path failed: {e}")))?;
        if !canon_cand.starts_with(&canon_base) {
            return Err(EconomicsError::Storage(format!(
                "WAL path '{}' escaped base dir",
                candidate.display()
            )));
        }
    }
    Ok(candidate)
}

struct LockGuard {
    lock_path: PathBuf,
}

impl LockGuard {
    fn acquire(target: &Path) -> Result<Self, EconomicsError> {
        let mut name = target
            .file_name()
            .map(|n| n.to_os_string())
            .unwrap_or_default();
        name.push(".lock");
        let lock_path = target.with_file_name(name);
        for _ in 0..50 {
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
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) => {
                    return Err(EconomicsError::Storage(format!(
                        "acquire lock '{}' failed: {e}",
                        lock_path.display()
                    )));
                }
            }
        }
        Err(EconomicsError::Storage(format!(
            "lock contention on '{}'",
            lock_path.display()
        )))
    }
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

/// Durable append-only JSONL WAL store with atomic file locking and DENY-on-miss read.
#[derive(Debug, Clone)]
pub struct EconomicsWalStore {
    path: PathBuf,
}

impl EconomicsWalStore {
    pub fn open(base_dir: &Path, filename: &str) -> Result<Self, EconomicsError> {
        let path = resolve_contained_wal_path(base_dir, filename)?;
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn append(&self, record: &WalRecord) -> Result<(), EconomicsError> {
        let _guard = LockGuard::acquire(&self.path)?;
        let line = serde_json::to_string(record)
            .map_err(|e| EconomicsError::Storage(format!("serialize WAL record failed: {e}")))?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| EconomicsError::Storage(format!("open WAL for append failed: {e}")))?;
        writeln!(f, "{line}")
            .map_err(|e| EconomicsError::Storage(format!("write WAL line failed: {e}")))?;
        f.sync_all()
            .map_err(|e| EconomicsError::Storage(format!("fsync WAL failed: {e}")))?;
        Ok(())
    }

    /// Replay every WAL line; any corrupt or truncated JSONL line returns `Err` (DENY on miss).
    pub fn load_all(&self) -> Result<Vec<WalRecord>, EconomicsError> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let _guard = LockGuard::acquire(&self.path)?;
        let f = File::open(&self.path)
            .map_err(|e| EconomicsError::Storage(format!("open WAL for read failed: {e}")))?;
        let reader = BufReader::new(f);
        let mut records = Vec::new();
        for (idx, line_res) in reader.lines().enumerate() {
            let line = line_res.map_err(|e| {
                EconomicsError::Storage(format!("read WAL line {} failed: {e}", idx + 1))
            })?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let rec: WalRecord = serde_json::from_str(trimmed).map_err(|e| {
                EconomicsError::Storage(format!(
                    "corrupt WAL line {} in '{}' (DENY on miss): {e}",
                    idx + 1,
                    self.path.display()
                ))
            })?;
            records.push(rec);
        }
        Ok(records)
    }
}
