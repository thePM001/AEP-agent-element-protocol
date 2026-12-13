//! Hash-chained local session audit log for COSHELL Basic.
//!
//! Every event line carries the SHA-256 hash of the previous line (`prev_hash`)
//! and its own canonical `entry_hash`. Editing, deleting or reordering any line
//! breaks verification deterministically.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{CoshellError, Result};

/// Genesis prev_hash for the first audit record in a session chain.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// One immutable record in a session audit chain.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEntry {
    /// 1-based monotonic sequence index.
    pub seq: u64,
    /// Unix epoch milliseconds when the event was recorded.
    pub ts_ms: u64,
    /// Owning session cell identifier.
    pub session_id: String,
    /// Event kind (for example `cell.spawn`, `cell.exec`, `cell.deliver`, `cell.terminate`).
    pub event: String,
    /// Decision outcome (`allow`, `deny` or `info`).
    pub outcome: String,
    /// Human-readable detail string.
    pub detail: String,
    /// SHA-256 hex of the preceding entry (`GENESIS_HASH` for seq 1).
    pub prev_hash: String,
    /// SHA-256 hex covering `(seq, ts_ms, session_id, event, outcome, detail, prev_hash)`.
    pub entry_hash: String,
}

impl AuditEntry {
    fn compute_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"aep-coshell-audit-v1\0");
        h.update(self.seq.to_be_bytes());
        h.update(self.ts_ms.to_be_bytes());
        h.update(self.session_id.as_bytes());
        h.update(b"\0");
        h.update(self.event.as_bytes());
        h.update(b"\0");
        h.update(self.outcome.as_bytes());
        h.update(b"\0");
        h.update(self.detail.as_bytes());
        h.update(b"\0");
        h.update(self.prev_hash.as_bytes());
        hex::encode(h.finalize())
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Appends one signed-chain audit record to `audit_path` and returns the written entry.
pub fn append_audit_entry(
    audit_path: &Path,
    session_id: &str,
    event: &str,
    outcome: &str,
    detail: &str,
) -> Result<AuditEntry> {
    if let Some(parent) = audit_path.parent() {
        fs::create_dir_all(parent).map_err(|source| CoshellError::Io {
            path: parent.display().to_string(),
            source,
        })?;
    }

    let existing = read_audit_entries(audit_path)?;
    let (seq, prev_hash) = match existing.last() {
        Some(last) => (last.seq + 1, last.entry_hash.clone()),
        None => (1, GENESIS_HASH.to_string()),
    };

    let mut entry = AuditEntry {
        seq,
        ts_ms: now_ms(),
        session_id: session_id.to_string(),
        event: event.to_string(),
        outcome: outcome.to_string(),
        detail: detail.to_string(),
        prev_hash,
        entry_hash: String::new(),
    };
    entry.entry_hash = entry.compute_hash();

    let line = serde_json::to_string(&entry)?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(audit_path)
        .map_err(|source| CoshellError::Io {
            path: audit_path.display().to_string(),
            source,
        })?;
    writeln!(file, "{line}").map_err(|source| CoshellError::Io {
        path: audit_path.display().to_string(),
        source,
    })?;
    Ok(entry)
}

/// Reads all audit entries from `audit_path`. Returns empty vector if the file does not exist yet.
pub fn read_audit_entries(audit_path: &Path) -> Result<Vec<AuditEntry>> {
    if !audit_path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(audit_path).map_err(|source| CoshellError::Io {
        path: audit_path.display().to_string(),
        source,
    })?;
    let mut out = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let parsed: AuditEntry = serde_json::from_str(line).map_err(|e| {
            CoshellError::AuditCorrupt(format!("line {}: malformed JSON ({e})", idx + 1))
        })?;
        out.push(parsed);
    }
    Ok(out)
}

/// Verifies the full SHA-256 hash chain at `audit_path`.
/// Returns the verified entry count on success.
pub fn verify_audit_chain(audit_path: &Path) -> Result<usize> {
    let entries = read_audit_entries(audit_path)?;
    let mut expected_prev = GENESIS_HASH.to_string();

    for (expected_seq, entry) in (1u64..).zip(entries.iter()) {
        if entry.seq != expected_seq {
            return Err(CoshellError::AuditCorrupt(format!(
                "sequence discontinuity: expected {}, got {}",
                expected_seq, entry.seq
            )));
        }
        if entry.prev_hash != expected_prev {
            return Err(CoshellError::AuditCorrupt(format!(
                "prev_hash mismatch at seq {}",
                entry.seq
            )));
        }
        let recomputed = entry.compute_hash();
        if entry.entry_hash != recomputed {
            return Err(CoshellError::AuditCorrupt(format!(
                "entry_hash mismatch at seq {}",
                entry.seq
            )));
        }
        expected_prev = entry.entry_hash.clone();
    }
    Ok(entries.len())
}

/// Appends one hash-chained escalation lifecycle record (`cell.freeze`, `cell.resume`,
/// `cell.rollback`) pinning `checkpoint_id` and `dry_run_diff_sha256`.
pub fn append_escalation_audit_entry(
    audit_path: &Path,
    session_id: &str,
    event: &str,
    outcome: &str,
    checkpoint_id: &str,
    dry_run_diff_sha256: &str,
    detail: &str,
) -> Result<AuditEntry> {
    let formatted =
        format!("checkpoint_id={checkpoint_id} diff_sha256={dry_run_diff_sha256} detail={detail}");
    append_audit_entry(audit_path, session_id, event, outcome, &formatted)
}

/// Verifies the full SHA-256 hash chain and returns `(verified_entries, event_counts)`
/// keyed by event name (`cell.freeze`, `cell.resume`, `cell.rollback`, etc.).
pub fn verify_and_count_escalation_events(
    audit_path: &Path,
) -> Result<(usize, std::collections::BTreeMap<String, usize>)> {
    let verified_entries = verify_audit_chain(audit_path)?;
    let entries = read_audit_entries(audit_path)?;
    let mut counts = std::collections::BTreeMap::new();
    for entry in entries {
        *counts.entry(entry.event).or_insert(0) += 1;
    }
    Ok((verified_entries, counts))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_chain_verifies_and_detects_tampering() -> Result<()> {
        let dir = tempfile::tempdir().map_err(|source| CoshellError::Io {
            path: "tempdir".into(),
            source,
        })?;
        let log_path = dir.path().join("audit.jsonl");

        let e1 = append_audit_entry(&log_path, "cell-1", "cell.spawn", "allow", "spawned")?;
        let e2 = append_audit_entry(&log_path, "cell-1", "cell.exec", "allow", "ls")?;
        assert_eq!(e1.seq, 1);
        assert_eq!(e2.prev_hash, e1.entry_hash);
        assert_eq!(verify_audit_chain(&log_path)?, 2);

        // Tamper with one character in line 1 and verify DENY.
        let raw = fs::read_to_string(&log_path).map_err(|source| CoshellError::Io {
            path: log_path.display().to_string(),
            source,
        })?;
        let tampered = raw.replacen("spawned", "altered", 1);
        fs::write(&log_path, tampered).map_err(|source| CoshellError::Io {
            path: log_path.display().to_string(),
            source,
        })?;
        assert!(verify_audit_chain(&log_path).is_err());
        Ok(())
    }
}
