//! Atomic pairing store, deterministic tree digest and SHA-256 hash-chained workspace ledger.

use crate::ident::{is_valid_work_id, unix_now};
use crate::{Result, WorkspaceError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Genesis previous hash for entry sequence 0.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Ledger filename inside `ledger_dir`.
pub const LEDGER_FILE: &str = "workspace-ledger.jsonl";

/// Lifecycle state of one paired EDE + CAW work session.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WorkState {
    Open,
    Scanned,
    Verified,
    Promoted,
    Closed,
    RolledBack,
}

impl WorkState {
    /// True when the work session still holds an active draft and sandbox.
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Open | Self::Scanned | Self::Verified)
    }
}

/// Sealed pairing record binding one workspace + lane + EDE draft + CAW session.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkRecord {
    pub work_id: String,
    pub workspace_id: String,
    pub lane: String,
    pub repository: String,
    pub branch: String,
    pub agent_id: String,
    pub ede_draft_id: String,
    pub caw_session_id: String,
    pub tree_path: String,
    pub last_scan_id: Option<String>,
    pub last_verify_digest: Option<String>,
    pub verify_commands_passed: usize,
    pub promote_commit: Option<String>,
    pub created_utc: u64,
    pub updated_utc: u64,
    pub closed_utc: Option<u64>,
    pub state: WorkState,
}

/// One append-only SHA-256 hash-chained ledger record.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LedgerEntry {
    pub seq: u64,
    pub utc: u64,
    pub event: String,
    pub work_id: String,
    pub workspace_id: String,
    pub lane: String,
    pub agent_id: String,
    pub ede_draft_id: String,
    pub caw_session_id: String,
    pub detail: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

fn work_dir(ledger_dir: &Path) -> PathBuf {
    ledger_dir.join("work")
}

fn work_record_path(ledger_dir: &Path, work_id: &str) -> Result<PathBuf> {
    if !is_valid_work_id(work_id) {
        return Err(WorkspaceError::InvalidIdent {
            kind: "work_id",
            value: work_id.to_string(),
        });
    }
    Ok(work_dir(ledger_dir).join(format!("{work_id}.json")))
}

/// Atomically persist a `WorkRecord` via temp file + rename.
pub fn save_record(ledger_dir: &Path, rec: &WorkRecord) -> Result<()> {
    let dir = work_dir(ledger_dir);
    fs::create_dir_all(&dir).map_err(|source| WorkspaceError::Io {
        path: dir.display().to_string(),
        source,
    })?;
    let target = work_record_path(ledger_dir, &rec.work_id)?;
    let tmp = dir.join(format!(".{}.tmp", rec.work_id));
    let body = serde_json::to_string_pretty(rec)?;
    fs::write(&tmp, body).map_err(|source| WorkspaceError::Io {
        path: tmp.display().to_string(),
        source,
    })?;
    fs::rename(&tmp, &target).map_err(|source| WorkspaceError::Io {
        path: target.display().to_string(),
        source,
    })?;
    Ok(())
}

/// Load a `WorkRecord` by `work_id`.
pub fn load_record(ledger_dir: &Path, work_id: &str) -> Result<WorkRecord> {
    let path = work_record_path(ledger_dir, work_id)?;
    if !path.is_file() {
        return Err(WorkspaceError::NotFound {
            kind: "work_id",
            value: work_id.to_string(),
        });
    }
    let raw = fs::read_to_string(&path).map_err(|source| WorkspaceError::Io {
        path: path.display().to_string(),
        source,
    })?;
    Ok(serde_json::from_str(&raw)?)
}

/// List all `WorkRecord` entries stored under `ledger_dir`, sorted by `created_utc` then `work_id`.
pub fn list_records(ledger_dir: &Path) -> Result<Vec<WorkRecord>> {
    let dir = work_dir(ledger_dir);
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let entries = fs::read_dir(&dir).map_err(|source| WorkspaceError::Io {
        path: dir.display().to_string(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| WorkspaceError::Io {
            path: dir.display().to_string(),
            source,
        })?;
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let raw = fs::read_to_string(&p).map_err(|source| WorkspaceError::Io {
            path: p.display().to_string(),
            source,
        })?;
        let rec: WorkRecord = serde_json::from_str(&raw)?;
        out.push(rec);
    }
    out.sort_by(|a, b| {
        a.created_utc
            .cmp(&b.created_utc)
            .then(a.work_id.cmp(&b.work_id))
    });
    Ok(out)
}

fn push_field(h: &mut Sha256, field: &str) {
    h.update(field.len().to_string().as_bytes());
    h.update(b":");
    h.update(field.as_bytes());
}

/// Compute the deterministic SHA-256 hash over all content fields of a ledger entry.
pub fn compute_entry_hash(entry: &LedgerEntry) -> String {
    let mut h = Sha256::new();
    push_field(&mut h, "aep-workspace-ledger-v1");
    push_field(&mut h, &entry.seq.to_string());
    push_field(&mut h, &entry.utc.to_string());
    push_field(&mut h, &entry.event);
    push_field(&mut h, &entry.work_id);
    push_field(&mut h, &entry.workspace_id);
    push_field(&mut h, &entry.lane);
    push_field(&mut h, &entry.agent_id);
    push_field(&mut h, &entry.ede_draft_id);
    push_field(&mut h, &entry.caw_session_id);
    push_field(&mut h, &entry.detail);
    push_field(&mut h, &entry.prev_hash);
    hex::encode(h.finalize())
}

/// Load all entries from `workspace-ledger.jsonl` and verify chain integrity.
pub fn read_and_verify_ledger(ledger_dir: &Path) -> Result<Vec<LedgerEntry>> {
    let path = ledger_dir.join(LEDGER_FILE);
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(&path).map_err(|source| WorkspaceError::Io {
        path: path.display().to_string(),
        source,
    })?;
    let mut entries = Vec::new();
    let mut expected_prev = GENESIS_HASH.to_string();
    for (idx, line) in raw.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let entry: LedgerEntry = serde_json::from_str(line).map_err(|e| {
            WorkspaceError::LedgerCorrupt(format!("line {} invalid json: {e}", idx + 1))
        })?;
        let expected_seq = entries.len() as u64;
        if entry.seq != expected_seq {
            return Err(WorkspaceError::LedgerCorrupt(format!(
                "line {} seq {} expected {}",
                idx + 1,
                entry.seq,
                expected_seq
            )));
        }
        if entry.prev_hash != expected_prev {
            return Err(WorkspaceError::LedgerCorrupt(format!(
                "line {} prev_hash mismatch",
                idx + 1
            )));
        }
        let computed = compute_entry_hash(&entry);
        if entry.entry_hash != computed {
            return Err(WorkspaceError::LedgerCorrupt(format!(
                "line {} entry_hash mismatch (tampered record)",
                idx + 1
            )));
        }
        expected_prev = entry.entry_hash.clone();
        entries.push(entry);
    }
    Ok(entries)
}

/// Append one new chained entry to `workspace-ledger.jsonl` after verifying the existing chain.
#[allow(clippy::too_many_arguments)]
pub fn append_ledger(
    ledger_dir: &Path,
    event: &str,
    work_id: &str,
    workspace_id: &str,
    lane: &str,
    agent_id: &str,
    ede_draft_id: &str,
    caw_session_id: &str,
    detail: &str,
) -> Result<LedgerEntry> {
    fs::create_dir_all(ledger_dir).map_err(|source| WorkspaceError::Io {
        path: ledger_dir.display().to_string(),
        source,
    })?;
    let existing = read_and_verify_ledger(ledger_dir)?;
    let (seq, prev_hash) = match existing.last() {
        Some(last) => (last.seq + 1, last.entry_hash.clone()),
        None => (0, GENESIS_HASH.to_string()),
    };
    let mut entry = LedgerEntry {
        seq,
        utc: unix_now(),
        event: event.to_string(),
        work_id: work_id.to_string(),
        workspace_id: workspace_id.to_string(),
        lane: lane.to_string(),
        agent_id: agent_id.to_string(),
        ede_draft_id: ede_draft_id.to_string(),
        caw_session_id: caw_session_id.to_string(),
        detail: detail.to_string(),
        prev_hash,
        entry_hash: String::new(),
    };
    entry.entry_hash = compute_entry_hash(&entry);
    let path = ledger_dir.join(LEDGER_FILE);
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|source| WorkspaceError::Io {
            path: path.display().to_string(),
            source,
        })?;
    let line = serde_json::to_string(&entry)?;
    writeln!(file, "{line}").map_err(|source| WorkspaceError::Io {
        path: path.display().to_string(),
        source,
    })?;
    Ok(entry)
}

/// Deterministically hash every regular file in a draft working tree (skipping `.git`, `target` and `node_modules`).
pub fn compute_tree_digest(tree_root: &Path) -> Result<String> {
    let mut files = Vec::new();
    collect_files(tree_root, tree_root, &mut files)?;
    files.sort();
    let mut h = Sha256::new();
    push_field(&mut h, "aep-workspace-tree-v1");
    for rel in files {
        let full = tree_root.join(&rel);
        let bytes = fs::read(&full).map_err(|source| WorkspaceError::Io {
            path: full.display().to_string(),
            source,
        })?;
        push_field(&mut h, &rel);
        h.update(bytes.len().to_string().as_bytes());
        h.update(b":");
        h.update(&bytes);
    }
    Ok(hex::encode(h.finalize()))
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<()> {
    let entries = fs::read_dir(dir).map_err(|source| WorkspaceError::Io {
        path: dir.display().to_string(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| WorkspaceError::Io {
            path: dir.display().to_string(),
            source,
        })?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(name_str.as_ref(), ".git" | "target" | "node_modules") {
            continue;
        }
        let path = entry.path();
        let ftype = entry.file_type().map_err(|source| WorkspaceError::Io {
            path: path.display().to_string(),
            source,
        })?;
        if ftype.is_dir() {
            collect_files(root, &path, out)?;
        } else if ftype.is_file() {
            if let Ok(rel) = path.strip_prefix(root) {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    Ok(())
}
