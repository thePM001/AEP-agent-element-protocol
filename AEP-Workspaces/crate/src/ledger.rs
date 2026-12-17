//! Atomic pairing store, POSIX flock serialization, fsync durability, deterministic tree digest
//! and SHA-256 hash-chained workspace ledger.

use crate::check::{
    is_eloop, make_tail_index_bytes, open_regular_readonly_nofollow, try_read_matching_tail,
    O_NOFOLLOW_FLAG, O_NONBLOCK_FLAG,
};
use crate::ident::{is_valid_work_id, unix_now};
use crate::{Result, WorkspaceError};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub use crate::control::{
    compute_control_checksum, max_recorded_control_epoch_locked, merge_control_records,
    new_control_record, read_control_state, read_control_state_locked, save_control_record_locked,
    validate_control_reason, validate_control_record, ControlMode, ControlState,
    WorkspaceControlRecord, CONTROL_FILE, CONTROL_SCHEMA_VERSION,
};

/// Genesis previous hash for entry sequence 0.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Ledger filename inside `ledger_dir`.
pub const LEDGER_FILE: &str = "workspace-ledger.jsonl";
/// Cached ledger tail index filename inside `ledger_dir` for O(1) append on large logs.
pub const LEDGER_TAIL_FILE: &str = ".workspace-ledger.tail";
/// Minimum ledger byte size before reusing the verified tail index instead of rescanning.
const LEDGER_TAIL_MIN_BYTES: u64 = 64 * 1024;
/// Streaming buffer size used when hashing draft tree files.
const STREAM_HASH_BUF_BYTES: usize = 64 * 1024;
/// Exclusive workspace POSIX `flock` filename inside `ledger_dir`.
pub const LOCK_FILE: &str = ".workspace.lock";
/// Active path-glob reservations index filename inside `ledger_dir`.
pub const RESERVATIONS_FILE: &str = "path-reservations.json";

/// Exclusive POSIX `flock` guard serializing all workspace mutations inside one `ledger_dir`.
///
/// Enforces a strict single-lock discipline with zero nested lock acquisitions: once acquired,
/// callers pass `&WorkspaceLock` into `*_locked` storage helpers instead of re-entering
/// [`lock_workspace`].
pub struct WorkspaceLock {
    file: File,
    ledger_dir: PathBuf,
}

impl WorkspaceLock {
    /// Path to the locked `ledger_dir`.
    pub fn ledger_dir(&self) -> &Path {
        &self.ledger_dir
    }
}

impl Drop for WorkspaceLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Acquire the exclusive workspace POSIX `flock` inside `ledger_dir`.
pub fn lock_workspace(ledger_dir: &Path) -> Result<WorkspaceLock> {
    fs::create_dir_all(ledger_dir).map_err(|source| WorkspaceError::Io {
        path: ledger_dir.display().to_string(),
        source,
    })?;
    let lock_path = ledger_dir.join(LOCK_FILE);
    let mut opts = OpenOptions::new();
    opts.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(O_NOFOLLOW_FLAG);
    let file = opts.open(&lock_path).map_err(|source| WorkspaceError::Io {
        path: lock_path.display().to_string(),
        source,
    })?;
    file.lock().map_err(|source| WorkspaceError::Io {
        path: lock_path.display().to_string(),
        source,
    })?;
    Ok(WorkspaceLock {
        file,
        ledger_dir: ledger_dir.to_path_buf(),
    })
}

/// Flush directory metadata to durable storage after an atomic rename or directory creation.
#[cfg(unix)]
fn sync_dir(dir: &Path) -> Result<()> {
    let handle = File::open(dir).map_err(|source| WorkspaceError::Io {
        path: dir.display().to_string(),
        source,
    })?;
    handle.sync_all().map_err(|source| WorkspaceError::Io {
        path: dir.display().to_string(),
        source,
    })
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> Result<()> {
    Ok(())
}

/// Persist `bytes` to `target` crash-safely via same-directory temp file, file `sync_all`,
/// atomic `rename` and parent-directory `sync_all`.
pub fn write_atomic_fsync(target: &Path, bytes: &[u8]) -> Result<()> {
    let dir = target
        .parent()
        .ok_or_else(|| WorkspaceError::InvalidIdent {
            kind: "parent_dir",
            value: target.display().to_string(),
        })?;
    let dir_existed = dir.is_dir();
    fs::create_dir_all(dir).map_err(|source| WorkspaceError::Io {
        path: dir.display().to_string(),
        source,
    })?;
    if !dir_existed {
        if let Some(grandparent) = dir.parent() {
            if grandparent.is_dir() {
                sync_dir(grandparent)?;
            }
        }
    }

    let file_name = target.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        WorkspaceError::InvalidIdent {
            kind: "file_name",
            value: target.display().to_string(),
        }
    })?;
    let mut nonce = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let tmp = dir.join(format!(
        ".{}.{}.{}.tmp",
        file_name,
        std::process::id(),
        hex::encode(nonce)
    ));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()
    })();
    if let Err(source) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(WorkspaceError::Io {
            path: tmp.display().to_string(),
            source,
        });
    }

    if let Err(source) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(WorkspaceError::Io {
            path: target.display().to_string(),
            source,
        });
    }
    sync_dir(dir)?;
    Ok(())
}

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
    /// Optional normalized path-glob reservations owned by this work session while active.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owns_paths: Vec<String>,
}

/// One active declarative path-glob reservation indexed under `ledger_dir`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PathReservation {
    pub work_id: String,
    pub workspace_id: String,
    pub repository: String,
    pub branch: String,
    pub agent_id: String,
    pub owns_paths: Vec<String>,
    pub created_utc: u64,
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

/// Persist a `WorkRecord` atomically (temp file + file `sync_all` + rename + parent-dir `sync_all`)
/// while the caller already holds [`WorkspaceLock`]. Acquires zero nested locks.
pub fn save_record_locked(lock: &WorkspaceLock, rec: &WorkRecord) -> Result<()> {
    let target = work_record_path(lock.ledger_dir(), &rec.work_id)?;
    let body = serde_json::to_string_pretty(rec)?;
    write_atomic_fsync(&target, body.as_bytes())
}

/// Atomically persist a `WorkRecord` under the workspace POSIX `flock` via temp file, file
/// `sync_all`, rename and parent-directory `sync_all`.
pub fn save_record(ledger_dir: &Path, rec: &WorkRecord) -> Result<()> {
    let lock = lock_workspace(ledger_dir)?;
    save_record_locked(&lock, rec)
}

/// Load a `WorkRecord` by `work_id` while the caller holds [`WorkspaceLock`].
pub fn load_record_locked(lock: &WorkspaceLock, work_id: &str) -> Result<WorkRecord> {
    load_record(lock.ledger_dir(), work_id)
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

/// List all `WorkRecord` entries stored under `ledger_dir` while the caller holds [`WorkspaceLock`].
pub fn list_records_locked(lock: &WorkspaceLock) -> Result<Vec<WorkRecord>> {
    list_records(lock.ledger_dir())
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

pub(crate) fn push_field(h: &mut Sha256, field: &str) {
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

fn verify_ledger_str(raw: &str) -> Result<Vec<LedgerEntry>> {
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

/// Load all entries from `workspace-ledger.jsonl` and verify chain integrity while holding
/// [`WorkspaceLock`].
pub fn read_and_verify_ledger_locked(lock: &WorkspaceLock) -> Result<Vec<LedgerEntry>> {
    read_and_verify_ledger(lock.ledger_dir())
}

/// Load all entries from `workspace-ledger.jsonl` and verify chain integrity.
pub fn read_and_verify_ledger(ledger_dir: &Path) -> Result<Vec<LedgerEntry>> {
    let path = ledger_dir.join(LEDGER_FILE);
    match fs::symlink_metadata(&path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(WorkspaceError::Io {
                path: path.display().to_string(),
                source,
            });
        }
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(WorkspaceError::PolicyDenied(format!(
                "workspace ledger must be a regular non-symlink file: {}",
                path.display()
            )));
        }
        Ok(_) => {}
    }
    let mut file = open_regular_readonly_nofollow(&path)?;
    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .map_err(|source| WorkspaceError::Io {
            path: path.display().to_string(),
            source,
        })?;
    verify_ledger_str(&raw)
}

fn scan_ledger_tip(path: &Path) -> Result<(u64, String, bool)> {
    let mut file = open_regular_readonly_nofollow(path)?;
    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .map_err(|source| WorkspaceError::Io {
            path: path.display().to_string(),
            source,
        })?;
    let existing = verify_ledger_str(&raw)?;
    let (next_seq, prev) = match existing.last() {
        Some(last) => (last.seq + 1, last.entry_hash.clone()),
        None => (0, GENESIS_HASH.to_string()),
    };
    Ok((next_seq, prev, !raw.is_empty() && !raw.ends_with('\n')))
}

/// Append one new chained entry to `workspace-ledger.jsonl` via `O_APPEND` plus an atomically
/// persisted tail index so large ledgers avoid O(N^2) rewrites while keeping full-chain tamper
/// detection on small logs and stat mismatches. Caller must already hold [`WorkspaceLock`].
#[allow(clippy::too_many_arguments)]
pub fn append_ledger_locked(
    lock: &WorkspaceLock,
    event: &str,
    work_id: &str,
    workspace_id: &str,
    lane: &str,
    agent_id: &str,
    ede_draft_id: &str,
    caw_session_id: &str,
    detail: &str,
) -> Result<LedgerEntry> {
    let path = lock.ledger_dir().join(LEDGER_FILE);
    let tail_path = lock.ledger_dir().join(LEDGER_TAIL_FILE);
    let (existed, seq, prev_hash, needs_leading_newline) = match fs::symlink_metadata(&path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            (false, 0u64, GENESIS_HASH.to_string(), false)
        }
        Err(source) => {
            return Err(WorkspaceError::Io {
                path: path.display().to_string(),
                source,
            });
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(WorkspaceError::PolicyDenied(format!(
                    "workspace ledger must be a regular non-symlink file: {}",
                    path.display()
                )));
            }
            if let Some((next_seq, prev)) = (meta.len() >= LEDGER_TAIL_MIN_BYTES)
                .then(|| try_read_matching_tail(&tail_path, &meta))
                .flatten()
            {
                (true, next_seq, prev, false)
            } else {
                let (next_seq, prev, lead) = scan_ledger_tip(&path)?;
                (true, next_seq, prev, lead)
            }
        }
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
    let line = serde_json::to_string(&entry)?;

    let mut chunk = String::with_capacity(line.len() + 2);
    if needs_leading_newline {
        chunk.push('\n');
    }
    chunk.push_str(&line);
    chunk.push('\n');

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    opts.mode(0o600)
        .custom_flags(O_NOFOLLOW_FLAG | O_NONBLOCK_FLAG);
    let mut file = opts.open(&path).map_err(|source| {
        #[cfg(unix)]
        if is_eloop(&source) {
            return WorkspaceError::PolicyDenied(format!(
                "workspace ledger symlink forbidden: {}",
                path.display()
            ));
        }
        WorkspaceError::Io {
            path: path.display().to_string(),
            source,
        }
    })?;
    let pre_meta = file.metadata().map_err(|source| WorkspaceError::Io {
        path: path.display().to_string(),
        source,
    })?;
    if !pre_meta.file_type().is_file() {
        return Err(WorkspaceError::PolicyDenied(format!(
            "workspace ledger must be a regular file: {}",
            path.display()
        )));
    }
    file.write_all(chunk.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|source| WorkspaceError::Io {
            path: path.display().to_string(),
            source,
        })?;
    if !existed {
        sync_dir(lock.ledger_dir())?;
    }
    let post_meta = file.metadata().map_err(|source| WorkspaceError::Io {
        path: path.display().to_string(),
        source,
    })?;
    let tail_bytes = make_tail_index_bytes(&post_meta, entry.seq, &entry.entry_hash)?;
    write_atomic_fsync(&tail_path, &tail_bytes)?;
    Ok(entry)
}

/// Append one new chained entry to `workspace-ledger.jsonl` under the workspace POSIX `flock`,
/// persisting atomically via temp file + file `sync_all` + rename + parent-directory `sync_all`.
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
    let lock = lock_workspace(ledger_dir)?;
    append_ledger_locked(
        &lock,
        event,
        work_id,
        workspace_id,
        lane,
        agent_id,
        ede_draft_id,
        caw_session_id,
        detail,
    )
}

fn ensure_real_tree_dir(tree_root: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(tree_root).map_err(|source| WorkspaceError::Io {
        path: tree_root.display().to_string(),
        source,
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(WorkspaceError::PolicyDenied(format!(
            "draft tree root must be a real non-symlink directory: {}",
            tree_root.display()
        )));
    }
    Ok(())
}

/// Sum total regular-file bytes inside a draft working tree (rejecting symlinks and special files,
/// skipping `.git`, `target` and `node_modules`).
pub fn compute_tree_bytes(tree_root: &Path) -> Result<u64> {
    ensure_real_tree_dir(tree_root)?;
    let mut files = Vec::new();
    collect_files(tree_root, tree_root, &mut files)?;
    let mut total = 0u64;
    for rel in files {
        let full = tree_root.join(&rel);
        let meta = fs::symlink_metadata(&full).map_err(|source| WorkspaceError::Io {
            path: full.display().to_string(),
            source,
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(WorkspaceError::PolicyDenied(format!(
                "symlink or non-regular file forbidden in draft tree: {}",
                full.display()
            )));
        }
        total = total.saturating_add(meta.len());
    }
    Ok(total)
}

/// Deterministically stream-hash every regular file in a draft working tree (rejecting symlinks
/// and special files, skipping `.git`, `target` and `node_modules`).
pub fn compute_tree_digest(tree_root: &Path) -> Result<String> {
    ensure_real_tree_dir(tree_root)?;
    let mut files = Vec::new();
    collect_files(tree_root, tree_root, &mut files)?;
    files.sort();
    let mut h = Sha256::new();
    push_field(&mut h, "aep-workspace-tree-v1");
    let mut buf = vec![0u8; STREAM_HASH_BUF_BYTES];
    for rel in files {
        let full = tree_root.join(&rel);
        let mut file = open_regular_readonly_nofollow(&full)?;
        let expected_len = file
            .metadata()
            .map_err(|source| WorkspaceError::Io {
                path: full.display().to_string(),
                source,
            })?
            .len();
        push_field(&mut h, &rel);
        h.update(expected_len.to_string().as_bytes());
        h.update(b":");
        let mut read_total = 0u64;
        loop {
            let n = file.read(&mut buf).map_err(|source| WorkspaceError::Io {
                path: full.display().to_string(),
                source,
            })?;
            if n == 0 {
                break;
            }
            read_total = read_total.saturating_add(n as u64);
            if read_total > expected_len {
                return Err(WorkspaceError::PolicyDenied(format!(
                    "draft tree file grew while hashing: {}",
                    full.display()
                )));
            }
            h.update(&buf[..n]);
        }
        if read_total != expected_len {
            return Err(WorkspaceError::PolicyDenied(format!(
                "draft tree file shrank while hashing: {}",
                full.display()
            )));
        }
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
        if ftype.is_symlink() {
            return Err(WorkspaceError::PolicyDenied(format!(
                "symlink forbidden in draft tree: {}",
                path.display()
            )));
        }
        if ftype.is_dir() {
            collect_files(root, &path, out)?;
        } else if ftype.is_file() {
            if let Ok(rel) = path.strip_prefix(root) {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        } else {
            return Err(WorkspaceError::PolicyDenied(format!(
                "non-regular file forbidden in draft tree: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Normalize and validate one relative path-glob reservation pattern.
///
/// Rejects empty strings, control characters, backslashes, leading `/` (absolute paths such as
/// `/*`), traversal segments (`..`) and wildcard-all patterns (`.`, `*`, `**`, `**/*`, `*/**`).
pub fn normalize_owns_glob(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(WorkspaceError::PolicyDenied(
            "owns-paths glob must not be empty".to_string(),
        ));
    }
    if trimmed.bytes().any(|b| b.is_ascii_control()) || trimmed.contains('\\') {
        return Err(WorkspaceError::PolicyDenied(format!(
            "owns-paths glob '{raw}' contains forbidden control character or backslash"
        )));
    }
    if trimmed.starts_with('/') {
        return Err(WorkspaceError::PolicyDenied(format!(
            "owns-paths glob '{raw}' must be relative (leading '/' and '/*' are forbidden)"
        )));
    }

    let trailing_slash = trimmed.ends_with('/');
    let mut segs: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(WorkspaceError::PolicyDenied(format!(
                "owns-paths glob '{raw}' contains forbidden traversal segment '..'"
            )));
        }
        if seg == "**" && segs.last().copied() == Some("**") {
            continue;
        }
        segs.push(seg);
    }

    if segs.is_empty() {
        return Err(WorkspaceError::PolicyDenied(format!(
            "owns-paths glob '{raw}' resolves to repository root (wildcard-all is forbidden)"
        )));
    }

    if trailing_slash && segs.last().copied() != Some("**") {
        segs.push("**");
    }

    let all_wildcards = segs
        .iter()
        .all(|s| !s.is_empty() && s.bytes().all(|b| b == b'*' || b == b'?'));
    if all_wildcards {
        return Err(WorkspaceError::PolicyDenied(format!(
            "owns-paths glob '{raw}' is a forbidden wildcard-all pattern"
        )));
    }

    Ok(segs.join("/"))
}

/// Normalize, validate, deduplicate and deterministically sort a list of `--owns-paths` globs.
pub fn normalize_owns_paths(raw_paths: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(raw_paths.len());
    for raw in raw_paths {
        out.push(normalize_owns_glob(raw)?);
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn segment_patterns_intersect(p1: &str, p2: &str) -> bool {
    let a = p1.as_bytes();
    let b = p2.as_bytes();
    let n = a.len();
    let m = b.len();
    let mut dp = vec![vec![false; m + 1]; n + 1];
    dp[n][m] = true;

    for i in (0..=n).rev() {
        for j in (0..=m).rev() {
            if i == n && j == m {
                continue;
            }
            let a_star = i < n && a[i] == b'*';
            let b_star = j < m && b[j] == b'*';
            let matched = if a_star && b_star {
                dp[i + 1][j] || dp[i][j + 1]
            } else if a_star {
                dp[i + 1][j] || (j < m && dp[i][j + 1])
            } else if b_star {
                dp[i][j + 1] || (i < n && dp[i + 1][j])
            } else if i < n && j < m {
                (a[i] == b'?' || b[j] == b'?' || a[i] == b[j]) && dp[i + 1][j + 1]
            } else {
                false
            };
            dp[i][j] = matched;
        }
    }
    dp[0][0]
}

fn globs_intersect_exact(segs_a: &[&str], segs_b: &[&str]) -> bool {
    let n = segs_a.len();
    let m = segs_b.len();
    let mut dp = vec![vec![false; m + 1]; n + 1];
    dp[n][m] = true;

    for i in (0..=n).rev() {
        for j in (0..=m).rev() {
            if i == n && j == m {
                continue;
            }
            let a_ds = i < n && segs_a[i] == "**";
            let b_ds = j < m && segs_b[j] == "**";
            let matched = if a_ds && b_ds {
                dp[i + 1][j] || dp[i][j + 1]
            } else if a_ds {
                dp[i + 1][j] || (j < m && dp[i][j + 1])
            } else if b_ds {
                dp[i][j + 1] || (i < n && dp[i + 1][j])
            } else if i < n && j < m {
                segment_patterns_intersect(segs_a[i], segs_b[j]) && dp[i + 1][j + 1]
            } else {
                false
            };
            dp[i][j] = matched;
        }
    }
    dp[0][0]
}

fn is_literal_dir_prefix_of(prefix: &[&str], target: &[&str]) -> bool {
    if prefix.is_empty() || prefix.len() >= target.len() {
        return false;
    }
    if prefix
        .iter()
        .any(|s| *s == "**" || s.contains('*') || s.contains('?'))
    {
        return false;
    }
    for (p, t) in prefix.iter().zip(target.iter()) {
        if *t == "**" || !segment_patterns_intersect(p, t) {
            return false;
        }
    }
    true
}

/// True when two normalized path-glob patterns can match any common file or share a
/// segment-boundary directory prefix.
pub fn globs_overlap(a: &str, b: &str) -> bool {
    let segs_a: Vec<&str> = a.split('/').filter(|s| !s.is_empty()).collect();
    let segs_b: Vec<&str> = b.split('/').filter(|s| !s.is_empty()).collect();
    if segs_a.is_empty() || segs_b.is_empty() {
        return false;
    }
    globs_intersect_exact(&segs_a, &segs_b)
        || is_literal_dir_prefix_of(&segs_a, &segs_b)
        || is_literal_dir_prefix_of(&segs_b, &segs_a)
}

/// Derive active path-glob reservations from `WorkRecord` entries and persist
/// `path-reservations.json` crash-safely while holding [`WorkspaceLock`]. Acquires zero nested locks.
pub fn sync_reservations_index_locked(lock: &WorkspaceLock) -> Result<Vec<PathReservation>> {
    let records = list_records_locked(lock)?;
    let reservations: Vec<PathReservation> = records
        .into_iter()
        .filter(|r| r.state.is_active() && !r.owns_paths.is_empty())
        .map(|r| PathReservation {
            work_id: r.work_id,
            workspace_id: r.workspace_id,
            repository: r.repository,
            branch: r.branch,
            agent_id: r.agent_id,
            owns_paths: r.owns_paths,
            created_utc: r.created_utc,
        })
        .collect();
    let path = lock.ledger_dir().join(RESERVATIONS_FILE);
    let body = serde_json::to_string_pretty(&reservations)?;
    write_atomic_fsync(&path, body.as_bytes())?;
    Ok(reservations)
}

/// Read all active path-glob reservations from `ledger_dir/path-reservations.json` while holding
/// [`WorkspaceLock`].
pub fn list_reservations_locked(lock: &WorkspaceLock) -> Result<Vec<PathReservation>> {
    list_reservations(lock.ledger_dir())
}

/// Read all active path-glob reservations from `ledger_dir/path-reservations.json`.
pub fn list_reservations(ledger_dir: &Path) -> Result<Vec<PathReservation>> {
    let path = ledger_dir.join(RESERVATIONS_FILE);
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(&path).map_err(|source| WorkspaceError::Io {
        path: path.display().to_string(),
        source,
    })?;
    Ok(serde_json::from_str(&raw)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_valid_globs_and_rejects_traversal_or_wildcard_all() -> Result<()> {
        assert_eq!(normalize_owns_glob("./src//auth/**")?, "src/auth/**");
        assert_eq!(normalize_owns_glob("src/auth/")?, "src/auth/**");
        assert_eq!(normalize_owns_glob("src/auth/**/**")?, "src/auth/**");
        assert_eq!(normalize_owns_glob("Cargo.toml")?, "Cargo.toml");
        assert_eq!(
            normalize_owns_paths(&[
                "src/ui/**".to_string(),
                "./src/auth/**".to_string(),
                "src/auth/**".to_string(),
            ])?,
            vec!["src/auth/**".to_string(), "src/ui/**".to_string()]
        );

        for bad in [
            "",
            "   ",
            ".",
            "./",
            "./.",
            "/",
            "/*",
            "/**",
            "/src/auth/**",
            "*",
            "**",
            "**/*",
            "*/**",
            "*/*",
            "?",
            "..",
            "../secret",
            "src/../etc/passwd",
            "src\\auth\\login.rs",
            "src/auth\nlogin.rs",
        ] {
            assert!(
                matches!(
                    normalize_owns_glob(bad),
                    Err(WorkspaceError::PolicyDenied(_))
                ),
                "expected PolicyDenied for '{bad}'"
            );
        }
        Ok(())
    }

    #[test]
    fn detects_glob_and_directory_prefix_overlaps_accurately() {
        assert!(globs_overlap("src/auth/**", "src/auth/login.rs"));
        assert!(globs_overlap("src/auth/login.rs", "src/auth/**"));
        assert!(globs_overlap("src/auth/**", "src/auth/v2/oauth/token.rs"));
        assert!(globs_overlap("src/auth", "src/auth/login.rs"));
        assert!(globs_overlap("src/auth", "src/auth/**"));
        assert!(globs_overlap("src/auth", "src/*/login.rs"));
        assert!(globs_overlap("src/auth/*.rs", "src/auth/login.rs"));
        assert!(globs_overlap("src/auth/a*.rs", "src/auth/*b.rs"));
        assert!(globs_overlap("src/**/login.rs", "src/auth/login.rs"));
        assert!(globs_overlap("src/**/login.rs", "src/login.rs"));
        assert!(globs_overlap("crates/*/src/lib.rs", "crates/auth/src/**"));
        assert!(globs_overlap("**/*.rs", "src/auth/login.rs"));

        assert!(!globs_overlap("src/auth/**", "src/ui/**"));
        assert!(!globs_overlap("src/auth", "src/auth2/login.rs"));
        assert!(!globs_overlap("src/auth/login.rs", "src/auth/logout.rs"));
        assert!(!globs_overlap("src/auth/*.rs", "src/auth/README.md"));
        assert!(!globs_overlap("src/auth/*.rs", "src/auth/sub/login.rs"));
        assert!(!globs_overlap("src/auth/foo*.rs", "src/auth/bar*.rs"));
        assert!(!globs_overlap("src/**/login.rs", "src/auth/logout.rs"));
        assert!(!globs_overlap("src/**/*.rs", "src/auth/**/*.md"));
        assert!(!globs_overlap("Cargo.toml", "Cargo.lock"));
    }

    #[test]
    fn aep_sec_050_draft_tree_symlink_rejected() -> Result<()> {
        struct Cleanup(PathBuf, PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
                let _ = fs::remove_file(&self.1);
            }
        }
        let fault = std::env::var("AEP_SEC050_FAULT").as_deref() == Ok("1");
        let id = crate::ident::new_work_id(unix_now());
        let dir = std::env::temp_dir().join(format!("aepsec050-wks-sym-{id}"));
        let outside = std::env::temp_dir().join(format!("aepsec050-wks-out-{id}.txt"));
        let _guard = Cleanup(dir.clone(), outside.clone());
        fs::create_dir_all(&dir).map_err(|source| WorkspaceError::Io {
            path: dir.display().to_string(),
            source,
        })?;
        fs::write(&outside, b"secret-outside").map_err(|source| WorkspaceError::Io {
            path: outside.display().to_string(),
            source,
        })?;
        fs::write(dir.join("ok.txt"), b"hello").map_err(|source| WorkspaceError::Io {
            path: "ok.txt".to_string(),
            source,
        })?;

        let clean_digest = compute_tree_digest(&dir)?;
        assert_eq!(clean_digest.len(), 64);
        assert_eq!(compute_tree_bytes(&dir)?, 5);

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, dir.join("escape.txt")).map_err(|source| {
                WorkspaceError::Io {
                    path: "escape.txt".to_string(),
                    source,
                }
            })?;
            let digest_res = compute_tree_digest(&dir);
            let bytes_res = compute_tree_bytes(&dir);
            assert_eq!(
                matches!(digest_res, Err(WorkspaceError::PolicyDenied(_))),
                !fault
            );
            assert!(matches!(bytes_res, Err(WorkspaceError::PolicyDenied(_))));
        }

        // Also confirm O_APPEND ledger creates the tail index and verifies cleanly.
        let ledger_dir = dir.join("ledger");
        let e0 = append_ledger(
            &ledger_dir,
            "open",
            "w1",
            "default",
            "dev",
            "a",
            "d",
            "c",
            "ok",
        )?;
        let e1 = append_ledger(
            &ledger_dir,
            "scan",
            "w1",
            "default",
            "dev",
            "a",
            "d",
            "c",
            "ok",
        )?;
        assert_eq!(e0.seq, 0);
        assert_eq!(e1.seq, 1);
        assert!(ledger_dir.join(LEDGER_TAIL_FILE).is_file());
        assert_eq!(read_and_verify_ledger(&ledger_dir)?.len(), 2);

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_file(&outside);
        Ok(())
    }
}
