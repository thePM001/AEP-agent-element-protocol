//! Durable causal state persistence (`SqliteCausalStore` with WAL + atomic `FileCausalStore` JSONL)
//! and Evidence Ledger (`09`) Strand A `EntryDAG` cross-link export.
//!
//! Strict `DENY on miss`: corrupt JSONL lines, dot-segment path escapes or symlink
//! escapes return an explicit error instead of silently skipping records.

use crate::causal::{canonical_json, sha256_hex, CausalEventRecord, CausalOrderingEngine};
use crate::mtl::TemporalHistory;
#[cfg(feature = "sqlite")]
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

/// Complete persisted runtime checkpoint for crash recovery.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DurableCheckpoint {
    pub version: u32,
    pub session_id: String,
    pub saved_at_ms: i64,
    pub satisfied_actions: BTreeSet<String>,
    #[serde(default)]
    pub satisfaction_counts: BTreeMap<String, u64>,
    pub temporal_history: TemporalHistory,
    pub causal: CausalOrderingEngine,
    pub chain_sha256: String,
}

impl DurableCheckpoint {
    pub fn compute_digest(&self) -> String {
        let body = serde_json::json!({
            "version": self.version,
            "session_id": self.session_id,
            "saved_at_ms": self.saved_at_ms,
            "satisfied_actions": self.satisfied_actions,
            "satisfaction_counts": self.satisfaction_counts,
            "temporal_history": self.temporal_history,
            "causal": self.causal,
        });
        sha256_hex(canonical_json(&body).as_bytes())
    }

    pub fn seal(mut self) -> Self {
        self.version = 2;
        self.chain_sha256 = self.compute_digest();
        self
    }

    pub fn verify(&self) -> Result<(), String> {
        let expected = self.compute_digest();
        if self.chain_sha256 != expected {
            return Err(format!(
                "checkpoint digest mismatch: stored '{}' != computed '{}'",
                self.chain_sha256, expected
            ));
        }
        self.causal.verify_dag_integrity()
    }
}

/// Export record shaped for Evidence Ledger (`09`) Strand A `EntryDAG` linkage.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EvidenceHelixLink {
    pub schema: String,
    pub entry_id: String,
    pub parent_ids: Vec<String>,
    pub session_id: String,
    pub agent_id: String,
    pub action_path: String,
    pub bridge_ts_ms: i64,
    pub payload_sha256: String,
}

impl From<&CausalEventRecord> for EvidenceHelixLink {
    fn from(rec: &CausalEventRecord) -> Self {
        Self {
            schema: String::from("aep.dynaep.evidence-link.v1"),
            entry_id: rec.event_id.clone(),
            parent_ids: rec.parent_event_ids.clone(),
            session_id: rec.session_id.clone(),
            agent_id: rec.agent_id.clone(),
            action_path: rec.action_path.clone(),
            bridge_ts_ms: rec.bridge_ts_ms,
            payload_sha256: rec.payload_sha256.clone(),
        }
    }
}

/// Reject relative dot segments (`..`) and symlink escapes relative to `root`.
pub fn validate_contained_path(root: &Path, rel: &Path) -> Result<PathBuf, String> {
    if rel.is_absolute() {
        return Err(format!("absolute path refused: {}", rel.display()));
    }
    for comp in rel.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("path escape component refused: {}", rel.display()));
            }
            Component::CurDir | Component::Normal(_) => {}
        }
    }
    let canon_root =
        fs::canonicalize(root).map_err(|e| format!("canonicalize root {}: {e}", root.display()))?;
    let candidate = canon_root.join(rel);
    if let Ok(meta) = fs::symlink_metadata(&candidate) {
        if meta.file_type().is_symlink() {
            return Err(format!("symlink refused: {}", candidate.display()));
        }
    }
    if candidate.exists() {
        let canon = fs::canonicalize(&candidate)
            .map_err(|e| format!("canonicalize target {}: {e}", candidate.display()))?;
        if !canon.starts_with(&canon_root) {
            return Err(format!("symlink escape outside root: {}", canon.display()));
        }
    }
    Ok(candidate)
}

/// Atomic JSONL append + strict loader store.
#[derive(Debug, Clone)]
pub struct FileCausalStore {
    path: PathBuf,
}

impl FileCausalStore {
    pub fn open_contained(root: &Path, rel: &Path) -> Result<Self, String> {
        let path = validate_contained_path(root, rel)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create dir: {e}"))?;
        }
        Ok(Self { path })
    }

    pub fn open_path(path: PathBuf) -> Result<Self, String> {
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() {
                return Err(format!("symlink refused: {}", path.display()));
            }
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| format!("create dir: {e}"))?;
            }
        }
        Ok(Self { path })
    }

    /// Append one sealed checkpoint JSONL line atomically with `sync_data`.
    pub fn append_checkpoint(&self, cp: &DurableCheckpoint) -> Result<(), String> {
        cp.verify()?;
        let line = serde_json::to_string(cp).map_err(|e| format!("serialize checkpoint: {e}"))?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| format!("open {}: {e}", self.path.display()))?;
        f.write_all(line.as_bytes())
            .and_then(|_| f.write_all(b"\n"))
            .and_then(|_| f.sync_data())
            .map_err(|e| format!("write {}: {e}", self.path.display()))
    }

    /// Strict load of every checkpoint line (`DENY on miss` on any corrupt line or bad digest).
    pub fn load_all_strict(&self) -> Result<Vec<DurableCheckpoint>, String> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&self.path)
            .map_err(|e| format!("read {}: {e}", self.path.display()))?;
        let mut out = Vec::new();
        for (idx, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let cp: DurableCheckpoint = serde_json::from_str(trimmed).map_err(|e| {
                format!(
                    "corrupt checkpoint JSONL at line {} in {}: {e}",
                    idx + 1,
                    self.path.display()
                )
            })?;
            cp.verify()
                .map_err(|e| format!("invalid checkpoint digest/DAG at line {}: {e}", idx + 1))?;
            out.push(cp);
        }
        Ok(out)
    }

    /// Return the latest verified checkpoint, if any.
    pub fn load_latest_strict(&self) -> Result<Option<DurableCheckpoint>, String> {
        let mut all = self.load_all_strict()?;
        Ok(all.pop())
    }

    /// Compact the JSONL file to only the latest verified checkpoint via atomic write + rename.
    pub fn compact(&self) -> Result<Option<DurableCheckpoint>, String> {
        let Some(latest) = self.load_latest_strict()? else {
            return Ok(None);
        };
        let line =
            serde_json::to_string(&latest).map_err(|e| format!("serialize checkpoint: {e}"))?;
        let tmp = self
            .path
            .with_extension(format!("compact.{}.tmp", std::process::id()));
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp)
                .map_err(|e| format!("open compact temp {}: {e}", tmp.display()))?;
            f.write_all(line.as_bytes())
                .and_then(|_| f.write_all(b"\n"))
                .and_then(|_| f.sync_data())
                .map_err(|e| format!("write compact temp {}: {e}", tmp.display()))?;
        }
        fs::rename(&tmp, &self.path)
            .map_err(|e| format!("rename compact temp {}: {e}", self.path.display()))?;
        Ok(Some(latest))
    }
}

/// SQLite WAL durable causal store backed by `rusqlite`.
#[cfg(feature = "sqlite")]
pub struct SqliteCausalStore {
    conn: Connection,
}

#[cfg(feature = "sqlite")]
impl SqliteCausalStore {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(format!("sqlite symlink refused: {}", path.display()));
            }
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| format!("create dir: {e}"))?;
            }
        }
        let conn = Connection::open(path).map_err(|e| format!("sqlite open: {e}"))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| format!("sqlite WAL: {e}"))?;
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(|e| format!("sqlite sync: {e}"))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS dynaep_checkpoints (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                saved_at_ms INTEGER NOT NULL,
                chain_sha256 TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS dynaep_causal_events (
                event_id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                action_path TEXT NOT NULL,
                bridge_ts_ms INTEGER NOT NULL,
                record_json TEXT NOT NULL
            );",
        )
        .map_err(|e| format!("sqlite schema: {e}"))?;
        Ok(Self { conn })
    }

    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory().map_err(|e| format!("sqlite mem: {e}"))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS dynaep_checkpoints (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                saved_at_ms INTEGER NOT NULL,
                chain_sha256 TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS dynaep_causal_events (
                event_id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                action_path TEXT NOT NULL,
                bridge_ts_ms INTEGER NOT NULL,
                record_json TEXT NOT NULL
            );",
        )
        .map_err(|e| format!("sqlite schema: {e}"))?;
        Ok(Self { conn })
    }

    pub fn save_checkpoint(&mut self, cp: &DurableCheckpoint) -> Result<(), String> {
        cp.verify()?;
        let json = serde_json::to_string(cp).map_err(|e| format!("serialize: {e}"))?;
        let tx = self
            .conn
            .transaction()
            .map_err(|e| format!("sqlite tx: {e}"))?;
        tx.execute(
            "INSERT INTO dynaep_checkpoints (session_id, saved_at_ms, chain_sha256, payload_json)
             VALUES (?1, ?2, ?3, ?4)",
            params![cp.session_id, cp.saved_at_ms, cp.chain_sha256, json],
        )
        .map_err(|e| format!("sqlite insert checkpoint: {e}"))?;

        for rec in cp.causal.committed_events.values() {
            let rjson = serde_json::to_string(rec).map_err(|e| format!("serialize event: {e}"))?;
            tx.execute(
                "INSERT OR IGNORE INTO dynaep_causal_events
                 (event_id, session_id, agent_id, action_path, bridge_ts_ms, record_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    rec.event_id,
                    rec.session_id,
                    rec.agent_id,
                    rec.action_path,
                    rec.bridge_ts_ms,
                    rjson
                ],
            )
            .map_err(|e| format!("sqlite insert event: {e}"))?;
        }
        tx.commit().map_err(|e| format!("sqlite commit: {e}"))
    }

    pub fn load_latest_strict(&self) -> Result<Option<DurableCheckpoint>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT chain_sha256, payload_json FROM dynaep_checkpoints ORDER BY id DESC LIMIT 1",
            )
            .map_err(|e| format!("sqlite prepare: {e}"))?;
        let mut rows = stmt.query([]).map_err(|e| format!("sqlite query: {e}"))?;
        let Some(row) = rows.next().map_err(|e| format!("sqlite next: {e}"))? else {
            return Ok(None);
        };
        let stored_hash: String = row.get(0).map_err(|e| format!("sqlite col0: {e}"))?;
        let payload: String = row.get(1).map_err(|e| format!("sqlite col1: {e}"))?;
        let cp: DurableCheckpoint = serde_json::from_str(&payload)
            .map_err(|e| format!("corrupt sqlite checkpoint: {e}"))?;
        if cp.chain_sha256 != stored_hash {
            return Err(String::from("sqlite checkpoint column hash mismatch"));
        }
        cp.verify()?;
        Ok(Some(cp))
    }

    pub fn event_count(&self) -> Result<u64, String> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM dynaep_causal_events", [], |r| {
                r.get(0)
            })
            .map_err(|e| format!("sqlite count: {e}"))?;
        Ok(count.max(0) as u64)
    }

    /// Compact old checkpoint rows while retaining the latest verified checkpoint.
    pub fn compact(&mut self) -> Result<usize, String> {
        let deleted = self
            .conn
            .execute(
                "DELETE FROM dynaep_checkpoints WHERE id < (SELECT COALESCE(MAX(id), 0) FROM dynaep_checkpoints)",
                [],
            )
            .map_err(|e| format!("sqlite compact: {e}"))?;
        Ok(deleted)
    }
}
