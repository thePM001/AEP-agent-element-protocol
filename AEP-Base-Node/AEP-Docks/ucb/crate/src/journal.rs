//! Node-keyed HMAC-SHA256 hash-chained Extend-Write evidence log and persistent
//! bounded replay index.

use crate::journal_bridge::{
    append_keyed_record, check_named_tail_rollback, recover_verified_prefix_from_file,
    verify_keyed_entries,
};
use aep_ucb_perimeter_v1::WireLimits;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use tokio::sync::{Mutex, MutexGuard};
use zeroize::Zeroizing;

const JOURNAL_FILE: &str = "ucb-diff-journal.jsonl";
const JOURNAL_KEY_FILE: &str = ".ucb-journal.key";
const REPLAY_LOG_FILE: &str = "ucb-replay-window.log";
/// Bounded persistent replay window capacity.
pub const MAX_REPLAY_ENTRIES: usize = 10_000;
/// Default maximum number of rotated journal segments retained on disk.
pub const DEFAULT_MAX_ROTATED_SEGMENTS: usize = 16;

static ROTATION_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffRecord {
    pub diff_id: String,
    pub recorded_at: String,
    pub operation: String,
    #[serde(default)]
    pub event_id: Option<i64>,
    #[serde(default)]
    pub frame_digest: Option<String>,
    #[serde(default)]
    pub binding_fingerprint: Option<Value>,
    #[serde(default)]
    pub foreign_protocol: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub snapshot: Option<Value>,
    #[serde(default)]
    pub prev_digest: String,
    #[serde(default)]
    pub record_digest: String,
    /// Tail digest of the immediately preceding rotated journal segment when this
    /// record starts a new segment after rotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_segment_digest: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified_ns: u128,
    ino: u64,
}

#[derive(Debug, Default)]
struct TailCache {
    initialized: bool,
    chain_verified: bool,
    last_digest: Option<String>,
    pending_segment_anchor: Option<String>,
    stamp: Option<FileStamp>,
    rotated_stamps: Vec<(String, Option<FileStamp>)>,
}

#[derive(Clone)]
pub struct DiffJournal {
    path: PathBuf,
    hmac_key: Arc<Zeroizing<[u8; 32]>>,
    lock: Arc<Mutex<()>>,
    tail: Arc<StdMutex<TailCache>>,
    max_bytes: usize,
    max_rotated_segments: usize,
    full_verify_count: Arc<AtomicU64>,
}

impl DiffJournal {
    pub fn new(data_dir: &Path) -> Self {
        Self::with_max_bytes(data_dir, WireLimits::default().journal_max_bytes)
    }

    pub fn with_max_bytes(data_dir: &Path, max_bytes: usize) -> Self {
        let cap = std::env::var("UCB_JOURNAL_MAX_SEGMENTS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| n >= 1)
            .unwrap_or(DEFAULT_MAX_ROTATED_SEGMENTS);
        Self::with_limits(data_dir, max_bytes, cap)
    }

    pub fn with_limits(data_dir: &Path, max_bytes: usize, max_rotated_segments: usize) -> Self {
        let hmac_key = Arc::new(Zeroizing::new(load_or_create_journal_key(data_dir)));
        Self {
            path: data_dir.join(JOURNAL_FILE),
            hmac_key,
            lock: Arc::new(Mutex::new(())),
            tail: Arc::new(StdMutex::new(TailCache::default())),
            max_bytes,
            max_rotated_segments: max_rotated_segments.max(1),
            full_verify_count: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Number of full-history `verify_chain` passes executed by this handle.
    pub fn full_verify_count(&self) -> u64 {
        self.full_verify_count.load(Ordering::Relaxed)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Acquire the async journal lock directly so rollback can hold it atomically
    /// across Base Node ACK and local tail removal.
    pub async fn lock_guard(&self) -> MutexGuard<'_, ()> {
        self.lock.lock().await
    }

    pub async fn with_lock<F, T>(&self, f: F) -> T
    where
        F: FnOnce() -> T,
    {
        let _g = self.lock.lock().await;
        f()
    }

    /// Return the current tail `DiffRecord` without modifying the journal.
    pub fn tail_record(&self) -> Result<Option<DiffRecord>, String> {
        let entries = read_entries_checked(&self.path)?;
        Ok(entries.into_iter().last())
    }

    /// O(1) amortized append using cached tail state with external-tamper stamp detection,
    /// node-keyed HMAC-SHA256 chaining, `0o600` permissions, `fsync` durability and
    /// `prev_segment_digest` linkage across 32 MiB rotations.
    pub fn append(&self, record: Value) -> std::io::Result<DiffRecord> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut cache = self
            .tail
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        // Hydrate or re-check on first write or if on-disk metadata changed externally.
        let disk_stamp = read_file_stamp(&self.path);
        if !cache.initialized || cache.stamp != disk_stamp {
            let entries = read_entries_checked(&self.path)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            if let Some(last) = last_digest(&entries) {
                cache.last_digest = Some(last.to_string());
            } else if cache.pending_segment_anchor.is_none() {
                cache.last_digest = self.latest_rotated_tail_digest();
                cache.pending_segment_anchor = cache.last_digest.clone();
            }
            cache.stamp = disk_stamp;
            cache.initialized = true;
        }

        // Rotate when active segment reaches cap, carrying tail digest to the new segment.
        if let Some(st) = cache.stamp {
            if st.len as usize >= self.max_bytes {
                let seq = ROTATION_SEQ.fetch_add(1, Ordering::Relaxed);
                let rotated =
                    self.path
                        .with_file_name(format!("{}-{}-{seq}", JOURNAL_FILE, now_ms()));
                fs::rename(&self.path, &rotated)?;
                self.prune_rotated_segments();
                sync_parent_dir(&self.path);
                cache.pending_segment_anchor = cache.last_digest.clone();
                cache.stamp = None;
                cache.rotated_stamps = self.rotated_segment_stamps();
            }
        }

        let operation = record
            .get("operation")
            .and_then(|v| v.as_str())
            .unwrap_or("extend_write")
            .to_string();
        let diff_id = format!("ucb-diff-{}-{}", now_ms(), rand_suffix());
        let payload = snapshot_from_record(&record);
        let prev_opt = cache.last_digest.as_deref();
        let chained =
            append_keyed_record(&self.hmac_key, prev_opt, &diff_id, &operation, &payload)?;
        let segment_anchor = if cache.stamp.is_none() {
            cache.pending_segment_anchor.clone()
        } else {
            None
        };
        let entry = DiffRecord {
            diff_id: chained.diff_id.clone(),
            recorded_at: rfc3339_now(),
            operation,
            event_id: record.get("event_id").and_then(|v| v.as_i64()),
            frame_digest: record
                .get("frame_digest")
                .and_then(|v| v.as_str())
                .map(str::to_string),
            binding_fingerprint: record.get("binding_fingerprint").cloned(),
            foreign_protocol: record
                .get("foreign_protocol")
                .and_then(|v| v.as_str())
                .map(str::to_string),
            session_id: record
                .get("session_id")
                .and_then(|v| v.as_str())
                .map(str::to_string),
            snapshot: record.get("snapshot").cloned(),
            prev_digest: chained.prev_digest,
            record_digest: chained.record_digest.clone(),
            prev_segment_digest: segment_anchor,
        };
        let line = serde_json::to_string(&entry)?;
        let _flock = lock_journal_path(&self.path)?;
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
        }
        let mut file = opts.open(&self.path)?;
        enforce_fd_mode_0600(&file);
        writeln!(file, "{line}")?;
        file.sync_all()?;

        cache.last_digest = Some(chained.record_digest);
        cache.pending_segment_anchor = None;
        cache.stamp = file_stamp_from_meta(&file.metadata()?);
        cache.rotated_stamps = self.rotated_segment_stamps();
        Ok(entry)
    }

    pub fn list(&self, limit: usize) -> Vec<DiffRecord> {
        read_entries(&self.path)
            .into_iter()
            .rev()
            .take(limit)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect()
    }

    pub fn peek(&self, steps: usize) -> (usize, Vec<DiffRecord>) {
        let entries = read_entries(&self.path);
        let n = steps.min(entries.len());
        let records = entries[entries.len().saturating_sub(n)..].to_vec();
        (n, records)
    }

    /// Verify the node-keyed HMAC-SHA256 chain across all rotated segments and the
    /// active segment in chronological order.
    pub fn verify_chain(&self) -> Result<(), String> {
        self.full_verify_count.fetch_add(1, Ordering::Relaxed);
        let mut expected_prev: Option<String> = None;
        for seg in self.rotated_segments() {
            let entries = read_entries_checked(&seg)?;
            if entries.is_empty() {
                continue;
            }
            let initial = expected_prev
                .as_deref()
                .or_else(|| entries[0].prev_segment_digest.as_deref());
            verify_segment(&self.hmac_key, initial, &entries)?;
            expected_prev = entries.last().map(|r| r.record_digest.clone());
        }
        let active = read_entries_checked(&self.path)?;
        if !active.is_empty() {
            let initial = expected_prev
                .as_deref()
                .or_else(|| active[0].prev_segment_digest.as_deref());
            verify_segment(&self.hmac_key, initial, &active)?;
        }
        Ok(())
    }

    /// Verify chain using cached stamps; runs `verify_chain` on startup or metadata change.
    pub fn verify_chain_cached(&self) -> Result<(), String> {
        let (disk_stamp, rot_stamps) = (read_file_stamp(&self.path), self.rotated_segment_stamps());
        let cache = self.tail.lock().unwrap_or_else(|p| p.into_inner());
        if cache.chain_verified && cache.stamp == disk_stamp && cache.rotated_stamps == rot_stamps {
            return Ok(());
        }
        drop(cache);
        self.verify_chain()?;
        let mut cache = self.tail.lock().unwrap_or_else(|p| p.into_inner());
        cache.chain_verified = true;
        cache.stamp = disk_stamp;
        cache.rotated_stamps = rot_stamps;
        Ok(())
    }

    pub fn check_rollback_named(&self, ids: &[String]) -> Result<(), String> {
        self.verify_chain()?;
        let entries = read_entries_checked(&self.path)?;
        check_named_tail_rollback(&entries, ids)
    }

    /// An agent key rolls back only a diff of its own agent. `None` is the operator,
    /// who acts for every agent.
    pub fn check_diff_agent(
        &self,
        diff_id: &str,
        acting_agent: Option<&str>,
    ) -> Result<(), String> {
        let Some(agent) = acting_agent else {
            return Ok(());
        };
        let entries = read_entries_checked(&self.path)?;
        let Some(entry) = entries.iter().find(|e| e.diff_id == diff_id) else {
            return Err("unknown diff id".into());
        };
        let owner = entry
            .snapshot
            .as_ref()
            .and_then(|s| s.get("agent_id"))
            .and_then(Value::as_str);
        if owner == Some(agent) {
            Ok(())
        } else {
            Err(format!("diff {diff_id} belongs to another agent"))
        }
    }

    pub fn rollback_tail(&self, diff_id: &str) -> Result<DiffRecord, String> {
        self.verify_chain()?;
        let entries = read_entries_checked(&self.path)?;
        check_named_tail_rollback(&entries, &[diff_id.to_string()])?;
        let Some(last) = entries.last().cloned() else {
            return Err("unknown diff id".into());
        };
        let remaining = entries[..entries.len() - 1].to_vec();
        if remaining.is_empty() {
            if let Err(e) = fs::remove_file(&self.path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    return Err(format!("rollback remove failed: {e}"));
                }
            }
            sync_parent_dir(&self.path);
        } else {
            let mut lines = Vec::with_capacity(remaining.len());
            for e in &remaining {
                lines.push(
                    serde_json::to_string(e)
                        .map_err(|err| format!("rollback encode failed: {err}"))?,
                );
            }
            let text = lines.join("\n");
            let tmp = self.path.with_file_name(format!(
                ".{}.rollback-{}-{}.tmp",
                JOURNAL_FILE,
                std::process::id(),
                rand_suffix()
            ));
            let mut opts = OpenOptions::new();
            opts.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
            }
            let mut f = opts
                .open(&tmp)
                .map_err(|err| format!("rollback temp open failed: {err}"))?;
            enforce_fd_mode_0600(&f);
            f.write_all(format!("{text}\n").as_bytes())
                .and_then(|_| f.sync_all())
                .map_err(|err| format!("rollback temp write failed: {err}"))?;
            drop(f);
            fs::rename(&tmp, &self.path).map_err(|err| format!("rollback rename failed: {err}"))?;
            sync_parent_dir(&self.path);
        }
        // Refresh cached tail state after rollback.
        let mut cache = self
            .tail
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        cache.last_digest = remaining
            .last()
            .map(|r| r.record_digest.clone())
            .or_else(|| self.latest_rotated_tail_digest());
        cache.pending_segment_anchor = if remaining.is_empty() {
            cache.last_digest.clone()
        } else {
            None
        };
        cache.stamp = read_file_stamp(&self.path);
        cache.rotated_stamps = self.rotated_segment_stamps();
        cache.chain_verified = true;
        cache.initialized = true;
        Ok(last)
    }

    pub fn prior_fingerprints(&self, limit: usize) -> Vec<String> {
        read_entries(&self.path)
            .into_iter()
            .rev()
            .take(limit)
            .filter_map(|r| parse_fingerprint(r.binding_fingerprint))
            .collect()
    }

    pub fn recover_verified_prefix_entries(&self) -> Result<Vec<DiffRecord>, String> {
        recover_verified_prefix_from_file(&self.path, &self.hmac_key)
    }

    fn rotated_segments(&self) -> Vec<PathBuf> {
        let Some(parent) = self.path.parent() else {
            return Vec::new();
        };
        let prefix = format!("{JOURNAL_FILE}-");
        let mut out: Vec<(u64, u64, PathBuf)> = fs::read_dir(parent)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                let rest = name.strip_prefix(&prefix)?;
                let mut parts = rest.split('-');
                let ts = parts.next()?.parse::<u64>().ok()?;
                let seq = parts
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                Some((ts, seq, entry.path()))
            })
            .collect();
        out.sort_by_key(|(ts, seq, _)| (*ts, *seq));
        out.into_iter().map(|(_, _, p)| p).collect()
    }

    fn rotated_segment_stamps(&self) -> Vec<(String, Option<FileStamp>)> {
        let mut out = Vec::new();
        for p in self.rotated_segments() {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            out.push((name, read_file_stamp(&p)));
        }
        out
    }

    fn prune_rotated_segments(&self) {
        let segs = self.rotated_segments();
        for old in segs
            .iter()
            .take(segs.len().saturating_sub(self.max_rotated_segments))
        {
            let _ = fs::remove_file(old);
        }
    }

    fn latest_rotated_tail_digest(&self) -> Option<String> {
        let last_seg = self.rotated_segments().into_iter().last()?;
        let entries = read_entries_checked(&last_seg).ok()?;
        entries.last().map(|r| r.record_digest.clone())
    }
}

/// Persistent bounded replay window with atomic in-flight reservation.
/// Survives journal rotations and process restarts, and blocks concurrent duplicate
/// ingests before Base Node Admit is called.
#[derive(Clone)]
pub struct ReplayIndex {
    path: PathBuf,
    max_entries: usize,
    state: Arc<StdMutex<ReplayState>>,
}

struct ReplayState {
    committed: VecDeque<String>,
    committed_set: HashSet<String>,
    in_flight: HashSet<String>,
    disk_lines: usize,
}

/// RAII in-flight replay reservation. Automatically releases the fingerprint on drop
/// unless [`commit`](Self::commit) succeeds after Base Node Admit ALLOW.
pub struct ReplayReservation {
    index: ReplayIndex,
    fingerprint: String,
    committed: bool,
}

impl ReplayIndex {
    pub fn open(data_dir: &Path) -> Self {
        Self::with_capacity(data_dir, MAX_REPLAY_ENTRIES)
    }

    pub fn with_capacity(data_dir: &Path, max_entries: usize) -> Self {
        let cap = max_entries.max(1);
        let path = data_dir.join(REPLAY_LOG_FILE);
        let mut committed = VecDeque::new();
        let mut committed_set = HashSet::new();
        let mut disk_lines = 0usize;
        if let Ok(text) = fs::read_to_string(&path) {
            for raw in text.lines() {
                let fp = raw.trim();
                if fp.is_empty() {
                    continue;
                }
                disk_lines += 1;
                if committed_set.insert(fp.to_string()) {
                    committed.push_back(fp.to_string());
                    while committed.len() > cap {
                        if let Some(evicted) = committed.pop_front() {
                            committed_set.remove(&evicted);
                        }
                    }
                }
            }
        }
        Self {
            path,
            max_entries: cap,
            state: Arc::new(StdMutex::new(ReplayState {
                committed,
                committed_set,
                in_flight: HashSet::new(),
                disk_lines,
            })),
        }
    }

    /// Atomically reserve `fingerprint` while an ingest is in flight. Refuses any
    /// fingerprint already committed OR currently reserved by another concurrent task.
    pub fn reserve(&self, fingerprint: &str) -> Result<ReplayReservation, String> {
        let fp = fingerprint.trim();
        if fp.is_empty() {
            return Err(String::from("empty replay fingerprint"));
        }
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if st.committed_set.contains(fp) || st.in_flight.contains(fp) {
            return Err(String::from("P_R replay window duplicate"));
        }
        st.in_flight.insert(fp.to_string());
        Ok(ReplayReservation {
            index: self.clone(),
            fingerprint: fp.to_string(),
            committed: false,
        })
    }

    /// Return up to `limit` most recent committed plus in-flight fingerprints for
    /// validator `P_R` evaluation.
    pub fn snapshot(&self, limit: usize) -> Vec<String> {
        let st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut out: Vec<String> = st.in_flight.iter().cloned().collect();
        for fp in st.committed.iter().rev().take(limit) {
            if out.len() >= limit {
                break;
            }
            out.push(fp.clone());
        }
        out
    }

    /// Check whether `fingerprint` is currently committed in the persistent window.
    pub fn contains(&self, fingerprint: &str) -> bool {
        let st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        st.committed_set.contains(fingerprint.trim())
    }

    fn commit_fp(&self, fp: &str) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        st.in_flight.remove(fp);
        if st.committed_set.insert(fp.to_string()) {
            st.committed.push_back(fp.to_string());
            while st.committed.len() > self.max_entries {
                if let Some(evicted) = st.committed.pop_front() {
                    st.committed_set.remove(&evicted);
                }
            }
        }
        st.disk_lines += 1;
        if st.disk_lines >= self.max_entries.saturating_mul(2) {
            // Compact log atomically to keep bounded disk footprint.
            let tmp = self.path.with_file_name(format!(
                ".{REPLAY_LOG_FILE}.{}-{}.tmp",
                std::process::id(),
                rand_suffix()
            ));
            let mut opts = OpenOptions::new();
            opts.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            enforce_fd_mode_0600(&f);
            for item in &st.committed {
                writeln!(f, "{item}")?;
            }
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, &self.path)?;
            sync_parent_dir(&self.path);
            st.disk_lines = st.committed.len();
        } else {
            let mut opts = OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
            }
            let mut f = opts.open(&self.path)?;
            enforce_fd_mode_0600(&f);
            writeln!(f, "{fp}")?;
            f.sync_all()?;
        }
        Ok(())
    }

    fn release_in_flight(&self, fp: &str) {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        st.in_flight.remove(fp);
    }
}

impl ReplayReservation {
    /// Persist the reserved fingerprint to the replay index after Base Node Admit ALLOW.
    pub fn commit(mut self) -> std::io::Result<()> {
        self.index.commit_fp(&self.fingerprint)?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for ReplayReservation {
    fn drop(&mut self) {
        if !self.committed {
            self.index.release_in_flight(&self.fingerprint);
        }
    }
}

pub fn persist_after_admit(admit_ok: bool) -> bool {
    admit_ok
}

pub fn persist_journal_if_admit<T>(admit_ok: bool, persist: impl FnOnce() -> T) -> Option<T> {
    if persist_after_admit(admit_ok) {
        Some(persist())
    } else {
        None
    }
}

fn verify_segment(
    key: &[u8; 32],
    expected_initial_prev: Option<&str>,
    entries: &[DiffRecord],
) -> Result<(), String> {
    if let Some(want) = expected_initial_prev {
        if let Some(first) = entries.first() {
            if first.prev_digest != want {
                return Err(format!("chain break across rotation at {}", first.diff_id));
            }
            if let Some(anchor) = first.prev_segment_digest.as_deref() {
                if anchor != want {
                    return Err(format!("prev_segment_digest mismatch at {}", first.diff_id));
                }
            }
        }
    }
    verify_keyed_entries(key, expected_initial_prev, entries)
}

fn read_journal_key_file(key_path: &Path) -> std::io::Result<Zeroizing<[u8; 32]>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts.open(key_path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "journal key symlink refused",
            );
        }
        e
    })?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "journal key is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        #[allow(unsafe_code)]
        // SAFETY: libc::geteuid returns the caller effective UID.
        let euid = unsafe { libc::geteuid() };
        if (meta.permissions().mode() & 0o077) != 0 || meta.uid() != euid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "journal key must be mode 0600 owned by current user",
            ));
        }
    }
    let mut raw = Zeroizing::new(String::new());
    file.read_to_string(&mut raw)?;
    let bytes = Zeroizing::new(
        hex::decode(raw.trim())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad hex"))?,
    );
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad length"))?;
    Ok(Zeroizing::new(arr))
}

fn load_or_create_journal_key(data_dir: &Path) -> [u8; 32] {
    use rand::RngCore;
    let key_path = data_dir.join(JOURNAL_KEY_FILE);
    match read_journal_key_file(&key_path) {
        Ok(k) => return *k,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            tracing::error!(path = %key_path.display(), error = %e, "refusing symlink or insecure journal key");
            let mut ephem = Zeroizing::new([0u8; 32]);
            rand::rngs::OsRng.fill_bytes(&mut *ephem);
            return *ephem;
        }
        Err(_) => {}
    }
    let mut key = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut *key);
    if fs::create_dir_all(data_dir).is_ok() {
        let _guard = lock_journal_path(&key_path).ok();
        if let Ok(existing) = read_journal_key_file(&key_path) {
            return *existing;
        }
        if let Ok(meta) = fs::symlink_metadata(&key_path) {
            if meta.file_type().is_symlink() {
                return *key;
            }
        }
        let tmp = data_dir.join(format!(
            ".{JOURNAL_KEY_FILE}.{}-{}.tmp",
            std::process::id(),
            rand_suffix()
        ));
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
        }
        if let Ok(mut f) = opts.open(&tmp) {
            enforce_fd_mode_0600(&f);
            let encoded = Zeroizing::new(format!("{}\n", hex::encode(key.as_slice())));
            if f.write_all(encoded.as_bytes())
                .and_then(|_| f.sync_all())
                .is_ok()
            {
                drop(f);
                if fs::symlink_metadata(&key_path).is_err() {
                    let _ = fs::rename(&tmp, &key_path);
                    sync_parent_dir(&key_path);
                } else {
                    let _ = fs::remove_file(&tmp);
                    if let Ok(existing) = read_journal_key_file(&key_path) {
                        return *existing;
                    }
                }
            } else {
                let _ = fs::remove_file(&tmp);
            }
        }
    }
    *key
}

fn lock_journal_path(path: &Path) -> std::io::Result<File> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("journal");
    let lock_path = path.with_file_name(format!(".{name}.lock"));
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .mode(0o600);
    }
    let f = opts.open(&lock_path)?;
    f.lock()?;
    Ok(f)
}

fn file_stamp_from_meta(meta: &fs::Metadata) -> Option<FileStamp> {
    let modified_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    #[cfg(unix)]
    let ino = {
        use std::os::unix::fs::MetadataExt;
        meta.ino()
    };
    #[cfg(not(unix))]
    let ino = 0u64;
    Some(FileStamp {
        len: meta.len(),
        modified_ns,
        ino,
    })
}

fn read_file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    file_stamp_from_meta(&meta)
}

fn enforce_fd_mode_0600(file: &File) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = file;
}

fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn snapshot_from_record(record: &Value) -> Value {
    record.get("snapshot").cloned().unwrap_or(Value::Null)
}

fn last_digest(entries: &[DiffRecord]) -> Option<&str> {
    let last = entries.last()?;
    if last.record_digest.is_empty() {
        None
    } else {
        Some(last.record_digest.as_str())
    }
}

fn parse_fingerprint(value: Option<Value>) -> Option<String> {
    let v = value?;
    if let Some(s) = v.as_str() {
        let t = s.trim();
        return (!t.is_empty()).then(|| t.to_string());
    }
    if let Some(n) = v.as_u64() {
        return Some(n.to_string());
    }
    v.as_i64().map(|n| n.to_string())
}

fn read_entries_checked(path: &Path) -> Result<Vec<DiffRecord>, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(format!("diff journal read failed: {e}")),
    };
    if !file
        .metadata()
        .map_err(|e| format!("diff journal stat failed: {e}"))?
        .is_file()
    {
        return Err(String::from("diff journal path is not a regular file"));
    }
    let mut text = String::new();
    file.read_to_string(&mut text)
        .map_err(|e| format!("diff journal read failed: {e}"))?;
    let mut out = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let rec: DiffRecord = serde_json::from_str(line)
            .map_err(|e| format!("corrupt diff journal line {}: {e}", idx.saturating_add(1)))?;
        out.push(rec);
    }
    Ok(out)
}

fn read_entries(path: &Path) -> Vec<DiffRecord> {
    read_entries_checked(path).unwrap_or_default()
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn rand_suffix() -> String {
    use rand::RngCore;
    let mut b = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut b);
    hex::encode(b)
}

fn rfc3339_now() -> String {
    format!("{}", now_ms())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample(n: u64) -> Value {
        json!({
            "operation": "extend_write",
            "snapshot": { "n": n }
        })
    }

    #[test]
    fn append_then_verify_hashes_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let j = DiffJournal::new(dir.path());
        let a = j.append(sample(1)).unwrap();
        let b = j.append(sample(2)).unwrap();
        assert_eq!(a.prev_digest, "genesis");
        assert_eq!(b.prev_digest, a.record_digest);
        j.verify_chain().unwrap();
        let mut rec = j.list(10).pop().unwrap();
        rec.snapshot = Some(json!({"n": 99}));
        let line = serde_json::to_string(&rec).unwrap();
        std::fs::write(
            j.path(),
            format!(
                "{}\n{}\n",
                serde_json::to_string(&j.list(10)[0]).unwrap(),
                line
            ),
        )
        .unwrap();
        assert!(j.verify_chain().is_err());
    }

    #[test]
    fn named_tail_rollback_only() {
        let dir = tempfile::tempdir().unwrap();
        let j = DiffJournal::new(dir.path());
        let a = j.append(sample(1)).unwrap();
        let b = j.append(sample(2)).unwrap();
        let c = j.append(sample(3)).unwrap();
        assert!(j.rollback_tail(&b.diff_id).is_err());
        assert!(j
            .check_rollback_named(std::slice::from_ref(&b.diff_id))
            .is_err());
        assert_eq!(j.list(10).len(), 3);
        j.verify_chain().unwrap();
        let popped = j.rollback_tail(&c.diff_id).unwrap();
        assert_eq!(popped.diff_id, c.diff_id);
        assert_eq!(j.list(10).len(), 2);
        assert_eq!(j.list(10)[0].diff_id, a.diff_id);
        j.verify_chain().unwrap();
    }

    #[test]
    fn persist_after_admit_false_skips_journal() {
        let mut wrote = false;
        let skipped = persist_journal_if_admit(false, || {
            wrote = true;
            1u8
        });
        assert!(skipped.is_none());
        assert!(!wrote);
        let wrote_ok = persist_journal_if_admit(true, || {
            wrote = true;
            2u8
        });
        assert_eq!(wrote_ok, Some(2));
        assert!(wrote);
        assert!(persist_after_admit(true));
        assert!(!persist_after_admit(false));
    }

    #[test]
    fn journal_rotates_at_byte_cap() {
        let dir = tempfile::tempdir().unwrap();
        let j = DiffJournal::with_max_bytes(dir.path(), 80);
        let a = j.append(sample(1)).unwrap();
        let b = j.append(sample(2)).unwrap();
        let c = j.append(sample(3)).unwrap();
        let names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
            .collect();
        let rotated = names
            .iter()
            .any(|n| n.starts_with(JOURNAL_FILE) && n.as_str() != JOURNAL_FILE);
        assert!(rotated, "{names:?}");
        assert!(dir.path().join(JOURNAL_FILE).is_file());
        // Cross-rotation HMAC continuity: b links to a's tail digest, c links to b's tail digest.
        assert_eq!(b.prev_digest, a.record_digest);
        assert_eq!(
            b.prev_segment_digest.as_deref(),
            Some(a.record_digest.as_str())
        );
        assert_eq!(c.prev_digest, b.record_digest);
        j.verify_chain().unwrap();
    }

    #[test]
    fn keyed_hmac_journal_refuses_wrong_key_and_enforces_0600() {
        let dir = tempfile::tempdir().unwrap();
        let j = DiffJournal::new(dir.path());
        let _a = j.append(sample(1)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let key_mode = fs::metadata(dir.path().join(JOURNAL_KEY_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let journal_mode = fs::metadata(j.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(key_mode, 0o600);
            assert_eq!(journal_mode, 0o600);
        }
        // Rotating the key out from under the journal breaks verification immediately.
        fs::write(
            dir.path().join(JOURNAL_KEY_FILE),
            format!("{}\n", "11".repeat(32)),
        )
        .unwrap();
        let wrong_key_journal = DiffJournal::new(dir.path());
        assert!(wrong_key_journal.verify_chain().is_err());
    }

    #[test]
    fn replay_index_persists_across_reopen_and_blocks_concurrent_duplicates() {
        let dir = tempfile::tempdir().unwrap();
        let idx = ReplayIndex::with_capacity(dir.path(), 4);
        let r1 = idx.reserve("fp-1").unwrap();
        // Second concurrent reservation for the same fingerprint is refused immediately.
        assert!(idx.reserve("fp-1").is_err());
        // Dropping uncommitted reservation releases the in-flight slot.
        drop(r1);
        let r2 = idx.reserve("fp-1").unwrap();
        r2.commit().unwrap();
        assert!(idx.reserve("fp-1").is_err());
        assert!(idx.contains("fp-1"));

        // Reopen from disk: committed fingerprint survives restart and journal rotation.
        let reopened = ReplayIndex::with_capacity(dir.path(), 4);
        assert!(reopened.contains("fp-1"));
        assert!(reopened.reserve("fp-1").is_err());
    }

    #[test]
    fn corrupt_journal_line_fails_verify_and_append_loudly() {
        let dir = tempfile::tempdir().unwrap();
        let j = DiffJournal::new(dir.path());
        let _a = j.append(sample(1)).unwrap();
        let mut raw = std::fs::read_to_string(j.path()).unwrap();
        raw.push_str("{not valid json\n");
        std::fs::write(j.path(), raw).unwrap();
        let err = j.verify_chain().unwrap_err();
        assert!(err.contains("corrupt diff journal line"), "{err}");
        let append_err = j.append(sample(2)).unwrap_err();
        assert!(append_err.to_string().contains("corrupt diff journal line"));
    }

    #[test]
    fn aep_perf_001_cached_verify_tamper_and_segment_cap() {
        let dir = tempfile::tempdir().unwrap();
        let j = DiffJournal::with_limits(dir.path(), 256, 3);
        let _a = j.append(sample(1)).unwrap();
        let fault = std::env::var("AEP_PERF001_FAULT").ok().as_deref() == Some("1");
        for _ in 0..10 {
            j.verify_chain_cached().expect("cached verify ok");
            if fault {
                assert!(
                    j.full_verify_count() == 0,
                    "fault: forced full verify regression check"
                );
            }
        }
        assert_eq!(
            j.full_verify_count(),
            1,
            "10 cached checks must run 1 full verify"
        );

        // Trigger multiple rotations and confirm retained rotated segment cap holds.
        for i in 2..=18 {
            let mut rec = sample(i);
            rec["payload"] = Value::String("x".repeat(220));
            let _ = j.append(rec).unwrap();
        }
        let rotated = j.rotated_segments();
        assert!(
            !rotated.is_empty() && rotated.len() <= 3,
            "rotated segments must stay bounded at <= 3, got {}",
            rotated.len()
        );
        j.verify_chain().expect("capped chain remains verifiable");
        let before = j.full_verify_count();
        j.verify_chain_cached()
            .expect("post-rotation cached verify");
        assert!(j.full_verify_count() <= before + 1);

        // Tamper the active segment: cached verify must detect stamp change and deny.
        let mut raw = std::fs::read_to_string(j.path()).unwrap();
        raw.push_str("{\"tampered\":true}\n");
        std::fs::write(j.path(), raw).unwrap();
        assert!(
            j.verify_chain_cached().is_err(),
            "tampered active segment must deny"
        );
    }

    #[test]
    fn recover_verified_prefix_entries_drops_corrupt_crash_tail_while_verify_denies(
    ) -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let j = DiffJournal::new(dir.path());
        let a = j.append(sample(1)).map_err(|e| e.to_string())?;
        let b = j.append(sample(2)).map_err(|e| e.to_string())?;
        j.verify_chain()?;

        let mut raw = std::fs::read_to_string(j.path()).map_err(|e| e.to_string())?;
        raw.push_str("{\"diff_id\":\"truncated-crash");
        std::fs::write(j.path(), raw).map_err(|e| e.to_string())?;

        // Normal verification still refuses corrupted files loudly.
        assert!(j.verify_chain().is_err());

        // Explicit prefix recovery returns strictly the two valid committed records.
        let recovered = j.recover_verified_prefix_entries()?;
        assert_eq!(recovered.len(), 2);
        assert_eq!(recovered[0].diff_id, a.diff_id);
        assert_eq!(recovered[1].diff_id, b.diff_id);
        Ok(())
    }
}
