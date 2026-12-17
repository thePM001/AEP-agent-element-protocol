//! The audit log of one session: an append only file with a hash chain.
//!
//! Every line is one JSON object in canonical form. It carries its number, the hash
//! of the line before it and its own hash. A line that was changed, removed or put
//! in another place breaks the chain, and [`AuditLog::open`] refuses such a file.
//!
//! [`AuditLog::append`] returns only after the line reached the disk. The gate
//! appends the start event of a command before it starts the sandbox, so no command
//! runs without a stored event.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use aep_caw_policy::canonical::{canonical_json, sha256_label};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

/// The value of `prev` in the first line of a log.
pub const GENESIS: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
/// Default byte threshold at which the active audit log rotates into a sealed segment.
pub const AUDIT_ROTATE_BYTES: u64 = 16 * 1024 * 1024;
/// Logs below this byte size always verify end-to-end on open so even same-tick edits fail.
const TAIL_CHECKPOINT_MIN_BYTES: u64 = 64 * 1024;

/// Why the audit log cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    /// The file cannot be opened, written or synced.
    #[error("audit log {path}: {source}")]
    Io {
        /// Path of the log.
        path: PathBuf,
        /// The error of the operating system.
        source: std::io::Error,
    },
    /// A line of the file does not fit the chain.
    #[error("audit log {path}: line {line} breaks the hash chain: {reason}")]
    Chain {
        /// Path of the log.
        path: PathBuf,
        /// Number of the line, from 1.
        line: u64,
        /// What is wrong with the line.
        reason: &'static str,
    },
    /// An event is not a JSON object.
    #[error("an audit event must be a JSON object")]
    NotAnObject,
}

/// Cached tail checkpoint written atomically beside `audit.log` to avoid O(N) re-scans
/// on large unchanged logs while preserving full verification in [`verify`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct AuditTailCheckpoint {
    dev: u64,
    ino: u64,
    byte_len: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
    segment_count: usize,
    count: u64,
    last_hash: String,
    last_line_offset: u64,
}

/// An open audit log.
#[derive(Debug)]
pub struct AuditLog {
    path: PathBuf,
    file: File,
    next: u64,
    last_hash: String,
    byte_len: u64,
    rotate_bytes: u64,
    segment_count: usize,
    last_line_offset: u64,
}

fn line_hash(line: &Map<String, Value>) -> String {
    let mut copy = line.clone();
    copy.remove("hash");
    sha256_label(&canonical_json(&Value::Object(copy)))
}

fn tail_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".tail");
    PathBuf::from(os)
}

fn rotated_segments(path: &Path) -> Vec<PathBuf> {
    let Some(parent) = path.parent() else {
        return Vec::new();
    };
    let Some(stem) = path.file_name().and_then(|n| n.to_str()) else {
        return Vec::new();
    };
    let prefix = format!("{stem}.seg-");
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(parent) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if let Some(s) = name.to_str() {
                if s.starts_with(&prefix) && s.ends_with(".log") {
                    out.push(entry.path());
                }
            }
        }
    }
    out.sort();
    out
}

fn verify_one_file(
    path: &Path,
    mut count: u64,
    mut last: String,
) -> Result<(u64, String, u64), AuditError> {
    let io = |source| AuditError::Io {
        path: path.to_path_buf(),
        source,
    };
    let file = File::open(path).map_err(io)?;
    let mut reader = BufReader::new(file);
    let mut offset = 0u64;
    let mut last_line_offset = 0u64;
    let mut buf = String::new();
    loop {
        buf.clear();
        let read = reader.read_line(&mut buf).map_err(io)?;
        if read == 0 {
            break;
        }
        let text = buf.trim_end_matches(['\r', '\n']);
        let number = count + 1;
        let broken = |reason| AuditError::Chain {
            path: path.to_path_buf(),
            line: number,
            reason,
        };
        let value: Value =
            serde_json::from_str(text).map_err(|_| broken("the line is not JSON"))?;
        let line = value
            .as_object()
            .ok_or_else(|| broken("the line is not an object"))?;
        if line.get("seq").and_then(Value::as_u64) != Some(number) {
            return Err(broken("the number of the line is wrong"));
        }
        if line.get("prev").and_then(Value::as_str) != Some(last.as_str()) {
            return Err(broken(
                "the line does not name the hash of the line before it",
            ));
        }
        let hash = line_hash(line);
        if line.get("hash").and_then(Value::as_str) != Some(hash.as_str()) {
            return Err(broken("the hash of the line does not match its content"));
        }
        if text != canonical_json(&value) {
            return Err(broken("the line is not in canonical form"));
        }
        last_line_offset = offset;
        offset = offset.saturating_add(read as u64);
        last = hash;
        count = number;
    }
    Ok((count, last, last_line_offset))
}

/// Checks the chain of a log (including any rotated segments).
/// Returns the total number of lines and the hash of the last.
pub fn verify(path: &Path) -> Result<(u64, String), AuditError> {
    let mut count = 0u64;
    let mut last = GENESIS.to_string();
    for seg in rotated_segments(path) {
        let (c, h, _) = verify_one_file(&seg, count, last)?;
        count = c;
        last = h;
    }
    let (c, h, _) = verify_one_file(path, count, last)?;
    Ok((c, h))
}

fn try_load_tail(
    path: &Path,
    meta: &fs::Metadata,
    segment_count: usize,
    min_bytes: u64,
) -> Option<AuditTailCheckpoint> {
    if meta.len() < min_bytes {
        return None;
    }
    let raw = fs::read_to_string(tail_path(path)).ok()?;
    let cp: AuditTailCheckpoint = serde_json::from_str(&raw).ok()?;
    if cp.dev != meta.dev()
        || cp.ino != meta.ino()
        || cp.byte_len != meta.len()
        || cp.mtime_sec != meta.mtime()
        || cp.mtime_nsec != meta.mtime_nsec()
        || cp.ctime_sec != meta.ctime()
        || cp.ctime_nsec != meta.ctime_nsec()
        || cp.segment_count != segment_count
    {
        return None;
    }
    if cp.count == 0 && meta.len() == 0 && cp.last_hash == GENESIS {
        return Some(cp);
    }
    if meta.len() == 0 && segment_count > 0 {
        return Some(cp);
    }
    let mut f = File::open(path).ok()?;
    f.seek(SeekFrom::Start(cp.last_line_offset)).ok()?;
    let mut tail_line = String::new();
    f.take(1024 * 1024).read_to_string(&mut tail_line).ok()?;
    let text = tail_line.trim_end_matches(['\r', '\n']);
    let value: Value = serde_json::from_str(text).ok()?;
    let obj = value.as_object()?;
    if obj.get("seq").and_then(Value::as_u64) != Some(cp.count)
        || obj.get("hash").and_then(Value::as_str) != Some(cp.last_hash.as_str())
        || line_hash(obj) != cp.last_hash
        || text != canonical_json(&value)
    {
        return None;
    }
    Some(cp)
}

fn write_tail(path: &Path, cp: &AuditTailCheckpoint) {
    let dest = tail_path(path);
    let mut tmp_os = dest.as_os_str().to_os_string();
    tmp_os.push(format!(".{}.tmp", std::process::id()));
    let tmp = PathBuf::from(tmp_os);
    if let Ok(bytes) = serde_json::to_vec(cp) {
        if let Ok(mut f) = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
        {
            if f.write_all(&bytes).and_then(|()| f.sync_all()).is_ok() {
                drop(f);
                let _ = fs::rename(&tmp, &dest);
            } else {
                drop(f);
                let _ = fs::remove_file(&tmp);
            }
        }
    }
}

impl AuditLog {
    /// Opens the log at `path` for append and checks its chain. A missing file is
    /// created with a mode that lets only its owner read it.
    pub fn open(path: &Path) -> Result<Self, AuditError> {
        Self::open_with_rotate_bytes(path, AUDIT_ROTATE_BYTES)
    }

    /// Opens the log at `path` rotating active segments once `rotate_bytes` is reached.
    pub fn open_with_rotate_bytes(path: &Path, rotate_bytes: u64) -> Result<Self, AuditError> {
        let io = |source| AuditError::Io {
            path: path.to_path_buf(),
            source,
        };
        let file = loop {
            let f = OpenOptions::new()
                .append(true)
                .create(true)
                .mode(0o600)
                .open(path)
                .map_err(io)?;
            rustix::fs::flock(&f, rustix::fs::FlockOperation::LockExclusive)
                .map_err(|e| io(std::io::Error::from(e)))?;
            let fd_meta = f.metadata().map_err(io)?;
            if let Ok(path_meta) = fs::symlink_metadata(path) {
                if path_meta.dev() == fd_meta.dev() && path_meta.ino() == fd_meta.ino() {
                    break f;
                }
            }
        };
        let meta = file.metadata().map_err(io)?;
        let segments = rotated_segments(path);
        let segment_count = segments.len();
        let (count, last_hash, last_line_offset) = if let Some(cp) =
            try_load_tail(path, &meta, segment_count, TAIL_CHECKPOINT_MIN_BYTES)
        {
            (cp.count, cp.last_hash, cp.last_line_offset)
        } else {
            let mut c = 0u64;
            let mut h = GENESIS.to_string();
            for seg in &segments {
                let (nc, nh, _) = verify_one_file(seg, c, h)?;
                c = nc;
                h = nh;
            }
            verify_one_file(path, c, h)?
        };
        let log = Self {
            path: path.to_path_buf(),
            file,
            next: count + 1,
            last_hash,
            byte_len: meta.len(),
            rotate_bytes: rotate_bytes.max(128),
            segment_count,
            last_line_offset,
        };
        log.persist_tail();
        Ok(log)
    }

    fn persist_tail(&self) {
        if let Ok(meta) = self.file.metadata() {
            let cp = AuditTailCheckpoint {
                dev: meta.dev(),
                ino: meta.ino(),
                byte_len: meta.len(),
                mtime_sec: meta.mtime(),
                mtime_nsec: meta.mtime_nsec(),
                ctime_sec: meta.ctime(),
                ctime_nsec: meta.ctime_nsec(),
                segment_count: self.segment_count,
                count: self.next - 1,
                last_hash: self.last_hash.clone(),
                last_line_offset: self.last_line_offset,
            };
            write_tail(&self.path, &cp);
        }
    }

    fn rotate_if_needed(&mut self) -> Result<(), AuditError> {
        if self.byte_len < self.rotate_bytes {
            return Ok(());
        }
        let io = |source| AuditError::Io {
            path: self.path.clone(),
            source,
        };
        let next_idx = self.segment_count + 1;
        let mut seg_os = self.path.as_os_str().to_os_string();
        seg_os.push(format!(".seg-{next_idx:06}.log"));
        let seg_path = PathBuf::from(seg_os);
        fs::rename(&self.path, &seg_path).map_err(io)?;
        let fresh = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&self.path)
            .map_err(io)?;
        rustix::fs::flock(&fresh, rustix::fs::FlockOperation::LockExclusive)
            .map_err(|e| io(std::io::Error::from(e)))?;
        self.file = fresh;
        self.byte_len = 0;
        self.last_line_offset = 0;
        self.segment_count = next_idx;
        self.persist_tail();
        Ok(())
    }

    /// Appends one event and syncs the file. Returns the hash of the new line.
    ///
    /// `time_unix_ms` is the time of the event. The caller gives it, so the log
    /// itself reads no clock.
    pub fn append(&mut self, time_unix_ms: u64, event: &Value) -> Result<String, AuditError> {
        if !event.is_object() {
            return Err(AuditError::NotAnObject);
        }
        let mut line = Map::new();
        line.insert("seq".to_string(), json!(self.next));
        line.insert("prev".to_string(), json!(self.last_hash));
        line.insert("time_unix_ms".to_string(), json!(time_unix_ms));
        line.insert("event".to_string(), event.clone());
        let hash = line_hash(&line);
        line.insert("hash".to_string(), json!(hash));
        let mut text = canonical_json(&Value::Object(line));
        text.push('\n');
        let io = |source| AuditError::Io {
            path: self.path.clone(),
            source,
        };
        let line_offset = self.byte_len;
        self.file.write_all(text.as_bytes()).map_err(io)?;
        self.file.sync_all().map_err(io)?;
        self.last_line_offset = line_offset;
        self.byte_len = self.byte_len.saturating_add(text.len() as u64);
        self.next += 1;
        self.last_hash.clone_from(&hash);
        self.rotate_if_needed()?;
        self.persist_tail();
        Ok(hash)
    }

    /// Number of lines in the log.
    pub fn len(&self) -> u64 {
        self.next - 1
    }

    /// True when the log has no line.
    pub fn is_empty(&self) -> bool {
        self.next == 1
    }

    /// Hash of the last line, or [`GENESIS`] for an empty log.
    pub fn last_hash(&self) -> &str {
        &self.last_hash
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// The path of a log in a folder of its own. The folder goes when the value goes.
    struct TempLog {
        dir: PathBuf,
        path: PathBuf,
    }

    impl std::ops::Deref for TempLog {
        type Target = Path;
        fn deref(&self) -> &Path {
            &self.path
        }
    }

    impl AsRef<Path> for TempLog {
        fn as_ref(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempLog {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn temp_log(name: &str) -> TempLog {
        let dir = std::env::temp_dir().join(format!("caw-audit-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("audit.log");
        TempLog { dir, path }
    }

    fn filled(name: &str) -> TempLog {
        let path = temp_log(name);
        let mut log = AuditLog::open(&path).expect("open");
        log.append(
            1000,
            &json!({"kind": "start", "command": ["sh", "-c", "true"]}),
        )
        .expect("append");
        log.append(
            1001,
            &json!({"kind": "deny", "target": "/home/agent/.ssh/id"}),
        )
        .expect("append");
        log.append(
            1002,
            &json!({"kind": "end", "exit_code": 0, "deny_count": 1}),
        )
        .expect("append");
        path
    }

    fn rewrite(path: &Path, change: impl Fn(Vec<String>) -> Vec<String>) {
        let lines: Vec<String> = std::fs::read_to_string(path)
            .expect("read")
            .lines()
            .map(str::to_string)
            .collect();
        let mut text = change(lines).join("\n");
        text.push('\n');
        std::fs::write(path, text).expect("write");
    }

    #[test]
    fn lines_form_a_chain_from_the_genesis_hash() {
        let path = temp_log("chain");
        let mut log = AuditLog::open(&path).expect("open");
        assert!(log.is_empty());
        assert_eq!(log.last_hash(), GENESIS);
        let first = log.append(1000, &json!({"kind": "start"})).expect("append");
        let second = log.append(1001, &json!({"kind": "end"})).expect("append");
        assert_ne!(first, second);
        assert_eq!(log.len(), 2);
        assert_eq!(log.last_hash(), second);
        let text = std::fs::read_to_string(&path).expect("read");
        let lines: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).expect("json"))
            .collect();
        assert_eq!(lines[0]["seq"], 1);
        assert_eq!(lines[0]["prev"], GENESIS);
        assert_eq!(lines[0]["hash"], first.as_str());
        assert_eq!(lines[1]["prev"], first.as_str());
        assert_eq!(lines[1]["event"]["kind"], "end");
        assert_eq!(verify(&path).expect("verify"), (2, second));
    }

    #[test]
    fn the_file_is_readable_by_its_owner_only() {
        let path = filled("mode");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn a_reopened_log_continues_the_chain() {
        let path = filled("reopen");
        let mut log = AuditLog::open(&path).expect("open");
        assert_eq!(log.len(), 3);
        log.append(2000, &json!({"kind": "start"})).expect("append");
        assert_eq!(verify(&path).expect("verify").0, 4);
    }

    #[test]
    fn a_changed_line_breaks_the_chain() {
        let path = filled("changed");
        rewrite(&path, |mut lines| {
            lines[1] = lines[1].replace("/home/agent/.ssh/id", "/home/agent/notes");
            lines
        });
        assert!(matches!(
            verify(&path),
            Err(AuditError::Chain { line: 2, .. })
        ));
        assert!(matches!(
            AuditLog::open(&path),
            Err(AuditError::Chain { line: 2, .. })
        ));
    }

    #[test]
    fn a_removed_line_breaks_the_chain() {
        let path = filled("removed");
        rewrite(&path, |mut lines| {
            lines.remove(1);
            lines
        });
        assert!(matches!(
            verify(&path),
            Err(AuditError::Chain { line: 2, .. })
        ));
        let first_gone = filled("removed-first");
        rewrite(&first_gone, |mut lines| {
            lines.remove(0);
            lines
        });
        assert!(matches!(
            verify(&first_gone),
            Err(AuditError::Chain { line: 1, .. })
        ));
    }

    #[test]
    fn swapped_lines_and_a_line_that_is_not_json_break_the_chain() {
        let path = filled("swapped");
        rewrite(&path, |mut lines| {
            lines.swap(1, 2);
            lines
        });
        assert!(matches!(
            verify(&path),
            Err(AuditError::Chain { line: 2, .. })
        ));
        let junk = filled("junk");
        rewrite(&junk, |mut lines| {
            lines.push("not json".to_string());
            lines
        });
        assert!(matches!(
            verify(&junk),
            Err(AuditError::Chain { line: 4, .. })
        ));
    }

    #[test]
    fn a_line_with_other_spacing_is_refused() {
        let path = filled("spacing");
        rewrite(&path, |mut lines| {
            lines[0] = lines[0].replacen("\"seq\":1", "\"seq\": 1", 1);
            lines
        });
        assert!(matches!(
            verify(&path),
            Err(AuditError::Chain { line: 1, .. })
        ));
    }

    #[test]
    fn an_event_must_be_an_object_and_a_missing_folder_is_an_error() {
        let path = temp_log("object");
        let mut log = AuditLog::open(&path).expect("open");
        assert!(matches!(
            log.append(1, &json!("text")),
            Err(AuditError::NotAnObject)
        ));
        assert!(log.is_empty());
        let absent = path.with_file_name("absent").join("audit.log");
        assert!(matches!(
            AuditLog::open(&absent),
            Err(AuditError::Io { .. })
        ));
    }

    #[test]
    fn aep_sec_050_audit_rotates_and_preserves_chain() {
        let path = temp_log("rotate");
        let mut log = AuditLog::open_with_rotate_bytes(&path, 250).expect("open");
        let mut last = String::new();
        for i in 0..5u64 {
            last = log
                .append(1000 + i, &json!({"kind": "start", "idx": i}))
                .expect("append");
        }
        assert!(!rotated_segments(&path).is_empty());
        assert!(tail_path(&path).is_file());
        assert_eq!(verify(&path).expect("verify rotated chain"), (5, last));
        drop(log);
        let reopened = AuditLog::open_with_rotate_bytes(&path, 250).expect("reopen");
        assert_eq!(reopened.len(), 5);
    }
}
