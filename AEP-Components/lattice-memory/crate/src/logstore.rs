//! The log file backend: the store for production.
//!
//! A store is one folder. Each domain has one log file that only grows. A record is
//! one frame at the end of the log of its domain: its length, its entry bytes, its hash
//! and its length once more. The entry bytes hold the hash of the entry before, so the
//! frames of one log form a hash chain.
//!
//! - One write is one frame. A frame is whole or it is not there. The rest of a write
//!   that a crash cut short is cut off by the next writer. Every other damage is
//!   reported as corrupt and never cut off: see the module `frames`.
//! - A writer holds the exclusive lock of the log file while it reads what other
//!   processes appended, decides and appends. The key of a record is its place in the
//!   log, so two processes never give out the same key.
//! - The log is opened in append mode. The store has no operation that changes or
//!   removes a record.
//! - The attractors live in memory and follow from the log alone. They are rebuilt at
//!   open. A snapshot file per domain lets a large log open without a full replay. A
//!   log that is shorter than its snapshot or holds another record where the snapshot
//!   names one was cut or changed and is reported as corrupt.
//! - A backend opens the log of a domain when a caller first names it. A call on one
//!   domain reads no other domain.
//! - A health check opens files to read, takes a shared lock and reads the last frame
//!   of each log. It creates nothing and changes nothing.

use crate::error::MemoryError;
use crate::frames::{
    frame_bytes, header_bytes, Frame, FrameReader, FORMAT_VERSION, FRAME_OVERHEAD, HEADER_BYTES,
    MIN_ENTRY_BYTES,
};
use crate::model::{
    apply_entry, build_entry, check_record, Counts, Cursor, DomainAnchor, DomainCounts, DomainHead,
    DomainVerify, Match, MemoryBackend, MemoryHealth, NewRecord, Page, Receipt, RecordQuery,
    StoredRecord, VerifyReport,
};
use crate::snapshot::{snapshot_path, Snapshot, SnapshotFile};
use aep_lattice_memory_core::{
    check_domain, entry_hash, genesis_hash, sha256, Attractor, CoreConfig, Fingerprint, LogEntry,
    MemoryCore, Outcome, RouteHint, MAX_ENTRY_BYTES,
};
use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Name of the settings file of a store.
pub const META_FILE: &str = "store.lmmeta";
/// Suffix of a log file.
pub const LOG_SUFFIX: &str = ".lmlog";
/// Suffix of an optional segmented-retention epoch manifest.
pub const MANIFEST_SUFFIX: &str = ".lmmanifest";
/// Infix of a sealed epoch log segment (`<domain>.lmseg.<epoch>`).
pub const SEGMENT_INFIX: &str = ".lmseg.";
/// Records a writer that stays open appends to a domain between two snapshots.
pub const SNAPSHOT_EVERY: u64 = 50_000;
/// A writer that closes writes the snapshot of a domain only when the records behind
/// the last snapshot are at least one part in this many of the records it covers. A
/// caller that adds one record to a large domain therefore writes no snapshot, and the
/// work of all snapshots of a domain stays within a fixed multiple of its log.
pub const SNAPSHOT_SHARE: u64 = 4;

static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_scratch_tag() -> String {
    let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{}.{seq}", std::process::id())
}

fn refuse_symlink(path: &Path) -> Result<(), MemoryError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(MemoryError::Corrupt(format!(
            "{} is a symbolic link; Lattice Memory refuses symlinked store paths",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(MemoryError::Io(e)),
    }
}

fn create_store_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir(dir)
    }
}

fn create_private_file(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn open_append_private(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// How a store is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenOptionsLog {
    pub config: CoreConfig,
    /// True to flush every record to the disk before the write returns. False leaves
    /// the flush to the snapshots and to the operating system: a crash of the process
    /// loses nothing, a loss of power may lose the newest records and never the order.
    pub durable: bool,
    /// Records a writer that stays open appends to a domain between two snapshots.
    pub snapshot_every: u64,
    /// Maximum records in the active segment before sealing `<domain>.lmseg.<epoch>`
    /// (`u64::MAX` disables rotation and keeps a single growing log per domain).
    pub max_segment_records: u64,
    /// Sealed epoch segments retained on disk when `max_segment_records < u64::MAX`.
    pub retain_sealed_segments: usize,
}

impl OpenOptionsLog {
    pub fn new(config: CoreConfig) -> Self {
        OpenOptionsLog {
            config,
            durable: false,
            snapshot_every: SNAPSHOT_EVERY,
            max_segment_records: u64::MAX,
            retain_sealed_segments: 0,
        }
    }
}

/// Holds the lock of a log file and gives it back when it goes out of scope.
struct LockGuard<'a>(&'a File);

impl<'a> LockGuard<'a> {
    fn shared(file: &'a File) -> Result<Self, MemoryError> {
        file.lock_shared()?;
        Ok(LockGuard(file))
    }
}

impl Drop for LockGuard<'_> {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// The settings a store keeps: its format version and its embedding dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StoreMeta {
    format_version: u32,
    embedding_dim: usize,
}

impl StoreMeta {
    fn text(&self) -> String {
        format!(
            "format_version={}\nembedding_dim={}\n",
            self.format_version, self.embedding_dim
        )
    }

    fn parse(text: &str) -> Result<Self, MemoryError> {
        let mut format_version = None;
        let mut embedding_dim = None;
        for line in text.lines() {
            match line.split_once('=') {
                Some(("format_version", value)) => format_version = value.parse::<u32>().ok(),
                Some(("embedding_dim", value)) => embedding_dim = value.parse::<usize>().ok(),
                _ => {}
            }
        }
        match (format_version, embedding_dim) {
            (Some(format_version), Some(embedding_dim)) => Ok(StoreMeta {
                format_version,
                embedding_dim,
            }),
            _ => Err(MemoryError::Format(String::from(
                "the settings file names no format version or no embedding dimension",
            ))),
        }
    }

    fn read(dir: &Path) -> Result<Option<Self>, MemoryError> {
        refuse_symlink(dir)?;
        let meta_path = dir.join(META_FILE);
        refuse_symlink(&meta_path)?;
        match std::fs::read_to_string(&meta_path) {
            Ok(text) => {
                let meta = StoreMeta::parse(&text)?;
                if meta.format_version != FORMAT_VERSION {
                    return Err(MemoryError::Format(format!(
                        "the store has format version {}, this program reads version {FORMAT_VERSION}",
                        meta.format_version
                    )));
                }
                Ok(Some(meta))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(MemoryError::Io(e)),
        }
    }
}

fn log_path(dir: &Path, domain: &str) -> PathBuf {
    dir.join(format!("{domain}{LOG_SUFFIX}"))
}

fn manifest_path(dir: &Path, domain: &str) -> PathBuf {
    dir.join(format!("{domain}{MANIFEST_SUFFIX}"))
}

fn segment_path(dir: &Path, domain: &str, epoch: u64) -> PathBuf {
    dir.join(format!("{domain}{SEGMENT_INFIX}{epoch:06}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SegmentManifest {
    epoch: u64,
    base: DomainHead,
}

impl SegmentManifest {
    fn encode(&self) -> String {
        let body = format!(
            "epoch={}\nbase_key={}\nbase_hash={}\nbase_attractor_key={}\n",
            self.epoch,
            self.base.last_key,
            hex::encode(self.base.head_hash),
            self.base.last_attractor_key
        );
        let sum = hex::encode(sha256(body.as_bytes()));
        format!("{body}sha256={sum}\n")
    }

    fn decode(text: &str, domain: &str) -> Result<Self, MemoryError> {
        let corrupt = |msg: &str| MemoryError::Corrupt(format!("domain {domain}: {msg}"));
        let Some((body, rest)) = text.rsplit_once("sha256=") else {
            return Err(corrupt("segment manifest is missing its sha256 footer"));
        };
        let expected_hex = rest.trim();
        let actual_hex = hex::encode(sha256(body.as_bytes()));
        if expected_hex != actual_hex {
            return Err(corrupt("segment manifest failed its sha256 check"));
        }
        let mut epoch = None;
        let mut base_key = None;
        let mut base_hash = None;
        let mut base_attractor_key = None;
        for line in body.lines() {
            match line.split_once('=') {
                Some(("epoch", v)) => epoch = v.parse::<u64>().ok(),
                Some(("base_key", v)) => base_key = v.parse::<i64>().ok(),
                Some(("base_hash", v)) => {
                    base_hash = hex::decode(v)
                        .ok()
                        .and_then(|b| <[u8; 32]>::try_from(b).ok());
                }
                Some(("base_attractor_key", v)) => base_attractor_key = v.parse::<i64>().ok(),
                _ => {}
            }
        }
        match (epoch, base_key, base_hash, base_attractor_key) {
            (Some(epoch), Some(last_key), Some(head_hash), Some(last_attractor_key))
                if epoch >= 1 && last_key >= 0 && last_attractor_key >= 0 =>
            {
                Ok(SegmentManifest {
                    epoch,
                    base: DomainHead {
                        last_key,
                        head_hash,
                        last_attractor_key,
                    },
                })
            }
            _ => Err(corrupt("segment manifest fields are invalid")),
        }
    }

    fn read(dir: &Path, domain: &str) -> Result<Option<Self>, MemoryError> {
        let path = manifest_path(dir, domain);
        refuse_symlink(&path)?;
        match std::fs::read_to_string(&path) {
            Ok(text) => Self::decode(&text, domain).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(MemoryError::Io(e)),
        }
    }

    fn write(&self, dir: &Path, domain: &str) -> Result<(), MemoryError> {
        let target = manifest_path(dir, domain);
        refuse_symlink(&target)?;
        let scratch = dir.join(format!(
            "{domain}{MANIFEST_SUFFIX}.{}.new",
            next_scratch_tag()
        ));
        {
            let mut file = create_private_file(&scratch)?;
            file.write_all(self.encode().as_bytes())?;
            file.sync_data()?;
        }
        std::fs::rename(&scratch, &target)?;
        Ok(())
    }
}

/// The domains that have a log file in the folder, in name order.
fn domains_on_disk(dir: &Path) -> Result<Vec<String>, MemoryError> {
    let mut names = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(names),
        Err(e) => return Err(MemoryError::Io(e)),
    };
    for entry in entries {
        let name = entry?.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if let Some(domain) = name.strip_suffix(LOG_SUFFIX) {
            if check_domain(domain).is_ok() {
                names.push(domain.to_string());
            }
        }
    }
    names.sort();
    Ok(names)
}

/// The log of one domain as an open backend holds it.
#[derive(Debug)]
struct DomainLog {
    path: PathBuf,
    /// The log file. A writer holds it in append mode, a reader in read mode.
    file: File,
    /// Offset after the newest frame the attractors hold.
    end: u64,
    head: DomainHead,
    /// Epoch counter (`0` when unsegmented).
    epoch: u64,
    /// Record key immediately preceding the first frame of the active segment (`0` when unsegmented).
    base_key: i64,
    /// Attractor key to the offset of the frame of the last record that touched it.
    last_touch: HashMap<i64, u64>,
    /// Key of the newest record the snapshot file holds.
    snapshot_key: i64,
}

impl DomainLog {
    /// Follow one applied entry: remember which frame touched which attractor.
    fn touched(&mut self, entry: &LogEntry, offset: u64) {
        note_touch(&mut self.last_touch, entry, offset);
    }
}

fn note_touch(last_touch: &mut HashMap<i64, u64>, entry: &LogEntry, offset: u64) {
    if let Some(attractor) = entry.outcome.attractor() {
        last_touch.insert(attractor, offset);
    }
    if let Outcome::Form {
        evicted: Some(evicted),
        ..
    } = entry.outcome
    {
        last_touch.remove(&evicted);
    }
}

/// The stored hash of the frame that ends at `end`, read from its place before the
/// second length of the frame.
fn hash_before(path: &Path, end: u64) -> Option<[u8; 32]> {
    let mut file = File::open(path).ok()?;
    file.seek(SeekFrom::Start(end.checked_sub(36)?)).ok()?;
    let mut hash = [0u8; 32];
    file.read_exact(&mut hash).ok()?;
    Some(hash)
}

/// Points in a write where a test puts a failure.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FailPoint {
    /// Before any byte of the frame is written.
    BeforeWrite,
    /// After half of the frame is written, as a crash in the middle of a write leaves it.
    MidFrame,
}

/// A memory on log files.
#[derive(Debug)]
pub struct LogBackend {
    dir: PathBuf,
    config: CoreConfig,
    durable: bool,
    snapshot_every: u64,
    max_segment_records: u64,
    retain_sealed_segments: usize,
    read_only: bool,
    core: MemoryCore,
    domains: BTreeMap<String, DomainLog>,
    #[cfg(test)]
    pub(crate) fail_at: Option<FailPoint>,
}

impl LogBackend {
    /// Open a store to write, making the folder and its settings file when they do
    /// not exist. The folder above the store must exist.
    pub fn open(dir: &Path, options: OpenOptionsLog) -> Result<Self, MemoryError> {
        options.config.check()?;
        refuse_symlink(dir)?;
        match create_store_dir(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(MemoryError::Io(e)),
        }
        refuse_symlink(dir)?;
        let meta = match StoreMeta::read(dir)? {
            Some(meta) => meta,
            None => {
                // A folder that holds logs and no settings file is not a store this
                // code made, so nothing is written into it.
                if !domains_on_disk(dir)?.is_empty() {
                    return Err(MemoryError::Format(String::from(
                        "the folder holds logs and no settings file",
                    )));
                }
                let meta = StoreMeta {
                    format_version: FORMAT_VERSION,
                    embedding_dim: options.config.embedding_dim,
                };
                // Two processes or threads may make a new store at once. The settings file is
                // written whole under a unique name and put in place only when no
                // settings file is there, so both read the same settings afterwards.
                let scratch = dir.join(format!("{META_FILE}.{}.new", next_scratch_tag()));
                {
                    let mut file = create_private_file(&scratch)?;
                    file.write_all(meta.text().as_bytes())?;
                    file.sync_data()?;
                }
                let linked = std::fs::hard_link(&scratch, dir.join(META_FILE));
                let _ = std::fs::remove_file(&scratch);
                match linked {
                    Ok(()) => meta,
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        StoreMeta::read(dir)?.ok_or_else(|| {
                            MemoryError::Format(String::from("the settings file went away"))
                        })?
                    }
                    Err(e) => return Err(MemoryError::Io(e)),
                }
            }
        };
        Self::with_meta(dir, options, meta, false)
    }

    /// Open a store to read. Nothing is made and nothing is changed. A folder that
    /// does not exist reads as an empty store.
    pub fn open_read_only(dir: &Path, config: CoreConfig) -> Result<Self, MemoryError> {
        config.check()?;
        refuse_symlink(dir)?;
        let meta = StoreMeta::read(dir)?.unwrap_or(StoreMeta {
            format_version: FORMAT_VERSION,
            embedding_dim: config.embedding_dim,
        });
        Self::with_meta(dir, OpenOptionsLog::new(config), meta, true)
    }

    fn with_meta(
        dir: &Path,
        options: OpenOptionsLog,
        meta: StoreMeta,
        read_only: bool,
    ) -> Result<Self, MemoryError> {
        let mut config = options.config;
        if config.embedding_dim == 0 {
            // A caller that names no dimension takes the one of the store.
            config.embedding_dim = meta.embedding_dim;
        } else if config.embedding_dim != meta.embedding_dim {
            return Err(MemoryError::ConfigMismatch {
                name: "embedding_dim",
                stored: meta.embedding_dim.to_string(),
                asked: config.embedding_dim.to_string(),
            });
        }
        Ok(LogBackend {
            dir: dir.to_path_buf(),
            config,
            durable: options.durable,
            snapshot_every: options.snapshot_every.max(1),
            max_segment_records: options.max_segment_records.max(1),
            retain_sealed_segments: options.retain_sealed_segments,
            read_only,
            core: MemoryCore::new(config)?,
            domains: BTreeMap::new(),
            #[cfg(test)]
            fail_at: None,
        })
    }

    /// The domains that have a log in the store at `dir`, in name order.
    pub fn domains(dir: &Path) -> Result<Vec<String>, MemoryError> {
        domains_on_disk(dir)
    }

    /// Open the log of one domain: read its snapshot and replay the frames behind it.
    /// A writer makes the log when the domain has none. Returns false when the store
    /// is read-only and the domain has no log. A write and a search open the domain
    /// they name by themselves, so a caller needs this only to pay for the open at a
    /// time of its choice.
    pub fn open_domain(&mut self, domain: &str) -> Result<bool, MemoryError> {
        if self.domains.contains_key(domain) {
            return Ok(true);
        }
        check_domain(domain)?;
        let path = log_path(&self.dir, domain);
        refuse_symlink(&path)?;
        let file = if self.read_only {
            match File::open(&path) {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(e) => return Err(MemoryError::Io(e)),
            }
        } else {
            open_append_private(&path)?
        };
        let manifest = SegmentManifest::read(&self.dir, domain)?;
        let (epoch, base_head) = match manifest {
            Some(m) => (m.epoch, m.base),
            None => (0, DomainHead::empty()),
        };
        let mut log = DomainLog {
            path,
            file,
            end: HEADER_BYTES,
            head: base_head,
            epoch,
            base_key: base_head.last_key,
            last_touch: HashMap::new(),
            snapshot_key: base_head.last_key,
        };
        let read_only = self.read_only;
        let config = self.config;
        let dir = self.dir.clone();
        let core = &mut self.core;
        let opened = with_lock(&mut log, !read_only, |log| {
            let len = log.file.metadata()?.len();
            if len < HEADER_BYTES {
                // A new log, or one whose header a crash cut short.
                if read_only {
                    return Ok(false);
                }
                if len > 0 {
                    log.file.set_len(0)?;
                }
                (&log.file).write_all(&header_bytes())?;
                log.file.sync_data()?;
            } else {
                let mut header = [0u8; HEADER_BYTES as usize];
                File::open(&log.path)?.read_exact(&mut header)?;
                if header != header_bytes() {
                    return Err(MemoryError::Format(format!(
                        "{} is not a log of format version {FORMAT_VERSION}",
                        log.path.display()
                    )));
                }
            }
            core.clear_domain(domain);
            let loaded = load_snapshot(&dir, domain, log, core, config);
            let caught = loaded.and_then(|_| catch_up(domain, log, core, read_only));
            if caught.is_err() {
                // The domain is not open, so nothing of it stays among the attractors.
                core.clear_domain(domain);
            }
            caught.map(|()| true)
        })?;
        if opened {
            self.domains.insert(domain.to_string(), log);
        }
        Ok(opened)
    }

    /// The domains this backend has open, in name order.
    pub fn open_domains(&self) -> Vec<String> {
        self.domains.keys().cloned().collect()
    }

    /// True when the records behind the last snapshot of a domain are at least one
    /// part in [`SNAPSHOT_SHARE`] of the records that snapshot covers.
    fn snapshot_due(log: &DomainLog) -> bool {
        let behind = (log.head.last_key - log.snapshot_key) as u64;
        behind > 0 && behind.saturating_mul(SNAPSHOT_SHARE) >= log.snapshot_key as u64
    }

    /// Write the snapshot of every open domain whose snapshot is due.
    fn write_due_snapshots(&mut self) -> Result<(), MemoryError> {
        if self.read_only {
            return Ok(());
        }
        let core = &self.core;
        let dir = &self.dir;
        for (domain, log) in self.domains.iter_mut() {
            if !Self::snapshot_due(log) {
                continue;
            }
            with_lock(log, true, |log| {
                if log.file.metadata()?.len() != log.end {
                    // Another process appended. Its records are not in these
                    // attractors, so this backend writes no snapshot now.
                    return Ok(());
                }
                log.file.sync_data()?;
                write_snapshot(dir, domain, log, core)
            })?;
        }
        Ok(())
    }

    /// The health of the store at `dir`. Files are opened to read, a shared lock is
    /// taken and the last frame of each log is read. Nothing is made and nothing is
    /// changed, also when no store exists.
    pub fn health(dir: &Path) -> Result<MemoryHealth, MemoryError> {
        let Some(meta) = StoreMeta::read(dir)? else {
            return Ok(MemoryHealth::default());
        };
        let mut domains = Vec::new();
        for domain in domains_on_disk(dir)? {
            let path = log_path(dir, &domain);
            refuse_symlink(&path)?;
            let file = File::open(&path)?;
            let _lock = LockGuard::shared(&file)?;
            let len = file.metadata()?.len();
            let (records, attractors) = match last_frame(&path, &domain, len) {
                Some((entry, _)) => (entry.key as u64, entry.attractors_after),
                None => {
                    let fwd = count_forward(&path, &domain, len)?;
                    if fwd.0 == 0 {
                        if let Some(manifest) = SegmentManifest::read(dir, &domain)? {
                            let snap_attractors =
                                match Snapshot::read(dir, &domain, meta.embedding_dim) {
                                    Ok(SnapshotFile::Whole(s)) => s.attractors.len() as u64,
                                    _ => 0,
                                };
                            (manifest.base.last_key as u64, snap_attractors)
                        } else {
                            fwd
                        }
                    } else {
                        fwd
                    }
                }
            };
            domains.push(DomainCounts {
                domain,
                records,
                attractors,
            });
        }
        let counts = Counts::of(domains);
        Ok(MemoryHealth {
            present: true,
            format_version: meta.format_version,
            embedding_dim: meta.embedding_dim,
            records: counts.records,
            attractors: counts.attractors,
            domains: counts.domains,
        })
    }

    /// Compare the log of a domain in the store at `dir` with an anchor a caller kept
    /// outside the store. Every frame from the start of the active chain up to
    /// `anchor.records` is walked and verified (`key`, `prev_hash`, `entry.hash == hash`),
    /// so prefix deletions and interior splices are caught as `MemoryError::Corrupt`.
    pub fn check_anchor(dir: &Path, anchor: &DomainAnchor) -> Result<(), MemoryError> {
        if anchor.records == 0 {
            return Ok(());
        }
        let domain = anchor.domain.as_str();
        check_domain(domain)?;
        refuse_symlink(dir)?;
        if StoreMeta::read(dir)?.is_none() {
            return Err(MemoryError::Corrupt(format!(
                "domain {domain}: settings file {META_FILE} is missing while anchor names {} records",
                anchor.records
            )));
        }
        let short = |held: u64| {
            MemoryError::Corrupt(format!(
                "domain {domain}: the log holds {held} records, the anchor outside the store names {}",
                anchor.records
            ))
        };
        let other = || {
            MemoryError::Corrupt(format!(
                "domain {domain}: record {} is not the record the anchor outside the store names",
                anchor.records
            ))
        };
        let manifest = SegmentManifest::read(dir, domain)?;
        let base_head = manifest.map(|m| m.base).unwrap_or_else(DomainHead::empty);
        if anchor.records == base_head.last_key as u64 {
            return if anchor.head_hash == base_head.head_hash {
                Ok(())
            } else {
                Err(other())
            };
        }
        if anchor.records < base_head.last_key as u64 {
            return check_anchor_in_sealed_segments(dir, domain, anchor, manifest);
        }
        let path = log_path(dir, domain);
        refuse_symlink(&path)?;
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(short(base_head.last_key as u64));
            }
            Err(e) => return Err(MemoryError::Io(e)),
        };
        let _lock = LockGuard::shared(&file)?;
        let len = file.metadata()?.len();
        if len < HEADER_BYTES {
            return Err(short(base_head.last_key as u64));
        }
        let mut header = [0u8; HEADER_BYTES as usize];
        File::open(&path)?.read_exact(&mut header)?;
        if header != header_bytes() {
            return Err(MemoryError::Format(format!(
                "{} is not a log of format version {FORMAT_VERSION}",
                path.display()
            )));
        }
        if len == HEADER_BYTES {
            return Err(short(base_head.last_key as u64));
        }
        let mut reader = FrameReader::open(&path, domain, HEADER_BYTES, len)?;
        let mut expected_key = base_head.last_key + 1;
        let mut expected_prev = base_head.head_hash;
        let mut held = base_head.last_key as u64;
        loop {
            match reader.read_frame()? {
                Frame::Entry { entry, hash, .. } => {
                    if entry.key != expected_key
                        || entry.prev_hash != expected_prev
                        || entry.hash(domain) != hash
                    {
                        return Err(MemoryError::Corrupt(format!(
                            "domain {domain}: hash chain broken at key {} while checking anchor {}",
                            entry.key, anchor.records
                        )));
                    }
                    held = entry.key as u64;
                    expected_key += 1;
                    expected_prev = hash;
                    if held == anchor.records {
                        return if hash == anchor.head_hash {
                            Ok(())
                        } else {
                            Err(other())
                        };
                    }
                }
                Frame::End | Frame::Torn { .. } => return Err(short(held)),
            }
        }
    }

    /// The record of the frame at `offset` of a domain.
    fn record_at(&self, domain: &str, log: &DomainLog, offset: u64) -> Option<StoredRecord> {
        let mut reader = FrameReader::open(&log.path, domain, offset, log.end).ok()?;
        match reader.read_frame().ok()? {
            Frame::Entry { entry, hash, .. } => Some(StoredRecord {
                domain: domain.to_string(),
                hash,
                entry: *entry,
            }),
            _ => None,
        }
    }

    /// The domains this backend reads for a question about every domain: the open
    /// ones and the ones on disk.
    fn all_domains(&self) -> Result<Vec<String>, MemoryError> {
        let mut names: Vec<String> = self.domains.keys().cloned().collect();
        for name in domains_on_disk(&self.dir)? {
            if !names.contains(&name) {
                names.push(name);
            }
        }
        names.sort();
        Ok(names)
    }

    /// The domains a query reads, in name order, from the domain of its cursor on.
    fn query_domains(&self, query: &RecordQuery<'_>) -> Result<Vec<String>, MemoryError> {
        let mut names = match query.domain {
            Some(name) => {
                check_domain(name)?;
                vec![name.to_string()]
            }
            None => self.all_domains()?,
        };
        if let Some(after) = query.after {
            if !names.contains(&after.domain) {
                return Err(bad_cursor());
            }
            names.retain(|name| *name >= after.domain);
        }
        Ok(names)
    }

    /// Call `visit` with every record a query names until it answers false. The
    /// second argument is the place behind the record. Returns true when the walk
    /// reached the end of the last domain.
    fn walk(
        &self,
        query: &RecordQuery<'_>,
        mut visit: impl FnMut(StoredRecord, Cursor, u64) -> bool,
    ) -> Result<bool, MemoryError> {
        for name in self.query_domains(query)? {
            let path = log_path(&self.dir, &name);
            let file = match File::open(&path) {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(MemoryError::Io(e)),
            };
            let _lock = LockGuard::shared(&file)?;
            let len = file.metadata()?.len();
            let from = match query.after {
                Some(after) if after.domain == name => place_of(&path, &name, after, len)?,
                _ => HEADER_BYTES,
            };
            if len <= from {
                continue;
            }
            let mut reader = FrameReader::open(&path, &name, from, len)?;
            // The walk of a log ends at its end or before the rest of a cut write.
            while let Frame::Entry {
                entry,
                hash,
                offset,
            } = reader.read_frame()?
            {
                if !query.keeps(&entry) {
                    continue;
                }
                let place = Cursor {
                    domain: name.clone(),
                    key: entry.key,
                    offset: reader.at,
                };
                let record = StoredRecord {
                    domain: name.clone(),
                    hash,
                    entry: *entry,
                };
                if !visit(record, place, reader.at - offset) {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
}

#[path = "logstore_io.rs"]
mod logstore_io;
use logstore_io::*;

#[cfg(test)]
#[path = "logstore_tests.rs"]
mod tests;
