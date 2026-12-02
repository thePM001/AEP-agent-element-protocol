use super::*;

pub(super) fn bad_cursor() -> MemoryError {
    MemoryError::Core(aep_lattice_memory_core::CoreError::Invalid {
        field: "after",
        reason: String::from("is no place of this store"),
    })
}

/// The offset a cursor names in a log, after a check that a record with the key of
/// the cursor ends there.
pub(super) fn place_of(
    path: &Path,
    domain: &str,
    after: &Cursor,
    len: u64,
) -> Result<u64, MemoryError> {
    if after.key == 0 && after.offset == HEADER_BYTES {
        return Ok(HEADER_BYTES);
    }
    if after.offset > len {
        return Err(bad_cursor());
    }
    match last_frame(path, domain, after.offset) {
        Some((entry, _)) if entry.key == after.key => Ok(after.offset),
        _ => Err(bad_cursor()),
    }
}

/// Run `run` while this process holds the lock of the log file: the exclusive lock
/// for a writer, the shared lock for a reader. The lock is given back on every path.
pub(super) fn with_lock<T>(
    log: &mut DomainLog,
    exclusive: bool,
    run: impl FnOnce(&mut DomainLog) -> Result<T, MemoryError>,
) -> Result<T, MemoryError> {
    if exclusive {
        log.file.lock()?;
    } else {
        log.file.lock_shared()?;
    }
    let out = run(log);
    let _ = log.file.unlock();
    out
}

/// Put the snapshot of a domain into the attractors. A domain without a snapshot and
/// a snapshot file whose bytes are damaged leave the attractors empty, so the log is
/// replayed from its first frame. A whole snapshot that does not fit its log is an
/// error: the log was cut or changed.
pub(super) fn load_snapshot(
    dir: &Path,
    domain: &str,
    log: &mut DomainLog,
    core: &mut MemoryCore,
    config: CoreConfig,
) -> Result<(), MemoryError> {
    let snapshot = match Snapshot::read(dir, domain, config.embedding_dim)? {
        SnapshotFile::Whole(snapshot) => snapshot,
        SnapshotFile::Absent | SnapshotFile::Damaged => return Ok(()),
    };
    let len = log.file.metadata()?.len();
    check_snapshot_place(domain, &log.path, &snapshot, len)?;
    for (attractor, touch) in &snapshot.attractors {
        core.load(domain, attractor.clone())?;
        log.last_touch.insert(attractor.key, *touch);
    }
    log.end = snapshot.end;
    log.head = snapshot.head;
    log.snapshot_key = snapshot.head.last_key;
    Ok(())
}

/// A snapshot names a frame boundary of its log: the frame that ends there carries
/// the head hash of the snapshot.
pub(super) fn check_snapshot_place(
    domain: &str,
    path: &Path,
    snapshot: &Snapshot,
    len: u64,
) -> Result<(), MemoryError> {
    if snapshot.end > len {
        return Err(MemoryError::Corrupt(format!(
            "domain {domain}: the log is shorter than its snapshot: it ends at byte {len}, the snapshot covers {} records up to byte {}",
            snapshot.head.last_key, snapshot.end
        )));
    }
    let fits = if snapshot.head.last_key == 0 {
        snapshot.end == HEADER_BYTES && snapshot.attractors.is_empty()
    } else {
        snapshot.end >= HEADER_BYTES + FRAME_OVERHEAD
            && hash_before(path, snapshot.end) == Some(snapshot.head.head_hash)
    };
    if !fits {
        return Err(MemoryError::Corrupt(format!(
            "domain {domain}: the log does not hold record {} where its snapshot names it",
            snapshot.head.last_key
        )));
    }
    Ok(())
}

/// Write the snapshot of a domain under another name and put it in place whole.
pub(super) fn write_snapshot(
    dir: &Path,
    domain: &str,
    log: &mut DomainLog,
    core: &MemoryCore,
) -> Result<(), MemoryError> {
    let attractors = core
        .domain(domain)
        .map(|index| index.attractors())
        .unwrap_or_default()
        .into_iter()
        .map(|attractor| {
            let touch = log.last_touch.get(&attractor.key).copied().unwrap_or(0);
            (attractor, touch)
        })
        .collect();
    let snapshot = Snapshot {
        end: log.end,
        head: log.head,
        attractors,
    };
    let target = snapshot_path(dir, domain);
    let scratch = dir.join(format!(
        "{domain}{}.{}.new",
        crate::snapshot::SNAPSHOT_SUFFIX,
        std::process::id()
    ));
    {
        let mut file = File::create(&scratch)?;
        file.write_all(&snapshot.encode())?;
        file.sync_data()?;
    }
    std::fs::rename(&scratch, &target)?;
    log.snapshot_key = log.head.last_key;
    Ok(())
}

/// Apply the frames between the known end of a log and its present end. A writer cuts
/// off the rest of a cut write. A reader leaves it and stops before it. Damage is an
/// error for both and nothing is cut.
pub(super) fn catch_up(
    domain: &str,
    log: &mut DomainLog,
    core: &mut MemoryCore,
    read_only: bool,
) -> Result<(), MemoryError> {
    let len = log.file.metadata()?.len();
    if len == log.end {
        return Ok(());
    }
    if len < log.end {
        return Err(MemoryError::Corrupt(format!(
            "domain {domain}: the log is shorter than it was"
        )));
    }
    let mut reader = FrameReader::open(&log.path, domain, log.end, len)?;
    loop {
        match reader.read_frame()? {
            Frame::End => return Ok(()),
            Frame::Torn { offset } => {
                if !read_only {
                    log.file.set_len(offset)?;
                    log.file.sync_data()?;
                }
                return Ok(());
            }
            Frame::Entry {
                offset,
                entry,
                hash,
            } => {
                apply_entry(core, &mut log.head, domain, &entry, hash)?;
                log.touched(&entry, offset);
                log.end = reader.at;
            }
        }
    }
}

/// The entry and the hash of the last frame of the first `len` bytes of a log, read
/// from the end. None when those bytes hold no frame or do not end in a whole frame.
pub(super) fn last_frame(path: &Path, domain: &str, len: u64) -> Option<(LogEntry, [u8; 32])> {
    if len < HEADER_BYTES + FRAME_OVERHEAD + MIN_ENTRY_BYTES as u64 {
        return None;
    }
    let mut file = File::open(path).ok()?;
    file.seek(SeekFrom::Start(len - 4)).ok()?;
    let mut raw = [0u8; 4];
    file.read_exact(&mut raw).ok()?;
    let entry_len = u32::from_le_bytes(raw) as u64;
    let start = len.checked_sub(entry_len + FRAME_OVERHEAD)?;
    if start < HEADER_BYTES {
        return None;
    }
    let mut reader = FrameReader::open(path, domain, start, len).ok()?;
    match reader.read_frame().ok()? {
        Frame::Entry { entry, hash, .. } if reader.at == len => Some((*entry, hash)),
        _ => None,
    }
}

/// Count the records of a log from its first frame. Used when the tail is not a whole
/// frame, so the last frame cannot be read from the end.
pub(super) fn count_forward(
    path: &Path,
    domain: &str,
    len: u64,
) -> Result<(u64, u64), MemoryError> {
    if len <= HEADER_BYTES {
        return Ok((0, 0));
    }
    let mut reader = FrameReader::open(path, domain, HEADER_BYTES, len)?;
    let mut counts = (0, 0);
    loop {
        match reader.read_frame()? {
            Frame::Entry { entry, .. } => counts = (entry.key as u64, entry.attractors_after),
            Frame::End | Frame::Torn { .. } => return Ok(counts),
        }
    }
}

/// What the attractors of an open domain are at the end this backend holds.
pub(super) struct LiveDomain {
    pub(super) end: u64,
    pub(super) head: DomainHead,
    pub(super) attractors: Vec<Attractor>,
}

/// Walk the log of one domain from its first frame to its end: every frame must be
/// whole, every entry must hash to its stored hash and follow the entry before it,
/// and the attractors are rebuilt in a core of their own. The snapshot file of the
/// domain must fit the log at the record it names, and the attractors of an open
/// domain must be the rebuilt ones at the end the backend holds.
pub(super) fn verify_domain(
    dir: &Path,
    domain: &str,
    config: CoreConfig,
    live: Option<LiveDomain>,
) -> Result<DomainVerify, MemoryError> {
    let path = log_path(dir, domain);
    let file = File::open(&path)?;
    let _lock = LockGuard::shared(&file)?;
    let len = file.metadata()?.len();
    let not_whole = |offset: u64| {
        MemoryError::Corrupt(format!(
            "domain {domain}: the log ends at byte {offset} in a frame that is not whole"
        ))
    };
    if len < HEADER_BYTES {
        return Err(not_whole(0));
    }
    let mut header = [0u8; HEADER_BYTES as usize];
    File::open(&path)?.read_exact(&mut header)?;
    if header != header_bytes() {
        return Err(MemoryError::Format(format!(
            "{} is not a log of format version {FORMAT_VERSION}",
            path.display()
        )));
    }
    let snapshot = match Snapshot::read(dir, domain, config.embedding_dim)? {
        SnapshotFile::Absent => None,
        SnapshotFile::Damaged => {
            return Err(MemoryError::Corrupt(format!(
                "domain {domain}: the snapshot file is damaged"
            )))
        }
        SnapshotFile::Whole(snapshot) => {
            check_snapshot_place(domain, &path, &snapshot, len)?;
            Some(snapshot)
        }
    };

    let mut core = MemoryCore::new(config)?;
    let mut head = DomainHead::empty();
    let mut last_touch: HashMap<i64, u64> = HashMap::new();
    let mut snapshot_seen = false;
    let mut live_seen = false;
    let rebuilt = |core: &MemoryCore| {
        core.domain(domain)
            .map(|index| index.attractors())
            .unwrap_or_default()
    };
    // Compare what the walk rebuilt up to `at` with the snapshot and with the open
    // domain when either stands at that place.
    let mut compare = |core: &MemoryCore,
                       head: &DomainHead,
                       last_touch: &HashMap<i64, u64>,
                       at: u64|
     -> Result<(), MemoryError> {
        if let Some(snapshot) = &snapshot {
            if !snapshot_seen && snapshot.head.last_key == head.last_key {
                let with_touch: Vec<(Attractor, u64)> = rebuilt(core)
                    .into_iter()
                    .map(|attractor| {
                        let touch = last_touch.get(&attractor.key).copied().unwrap_or(0);
                        (attractor, touch)
                    })
                    .collect();
                if snapshot.end != at || snapshot.head != *head || snapshot.attractors != with_touch
                {
                    return Err(MemoryError::Corrupt(format!(
                        "domain {domain}: the snapshot does not hold what the log says at record {}",
                        head.last_key
                    )));
                }
                snapshot_seen = true;
            }
        }
        if let Some(live) = &live {
            if !live_seen && live.end == at {
                if live.head != *head || live.attractors != rebuilt(core) {
                    return Err(MemoryError::Corrupt(format!(
                        "domain {domain}: the attractors do not follow from the log"
                    )));
                }
                live_seen = true;
            }
        }
        Ok(())
    };
    compare(&core, &head, &last_touch, HEADER_BYTES)?;
    let mut reader = FrameReader::open(&path, domain, HEADER_BYTES, len)?;
    loop {
        match reader.read_frame()? {
            Frame::Entry {
                offset,
                entry,
                hash,
            } => {
                if entry.hash(domain) != hash {
                    return Err(MemoryError::Corrupt(format!(
                        "domain {domain}: entry {} does not hash to its stored hash",
                        entry.key
                    )));
                }
                apply_entry(&mut core, &mut head, domain, &entry, hash)?;
                note_touch(&mut last_touch, &entry, offset);
                compare(&core, &head, &last_touch, reader.at)?;
            }
            Frame::End => break,
            Frame::Torn { offset } => return Err(not_whole(offset)),
        }
    }
    if snapshot.is_some() && !snapshot_seen {
        return Err(MemoryError::Corrupt(format!(
            "domain {domain}: the log holds {} records and not the record its snapshot names",
            head.last_key
        )));
    }
    if live.is_some() && !live_seen {
        return Err(MemoryError::Corrupt(format!(
            "domain {domain}: the attractors do not follow from the log"
        )));
    }
    Ok(DomainVerify {
        domain: domain.to_string(),
        records: head.last_key as u64,
        attractors: rebuilt(&core).len() as u64,
        head_hash: head.head_hash,
    })
}
