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
    } else if snapshot.end == HEADER_BYTES {
        match SegmentManifest::read(path.parent().unwrap_or_else(|| Path::new(".")), domain)? {
            Some(m) => m.base == snapshot.head,
            None => false,
        }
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
    refuse_symlink(&target)?;
    let scratch = dir.join(format!(
        "{domain}{}.{}.new",
        crate::snapshot::SNAPSHOT_SUFFIX,
        next_scratch_tag()
    ));
    {
        let mut file = create_private_file(&scratch)?;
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
    end: u64,
    head: DomainHead,
    attractors: Vec<Attractor>,
}

/// Walk the log of one domain from its first frame to its end: every frame must be
/// whole, every entry must hash to its stored hash and follow the entry before it,
/// and the attractors are rebuilt in a core of their own. The snapshot file of the
/// domain must fit the log at the record it names, and the attractors of an open
/// domain must be the rebuilt ones at the end the backend holds.
pub(super) fn check_anchor_in_sealed_segments(
    dir: &Path,
    domain: &str,
    anchor: &DomainAnchor,
    manifest: Option<SegmentManifest>,
) -> Result<(), MemoryError> {
    let max_epoch = manifest.map(|m| m.epoch).unwrap_or(0);
    for epoch in 1..=max_epoch {
        let seg = segment_path(dir, domain, epoch);
        refuse_symlink(&seg)?;
        let file = match File::open(&seg) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(MemoryError::Io(e)),
        };
        let len = file.metadata()?.len();
        if len <= HEADER_BYTES {
            continue;
        }
        let mut reader = FrameReader::open(&seg, domain, HEADER_BYTES, len)?;
        let mut prev_key: Option<i64> = None;
        let mut prev_hash: Option<[u8; 32]> = None;
        while let Frame::Entry { entry, hash, .. } = reader.read_frame()? {
            if entry.hash(domain) != hash {
                return Err(MemoryError::Corrupt(format!(
                    "domain {domain}: sealed segment {epoch} entry {} failed hash check",
                    entry.key
                )));
            }
            if let (Some(pk), Some(ph)) = (prev_key, prev_hash) {
                if entry.key != pk + 1 || entry.prev_hash != ph {
                    return Err(MemoryError::Corrupt(format!(
                        "domain {domain}: sealed segment {epoch} chain broken at {}",
                        entry.key
                    )));
                }
            } else if entry.key == 1 && entry.prev_hash != genesis_hash() {
                return Err(MemoryError::Corrupt(format!(
                    "domain {domain}: sealed segment {epoch} genesis hash mismatch"
                )));
            }
            prev_key = Some(entry.key);
            prev_hash = Some(hash);
            if entry.key as u64 == anchor.records {
                return if hash == anchor.head_hash {
                    Ok(())
                } else {
                    Err(MemoryError::Corrupt(format!(
                        "domain {domain}: record {} in sealed segment {epoch} does not match anchor",
                        anchor.records
                    )))
                };
            }
        }
    }
    Err(MemoryError::Corrupt(format!(
        "domain {domain}: anchor record {} predates retained segments",
        anchor.records
    )))
}

pub(super) fn check_orphaned_artifacts(dir: &Path) -> Result<(), MemoryError> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(MemoryError::Io(e)),
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        refuse_symlink(&path)?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if let Some(domain) = name.strip_suffix(crate::snapshot::SNAPSHOT_SUFFIX) {
            if check_domain(domain).is_ok() && !log_path(dir, domain).exists() {
                return Err(MemoryError::Corrupt(format!(
                    "domain {domain}: orphaned snapshot exists without its log file"
                )));
            }
        } else if let Some(domain) = name.strip_suffix(MANIFEST_SUFFIX) {
            if check_domain(domain).is_ok() && !log_path(dir, domain).exists() {
                return Err(MemoryError::Corrupt(format!(
                    "domain {domain}: orphaned manifest exists without its log file"
                )));
            }
        }
    }
    Ok(())
}

pub(super) fn verify_domain(
    dir: &Path,
    domain: &str,
    config: CoreConfig,
    live: Option<LiveDomain>,
) -> Result<DomainVerify, MemoryError> {
    let path = log_path(dir, domain);
    refuse_symlink(&path)?;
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
    let manifest = SegmentManifest::read(dir, domain)?;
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
    let mut replay_from = HEADER_BYTES;

    if let Some(m) = manifest {
        let Some(snap) = snapshot.as_ref() else {
            return Err(MemoryError::Corrupt(format!(
                "domain {domain}: segmented epoch {} requires an intact checkpoint snapshot",
                m.epoch
            )));
        };
        if snap.head.last_key < m.base.last_key {
            return Err(MemoryError::Corrupt(format!(
                "domain {domain}: snapshot key {} is behind segment base {}",
                snap.head.last_key, m.base.last_key
            )));
        }
        for (attractor, touch) in &snap.attractors {
            core.load(domain, attractor.clone())?;
            last_touch.insert(attractor.key, *touch);
        }
        head = snap.head;
        replay_from = snap.end;
        snapshot_seen = true;
    }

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
    compare(&core, &head, &last_touch, replay_from)?;
    if len > replay_from {
        let mut reader = FrameReader::open(&path, domain, replay_from, len)?;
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

impl MemoryBackend for LogBackend {
    fn record(&mut self, record: &NewRecord) -> Result<Receipt, MemoryError> {
        if self.read_only {
            return Err(MemoryError::ReadOnly);
        }
        let checked = check_record(record)?;
        self.open_domain(&record.domain)?;
        let domain = record.domain.as_str();
        let dir = &self.dir;
        let durable = self.durable;
        let snapshot_every = self.snapshot_every;
        let max_segment_records = self.max_segment_records;
        let retain_sealed_segments = self.retain_sealed_segments;
        let core = &mut self.core;
        #[cfg(test)]
        let fail_at = self.fail_at;
        let Some(log) = self.domains.get_mut(domain) else {
            return Err(MemoryError::Corrupt(format!(
                "domain {domain}: the log is not open"
            )));
        };
        with_lock(log, true, |log| {
            record_under_lock(
                dir,
                durable,
                snapshot_every,
                max_segment_records,
                retain_sealed_segments,
                core,
                domain,
                log,
                &checked,
                #[cfg(test)]
                fail_at,
            )
        })
    }

    fn route_hint(
        &self,
        domain: &str,
        fingerprint: &Fingerprint,
        shape_digest: &[u8; 32],
    ) -> Result<RouteHint, MemoryError> {
        Ok(self.core.route_hint(domain, fingerprint, shape_digest))
    }

    fn search(
        &self,
        domain: &str,
        fingerprint: &Fingerprint,
        limit: usize,
        min_score: i32,
    ) -> Result<Vec<Match>, MemoryError> {
        self.core.check_fingerprint(domain, fingerprint)?;
        let (Some(index), Some(log)) = (self.core.domain(domain), self.domains.get(domain)) else {
            return Ok(Vec::new());
        };
        log.file.lock_shared()?;
        let res: Result<Vec<Match>, MemoryError> = {
            let mut matches = Vec::new();
            for hit in index.scan(fingerprint, limit, min_score) {
                let Some(attractor) = index.get(hit.key) else {
                    continue;
                };
                let latest = log
                    .last_touch
                    .get(&hit.key)
                    .and_then(|offset| self.record_at(domain, log, *offset));
                matches.push(Match {
                    attractor,
                    score: hit.score,
                    max_score: fingerprint.kind().max_score(),
                    latest,
                });
            }
            Ok(matches)
        };
        let _ = log.file.unlock();
        res
    }

    fn records(&self, query: &RecordQuery<'_>) -> Result<Page, MemoryError> {
        let mut page = Page::default();
        if query.limit == 0 {
            return Ok(page);
        }
        let mut bytes = 0usize;
        let mut last: Option<Cursor> = None;
        let ended = self.walk(query, |record, place, frame_bytes| {
            // The page is full: this record proves that a next page exists.
            let full = page.records.len() >= query.limit
                || (!page.records.is_empty() && bytes >= query.max_bytes);
            if full {
                return false;
            }
            page.records.push(record);
            bytes = bytes.saturating_add(frame_bytes as usize);
            last = Some(place);
            true
        })?;
        if !ended {
            page.next = last;
        }
        Ok(page)
    }

    fn count(&self, query: &RecordQuery<'_>) -> Result<u64, MemoryError> {
        let mut count = 0u64;
        self.walk(query, |_, _, _| {
            count += 1;
            true
        })?;
        Ok(count)
    }

    fn counts(&self) -> Result<Counts, MemoryError> {
        let domains = self
            .domains
            .iter()
            .map(|(name, log)| DomainCounts {
                domain: name.clone(),
                records: log.head.last_key as u64,
                attractors: self.core.domain(name).map(|i| i.len()).unwrap_or(0) as u64,
            })
            .collect();
        Ok(Counts::of(domains))
    }

    fn anchors(&self) -> Vec<DomainAnchor> {
        self.domains
            .iter()
            .map(|(name, log)| DomainAnchor {
                domain: name.clone(),
                records: log.head.last_key as u64,
                head_hash: log.head.head_hash,
            })
            .collect()
    }

    fn sync(&mut self) -> Result<(), MemoryError> {
        if self.read_only {
            return Ok(());
        }
        for log in self.domains.values() {
            log.file.sync_data()?;
        }
        Ok(())
    }

    fn verify(&self) -> Result<VerifyReport, MemoryError> {
        refuse_symlink(&self.dir)?;
        check_orphaned_artifacts(&self.dir)?;
        let all = self.all_domains()?;
        if !all.is_empty() && self.dir.exists() && StoreMeta::read(&self.dir)?.is_none() {
            return Err(MemoryError::Corrupt(format!(
                "settings file {META_FILE} is missing while domain logs exist"
            )));
        }
        let mut domains = Vec::new();
        for name in all {
            let live = self.domains.get(&name).map(|log| LiveDomain {
                end: log.end,
                head: log.head,
                attractors: self
                    .core
                    .domain(&name)
                    .map(|i| i.attractors())
                    .unwrap_or_default(),
            });
            domains.push(verify_domain(&self.dir, &name, self.config, live)?);
        }
        Ok(VerifyReport::of(domains))
    }

    fn config(&self) -> CoreConfig {
        self.config
    }
}

pub(super) fn append_frame(
    file: &File,
    frame: &[u8],
    durable: bool,
    #[cfg(test)] fail_at: Option<FailPoint>,
) -> Result<(), MemoryError> {
    #[cfg(test)]
    {
        if fail_at == Some(FailPoint::BeforeWrite) {
            return Err(MemoryError::Injected("before the write"));
        }
        if fail_at == Some(FailPoint::MidFrame) {
            let mut writer = file;
            writer.write_all(&frame[..frame.len() / 2])?;
            return Err(MemoryError::Injected("the middle of the frame"));
        }
    }
    let mut writer = file;
    writer.write_all(frame)?;
    if durable {
        file.sync_data()?;
    }
    Ok(())
}

pub(super) fn rotate_segment(
    dir: &Path,
    domain: &str,
    log: &mut DomainLog,
    core: &MemoryCore,
    retain_sealed_segments: usize,
) -> Result<(), MemoryError> {
    log.file.sync_data()?;
    let new_epoch = log.epoch + 1;
    let sealed = segment_path(dir, domain, new_epoch);
    refuse_symlink(&sealed)?;
    std::fs::rename(&log.path, &sealed)?;
    let manifest = SegmentManifest {
        epoch: new_epoch,
        base: log.head,
    };
    manifest.write(dir, domain)?;
    let fresh = open_append_private(&log.path)?;
    (&fresh).write_all(&header_bytes())?;
    fresh.sync_data()?;
    log.file = fresh;
    log.end = HEADER_BYTES;
    log.epoch = new_epoch;
    log.base_key = log.head.last_key;
    log.last_touch.clear();
    write_snapshot(dir, domain, log, core)?;
    let keep_from = new_epoch.saturating_sub(retain_sealed_segments as u64);
    if keep_from > 0 {
        for old_epoch in 1..=keep_from {
            let old = segment_path(dir, domain, old_epoch);
            let _ = std::fs::remove_file(old);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record_under_lock(
    dir: &Path,
    durable: bool,
    snapshot_every: u64,
    max_segment_records: u64,
    retain_sealed_segments: usize,
    core: &mut MemoryCore,
    domain: &str,
    log: &mut DomainLog,
    checked: &crate::model::CheckedRecord<'_>,
    #[cfg(test)] fail_at: Option<FailPoint>,
) -> Result<Receipt, MemoryError> {
    // What other processes appended comes first, so the key and the hash before
    // are the ones of the true end of the log.
    if log.file.metadata()?.len() != log.end {
        catch_up(domain, log, core, false)?;
    }
    let (entry, plan) = build_entry(core, &log.head, checked)?;
    let bytes = entry.encode();
    if bytes.len() > MAX_ENTRY_BYTES {
        return Err(MemoryError::Core(
            aep_lattice_memory_core::CoreError::Invalid {
                field: "record",
                reason: format!("exceeds {MAX_ENTRY_BYTES} bytes"),
            },
        ));
    }
    let hash = entry_hash(domain, &bytes);
    let frame = frame_bytes(&bytes, &hash);
    let offset = log.end;
    append_frame(
        &log.file,
        &frame,
        durable,
        #[cfg(test)]
        fail_at,
    )?;
    // The frame is in the log. The attractors follow it.
    apply_entry(core, &mut log.head, domain, &entry, hash)?;
    log.end = offset + frame.len() as u64;
    log.touched(&entry, offset);
    if max_segment_records < u64::MAX
        && (log.head.last_key - log.base_key) as u64 >= max_segment_records
    {
        rotate_segment(dir, domain, log, core, retain_sealed_segments)?;
    } else if (log.head.last_key - log.snapshot_key) as u64 >= snapshot_every {
        log.file.sync_data()?;
        write_snapshot(dir, domain, log, core)?;
    }
    Ok(Receipt {
        key: entry.key,
        hash,
        plan,
        attractor_key: entry.outcome.attractor(),
    })
}

impl Drop for LogBackend {
    fn drop(&mut self) {
        let _ = self.write_due_snapshots();
    }
}
