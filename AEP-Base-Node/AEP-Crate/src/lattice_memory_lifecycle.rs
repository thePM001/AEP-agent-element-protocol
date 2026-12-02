use super::*;

/// The memory of a node at start, or why it runs without one.
pub struct MemoryStart {
    pub memory: Option<Arc<VerdictMemory>>,
    /// `ok`, `off` or `error`.
    pub status: &'static str,
    pub error: Option<String>,
}

pub(super) fn env_is(name: &str, value: &str) -> bool {
    std::env::var(name).is_ok_and(|found| found.trim() == value)
}

/// True when existing anchored heads or persisted `.lmlog` files already exist for this node.
pub(super) fn has_existing_memory_state(data_dir: &Path, db: &Arc<Mutex<Connection>>) -> bool {
    let has_heads = db
        .lock()
        .ok()
        .and_then(|conn| {
            conn.query_row("SELECT COUNT(*) FROM lattice_memory_heads", [], |row| {
                row.get::<_, i64>(0)
            })
            .ok()
        })
        .unwrap_or(0)
        > 0;
    if has_heads {
        return true;
    }
    let dir = memory_dir(data_dir);
    std::fs::read_dir(&dir)
        .ok()
        .map(|entries| {
            entries.flatten().any(|entry| {
                entry
                    .path()
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e == "lmlog" || e == "lmsnap")
            })
        })
        .unwrap_or(false)
}

/// Start the memory of a node. A node whose memory cannot be opened runs without it:
/// no verdict changes and none is recorded, and the health answer names the error.
pub fn start_for(data_dir: &Path, db: &Arc<Mutex<Connection>>) -> MemoryStart {
    if env_is(MEMORY_SWITCH_ENV, "off") {
        return MemoryStart {
            memory: None,
            status: "off",
            error: None,
        };
    }
    let key_path = data_dir.join(KEY_FILE);
    if !key_path.exists() && has_existing_memory_state(data_dir, db) {
        let error = MemoryError::Corrupt(format!(
            "{} is missing while anchored Lattice Memory state already exists; refusing to generate a new key",
            key_path.display()
        ));
        tracing::warn!(error = %error, "lattice memory is not open: missing key with existing state");
        return MemoryStart {
            memory: None,
            status: "error",
            error: Some(error.to_string()),
        };
    }
    let opened = MemoryKey::load_or_create(data_dir)
        .map_err(MemoryError::Io)
        .and_then(|key| {
            let ledger = HeadLedger::new(db.clone(), key).map_err(|e| {
                MemoryError::Corrupt(format!("the Evidence Ledger takes no head: {e}"))
            })?;
            VerdictMemory::open(
                &memory_dir(data_dir),
                MemoryOptions {
                    key,
                    ledger: Some(Arc::new(ledger)),
                    durable: env_is(MEMORY_DURABLE_ENV, "on"),
                    accept_store: env_is(MEMORY_ACCEPT_ENV, "1"),
                },
            )
        });
    match opened {
        Ok(memory) => MemoryStart {
            memory: Some(memory),
            status: "ok",
            error: None,
        },
        Err(error) => {
            tracing::warn!(error = %error, "lattice memory is not open: the node runs without it");
            MemoryStart {
                memory: None,
                status: "error",
                error: Some(error.to_string()),
            }
        }
    }
}

/// Verify the store of a node that is not running here: every frame of every log, the
/// hash chain, the attractors, each snapshot against its log and each head of the
/// Evidence Ledger against its log. Files are opened to read and nothing is changed.
pub fn verify_store(data_dir: &Path, ledger: &Connection) -> Result<VerifyReport, String> {
    let dir = memory_dir(data_dir);
    let report = LogBackend::open_read_only(&dir, CoreConfig::default())
        .and_then(|backend| backend.verify())
        .map_err(|e| e.to_string())?;
    let has_heads = ledger
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'lattice_memory_heads'",
            [],
            |_| Ok(()),
        )
        .is_ok();
    if !has_heads {
        // A node that never started a memory keeps no heads.
        return Ok(report);
    }
    if !data_dir.join(KEY_FILE).is_file() {
        return Err(format!(
            "the Evidence Ledger holds heads of lattice memory and the key file {KEY_FILE} is gone"
        ));
    }
    let key = MemoryKey::load_or_create(data_dir).map_err(|e| e.to_string())?;
    for anchor in read_heads(ledger, &key)? {
        LogBackend::check_anchor(&dir, &anchor).map_err(|e| e.to_string())?;
    }
    Ok(report)
}

/// Name of the table in which the store before this one kept its rows in the ledger file.
pub(super) const OLD_ROWS_TABLE: &str = "lattice_memory_meta";
pub(super) const OLD_VEC0_TABLE: &str = "lattice_memory_vec0";
/// Suffix of the index file the store before this one kept beside the ledger file.
pub(super) const OLD_INDEX_SUFFIX: &str = ".usearch";

/// Remove what the store before this one left behind: its rows in the ledger file,
/// the rows of earlier self-tests among them, and its index file beside the ledger
/// file. No row of the evidence ledger is touched. True when something was removed.
pub fn retire_old_store(ledger: &Connection, lattice_db: &Path) -> bool {
    let had_rows = ledger
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE name IN (?1, ?2) LIMIT 1",
            [OLD_ROWS_TABLE, OLD_VEC0_TABLE],
            |_| Ok(()),
        )
        .is_ok();
    let rows_removed = had_rows
        && ledger
            .execute_batch(
                "DROP TABLE IF EXISTS lattice_memory_meta;
                 DROP TABLE IF EXISTS lattice_memory_vec0;",
            )
            .is_ok();
    let index_removed = match lattice_db.file_name() {
        Some(name) => {
            let old =
                lattice_db.with_file_name(format!("{}{OLD_INDEX_SUFFIX}", name.to_string_lossy()));
            old.is_file() && std::fs::remove_file(&old).is_ok()
        }
        None => false,
    };
    rows_removed || index_removed
}

/// Test the memory inside the process: record one accepted probe, read its hint back
/// as hot and verify the log. Nothing is written to any store. Returns the attractors
/// the probe formed.
pub fn self_test() -> Result<u64, MemoryError> {
    let mut backend = InMemoryBackend::new(CoreConfig::default())?;
    let key = MemoryKey::random();
    let probe = |entry_id: &str| {
        record_of(
            Queued {
                entry_id: entry_id.to_string(),
                agent_id: String::from("AG-BOOT"),
                docking_port: String::from("selftest"),
                contract_id: String::from("dynaep-action-lattice"),
                plaintext: br#"{"type":"PING","action_path":"root:ping"}"#.to_vec(),
                accepted: true,
                at_unix: 0,
                closed: String::new(),
            },
            &key,
        )
    };
    let record = probe("selftest");
    let hint = |backend: &InMemoryBackend| {
        backend.route_hint(&record.domain, &record.fingerprint, &record.shape_digest)
    };
    if hint(&backend)?.is_hot() {
        return Err(MemoryError::Corrupt(String::from(
            "self-test: an empty memory gave a hot hint",
        )));
    }
    backend.record(&record)?;
    if !hint(&backend)?.is_hot() {
        return Err(MemoryError::Corrupt(String::from(
            "self-test: a recorded shape gave a cold hint",
        )));
    }
    Ok(backend.verify()?.attractors)
}

/// The memory fields of a health answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryReport {
    pub attractors: u64,
    /// Records of the judged domains.
    pub records: u64,
    pub dropped: u64,
    pub failed: u64,
    /// Notes that wait in the queue.
    pub queue_depth: u64,
    pub hot: u64,
    pub cold: u64,
    pub memo_replayed: u64,
    /// Verdict rows of the Evidence Ledger minus records of the memory. None when
    /// the count cannot be read.
    pub ledger_gap: Option<i64>,
    /// True when the store flushes every record to the disk.
    pub durable: bool,
    /// `ok`, `failing` while writes fail, `off`, `absent` when no store exists yet or
    /// `error` when the store could not be opened.
    pub status: &'static str,
}

impl MemoryReport {
    /// The report of a node that has no store yet.
    pub fn absent() -> Self {
        MemoryReport {
            attractors: 0,
            records: 0,
            dropped: 0,
            failed: 0,
            queue_depth: 0,
            hot: 0,
            cold: 0,
            memo_replayed: 0,
            ledger_gap: None,
            durable: false,
            status: "absent",
        }
    }

    /// The report of a running node from its live memory. No file of the store is opened.
    pub fn of_runtime(record: &crate::dock_parts::DockRecord) -> Self {
        match record.memory.as_deref() {
            Some(memory) => {
                let counters = memory.counters();
                MemoryReport {
                    attractors: memory.attractors(),
                    records: memory.records(),
                    dropped: counters.dropped,
                    failed: counters.failed,
                    queue_depth: memory.queue_depth(),
                    hot: counters.hot,
                    cold: counters.cold,
                    memo_replayed: counters.memo_replayed,
                    ledger_gap: memory.ledger_gap(),
                    durable: memory.is_durable(),
                    status: if memory.is_failing() {
                        "failing"
                    } else {
                        record.memory_status
                    },
                }
            }
            None => MemoryReport {
                status: record.memory_status,
                ..MemoryReport::absent()
            },
        }
    }

    /// The report of a node that is not running here. The store is opened to read
    /// and nothing is made or changed. Only the judged domains are counted.
    pub fn offline(data_dir: &Path) -> Self {
        match LogBackend::health(&memory_dir(data_dir)) {
            Ok(health) if health.present => {
                let judged = health
                    .domains
                    .iter()
                    .filter(|domain| is_judged_domain(&domain.domain));
                MemoryReport {
                    attractors: judged.clone().map(|d| d.attractors).sum(),
                    records: judged.map(|d| d.records).sum(),
                    durable: env_is(MEMORY_DURABLE_ENV, "on"),
                    status: "ok",
                    ..MemoryReport::absent()
                }
            }
            Ok(_) => MemoryReport::absent(),
            Err(_) => MemoryReport {
                status: "error",
                ..MemoryReport::absent()
            },
        }
    }
}
