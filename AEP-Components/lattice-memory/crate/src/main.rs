//! The program `aep-lattice-memory`: Lattice Memory for callers outside the Base Node.
//!
//! Every command reads JSON on standard input where it needs a request and writes JSON
//! on standard output. An error goes to standard error and the exit code is 1.
//!
//! A command opens what it needs and nothing more. A write opens the log of its
//! domain. A search opens the attractors of its domain. History, export, count and
//! verdicts read frames of the logs they name and open no attractors at all. The
//! program writes no record into a domain of judged proposals: those belong to the
//! Base Node alone.

use aep_lattice_memory::wire::{
    concepts_json, fingerprint_of, health_json, helix_receipts_json, match_json, page_json,
    parse_result, record_json, verdicts_json, verify_json, WireConcepts, WireExport,
    WireHelixAnchor, WireHistory, WireRecord, WireSearch, WireVerdicts,
};
use aep_lattice_memory::{
    anchor_store_ephemeral, is_judged_domain, CoreConfig, CoreError, Cursor, LogBackend,
    MemoryBackend, MemoryError, OpenOptionsLog, ProposalShape, RecordQuery, DEFAULT_PAGE_BYTES,
    JUDGED_DOMAIN,
};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use std::io::{self, BufRead, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

const MAX_STDIN_REQUEST_BYTES: usize = 16 * 1024 * 1024;
const MAX_STDIN_LINE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Parser)]
#[command(
    name = "aep-lattice-memory",
    about = "AEP 2.9 Lattice Memory: append-only record logs with attractors"
)]
struct Cli {
    /// Folder of the store. Default: AEP_LATTICE_MEMORY_DIR, then the folder
    /// lattice-memory under AEP_DATA or under .aep in the home folder.
    #[arg(long)]
    store: Option<PathBuf>,
    /// Dimension of operator embeddings. A new store keeps it. An existing store must
    /// have been made with the same dimension.
    #[arg(long, default_value_t = 0)]
    embedding_dim: usize,
    /// Attractors one domain holds before eviction starts.
    #[arg(long)]
    capacity: Option<usize>,
    /// Flush every record to the disk before the command answers.
    #[arg(long, default_value_t = false)]
    durable: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Write one record. The request is one JSON record on standard input.
    Record,
    /// Write one record per line of standard input and answer with one line each.
    /// This is the way to write many records: the store is opened once.
    RecordLines,
    /// Exact search over the attractors of one domain.
    Search,
    /// One page of the records of one element in one domain.
    History,
    /// One page of the records of one domain or of every domain.
    Export,
    /// The number of records of one element in one domain.
    Count,
    /// One page of the verdicts the Base Node recorded for one docking port.
    Verdicts,
    /// Counts of the store. Opens files to read and changes nothing.
    Health,
    /// Walk the hash chain of every domain, rebuild its attractors from the log and
    /// compare its snapshot with the log.
    Verify,
    /// Extract observational Formal Concept Analysis concepts and attribute implications.
    Concepts,
    /// Seal and verify a Double-Helix Evidence Ledger receipt over store domains.
    HelixAnchor,
    /// Persistent bounded JSONL stdio server keeping the store open across requests.
    ServeStdio,
}

fn store_dir(cli: &Cli) -> PathBuf {
    if let Some(dir) = &cli.store {
        return dir.clone();
    }
    if let Ok(dir) = std::env::var("AEP_LATTICE_MEMORY_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    let data = match std::env::var("AEP_DATA") {
        Ok(dir) if !dir.trim().is_empty() => PathBuf::from(dir),
        _ => {
            PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| String::from("."))).join(".aep")
        }
    };
    data.join("lattice-memory")
}

fn config(cli: &Cli) -> CoreConfig {
    let mut config = CoreConfig {
        embedding_dim: cli.embedding_dim,
        ..CoreConfig::default()
    };
    if let Some(capacity) = cli.capacity {
        config.capacity_per_domain = capacity;
    }
    config
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn read_bounded_stdin(allow_empty: bool) -> Result<String, MemoryError> {
    let mut bytes = Vec::new();
    io::stdin()
        .take((MAX_STDIN_REQUEST_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_STDIN_REQUEST_BYTES {
        return Err(MemoryError::Core(CoreError::Invalid {
            field: "stdin",
            reason: format!("exceeds {MAX_STDIN_REQUEST_BYTES} bytes"),
        }));
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        MemoryError::Core(CoreError::Invalid {
            field: "stdin",
            reason: String::from("is not valid UTF-8"),
        })
    })?;
    if allow_empty && text.trim().is_empty() {
        return Ok(String::from("{}"));
    }
    Ok(text)
}

fn read_request<T: serde::de::DeserializeOwned>() -> Result<T, MemoryError> {
    let text = read_bounded_stdin(false)?;
    Ok(serde_json::from_str(&text)?)
}

fn read_optional_request<T: serde::de::DeserializeOwned>() -> Result<T, MemoryError> {
    let text = read_bounded_stdin(true)?;
    Ok(serde_json::from_str(&text)?)
}

fn read_bounded_line(reader: &mut impl BufRead, buf: &mut String) -> Result<bool, MemoryError> {
    buf.clear();
    let mut raw = Vec::new();
    let n = reader
        .take((MAX_STDIN_LINE_BYTES + 1) as u64)
        .read_until(b'\n', &mut raw)?;
    if n == 0 {
        return Ok(false);
    }
    if raw.len() > MAX_STDIN_LINE_BYTES {
        return Err(MemoryError::Core(CoreError::Invalid {
            field: "stdin",
            reason: format!("line exceeds {MAX_STDIN_LINE_BYTES} bytes"),
        }));
    }
    *buf = String::from_utf8(raw).map_err(|_| {
        MemoryError::Core(CoreError::Invalid {
            field: "stdin",
            reason: String::from("line is not valid UTF-8"),
        })
    })?;
    Ok(true)
}

fn refuse_judged_search(domain: &str) -> Result<(), MemoryError> {
    if is_judged_domain(domain) {
        return Err(MemoryError::Core(CoreError::Invalid {
            field: "domain",
            reason: format!(
                "{domain} is a domain of judged proposals whose fingerprints are keyed by the Base Node; use verdicts to inspect it"
            ),
        }));
    }
    Ok(())
}

fn open_writer(cli: &Cli) -> Result<LogBackend, MemoryError> {
    let dir = store_dir(cli);
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent)?;
    }
    LogBackend::open(
        &dir,
        OpenOptionsLog {
            durable: cli.durable,
            ..OpenOptionsLog::new(config(cli))
        },
    )
}

fn open_reader(cli: &Cli) -> Result<LogBackend, MemoryError> {
    LogBackend::open_read_only(&store_dir(cli), config(cli))
}

fn write_record(
    backend: &mut LogBackend,
    wire: WireRecord,
) -> Result<serde_json::Value, MemoryError> {
    if is_judged_domain(&wire.domain) {
        return Err(MemoryError::Core(CoreError::Invalid {
            field: "domain",
            reason: format!(
                "{} is a domain of judged proposals: only the Base Node writes there",
                wire.domain
            ),
        }));
    }
    let record = wire.into_record(backend.config().embedding_dim, now_unix())?;
    let receipt = backend.record(&record)?;
    Ok(json!({
        "ok": true,
        "key": receipt.key,
        "domain": record.domain,
        "attractor_key": receipt.attractor_key,
        "hash": hex::encode(receipt.hash),
    }))
}

/// The place a request names as the start of its page.
fn cursor_of(after: Option<&str>) -> Result<Option<Cursor>, MemoryError> {
    after.map(str::parse::<Cursor>).transpose()
}

fn run(cli: &Cli) -> Result<(), MemoryError> {
    let mut out = io::stdout().lock();
    match cli.command {
        Command::Record => {
            let wire: WireRecord = read_request()?;
            let mut backend = open_writer(cli)?;
            writeln!(out, "{}", write_record(&mut backend, wire)?)?;
        }
        Command::RecordLines => {
            let mut backend = open_writer(cli)?;
            let stdin = io::stdin();
            let mut reader = stdin.lock();
            let mut line = String::new();
            while read_bounded_line(&mut reader, &mut line)? {
                if line.trim().is_empty() {
                    continue;
                }
                let wire: WireRecord = serde_json::from_str(&line)?;
                writeln!(out, "{}", write_record(&mut backend, wire)?)?;
            }
        }
        Command::Search => {
            let request: WireSearch = read_request()?;
            refuse_judged_search(&request.domain)?;
            let mut backend = open_reader(cli)?;
            backend.open_domain(&request.domain)?;
            let shape = ProposalShape::from_value(&request.shape.unwrap_or(json!({})));
            let fingerprint = fingerprint_of(
                &shape,
                request.embedding.as_deref(),
                backend.config().embedding_dim,
            )?;
            let hits = backend.search(
                &request.domain,
                &fingerprint,
                request.limit,
                request.min_score.unwrap_or(i32::MIN),
            )?;
            let printed: Vec<_> = hits.iter().map(match_json).collect();
            writeln!(out, "{}", serde_json::Value::Array(printed))?;
        }
        Command::History => {
            let request: WireHistory = read_request()?;
            let accepted = match request.result.as_deref() {
                None => None,
                Some(text) => Some(parse_result(text)?),
            };
            let after = cursor_of(request.after.as_deref())?;
            let page = open_reader(cli)?.records(&RecordQuery {
                domain: Some(&request.domain),
                element_id: Some(&request.element_id),
                accepted,
                after: after.as_ref(),
                limit: request.limit,
                max_bytes: request.max_bytes.unwrap_or(DEFAULT_PAGE_BYTES),
            })?;
            writeln!(out, "{}", page_json(&page, record_json))?;
        }
        Command::Export => {
            let request: WireExport = read_request()?;
            let after = cursor_of(request.after.as_deref())?;
            let page = open_reader(cli)?.records(&RecordQuery {
                domain: request.domain.as_deref(),
                element_id: None,
                accepted: None,
                after: after.as_ref(),
                limit: request.limit,
                max_bytes: request.max_bytes.unwrap_or(DEFAULT_PAGE_BYTES),
            })?;
            writeln!(out, "{}", page_json(&page, record_json))?;
        }
        Command::Count => {
            let request: WireHistory = read_request()?;
            let accepted = match request.result.as_deref() {
                None => None,
                Some(text) => Some(parse_result(text)?),
            };
            let count = open_reader(cli)?.count(&RecordQuery {
                domain: Some(&request.domain),
                element_id: Some(&request.element_id),
                accepted,
                after: None,
                limit: usize::MAX,
                max_bytes: usize::MAX,
            })?;
            writeln!(out, "{}", json!({ "count": count }))?;
        }
        Command::Verdicts => {
            let request: WireVerdicts = read_request()?;
            let domain = format!("{JUDGED_DOMAIN}.{}", request.port);
            let accepted = match request.verdict.as_deref() {
                None => None,
                Some("allow") => Some(true),
                Some("deny") => Some(false),
                Some(other) => {
                    return Err(MemoryError::Core(CoreError::Invalid {
                        field: "verdict",
                        reason: format!("is {other}, expected allow or deny"),
                    }))
                }
            };
            let after = cursor_of(request.after.as_deref())?;
            let page = open_reader(cli)?.records(&RecordQuery {
                domain: Some(&domain),
                element_id: request.agent_id.as_deref(),
                accepted,
                after: after.as_ref(),
                limit: request.limit,
                max_bytes: request.max_bytes.unwrap_or(DEFAULT_PAGE_BYTES),
            })?;
            writeln!(out, "{}", verdicts_json(&domain, &page))?;
        }
        Command::Health => {
            let health = LogBackend::health(&store_dir(cli))?;
            writeln!(out, "{}", health_json(&health))?;
        }
        Command::Verify => {
            let backend = open_reader(cli)?;
            writeln!(out, "{}", verify_json(&backend.verify()?))?;
        }
        Command::Concepts => {
            let request: WireConcepts = read_request()?;
            let summary = open_reader(cli)?.concept_summary(
                &request.domain,
                request.limit,
                request.min_support,
            )?;
            writeln!(out, "{}", concepts_json(&summary))?;
        }
        Command::HelixAnchor => {
            let request: WireHelixAnchor = read_optional_request()?;
            let mut backend = open_reader(cli)?;
            let session = request
                .session_id
                .unwrap_or_else(|| String::from("session-lattice-memory"));
            let actor = request
                .actor_id
                .unwrap_or_else(|| String::from("aep-lattice-memory"));
            let receipts = anchor_store_ephemeral(
                &mut backend,
                &session,
                &actor,
                now_unix(),
                request.policy_scope_hash.as_deref(),
            )?;
            writeln!(out, "{}", helix_receipts_json(&receipts))?;
        }
        Command::ServeStdio => {
            let mut writer: Option<LogBackend> = None;
            let stdin = io::stdin();
            let mut reader = stdin.lock();
            let mut line = String::new();
            while read_bounded_line(&mut reader, &mut line)? {
                if line.trim().is_empty() {
                    continue;
                }
                let reply = match handle_stdio_op(cli, &mut writer, &line) {
                    Ok(val) => val,
                    Err(err) => json!({ "ok": false, "error": err.to_string() }),
                };
                writeln!(out, "{reply}")?;
                out.flush()?;
            }
        }
    }
    Ok(())
}

fn handle_stdio_op(
    cli: &Cli,
    writer: &mut Option<LogBackend>,
    line: &str,
) -> Result<Value, MemoryError> {
    let mut raw: Value = serde_json::from_str(line)?;
    let op = raw
        .get("op")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if let Some(obj) = raw.as_object_mut() {
        obj.remove("op");
    }
    match op.as_str() {
        "record" => {
            if writer.is_none() {
                *writer = Some(open_writer(cli)?);
            }
            let backend = writer.as_mut().ok_or(MemoryError::ReadOnly)?;
            let wire: WireRecord = serde_json::from_value(raw)?;
            write_record(backend, wire)
        }
        "search" => {
            let request: WireSearch = serde_json::from_value(raw)?;
            refuse_judged_search(&request.domain)?;
            let mut local_reader;
            let backend: &mut LogBackend = match writer.as_mut() {
                Some(w) => w,
                None => {
                    local_reader = open_reader(cli)?;
                    &mut local_reader
                }
            };
            backend.open_domain(&request.domain)?;
            let shape = ProposalShape::from_value(&request.shape.unwrap_or(json!({})));
            let fp = fingerprint_of(
                &shape,
                request.embedding.as_deref(),
                backend.config().embedding_dim,
            )?;
            let hits = backend.search(
                &request.domain,
                &fp,
                request.limit,
                request.min_score.unwrap_or(i32::MIN),
            )?;
            Ok(json!({
                "ok": true,
                "hits": hits.iter().map(match_json).collect::<Vec<_>>(),
            }))
        }
        "history" => {
            let request: WireHistory = serde_json::from_value(raw)?;
            let accepted = match request.result.as_deref() {
                None => None,
                Some(text) => Some(parse_result(text)?),
            };
            let after = cursor_of(request.after.as_deref())?;
            let page = match writer.as_ref() {
                Some(w) => w.records(&RecordQuery {
                    domain: Some(&request.domain),
                    element_id: Some(&request.element_id),
                    accepted,
                    after: after.as_ref(),
                    limit: request.limit,
                    max_bytes: request.max_bytes.unwrap_or(DEFAULT_PAGE_BYTES),
                })?,
                None => open_reader(cli)?.records(&RecordQuery {
                    domain: Some(&request.domain),
                    element_id: Some(&request.element_id),
                    accepted,
                    after: after.as_ref(),
                    limit: request.limit,
                    max_bytes: request.max_bytes.unwrap_or(DEFAULT_PAGE_BYTES),
                })?,
            };
            let mut val = page_json(&page, record_json);
            val["ok"] = Value::Bool(true);
            Ok(val)
        }
        "count" => {
            let request: WireHistory = serde_json::from_value(raw)?;
            let accepted = match request.result.as_deref() {
                None => None,
                Some(text) => Some(parse_result(text)?),
            };
            let count = match writer.as_ref() {
                Some(w) => w.count(&RecordQuery {
                    domain: Some(&request.domain),
                    element_id: Some(&request.element_id),
                    accepted,
                    after: None,
                    limit: usize::MAX,
                    max_bytes: usize::MAX,
                })?,
                None => open_reader(cli)?.count(&RecordQuery {
                    domain: Some(&request.domain),
                    element_id: Some(&request.element_id),
                    accepted,
                    after: None,
                    limit: usize::MAX,
                    max_bytes: usize::MAX,
                })?,
            };
            Ok(json!({ "ok": true, "count": count }))
        }
        "concepts" => {
            let request: WireConcepts = serde_json::from_value(raw)?;
            let summary = match writer.as_ref() {
                Some(w) => {
                    w.concept_summary(&request.domain, request.limit, request.min_support)?
                }
                None => open_reader(cli)?.concept_summary(
                    &request.domain,
                    request.limit,
                    request.min_support,
                )?,
            };
            let mut val = concepts_json(&summary);
            val["ok"] = Value::Bool(true);
            Ok(val)
        }
        "health" => {
            let mut val = health_json(&LogBackend::health(&store_dir(cli))?);
            val["ok"] = Value::Bool(true);
            Ok(val)
        }
        "verify" => match writer.as_ref() {
            Some(w) => Ok(verify_json(&w.verify()?)),
            None => Ok(verify_json(&open_reader(cli)?.verify()?)),
        },
        other => Err(MemoryError::Core(CoreError::Invalid {
            field: "op",
            reason: format!("unsupported stdio op '{other}'"),
        })),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("aep-lattice-memory: {error}");
            ExitCode::from(1)
        }
    }
}
