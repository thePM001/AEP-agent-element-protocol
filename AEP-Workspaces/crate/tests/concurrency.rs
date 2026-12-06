use aep_workspaces::ident::{new_work_id, unix_now};
use aep_workspaces::init::{init_topology, InitTemplate};
use aep_workspaces::ledger::{
    append_ledger, append_ledger_locked, list_records, list_records_locked, load_record,
    load_record_locked, lock_workspace, read_and_verify_ledger, read_and_verify_ledger_locked,
    save_record, save_record_locked, WorkRecord, WorkState, LOCK_FILE,
};
use aep_workspaces::manifest::load_topology;
use aep_workspaces::{Result, WorkspaceError};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<Self> {
        let mut p = std::env::temp_dir();
        let rand_id = new_work_id(unix_now());
        p.push(format!("aep-wks-conc-{label}-{rand_id}"));
        fs::create_dir_all(&p).map_err(|source| WorkspaceError::Io {
            path: p.display().to_string(),
            source,
        })?;
        Ok(Self(p))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn io_err(path: &Path, source: std::io::Error) -> WorkspaceError {
    WorkspaceError::Io {
        path: path.display().to_string(),
        source,
    }
}

fn write_exec_script(path: &Path, body: &str) -> Result<()> {
    fs::write(path, body).map_err(|e| io_err(path, e))?;
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
            .map_err(|e| io_err(path, e))?;
    }
    Ok(())
}

fn setup_stub_bins(dir: &Path, tree_path: &Path) -> Result<(PathBuf, PathBuf)> {
    let bin_dir = dir.join("bin");
    fs::create_dir_all(&bin_dir).map_err(|e| io_err(&bin_dir, e))?;

    let ede_bin = bin_dir.join("local-ede");
    let caw_bin = bin_dir.join("local-caw");

    let ede_script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
case "${{1:-}}" in
  seed)
    sleep 0.03
    NS="$(date +%s%N | tail -c 12)"
    HEX="$(printf '%016x%016x' "$$" "$((10#${{NS}}))")"
    echo "draft_id: ede-1795957000-${{HEX:0:32}}"
    ;;
  path)
    echo "{tree}"
    ;;
  scan)
    sleep 0.02
    echo "scan_id: scan-$$-$(date +%s%N | tail -c 6)"
    ;;
  promote)
    sleep 0.03
    echo "commit: cafe0123456789abcdef0123456789abcdef0123"
    ;;
  expire|diff)
    echo "ok"
    ;;
  *)
    echo "unknown ede verb: ${{1:-}}" >&2
    exit 1
    ;;
esac
"#,
        tree = tree_path.display()
    );

    let caw_script = r#"#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
  session)
    sleep 0.02
    echo "session_id: caw-sess-$$-$(date +%s%N | tail -c 6)"
    ;;
  exec)
    sleep 0.02
    echo "ran inside caw"
    ;;
  doctor)
    echo "doctor ok"
    ;;
  *)
    echo "unknown caw verb: ${1:-}" >&2
    exit 1
    ;;
esac
"#;

    write_exec_script(&ede_bin, &ede_script)?;
    write_exec_script(&caw_bin, caw_script)?;
    Ok((ede_bin, caw_bin))
}

fn assert_no_tmp_leftovers(dir: &Path) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    let entries = fs::read_dir(dir).map_err(|e| io_err(dir, e))?;
    for entry in entries {
        let entry = entry.map_err(|e| io_err(dir, e))?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        assert!(
            !name_str.ends_with(".tmp"),
            "unexpected leftover temp file in {}: {}",
            dir.display(),
            name_str
        );
    }
    Ok(())
}

fn set_max_active_drafts(topo_root: &Path, ws_id: &str, max_drafts: usize) -> Result<()> {
    let ws_path = topo_root.join(format!("workspaces/{ws_id}/workspace.gap"));
    let raw = fs::read_to_string(&ws_path).map_err(|e| io_err(&ws_path, e))?;
    let updated = raw.replace(
        "max_active_drafts: 4",
        &format!("max_active_drafts: {max_drafts}"),
    );
    fs::write(&ws_path, updated).map_err(|e| io_err(&ws_path, e))?;
    Ok(())
}

fn parse_field(stdout: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}:");
    for line in stdout.lines() {
        if let Some(rest) = line.trim().strip_prefix(&prefix) {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

#[test]
fn multiprocess_parallel_open_enforces_max_active_drafts_and_ledger_integrity() -> Result<()> {
    let bin = Path::new(env!("CARGO_BIN_EXE_aep-workspace"));
    let work = TempDir::new("open-quota")?;
    let topo_dir = work.path().join("topo");
    init_topology(&topo_dir, InitTemplate::Default)?;
    let max_active = 3usize;
    set_max_active_drafts(&topo_dir, "default", max_active)?;

    let tree_dir = work.path().join("draft-tree");
    fs::create_dir_all(&tree_dir).map_err(|e| io_err(&tree_dir, e))?;
    fs::write(tree_dir.join("lib.rs"), "pub fn ok() -> bool { true }\n")
        .map_err(|e| io_err(&tree_dir, e))?;
    let (ede_bin, caw_bin) = setup_stub_bins(work.path(), &tree_dir)?;

    let total_procs = 12usize;
    let mut children: Vec<Child> = Vec::with_capacity(total_procs);
    for idx in 0..total_procs {
        let child = Command::new(bin)
            .arg("--root")
            .arg(&topo_dir)
            .arg("--ede-bin")
            .arg(&ede_bin)
            .arg("--caw-bin")
            .arg(&caw_bin)
            .arg("open")
            .arg("default")
            .arg("owner/example-app")
            .arg("main")
            .arg("--lane")
            .arg("review")
            .arg("--agent")
            .arg(format!("worker-{idx}"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| io_err(bin, e))?;
        children.push(child);
    }

    let mut succeeded = 0usize;
    let mut quota_denied = 0usize;
    for child in children {
        let out = child.wait_with_output().map_err(|e| io_err(bin, e))?;
        if out.status.success() {
            succeeded += 1;
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("max_active_drafts"),
                "expected max_active_drafts denial, got stderr: {stderr}"
            );
            quota_denied += 1;
        }
    }

    assert_eq!(succeeded, max_active);
    assert_eq!(quota_denied, total_procs - max_active);

    let loaded = load_topology(&topo_dir)?;
    let ledger_dir = Path::new(&loaded.topology.ledger_dir);
    assert!(ledger_dir.join(LOCK_FILE).is_file());

    let records = list_records(ledger_dir)?;
    assert_eq!(records.len(), max_active);
    assert!(records.iter().all(|r| r.state == WorkState::Open));

    let entries = read_and_verify_ledger(ledger_dir)?;
    assert_eq!(entries.len(), max_active);
    assert!(entries.iter().all(|e| e.event == "open"));

    assert_no_tmp_leftovers(ledger_dir)?;
    assert_no_tmp_leftovers(&ledger_dir.join("work"))?;

    let check_out = Command::new(bin)
        .arg("--root")
        .arg(&topo_dir)
        .arg("ledger-check")
        .output()
        .map_err(|e| io_err(bin, e))?;
    assert!(
        check_out.status.success(),
        "ledger-check failed: {}",
        String::from_utf8_lossy(&check_out.stderr)
    );
    Ok(())
}

#[test]
fn multiprocess_parallel_scan_and_verify_preserve_ledger_chain_and_state() -> Result<()> {
    let bin = Path::new(env!("CARGO_BIN_EXE_aep-workspace"));
    let work = TempDir::new("scan-verify")?;
    let topo_dir = work.path().join("topo");
    init_topology(&topo_dir, InitTemplate::Default)?;

    let tree_dir = work.path().join("draft-tree");
    fs::create_dir_all(&tree_dir).map_err(|e| io_err(&tree_dir, e))?;
    fs::write(tree_dir.join("lib.rs"), "pub fn ok() -> bool { true }\n")
        .map_err(|e| io_err(&tree_dir, e))?;
    let (ede_bin, caw_bin) = setup_stub_bins(work.path(), &tree_dir)?;

    let session_count = 4usize;
    let mut work_ids = Vec::with_capacity(session_count);
    for idx in 0..session_count {
        let out = Command::new(bin)
            .arg("--root")
            .arg(&topo_dir)
            .arg("--ede-bin")
            .arg(&ede_bin)
            .arg("--caw-bin")
            .arg(&caw_bin)
            .arg("open")
            .arg("default")
            .arg("owner/example-app")
            .arg("main")
            .arg("--lane")
            .arg("review")
            .arg("--agent")
            .arg(format!("agent-{idx}"))
            .output()
            .map_err(|e| io_err(bin, e))?;
        assert!(
            out.status.success(),
            "open failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let wid = parse_field(&stdout, "work_id").ok_or_else(|| {
            WorkspaceError::LedgerCorrupt(format!("missing work_id in stdout: {stdout}"))
        })?;
        work_ids.push(wid);
    }

    // Launch scan and verify concurrently across every open session (8 simultaneous processes).
    let mut children = Vec::with_capacity(session_count * 2);
    for wid in &work_ids {
        for verb in ["scan", "verify"] {
            let child = Command::new(bin)
                .arg("--root")
                .arg(&topo_dir)
                .arg("--ede-bin")
                .arg(&ede_bin)
                .arg("--caw-bin")
                .arg(&caw_bin)
                .arg(verb)
                .arg(wid)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| io_err(bin, e))?;
            children.push((verb, wid.clone(), child));
        }
    }

    for (verb, wid, child) in children {
        let out = child.wait_with_output().map_err(|e| io_err(bin, e))?;
        assert!(
            out.status.success(),
            "parallel {verb} for {wid} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let loaded = load_topology(&topo_dir)?;
    let ledger_dir = Path::new(&loaded.topology.ledger_dir);

    for wid in &work_ids {
        let rec = load_record(ledger_dir, wid)?;
        assert_eq!(rec.state, WorkState::Verified);
        assert!(
            rec.last_scan_id.is_some(),
            "concurrent verify clobbered last_scan_id on {wid}"
        );
        assert!(
            rec.last_verify_digest.is_some(),
            "concurrent scan clobbered last_verify_digest on {wid}"
        );
    }

    let entries = read_and_verify_ledger(ledger_dir)?;
    assert_eq!(entries.len(), session_count * 3);
    assert_no_tmp_leftovers(ledger_dir)?;
    assert_no_tmp_leftovers(&ledger_dir.join("work"))?;

    let check_out = Command::new(bin)
        .arg("--root")
        .arg(&topo_dir)
        .arg("ledger-check")
        .output()
        .map_err(|e| io_err(bin, e))?;
    assert!(check_out.status.success());
    Ok(())
}

#[test]
fn multiprocess_parallel_promote_never_double_promotes() -> Result<()> {
    let bin = Path::new(env!("CARGO_BIN_EXE_aep-workspace"));
    let work = TempDir::new("promote-race")?;
    let topo_dir = work.path().join("topo");
    init_topology(&topo_dir, InitTemplate::Default)?;

    let tree_dir = work.path().join("draft-tree");
    fs::create_dir_all(&tree_dir).map_err(|e| io_err(&tree_dir, e))?;
    fs::write(tree_dir.join("lib.rs"), "pub fn ok() -> bool { true }\n")
        .map_err(|e| io_err(&tree_dir, e))?;
    let (ede_bin, caw_bin) = setup_stub_bins(work.path(), &tree_dir)?;

    let open_out = Command::new(bin)
        .arg("--root")
        .arg(&topo_dir)
        .arg("--ede-bin")
        .arg(&ede_bin)
        .arg("--caw-bin")
        .arg(&caw_bin)
        .arg("open")
        .arg("default")
        .arg("owner/example-app")
        .arg("main")
        .arg("--lane")
        .arg("review")
        .arg("--agent")
        .arg("promoter")
        .output()
        .map_err(|e| io_err(bin, e))?;
    assert!(open_out.status.success());
    let wid = parse_field(&String::from_utf8_lossy(&open_out.stdout), "work_id")
        .ok_or_else(|| WorkspaceError::LedgerCorrupt("missing work_id".to_string()))?;

    for verb in ["scan", "verify"] {
        let out = Command::new(bin)
            .arg("--root")
            .arg(&topo_dir)
            .arg("--ede-bin")
            .arg(&ede_bin)
            .arg("--caw-bin")
            .arg(&caw_bin)
            .arg(verb)
            .arg(&wid)
            .output()
            .map_err(|e| io_err(bin, e))?;
        assert!(out.status.success());
    }

    let contenders = 6usize;
    let mut children = Vec::with_capacity(contenders);
    for idx in 0..contenders {
        let child = Command::new(bin)
            .arg("--root")
            .arg(&topo_dir)
            .arg("--ede-bin")
            .arg(&ede_bin)
            .arg("--caw-bin")
            .arg(&caw_bin)
            .arg("promote")
            .arg(&wid)
            .arg("-m")
            .arg(format!("feat: race-{idx}"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| io_err(bin, e))?;
        children.push(child);
    }

    let mut wins = 0usize;
    let mut denials = 0usize;
    for child in children {
        let out = child.wait_with_output().map_err(|e| io_err(bin, e))?;
        if out.status.success() {
            wins += 1;
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("is not active"),
                "expected inactive denial, got: {stderr}"
            );
            denials += 1;
        }
    }
    assert_eq!(wins, 1);
    assert_eq!(denials, contenders - 1);

    let loaded = load_topology(&topo_dir)?;
    let ledger_dir = Path::new(&loaded.topology.ledger_dir);
    let entries = read_and_verify_ledger(ledger_dir)?;
    assert_eq!(entries.len(), 4);
    assert_eq!(entries.iter().filter(|e| e.event == "promoted").count(), 1);
    assert_no_tmp_leftovers(ledger_dir)?;
    assert_no_tmp_leftovers(&ledger_dir.join("work"))?;
    Ok(())
}

#[test]
fn parallel_threads_save_record_and_append_ledger_zero_corruption_and_clean_dir() -> Result<()> {
    let dir = TempDir::new("threads")?;
    let ledger_dir = Arc::new(dir.path().to_path_buf());
    let threads = 8usize;
    let per_thread = 10usize;
    let barrier = Arc::new(Barrier::new(threads));

    let mut handles = Vec::with_capacity(threads);
    for tid in 0..threads {
        let ledger_dir = Arc::clone(&ledger_dir);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || -> Result<()> {
            barrier.wait();
            for iter in 0..per_thread {
                let now = unix_now();
                let wid = new_work_id(now);
                let rec = WorkRecord {
                    work_id: wid.clone(),
                    workspace_id: "default".to_string(),
                    lane: "review".to_string(),
                    repository: "owner/example-app".to_string(),
                    branch: "main".to_string(),
                    agent_id: format!("thread-{tid}"),
                    ede_draft_id: format!("ede-{tid}-{iter}"),
                    caw_session_id: format!("caw-{tid}-{iter}"),
                    tree_path: "/tmp/tree".to_string(),
                    last_scan_id: None,
                    last_verify_digest: None,
                    verify_commands_passed: 0,
                    promote_commit: None,
                    created_utc: now,
                    updated_utc: now,
                    closed_utc: None,
                    state: WorkState::Open,
                    owns_paths: Vec::new(),
                };
                save_record(&ledger_dir, &rec)?;
                append_ledger(
                    &ledger_dir,
                    "open",
                    &wid,
                    "default",
                    "review",
                    &rec.agent_id,
                    &rec.ede_draft_id,
                    &rec.caw_session_id,
                    &format!("iter={iter}"),
                )?;
            }
            Ok(())
        }));
    }

    for h in handles {
        let res = h
            .join()
            .map_err(|_| WorkspaceError::LedgerCorrupt("worker thread panicked".to_string()))?;
        res?;
    }

    let entries = read_and_verify_ledger(&ledger_dir)?;
    assert_eq!(entries.len(), threads * per_thread);
    let records = list_records(&ledger_dir)?;
    assert_eq!(records.len(), threads * per_thread);
    assert_no_tmp_leftovers(&ledger_dir)?;
    assert_no_tmp_leftovers(&ledger_dir.join("work"))?;
    Ok(())
}

#[test]
fn workspace_lock_serializes_without_nested_lock_deadlock() -> Result<()> {
    let dir = TempDir::new("single-lock")?;
    let ledger_dir = dir.path().to_path_buf();

    let lock = lock_workspace(&ledger_dir)?;
    let now = unix_now();
    let wid = new_work_id(now);
    let rec = WorkRecord {
        work_id: wid.clone(),
        workspace_id: "default".to_string(),
        lane: "review".to_string(),
        repository: "owner/example-app".to_string(),
        branch: "main".to_string(),
        agent_id: "agent-0".to_string(),
        ede_draft_id: "ede-0".to_string(),
        caw_session_id: "caw-0".to_string(),
        tree_path: "/tmp/tree".to_string(),
        last_scan_id: None,
        last_verify_digest: None,
        verify_commands_passed: 0,
        promote_commit: None,
        created_utc: now,
        updated_utc: now,
        closed_utc: None,
        state: WorkState::Open,
        owns_paths: Vec::new(),
    };

    // All *_locked operations run cleanly under the single held WorkspaceLock (zero nested locks).
    save_record_locked(&lock, &rec)?;
    let loaded = load_record_locked(&lock, &wid)?;
    assert_eq!(loaded, rec);
    assert_eq!(list_records_locked(&lock)?.len(), 1);
    let entry = append_ledger_locked(
        &lock,
        "open",
        &wid,
        "default",
        "review",
        "agent-0",
        "ede-0",
        "caw-0",
        "single-lock-check",
    )?;
    assert_eq!(entry.seq, 0);
    assert_eq!(read_and_verify_ledger_locked(&lock)?.len(), 1);

    // Spawn a contender thread while lock is held; it must block until drop(lock).
    let contender_dir = ledger_dir.clone();
    let start = Instant::now();
    let contender = thread::spawn(move || -> Result<Duration> {
        let _guard = lock_workspace(&contender_dir)?;
        Ok(start.elapsed())
    });

    thread::sleep(Duration::from_millis(80));
    drop(lock);

    let waited = contender
        .join()
        .map_err(|_| WorkspaceError::LedgerCorrupt("contender thread panicked".to_string()))??;
    assert!(
        waited >= Duration::from_millis(70),
        "contender acquired lock too early ({waited:?}); flock did not serialize"
    );
    Ok(())
}
