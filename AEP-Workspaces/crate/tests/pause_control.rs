use aep_workspaces::ident::{new_work_id, unix_now};
use aep_workspaces::init::{init_topology, InitTemplate};
use aep_workspaces::ledger::{
    read_and_verify_ledger, read_control_state, ControlMode, ControlState, WorkState, CONTROL_FILE,
};
use aep_workspaces::manifest::load_topology;
use aep_workspaces::orchestrator::{
    close_work, diff_work, exec_work, open_work, pause_workspace, promote_work, resume_workspace,
    scan_work, verify_work, workspace_status, ControlRequest, OpenRequest, RunnerBins, ToolOutput,
    ToolRunner,
};
use aep_workspaces::{Result, WorkspaceError};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<Self> {
        let mut p = std::env::temp_dir();
        let rand_id = new_work_id(unix_now());
        p.push(format!("aep-wks-pause-{label}-{rand_id}"));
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

#[derive(Default)]
struct RecordingRunner {
    tree_path: PathBuf,
    calls: Mutex<Vec<(String, Vec<String>)>>,
}

impl RecordingRunner {
    fn clear_calls(&self) {
        if let Ok(mut guard) = self.calls.lock() {
            guard.clear();
        }
    }

    fn calls(&self) -> Vec<(String, Vec<String>)> {
        self.calls.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl ToolRunner for RecordingRunner {
    fn run(&self, bin: &str, args: &[String], _cwd: Option<&Path>) -> Result<ToolOutput> {
        if let Ok(mut guard) = self.calls.lock() {
            guard.push((bin.to_string(), args.to_vec()));
        }
        let sub = args.first().map(String::as_str).unwrap_or("");
        if bin == "aep-ede" {
            return match sub {
                "seed" => Ok(ToolOutput {
                    exit_code: 0,
                    stdout: "draft_id: ede-1795957000-0123456789abcdef0123456789abcdef\n"
                        .to_string(),
                    stderr: String::new(),
                }),
                "path" => Ok(ToolOutput {
                    exit_code: 0,
                    stdout: format!("{}\n", self.tree_path.display()),
                    stderr: String::new(),
                }),
                "scan" => Ok(ToolOutput {
                    exit_code: 0,
                    stdout: "scan_id: 1122334455667788\n".to_string(),
                    stderr: String::new(),
                }),
                "promote" => Ok(ToolOutput {
                    exit_code: 0,
                    stdout: "commit: deadbeefcafebabe00112233445566778899aabb\n".to_string(),
                    stderr: String::new(),
                }),
                "expire" | "diff" => Ok(ToolOutput {
                    exit_code: 0,
                    stdout: "ok\n".to_string(),
                    stderr: String::new(),
                }),
                _ => Ok(ToolOutput {
                    exit_code: 1,
                    stdout: String::new(),
                    stderr: format!("unexpected ede verb: {sub}"),
                }),
            };
        }
        if bin == "aep-caw" {
            return match sub {
                "session" => Ok(ToolOutput {
                    exit_code: 0,
                    stdout: "session_id: caw-sess-pause-1\n".to_string(),
                    stderr: String::new(),
                }),
                "exec" => Ok(ToolOutput {
                    exit_code: 0,
                    stdout: "ok\n".to_string(),
                    stderr: String::new(),
                }),
                _ => Ok(ToolOutput {
                    exit_code: 1,
                    stdout: String::new(),
                    stderr: format!("unexpected caw verb: {sub}"),
                }),
            };
        }
        Ok(ToolOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("unknown binary: {bin}"),
        })
    }
}

#[test]
fn pause_blocks_open_and_promote_while_active_draft_drains_cleanly() -> Result<()> {
    let d = TempDir::new("drain")?;
    init_topology(d.path(), InitTemplate::Default)?;
    let tree = TempDir::new("tree-drain")?;
    fs::write(tree.path().join("lib.rs"), "pub fn ok() -> bool { true }\n")
        .map_err(|e| io_err(tree.path(), e))?;
    let runner = RecordingRunner {
        tree_path: tree.path().to_path_buf(),
        ..Default::default()
    };
    let bins = RunnerBins::default();

    // Open one active draft before pausing.
    let active = open_work(
        d.path(),
        &OpenRequest {
            workspace_id: "default",
            repository: "owner/example-app",
            branch: "main",
            lane: "review",
            agent_id: "coding-agent",
            owns_paths: vec!["src/lib.rs".to_string()],
        },
        &runner,
        &bins,
    )?;

    let paused = pause_workspace(
        d.path(),
        &ControlRequest {
            reason: "incident containment",
            actor: "ops-lead",
            epoch: None,
        },
    )?;
    assert_eq!(paused.mode, ControlMode::Paused);
    assert_eq!(paused.epoch, 1);
    assert_eq!(paused.actor, "ops-lead");
    assert_eq!(paused.reason, "incident containment");

    // Verify control file exists and status reports paused with 1 active session.
    let loaded = load_topology(d.path())?;
    let ledger_dir = Path::new(&loaded.topology.ledger_dir);
    assert!(ledger_dir.join(CONTROL_FILE).is_file());
    let status = workspace_status(d.path())?;
    assert!(status.control.is_paused());
    assert!(!status.control.is_corrupt());
    assert_eq!(status.control.epoch(), Some(1));
    assert_eq!(status.active_sessions, 1);

    // Open must be refused with PolicyDenied and invoke zero external tools.
    runner.clear_calls();
    let open_res = open_work(
        d.path(),
        &OpenRequest {
            workspace_id: "default",
            repository: "owner/example-app",
            branch: "main",
            lane: "review",
            agent_id: "coding-agent-2",
            owns_paths: vec!["src/other.rs".to_string()],
        },
        &runner,
        &bins,
    );
    match open_res {
        Err(WorkspaceError::PolicyDenied(msg)) => {
            assert!(msg.contains("paused"), "unexpected message: {msg}");
            assert!(
                msg.contains("incident containment"),
                "unexpected message: {msg}"
            );
        }
        other => {
            return Err(WorkspaceError::VerifyFailed(format!(
                "expected PolicyDenied on paused open, got {other:?}"
            )));
        }
    }
    assert!(runner.calls().is_empty());

    // In-flight draft can still exec, diff, scan and verify cleanly while paused.
    let exec_out = exec_work(
        d.path(),
        &active.work_id,
        None,
        &["cargo".to_string(), "check".to_string()],
        &runner,
        &bins,
    )?;
    assert_eq!(exec_out.exit_code, 0);
    let diff_out = diff_work(d.path(), &active.work_id, &runner, &bins)?;
    assert_eq!(diff_out.exit_code, 0);
    let scanned = scan_work(d.path(), &active.work_id, &runner, &bins)?;
    assert_eq!(scanned.state, WorkState::Scanned);
    let verified = verify_work(d.path(), &active.work_id, &runner, &bins)?;
    assert_eq!(verified.commands_passed, 1);

    // Promote must still be refused while paused without invoking aep-ede promote.
    runner.clear_calls();
    let promote_res = promote_work(d.path(), &active.work_id, "blocked promote", &runner, &bins);
    match promote_res {
        Err(WorkspaceError::PolicyDenied(msg)) => {
            assert!(msg.contains("paused"), "unexpected message: {msg}");
            assert!(msg.contains("promote"), "unexpected message: {msg}");
        }
        other => {
            return Err(WorkspaceError::VerifyFailed(format!(
                "expected PolicyDenied on paused promote, got {other:?}"
            )));
        }
    }
    assert!(runner.calls().is_empty());

    // Active draft can close cleanly to drain while paused.
    let closed = close_work(d.path(), &active.work_id, &runner, &bins)?;
    assert_eq!(closed.state, WorkState::Closed);
    let drained_status = workspace_status(d.path())?;
    assert!(drained_status.control.is_paused());
    assert_eq!(drained_status.active_sessions, 0);

    // Resume unlocks open and promote cleanly at epoch 2.
    let resumed = resume_workspace(
        d.path(),
        &ControlRequest {
            reason: "maintenance complete",
            actor: "ops-lead",
            epoch: None,
        },
    )?;
    assert_eq!(resumed.mode, ControlMode::Active);
    assert_eq!(resumed.epoch, 2);
    assert!(!workspace_status(d.path())?.control.is_paused());

    let rec2 = open_work(
        d.path(),
        &OpenRequest {
            workspace_id: "default",
            repository: "owner/example-app",
            branch: "main",
            lane: "review",
            agent_id: "coding-agent",
            owns_paths: vec!["src/lib.rs".to_string()],
        },
        &runner,
        &bins,
    )?;
    scan_work(d.path(), &rec2.work_id, &runner, &bins)?;
    verify_work(d.path(), &rec2.work_id, &runner, &bins)?;
    let promoted = promote_work(
        d.path(),
        &rec2.work_id,
        "feat: after resume",
        &runner,
        &bins,
    )?;
    assert_eq!(promoted.state, WorkState::Promoted);

    // Ledger verifies cleanly and contains both paused and resumed events.
    let entries = read_and_verify_ledger(ledger_dir)?;
    assert!(entries
        .iter()
        .any(|e| e.event == "paused" && e.detail.contains("epoch=1")));
    assert!(entries
        .iter()
        .any(|e| e.event == "resumed" && e.detail.contains("epoch=2")));
    Ok(())
}

#[test]
fn concurrent_pause_beats_resume_at_equal_epoch_in_both_orders() -> Result<()> {
    // Order A: resume at epoch 2 arrives first, then concurrent pause at epoch 2 beats it.
    let d1 = TempDir::new("order-a")?;
    init_topology(d1.path(), InitTemplate::Default)?;
    let loaded1 = load_topology(d1.path())?;
    let ledger1 = Path::new(&loaded1.topology.ledger_dir);

    let p1 = pause_workspace(
        d1.path(),
        &ControlRequest {
            reason: "initial freeze",
            actor: "operator",
            epoch: Some(1),
        },
    )?;
    assert_eq!(p1.epoch, 1);

    let r2 = resume_workspace(
        d1.path(),
        &ControlRequest {
            reason: "planned resume",
            actor: "operator",
            epoch: Some(2),
        },
    )?;
    assert_eq!(r2.mode, ControlMode::Active);
    assert_eq!(r2.epoch, 2);

    let p2 = pause_workspace(
        d1.path(),
        &ControlRequest {
            reason: "concurrent emergency pause",
            actor: "incident-commander",
            epoch: Some(2),
        },
    )?;
    assert_eq!(p2.mode, ControlMode::Paused);
    assert_eq!(p2.epoch, 2);
    assert!(read_control_state(ledger1).is_paused());

    // Stale epoch 1 pause or resume must be denied.
    assert!(matches!(
        pause_workspace(
            d1.path(),
            &ControlRequest {
                reason: "stale pause",
                actor: "operator",
                epoch: Some(1),
            },
        ),
        Err(WorkspaceError::PolicyDenied(_))
    ));
    assert!(matches!(
        resume_workspace(
            d1.path(),
            &ControlRequest {
                reason: "stale resume",
                actor: "operator",
                epoch: Some(1),
            },
        ),
        Err(WorkspaceError::PolicyDenied(_))
    ));

    // Order B: pause at epoch 2 arrives first, then concurrent resume at epoch 2 is refused.
    let d2 = TempDir::new("order-b")?;
    init_topology(d2.path(), InitTemplate::Default)?;
    let loaded2 = load_topology(d2.path())?;
    let ledger2 = Path::new(&loaded2.topology.ledger_dir);

    pause_workspace(
        d2.path(),
        &ControlRequest {
            reason: "initial freeze",
            actor: "operator",
            epoch: Some(1),
        },
    )?;
    pause_workspace(
        d2.path(),
        &ControlRequest {
            reason: "concurrent emergency pause",
            actor: "incident-commander",
            epoch: Some(2),
        },
    )?;
    let denied_resume = resume_workspace(
        d2.path(),
        &ControlRequest {
            reason: "planned resume",
            actor: "operator",
            epoch: Some(2),
        },
    );
    match denied_resume {
        Err(WorkspaceError::PolicyDenied(msg)) => {
            assert!(msg.contains("dominates resume"), "unexpected msg: {msg}");
        }
        other => {
            return Err(WorkspaceError::VerifyFailed(format!(
                "expected PolicyDenied when pause dominates resume at epoch 2, got {other:?}"
            )));
        }
    }
    assert!(read_control_state(ledger2).is_paused());

    // Strictly higher epoch 3 resume unlocks cleanly.
    let r3 = resume_workspace(
        d2.path(),
        &ControlRequest {
            reason: "incident cleared",
            actor: "incident-commander",
            epoch: Some(3),
        },
    )?;
    assert_eq!(r3.mode, ControlMode::Active);
    assert_eq!(r3.epoch, 3);
    assert!(!read_control_state(ledger2).is_paused());

    assert!(!read_and_verify_ledger(ledger1)?.is_empty());
    assert!(!read_and_verify_ledger(ledger2)?.is_empty());
    Ok(())
}

#[test]
fn corrupt_control_file_denies_open_promote_and_resume_while_permitting_status_and_close(
) -> Result<()> {
    let d = TempDir::new("corrupt")?;
    init_topology(d.path(), InitTemplate::Default)?;
    let tree = TempDir::new("tree-corrupt")?;
    fs::write(tree.path().join("lib.rs"), "pub fn ok() -> bool { true }\n")
        .map_err(|e| io_err(tree.path(), e))?;
    let runner = RecordingRunner {
        tree_path: tree.path().to_path_buf(),
        ..Default::default()
    };
    let bins = RunnerBins::default();

    // Open, scan and verify one draft before corrupting the control file.
    let rec = open_work(
        d.path(),
        &OpenRequest {
            workspace_id: "default",
            repository: "owner/example-app",
            branch: "main",
            lane: "review",
            agent_id: "coding-agent",
            owns_paths: Vec::new(),
        },
        &runner,
        &bins,
    )?;
    scan_work(d.path(), &rec.work_id, &runner, &bins)?;
    verify_work(d.path(), &rec.work_id, &runner, &bins)?;

    // Record epoch 2 in the ledger first, then corrupt workspace-control.json in several ways.
    pause_workspace(
        d.path(),
        &ControlRequest {
            reason: "pre-corruption pause",
            actor: "operator",
            epoch: Some(2),
        },
    )?;
    let loaded = load_topology(d.path())?;
    let ledger_dir = Path::new(&loaded.topology.ledger_dir);
    let control_path = ledger_dir.join(CONTROL_FILE);
    let valid_raw = fs::read_to_string(&control_path).map_err(|e| io_err(&control_path, e))?;

    let corrupt_payloads = [
        "{ truncated json".to_string(),
        valid_raw.replace("\"paused\"", "\"active\""),
        valid_raw.replace("\"schema_version\": 1", "\"schema_version\": 99"),
        valid_raw.replace("}", ", \"rogue\": true }"),
    ];

    for payload in &corrupt_payloads {
        fs::write(&control_path, payload).map_err(|e| io_err(&control_path, e))?;

        let st = read_control_state(ledger_dir);
        assert!(matches!(st, ControlState::Corrupt { .. }));
        assert!(st.is_paused());
        assert!(st.is_corrupt());

        // open, promote and resume must all return PolicyDenied (DENY on miss).
        let open_err = open_work(
            d.path(),
            &OpenRequest {
                workspace_id: "default",
                repository: "owner/example-app",
                branch: "main",
                lane: "review",
                agent_id: "coding-agent-2",
                owns_paths: Vec::new(),
            },
            &runner,
            &bins,
        );
        assert!(
            matches!(open_err, Err(WorkspaceError::PolicyDenied(ref m)) if m.contains("DENY on miss")),
            "expected DENY on miss for open, got {open_err:?}"
        );

        let promote_err = promote_work(d.path(), &rec.work_id, "blocked", &runner, &bins);
        assert!(
            matches!(promote_err, Err(WorkspaceError::PolicyDenied(ref m)) if m.contains("DENY on miss")),
            "expected DENY on miss for promote, got {promote_err:?}"
        );

        let resume_err = resume_workspace(
            d.path(),
            &ControlRequest {
                reason: "unsafe resume",
                actor: "operator",
                epoch: None,
            },
        );
        assert!(
            matches!(resume_err, Err(WorkspaceError::PolicyDenied(ref m)) if m.contains("DENY on miss")),
            "expected DENY on miss for resume, got {resume_err:?}"
        );

        // status succeeds and surfaces corrupt pause state cleanly.
        let status = workspace_status(d.path())?;
        assert!(status.control.is_paused());
        assert!(status.control.is_corrupt());
        assert_eq!(status.active_sessions, 1);
    }

    // Non-regular control path (directory instead of file) also evaluates to DENY on miss.
    fs::remove_file(&control_path).map_err(|e| io_err(&control_path, e))?;
    fs::create_dir_all(&control_path).map_err(|e| io_err(&control_path, e))?;
    assert!(read_control_state(ledger_dir).is_corrupt());
    assert!(matches!(
        promote_work(d.path(), &rec.work_id, "blocked", &runner, &bins),
        Err(WorkspaceError::PolicyDenied(ref m)) if m.contains("DENY on miss")
    ));
    fs::remove_dir_all(&control_path).map_err(|e| io_err(&control_path, e))?;

    // Drain active draft via close while control file is corrupt.
    fs::write(&control_path, "corrupt-bytes").map_err(|e| io_err(&control_path, e))?;
    let closed = close_work(d.path(), &rec.work_id, &runner, &bins)?;
    assert_eq!(closed.state, WorkState::Closed);

    // Operator can re-seal a corrupt file into a valid paused record with strictly higher epoch.
    let resealed = pause_workspace(
        d.path(),
        &ControlRequest {
            reason: "re-sealed after corruption",
            actor: "operator",
            epoch: None,
        },
    )?;
    assert_eq!(resealed.mode, ControlMode::Paused);
    assert_eq!(resealed.epoch, 3);
    assert!(!read_control_state(ledger_dir).is_corrupt());

    let unlocked = resume_workspace(
        d.path(),
        &ControlRequest {
            reason: "recovered",
            actor: "operator",
            epoch: None,
        },
    )?;
    assert_eq!(unlocked.mode, ControlMode::Active);
    assert_eq!(unlocked.epoch, 4);
    assert!(!read_and_verify_ledger(ledger_dir)?.is_empty());
    Ok(())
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

#[test]
fn multiprocess_cli_pause_resume_race_and_drain_workflow() -> Result<()> {
    let bin = Path::new(env!("CARGO_BIN_EXE_aep-workspace"));
    let work = TempDir::new("cli-race")?;
    let topo_dir = work.path().join("topo");
    init_topology(&topo_dir, InitTemplate::Default)?;

    let tree_dir = work.path().join("draft-tree");
    fs::create_dir_all(&tree_dir).map_err(|e| io_err(&tree_dir, e))?;
    fs::write(tree_dir.join("lib.rs"), "pub fn ok() -> bool { true }\n")
        .map_err(|e| io_err(&tree_dir, e))?;

    let bin_dir = work.path().join("bin");
    fs::create_dir_all(&bin_dir).map_err(|e| io_err(&bin_dir, e))?;
    let ede_bin = bin_dir.join("local-ede");
    let caw_bin = bin_dir.join("local-caw");

    let ede_script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
case "${{1:-}}" in
  seed)
    HEX="$(printf '%s-%s-%s' "$$" "$(date +%s%N)" "${{RANDOM:-0}}" | sha256sum | cut -c1-32)"
    echo "draft_id: ede-1795957000-${{HEX}}"
    ;;
  path)
    echo "{tree}"
    ;;
  diff|expire)
    echo "ok"
    ;;
  scan)
    echo "scan_id: 1122334455667788"
    ;;
  promote)
    echo "commit: deadbeefcafebabe00112233445566778899aabb"
    ;;
  *)
    exit 1
    ;;
esac
"#,
        tree = tree_dir.display()
    );
    let caw_script = r#"#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
  session)
    echo "session_id: caw-sess-$$"
    ;;
  exec)
    echo "ok"
    ;;
  *)
    exit 1
    ;;
esac
"#;
    write_exec_script(&ede_bin, &ede_script)?;
    write_exec_script(&caw_bin, caw_script)?;

    // Open one active draft via CLI.
    let open_out = Command::new(bin)
        .args([
            "--root",
            &topo_dir.display().to_string(),
            "--ede-bin",
            &ede_bin.display().to_string(),
            "--caw-bin",
            &caw_bin.display().to_string(),
            "open",
            "default",
            "owner/example-app",
            "main",
            "--lane",
            "review",
            "--agent",
            "coding-agent",
        ])
        .output()
        .map_err(|e| io_err(bin, e))?;
    assert!(
        open_out.status.success(),
        "open failed: {}",
        String::from_utf8_lossy(&open_out.stderr)
    );
    let open_stdout = String::from_utf8_lossy(&open_out.stdout);
    let work_id = open_stdout
        .lines()
        .find_map(|l| l.strip_prefix("work_id: "))
        .map(str::trim)
        .ok_or_else(|| WorkspaceError::VerifyFailed("missing work_id in open output".to_string()))?
        .to_string();

    // Pause via CLI.
    let pause_out = Command::new(bin)
        .args([
            "--root",
            &topo_dir.display().to_string(),
            "pause",
            "--reason",
            "db maintenance",
            "--actor",
            "operator",
        ])
        .output()
        .map_err(|e| io_err(bin, e))?;
    assert!(pause_out.status.success());
    let pause_stdout = String::from_utf8_lossy(&pause_out.stdout);
    assert!(pause_stdout.contains("mode: paused"));
    assert!(pause_stdout.contains("epoch: 1"));

    // Status succeeds and reports paused + 1 active session.
    let status_out = Command::new(bin)
        .args(["--root", &topo_dir.display().to_string(), "status"])
        .output()
        .map_err(|e| io_err(bin, e))?;
    assert!(status_out.status.success());
    let status_stdout = String::from_utf8_lossy(&status_out.stdout);
    assert!(status_stdout.contains("paused: true"));
    assert!(status_stdout.contains("active_sessions: 1"));

    // Exec, scan, verify and ledger-check all succeed while paused.
    for extra in [
        vec!["exec", &work_id, "cargo", "check"],
        vec!["scan", &work_id],
        vec!["verify", &work_id],
        vec!["ledger-check"],
    ] {
        let out = Command::new(bin)
            .args([
                "--root",
                &topo_dir.display().to_string(),
                "--ede-bin",
                &ede_bin.display().to_string(),
                "--caw-bin",
                &caw_bin.display().to_string(),
            ])
            .args(&extra)
            .output()
            .map_err(|e| io_err(bin, e))?;
        assert!(
            out.status.success(),
            "command {extra:?} failed while paused: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Promote and open are both refused while paused.
    let bad_promote = Command::new(bin)
        .args([
            "--root",
            &topo_dir.display().to_string(),
            "--ede-bin",
            &ede_bin.display().to_string(),
            "--caw-bin",
            &caw_bin.display().to_string(),
            "promote",
            &work_id,
            "-m",
            "should fail",
        ])
        .output()
        .map_err(|e| io_err(bin, e))?;
    assert!(!bad_promote.status.success());
    assert!(String::from_utf8_lossy(&bad_promote.stderr).contains("paused"));

    // Close drains the active draft cleanly while paused.
    let close_out = Command::new(bin)
        .args([
            "--root",
            &topo_dir.display().to_string(),
            "--ede-bin",
            &ede_bin.display().to_string(),
            "--caw-bin",
            &caw_bin.display().to_string(),
            "close",
            &work_id,
        ])
        .output()
        .map_err(|e| io_err(bin, e))?;
    assert!(close_out.status.success());

    // Multi-process race at equal epoch 2: 3 concurrent pauses vs 3 concurrent resumes.
    // Pause MUST win regardless of process scheduling order.
    let mut children: Vec<Child> = Vec::with_capacity(6);
    for idx in 0..3 {
        let r = Command::new(bin)
            .args([
                "--root",
                &topo_dir.display().to_string(),
                "resume",
                "--reason",
                &format!("racer-resume-{idx}"),
                "--epoch",
                "2",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| io_err(bin, e))?;
        children.push(r);

        let p = Command::new(bin)
            .args([
                "--root",
                &topo_dir.display().to_string(),
                "pause",
                "--reason",
                &format!("racer-pause-{idx}"),
                "--epoch",
                "2",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| io_err(bin, e))?;
        children.push(p);
    }
    for child in children {
        let _ = child.wait_with_output().map_err(|e| io_err(bin, e))?;
    }

    let loaded = load_topology(&topo_dir)?;
    let ledger_dir = Path::new(&loaded.topology.ledger_dir);
    let final_state = read_control_state(ledger_dir);
    assert!(
        final_state.is_paused() && !final_state.is_corrupt(),
        "pause must beat concurrent resume at epoch 2, got {final_state:?}"
    );
    assert_eq!(final_state.epoch(), Some(2));

    // Resume without explicit epoch advances cleanly to epoch 3 and unlocks open.
    let resume_out = Command::new(bin)
        .args([
            "--root",
            &topo_dir.display().to_string(),
            "resume",
            "--reason",
            "maintenance done",
        ])
        .output()
        .map_err(|e| io_err(bin, e))?;
    assert!(resume_out.status.success());
    assert!(String::from_utf8_lossy(&resume_out.stdout).contains("epoch: 3"));

    let ledger_out = Command::new(bin)
        .args(["--root", &topo_dir.display().to_string(), "ledger-check"])
        .output()
        .map_err(|e| io_err(bin, e))?;
    assert!(ledger_out.status.success());
    Ok(())
}
