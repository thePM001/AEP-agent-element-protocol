use aep_workspaces::check::check_topology;
use aep_workspaces::init::{init_topology, InitTemplate};
use aep_workspaces::ledger::{read_and_verify_ledger, WorkState, LEDGER_FILE};
use aep_workspaces::manifest::load_topology;
use aep_workspaces::orchestrator::{
    close_work, exec_work, open_work, promote_work, scan_work, verify_work, OpenRequest,
    RunnerBins, ToolOutput, ToolRunner,
};
use aep_workspaces::{Result, WorkspaceError};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<Self> {
        let mut p = std::env::temp_dir();
        let rand_id = aep_workspaces::ident::new_work_id(aep_workspaces::ident::unix_now());
        p.push(format!("aep-wks-test-{label}-{rand_id}"));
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

#[derive(Default)]
struct ScriptedRunner {
    tree_path: PathBuf,
    fail_caw_create: bool,
    fail_verify_exec: bool,
    calls: Mutex<Vec<(String, Vec<String>)>>,
}

impl ScriptedRunner {
    fn calls(&self) -> Vec<(String, Vec<String>)> {
        self.calls.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl ToolRunner for ScriptedRunner {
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
                    stderr: format!("unexpected ede subcommand: {sub}"),
                }),
            };
        }
        if bin == "aep-caw" {
            return match sub {
                "session" => {
                    if self.fail_caw_create {
                        Ok(ToolOutput {
                            exit_code: 1,
                            stdout: String::new(),
                            stderr: "caw dock refused root:ping".to_string(),
                        })
                    } else {
                        Ok(ToolOutput {
                            exit_code: 0,
                            stdout: "session_id: caw-sess-0001\n".to_string(),
                            stderr: String::new(),
                        })
                    }
                }
                "exec" => {
                    if self.fail_verify_exec {
                        Ok(ToolOutput {
                            exit_code: 101,
                            stdout: String::new(),
                            stderr: "test failed inside sandbox".to_string(),
                        })
                    } else {
                        Ok(ToolOutput {
                            exit_code: 0,
                            stdout: "ran inside caw\n".to_string(),
                            stderr: String::new(),
                        })
                    }
                }
                "doctor" => Ok(ToolOutput {
                    exit_code: 0,
                    stdout: "doctor ok\n".to_string(),
                    stderr: String::new(),
                }),
                _ => Ok(ToolOutput {
                    exit_code: 1,
                    stdout: String::new(),
                    stderr: format!("unexpected caw subcommand: {sub}"),
                }),
            };
        }
        Ok(ToolOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("unknown binary {bin}"),
        })
    }
}

#[test]
fn init_and_static_check_pass_for_both_templates() -> Result<()> {
    let runner = ScriptedRunner::default();
    let d1 = TempDir::new("default")?;
    let files1 = init_topology(d1.path(), InitTemplate::Default)?;
    assert_eq!(files1.len(), 4);
    let rep1 = check_topology(d1.path(), false, &runner, "aep-caw")?;
    assert!(rep1.passed, "{:?}", rep1.findings);
    assert_eq!(rep1.workspaces, 1);

    // Refuses overwrite of an existing topology.
    assert!(init_topology(d1.path(), InitTemplate::Default).is_err());

    let d2 = TempDir::new("multi")?;
    let files2 = init_topology(d2.path(), InitTemplate::MultiWorkspace)?;
    assert_eq!(files2.len(), 10);
    let rep2 = check_topology(d2.path(), false, &runner, "aep-caw")?;
    assert!(rep2.passed, "{:?}", rep2.findings);
    assert_eq!(rep2.workspaces, 3);
    Ok(())
}

#[test]
fn unknown_key_and_duplicate_repo_are_denied() -> Result<()> {
    let runner = ScriptedRunner::default();
    let d = TempDir::new("bad")?;
    init_topology(d.path(), InitTemplate::MultiWorkspace)?;

    // Duplicate repository ownership between app and shared-libs must fail check.
    let shared_ws = d.path().join("workspaces/shared-libs/workspace.gap");
    let raw = fs::read_to_string(&shared_ws).map_err(|source| WorkspaceError::Io {
        path: shared_ws.display().to_string(),
        source,
    })?;
    fs::write(
        &shared_ws,
        raw.replace("owner/shared-libs", "owner/product-app"),
    )
    .map_err(|source| WorkspaceError::Io {
        path: shared_ws.display().to_string(),
        source,
    })?;
    let rep = check_topology(d.path(), false, &runner, "aep-caw")?;
    assert!(!rep.passed);
    assert!(rep
        .findings
        .iter()
        .any(|f| f.contains("claimed by both workspace")));

    // Unknown field in topology manifest must fail parsing (DENY on miss).
    let topo = d.path().join("aep-workspaces.gap");
    let mut topo_raw = fs::read_to_string(&topo).map_err(|source| WorkspaceError::Io {
        path: topo.display().to_string(),
        source,
    })?;
    topo_raw.push_str("rogue_field: true\n");
    fs::write(&topo, topo_raw).map_err(|source| WorkspaceError::Io {
        path: topo.display().to_string(),
        source,
    })?;
    assert!(load_topology(d.path()).is_err());
    Ok(())
}

#[test]
fn full_harmonized_open_exec_scan_verify_promote_and_stale_guard() -> Result<()> {
    let d = TempDir::new("lifecycle")?;
    init_topology(d.path(), InitTemplate::Default)?;
    let tree = TempDir::new("draft-tree")?;
    fs::write(tree.path().join("lib.rs"), "pub fn ok() -> bool { true }\n").map_err(|source| {
        WorkspaceError::Io {
            path: "lib.rs".to_string(),
            source,
        }
    })?;

    let runner = ScriptedRunner {
        tree_path: tree.path().to_path_buf(),
        ..Default::default()
    };
    let bins = RunnerBins::default();

    // Open in review lane (grants ede.seed, ede.scan, ede.promote).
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
    assert_eq!(rec.state, WorkState::Open);
    assert_eq!(rec.caw_session_id, "caw-sess-0001");

    // Promote before scan is denied.
    assert!(matches!(
        promote_work(d.path(), &rec.work_id, "msg", &runner, &bins),
        Err(WorkspaceError::PolicyDenied(_))
    ));

    // Exec inside paired CAW works.
    let exec_out = exec_work(
        d.path(),
        &rec.work_id,
        None,
        &["cargo".to_string(), "check".to_string()],
        &runner,
        &bins,
    )?;
    assert_eq!(exec_out.exit_code, 0);

    // Scan passes, yet promote still refuses without verify.
    let scanned = scan_work(d.path(), &rec.work_id, &runner, &bins)?;
    assert_eq!(scanned.last_scan_id.as_deref(), Some("1122334455667788"));
    assert!(matches!(
        promote_work(d.path(), &rec.work_id, "msg", &runner, &bins),
        Err(WorkspaceError::VerifyFailed(_))
    ));

    // Verify runs lane verify_commands inside CAW and binds tree_digest.
    let verified = verify_work(d.path(), &rec.work_id, &runner, &bins)?;
    assert_eq!(verified.commands_passed, 1);

    // Mutating the tree after verify invalidates promote (stale digest guard).
    fs::write(
        tree.path().join("lib.rs"),
        "pub fn ok() -> bool { false }\n",
    )
    .map_err(|source| WorkspaceError::Io {
        path: "lib.rs".to_string(),
        source,
    })?;
    assert!(matches!(
        promote_work(d.path(), &rec.work_id, "msg", &runner, &bins),
        Err(WorkspaceError::VerifyFailed(_))
    ));

    // Re-verify on the updated tree then promote succeeds.
    verify_work(d.path(), &rec.work_id, &runner, &bins)?;
    let promoted = promote_work(d.path(), &rec.work_id, "feat: add ok", &runner, &bins)?;
    assert_eq!(promoted.state, WorkState::Promoted);
    assert_eq!(
        promoted.promote_commit.as_deref(),
        Some("deadbeefcafebabe00112233445566778899aabb")
    );

    // Ledger chain verifies cleanly across all events.
    let loaded = load_topology(d.path())?;
    let ledger_dir = Path::new(&loaded.topology.ledger_dir);
    let entries = read_and_verify_ledger(ledger_dir)?;
    assert_eq!(entries.len(), 5);

    // Tampering one byte in the ledger is caught by verify_chain.
    let ledger_path = ledger_dir.join(LEDGER_FILE);
    let raw = fs::read_to_string(&ledger_path).map_err(|source| WorkspaceError::Io {
        path: ledger_path.display().to_string(),
        source,
    })?;
    fs::write(&ledger_path, raw.replace("feat: add ok", "tampered")).map_err(|source| {
        WorkspaceError::Io {
            path: ledger_path.display().to_string(),
            source,
        }
    })?;
    let tampered_raw = fs::read_to_string(&ledger_path).map_err(|source| WorkspaceError::Io {
        path: ledger_path.display().to_string(),
        source,
    })?;
    fs::write(
        &ledger_path,
        tampered_raw.replace("deadbeefcafebabe", "0000000000000000"),
    )
    .map_err(|source| WorkspaceError::Io {
        path: ledger_path.display().to_string(),
        source,
    })?;
    assert!(matches!(
        read_and_verify_ledger(ledger_dir),
        Err(WorkspaceError::LedgerCorrupt(_))
    ));
    Ok(())
}

#[test]
fn caw_failure_rolls_back_ede_draft_and_rejects_git_in_tree() -> Result<()> {
    let d = TempDir::new("rollback")?;
    init_topology(d.path(), InitTemplate::Default)?;
    let tree = TempDir::new("tree-rb")?;
    let runner = ScriptedRunner {
        tree_path: tree.path().to_path_buf(),
        fail_caw_create: true,
        ..Default::default()
    };
    let bins = RunnerBins::default();

    let res = open_work(
        d.path(),
        &OpenRequest {
            workspace_id: "default",
            repository: "owner/example-app",
            branch: "main",
            lane: "dev",
            agent_id: "coding-agent",
            owns_paths: Vec::new(),
        },
        &runner,
        &bins,
    );
    assert!(res.is_err());
    // Must have called `aep-ede expire` to clean up the orphaned draft.
    assert!(runner
        .calls()
        .iter()
        .any(|(b, a)| b == "aep-ede" && a.first().map(String::as_str) == Some("expire")));

    // A draft tree containing `.git` must be refused before CAW mounts it.
    let bad_tree = TempDir::new("tree-git")?;
    fs::create_dir_all(bad_tree.path().join(".git")).map_err(|source| WorkspaceError::Io {
        path: ".git".to_string(),
        source,
    })?;
    let runner2 = ScriptedRunner {
        tree_path: bad_tree.path().to_path_buf(),
        ..Default::default()
    };
    assert!(matches!(
        open_work(
            d.path(),
            &OpenRequest {
                workspace_id: "default",
                repository: "owner/example-app",
                branch: "main",
                lane: "dev",
                agent_id: "coding-agent",
                owns_paths: Vec::new(),
            },
            &runner2,
            &bins,
        ),
        Err(WorkspaceError::PolicyDenied(_))
    ));

    // Cross-workspace repo mutation is refused.
    assert!(matches!(
        open_work(
            d.path(),
            &OpenRequest {
                workspace_id: "default",
                repository: "other/foreign-repo",
                branch: "main",
                lane: "dev",
                agent_id: "coding-agent",
                owns_paths: Vec::new(),
            },
            &runner2,
            &bins,
        ),
        Err(WorkspaceError::PolicyDenied(_))
    ));
    Ok(())
}

#[test]
fn dev_lane_denies_promote_and_close_expires_draft() -> Result<()> {
    let d = TempDir::new("dev-lane")?;
    init_topology(d.path(), InitTemplate::Default)?;
    let tree = TempDir::new("tree-dev")?;
    let runner = ScriptedRunner {
        tree_path: tree.path().to_path_buf(),
        ..Default::default()
    };
    let bins = RunnerBins::default();

    let rec = open_work(
        d.path(),
        &OpenRequest {
            workspace_id: "default",
            repository: "owner/example-app",
            branch: "main",
            lane: "dev",
            agent_id: "coding-agent",
            owns_paths: Vec::new(),
        },
        &runner,
        &bins,
    )?;
    scan_work(d.path(), &rec.work_id, &runner, &bins)?;
    verify_work(d.path(), &rec.work_id, &runner, &bins)?;

    // dev lane does not grant ede.promote.
    assert!(matches!(
        promote_work(d.path(), &rec.work_id, "blocked", &runner, &bins),
        Err(WorkspaceError::PolicyDenied(_))
    ));

    // Closing expires the draft cleanly.
    let closed = close_work(d.path(), &rec.work_id, &runner, &bins)?;
    assert_eq!(closed.state, WorkState::Closed);
    Ok(())
}

#[test]
fn aep_sec_050_over_quota_draft_rejected() -> Result<()> {
    let fault = std::env::var("AEP_SEC050_FAULT").as_deref() == Ok("1");
    let d = TempDir::new("quota")?;
    init_topology(d.path(), InitTemplate::Default)?;
    let ws_path = d.path().join("workspaces/default/workspace.gap");
    let raw = fs::read_to_string(&ws_path).map_err(|source| WorkspaceError::Io {
        path: ws_path.display().to_string(),
        source,
    })?;
    fs::write(
        &ws_path,
        raw.replace("draft_quota_bytes: 8589934592", "draft_quota_bytes: 64"),
    )
    .map_err(|source| WorkspaceError::Io {
        path: ws_path.display().to_string(),
        source,
    })?;

    let tree = TempDir::new("quota-tree")?;
    fs::write(tree.path().join("big.bin"), vec![b'x'; 256]).map_err(|source| {
        WorkspaceError::Io {
            path: "big.bin".to_string(),
            source,
        }
    })?;
    let runner = ScriptedRunner {
        tree_path: tree.path().to_path_buf(),
        ..Default::default()
    };
    let bins = RunnerBins::default();
    let req = OpenRequest {
        workspace_id: "default",
        repository: "owner/example-app",
        branch: "main",
        lane: "dev",
        agent_id: "coding-agent",
        owns_paths: Vec::new(),
    };

    let over = open_work(d.path(), &req, &runner, &bins);
    assert_eq!(matches!(over, Err(WorkspaceError::PolicyDenied(_))), !fault);
    assert!(runner
        .calls()
        .iter()
        .any(|(b, a)| b == "aep-ede" && a.first().map(String::as_str) == Some("expire")));

    // Shrink below quota so open succeeds, then grow past quota before verify.
    fs::write(tree.path().join("big.bin"), b"tiny").map_err(|source| WorkspaceError::Io {
        path: "big.bin".to_string(),
        source,
    })?;
    let rec = open_work(d.path(), &req, &runner, &bins)?;
    fs::write(tree.path().join("big.bin"), vec![b'y'; 200]).map_err(|source| {
        WorkspaceError::Io {
            path: "big.bin".to_string(),
            source,
        }
    })?;
    assert!(matches!(
        verify_work(d.path(), &rec.work_id, &runner, &bins),
        Err(WorkspaceError::PolicyDenied(_))
    ));

    // Missing or invalid declared workspace policy must deny open and static check.
    let pol_path = d.path().join("workspaces/default/policies/workspace.gap");
    fs::remove_file(&pol_path).map_err(|source| WorkspaceError::Io {
        path: pol_path.display().to_string(),
        source,
    })?;
    fs::write(tree.path().join("big.bin"), b"ok").map_err(|source| WorkspaceError::Io {
        path: "big.bin".to_string(),
        source,
    })?;
    assert!(matches!(
        open_work(d.path(), &req, &runner, &bins),
        Err(WorkspaceError::PolicyDenied(_))
    ));
    let rep = check_topology(d.path(), false, &runner, "aep-caw")?;
    assert!(!rep.passed);
    Ok(())
}

#[test]
fn aep_sec_050_large_ledger_tail_index_and_bounded_runner() -> Result<()> {
    let d = TempDir::new("large-ledger")?;
    let ledger_dir = d.path().join("ledger");
    let pad = "p".repeat(1024);
    for i in 0..80usize {
        aep_workspaces::ledger::append_ledger(
            &ledger_dir,
            "exec",
            "w1",
            "default",
            "dev",
            "agent",
            "d1",
            "c1",
            &format!("i={i}-{pad}"),
        )?;
    }
    let ledger_path = ledger_dir.join(LEDGER_FILE);
    assert!(fs::metadata(&ledger_path)
        .map(|m| m.len() >= 64 * 1024)
        .unwrap_or(false));
    // Subsequent append hits the verified O(1) tail-index path and preserves chain validity.
    let e80 = aep_workspaces::ledger::append_ledger(
        &ledger_dir,
        "exec",
        "w1",
        "default",
        "dev",
        "agent",
        "d1",
        "c1",
        "after-threshold",
    )?;
    assert_eq!(e80.seq, 80);
    assert_eq!(read_and_verify_ledger(&ledger_dir)?.len(), 81);

    // Same-length tamper invalidates the stat-fingerprint tail index on the next append.
    std::thread::sleep(std::time::Duration::from_millis(15));
    let mut raw = fs::read_to_string(&ledger_path).map_err(|source| WorkspaceError::Io {
        path: ledger_path.display().to_string(),
        source,
    })?;
    raw = raw.replacen("i=0-p", "i=0-X", 1);
    fs::write(&ledger_path, raw).map_err(|source| WorkspaceError::Io {
        path: ledger_path.display().to_string(),
        source,
    })?;
    assert!(matches!(
        aep_workspaces::ledger::append_ledger(
            &ledger_dir,
            "exec",
            "w1",
            "default",
            "dev",
            "agent",
            "d1",
            "c1",
            "post-tamper",
        ),
        Err(WorkspaceError::LedgerCorrupt(_))
    ));

    // Bounded runner strips caller environment variables and enforces hard timeouts.
    #[cfg(unix)]
    {
        let out = aep_workspaces::check::run_command_bounded(
            "/usr/bin/env",
            &[],
            None,
            std::time::Duration::from_secs(5),
        )?;
        assert_eq!(out.exit_code, 0);
        assert!(out.stdout.contains("PATH=/usr/local/bin:/usr/bin:/bin"));
        assert!(!out.stdout.contains("CARGO_PKG_NAME="));
        let timed = aep_workspaces::check::run_command_bounded(
            "/bin/sleep",
            &["5".to_string()],
            None,
            std::time::Duration::from_millis(120),
        );
        assert!(matches!(
            timed,
            Err(WorkspaceError::ToolFailed { code: 124, .. })
        ));
    }
    Ok(())
}
