use aep_workspaces::ident::{new_work_id, unix_now};
use aep_workspaces::init::{init_topology, InitTemplate};
use aep_workspaces::ledger::{
    list_reservations, read_and_verify_ledger, WorkState, RESERVATIONS_FILE,
};
use aep_workspaces::manifest::load_topology;
use aep_workspaces::orchestrator::{
    close_work, open_work, promote_work, scan_work, verify_work, OpenRequest, RunnerBins,
    ToolOutput, ToolRunner,
};
use aep_workspaces::{Result, WorkspaceError};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<Self> {
        let mut p = std::env::temp_dir();
        let rand_id = new_work_id(unix_now());
        p.push(format!("aep-wks-res-{label}-{rand_id}"));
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
struct StubRunner {
    tree_path: PathBuf,
    fail_caw_create: bool,
}

impl ToolRunner for StubRunner {
    fn run(&self, bin: &str, args: &[String], _cwd: Option<&Path>) -> Result<ToolOutput> {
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
                "session" => {
                    if self.fail_caw_create {
                        Ok(ToolOutput {
                            exit_code: 1,
                            stdout: String::new(),
                            stderr: "caw session refused".to_string(),
                        })
                    } else {
                        Ok(ToolOutput {
                            exit_code: 0,
                            stdout: "session_id: caw-sess-res-1\n".to_string(),
                            stderr: String::new(),
                        })
                    }
                }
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
fn owns_paths_blocks_overlaps_prefix_traversal_and_wildcard_all_while_allowing_disjoint(
) -> Result<()> {
    let d = TempDir::new("overlap")?;
    init_topology(d.path(), InitTemplate::Default)?;
    let tree = TempDir::new("tree-overlap")?;
    fs::write(tree.path().join("lib.rs"), "pub fn ok() -> bool { true }\n")
        .map_err(|e| io_err(tree.path(), e))?;
    let runner = StubRunner {
        tree_path: tree.path().to_path_buf(),
        ..Default::default()
    };
    let bins = RunnerBins::default();

    // Draft 1 reserves src/auth/** (with redundant ./ and // normalized cleanly).
    let rec1 = open_work(
        d.path(),
        &OpenRequest {
            workspace_id: "default",
            repository: "owner/example-app",
            branch: "main",
            lane: "review",
            agent_id: "agent-a",
            owns_paths: vec!["./src//auth/**".to_string()],
        },
        &runner,
        &bins,
    )?;
    assert_eq!(rec1.owns_paths, vec!["src/auth/**".to_string()]);

    let loaded = load_topology(d.path())?;
    let ledger_dir = Path::new(&loaded.topology.ledger_dir);
    assert!(ledger_dir.join(RESERVATIONS_FILE).is_file());
    let active = list_reservations(ledger_dir)?;
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].work_id, rec1.work_id);

    // Overlapping globs, directory-prefix overlaps, traversal and wildcard-all must all be denied.
    for denied_glob in [
        "src/auth/login.rs",
        "src/auth",
        "src",
        "src/auth/*.rs",
        "src/auth/v2/token.rs",
        "src/**/login.rs",
        "**",
        "*",
        ".",
        "/*",
        "**/*",
        "*/**",
        "../secret.rs",
        "src/../etc/passwd",
    ] {
        let res = open_work(
            d.path(),
            &OpenRequest {
                workspace_id: "default",
                repository: "owner/example-app",
                branch: "main",
                lane: "review",
                agent_id: "agent-b",
                owns_paths: vec![denied_glob.to_string()],
            },
            &runner,
            &bins,
        );
        assert!(
            matches!(res, Err(WorkspaceError::PolicyDenied(_))),
            "expected PolicyDenied for '{denied_glob}', got {res:?}"
        );
    }

    // Disjoint reservation on same repo and branch succeeds concurrently.
    let rec2 = open_work(
        d.path(),
        &OpenRequest {
            workspace_id: "default",
            repository: "owner/example-app",
            branch: "main",
            lane: "review",
            agent_id: "agent-b",
            owns_paths: vec!["src/ui/**".to_string()],
        },
        &runner,
        &bins,
    )?;
    assert_eq!(rec2.owns_paths, vec!["src/ui/**".to_string()]);

    // Same glob on a different branch succeeds concurrently.
    let rec3 = open_work(
        d.path(),
        &OpenRequest {
            workspace_id: "default",
            repository: "owner/example-app",
            branch: "release/2.9",
            lane: "review",
            agent_id: "agent-c",
            owns_paths: vec!["src/auth/login.rs".to_string()],
        },
        &runner,
        &bins,
    )?;
    assert_eq!(rec3.owns_paths, vec!["src/auth/login.rs".to_string()]);

    let active = list_reservations(ledger_dir)?;
    assert_eq!(active.len(), 3);
    assert_eq!(read_and_verify_ledger(ledger_dir)?.len(), 3);
    Ok(())
}

#[test]
fn reservations_release_automatically_on_close_promote_and_rollback() -> Result<()> {
    let d = TempDir::new("release")?;
    init_topology(d.path(), InitTemplate::Default)?;
    let tree = TempDir::new("tree-rel")?;
    fs::write(tree.path().join("lib.rs"), "pub fn ok() -> bool { true }\n")
        .map_err(|e| io_err(tree.path(), e))?;
    let runner = StubRunner {
        tree_path: tree.path().to_path_buf(),
        ..Default::default()
    };
    let bins = RunnerBins::default();
    let loaded = load_topology(d.path())?;
    let ledger_dir = Path::new(&loaded.topology.ledger_dir);

    // 1. Release on close_work.
    let r1 = open_work(
        d.path(),
        &OpenRequest {
            workspace_id: "default",
            repository: "owner/example-app",
            branch: "main",
            lane: "review",
            agent_id: "agent-1",
            owns_paths: vec!["src/auth/**".to_string()],
        },
        &runner,
        &bins,
    )?;
    assert_eq!(list_reservations(ledger_dir)?.len(), 1);
    let closed = close_work(d.path(), &r1.work_id, &runner, &bins)?;
    assert_eq!(closed.state, WorkState::Closed);
    assert!(list_reservations(ledger_dir)?.is_empty());

    // Freed immediately for a new draft on the same path.
    let r2 = open_work(
        d.path(),
        &OpenRequest {
            workspace_id: "default",
            repository: "owner/example-app",
            branch: "main",
            lane: "review",
            agent_id: "agent-2",
            owns_paths: vec!["src/auth/login.rs".to_string()],
        },
        &runner,
        &bins,
    )?;
    assert_eq!(list_reservations(ledger_dir)?.len(), 1);

    // 2. Release on promote_work.
    scan_work(d.path(), &r2.work_id, &runner, &bins)?;
    verify_work(d.path(), &r2.work_id, &runner, &bins)?;
    let promoted = promote_work(d.path(), &r2.work_id, "feat: auth login", &runner, &bins)?;
    assert_eq!(promoted.state, WorkState::Promoted);
    assert!(list_reservations(ledger_dir)?.is_empty());

    // 3. Release on CAW-failure rollback.
    let failing_runner = StubRunner {
        tree_path: tree.path().to_path_buf(),
        fail_caw_create: true,
    };
    let failed = open_work(
        d.path(),
        &OpenRequest {
            workspace_id: "default",
            repository: "owner/example-app",
            branch: "main",
            lane: "review",
            agent_id: "agent-3",
            owns_paths: vec!["src/billing/**".to_string()],
        },
        &failing_runner,
        &bins,
    );
    assert!(failed.is_err());
    assert!(list_reservations(ledger_dir)?.is_empty());

    // A subsequent healthy open on src/billing/invoice.rs succeeds cleanly.
    let r3 = open_work(
        d.path(),
        &OpenRequest {
            workspace_id: "default",
            repository: "owner/example-app",
            branch: "main",
            lane: "review",
            agent_id: "agent-4",
            owns_paths: vec!["src/billing/invoice.rs".to_string()],
        },
        &runner,
        &bins,
    )?;
    assert_eq!(r3.owns_paths, vec!["src/billing/invoice.rs".to_string()]);
    assert_eq!(list_reservations(ledger_dir)?.len(), 1);
    assert_eq!(read_and_verify_ledger(ledger_dir)?.len(), 8);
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
fn multiprocess_cli_owns_paths_race_allows_one_overlapping_winner_and_disjoint_peers() -> Result<()>
{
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
    sleep 0.03
    NS="$(date +%s%N | tail -c 12)"
    HEX="$(printf '%016x%016x' "$$" "$((10#${{NS}}))")"
    echo "draft_id: ede-1795957000-${{HEX:0:32}}"
    ;;
  path)
    echo "{tree}"
    ;;
  expire)
    echo "ok"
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
    sleep 0.02
    echo "session_id: caw-sess-$$-$(date +%s%N | tail -c 6)"
    ;;
  *)
    exit 1
    ;;
esac
"#;
    write_exec_script(&ede_bin, &ede_script)?;
    write_exec_script(&caw_bin, caw_script)?;

    // Launch 6 pairwise-overlapping contenders on src/auth/login.rs plus 2 disjoint opens on src/ui and docs/guide.
    let overlapping_globs = [
        "src/auth/**",
        "src/auth/login.rs",
        "src/auth/*.rs",
        "src/auth/",
        "src/auth",
        "./src//auth/login.rs",
    ];
    let disjoint_globs = ["src/ui/**", "docs/guide/**"];

    let mut overlap_children: Vec<Child> = Vec::with_capacity(overlapping_globs.len());
    for (idx, glob) in overlapping_globs.iter().enumerate() {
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
            .arg(format!("auth-racer-{idx}"))
            .arg("--owns-paths")
            .arg(glob)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| io_err(bin, e))?;
        overlap_children.push(child);
    }

    let mut disjoint_children: Vec<Child> = Vec::with_capacity(disjoint_globs.len());
    for (idx, glob) in disjoint_globs.iter().enumerate() {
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
            .arg(format!("disjoint-{idx}"))
            .arg("--owns-paths")
            .arg(glob)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| io_err(bin, e))?;
        disjoint_children.push(child);
    }

    let mut overlap_wins = 0usize;
    let mut overlap_denials = 0usize;
    for child in overlap_children {
        let out = child.wait_with_output().map_err(|e| io_err(bin, e))?;
        if out.status.success() {
            overlap_wins += 1;
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(stdout.contains("owns_paths:"));
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("overlaps active reservation"),
                "expected overlap denial, got: {stderr}"
            );
            overlap_denials += 1;
        }
    }
    assert_eq!(overlap_wins, 1);
    assert_eq!(overlap_denials, overlapping_globs.len() - 1);

    for child in disjoint_children {
        let out = child.wait_with_output().map_err(|e| io_err(bin, e))?;
        assert!(
            out.status.success(),
            "disjoint open failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let loaded = load_topology(&topo_dir)?;
    let ledger_dir = Path::new(&loaded.topology.ledger_dir);
    assert_eq!(list_reservations(ledger_dir)?.len(), 3);
    assert_eq!(read_and_verify_ledger(ledger_dir)?.len(), 3);

    let list_out = Command::new(bin)
        .arg("--root")
        .arg(&topo_dir)
        .arg("list")
        .output()
        .map_err(|e| io_err(bin, e))?;
    assert!(list_out.status.success());
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_stdout.contains("owns_paths=src/ui/**"));
    assert!(list_stdout.contains("owns_paths=docs/guide/**"));

    let check_out = Command::new(bin)
        .arg("--root")
        .arg(&topo_dir)
        .arg("ledger-check")
        .output()
        .map_err(|e| io_err(bin, e))?;
    assert!(check_out.status.success());
    Ok(())
}
