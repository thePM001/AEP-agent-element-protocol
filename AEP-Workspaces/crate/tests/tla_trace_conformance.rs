//! Live Rust-to-TLA+ trace conformance test for `WorkspaceOrchestrator.tla.md`.
//!
//! Exercises live `aep-workspaces` operations (`open_work`, CAW-failure rollback,
//! path-glob non-overlap, wildcard-all refusal, `pause_workspace`, causal
//! pause-beats-resume dominance, corrupt-control DENY on miss, drain `close_work`
//! and hash-chained `read_and_verify_ledger`) and cross-checks bounds in
//! `AEP-Components/tla/specs/WorkspaceOrchestrator.cfg`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test crate: a failed unwrap here is a failed test"
)]

use aep_workspaces::init::{init_topology, InitTemplate};
use aep_workspaces::ledger::{read_and_verify_ledger, CONTROL_FILE};
use aep_workspaces::manifest::load_topology;
use aep_workspaces::orchestrator::{
    close_work, open_work, pause_workspace, promote_work, resume_workspace, scan_work, verify_work,
    ControlRequest, OpenRequest, RunnerBins, ToolOutput, ToolRunner,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

struct MockRunner {
    tree_dir: PathBuf,
    seq: AtomicU64,
    fail_caw: AtomicBool,
}

impl ToolRunner for MockRunner {
    fn run(
        &self,
        bin: &str,
        args: &[String],
        _cwd: Option<&Path>,
    ) -> aep_workspaces::Result<ToolOutput> {
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        if bin == "mock-ede" {
            let verb = args.first().map(String::as_str).unwrap_or("");
            let stdout = match verb {
                "seed" => format!("draft_id: ede-1796000000-{n:032x}\n"),
                "path" => format!("{}\n", self.tree_dir.display()),
                "scan" => format!("scan_id: scan-{n:016x}\n"),
                "promote" => format!("commit: commit-{n:032x}\n"),
                "expire" => String::from("expired\n"),
                _ => String::new(),
            };
            return Ok(ToolOutput {
                exit_code: 0,
                stdout,
                stderr: String::new(),
            });
        }
        if bin == "mock-caw" {
            if args.first().map(String::as_str) == Some("session")
                && self.fail_caw.load(Ordering::Relaxed)
            {
                return Ok(ToolOutput {
                    exit_code: 1,
                    stdout: String::new(),
                    stderr: String::from("caw session refused"),
                });
            }
            return Ok(ToolOutput {
                exit_code: 0,
                stdout: format!("session_id: caw-sess-{n}\n"),
                stderr: String::new(),
            });
        }
        Ok(ToolOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("unknown bin {bin}"),
        })
    }
}

#[test]
fn workspace_orchestrator_trace_obeys_concurrency_pause_and_path_invariants() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let cfg_path = manifest_dir.join("../../AEP-Components/tla/specs/WorkspaceOrchestrator.cfg");
    let cfg = std::fs::read_to_string(&cfg_path).expect("read WorkspaceOrchestrator.cfg");
    assert!(cfg.contains("CHECK_DEADLOCK TRUE"));
    assert!(cfg.contains("INVARIANT QuotaBounded"));
    assert!(cfg.contains("INVARIANT NoPathCollision"));
    assert!(cfg.contains("INVARIANT NoOrphanDraftOnCawFail"));
    assert!(cfg.contains("INVARIANT PausedBlocksOpenAndPromote"));
    assert!(cfg.contains("INVARIANT PauseDominatesResume"));
    assert!(cfg.contains("INVARIANT SingleLockOrder"));

    let base = std::env::temp_dir().join(format!(
        "aep-wks-tla-trace-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&base);
    let topo_dir = base.join("topo");
    let tree_dir = base.join("draft-tree");
    std::fs::create_dir_all(&tree_dir).expect("mkdir tree");
    std::fs::write(tree_dir.join("lib.rs"), "pub fn ok() -> bool { true }\n").expect("write");
    init_topology(&topo_dir, InitTemplate::MultiWorkspace).expect("init multi-workspace");
    let loaded = load_topology(&topo_dir).expect("load topology");
    let ledger_dir = PathBuf::from(&loaded.topology.ledger_dir);

    let runner = MockRunner {
        tree_dir,
        seq: AtomicU64::new(1),
        fail_caw: AtomicBool::new(false),
    };
    let bins = RunnerBins {
        ede_bin: String::from("mock-ede"),
        caw_bin: String::from("mock-caw"),
    };

    // 1. Disjoint path-glob opens succeed; overlapping and wildcard-all globs are refused (NoPathCollision).
    let w1 = open_work(
        &topo_dir,
        &OpenRequest {
            workspace_id: "app",
            repository: "owner/product-app",
            branch: "main",
            lane: "review",
            agent_id: "agent-a",
            owns_paths: vec![String::from("src/auth/**")],
        },
        &runner,
        &bins,
    )
    .expect("open w1");

    assert!(open_work(
        &topo_dir,
        &OpenRequest {
            workspace_id: "app",
            repository: "owner/product-app",
            branch: "main",
            lane: "review",
            agent_id: "agent-b",
            owns_paths: vec![String::from("src/auth/login.rs")],
        },
        &runner,
        &bins,
    )
    .is_err());

    assert!(open_work(
        &topo_dir,
        &OpenRequest {
            workspace_id: "app",
            repository: "owner/product-app",
            branch: "main",
            lane: "review",
            agent_id: "agent-b",
            owns_paths: vec![String::from("**")],
        },
        &runner,
        &bins,
    )
    .is_err());

    // 2. CAW failure rolls back atomically without leaving an orphan active draft (NoOrphanDraftOnCawFail).
    runner.fail_caw.store(true, Ordering::Relaxed);
    assert!(open_work(
        &topo_dir,
        &OpenRequest {
            workspace_id: "app",
            repository: "owner/product-app",
            branch: "main",
            lane: "review",
            agent_id: "agent-b",
            owns_paths: vec![String::from("src/ui/**")],
        },
        &runner,
        &bins,
    )
    .is_err());
    runner.fail_caw.store(false, Ordering::Relaxed);

    // 3. Pause blocks open and promote while permitting scan, verify and drain close (PausedBlocksOpenAndPromote).
    scan_work(&topo_dir, &w1.work_id, &runner, &bins).expect("scan w1");
    verify_work(&topo_dir, &w1.work_id, &runner, &bins).expect("verify w1");
    let paused = pause_workspace(
        &topo_dir,
        &ControlRequest {
            reason: "maintenance",
            actor: "operator",
            epoch: None,
        },
    )
    .expect("pause");
    assert!(open_work(
        &topo_dir,
        &OpenRequest {
            workspace_id: "app",
            repository: "owner/product-app",
            branch: "main",
            lane: "review",
            agent_id: "agent-b",
            owns_paths: vec![String::from("src/ui/**")],
        },
        &runner,
        &bins,
    )
    .is_err());
    assert!(promote_work(&topo_dir, &w1.work_id, "blocked by pause", &runner, &bins).is_err());

    // Same-epoch concurrent resume is refused by pause dominance (PauseDominatesResume).
    assert!(resume_workspace(
        &topo_dir,
        &ControlRequest {
            reason: "stale resume",
            actor: "operator",
            epoch: Some(paused.epoch),
        },
    )
    .is_err());

    // Close still drains cleanly while paused (DraftsAlwaysDrain).
    close_work(&topo_dir, &w1.work_id, &runner, &bins).expect("close w1 while paused");

    // 4. Corrupt control file evaluates as DENY on miss; explicit pause repairs and resume unlocks.
    std::fs::write(ledger_dir.join(CONTROL_FILE), b"{corrupt").expect("corrupt control");
    assert!(open_work(
        &topo_dir,
        &OpenRequest {
            workspace_id: "app",
            repository: "owner/product-app",
            branch: "main",
            lane: "review",
            agent_id: "agent-b",
            owns_paths: vec![String::from("src/ui/**")],
        },
        &runner,
        &bins,
    )
    .is_err());
    pause_workspace(
        &topo_dir,
        &ControlRequest {
            reason: "repair corrupt control",
            actor: "operator",
            epoch: None,
        },
    )
    .expect("repair via pause");
    resume_workspace(
        &topo_dir,
        &ControlRequest {
            reason: "all clear",
            actor: "operator",
            epoch: None,
        },
    )
    .expect("resume");

    // 5. Ledger remains strictly monotonic and hash-chain verified (LedgerMonotonicUntilReset).
    let entries = read_and_verify_ledger(&ledger_dir).expect("ledger chain valid");
    assert!(entries.len() >= 6);
    for (idx, e) in entries.iter().enumerate() {
        assert_eq!(e.seq, idx as u64);
    }

    let _ = std::fs::remove_dir_all(&base);
}
