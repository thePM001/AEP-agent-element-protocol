//! Harmonized EDE + CAW session lifecycle orchestrator.

use crate::check::{enforce_draft_quota, enforce_workspace_policies, run_command_bounded};
pub use crate::control::{
    pause_workspace, resume_workspace, workspace_status, ControlRequest, WorkspaceStatus,
};
use crate::ident::{
    is_valid_agent_id, is_valid_branch, is_valid_lane, is_valid_repo, is_valid_workspace_id,
    new_work_id, unix_now,
};
use crate::ledger::{
    append_ledger_locked, compute_tree_digest, globs_overlap, list_records_locked, load_record,
    load_record_locked, lock_workspace, normalize_owns_paths, read_control_state_locked,
    save_record_locked, sync_reservations_index_locked, WorkRecord, WorkState,
};
pub use crate::machine::{check_machine_requirements, MachineProbe, SystemMachineProbe};
use crate::manifest::{load_topology, LaneConfig, LoadedTopology, WorkspaceManifest};
use crate::{Result, WorkspaceError};
use std::path::Path;
use std::time::Duration;

const DEFAULT_TOOL_TIMEOUT: Duration = Duration::from_secs(600);

/// Result of running one external AEP binary (`aep-ede` or `aep-caw`).
#[derive(Clone, Debug)]
pub struct ToolOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl ToolOutput {
    /// Short single-line diagnostic summary from stderr or stdout.
    pub fn combined_summary(&self) -> String {
        let s = if !self.stderr.trim().is_empty() {
            self.stderr.trim()
        } else {
            self.stdout.trim()
        };
        s.lines().take(3).collect::<Vec<_>>().join(" | ")
    }
}

/// Binary invocation abstraction (real host tools in production, deterministic runner in tests).
pub trait ToolRunner {
    fn run(&self, bin: &str, args: &[String], cwd: Option<&Path>) -> Result<ToolOutput>;
}

/// Real process runner invoking installed `aep-ede` and `aep-caw` binaries.
#[derive(Clone, Debug, Default)]
pub struct SystemRunner;

impl ToolRunner for SystemRunner {
    fn run(&self, bin: &str, args: &[String], cwd: Option<&Path>) -> Result<ToolOutput> {
        run_command_bounded(bin, args, cwd, DEFAULT_TOOL_TIMEOUT)
    }
}

/// Configured binary names or paths for `aep-ede` and `aep-caw`.
#[derive(Clone, Debug)]
pub struct RunnerBins {
    pub ede_bin: String,
    pub caw_bin: String,
}

impl Default for RunnerBins {
    fn default() -> Self {
        Self {
            ede_bin: "aep-ede".to_string(),
            caw_bin: "aep-caw".to_string(),
        }
    }
}

/// Parameters for opening a new paired EDE draft + CAW sandbox session.
#[derive(Clone, Debug)]
pub struct OpenRequest<'a> {
    pub workspace_id: &'a str,
    pub repository: &'a str,
    pub branch: &'a str,
    pub lane: &'a str,
    pub agent_id: &'a str,
    /// Optional repeatable declarative path-glob reservations scoped to `repository` and `branch`.
    pub owns_paths: Vec<String>,
}

/// Outcome of `aep-workspace verify <work_id>`.
#[derive(Clone, Debug)]
pub struct VerifyOutcome {
    pub work_id: String,
    pub tree_digest: String,
    pub commands_passed: usize,
}

fn resolve_ws_and_lane<'a>(
    loaded: &'a LoadedTopology,
    ws_id: &str,
    lane_name: &str,
) -> Result<(&'a WorkspaceManifest, &'a LaneConfig)> {
    let (_, ws) = loaded
        .workspaces
        .get(ws_id)
        .ok_or_else(|| WorkspaceError::NotFound {
            kind: "workspace",
            value: ws_id.to_string(),
        })?;
    let lane = ws
        .lanes
        .get(lane_name)
        .ok_or_else(|| WorkspaceError::NotFound {
            kind: "lane",
            value: format!("{ws_id}:{lane_name}"),
        })?;
    Ok((ws, lane))
}

fn require_verb(ws_id: &str, lane_name: &str, lane: &LaneConfig, verb: &str) -> Result<()> {
    if lane.allowed_ede_verbs.iter().any(|v| v == verb) {
        return Ok(());
    }
    Err(WorkspaceError::PolicyDenied(format!(
        "workspace {ws_id} lane {lane_name} does not grant {verb}"
    )))
}

fn extract_field_or_last_line(stdout: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}:");
    for line in stdout.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix(&prefix) {
            let v = rest.trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    stdout
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(ToString::to_string)
}

/// Split a declared verification command string into argv tokens (supports single/double quotes, zero shell expansion).
pub fn split_command_argv(cmd: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = cmd.chars().peekable();
    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            } else if c == '\\' {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            } else {
                cur.push(c);
            }
            continue;
        }
        match c {
            '\'' => in_single = true,
            '"' => in_double = true,
            ch if ch.is_ascii_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            ch => cur.push(ch),
        }
    }
    if in_single || in_double {
        return Err(WorkspaceError::PolicyDenied(format!(
            "unterminated quote in verify command: {cmd}"
        )));
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    if out.is_empty() {
        return Err(WorkspaceError::PolicyDenied(
            "verify command must not be empty".to_string(),
        ));
    }
    Ok(out)
}

/// Atomically open an EDE draft outside the sandbox and pair it with a CAW gVisor session mounting only the draft tree.
pub fn open_work(
    root: &Path,
    req: &OpenRequest<'_>,
    runner: &dyn ToolRunner,
    bins: &RunnerBins,
) -> Result<WorkRecord> {
    open_work_with_probe(root, req, runner, bins, &SystemMachineProbe)
}

/// Same as [`open_work`] with an injectable [`MachineProbe`] for deterministic testing.
pub fn open_work_with_probe(
    root: &Path,
    req: &OpenRequest<'_>,
    runner: &dyn ToolRunner,
    bins: &RunnerBins,
    probe: &dyn MachineProbe,
) -> Result<WorkRecord> {
    if !is_valid_workspace_id(req.workspace_id) {
        return Err(WorkspaceError::InvalidIdent {
            kind: "workspace_id",
            value: req.workspace_id.to_string(),
        });
    }
    if !is_valid_lane(req.lane) {
        return Err(WorkspaceError::InvalidIdent {
            kind: "lane",
            value: req.lane.to_string(),
        });
    }
    if !is_valid_repo(req.repository) {
        return Err(WorkspaceError::InvalidIdent {
            kind: "repository",
            value: req.repository.to_string(),
        });
    }
    if !is_valid_branch(req.branch) {
        return Err(WorkspaceError::InvalidIdent {
            kind: "branch",
            value: req.branch.to_string(),
        });
    }
    if !is_valid_agent_id(req.agent_id) {
        return Err(WorkspaceError::InvalidIdent {
            kind: "agent_id",
            value: req.agent_id.to_string(),
        });
    }

    let owns_paths = normalize_owns_paths(&req.owns_paths)?;

    let loaded = load_topology(root)?;
    let (ws, lane) = resolve_ws_and_lane(&loaded, req.workspace_id, req.lane)?;
    require_verb(req.workspace_id, req.lane, lane, "ede.seed")?;
    enforce_workspace_policies(&loaded.root, req.workspace_id, &ws.policies)?;

    let repo_allowed = ws
        .repositories
        .iter()
        .any(|r| r.eq_ignore_ascii_case(req.repository));
    if !repo_allowed {
        return Err(WorkspaceError::PolicyDenied(format!(
            "repository {} does not belong to workspace {}",
            req.repository, req.workspace_id
        )));
    }

    let ledger_dir = Path::new(&loaded.topology.ledger_dir);
    if let Some(reqs) = &ws.machine_requirements {
        check_machine_requirements(req.workspace_id, reqs, ledger_dir, probe)?;
    }
    let lock = lock_workspace(ledger_dir)?;
    read_control_state_locked(&lock).ensure_writable("open")?;
    let existing = list_records_locked(&lock)?;
    let active_count = existing
        .iter()
        .filter(|r| r.workspace_id == req.workspace_id && r.state.is_active())
        .count();
    if active_count >= ws.quotas.max_active_drafts {
        return Err(WorkspaceError::PolicyDenied(format!(
            "workspace {} reached max_active_drafts quota ({})",
            req.workspace_id, ws.quotas.max_active_drafts
        )));
    }

    if !owns_paths.is_empty() {
        for held in existing.iter().filter(|r| {
            r.state.is_active()
                && r.repository.eq_ignore_ascii_case(req.repository)
                && r.branch == req.branch
                && !r.owns_paths.is_empty()
        }) {
            for req_glob in &owns_paths {
                for held_glob in &held.owns_paths {
                    if globs_overlap(req_glob, held_glob) {
                        return Err(WorkspaceError::PolicyDenied(format!(
                            "path glob '{}' overlaps active reservation '{}' held by work session {} on {}@{}",
                            req_glob, held_glob, held.work_id, held.repository, held.branch
                        )));
                    }
                }
            }
        }
    }

    // Step 1: seed EDE draft outside the sandbox.
    let seed_out = runner.run(
        &bins.ede_bin,
        &[
            "seed".to_string(),
            req.repository.to_string(),
            req.branch.to_string(),
        ],
        None,
    )?;
    if seed_out.exit_code != 0 {
        return Err(WorkspaceError::ToolFailed {
            tool: bins.ede_bin.clone(),
            code: seed_out.exit_code,
            detail: seed_out.combined_summary(),
        });
    }
    let draft_id = extract_field_or_last_line(&seed_out.stdout, "draft_id").ok_or_else(|| {
        WorkspaceError::ToolFailed {
            tool: bins.ede_bin.clone(),
            code: 0,
            detail: "aep-ede seed returned no draft id".to_string(),
        }
    })?;

    // Step 2: obtain the draft working tree path (never mounting .git into CAW).
    let path_out = runner.run(&bins.ede_bin, &["path".to_string(), draft_id.clone()], None)?;
    if path_out.exit_code != 0 {
        let _ = runner.run(
            &bins.ede_bin,
            &["expire".to_string(), draft_id.clone()],
            None,
        );
        return Err(WorkspaceError::ToolFailed {
            tool: bins.ede_bin.clone(),
            code: path_out.exit_code,
            detail: path_out.combined_summary(),
        });
    }
    let tree_path = path_out.stdout.trim().to_string();
    let git_entry = Path::new(&tree_path).join(".git");
    if tree_path.is_empty() || git_entry.exists() || std::fs::symlink_metadata(&git_entry).is_ok() {
        let _ = runner.run(
            &bins.ede_bin,
            &["expire".to_string(), draft_id.clone()],
            None,
        );
        return Err(WorkspaceError::PolicyDenied(format!(
            "refusing to mount draft tree containing .git or empty path: {tree_path}"
        )));
    }
    if let Err(err) = enforce_draft_quota(
        Path::new(&tree_path),
        req.workspace_id,
        ws.quotas.draft_quota_bytes,
    ) {
        let _ = runner.run(
            &bins.ede_bin,
            &["expire".to_string(), draft_id.clone()],
            None,
        );
        return Err(err);
    }

    // Step 3: create paired CAW gVisor session with ONLY manifest-declared vars.
    let mut caw_args = vec![
        "session".to_string(),
        "create".to_string(),
        "--data".to_string(),
        loaded.topology.base_node_data.clone(),
        "--profile".to_string(),
        lane.caw_profile.clone(),
        "--workspace".to_string(),
        tree_path.clone(),
    ];
    for (k, v) in &lane.toolset_vars {
        caw_args.push("--var".to_string());
        caw_args.push(format!("{k}={v}"));
    }

    let now = unix_now();
    let work_id = new_work_id(now);
    let caw_out = runner.run(&bins.caw_bin, &caw_args, None)?;
    if caw_out.exit_code != 0 {
        // Atomic rollback: expire the seeded EDE draft and record rollback in ledger.
        let _ = runner.run(
            &bins.ede_bin,
            &["expire".to_string(), draft_id.clone()],
            None,
        );
        let rollback_rec = WorkRecord {
            work_id: work_id.clone(),
            workspace_id: req.workspace_id.to_string(),
            lane: req.lane.to_string(),
            repository: req.repository.to_string(),
            branch: req.branch.to_string(),
            agent_id: req.agent_id.to_string(),
            ede_draft_id: draft_id.clone(),
            caw_session_id: String::new(),
            tree_path,
            last_scan_id: None,
            last_verify_digest: None,
            verify_commands_passed: 0,
            promote_commit: None,
            created_utc: now,
            updated_utc: now,
            closed_utc: Some(now),
            state: WorkState::RolledBack,
            owns_paths: Vec::new(),
        };
        let _ = save_record_locked(&lock, &rollback_rec);
        let _ = sync_reservations_index_locked(&lock);
        let _ = append_ledger_locked(
            &lock,
            "rolled_back",
            &work_id,
            req.workspace_id,
            req.lane,
            req.agent_id,
            &draft_id,
            "",
            &format!("caw session create failed: {}", caw_out.combined_summary()),
        );
        return Err(WorkspaceError::ToolFailed {
            tool: bins.caw_bin.clone(),
            code: caw_out.exit_code,
            detail: format!(
                "caw session create failed (draft {draft_id} rolled back): {}",
                caw_out.combined_summary()
            ),
        });
    }

    let caw_session_id =
        extract_field_or_last_line(&caw_out.stdout, "session_id").ok_or_else(|| {
            let _ = runner.run(
                &bins.ede_bin,
                &["expire".to_string(), draft_id.clone()],
                None,
            );
            WorkspaceError::ToolFailed {
                tool: bins.caw_bin.clone(),
                code: 0,
                detail: "aep-caw session create returned no session id".to_string(),
            }
        })?;

    let rec = WorkRecord {
        work_id: work_id.clone(),
        workspace_id: req.workspace_id.to_string(),
        lane: req.lane.to_string(),
        repository: req.repository.to_string(),
        branch: req.branch.to_string(),
        agent_id: req.agent_id.to_string(),
        ede_draft_id: draft_id.clone(),
        caw_session_id: caw_session_id.clone(),
        tree_path,
        last_scan_id: None,
        last_verify_digest: None,
        verify_commands_passed: 0,
        promote_commit: None,
        created_utc: now,
        updated_utc: now,
        closed_utc: None,
        state: WorkState::Open,
        owns_paths,
    };
    save_record_locked(&lock, &rec)?;
    sync_reservations_index_locked(&lock)?;
    let open_detail = if rec.owns_paths.is_empty() {
        format!("repo={} branch={}", req.repository, req.branch)
    } else {
        format!(
            "repo={} branch={} owns_paths={}",
            req.repository,
            req.branch,
            rec.owns_paths.join(",")
        )
    };
    append_ledger_locked(
        &lock,
        "open",
        &work_id,
        req.workspace_id,
        req.lane,
        req.agent_id,
        &draft_id,
        &caw_session_id,
        &open_detail,
    )?;
    Ok(rec)
}

fn run_caw_exec(
    base_node_data: &str,
    caw_session_id: &str,
    limit: u64,
    command: &[String],
    runner: &dyn ToolRunner,
    bins: &RunnerBins,
) -> Result<ToolOutput> {
    let mut args = vec![
        "exec".to_string(),
        "--data".to_string(),
        base_node_data.to_string(),
        "--session".to_string(),
        caw_session_id.to_string(),
        "--time-limit".to_string(),
        limit.to_string(),
        "--run".to_string(),
    ];
    args.extend(command.iter().cloned());
    runner.run(&bins.caw_bin, &args, None)
}

/// Run one command inside the paired CAW gVisor sandbox for `work_id`.
pub fn exec_work(
    root: &Path,
    work_id: &str,
    time_limit_override: Option<u64>,
    command: &[String],
    runner: &dyn ToolRunner,
    bins: &RunnerBins,
) -> Result<ToolOutput> {
    if command.is_empty() {
        return Err(WorkspaceError::PolicyDenied(
            "exec requires a command to run inside the CAW".to_string(),
        ));
    }
    let loaded = load_topology(root)?;
    let ledger_dir = Path::new(&loaded.topology.ledger_dir);
    let rec = load_record(ledger_dir, work_id)?;
    if !rec.state.is_active() {
        return Err(WorkspaceError::PolicyDenied(format!(
            "work session {work_id} is not active"
        )));
    }
    let (_, lane) = resolve_ws_and_lane(&loaded, &rec.workspace_id, &rec.lane)?;
    let limit = time_limit_override
        .map(|v| v.min(lane.time_limit_secs))
        .unwrap_or(lane.time_limit_secs);
    run_caw_exec(
        &loaded.topology.base_node_data,
        &rec.caw_session_id,
        limit,
        command,
        runner,
        bins,
    )
}

/// Run `aep-ede diff` outside the sandbox for `work_id`.
pub fn diff_work(
    root: &Path,
    work_id: &str,
    runner: &dyn ToolRunner,
    bins: &RunnerBins,
) -> Result<ToolOutput> {
    let loaded = load_topology(root)?;
    let ledger_dir = Path::new(&loaded.topology.ledger_dir);
    let rec = load_record(ledger_dir, work_id)?;
    let (_, lane) = resolve_ws_and_lane(&loaded, &rec.workspace_id, &rec.lane)?;
    require_verb(&rec.workspace_id, &rec.lane, lane, "ede.scan")?;
    runner.run(&bins.ede_bin, &["diff".to_string(), rec.ede_draft_id], None)
}

/// Run `aep-ede scan` outside the sandbox, persist the scan id and log it in the workspace ledger.
pub fn scan_work(
    root: &Path,
    work_id: &str,
    runner: &dyn ToolRunner,
    bins: &RunnerBins,
) -> Result<WorkRecord> {
    let loaded = load_topology(root)?;
    let ledger_dir = Path::new(&loaded.topology.ledger_dir);
    let lock = lock_workspace(ledger_dir)?;
    let mut rec = load_record_locked(&lock, work_id)?;
    if !rec.state.is_active() {
        return Err(WorkspaceError::PolicyDenied(format!(
            "work session {work_id} is not active"
        )));
    }
    let (_, lane) = resolve_ws_and_lane(&loaded, &rec.workspace_id, &rec.lane)?;
    require_verb(&rec.workspace_id, &rec.lane, lane, "ede.scan")?;

    let out = runner.run(
        &bins.ede_bin,
        &["scan".to_string(), rec.ede_draft_id.clone()],
        None,
    )?;
    if out.exit_code != 0 {
        return Err(WorkspaceError::ToolFailed {
            tool: bins.ede_bin.clone(),
            code: out.exit_code,
            detail: out.combined_summary(),
        });
    }
    let scan_id = extract_field_or_last_line(&out.stdout, "scan_id")
        .or_else(|| extract_field_or_last_line(&out.stdout, "evidence_id"))
        .ok_or_else(|| WorkspaceError::ToolFailed {
            tool: bins.ede_bin.clone(),
            code: 0,
            detail: "aep-ede scan returned no scan id".to_string(),
        })?;
    rec.last_scan_id = Some(scan_id.clone());
    if rec.state == WorkState::Open {
        rec.state = WorkState::Scanned;
    }
    rec.updated_utc = unix_now();
    save_record_locked(&lock, &rec)?;
    append_ledger_locked(
        &lock,
        "scanned",
        &rec.work_id,
        &rec.workspace_id,
        &rec.lane,
        &rec.agent_id,
        &rec.ede_draft_id,
        &rec.caw_session_id,
        &format!("scan_id={scan_id}"),
    )?;
    Ok(rec)
}

/// Run every declared `verify_commands` entry for the lane inside the paired CAW sandbox and bind the green tree digest.
pub fn verify_work(
    root: &Path,
    work_id: &str,
    runner: &dyn ToolRunner,
    bins: &RunnerBins,
) -> Result<VerifyOutcome> {
    let loaded = load_topology(root)?;
    let ledger_dir = Path::new(&loaded.topology.ledger_dir);

    // Phase 1: snapshot active session metadata under the workspace lock, then drop the lock so
    // parallel verify commands execute concurrently inside their paired CAW sandboxes.
    let (ws_id, draft_quota_bytes, tree_path, caw_session_id, verify_commands, time_limit_secs) = {
        let lock = lock_workspace(ledger_dir)?;
        let rec = load_record_locked(&lock, work_id)?;
        if !rec.state.is_active() {
            return Err(WorkspaceError::PolicyDenied(format!(
                "work session {work_id} is not active"
            )));
        }
        let (ws, lane) = resolve_ws_and_lane(&loaded, &rec.workspace_id, &rec.lane)?;
        enforce_workspace_policies(&loaded.root, &rec.workspace_id, &ws.policies)?;
        (
            rec.workspace_id,
            ws.quotas.draft_quota_bytes,
            rec.tree_path,
            rec.caw_session_id,
            lane.verify_commands.clone(),
            lane.time_limit_secs,
        )
    };

    // Phase 2: enforce quota, compute pre-verify digest and run each verify command unlocked.
    let _ = enforce_draft_quota(Path::new(&tree_path), &ws_id, draft_quota_bytes)?;
    let tree_digest = compute_tree_digest(Path::new(&tree_path))?;
    for (idx, raw_cmd) in verify_commands.iter().enumerate() {
        let argv = split_command_argv(raw_cmd)?;
        let out = run_caw_exec(
            &loaded.topology.base_node_data,
            &caw_session_id,
            time_limit_secs,
            &argv,
            runner,
            bins,
        )?;
        if out.exit_code != 0 {
            let lock = lock_workspace(ledger_dir)?;
            let mut rec = load_record_locked(&lock, work_id)?;
            if rec.state.is_active() {
                rec.last_verify_digest = None;
                rec.verify_commands_passed = idx;
                rec.updated_utc = unix_now();
                if rec.state == WorkState::Verified {
                    rec.state = if rec.last_scan_id.is_some() {
                        WorkState::Scanned
                    } else {
                        WorkState::Open
                    };
                }
                save_record_locked(&lock, &rec)?;
                append_ledger_locked(
                    &lock,
                    "verify_failed",
                    &rec.work_id,
                    &rec.workspace_id,
                    &rec.lane,
                    &rec.agent_id,
                    &rec.ede_draft_id,
                    &rec.caw_session_id,
                    &format!("cmd={raw_cmd} exit={}", out.exit_code),
                )?;
            }
            return Err(WorkspaceError::VerifyFailed(format!(
                "command '{raw_cmd}' exited {}: {}",
                out.exit_code,
                out.combined_summary()
            )));
        }
    }

    let _ = enforce_draft_quota(Path::new(&tree_path), &ws_id, draft_quota_bytes)?;
    let post_digest = compute_tree_digest(Path::new(&tree_path))?;

    // Phase 3: reload under the single workspace lock, re-check active state and commit atomically.
    let lock = lock_workspace(ledger_dir)?;
    let mut rec = load_record_locked(&lock, work_id)?;
    if !rec.state.is_active() {
        return Err(WorkspaceError::PolicyDenied(format!(
            "work session {work_id} is not active"
        )));
    }
    if post_digest != tree_digest {
        rec.last_verify_digest = None;
        rec.updated_utc = unix_now();
        save_record_locked(&lock, &rec)?;
        return Err(WorkspaceError::VerifyFailed(
            "draft working tree mutated during verification".to_string(),
        ));
    }

    let passed = verify_commands.len();
    rec.last_verify_digest = Some(tree_digest.clone());
    rec.verify_commands_passed = passed;
    rec.state = WorkState::Verified;
    rec.updated_utc = unix_now();
    save_record_locked(&lock, &rec)?;
    append_ledger_locked(
        &lock,
        "verified",
        &rec.work_id,
        &rec.workspace_id,
        &rec.lane,
        &rec.agent_id,
        &rec.ede_draft_id,
        &rec.caw_session_id,
        &format!("tree_digest={tree_digest} commands={passed}"),
    )?;

    Ok(VerifyOutcome {
        work_id: rec.work_id,
        tree_digest,
        commands_passed: passed,
    })
}

/// Promote a scanned and verified work session through `aep-ede promote` and close it in the ledger.
pub fn promote_work(
    root: &Path,
    work_id: &str,
    message: &str,
    runner: &dyn ToolRunner,
    bins: &RunnerBins,
) -> Result<WorkRecord> {
    if message.trim().is_empty() {
        return Err(WorkspaceError::PolicyDenied(
            "promote requires a non-empty commit message".to_string(),
        ));
    }
    let loaded = load_topology(root)?;
    let ledger_dir = Path::new(&loaded.topology.ledger_dir);
    let lock = lock_workspace(ledger_dir)?;
    read_control_state_locked(&lock).ensure_writable("promote")?;
    let mut rec = load_record_locked(&lock, work_id)?;
    if !rec.state.is_active() {
        return Err(WorkspaceError::PolicyDenied(format!(
            "work session {work_id} is not active"
        )));
    }
    let (ws, lane) = resolve_ws_and_lane(&loaded, &rec.workspace_id, &rec.lane)?;
    require_verb(&rec.workspace_id, &rec.lane, lane, "ede.promote")?;
    enforce_workspace_policies(&loaded.root, &rec.workspace_id, &ws.policies)?;
    let _ = enforce_draft_quota(
        Path::new(&rec.tree_path),
        &rec.workspace_id,
        ws.quotas.draft_quota_bytes,
    )?;

    if lane.require_clean_scan && rec.last_scan_id.is_none() {
        return Err(WorkspaceError::PolicyDenied(format!(
            "work session {work_id} requires a passing aep-workspace scan before promote"
        )));
    }
    if lane.require_green_verify && !lane.verify_commands.is_empty() {
        let current_digest = compute_tree_digest(Path::new(&rec.tree_path))?;
        match rec.last_verify_digest.as_deref() {
            Some(verified) if verified == current_digest => {}
            Some(_) => {
                return Err(WorkspaceError::VerifyFailed(format!(
                    "draft tree changed after verify for {work_id}; run aep-workspace verify again"
                )));
            }
            None => {
                return Err(WorkspaceError::VerifyFailed(format!(
                    "work session {work_id} requires a green aep-workspace verify before promote"
                )));
            }
        }
    }

    let _ = crate::graph_export::verify_draft_visual_topologies(Path::new(&rec.tree_path))?;

    let out = runner.run(
        &bins.ede_bin,
        &[
            "promote".to_string(),
            rec.ede_draft_id.clone(),
            "-m".to_string(),
            message.to_string(),
        ],
        None,
    )?;
    if out.exit_code != 0 {
        return Err(WorkspaceError::ToolFailed {
            tool: bins.ede_bin.clone(),
            code: out.exit_code,
            detail: out.combined_summary(),
        });
    }

    let commit = extract_field_or_last_line(&out.stdout, "commit")
        .or_else(|| extract_field_or_last_line(&out.stdout, "evidence_id"))
        .unwrap_or_else(|| "promoted".to_string());
    let now = unix_now();
    rec.promote_commit = Some(commit.clone());
    rec.state = WorkState::Promoted;
    rec.updated_utc = now;
    rec.closed_utc = Some(now);
    save_record_locked(&lock, &rec)?;
    sync_reservations_index_locked(&lock)?;
    append_ledger_locked(
        &lock,
        "promoted",
        &rec.work_id,
        &rec.workspace_id,
        &rec.lane,
        &rec.agent_id,
        &rec.ede_draft_id,
        &rec.caw_session_id,
        &format!("commit={commit}"),
    )?;
    Ok(rec)
}

/// Close an active work session by expiring its unpromoted EDE draft and recording closure.
pub fn close_work(
    root: &Path,
    work_id: &str,
    runner: &dyn ToolRunner,
    bins: &RunnerBins,
) -> Result<WorkRecord> {
    let loaded = load_topology(root)?;
    let ledger_dir = Path::new(&loaded.topology.ledger_dir);
    let lock = lock_workspace(ledger_dir)?;
    let mut rec = load_record_locked(&lock, work_id)?;
    if !rec.state.is_active() {
        return Err(WorkspaceError::PolicyDenied(format!(
            "work session {work_id} is already closed"
        )));
    }
    let (_, lane) = resolve_ws_and_lane(&loaded, &rec.workspace_id, &rec.lane)?;
    require_verb(&rec.workspace_id, &rec.lane, lane, "ede.expire")?;

    let out = runner.run(
        &bins.ede_bin,
        &["expire".to_string(), rec.ede_draft_id.clone()],
        None,
    )?;
    if out.exit_code != 0 {
        return Err(WorkspaceError::ToolFailed {
            tool: bins.ede_bin.clone(),
            code: out.exit_code,
            detail: out.combined_summary(),
        });
    }
    let now = unix_now();
    rec.state = WorkState::Closed;
    rec.updated_utc = now;
    rec.closed_utc = Some(now);
    save_record_locked(&lock, &rec)?;
    sync_reservations_index_locked(&lock)?;
    append_ledger_locked(
        &lock,
        "closed",
        &rec.work_id,
        &rec.workspace_id,
        &rec.lane,
        &rec.agent_id,
        &rec.ede_draft_id,
        &rec.caw_session_id,
        "expired unpromoted draft",
    )?;
    Ok(rec)
}
