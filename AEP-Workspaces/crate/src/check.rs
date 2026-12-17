//! Static and live workspace topology validation (DENY on miss).

use crate::ident::is_safe_rel_path;
use crate::ledger::{compute_tree_bytes, read_and_verify_ledger};
use crate::manifest::{
    load_topology, parse_caw_allowed_profiles, parse_yaml_documents_strict, LoadedTopology,
};
use crate::orchestrator::{ToolOutput, ToolRunner};
use crate::{Result, WorkspaceError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const MAX_POLICY_FILE_BYTES: u64 = 1024 * 1024;
const MAX_TOOL_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;

#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
pub(crate) const O_NOFOLLOW_FLAG: i32 = 0o100_000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
pub(crate) const O_NOFOLLOW_FLAG: i32 = 0o400_000;
#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
pub(crate) const O_NOFOLLOW_FLAG: i32 = 0x0100;
#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))
))]
pub(crate) const O_NOFOLLOW_FLAG: i32 = 0;

#[cfg(target_os = "linux")]
pub(crate) const O_NONBLOCK_FLAG: i32 = 0o4_000;
#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) const O_NONBLOCK_FLAG: i32 = 0;

#[cfg(unix)]
pub(crate) fn is_eloop(err: &std::io::Error) -> bool {
    #[cfg(target_os = "linux")]
    {
        err.raw_os_error() == Some(40)
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        err.raw_os_error() == Some(62)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    {
        let _ = err;
        false
    }
}

/// Open an existing regular file read-only without following symlinks or blocking on FIFOs.
pub(crate) fn open_regular_readonly_nofollow(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(O_NOFOLLOW_FLAG | O_NONBLOCK_FLAG);
    let file = opts.open(path).map_err(|source| {
        #[cfg(unix)]
        if is_eloop(&source) {
            return WorkspaceError::PolicyDenied(format!(
                "symlink forbidden at {}",
                path.display()
            ));
        }
        WorkspaceError::Io {
            path: path.display().to_string(),
            source,
        }
    })?;
    let meta = file.metadata().map_err(|source| WorkspaceError::Io {
        path: path.display().to_string(),
        source,
    })?;
    if !meta.file_type().is_file() {
        return Err(WorkspaceError::PolicyDenied(format!(
            "non-regular file forbidden at {}",
            path.display()
        )));
    }
    Ok(file)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct WorkspaceLedgerTip {
    ledger_bytes: u64,
    stat_digest_hex: String,
    last_seq: u64,
    last_entry_hash: String,
}

fn digest_ledger_metadata(meta: &fs::Metadata) -> String {
    let mut h = Sha256::new();
    h.update(b"aep-workspace-ledger-tip-v1\0");
    h.update(meta.len().to_be_bytes());
    #[cfg(unix)]
    {
        h.update(meta.dev().to_be_bytes());
        h.update(meta.ino().to_be_bytes());
        h.update(meta.mtime().to_be_bytes());
        h.update(meta.mtime_nsec().to_be_bytes());
        h.update(meta.ctime().to_be_bytes());
        h.update(meta.ctime_nsec().to_be_bytes());
    }
    hex::encode(h.finalize())
}

pub(crate) fn try_read_matching_tail(
    tail_path: &Path,
    ledger_meta: &fs::Metadata,
) -> Option<(u64, String)> {
    let file = open_regular_readonly_nofollow(tail_path).ok()?;
    let mut raw = String::new();
    file.take(1024).read_to_string(&mut raw).ok()?;
    let tip: WorkspaceLedgerTip = serde_json::from_str(&raw).ok()?;
    let hash_ok = tip.last_entry_hash.len() == 64
        && tip.last_entry_hash.bytes().all(|b| b.is_ascii_hexdigit());
    if hash_ok
        && tip.ledger_bytes == ledger_meta.len()
        && tip.stat_digest_hex == digest_ledger_metadata(ledger_meta)
    {
        tip.last_seq
            .checked_add(1)
            .map(|next| (next, tip.last_entry_hash))
    } else {
        None
    }
}

pub(crate) fn make_tail_index_bytes(
    meta: &fs::Metadata,
    seq: u64,
    entry_hash: &str,
) -> Result<Vec<u8>> {
    let tip = WorkspaceLedgerTip {
        ledger_bytes: meta.len(),
        stat_digest_hex: digest_ledger_metadata(meta),
        last_seq: seq,
        last_entry_hash: entry_hash.to_string(),
    };
    Ok(serde_json::to_vec(&tip)?)
}

fn read_regular_yaml_under_root(
    canon_root: &Path,
    root: &Path,
    rel: &str,
    label: &str,
) -> std::result::Result<(), String> {
    if !is_safe_rel_path(rel) {
        return Err(format!("{label} path is unsafe or absolute: {rel}"));
    }
    let full = root.join(rel);
    let meta =
        fs::symlink_metadata(&full).map_err(|e| format!("{label} file missing ({rel}): {e}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "{label} file must be a regular non-symlink file: {rel}"
        ));
    }
    let canon_parent = full
        .parent()
        .and_then(|p| fs::canonicalize(p).ok())
        .ok_or_else(|| format!("{label} parent cannot be resolved: {rel}"))?;
    if !canon_parent.starts_with(canon_root) {
        return Err(format!("{label} escapes topology root: {rel}"));
    }
    let file = open_regular_readonly_nofollow(&full)
        .map_err(|e| format!("cannot open {label} {rel}: {e}"))?;
    let mut raw = Vec::new();
    file.take(MAX_POLICY_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("cannot read {label} {rel}: {e}"))?;
    if raw.len() as u64 > MAX_POLICY_FILE_BYTES {
        return Err(format!("{label} exceeds 1 MiB limit: {rel}"));
    }
    let text =
        String::from_utf8(raw).map_err(|e| format!("{label} is not valid UTF-8 ({rel}): {e}"))?;
    parse_yaml_documents_strict(&full, &text)
        .map_err(|e| format!("{label} is invalid YAML ({rel}): {e}"))?;
    Ok(())
}

/// Enforce that every declared workspace policy file exists as a regular non-symlink file under
/// `root` and parses strictly without duplicate YAML keys (`DENY on miss`).
pub fn enforce_workspace_policies(root: &Path, ws_id: &str, policies: &[String]) -> Result<()> {
    let canon_root = fs::canonicalize(root).map_err(|e| {
        WorkspaceError::PolicyDenied(format!(
            "workspace {ws_id} topology root cannot be resolved: {e}"
        ))
    })?;
    for pol in policies {
        if let Err(msg) = read_regular_yaml_under_root(
            &canon_root,
            root,
            pol,
            &format!("workspace {ws_id} policy"),
        ) {
            return Err(WorkspaceError::PolicyDenied(msg));
        }
    }
    Ok(())
}

/// Enforce `draft_quota_bytes` on `tree_root` while rejecting symlinks and non-regular files.
pub fn enforce_draft_quota(tree_root: &Path, ws_id: &str, quota_bytes: u64) -> Result<u64> {
    let total = compute_tree_bytes(tree_root)?;
    if total > quota_bytes {
        return Err(WorkspaceError::PolicyDenied(format!(
            "workspace {ws_id} draft tree size {total} bytes exceeds draft_quota_bytes ({quota_bytes})"
        )));
    }
    Ok(total)
}

/// Execute an external AEP binary with a cleared environment, piped stdout/stderr and a hard wall
/// timeout (killing the child on expiry without `unsafe` code).
pub fn run_command_bounded(
    bin: &str,
    args: &[String],
    cwd: Option<&Path>,
    timeout: Duration,
) -> Result<ToolOutput> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for key in ["HOME", "TMPDIR", "LANG", "LC_ALL"] {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let mut child = cmd.spawn().map_err(|source| WorkspaceError::Io {
        path: bin.to_string(),
        source,
    })?;

    let done = Arc::new((Mutex::new(0u8), Condvar::new()));
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let done_out = Arc::clone(&done);
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(pipe) = stdout_pipe {
            let _ = pipe.take(MAX_TOOL_OUTPUT_BYTES).read_to_end(&mut buf);
        }
        if let Ok(mut n) = done_out.0.lock() {
            *n += 1;
            done_out.1.notify_all();
        }
        buf
    });
    let done_err = Arc::clone(&done);
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(pipe) = stderr_pipe {
            let _ = pipe.take(MAX_TOOL_OUTPUT_BYTES).read_to_end(&mut buf);
        }
        if let Ok(mut n) = done_err.0.lock() {
            *n += 1;
            done_err.1.notify_all();
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(st) = child.try_wait().map_err(|source| WorkspaceError::Io {
            path: bin.to_string(),
            source,
        })? {
            break st;
        }
        let now = Instant::now();
        if now >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(WorkspaceError::ToolFailed {
                tool: bin.to_string(),
                code: 124,
                detail: format!("command timed out after {}s", timeout.as_secs()),
            });
        }
        let rem = deadline.saturating_duration_since(now);
        let pipes_closed = done.0.lock().map(|n| *n >= 2).unwrap_or(false);
        if pipes_closed {
            std::thread::sleep(rem.min(Duration::from_millis(10)));
        } else if let Ok(guard) = done.0.lock() {
            let _ = done
                .1
                .wait_timeout(guard, rem.min(Duration::from_millis(50)));
        }
    };

    let stdout_bytes = out_handle.join().unwrap_or_default();
    let stderr_bytes = err_handle.join().unwrap_or_default();
    Ok(ToolOutput {
        exit_code: status.code().unwrap_or(1),
        stdout: String::from_utf8_lossy(&stdout_bytes).to_string(),
        stderr: String::from_utf8_lossy(&stderr_bytes).to_string(),
    })
}

/// One structured check result.
#[derive(Clone, Debug, Serialize)]
pub struct CheckItem {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

/// Complete report from `aep-workspace check`.
#[derive(Clone, Debug, Serialize)]
pub struct CheckReport {
    pub passed: bool,
    pub workspaces: usize,
    pub checks: Vec<CheckItem>,
    pub findings: Vec<String>,
}

/// Validate a workspace topology directory statically and optionally against live host files and `aep-caw doctor`.
pub fn check_topology(
    root: &Path,
    live: bool,
    runner: &dyn ToolRunner,
    caw_bin: &str,
) -> Result<CheckReport> {
    let loaded = load_topology(root)?;
    let mut checks = Vec::new();
    let mut findings = Vec::new();

    check_repo_ownership(&loaded, &mut checks, &mut findings);
    check_workspace_files(&loaded, &mut checks, &mut findings);
    check_caw_profiles(&loaded, live, &mut checks, &mut findings);
    check_ledger(&loaded, &mut checks, &mut findings);
    if live {
        check_live_host(&loaded, runner, caw_bin, &mut checks, &mut findings);
    }

    Ok(CheckReport {
        passed: findings.is_empty(),
        workspaces: loaded.workspaces.len(),
        checks,
        findings,
    })
}

fn check_repo_ownership(
    loaded: &LoadedTopology,
    checks: &mut Vec<CheckItem>,
    findings: &mut Vec<String>,
) {
    let mut owners: BTreeMap<String, String> = BTreeMap::new();
    let mut dupes = Vec::new();
    for (ws_id, (_, ws)) in &loaded.workspaces {
        for repo in &ws.repositories {
            let key = repo.to_ascii_lowercase();
            if let Some(prev) = owners.insert(key, ws_id.clone()) {
                let msg = format!(
                    "repository {repo} is claimed by both workspace {prev} and workspace {ws_id}"
                );
                dupes.push(msg.clone());
                findings.push(msg);
            }
        }
    }
    checks.push(CheckItem {
        name: "repository-ownership".to_string(),
        passed: dupes.is_empty(),
        detail: if dupes.is_empty() {
            format!("{} unique repository binding(s)", owners.len())
        } else {
            dupes.join("; ")
        },
    });
}

fn check_workspace_files(
    loaded: &LoadedTopology,
    checks: &mut Vec<CheckItem>,
    findings: &mut Vec<String>,
) {
    let mut missing = Vec::new();
    let canon_root = match fs::canonicalize(&loaded.root) {
        Ok(p) => p,
        Err(e) => {
            let msg = format!("cannot resolve topology root: {e}");
            findings.push(msg.clone());
            checks.push(CheckItem {
                name: "workspace-files".to_string(),
                passed: false,
                detail: msg,
            });
            return;
        }
    };
    for (ws_id, (_, ws)) in &loaded.workspaces {
        if let Err(msg) = read_regular_yaml_under_root(
            &canon_root,
            &loaded.root,
            &ws.wrap_coverage,
            &format!("workspace {ws_id} wrap_coverage"),
        ) {
            missing.push(msg.clone());
            findings.push(msg);
        }
        for pol in &ws.policies {
            if let Err(msg) = read_regular_yaml_under_root(
                &canon_root,
                &loaded.root,
                pol,
                &format!("workspace {ws_id} policy"),
            ) {
                missing.push(msg.clone());
                findings.push(msg);
            }
        }
    }
    checks.push(CheckItem {
        name: "workspace-files".to_string(),
        passed: missing.is_empty(),
        detail: if missing.is_empty() {
            "all wrap_coverage and policy files present and readable".to_string()
        } else {
            missing.join("; ")
        },
    });
}

fn check_caw_profiles(
    loaded: &LoadedTopology,
    live: bool,
    checks: &mut Vec<CheckItem>,
    findings: &mut Vec<String>,
) {
    let caw_path = Path::new(&loaded.topology.caw_config);
    if !caw_path.is_file() {
        if live {
            let msg = format!("caw_config missing on host: {}", loaded.topology.caw_config);
            findings.push(msg.clone());
            checks.push(CheckItem {
                name: "caw-profiles".to_string(),
                passed: false,
                detail: msg,
            });
        } else {
            checks.push(CheckItem {
                name: "caw-profiles".to_string(),
                passed: true,
                detail: "caw_config not present in static mode (pass --live to verify host)"
                    .to_string(),
            });
        }
        return;
    }

    let allowed: BTreeSet<String> = match parse_caw_allowed_profiles(caw_path) {
        Ok(list) => list.into_iter().collect(),
        Err(e) => {
            let msg = format!("caw_config invalid: {e}");
            findings.push(msg.clone());
            checks.push(CheckItem {
                name: "caw-profiles".to_string(),
                passed: false,
                detail: msg,
            });
            return;
        }
    };

    let mut bad = Vec::new();
    let profiles_dir = Path::new(&loaded.topology.base_node_data)
        .join("caw-framework")
        .join("profiles");
    for (ws_id, (_, ws)) in &loaded.workspaces {
        for (lane_name, lane) in &ws.lanes {
            if !allowed.contains(&lane.caw_profile) {
                let msg = format!(
                    "workspace {ws_id} lane {lane_name} caw_profile '{}' is absent from caw.toml allowed_profiles",
                    lane.caw_profile
                );
                bad.push(msg.clone());
                findings.push(msg);
            }
            if live {
                let compiled = profiles_dir.join(format!("{}.json", lane.caw_profile));
                if !compiled.is_file() {
                    let msg = format!(
                        "workspace {ws_id} lane {lane_name} compiled CAW profile missing: {}",
                        compiled.display()
                    );
                    bad.push(msg.clone());
                    findings.push(msg);
                }
            }
        }
    }

    checks.push(CheckItem {
        name: "caw-profiles".to_string(),
        passed: bad.is_empty(),
        detail: if bad.is_empty() {
            "all lane caw_profile entries match caw.toml".to_string()
        } else {
            bad.join("; ")
        },
    });
}

fn check_ledger(loaded: &LoadedTopology, checks: &mut Vec<CheckItem>, findings: &mut Vec<String>) {
    let ledger_dir = Path::new(&loaded.topology.ledger_dir);
    match read_and_verify_ledger(ledger_dir) {
        Ok(entries) => checks.push(CheckItem {
            name: "workspace-ledger".to_string(),
            passed: true,
            detail: format!("{} chained entry(s) verified", entries.len()),
        }),
        Err(e) => {
            let msg = format!("workspace ledger check failed: {e}");
            findings.push(msg.clone());
            checks.push(CheckItem {
                name: "workspace-ledger".to_string(),
                passed: false,
                detail: msg,
            });
        }
    }
}

fn check_live_host(
    loaded: &LoadedTopology,
    runner: &dyn ToolRunner,
    caw_bin: &str,
    checks: &mut Vec<CheckItem>,
    findings: &mut Vec<String>,
) {
    let ede_conf = Path::new(&loaded.topology.ede_operator_conf);
    let ede_ok = ede_conf.is_file();
    if !ede_ok {
        findings.push(format!(
            "ede_operator_conf missing: {}",
            loaded.topology.ede_operator_conf
        ));
    }
    checks.push(CheckItem {
        name: "ede-operator-conf".to_string(),
        passed: ede_ok,
        detail: loaded.topology.ede_operator_conf.clone(),
    });

    let dock = Path::new(&loaded.topology.dock_socket);
    let dock_ok = dock.exists();
    if !dock_ok {
        findings.push(format!(
            "dock_socket missing: {}",
            loaded.topology.dock_socket
        ));
    }
    checks.push(CheckItem {
        name: "base-node-dock".to_string(),
        passed: dock_ok,
        detail: loaded.topology.dock_socket.clone(),
    });

    let args = vec![
        "doctor".to_string(),
        "--data".to_string(),
        loaded.topology.base_node_data.clone(),
    ];
    match runner.run(caw_bin, &args, None) {
        Ok(out) if out.exit_code == 0 => checks.push(CheckItem {
            name: "caw-doctor".to_string(),
            passed: true,
            detail: "aep-caw doctor passed".to_string(),
        }),
        Ok(out) => {
            let msg = format!(
                "aep-caw doctor failed (exit {}): {}",
                out.exit_code,
                out.combined_summary()
            );
            findings.push(msg.clone());
            checks.push(CheckItem {
                name: "caw-doctor".to_string(),
                passed: false,
                detail: msg,
            });
        }
        Err(e) => {
            let msg = format!("aep-caw doctor error: {e}");
            findings.push(msg.clone());
            checks.push(CheckItem {
                name: "caw-doctor".to_string(),
                passed: false,
                detail: msg,
            });
        }
    }
}
