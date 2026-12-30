//! Runs one command in one gVisor sandbox and collects its deny events.
//!
//! The supervisor writes the bundle, binds the trace socket, starts runsc and feeds
//! every trace point to the classifier. runsc runs without root, on the systrap
//! platform, with no network device and with no cgroup setup.
//!
//! No sandbox is started as root.
//!
//! A run whose trace stream never opened or lost points is reported as such. The
//! caller must treat it as a failed enforcer: its deny events are not complete.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use aep_caw_policy::classify::{Classifier, DenyEvent, Observation};
use aep_caw_policy::plan::{MountMode, SandboxPlan};
use aep_dispatch_gate_kernel::CawLaunchCap;
use rustix::net::{connect, socket, AddressFamily, SocketAddrUnix, SocketType};
use serde_json::json;

use crate::bundle::{config, BundleError, BundleInput, Limits};
use crate::trace::{TraceError, TraceEvent, TraceKind};
use crate::trace_listener::TraceListener;

/// Exit code of a command that the time limit ended.
pub const EXIT_TIME_LIMIT: i32 = 124;

/// Maximum trace events buffered on the host per command so a noisy sandbox cannot OOM the supervisor.
pub const MAX_TRACE_EVENTS: usize = 65_536;

/// Trace points the CAW asks gVisor for.
const TRACE_POINTS: [&str; 7] = [
    "syscall/open/exit",
    "syscall/openat/exit",
    "syscall/creat/exit",
    "syscall/execve/exit",
    "syscall/execveat/exit",
    "syscall/connect/exit",
    "sentry/execve",
];

/// What one run needs besides the plan.
pub struct RunInput<'a> {
    /// Path of the runsc program.
    pub runsc: &'a Path,
    /// Root folder of the session, built by [`crate::rootfs::build_root`].
    pub root: &'a Path,
    /// An empty folder for this one command. It holds the bundle, the state of
    /// runsc and the sockets. Only the CAW user may read it.
    pub work: &'a Path,
    /// The command with its arguments.
    pub args: &'a [String],
    /// Working folder of the command inside the sandbox.
    pub cwd: &'a str,
    /// Folder on the host with the egress socket, if the plan has a route.
    pub egress_dir: Option<&'a Path>,
    /// Further variables of the environment.
    pub extra_env: &'a [(String, String)],
    /// The pinned folder trees of the session.
    pub trees: &'a [crate::rootfs::PinnedTree],
    /// Bounds of the sandbox.
    pub limits: Limits,
    /// The command is ended after this time.
    pub time_limit: Option<Duration>,
    /// Called once with the process id of the sandbox right after it started. An
    /// `Err` ends the sandbox at once and the run is refused with that reason.
    pub on_started: Option<&'a dyn Fn(u32) -> Result<(), String>>,
}

/// What one run gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutcome {
    /// Exit code of the command, or [`EXIT_TIME_LIMIT`].
    pub exit_code: i32,
    /// True when the time limit ended the command.
    pub timed_out: bool,
    /// The deny events of the command, in the order they were proven.
    pub deny_events: Vec<DenyEvent>,
    /// Number of trace points received.
    pub trace_points: u64,
    /// Number of trace points gVisor dropped.
    pub trace_dropped: u32,
    /// True when the trace stream opened and ended in order.
    pub trace_complete: bool,
}

/// Why a run did not start or did not end in order.
#[derive(Debug, thiserror::Error)]
pub enum RunError {
    /// A folder or file of the run cannot be written.
    #[error("{what} {path}: {source}")]
    Io {
        /// What the CAW tried.
        what: &'static str,
        /// The path.
        path: PathBuf,
        /// The error of the operating system.
        source: std::io::Error,
    },
    /// A mount of the plan is not a real folder at its own path.
    #[error("the mount {0} of the plan is not a real folder at its own path: it is missing, it is a link or a link lies on the way to it")]
    MountSource(String),
    /// The bundle cannot be written.
    #[error(transparent)]
    Bundle(#[from] BundleError),
    /// The trace socket cannot be bound.
    #[error(transparent)]
    Trace(#[from] TraceError),
    /// The caller is root.
    #[error("the CAW starts no sandbox as root: run it as the user of the agent harness")]
    Root,
    /// The caller refused the sandbox right after its start.
    #[error("the sandbox was ended right after its start: {0}")]
    Refused(String),
    /// runsc cannot be started.
    #[error("runsc {path} cannot be started: {source}")]
    Spawn {
        /// Path of runsc.
        path: PathBuf,
        /// The error of the operating system.
        source: std::io::Error,
    },
}

static CONTAINER_SEQ: AtomicU64 = AtomicU64::new(1);

const RUNSC_CLEANUP_TIMEOUT: Duration = Duration::from_secs(10);

/// Single host-process constructor for `runsc` (`one_gate` invariant).
fn runsc_command(runsc: &Path) -> Command {
    Command::new(runsc)
}

/// Single host-process launcher for `runsc` (`one_gate` invariant).
fn spawn_runsc(mut cmd: Command) -> std::io::Result<Child> {
    cmd.spawn()
}

fn next_container_id() -> String {
    let seq = CONTAINER_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("caw-{}-{seq}", std::process::id())
}

/// Waits for `child` using blocking `wait()` plus an optional timeout watcher thread
/// (zero busy polling). Invokes `on_timeout(pid)` before `SIGKILL` if the deadline elapses.
fn wait_child_bounded(
    mut child: Child,
    time_limit: Option<Duration>,
    on_timeout: impl FnOnce(u32) + Send + 'static,
) -> (Option<ExitStatus>, bool) {
    let Some(limit) = time_limit else {
        return (child.wait().ok(), false);
    };
    let pid = child.id();
    let done = Arc::new((Mutex::new(false), Condvar::new()));
    let timed_out = Arc::new(AtomicBool::new(false));
    let done_w = Arc::clone(&done);
    let timed_out_w = Arc::clone(&timed_out);
    let watcher = std::thread::spawn(move || {
        let (lock, cvar) = &*done_w;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        let (finished, _) = cvar
            .wait_timeout_while(guard, limit, |&mut f| !f)
            .unwrap_or_else(|e| e.into_inner());
        if !*finished {
            timed_out_w.store(true, Ordering::Release);
            on_timeout(pid);
            if let Ok(raw) = i32::try_from(pid) {
                if let Some(p) = rustix::process::Pid::from_raw(raw) {
                    let _ = rustix::process::kill_process(p, rustix::process::Signal::KILL);
                }
            }
        }
    });
    let status = child.wait().ok();
    {
        let (lock, cvar) = &*done;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        *guard = true;
        cvar.notify_all();
    }
    let _ = watcher.join();
    (status, timed_out.load(Ordering::Acquire))
}

fn run_runsc_cleanup_bounded(mut cmd: Command) {
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Ok(child) = spawn_runsc(cmd) {
        let _ = wait_child_bounded(child, Some(RUNSC_CLEANUP_TIMEOUT), |_| {});
    }
}

/// Captures a live rootless gVisor sandbox into `image_path` via `runsc checkpoint`
/// and terminates the live container process so its resident sandbox RAM drops to 0.0 MiB.
pub(crate) fn runsc_checkpoint_image(
    runsc: &Path,
    state_root: &Path,
    container_id: &str,
    image_path: &Path,
) -> Result<(), RunError> {
    if rustix::process::geteuid().is_root() {
        return Err(RunError::Root);
    }
    let output = runsc_command(runsc)
        .arg("--rootless")
        .arg("--ignore-cgroups")
        .arg(format!("--root={}", state_root.display()))
        .arg("checkpoint")
        .arg(format!("--image-path={}", image_path.display()))
        .arg(container_id)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .output()
        .map_err(|source| RunError::Spawn {
            path: runsc.to_path_buf(),
            source,
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(RunError::Refused(format!(
            "runsc checkpoint failed for {container_id}: {stderr}"
        )));
    }
    Ok(())
}

/// Restores a previously verified gVisor checkpoint image from `image_path` via `runsc restore`.
pub(crate) fn runsc_restore_image(
    runsc: &Path,
    state_root: &Path,
    bundle_dir: &Path,
    container_id: &str,
    image_path: &Path,
) -> Result<(), RunError> {
    if rustix::process::geteuid().is_root() {
        return Err(RunError::Root);
    }
    let output = runsc_command(runsc)
        .arg("--rootless")
        .arg("--platform=systrap")
        .arg("--network=none")
        .arg("--ignore-cgroups")
        .arg(format!("--root={}", state_root.display()))
        .arg("restore")
        .arg(format!("--image-path={}", image_path.display()))
        .arg("--bundle")
        .arg(bundle_dir)
        .arg(container_id)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .output()
        .map_err(|source| RunError::Spawn {
            path: runsc.to_path_buf(),
            source,
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(RunError::Refused(format!(
            "runsc restore failed for {container_id}: {stderr}"
        )));
    }
    Ok(())
}

fn io(what: &'static str, path: &Path) -> impl FnOnce(std::io::Error) -> RunError {
    let path = path.to_path_buf();
    move |source| RunError::Io { what, path, source }
}

fn private_dir(path: &Path) -> Result<(), RunError> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(io("create the folder", path))
}

/// True when `path` is a folder and no link stands in for it or for a folder on
/// the way to it.
fn is_real_dir(path: &str) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
        && fs::canonicalize(path).is_ok_and(|real| real == Path::new(path))
}

/// True when `path` is a regular file and no link stands in for it or any ancestor folder.
fn is_real_file(path: &str) -> bool {
    let p = Path::new(path);
    fs::symlink_metadata(p).is_ok_and(|m| m.is_file())
        && p.parent()
            .and_then(|parent| parent.to_str())
            .is_some_and(is_real_dir)
}

/// Classified existing mask targets on the host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExistingMasks {
    /// Real directories to hide with a read-only tmpfs.
    pub dirs: BTreeSet<String>,
    /// Real regular files to hide with a read-only `/dev/null` bind mount.
    pub files: BTreeSet<String>,
}

/// Checks every mount source of a plan right before a run and classifies mask targets.
///
/// Read-only and read-write mounts must be real directories at their own path.
/// Mask mounts hide real directories (tmpfs) and real regular files (`/dev/null` bind),
/// and refuse symlinks standing at a mask path (`O_NOFOLLOW` protection).
pub fn check_mount_sources_classified(plan: &SandboxPlan) -> Result<ExistingMasks, RunError> {
    let mut existing = ExistingMasks::default();
    for mount in &plan.mounts {
        match mount.mode {
            MountMode::Mask => match fs::symlink_metadata(&mount.path) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(RunError::MountSource(mount.path.clone()));
                }
                Ok(meta) if meta.is_dir() => {
                    if is_real_dir(&mount.path) {
                        existing.dirs.insert(mount.path.clone());
                    } else {
                        return Err(RunError::MountSource(mount.path.clone()));
                    }
                }
                Ok(meta) if meta.is_file() => {
                    if is_real_file(&mount.path) {
                        existing.files.insert(mount.path.clone());
                    } else {
                        return Err(RunError::MountSource(mount.path.clone()));
                    }
                }
                Ok(_) => {
                    return Err(RunError::MountSource(mount.path.clone()));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let mut ancestor = Path::new(&mount.path).parent();
                    while let Some(cur) = ancestor {
                        if let Ok(meta) = fs::symlink_metadata(cur) {
                            if meta.file_type().is_symlink()
                                || (meta.is_dir() && !cur.to_str().is_some_and(is_real_dir))
                            {
                                return Err(RunError::MountSource(mount.path.clone()));
                            }
                            break;
                        }
                        ancestor = cur.parent();
                    }
                    existing.dirs.insert(mount.path.clone());
                }
                Err(_) => return Err(RunError::MountSource(mount.path.clone())),
            },
            MountMode::ReadOnly | MountMode::ReadWrite => {
                if !is_real_dir(&mount.path) {
                    return Err(RunError::MountSource(mount.path.clone()));
                }
            }
        }
    }
    Ok(existing)
}

/// Checks every mount source of a plan right before a run.
/// Returns all existing mask paths (both directories and regular files).
pub fn check_mount_sources(plan: &SandboxPlan) -> Result<BTreeSet<String>, RunError> {
    let classified = check_mount_sources_classified(plan)?;
    let mut all = classified.dirs;
    all.extend(classified.files);
    Ok(all)
}

/// Creates a new folder with a short path that only the CAW user can enter.
///
/// The name comes from the random source of the kernel and the folder must not
/// exist yet, so no other user can prepare it.
pub(crate) fn short_private_dir() -> Result<PathBuf, RunError> {
    use std::io::Read;
    let source = Path::new("/dev/urandom");
    let mut bytes = [0u8; 8];
    fs::File::open(source)
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(io("read", source))?;
    let name: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let dir = std::env::temp_dir().join(format!("caw-{name}"));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(io("create the folder", &dir))?;
    Ok(dir)
}

fn normalize_lexical(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        String::from("/")
    } else {
        format!("/{}", parts.join("/"))
    }
}

fn resolve_trace_path(pathname: &str, fd_path: &str, cwd: &str) -> String {
    if pathname.starts_with('/') {
        return normalize_lexical(pathname);
    }
    let base = if !fd_path.is_empty() && fd_path.starts_with('/') {
        fd_path
    } else if !cwd.is_empty() && cwd.starts_with('/') {
        cwd
    } else {
        "/"
    };
    if pathname.is_empty() {
        return normalize_lexical(base);
    }
    normalize_lexical(&format!("{}/{}", base.trim_end_matches('/'), pathname))
}

/// Turns one trace point into what the classifier reads, resolving relative paths
/// against `fd_path` or `cwd`.
pub fn observation_in_cwd(event: TraceEvent, cwd: &str) -> Option<Observation> {
    match event.kind {
        TraceKind::Open if event.failed() => Some(Observation::OpenFailed {
            path: resolve_trace_path(&event.pathname, &event.fd_path, cwd),
            errno: event.exit.map_or(0, |e| e.errno),
            process: event.process_name,
            thread_group: event.thread_group_id,
        }),
        TraceKind::Execve => Some(Observation::ExecAsked {
            path: resolve_trace_path(&event.pathname, &event.fd_path, cwd),
            process: event.process_name,
            thread_group: event.thread_group_id,
        }),
        TraceKind::ExecDone => Some(Observation::ExecLoaded {
            thread_group: event.thread_group_id,
        }),
        TraceKind::Connect if event.failed() => Some(Observation::ConnectFailed {
            address: event.address,
            errno: event.exit.map_or(0, |e| e.errno),
            process: event.process_name,
            thread_group: event.thread_group_id,
        }),
        TraceKind::Open | TraceKind::Connect | TraceKind::Other(_) => None,
    }
}

/// Turns one trace point into what the classifier reads.
pub fn observation(event: TraceEvent) -> Option<Observation> {
    observation_in_cwd(event, "/")
}

/// What the trace thread hands back.
struct TraceResult {
    events: Vec<TraceEvent>,
    dropped: u32,
    complete: bool,
}

/// Runs one command in one sandbox strictly under a sealed [`CawLaunchCap`] minted
/// after durable start-event commit in the session audit log.
pub fn run(
    plan: &SandboxPlan,
    input: &RunInput<'_>,
    launch_cap: CawLaunchCap,
) -> Result<RunOutcome, RunError> {
    launch_cap
        .verify_plan_digest(&plan.digest)
        .map_err(|err| RunError::Refused(err.to_string()))?;
    // runsc is proven here in its mode without root only. Started by root it
    // takes another path: it leaves a mount of its own behind on the host and the
    // sandbox user owns every file it touches as root.
    if rustix::process::geteuid().is_root() {
        return Err(RunError::Root);
    }
    let existing_masks = check_mount_sources_classified(plan)?;

    let bundle = input.work.join("bundle");
    let state = input.work.join("state");
    private_dir(&bundle)?;
    private_dir(&state)?;
    let trees: Vec<(String, String)> = input
        .trees
        .iter()
        .map(|t| (t.source.to_string_lossy().into_owned(), t.path.clone()))
        .collect();
    let path_dirs: Vec<String> = input
        .trees
        .iter()
        .filter_map(|t| t.bin.as_ref().map(|bin| format!("{}/{bin}", t.path)))
        .collect();
    let root = input.root.to_string_lossy();
    let egress = input.egress_dir.map(|p| p.to_string_lossy().into_owned());
    let document = config(
        plan,
        &BundleInput {
            args: input.args,
            cwd: input.cwd,
            root: &root,
            existing_masks: &existing_masks.dirs,
            existing_file_masks: &existing_masks.files,
            egress_dir: egress.as_deref(),
            extra_env: input.extra_env,
            trees: &trees,
            path_dirs: &path_dirs,
            limits: input.limits,
        },
    )?;
    let config_path = bundle.join("config.json");
    fs::write(&config_path, document.to_string()).map_err(io("write", &config_path))?;

    // A Unix socket path holds at most 108 bytes and a session folder is longer
    // than that. The sockets of a command live in a short folder of their own.
    let socket_dir = short_private_dir()?;
    let trace_socket = socket_dir.join("trace.sock");
    let points: Vec<_> = TRACE_POINTS
        .iter()
        .map(|name| json!({"name": name, "context_fields": ["process_name", "group_id", "container_id"]}))
        .collect();
    let session = json!({
        "trace_session": {
            "name": "Default",
            "points": points,
            "sinks": [{"name": "remote", "config": {"endpoint": trace_socket.to_string_lossy()}}],
        }
    });
    let init_path = input.work.join("pod-init.json");
    fs::write(&init_path, session.to_string()).map_err(io("write", &init_path))?;

    let trace_event_timeout = input.time_limit.map_or(Duration::from_secs(300), |t| {
        t.saturating_add(Duration::from_secs(30))
    });
    let listener = match TraceListener::bind(&trace_socket) {
        Ok(listener) => listener,
        Err(err) => {
            let _ = fs::remove_dir_all(&socket_dir);
            return Err(err.into());
        }
    };
    let trace = std::thread::spawn(move || {
        let mut result = TraceResult {
            events: Vec::new(),
            dropped: 0,
            complete: false,
        };
        let Ok(mut connection) = listener.accept_with_timeout(trace_event_timeout) else {
            return result;
        };
        loop {
            match connection.next_event() {
                Ok(Some(event)) => {
                    result.dropped = result.dropped.max(event.dropped_count);
                    if result.events.len() < MAX_TRACE_EVENTS {
                        result.events.push(event);
                    } else {
                        result.dropped = result.dropped.saturating_add(1);
                    }
                }
                Ok(None) => {
                    result.complete = true;
                    return result;
                }
                Err(_) => return result,
            }
        }
    });

    let id = next_container_id();
    let mut command = runsc_command(input.runsc);
    command
        .arg("--rootless")
        .arg("--platform=systrap")
        .arg("--network=none")
        .arg("--ignore-cgroups")
        .arg(format!("--root={}", state.display()))
        .arg(format!("--pod-init-config={}", init_path.display()));
    if input.egress_dir.is_some() {
        command.arg("--host-uds=open");
    }
    command
        .arg("run")
        .arg("--bundle")
        .arg(&bundle)
        .arg(&id)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match spawn_runsc(command) {
        Ok(child) => child,
        Err(source) => {
            let _ = fs::remove_dir_all(&socket_dir);
            return Err(RunError::Spawn {
                path: input.runsc.to_path_buf(),
                source,
            });
        }
    };

    let mut refused = None;
    if let Some(hook) = input.on_started {
        if let Err(reason) = hook(child.id()) {
            let _ = child.kill();
            refused = Some(reason);
        }
    }

    // The output of the command is relayed, not inherited. A sandbox that holds the
    // file of the caller writes at an offset of its own and would overwrite what
    // the caller wrote to the same file.
    let relay_out = child.stdout.take().map(|mut from| {
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut from, &mut std::io::stdout());
        })
    });
    let relay_err = child.stderr.take().map(|mut from| {
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut from, &mut std::io::stderr());
        })
    });

    let kill_runsc = input.runsc.to_path_buf();
    let kill_state = state.clone();
    let kill_id = id.clone();
    let (status, timed_out) = wait_child_bounded(child, input.time_limit, move |_| {
        let mut kill_cmd = runsc_command(&kill_runsc);
        kill_cmd
            .arg("--rootless")
            .arg("--ignore-cgroups")
            .arg(format!("--root={}", kill_state.display()))
            .arg("kill")
            .arg(&kill_id)
            .arg("SIGKILL");
        run_runsc_cleanup_bounded(kill_cmd);
    });
    if timed_out {
        let mut del_cmd = runsc_command(input.runsc);
        del_cmd
            .arg("--rootless")
            .arg("--ignore-cgroups")
            .arg(format!("--root={}", state.display()))
            .arg("delete")
            .arg("--force")
            .arg(&id);
        run_runsc_cleanup_bounded(del_cmd);
    }

    for relay in [relay_out, relay_err].into_iter().flatten() {
        let _ = relay.join();
    }
    {
        use std::io::Write;
        let _ = std::io::stdout().flush();
    }

    // A sandbox that never connected leaves the trace thread in accept. One
    // connection from here ends that wait: it sends no handshake.
    if !trace.is_finished() {
        if let (Ok(fd), Ok(address)) = (
            socket(AddressFamily::UNIX, SocketType::SEQPACKET, None),
            SocketAddrUnix::new(&trace_socket),
        ) {
            let _ = connect(&fd, &address);
        }
    }
    let result = trace.join().unwrap_or(TraceResult {
        events: Vec::new(),
        dropped: 0,
        complete: false,
    });

    let _ = fs::remove_dir_all(&socket_dir);
    if let Some(reason) = refused {
        return Err(RunError::Refused(reason));
    }

    let trace_points = result.events.len() as u64;
    let mut classifier = Classifier::new(plan);
    let mut deny_events = Vec::new();
    for event in result.events {
        if let Some(seen) = observation_in_cwd(event, input.cwd) {
            deny_events.extend(classifier.observe(seen));
        }
    }
    deny_events.extend(classifier.finish());

    let exit_code = if timed_out {
        EXIT_TIME_LIMIT
    } else {
        status.and_then(|s| s.code()).unwrap_or(1)
    };
    Ok(RunOutcome {
        exit_code,
        timed_out,
        deny_events,
        trace_points,
        trace_dropped: result.dropped,
        trace_complete: result.complete,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace::TraceExit;

    fn event(kind: TraceKind, errno: Option<i64>) -> TraceEvent {
        TraceEvent {
            kind,
            dropped_count: 0,
            exit: errno.map(|errno| TraceExit { result: 0, errno }),
            sysno: 0,
            pathname: "/p".to_string(),
            fd_path: String::new(),
            address: vec![2, 0],
            process_name: "sh".to_string(),
            container_id: String::new(),
            thread_group_id: 5,
        }
    }

    fn plan_with(mounts: Vec<(&str, MountMode)>) -> SandboxPlan {
        SandboxPlan {
            profile_id: "test".to_string(),
            record_digest: String::new(),
            compiled_runtime: false,
            mounts: mounts
                .into_iter()
                .map(|(path, mode)| aep_caw_policy::plan::PlanMount {
                    path: path.to_string(),
                    mode,
                    exec: false,
                    rule: "rule".to_string(),
                })
                .collect(),
            programs: Vec::new(),
            trees: Vec::new(),
            routes: Vec::new(),
            digest: String::new(),
        }
    }

    #[test]
    fn a_link_in_the_place_of_a_mount_source_refuses_the_run() {
        let base = fs::canonicalize(std::env::temp_dir()).expect("temp");
        let dir = base.join(format!("caw-pin-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for name in ["project", "project/docs", "project/.secrets", "outside"] {
            fs::create_dir_all(dir.join(name)).expect("folder");
        }
        let path = |name: &str| dir.join(name).to_string_lossy().into_owned();
        let (project, docs, secrets) = (
            path("project"),
            path("project/docs"),
            path("project/.secrets"),
        );

        let plan = plan_with(vec![
            (&project, MountMode::ReadWrite),
            (&secrets, MountMode::Mask),
            (&docs, MountMode::ReadOnly),
        ]);
        let masks = check_mount_sources(&plan).expect("real folders pass");
        assert_eq!(masks.into_iter().collect::<Vec<_>>(), vec![secrets.clone()]);

        // The docs folder is replaced by a link to a folder outside of the plan.
        fs::remove_dir(&docs).expect("remove");
        std::os::unix::fs::symlink(dir.join("outside"), &docs).expect("link");
        assert!(matches!(check_mount_sources(&plan), Err(RunError::MountSource(p)) if p == docs));

        // A missing source refuses too.
        fs::remove_file(&docs).expect("remove link");
        assert!(matches!(check_mount_sources(&plan), Err(RunError::MountSource(p)) if p == docs));
        fs::create_dir(&docs).expect("folder");

        // A link in the place of a mask refuses the run (O_NOFOLLOW protection).
        fs::remove_dir(&secrets).expect("remove");
        std::os::unix::fs::symlink(dir.join("outside"), &secrets).expect("link");
        assert!(matches!(
            check_mount_sources(&plan),
            Err(RunError::MountSource(p)) if p == secrets
        ));
        // A regular file in the place of a mask is classified for /dev/null bind masking.
        fs::remove_file(&secrets).expect("remove link");
        fs::write(&secrets, "secret-token").expect("write file");
        let classified = check_mount_sources_classified(&plan).expect("file mask passes");
        assert!(classified.files.contains(&secrets));
        assert!(!classified.dirs.contains(&secrets));

        // A link on the way to a source refuses the run.
        std::os::unix::fs::symlink(&project, dir.join("alias")).expect("link");
        let through_alias = path("alias/docs");
        let aliased = plan_with(vec![(&through_alias, MountMode::ReadOnly)]);
        assert!(matches!(
            check_mount_sources(&aliased),
            Err(RunError::MountSource(_))
        ));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn the_socket_folder_is_new_short_and_private() {
        use std::os::unix::fs::PermissionsExt;
        let one = short_private_dir().expect("creates");
        let two = short_private_dir().expect("creates");
        assert_ne!(one, two);
        assert!(one.join("trace.sock").to_string_lossy().len() < 100);
        assert_eq!(
            fs::metadata(&one).expect("meta").permissions().mode() & 0o777,
            0o700
        );
        let _ = fs::remove_dir_all(one);
        let _ = fs::remove_dir_all(two);
    }

    #[test]
    fn trace_points_map_to_what_the_classifier_reads() {
        assert_eq!(
            observation(event(TraceKind::Open, Some(2))),
            Some(Observation::OpenFailed {
                path: "/p".to_string(),
                errno: 2,
                process: "sh".to_string(),
                thread_group: 5,
            })
        );
        assert_eq!(observation(event(TraceKind::Open, Some(0))), None);
        assert_eq!(observation(event(TraceKind::Open, None)), None);
        assert_eq!(
            observation(event(TraceKind::Execve, Some(0))),
            Some(Observation::ExecAsked {
                path: "/p".to_string(),
                process: "sh".to_string(),
                thread_group: 5,
            })
        );
        assert_eq!(
            observation(event(TraceKind::ExecDone, None)),
            Some(Observation::ExecLoaded { thread_group: 5 })
        );
        assert_eq!(
            observation(event(TraceKind::Connect, Some(101))),
            Some(Observation::ConnectFailed {
                address: vec![2, 0],
                errno: 101,
                process: "sh".to_string(),
                thread_group: 5,
            })
        );
        assert_eq!(observation(event(TraceKind::Connect, Some(0))), None);
        assert_eq!(observation(event(TraceKind::Other(9), Some(1))), None);
    }

    #[test]
    fn relative_trace_paths_resolve_against_fd_path_or_cwd() {
        let mut rel = event(TraceKind::Open, Some(13));
        rel.pathname = String::from(".ssh/id_rsa");
        rel.fd_path = String::from("/home/agent");
        assert_eq!(
            observation_in_cwd(rel, "/work"),
            Some(Observation::OpenFailed {
                path: "/home/agent/.ssh/id_rsa".to_string(),
                errno: 13,
                process: "sh".to_string(),
                thread_group: 5,
            })
        );
        let mut rel_cwd = event(TraceKind::Open, Some(13));
        rel_cwd.pathname = String::from("../.secrets/key");
        rel_cwd.fd_path = String::new();
        assert_eq!(
            observation_in_cwd(rel_cwd, "/home/agent/project"),
            Some(Observation::OpenFailed {
                path: "/home/agent/.secrets/key".to_string(),
                errno: 13,
                process: "sh".to_string(),
                thread_group: 5,
            })
        );
    }
}
