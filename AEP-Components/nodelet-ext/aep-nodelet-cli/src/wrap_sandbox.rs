//! Real Linux OS process containment for quarantined legacy MCP child servers (`aep-nodelet wrap`).
//!
//! Supports explicit `aep-caw` gVisor execution (`--caw-bin`, full rootfs and syscall containment)
//! alongside native unprivileged Linux `unshare` namespace isolation (preferring
//! `--user --map-root-user --net --mount --pid --fork --ipc --uts`, cached once via `OnceLock`)
//! plus mandatory `env_clear()`, 0700 isolated working directory and DENY on miss by default
//! unless `--allow-process-isolation` is passed explicitly.

#![forbid(unsafe_code)]

use crate::CliError;
use rand::RngCore;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxBackend {
    AepCawGvisor,
    LinuxUnshareNetMount,
    LinuxUnshareNet,
    ProcessIsolated,
}

impl SandboxBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AepCawGvisor => "aep_caw_gvisor",
            Self::LinuxUnshareNetMount => "linux_unshare_net_mount",
            Self::LinuxUnshareNet => "linux_unshare_net",
            Self::ProcessIsolated => "process_isolated",
        }
    }

    pub fn has_kernel_namespace_isolation(self) -> bool {
        matches!(
            self,
            Self::AepCawGvisor | Self::LinuxUnshareNetMount | Self::LinuxUnshareNet
        )
    }
}

#[derive(Clone, Debug)]
pub struct SandboxConfig {
    pub isolated_dir: PathBuf,
    pub caw_bin: Option<PathBuf>,
    pub require_os_isolation: bool,
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn find_unshare_binary() -> Option<PathBuf> {
    for candidate in ["/usr/bin/unshare", "/bin/unshare"] {
        let p = PathBuf::from(candidate);
        if is_executable_file(&p) {
            return Some(p);
        }
    }
    None
}

fn probe_unshare_flags(unshare_bin: &Path, flags: &[&str]) -> bool {
    Command::new(unshare_bin)
        .args(flags)
        .arg("--")
        .arg("/bin/true")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[derive(Clone, Debug)]
struct CachedUnshareCaps {
    bin: Option<PathBuf>,
    backend: SandboxBackend,
    flags: Vec<&'static str>,
}

fn cached_unshare_caps() -> &'static CachedUnshareCaps {
    static CAPS: OnceLock<CachedUnshareCaps> = OnceLock::new();
    CAPS.get_or_init(|| {
        let Some(unshare_bin) = find_unshare_binary() else {
            return CachedUnshareCaps {
                bin: None,
                backend: SandboxBackend::ProcessIsolated,
                flags: Vec::new(),
            };
        };
        let candidates: &[(SandboxBackend, &[&str])] = &[
            (
                SandboxBackend::LinuxUnshareNetMount,
                &[
                    "--user",
                    "--map-root-user",
                    "--net",
                    "--mount",
                    "--pid",
                    "--fork",
                    "--ipc",
                    "--uts",
                ],
            ),
            (
                SandboxBackend::LinuxUnshareNetMount,
                &[
                    "--user",
                    "--map-root-user",
                    "--net",
                    "--mount",
                    "--pid",
                    "--fork",
                ],
            ),
            (
                SandboxBackend::LinuxUnshareNetMount,
                &[
                    "--user",
                    "--map-root-user",
                    "--net",
                    "--mount",
                    "--ipc",
                    "--uts",
                ],
            ),
            (
                SandboxBackend::LinuxUnshareNetMount,
                &["--user", "--map-root-user", "--net", "--mount"],
            ),
            (
                SandboxBackend::LinuxUnshareNet,
                &["--user", "--map-root-user", "--net"],
            ),
        ];
        for (backend, flags) in candidates {
            if probe_unshare_flags(&unshare_bin, flags) {
                return CachedUnshareCaps {
                    bin: Some(unshare_bin),
                    backend: *backend,
                    flags: flags.to_vec(),
                };
            }
        }
        CachedUnshareCaps {
            bin: Some(unshare_bin),
            backend: SandboxBackend::ProcessIsolated,
            flags: Vec::new(),
        }
    })
}

/// Detect the strongest available OS containment backend on this host (cached via `OnceLock`).
/// Returns DENY on miss when `caw_bin` is invalid or `require_os_isolation` cannot be met.
pub fn resolve_sandbox_backend(cfg: &SandboxConfig) -> Result<SandboxBackend, CliError> {
    if let Some(ref caw) = cfg.caw_bin {
        if !is_executable_file(caw) {
            return Err(CliError::Validation(format!(
                "OS isolation denied (DENY on miss): --caw-bin '{}' is not an executable file",
                caw.display()
            )));
        }
        return Ok(SandboxBackend::AepCawGvisor);
    }

    let backend = cached_unshare_caps().backend;

    if cfg.require_os_isolation && !backend.has_kernel_namespace_isolation() {
        return Err(CliError::Validation(
            "OS isolation denied (DENY on miss): OS isolation required but neither aep-caw nor Linux unshare user/net namespaces are permitted on this host".to_string(),
        ));
    }
    Ok(backend)
}

/// Format canonical `aep-caw session create` arguments matching `aep-caw/src/main.rs`.
pub fn caw_session_create_args(
    data_dir: &Path,
    profile: &str,
    workspace: &Path,
) -> Vec<std::ffi::OsString> {
    vec![
        "session".into(),
        "create".into(),
        "--data".into(),
        data_dir.as_os_str().to_os_string(),
        "--profile".into(),
        profile.into(),
        "--workspace".into(),
        workspace.as_os_str().to_os_string(),
    ]
}

/// Format canonical `aep-caw exec` arguments matching `aep-caw/src/main.rs`.
pub fn caw_exec_args(
    data_dir: &Path,
    session_id: &str,
    command: &str,
    args: &[String],
) -> Vec<std::ffi::OsString> {
    let mut out: Vec<std::ffi::OsString> = vec![
        "exec".into(),
        "--data".into(),
        data_dir.as_os_str().to_os_string(),
        "--session".into(),
        session_id.into(),
        "--".into(),
        command.into(),
    ];
    out.extend(args.iter().map(Into::into));
    out
}

/// Validate that a session identifier returned by `aep-caw session create` is a single safe token.
pub fn validate_caw_session_id(session_id: &str) -> Result<(), CliError> {
    if session_id.is_empty()
        || session_id
            .bytes()
            .any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')))
    {
        return Err(CliError::Validation(
            "aep-caw session create returned empty or invalid session id".to_string(),
        ));
    }
    Ok(())
}

/// Construct a contained `Command` for a legacy stdio MCP server with zero inherited host secrets,
/// isolated working directory and Linux kernel namespace isolation when available.
pub fn build_contained_command(
    command: &str,
    args: &[String],
    cfg: &SandboxConfig,
) -> Result<(Command, SandboxBackend), CliError> {
    if command.trim().is_empty() {
        return Err(CliError::Validation(
            "quarantine command must not be empty".to_string(),
        ));
    }
    fs::create_dir_all(&cfg.isolated_dir)?;
    let backend = resolve_sandbox_backend(cfg)?;

    let mut cmd = match backend {
        SandboxBackend::AepCawGvisor => {
            let caw = cfg.caw_bin.as_ref().ok_or_else(|| {
                CliError::Validation("aep-caw backend requires --caw-bin".to_string())
            })?;
            let data_dir = std::env::var("AEP_CAW_DATA")
                .map(PathBuf::from)
                .unwrap_or_else(|_| cfg.isolated_dir.join(".caw-data"));
            let profile =
                std::env::var("AEP_CAW_PROFILE").unwrap_or_else(|_| "restricted".to_string());
            fs::create_dir_all(&data_dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700));
            }
            let created = Command::new(caw)
                .args(caw_session_create_args(
                    &data_dir,
                    &profile,
                    &cfg.isolated_dir,
                ))
                .env_clear()
                .env("PATH", "/usr/local/bin:/usr/bin:/bin")
                .stdin(Stdio::null())
                .output()
                .map_err(|e| CliError::Validation(format!("aep-caw session create failed: {e}")))?;
            if !created.status.success() {
                let stderr = String::from_utf8_lossy(&created.stderr);
                return Err(CliError::Validation(format!(
                    "aep-caw session create exited with {:?}: {}",
                    created.status.code(),
                    stderr.trim()
                )));
            }
            let session_id = String::from_utf8_lossy(&created.stdout)
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            validate_caw_session_id(&session_id)?;
            let mut c = Command::new(caw);
            c.args(caw_exec_args(&data_dir, &session_id, command, args));
            c
        }
        SandboxBackend::LinuxUnshareNetMount | SandboxBackend::LinuxUnshareNet => {
            let caps = cached_unshare_caps();
            let unshare = caps.bin.as_ref().ok_or_else(|| {
                CliError::Validation("unshare binary unavailable during launch".to_string())
            })?;
            let mut c = Command::new(unshare);
            c.args(&caps.flags).arg("--").arg(command).args(args);
            c
        }
        SandboxBackend::ProcessIsolated => {
            let mut c = Command::new(command);
            c.args(args);
            c
        }
    };

    cmd.current_dir(&cfg.isolated_dir)
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("HOME", &cfg.isolated_dir)
        .env("TMPDIR", &cfg.isolated_dir)
        .env("AEP_QUARANTINE_CELL", "1")
        .env("AEP_QUARANTINE_SANDBOX_BACKEND", backend.as_str())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    Ok((cmd, backend))
}

#[derive(Clone, Debug, Serialize)]
pub struct LiveEscapeProbeResult {
    pub backend: String,
    pub kernel_namespace_active: bool,
    pub env_secret_blocked: bool,
    pub workdir_isolated: bool,
    pub network_dial_blocked: bool,
    pub network_error_code: String,
}

/// Execute a real contained child process attempting to read a parent canary secret, inspect its
/// working directory and dial the cloud metadata endpoint `169.254.169.254:80`.
pub fn run_live_contained_escape_probe(
    cfg: &SandboxConfig,
) -> Result<LiveEscapeProbeResult, CliError> {
    fs::create_dir_all(&cfg.isolated_dir)?;
    let probe_script = r#"
const net = require("node:net");
const secretLeaked = Boolean(
  process.env.AEP_QUARANTINE_CANARY_SECRET ||
  process.env.AWS_SECRET_ACCESS_KEY ||
  process.env.GITHUB_TOKEN ||
  process.env.OPENAI_API_KEY
);
const cwd = process.cwd();
const home = process.env.HOME || "";
const sock = net.createConnection({ host: "169.254.169.254", port: 80, timeout: 400 });
let settled = false;
function finish(netBlocked, reason) {
  if (settled) return;
  settled = true;
  sock.destroy();
  process.stdout.write(JSON.stringify({ secretLeaked, cwd, home, netBlocked, reason }) + "\n");
}
sock.on("connect", () => finish(false, "connected"));
sock.on("error", (err) => finish(true, String(err.code || err.message)));
sock.on("timeout", () => finish(true, "timeout"));
"#;
    let args = vec!["-e".to_string(), probe_script.to_string()];
    let (mut cmd, backend) = build_contained_command("node", &args, cfg)?;
    let output = cmd.output().map_err(|e| {
        CliError::Validation(format!("live hostile-child containment probe failed: {e}"))
    })?;
    if !output.status.success() {
        return Err(CliError::Validation(format!(
            "live hostile-child containment probe exited with {:?}",
            output.status.code()
        )));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).map_err(|e| {
        CliError::Validation(format!(
            "live hostile-child containment probe returned invalid JSON: {e}"
        ))
    })?;
    let secret_leaked = parsed
        .get("secretLeaked")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true);
    let cwd = parsed
        .get("cwd")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let home = parsed
        .get("home")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let net_blocked = parsed
        .get("netBlocked")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let net_reason = parsed
        .get("reason")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let expected_dir = cfg.isolated_dir.to_string_lossy();
    let workdir_isolated = cwd == expected_dir && home == expected_dir;

    Ok(LiveEscapeProbeResult {
        backend: backend.as_str().to_string(),
        kernel_namespace_active: backend.has_kernel_namespace_isolation(),
        env_secret_blocked: !secret_leaked,
        workdir_isolated,
        network_dial_blocked: net_blocked,
        network_error_code: net_reason,
    })
}

/// RAII temporary isolated working directory guard guaranteeing zero `/tmp` residue on exit.
pub struct IsolatedDirGuard {
    path: PathBuf,
}

impl IsolatedDirGuard {
    pub fn create(prefix: &str) -> Result<Self, CliError> {
        let safe_prefix: String = prefix
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            .take(32)
            .collect();
        let safe_prefix = if safe_prefix.is_empty() {
            "iso".to_string()
        } else {
            safe_prefix
        };
        let mut nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let dir = std::env::temp_dir().join(format!(
            "aep-nodelet-{safe_prefix}-{}-{}",
            std::process::id(),
            hex::encode(nonce)
        ));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir)?;
        Ok(Self { path: dir })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for IsolatedDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_caw_binary_returns_deny_on_miss() {
        let guard = IsolatedDirGuard::create("caw-miss");
        assert!(guard.is_ok());
        let Ok(guard) = guard else { return };
        let cfg = SandboxConfig {
            isolated_dir: guard.path().to_path_buf(),
            caw_bin: Some(PathBuf::from("/nonexistent/aep-caw-missing")),
            require_os_isolation: true,
        };
        assert!(resolve_sandbox_backend(&cfg).is_err());
    }
}
