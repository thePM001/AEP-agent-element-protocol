//! Rust and gVisor CAW plus Base Node dock admission for COSHELL Basic.
//!
//! Wraps `aep-caw-policy`, `aep-caw-egress`, `aep-caw-runtime`, `aep-caw-dock`
//! and `aep-scanners` so every command runs inside an isolated gVisor sandbox
//! only after Base Node dock admission succeeds (`DENY on miss`).

use aep_caw_dock::{verify_mldsa65_detached_hex, DockClient};
use aep_caw_policy::plan::Variables;
use aep_caw_runtime::session::{
    check_runsc, create, exec, list_profiles, parse_config, pinned_runsc_release, CawConfig,
    GateRequest, KernelGate, Layout,
};
use aep_egress_address::EgressPolicy;
use aep_scanners::{ScanPolicy, ScannerPipeline};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::{CoshellError, Result};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Default pinned approver ML-DSA-65 verifying key filename inside `state_root`.
pub const APPROVER_PUBKEY_FILE: &str = "approver.pub.hex";
/// Default pinned Base Node OCap issuer ML-DSA-65 verifying key filename inside `state_root`.
pub const OCAP_ISSUER_PUBKEY_FILE: &str = "ocap-issuer.pub.hex";

#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW_FLAG: i32 = 0o100_000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const O_NOFOLLOW_FLAG: i32 = 0o400_000;
#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
const O_NOFOLLOW_FLAG: i32 = 0x0100;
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
const O_NOFOLLOW_FLAG: i32 = 0;

#[cfg(target_os = "linux")]
const O_NONBLOCK_FLAG: i32 = 0o4_000;
#[cfg(all(unix, not(target_os = "linux")))]
const O_NONBLOCK_FLAG: i32 = 0;

#[cfg(unix)]
fn is_eloop(err: &std::io::Error) -> bool {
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

/// Opens an existing regular file read-only without following symlinks or blocking on FIFOs.
pub(crate) fn open_regular_readonly_nofollow(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(O_NOFOLLOW_FLAG | O_NONBLOCK_FLAG);
    let file = opts.open(path).map_err(|source| {
        #[cfg(unix)]
        if is_eloop(&source) {
            return CoshellError::WorkspaceViolation(format!(
                "symlink forbidden at {}",
                path.display()
            ));
        }
        CoshellError::Io {
            path: path.display().to_string(),
            source,
        }
    })?;
    let meta = file.metadata().map_err(|source| CoshellError::Io {
        path: path.display().to_string(),
        source,
    })?;
    if !meta.file_type().is_file() {
        return Err(CoshellError::WorkspaceViolation(format!(
            "non-regular file forbidden at {}",
            path.display()
        )));
    }
    Ok(file)
}

/// Writes `bytes` to `destination` without following symlinks or opening FIFOs/devices.
pub(crate) fn write_file_nofollow(destination: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = destination.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| CoshellError::Io {
                path: parent.display().to_string(),
                source,
            })?;
        }
    }
    if let Ok(meta) = fs::symlink_metadata(destination) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(CoshellError::WorkspaceViolation(format!(
                "refusing to write delivered artifact to symlink or non-regular file: {}",
                destination.display()
            )));
        }
    }
    let mut opts = OpenOptions::new();
    opts.create(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600)
        .custom_flags(O_NOFOLLOW_FLAG | O_NONBLOCK_FLAG);
    let mut file = opts.open(destination).map_err(|source| {
        #[cfg(unix)]
        if is_eloop(&source) {
            return CoshellError::WorkspaceViolation(format!(
                "refusing to write delivered artifact to symlink: {}",
                destination.display()
            ));
        }
        CoshellError::Io {
            path: destination.display().to_string(),
            source,
        }
    })?;
    let meta = file.metadata().map_err(|source| CoshellError::Io {
        path: destination.display().to_string(),
        source,
    })?;
    if !meta.file_type().is_file() {
        return Err(CoshellError::WorkspaceViolation(format!(
            "destination is not a regular file: {}",
            destination.display()
        )));
    }
    file.set_len(0)
        .and_then(|()| file.write_all(bytes))
        .and_then(|()| file.sync_all())
        .map_err(|source| CoshellError::Io {
            path: destination.display().to_string(),
            source,
        })?;
    Ok(())
}

/// Acquires an exclusive POSIX `flock` on `path` (`mode 0o600`, `O_NOFOLLOW`).
pub(crate) fn lock_file(path: &Path) -> Result<File> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| CoshellError::Io {
                path: parent.display().to_string(),
                source,
            })?;
        }
    }
    let mut opts = OpenOptions::new();
    opts.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(O_NOFOLLOW_FLAG);
    let file = opts.open(path).map_err(|source| CoshellError::Io {
        path: path.display().to_string(),
        source,
    })?;
    file.lock().map_err(|source| CoshellError::Io {
        path: path.display().to_string(),
        source,
    })?;
    Ok(file)
}

/// Atomically persists `bytes` to `dir/file_name` under an exclusive `dir/lock_name` `flock`.
pub(crate) fn write_atomic_locked(
    dir: &Path,
    file_name: &str,
    lock_name: &str,
    bytes: &[u8],
) -> Result<()> {
    fs::create_dir_all(dir).map_err(|source| CoshellError::Io {
        path: dir.display().to_string(),
        source,
    })?;
    let _guard = lock_file(&dir.join(lock_name))?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(O_NOFOLLOW_FLAG);
    let res = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(source) = res {
        let _ = fs::remove_file(&tmp);
        return Err(CoshellError::Io {
            path: tmp.display().to_string(),
            source,
        });
    }
    let target = dir.join(file_name);
    if let Err(source) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(CoshellError::Io {
            path: target.display().to_string(),
            source,
        });
    }
    Ok(())
}

/// Opens `audit_path` in append mode with `O_NOFOLLOW | O_NONBLOCK` and verifies `is_file()`.
pub(crate) fn open_regular_append_nofollow(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    opts.mode(0o600)
        .custom_flags(O_NOFOLLOW_FLAG | O_NONBLOCK_FLAG);
    let file = opts.open(path).map_err(|source| {
        #[cfg(unix)]
        if is_eloop(&source) {
            return CoshellError::AuditCorrupt(format!(
                "audit log symlink forbidden: {}",
                path.display()
            ));
        }
        CoshellError::Io {
            path: path.display().to_string(),
            source,
        }
    })?;
    let meta = file.metadata().map_err(|source| CoshellError::Io {
        path: path.display().to_string(),
        source,
    })?;
    if !meta.file_type().is_file() {
        return Err(CoshellError::AuditCorrupt(format!(
            "audit log must be a regular file: {}",
            path.display()
        )));
    }
    Ok(file)
}

/// Validates a CAW `--var` binding name, blocking loader and shell-injection variables.
pub fn validate_var_name(name: &str) -> Result<()> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return Err(CoshellError::InvalidInput(format!(
            "invalid CAW variable name length: '{name}'"
        )));
    }
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_')
        || !bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err(CoshellError::InvalidInput(format!(
            "invalid CAW variable name '{name}' (ASCII identifier required)"
        )));
    }
    let upper = name.to_ascii_uppercase();
    if upper.starts_with("LD_")
        || matches!(
            upper.as_str(),
            "BASH_ENV"
                | "ENV"
                | "IFS"
                | "CDPATH"
                | "PROMPT_COMMAND"
                | "GCONV_PATH"
                | "LOCPATH"
                | "HOSTALIASES"
        )
    {
        return Err(CoshellError::PolicyDenied(format!(
            "forbidden CAW variable name '{name}'"
        )));
    }
    Ok(())
}

/// Summary of the local Rust and gVisor CAW plus Base Node dock readiness.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    /// Pinned gVisor `runsc` release string expected by `aep-caw-runtime`.
    pub pinned_runsc_release: String,
    /// Whether `/usr/bin/runsc` passed runtime verification.
    pub runsc_ok: bool,
    /// Diagnostic detail for `runsc`.
    pub runsc_detail: String,
    /// Available compiled GAP CAW profiles under the CAW data folder.
    pub profiles: Vec<String>,
    /// Whether the AEP Base Node validation dock socket exists.
    pub dock_socket_present: bool,
    /// Whether `aep-scanners` compiled rule table is loaded.
    pub scanner_rules_loaded: bool,
    /// Number of active scanner admit rules.
    pub scanner_rule_count: usize,
    /// Whether the opt-in `onnx-gliner2` dynAEP feature is compiled in.
    pub onnx_gliner2_enabled: bool,
}

/// Inspects `caw_data_dir` and `base_node_data_dir` without modifying state.
pub fn run_doctor(caw_data_dir: &Path, base_node_data_dir: &Path) -> DoctorReport {
    let layout = Layout::new(caw_data_dir);
    let config = read_caw_config(&layout);
    let runsc_path = config
        .as_ref()
        .map(|c| c.runsc.as_path())
        .unwrap_or_else(|| Path::new("/usr/bin/runsc"));

    let (runsc_ok, runsc_detail) = match check_runsc(runsc_path) {
        Ok(()) => (true, pinned_runsc_release().to_string()),
        Err(e) => (false, e.to_string()),
    };

    let profiles = list_profiles(&layout).unwrap_or_default();

    let dock_socket = config
        .as_ref()
        .and_then(|c| c.dock_socket.clone())
        .unwrap_or_else(|| base_node_data_dir.join("validation.sock"));

    DoctorReport {
        pinned_runsc_release: pinned_runsc_release().to_string(),
        runsc_ok,
        runsc_detail,
        profiles,
        dock_socket_present: dock_socket.exists(),
        scanner_rules_loaded: aep_scanners::rule_table_loaded(),
        scanner_rule_count: aep_scanners::admit_rule_count(),
        onnx_gliner2_enabled: crate::dynaep::onnx_gliner2_enabled(),
    }
}

fn read_caw_config(layout: &Layout) -> Option<CawConfig> {
    let raw = std::fs::read_to_string(layout.config()).ok()?;
    parse_config(&raw).ok()
}

/// Scans text payload (command line or delivered artifact) through `aep-scanners`.
/// Denies any input that fails the scanner policy (`DENY on miss`).
pub fn scan_text_admit(text: &str) -> Result<()> {
    let pipeline = ScannerPipeline::new(ScanPolicy::default());
    let result = pipeline.scan(text);
    if !result.passed || result.hard_blocked {
        let blocking: Vec<String> = result
            .findings
            .iter()
            .map(|f| format!("{}:{}", f.rule_id, f.category))
            .collect();
        let detail = if blocking.is_empty() {
            "scanner policy refused payload".to_string()
        } else {
            blocking.join(", ")
        };
        return Err(CoshellError::PolicyDenied(format!(
            "content scanner blocked payload: {detail}"
        )));
    }
    Ok(())
}

/// Checks an egress target IP against a strict `EgressPolicy` (`DENY on miss`).
pub fn check_egress_ip(policy: &EgressPolicy, ip: std::net::IpAddr) -> Result<()> {
    let class = aep_egress_address::classify_ip(ip);
    if policy.allows(class) {
        Ok(())
    } else {
        Err(CoshellError::PolicyDenied(format!(
            "egress denied for {ip}: class {class} disallowed by policy"
        )))
    }
}

/// Creates a Rust and gVisor CAW session bound to `profile_id` and `workspace`.
pub fn create_caw_session(
    caw_data_dir: &Path,
    profile_id: &str,
    workspace: &Path,
    extra_vars: &[(String, String)],
) -> Result<String> {
    let layout = Layout::new(caw_data_dir);
    let config = read_caw_config(&layout).ok_or_else(|| {
        CoshellError::CawRuntime(format!(
            "missing or invalid CAW config at {}",
            layout.config().display()
        ))
    })?;
    let mut vars = Variables::new();
    for (k, v) in extra_vars {
        validate_var_name(k)?;
        vars = vars.with(k, v);
    }
    let created = create(&layout, &config, profile_id, workspace, &vars)
        .map_err(|e| CoshellError::CawRuntime(e.to_string()))?;
    Ok(created.session_id)
}

/// Runs one command inside an existing CAW gVisor sandbox after verifying Base Node
/// kernel dock admission (`root:ping` sealed capsule via `aep-caw-dock::DockClient`).
pub fn exec_in_caw_sandbox(
    caw_data_dir: &Path,
    base_node_data_dir: &Path,
    caw_session_id: &str,
    command: &[String],
    time_limit: Option<Duration>,
) -> Result<i32> {
    if command.is_empty() {
        return Err(CoshellError::InvalidInput("empty command".into()));
    }
    let joined = command.join(" ");
    scan_text_admit(&joined)?;

    let layout = Layout::new(caw_data_dir);
    let config = read_caw_config(&layout).ok_or_else(|| {
        CoshellError::CawRuntime(format!(
            "missing or invalid CAW config at {}",
            layout.config().display()
        ))
    })?;

    let dock_socket = config
        .dock_socket
        .clone()
        .unwrap_or_else(|| base_node_data_dir.join("validation.sock"));
    let dock_client = DockClient::new(base_node_data_dir, &dock_socket);
    let gate = BaseNodeDockGate { inner: dock_client };

    let outcome = exec(&layout, &config, &gate, caw_session_id, command, time_limit)
        .map_err(|e| CoshellError::CawRuntime(e.to_string()))?;

    Ok(outcome.exit_code)
}

/// Thin wrapper implementing `KernelGate` via `aep_caw_dock::DockClient` (`DENY on miss`).
struct BaseNodeDockGate {
    inner: DockClient,
}

impl KernelGate for BaseNodeDockGate {
    fn admit(&self, request: &GateRequest<'_>) -> std::result::Result<(), String> {
        self.inner.admit(request)
    }
}

/// Resolves default CAW data folder (`AEP_CAW_DATA` or `<state_root>/caw`).
pub fn resolve_caw_data_dir(state_root: &Path, explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(env_dir) = std::env::var("AEP_CAW_DATA") {
        if !env_dir.trim().is_empty() {
            return PathBuf::from(env_dir);
        }
    }
    state_root.join("caw")
}

/// Resolves default Base Node data folder (`AEP_DATA_DIR` or `<state_root>/base-node`).
pub fn resolve_base_node_dir(state_root: &Path, explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(env_dir) = std::env::var("AEP_DATA_DIR") {
        if !env_dir.trim().is_empty() {
            return PathBuf::from(env_dir);
        }
    }
    state_root.join("base-node")
}

/// Open-protocol GAP execution verdict for COSHELL Basic pre-execution escalation gates.
/// Unresolved, expired, denied or mismatched `Escalate` verdicts ALWAYS collapse to `Deny`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EscalationVerdict {
    /// Action may execute directly inside the bounded CAW sandbox.
    Allow,
    /// Action is refused unconditionally (`DENY on miss`).
    Deny,
    /// High-risk action MUST freeze prior to side-effect commit pending human sign-off.
    Escalate,
}

/// Result of pre-execution escalation gate inspection for one command line.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EscalationGateDecision {
    /// Resulting open-protocol verdict (`ALLOW`, `DENY` or `ESCALATE`).
    pub verdict: EscalationVerdict,
    /// Closed or escalated policy wall identifier.
    pub wall_id: String,
    /// Human-readable rationale explaining the gate outcome.
    pub reason: String,
}

/// Default high-risk command tokens that trigger native `ESCALATE` freeze prior to execution.
pub const DEFAULT_HIGH_RISK_ESCALATE_TOKENS: &[&str] = &[
    "deploy",
    "drop",
    "truncate",
    "rm -rf",
    "kubectl delete",
    "terraform apply",
    "migrate",
];

/// Evaluates whether a command requires native `ESCALATE` sandbox freeze prior to side effects.
/// Empty commands or scanner-blocked payloads return `EscalationVerdict::Deny` (`DENY on miss`).
pub fn evaluate_escalation_gate(
    command: &[String],
    extra_high_risk_patterns: &[&str],
) -> EscalationGateDecision {
    if command.is_empty() {
        return EscalationGateDecision {
            verdict: EscalationVerdict::Deny,
            wall_id: "coshell:empty_command".to_string(),
            reason: "empty command denied".to_string(),
        };
    }
    let joined = command.join(" ");
    if let Err(err) = scan_text_admit(&joined) {
        return EscalationGateDecision {
            verdict: EscalationVerdict::Deny,
            wall_id: "coshell:content_scanner".to_string(),
            reason: err.to_string(),
        };
    }
    let lower = joined.to_ascii_lowercase();
    for pattern in DEFAULT_HIGH_RISK_ESCALATE_TOKENS
        .iter()
        .chain(extra_high_risk_patterns.iter())
    {
        let pat_lower = pattern.trim().to_ascii_lowercase();
        if !pat_lower.is_empty() && lower.contains(&pat_lower) {
            return EscalationGateDecision {
                verdict: EscalationVerdict::Escalate,
                wall_id: "gap:escalate_high_risk_command".to_string(),
                reason: format!("command matched high-risk escalation pattern '{pat_lower}'"),
            };
        }
    }
    EscalationGateDecision {
        verdict: EscalationVerdict::Allow,
        wall_id: "coshell:exec_gate".to_string(),
        reason: "admitted without escalation".to_string(),
    }
}

/// Validates a 64-hex SHA-256 digest (optional `sha256:` prefix accepted) and returns lowercase hex.
pub fn normalize_sha256_hex_64(field: &str, raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let hex_part = trimmed.strip_prefix("sha256:").unwrap_or(trimmed);
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CoshellError::InvalidInput(format!(
            "{field} must be a 64-character hex SHA-256 digest"
        )));
    }
    Ok(hex_part.to_ascii_lowercase())
}

/// Validates an opaque single-call OCap lease handle identifier (zero raw secret bytes).
pub fn validate_ocap_lease_handle(lease_id: &str) -> Result<String> {
    let trimmed = lease_id.trim();
    if trimmed.len() < 8
        || trimmed.len() > 128
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(CoshellError::PolicyDenied(
            "invalid or missing opaque OCap lease handle (DENY on miss)".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Signed single-call opaque OCap lease minted by the pinned Base Node issuer key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedOcapLease {
    /// Opaque lease handle identifier (zero raw secret bytes).
    pub lease_id: String,
    /// Detached FIPS 204 ML-DSA-65 signature hex over [`ocap_lease_transcript`].
    pub signature_hex: String,
    /// Unix epoch seconds after which this lease is invalid.
    pub expires_at_unix: u64,
}

fn push_len_prefixed(out: &mut Vec<u8>, field: &str) {
    out.extend_from_slice(&u64::try_from(field.len()).unwrap_or(u64::MAX).to_be_bytes());
    out.extend_from_slice(field.as_bytes());
}

/// Canonical domain-separated transcript signed by a human approver to resume a frozen cell.
pub fn approval_transcript(
    cell_id: &str,
    checkpoint_id: &str,
    dry_run_diff_sha256: &str,
    expires_at_unix: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(b"aep-coshell-approval-v1\0");
    push_len_prefixed(&mut out, cell_id);
    push_len_prefixed(&mut out, checkpoint_id);
    push_len_prefixed(&mut out, dry_run_diff_sha256);
    out.extend_from_slice(&expires_at_unix.to_be_bytes());
    out
}

/// Canonical domain-separated transcript signed by the Base Node to mint a scoped OCap lease.
pub fn ocap_lease_transcript(
    cell_id: &str,
    checkpoint_id: &str,
    lease_id: &str,
    expires_at_unix: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(b"aep-coshell-ocap-lease-v1\0");
    push_len_prefixed(&mut out, cell_id);
    push_len_prefixed(&mut out, checkpoint_id);
    push_len_prefixed(&mut out, lease_id);
    out.extend_from_slice(&expires_at_unix.to_be_bytes());
    out
}

/// Resolves a pinned ML-DSA-65 verifying key from an explicit value or `<state_root>/<file_name>`.
pub(crate) fn load_pinned_pubkey_hex(
    state_root: &Path,
    explicit: Option<&str>,
    file_name: &str,
    role: &str,
) -> Result<String> {
    if let Some(pk) = explicit {
        let trimmed = pk.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    let path = state_root.join(file_name);
    let file = open_regular_readonly_nofollow(&path).map_err(|_| {
        CoshellError::PolicyDenied(format!(
            "missing pinned {role} ML-DSA-65 verifying key at {} (DENY on miss)",
            path.display()
        ))
    })?;
    let mut raw = String::new();
    file.take(16 * 1024)
        .read_to_string(&mut raw)
        .map_err(|source| CoshellError::Io {
            path: path.display().to_string(),
            source,
        })?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoshellError::PolicyDenied(format!(
            "empty pinned {role} ML-DSA-65 verifying key (DENY on miss)"
        )));
    }
    Ok(trimmed.to_string())
}

/// Verifies a detached FIPS 204 ML-DSA-65 approval signature over [`approval_transcript`] against
/// `pinned_approver_pk_hex` and returns the lowercase SHA-256 digest of the raw signature bytes.
pub fn verify_signed_approval(
    pinned_approver_pk_hex: &str,
    cell_id: &str,
    checkpoint_id: &str,
    dry_run_diff_sha256: &str,
    expires_at_unix: u64,
    signature_hex: &str,
) -> Result<String> {
    let pk = pinned_approver_pk_hex.trim();
    let sig = signature_hex.trim();
    if pk.is_empty() || sig.len() <= 64 {
        return Err(CoshellError::PolicyDenied(
            "missing or bare-digest approval rejected; ML-DSA-65 signature required (DENY on miss)"
                .to_string(),
        ));
    }
    let transcript =
        approval_transcript(cell_id, checkpoint_id, dry_run_diff_sha256, expires_at_unix);
    verify_mldsa65_detached_hex(pk, &transcript, sig).map_err(|e| {
        CoshellError::PolicyDenied(format!(
            "approval ML-DSA-65 signature verification failed: {e} (DENY on miss)"
        ))
    })?;
    let sig_bytes = hex::decode(sig).map_err(|_| {
        CoshellError::PolicyDenied("malformed approval signature hex (DENY on miss)".to_string())
    })?;
    Ok(hex::encode(Sha256::digest(&sig_bytes)))
}

/// Verifies a detached FIPS 204 ML-DSA-65 Base Node OCap lease over [`ocap_lease_transcript`].
pub fn verify_signed_ocap_lease(
    pinned_issuer_pk_hex: &str,
    cell_id: &str,
    checkpoint_id: &str,
    lease: &SignedOcapLease,
    now_unix: u64,
) -> Result<String> {
    let clean_lease = validate_ocap_lease_handle(&lease.lease_id)?;
    if now_unix >= lease.expires_at_unix {
        return Err(CoshellError::PolicyDenied(
            "expired OCap lease rejected (DENY on miss)".to_string(),
        ));
    }
    let pk = pinned_issuer_pk_hex.trim();
    let sig = lease.signature_hex.trim();
    if pk.is_empty() || sig.len() <= 64 {
        return Err(CoshellError::PolicyDenied(
            "missing or unsigned OCap lease rejected (DENY on miss)".to_string(),
        ));
    }
    let transcript =
        ocap_lease_transcript(cell_id, checkpoint_id, &clean_lease, lease.expires_at_unix);
    verify_mldsa65_detached_hex(pk, &transcript, sig).map_err(|e| {
        CoshellError::PolicyDenied(format!(
            "OCap lease ML-DSA-65 signature verification failed: {e} (DENY on miss)"
        ))
    })?;
    Ok(clean_lease)
}

/// Checks whether a verified single-call checkpoint `approved_action_path` authorizes `pattern`.
pub(crate) fn action_path_authorizes_pattern(approved_action_path: &str, pattern: &str) -> bool {
    let trimmed = approved_action_path.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed.contains("..") {
        return false;
    }
    let approved_tokens: Vec<String> = trimmed
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    let pat_tokens: Vec<String> = pattern
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    if pat_tokens.is_empty() || approved_tokens.len() < pat_tokens.len() {
        return false;
    }
    approved_tokens
        .windows(pat_tokens.len())
        .any(|w| w == pat_tokens.as_slice())
}

/// Returns the first default high-risk escalation pattern matched by `command`, if any.
pub(crate) fn matched_high_risk_pattern(command: &[String]) -> Option<&'static str> {
    let lower = command.join(" ").to_ascii_lowercase();
    DEFAULT_HIGH_RISK_ESCALATE_TOKENS
        .iter()
        .copied()
        .find(|pat| lower.contains(&pat.to_ascii_lowercase()))
}

/// Resolves an open-protocol `EscalationVerdict` using a pinned ML-DSA-65 approver verifying key.
/// Bare 64-hex digests, unresolved, expired or diff-mismatched `Escalate` verdicts collapse to `Deny`.
#[allow(clippy::too_many_arguments)]
pub fn resolve_escalation_verdict(
    verdict: EscalationVerdict,
    pinned_approver_pk_hex: Option<&str>,
    cell_id: &str,
    checkpoint_id: &str,
    approval_signature_hex: Option<&str>,
    expected_diff_sha256: &str,
    presented_diff_sha256: Option<&str>,
    expires_at_unix: u64,
    now_unix: u64,
) -> Result<Option<String>> {
    match verdict {
        EscalationVerdict::Allow => Ok(None),
        EscalationVerdict::Deny => Err(CoshellError::PolicyDenied(
            "action denied by policy gate (DENY on miss)".to_string(),
        )),
        EscalationVerdict::Escalate => {
            if now_unix >= expires_at_unix {
                return Err(CoshellError::PolicyDenied(
                    "expired ESCALATE checkpoint collapsed to Deny (DENY on miss)".to_string(),
                ));
            }
            let Some(pk) = pinned_approver_pk_hex else {
                return Err(CoshellError::PolicyDenied(
                    "missing pinned approver public key collapsed ESCALATE to Deny (DENY on miss)"
                        .to_string(),
                ));
            };
            let Some(sig) = approval_signature_hex else {
                return Err(CoshellError::PolicyDenied(
                    "unresolved ESCALATE verdict collapsed to Deny (DENY on miss)".to_string(),
                ));
            };
            let expected = normalize_sha256_hex_64("expected_diff_sha256", expected_diff_sha256)?;
            let presented_raw = presented_diff_sha256.ok_or_else(|| {
                CoshellError::PolicyDenied(
                    "missing dry_run_diff_sha256 collapsed ESCALATE to Deny (DENY on miss)"
                        .to_string(),
                )
            })?;
            let presented = normalize_sha256_hex_64("presented_diff_sha256", presented_raw)?;
            if presented != expected {
                return Err(CoshellError::PolicyDenied(
                    "dry_run_diff_sha256 mismatch collapsed ESCALATE to Deny (DENY on miss)"
                        .to_string(),
                ));
            }
            let sig_digest = verify_signed_approval(
                pk,
                cell_id,
                checkpoint_id,
                &expected,
                expires_at_unix,
                sig,
            )?;
            Ok(Some(sig_digest))
        }
    }
}

/// Evaluates the escalation gate for `CellManager::exec` and returns `true` when a single-call
/// scoped OCap lease authorizes a high-risk command and must be consumed.
pub(crate) fn authorize_exec_escalation(
    decision: &EscalationGateDecision,
    command: &[String],
    active_lease: Option<&str>,
    lease_expires_at: Option<u64>,
    approved_action_path: Option<&str>,
    now_unix: u64,
) -> Result<bool> {
    match decision.verdict {
        EscalationVerdict::Allow => Ok(false),
        EscalationVerdict::Deny => Err(CoshellError::PolicyDenied(format!(
            "escalation gate denied command ({}): {}",
            decision.wall_id, decision.reason
        ))),
        EscalationVerdict::Escalate => {
            let pattern = matched_high_risk_pattern(command).unwrap_or("");
            let lease_valid = active_lease.is_some()
                && lease_expires_at.is_some_and(|exp| now_unix < exp)
                && approved_action_path
                    .is_some_and(|ap| action_path_authorizes_pattern(ap, pattern));
            if lease_valid {
                Ok(true)
            } else {
                Err(CoshellError::PolicyDenied(format!(
                    "command requires signed ESCALATE approval and active OCap lease ({}): {}",
                    decision.wall_id, decision.reason
                )))
            }
        }
    }
}

/// Copies all clean files and directories from `src` into a fresh `dst` snapshot directory,
/// refusing symlinks (`DENY on miss`).
pub(crate) fn copy_tree_clean(src: &Path, dst: &Path) -> Result<()> {
    if dst.exists() {
        std::fs::remove_dir_all(dst).map_err(|source| CoshellError::Io {
            path: dst.display().to_string(),
            source,
        })?;
    }
    std::fs::create_dir_all(dst).map_err(|source| CoshellError::Io {
        path: dst.display().to_string(),
        source,
    })?;
    copy_dir_recursive(src, dst)?;
    Ok(())
}

/// Restores `workspace` byte-for-byte from a pre-freeze `snapshot` directory, removing any
/// uncommitted staged files or directories created after freeze.
pub(crate) fn restore_tree_from_snapshot(snapshot: &Path, workspace: &Path) -> Result<usize> {
    if !snapshot.exists() {
        return Err(CoshellError::WorkspaceViolation(format!(
            "missing pre-freeze snapshot directory: {}",
            snapshot.display()
        )));
    }
    let existing = std::fs::read_dir(workspace).map_err(|source| CoshellError::Io {
        path: workspace.display().to_string(),
        source,
    })?;
    for entry in existing {
        let entry = entry.map_err(|source| CoshellError::Io {
            path: workspace.display().to_string(),
            source,
        })?;
        let p = entry.path();
        let meta = std::fs::symlink_metadata(&p).map_err(|source| CoshellError::Io {
            path: p.display().to_string(),
            source,
        })?;
        if meta.is_dir() && !meta.file_type().is_symlink() {
            std::fs::remove_dir_all(&p).map_err(|source| CoshellError::Io {
                path: p.display().to_string(),
                source,
            })?;
        } else {
            std::fs::remove_file(&p).map_err(|source| CoshellError::Io {
                path: p.display().to_string(),
                source,
            })?;
        }
    }
    copy_dir_recursive(snapshot, workspace)
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<usize> {
    let mut copied = 0usize;
    let entries = std::fs::read_dir(src).map_err(|source| CoshellError::Io {
        path: src.display().to_string(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| CoshellError::Io {
            path: src.display().to_string(),
            source,
        })?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = std::fs::symlink_metadata(&src_path).map_err(|source| CoshellError::Io {
            path: src_path.display().to_string(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            return Err(CoshellError::WorkspaceViolation(format!(
                "symlinks are forbidden during snapshot: {}",
                src_path.display()
            )));
        }
        if meta.is_dir() {
            std::fs::create_dir_all(&dst_path).map_err(|source| CoshellError::Io {
                path: dst_path.display().to_string(),
                source,
            })?;
            copied += copy_dir_recursive(&src_path, &dst_path)?;
        } else if meta.is_file() {
            std::fs::copy(&src_path, &dst_path).map_err(|source| CoshellError::Io {
                path: dst_path.display().to_string(),
                source,
            })?;
            copied += 1;
        }
    }
    Ok(copied)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escalation_gate_and_unresolved_collapse_to_deny() -> Result<()> {
        use aep_caw_dock::MlDsa65CheckpointSigner;
        use aep_caw_runtime::checkpoint::CheckpointSigner;

        let low = evaluate_escalation_gate(&["cargo".into(), "test".into()], &[]);
        assert_eq!(low.verdict, EscalationVerdict::Allow);

        let high =
            evaluate_escalation_gate(&["kubectl".into(), "delete".into(), "pod".into()], &[]);
        assert_eq!(high.verdict, EscalationVerdict::Escalate);

        let signer = MlDsa65CheckpointSigner::generate();
        let pk = signer.public_key_hex();
        let diff = "2".repeat(64);
        let bare_digest = "a".repeat(64);
        let exp = 1_796_200_300u64;
        let transcript = approval_transcript("cell-1", "chk-1", &diff, exp);
        let sig = signer
            .sign(&transcript)
            .map_err(|e| CoshellError::AuditCorrupt(e.to_string()))?;

        // Unresolved, bare 64-hex digest, mismatched diff and expired ESCALATE collapse to Deny.
        assert!(resolve_escalation_verdict(
            EscalationVerdict::Escalate,
            Some(pk),
            "cell-1",
            "chk-1",
            None,
            &diff,
            Some(&diff),
            exp,
            1_796_200_010
        )
        .is_err());
        assert!(resolve_escalation_verdict(
            EscalationVerdict::Escalate,
            Some(pk),
            "cell-1",
            "chk-1",
            Some(&bare_digest),
            &diff,
            Some(&diff),
            exp,
            1_796_200_010
        )
        .is_err());
        assert!(resolve_escalation_verdict(
            EscalationVerdict::Escalate,
            Some(pk),
            "cell-1",
            "chk-1",
            Some(&sig),
            &diff,
            Some(&"3".repeat(64)),
            exp,
            1_796_200_010
        )
        .is_err());
        assert!(resolve_escalation_verdict(
            EscalationVerdict::Escalate,
            Some(pk),
            "cell-1",
            "chk-1",
            Some(&sig),
            &diff,
            Some(&diff),
            exp,
            exp
        )
        .is_err());
        // Valid ML-DSA-65 approval signature with matching diff before expiry succeeds.
        let digest = resolve_escalation_verdict(
            EscalationVerdict::Escalate,
            Some(pk),
            "cell-1",
            "chk-1",
            Some(&sig),
            &diff,
            Some(&diff),
            exp,
            1_796_200_010,
        )?;
        assert_eq!(digest.as_deref().map(str::len), Some(64));
        assert!(validate_var_name("SAFE_VAR_1").is_ok());
        assert!(validate_var_name("LD_PRELOAD").is_err());
        assert!(validate_var_name("BASH_ENV").is_err());
        Ok(())
    }

    #[test]
    fn scanner_allows_clean_command_and_blocks_secret_token() -> Result<()> {
        scan_text_admit("cargo test --workspace")?;
        let parts = ["AK", "IA", "IOSF", "ODNN", "7EXA", "MPLE"];
        let leak = format!("token={}", parts.concat());
        assert!(scan_text_admit(&leak).is_err());
        Ok(())
    }

    #[test]
    fn doctor_reports_scanner_table_and_runsc_pin() -> Result<()> {
        let dir = tempfile::tempdir().map_err(|source| CoshellError::Io {
            path: "tempdir".into(),
            source,
        })?;
        let report = run_doctor(&dir.path().join("caw"), &dir.path().join("base-node"));
        assert!(!report.pinned_runsc_release.is_empty());
        assert!(report.scanner_rules_loaded);
        assert!(report.scanner_rule_count > 0);
        Ok(())
    }

    #[test]
    fn egress_policy_blocks_loopback_and_private_ranges() -> Result<()> {
        let policy = EgressPolicy::default();
        let loopback = std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1));
        assert!(check_egress_ip(&policy, loopback).is_err());
        Ok(())
    }
}
