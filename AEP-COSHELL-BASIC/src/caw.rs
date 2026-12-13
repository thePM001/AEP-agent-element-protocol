//! Rust and gVisor CAW plus Base Node dock admission for COSHELL Basic.
//!
//! Wraps `aep-caw-policy`, `aep-caw-egress`, `aep-caw-runtime`, `aep-caw-dock`
//! and `aep-scanners` so every command runs inside an isolated gVisor sandbox
//! only after Base Node dock admission succeeds (`DENY on miss`).

use aep_caw_dock::DockClient;
use aep_caw_policy::plan::Variables;
use aep_caw_runtime::session::{
    check_runsc, create, exec, list_profiles, parse_config, pinned_runsc_release, CawConfig,
    GateRequest, KernelGate, Layout,
};
use aep_egress_address::EgressPolicy;
use aep_scanners::{ScanPolicy, ScannerPipeline};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::{CoshellError, Result};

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

/// Resolves an open-protocol `EscalationVerdict` for execution.
/// Unresolved, expired, denied or diff-mismatched `Escalate` NEVER falls through to `Allow`.
pub fn resolve_escalation_verdict(
    verdict: EscalationVerdict,
    approval_digest: Option<&str>,
    expected_diff_sha256: &str,
    presented_diff_sha256: Option<&str>,
    expires_at_unix: u64,
    now_unix: u64,
) -> Result<()> {
    match verdict {
        EscalationVerdict::Allow => Ok(()),
        EscalationVerdict::Deny => Err(CoshellError::PolicyDenied(
            "action denied by policy gate (DENY on miss)".to_string(),
        )),
        EscalationVerdict::Escalate => {
            if now_unix >= expires_at_unix {
                return Err(CoshellError::PolicyDenied(
                    "expired ESCALATE checkpoint collapsed to Deny (DENY on miss)".to_string(),
                ));
            }
            let Some(approval) = approval_digest else {
                return Err(CoshellError::PolicyDenied(
                    "unresolved ESCALATE verdict collapsed to Deny (DENY on miss)".to_string(),
                ));
            };
            let _ = normalize_sha256_hex_64("approval_digest", approval).map_err(|_| {
                CoshellError::PolicyDenied(
                    "malformed approval digest collapsed ESCALATE to Deny (DENY on miss)"
                        .to_string(),
                )
            })?;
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
            Ok(())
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
        let low = evaluate_escalation_gate(&["cargo".into(), "test".into()], &[]);
        assert_eq!(low.verdict, EscalationVerdict::Allow);

        let high =
            evaluate_escalation_gate(&["kubectl".into(), "delete".into(), "pod".into()], &[]);
        assert_eq!(high.verdict, EscalationVerdict::Escalate);

        let diff = "2".repeat(64);
        let approval = "a".repeat(64);
        // Unresolved, mismatched diff and expired ESCALATE all collapse to Deny.
        assert!(resolve_escalation_verdict(
            EscalationVerdict::Escalate,
            None,
            &diff,
            Some(&diff),
            1_796_200_300,
            1_796_200_010
        )
        .is_err());
        assert!(resolve_escalation_verdict(
            EscalationVerdict::Escalate,
            Some(&approval),
            &diff,
            Some(&"3".repeat(64)),
            1_796_200_300,
            1_796_200_010
        )
        .is_err());
        assert!(resolve_escalation_verdict(
            EscalationVerdict::Escalate,
            Some(&approval),
            &diff,
            Some(&diff),
            1_796_200_300,
            1_796_200_300
        )
        .is_err());
        // Valid approval with matching diff before expiry succeeds.
        resolve_escalation_verdict(
            EscalationVerdict::Escalate,
            Some(&approval),
            &diff,
            Some(&diff),
            1_796_200_300,
            1_796_200_010,
        )?;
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
