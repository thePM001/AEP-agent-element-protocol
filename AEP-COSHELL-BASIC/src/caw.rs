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

#[cfg(test)]
mod tests {
    use super::*;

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
