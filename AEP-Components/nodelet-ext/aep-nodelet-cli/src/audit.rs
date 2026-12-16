//! Pre-sign and inspect static AI-safety audit bridge over the canonical compiled `aep-scanners` binary.
//!
//! Invokes `aep-scanners repo-scan --output sarif` in a secret-stripped subprocess (zero new
//! Cargo dependencies inside the strict Track 1 `aep-nodelet-ext` isolation boundary), validates
//! the returned OASIS SARIF 2.1.0 document and enforces deterministic DENY-on-miss gating before
//! `aep-nodelet sign` can mint an ML-DSA-65 signature.

use crate::manifest::sha256_lower_hex;
use crate::CliError;
use serde::Serialize;
use serde_json::Value;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const SARIF_SCHEMA_URL: &str = "https://json.schemastore.org/sarif-2.1.0.json";
pub const SARIF_VERSION: &str = "2.1.0";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditFailThreshold {
    Hard,
    Soft,
    None,
}

impl AuditFailThreshold {
    pub fn as_str(self) -> &'static str {
        match self {
            AuditFailThreshold::Hard => "hard",
            AuditFailThreshold::Soft => "soft",
            AuditFailThreshold::None => "none",
        }
    }

    pub fn parse_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "hard" | "error" | "high" | "critical" => Some(AuditFailThreshold::Hard),
            "soft" | "warning" | "warn" | "any" | "medium" | "low" => {
                Some(AuditFailThreshold::Soft)
            }
            "none" | "off" => Some(AuditFailThreshold::None),
            _ => None,
        }
    }

    pub fn blocks(self, hard_findings: usize, soft_findings: usize) -> bool {
        match self {
            AuditFailThreshold::Hard => hard_findings > 0,
            AuditFailThreshold::Soft => hard_findings > 0 || soft_findings > 0,
            AuditFailThreshold::None => false,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct AuditFindingItem {
    pub rule_id: String,
    pub pack: String,
    pub category: String,
    pub level: String,
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub message: String,
    pub redacted: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct StaticAuditSummary {
    pub audit_root: String,
    pub scanners_binary: String,
    pub packs: Vec<String>,
    pub files_scanned: usize,
    pub hard_findings: usize,
    pub soft_findings: usize,
    pub fail_on: String,
    pub passed: bool,
    pub sarif_sha256: String,
    pub findings: Vec<AuditFindingItem>,
}

/// Resolve the source root for a manifest or project path.
pub fn resolve_audit_root(manifest_or_dir: &Path, explicit_source_dir: Option<&Path>) -> PathBuf {
    if let Some(dir) = explicit_source_dir {
        return dir.to_path_buf();
    }
    if manifest_or_dir.is_dir() {
        return manifest_or_dir.to_path_buf();
    }
    match manifest_or_dir.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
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

/// Resolve the canonical `aep-scanners` binary without invoking a shell.
/// Returns DENY-on-miss error when the binary is absent.
pub fn resolve_scanners_binary(explicit: Option<&Path>) -> Result<PathBuf, CliError> {
    if let Some(p) = explicit {
        if is_executable_file(p) {
            return Ok(p.to_path_buf());
        }
        return Err(CliError::Validation(format!(
            "static audit denied (DENY on miss): --scanners-bin '{}' is not an executable file",
            p.display()
        )));
    }

    if let Ok(env_bin) = env::var("AEP_SCANNERS_BIN") {
        let trimmed = env_bin.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if is_executable_file(&p) {
                return Ok(p);
            }
            return Err(CliError::Validation(format!(
                "static audit denied (DENY on miss): AEP_SCANNERS_BIN '{}' is not an executable file",
                p.display()
            )));
        }
    }

    if let Ok(exe) = env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            let sibling = exe_dir.join("aep-scanners");
            if is_executable_file(&sibling) {
                return Ok(sibling);
            }
            if let Some(parent_dir) = exe_dir.parent() {
                let up_sibling = parent_dir.join("aep-scanners");
                if is_executable_file(&up_sibling) {
                    return Ok(up_sibling);
                }
            }
        }
    }

    if let Ok(path_var) = env::var("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join("aep-scanners");
            if is_executable_file(&candidate) {
                return Ok(candidate);
            }
        }
    }

    Err(CliError::Validation(
        "static audit denied (DENY on miss): canonical aep-scanners binary not found on PATH, sibling target dir or AEP_SCANNERS_BIN".to_string(),
    ))
}

fn validate_and_extract_sarif(
    sarif: &Value,
    audit_root: &Path,
    scanners_binary: &Path,
    fail_on: AuditFailThreshold,
    sarif_sha256: String,
) -> Result<StaticAuditSummary, CliError> {
    if sarif.get("$schema").and_then(Value::as_str) != Some(SARIF_SCHEMA_URL) {
        return Err(CliError::Validation(
            "static audit denied (DENY on miss): invalid SARIF 2.1.0 $schema".to_string(),
        ));
    }
    if sarif.get("version").and_then(Value::as_str) != Some(SARIF_VERSION) {
        return Err(CliError::Validation(
            "static audit denied (DENY on miss): invalid SARIF version (expected 2.1.0)"
                .to_string(),
        ));
    }
    let Some(run) = sarif
        .get("runs")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
    else {
        return Err(CliError::Validation(
            "static audit denied (DENY on miss): SARIF 2.1.0 runs[0] missing".to_string(),
        ));
    };
    let Some(driver_rules) = run
        .get("tool")
        .and_then(|t| t.get("driver"))
        .and_then(|d| d.get("rules"))
        .and_then(Value::as_array)
    else {
        return Err(CliError::Validation(
            "static audit denied (DENY on miss): SARIF tool.driver.rules missing".to_string(),
        ));
    };
    let Some(results) = run.get("results").and_then(Value::as_array) else {
        return Err(CliError::Validation(
            "static audit denied (DENY on miss): SARIF results array missing".to_string(),
        ));
    };

    let inv_props = run
        .get("invocations")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|inv| inv.get("properties"))
        .and_then(Value::as_object);

    let files_scanned = inv_props
        .and_then(|p| p.get("aep.filesScanned"))
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(0);
    let packs: Vec<String> = inv_props
        .and_then(|p| p.get("aep.packs"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_else(|| {
            vec![
                "agent".to_string(),
                "iac".to_string(),
                "llmio".to_string(),
                "model".to_string(),
            ]
        });

    let mut findings = Vec::with_capacity(results.len());
    let mut hard_findings = 0usize;
    let mut soft_findings = 0usize;

    for (idx, res) in results.iter().enumerate() {
        let Some(rule_id) = res.get("ruleId").and_then(Value::as_str) else {
            return Err(CliError::Validation(format!(
                "SARIF results[{idx}] missing ruleId"
            )));
        };
        let rindex = res
            .get("ruleIndex")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(usize::MAX);
        let mapped_id = driver_rules
            .get(rindex)
            .and_then(|r| r.get("id"))
            .and_then(Value::as_str);
        if mapped_id != Some(rule_id) {
            return Err(CliError::Validation(format!(
                "SARIF results[{idx}] ruleIndex {rindex} does not match ruleId '{rule_id}'"
            )));
        }
        let level = res
            .get("level")
            .and_then(Value::as_str)
            .unwrap_or("error")
            .to_string();
        if level == "error" {
            hard_findings += 1;
        } else if level == "warning" {
            soft_findings += 1;
        }
        let message = res
            .get("message")
            .and_then(|m| m.get("text"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let phys = res
            .get("locations")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|loc| loc.get("physicalLocation"));
        let file = phys
            .and_then(|p| p.get("artifactLocation"))
            .and_then(|a| a.get("uri"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let line = phys
            .and_then(|p| p.get("region"))
            .and_then(|r| r.get("startLine"))
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(1);
        let column = phys
            .and_then(|p| p.get("region"))
            .and_then(|r| r.get("startColumn"))
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(1);
        let props = res.get("properties").and_then(Value::as_object);
        let pack = props
            .and_then(|p| p.get("aep.pack"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let category = props
            .and_then(|p| p.get("aep.category"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let redacted = props
            .and_then(|p| p.get("aep.redacted"))
            .and_then(Value::as_bool)
            .unwrap_or(false);

        findings.push(AuditFindingItem {
            rule_id: rule_id.to_string(),
            pack,
            category,
            level,
            file,
            line,
            column,
            message,
            redacted,
        });
    }

    let blocked = fail_on.blocks(hard_findings, soft_findings);
    Ok(StaticAuditSummary {
        audit_root: audit_root.display().to_string(),
        scanners_binary: scanners_binary.display().to_string(),
        packs,
        files_scanned,
        hard_findings,
        soft_findings,
        fail_on: fail_on.as_str().to_string(),
        passed: !blocked,
        sarif_sha256,
        findings,
    })
}

/// Execute the canonical compiled `aep-scanners` binary in a secret-stripped subprocess
/// and validate the returned OASIS SARIF 2.1.0 document.
pub fn run_static_audit(
    root: &Path,
    fail_on: AuditFailThreshold,
    sarif_out: Option<&Path>,
    scanners_bin_override: Option<&Path>,
) -> Result<(StaticAuditSummary, Value), CliError> {
    if !root.exists() {
        return Err(CliError::Validation(format!(
            "static audit denied (DENY on miss): audit root '{}' does not exist",
            root.display()
        )));
    }
    let scanners_bin = resolve_scanners_binary(scanners_bin_override)?;

    let mut cmd = Command::new(&scanners_bin);
    // Strip parent secrets before spawning the scanner subprocess.
    cmd.env_clear();
    if let Ok(path_val) = env::var("PATH") {
        cmd.env("PATH", path_val);
    }
    let output = cmd
        .arg("repo-scan")
        .arg(root)
        .args(["--packs", "model,llmio,agent,iac"])
        .args(["--output", "sarif"])
        .args(["--fail-on", fail_on.as_str()])
        .output()
        .map_err(|e| {
            CliError::Validation(format!(
                "static audit denied (DENY on miss): failed to execute '{}': {e}",
                scanners_bin.display()
            ))
        })?;

    let exit_code = output.status.code().unwrap_or(2);
    if exit_code != 0 && exit_code != 1 {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CliError::Validation(format!(
            "static audit denied (DENY on miss): aep-scanners exited with code {exit_code}: {}",
            stderr.trim()
        )));
    }

    let sarif: Value = serde_json::from_slice(&output.stdout).map_err(|e| {
        CliError::Validation(format!(
            "static audit denied (DENY on miss): invalid SARIF JSON from aep-scanners: {e}"
        ))
    })?;

    let sarif_pretty = serde_json::to_string_pretty(&sarif)?;
    let sarif_sha256 = sha256_lower_hex(sarif_pretty.as_bytes());
    if let Some(out_path) = sarif_out {
        fs::write(out_path, &sarif_pretty)?;
    }

    let mut summary =
        validate_and_extract_sarif(&sarif, root, &scanners_bin, fail_on, sarif_sha256)?;
    if exit_code == 1 {
        summary.passed = false;
    }
    Ok((summary, sarif))
}

/// Enforce the default DENY-on-miss pre-sign static AI-safety audit gate.
pub fn enforce_presign_static_audit(
    root: &Path,
    fail_on: AuditFailThreshold,
    sarif_out: Option<&Path>,
    scanners_bin_override: Option<&Path>,
) -> Result<StaticAuditSummary, CliError> {
    let (summary, _sarif) = run_static_audit(root, fail_on, sarif_out, scanners_bin_override)?;
    if !summary.passed {
        let preview: Vec<String> = summary
            .findings
            .iter()
            .take(5)
            .map(|f| format!("{}:{} [{}]", f.file, f.line, f.rule_id))
            .collect();
        return Err(CliError::Validation(format!(
            "pre-sign static AI-safety audit denied signing (DENY on miss): hard={} soft={} sarif_sha256={} root='{}' hits=[{}]",
            summary.hard_findings,
            summary.soft_findings,
            summary.sarif_sha256,
            summary.audit_root,
            preview.join(", ")
        )));
    }
    Ok(summary)
}
