//! Lake build and Lean 4 `#print axioms` subprocess executor.
//!
//! Discovers `lake` and `lean` in deterministic priority order:
//! explicit CLI override, `AEP_LEAN_LAKE` / `AEP_LEAN_BIN`, `/opt/aep-lean/lean/bin`,
//! `PATH` (via `std::env::split_paths`) and `$HOME/.elan/bin`.
//!
//! Strict enforcement only: missing or failing Lean 4 toolchains always return
//! `DENY on miss` with zero warn or off passing fallbacks.

use crate::scanner::{parse_print_axioms_output, AxiomOutputAudit};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static PROBE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Default per-subprocess timeout in seconds for `lake build` and `lean`.
pub const DEFAULT_SUBPROCESS_TIMEOUT_SECS: u64 = 300;

/// Sensitive environment variables stripped before spawning Lean 4 subprocesses.
const STRIPPED_ENV_VARS: [&str; 11] = [
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "GITEA_TOKEN",
    "FORGE_TOKEN",
    "CEECEE_BYOK_KEK",
];

/// Verification profile for Lean 4 workspace checks.
///
/// Only strict live compilation plus `#print axioms` verification is permitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyProfile {
    Strict,
}

/// Error returned when `AEP_LEAN_PROFILE` or `--profile` carries an unsupported name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidVerifyProfile(pub String);

impl VerifyProfile {
    /// Load profile from `AEP_LEAN_PROFILE`, defaulting unconditionally to `Strict`.
    pub fn from_env() -> Result<Self, InvalidVerifyProfile> {
        let raw = std::env::var("AEP_LEAN_PROFILE").unwrap_or_default();
        Self::parse_name(&raw)
    }

    /// Parse `strict` (or empty default); refuse all non-strict profile names (`DENY on miss`).
    pub fn parse_name(raw: &str) -> Result<Self, InvalidVerifyProfile> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "strict" => Ok(Self::Strict),
            other => Err(InvalidVerifyProfile(other.to_string())),
        }
    }

    /// Canonical lowercase profile token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
        }
    }
}

/// Resolved `lake` and optional `lean` executables for Lean 4 workspace checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LakeToolchain {
    pub lake_exe: PathBuf,
    pub lean_exe: Option<PathBuf>,
}

/// Result of compiling the Lake workspace and running `#print axioms` verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LakeCheckOutcome {
    /// `lake build` and `#print axioms` passed with zero non-standard axioms.
    Passed(AxiomOutputAudit),
    /// Neither `lake` override nor host installation was found.
    MissingToolchain,
    /// Build or axiom verification failed with a concrete diagnostic reason.
    Failed {
        reason: String,
        audit: AxiomOutputAudit,
    },
}

fn locate_executable(binary_name: &str, extra_candidates: &[PathBuf]) -> Option<PathBuf> {
    for candidate in extra_candidates {
        if candidate.is_file() {
            return Some(candidate.clone());
        }
    }
    let path_var = std::env::var_os("PATH")?;
    std::env::split_paths(&path_var)
        .map(|dir| dir.join(binary_name))
        .find(|candidate| candidate.is_file())
}

/// Discover `lake` and `lean` binaries from overrides, environment or standard paths.
///
/// When an explicit `lake_override` is provided, DENY on miss without falling
/// back to ambient `PATH` binaries.
#[must_use]
pub fn discover_lake_toolchain(
    lake_override: Option<&Path>,
    lean_override: Option<&Path>,
) -> Option<LakeToolchain> {
    let lake_exe = if let Some(ov) = lake_override {
        if ov.is_file() {
            ov.to_path_buf()
        } else {
            return None;
        }
    } else {
        let mut lake_candidates = Vec::new();
        if let Ok(env_lake) = std::env::var("AEP_LEAN_LAKE") {
            if !env_lake.trim().is_empty() {
                lake_candidates.push(PathBuf::from(env_lake));
            }
        }
        lake_candidates.push(PathBuf::from("/opt/aep-lean/lean/bin/lake"));

        let mut found = locate_executable("lake", &lake_candidates);
        if found.is_none() {
            if let Ok(home) = std::env::var("HOME") {
                let elan_lake = PathBuf::from(home).join(".elan/bin/lake");
                if elan_lake.is_file() {
                    found = Some(elan_lake);
                }
            }
        }
        found?
    };

    let lean_exe = if let Some(ov) = lean_override {
        if ov.is_file() {
            Some(ov.to_path_buf())
        } else {
            return None;
        }
    } else {
        let mut lean_candidates = Vec::new();
        if let Ok(env_lean) = std::env::var("AEP_LEAN_BIN") {
            if !env_lean.trim().is_empty() {
                lean_candidates.push(PathBuf::from(env_lean));
            }
        }
        if let Some(dir) = lake_exe.parent() {
            lean_candidates.push(dir.join("lean"));
        }
        locate_executable("lean", &lean_candidates)
    };

    Some(LakeToolchain { lake_exe, lean_exe })
}

struct EphemeralLeanProbe(PathBuf);

impl Drop for EphemeralLeanProbe {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn build_axiom_probe_source(modules: &[String], theorems: &[String]) -> String {
    let mut source = String::new();
    if modules.is_empty() {
        source.push_str("import AepKernels\n");
    } else {
        for m in modules {
            source.push_str("import ");
            source.push_str(m);
            source.push('\n');
        }
    }
    for theorem in theorems {
        source.push_str("#print axioms ");
        source.push_str(theorem);
        source.push('\n');
    }
    source
}

struct BoundedOutput {
    success: bool,
    exit_code: i32,
    stdout: String,
    stderr: String,
    timed_out: bool,
}

fn run_bounded_process(
    exe: &Path,
    args: &[String],
    cwd: &Path,
    timeout_secs: u64,
) -> Result<BoundedOutput, String> {
    let bounded_secs = timeout_secs.max(1);
    let timeout_bin = locate_executable("timeout", &[PathBuf::from("/usr/bin/timeout")]);
    let mut cmd = if let Some(tb) = timeout_bin {
        let mut c = Command::new(tb);
        c.arg("--kill-after=5")
            .arg(bounded_secs.to_string())
            .arg(exe);
        c
    } else {
        Command::new(exe)
    };
    for secret in STRIPPED_ENV_VARS {
        cmd.env_remove(secret);
    }
    cmd.args(args).current_dir(cwd).stdin(Stdio::null());
    let output = cmd.output().map_err(|e| e.to_string())?;
    let exit_code = output.status.code().unwrap_or(1);
    let timed_out = exit_code == 124 || exit_code == 137;
    Ok(BoundedOutput {
        success: output.status.success(),
        exit_code,
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        timed_out,
    })
}

/// Execute `lake build` (optionally scoped to `target_modules`) followed by
/// `#print axioms` checks for every theorem listed in `theorems` with bounded
/// wall-clock subprocess timeouts and stripped secret environment variables.
/// Scratch probe files live inside `<repo_root>/target/aep-lean-verify`
/// and are removed automatically via RAII drop.
#[must_use]
pub fn execute_lake_verification_scoped(
    repo_root: &Path,
    lean_dir: &Path,
    target_modules: &[String],
    theorems: &[String],
    lake_override: Option<&Path>,
    lean_override: Option<&Path>,
    timeout_secs: u64,
) -> LakeCheckOutcome {
    let Some(toolchain) = discover_lake_toolchain(lake_override, lean_override) else {
        return LakeCheckOutcome::MissingToolchain;
    };

    let mut build_args = vec![String::from("build")];
    for m in target_modules {
        build_args.push(m.clone());
    }
    match run_bounded_process(&toolchain.lake_exe, &build_args, lean_dir, timeout_secs) {
        Ok(out) if out.success => {}
        Ok(out) if out.timed_out => {
            return LakeCheckOutcome::Failed {
                reason: format!("lake-build-timeout:secs={timeout_secs}"),
                audit: AxiomOutputAudit::default(),
            };
        }
        Ok(out) => {
            return LakeCheckOutcome::Failed {
                reason: format!(
                    "lake-build-failed:exit={}:{}{}",
                    out.exit_code,
                    out.stderr.trim(),
                    if out.stdout.trim().is_empty() {
                        String::new()
                    } else {
                        format!(" {}", out.stdout.trim())
                    }
                ),
                audit: AxiomOutputAudit::default(),
            };
        }
        Err(err) => {
            return LakeCheckOutcome::Failed {
                reason: format!("lake-spawn-error:{err}"),
                audit: AxiomOutputAudit::default(),
            };
        }
    }

    let probe_dir = repo_root.join("target").join("aep-lean-verify");
    if let Err(err) = fs::create_dir_all(&probe_dir) {
        return LakeCheckOutcome::Failed {
            reason: format!("probe-dir-error:{err}"),
            audit: AxiomOutputAudit::default(),
        };
    }

    let seq = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let probe_file = probe_dir.join(format!("axiom-probe-{}-{seq}.lean", std::process::id()));
    let _cleanup = EphemeralLeanProbe(probe_file.clone());

    let probe_body = build_axiom_probe_source(target_modules, theorems);
    if let Err(err) = fs::write(&probe_file, probe_body.as_bytes()) {
        return LakeCheckOutcome::Failed {
            reason: format!("probe-write-error:{err}"),
            audit: AxiomOutputAudit::default(),
        };
    }

    let lean_arg = toolchain
        .lean_exe
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| String::from("lean"));
    let axiom_args = vec![
        String::from("env"),
        lean_arg,
        probe_file.to_string_lossy().into_owned(),
    ];

    match run_bounded_process(&toolchain.lake_exe, &axiom_args, lean_dir, timeout_secs) {
        Ok(out) if out.timed_out => LakeCheckOutcome::Failed {
            reason: format!("axiom-audit-timeout:secs={timeout_secs}"),
            audit: AxiomOutputAudit::default(),
        },
        Ok(out) => {
            let audit = parse_print_axioms_output(&out.stdout, theorems);
            if !out.success {
                return LakeCheckOutcome::Failed {
                    reason: format!(
                        "axiom-audit-lean-failed:exit={}:{}",
                        out.exit_code,
                        out.stderr.trim()
                    ),
                    audit,
                };
            }
            if audit.disallowed_axiom_count > 0 || audit.missing_theorem_count > 0 {
                return LakeCheckOutcome::Failed {
                    reason: audit.findings.join("; "),
                    audit,
                };
            }
            LakeCheckOutcome::Passed(audit)
        }
        Err(err) => LakeCheckOutcome::Failed {
            reason: format!("axiom-audit-spawn-error:{err}"),
            audit: AxiomOutputAudit::default(),
        },
    }
}

/// Execute full workspace `lake build` followed by `#print axioms` checks.
#[must_use]
pub fn execute_lake_verification(
    repo_root: &Path,
    lean_dir: &Path,
    theorems: &[String],
    lake_override: Option<&Path>,
    lean_override: Option<&Path>,
    timeout_secs: u64,
) -> LakeCheckOutcome {
    execute_lake_verification_scoped(
        repo_root,
        lean_dir,
        &[],
        theorems,
        lake_override,
        lean_override,
        timeout_secs,
    )
}
