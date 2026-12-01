//! Optional Apalache + Z3 symbolic model checking backend (`AEP28-TLA-060`).
//!
//! Selected by `AEP_TLA_SOLVER` (`tlc`, `apalache` or `both`; default `tlc`) or
//! `--solver`. Under `off` Apalache never runs; under `warn` a missing
//! `apalache-mc` or `z3` binary logs a warning and passes; under `strict` either
//! missing tool denies the run.

use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static APALACHE_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SolverKind {
    Tlc,
    Apalache,
    Both,
}

pub struct UnknownSolver(pub String);

impl SolverKind {
    pub fn from_env() -> Result<Self, UnknownSolver> {
        let raw = std::env::var("AEP_TLA_SOLVER").unwrap_or_default();
        Self::parse(&raw)
    }

    pub fn parse(raw: &str) -> Result<Self, UnknownSolver> {
        let t = raw.trim().to_ascii_lowercase();
        if t.is_empty() || t == "tlc" {
            return Ok(SolverKind::Tlc);
        }
        if t == "apalache" {
            return Ok(SolverKind::Apalache);
        }
        if t == "both" {
            return Ok(SolverKind::Both);
        }
        Err(UnknownSolver(t))
    }

    pub fn runs_tlc(self) -> bool {
        matches!(self, SolverKind::Tlc | SolverKind::Both)
    }

    pub fn runs_apalache(self) -> bool {
        matches!(self, SolverKind::Apalache | SolverKind::Both)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApalacheOutcome {
    Pass,
    MissingApalache,
    MissingZ3,
    Fail(&'static str),
}

fn which_bin(name: &str) -> Option<PathBuf> {
    let path = std::env::var("PATH").ok()?;
    for dir in path.split(':') {
        if dir.is_empty() {
            continue;
        }
        let p = PathBuf::from(dir).join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

pub fn find_apalache() -> Option<PathBuf> {
    if let Ok(raw) = std::env::var("AEP_TLA_APALACHE") {
        let p = PathBuf::from(raw);
        if p.is_file() {
            return Some(p);
        }
    }
    which_bin("apalache-mc")
}

pub fn find_z3() -> Option<PathBuf> {
    if let Ok(raw) = std::env::var("AEP_TLA_Z3") {
        let p = PathBuf::from(raw);
        if p.is_file() {
            return Some(p);
        }
    }
    which_bin("z3")
}

pub fn classify_apalache(success: bool, text: &str) -> ApalacheOutcome {
    if text.contains("Deadlock") || text.contains("deadlock") {
        return ApalacheOutcome::Fail("apalache-deadlock");
    }
    if text.contains("Invariant") && text.contains("violated") {
        return ApalacheOutcome::Fail("apalache-safety");
    }
    if success
        && (text.contains("The outcome is: NoError") || text.contains("Checker reports no error"))
    {
        return ApalacheOutcome::Pass;
    }
    ApalacheOutcome::Fail("apalache-failed")
}

/// Run Apalache with Z3 on `tla` (`.tla` or `.tla.md`) and its sibling `.cfg`.
pub fn check_model(tla: &Path) -> ApalacheOutcome {
    let Some(apalache) = find_apalache() else {
        return ApalacheOutcome::MissingApalache;
    };
    if find_z3().is_none() {
        return ApalacheOutcome::MissingZ3;
    }
    let Ok(raw) = std::fs::read_to_string(tla) else {
        return ApalacheOutcome::Fail("apalache-path");
    };
    let Some(tla_text) = crate::extract_tla_source(tla, &raw) else {
        return ApalacheOutcome::Fail("apalache-path");
    };
    let cfg_path = crate::sibling_cfg_path(tla);
    let Ok(cfg_text) = std::fs::read_to_string(&cfg_path) else {
        return ApalacheOutcome::Fail("apalache-path");
    };
    let module = crate::model_stem(tla);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = APALACHE_SEQ.fetch_add(1, Ordering::Relaxed);
    let work = std::env::temp_dir().join(format!(
        "aep-tla-apalache-{}-{}-{seq}",
        std::process::id(),
        stamp
    ));
    if std::fs::create_dir_all(&work).is_err() {
        return ApalacheOutcome::Fail("apalache-workdir");
    }
    let tla_name = format!("{module}.tla");
    let cfg_name = format!("{module}.cfg");
    if std::fs::write(work.join(&tla_name), &tla_text).is_err()
        || std::fs::write(work.join(&cfg_name), &cfg_text).is_err()
    {
        let _ = std::fs::remove_dir_all(&work);
        return ApalacheOutcome::Fail("apalache-workdir");
    }
    let output = Command::new(apalache)
        .arg("check")
        .arg(format!("--config={cfg_name}"))
        .arg(&tla_name)
        .current_dir(&work)
        .stdin(Stdio::null())
        .output();
    let _ = std::fs::remove_dir_all(&work);
    let Ok(output) = output else {
        return ApalacheOutcome::Fail("apalache-exec");
    };
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push('\n');
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    classify_apalache(output.status.success(), &text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solver_kind_parses_valid_and_rejects_unknown() {
        assert_eq!(SolverKind::parse("").ok(), Some(SolverKind::Tlc));
        assert_eq!(SolverKind::parse("tlc").ok(), Some(SolverKind::Tlc));
        assert_eq!(
            SolverKind::parse("apalache").ok(),
            Some(SolverKind::Apalache)
        );
        assert_eq!(SolverKind::parse("both").ok(), Some(SolverKind::Both));
        assert!(SolverKind::parse("z3only").is_err());
    }

    #[test]
    fn apalache_classifier_handles_pass_and_violations() {
        assert_eq!(
            classify_apalache(true, "The outcome is: NoError"),
            ApalacheOutcome::Pass
        );
        assert_eq!(
            classify_apalache(false, "Invariant TypeOK violated"),
            ApalacheOutcome::Fail("apalache-safety")
        );
        assert_eq!(
            classify_apalache(false, "Deadlock found at step 3"),
            ApalacheOutcome::Fail("apalache-deadlock")
        );
        assert_eq!(
            classify_apalache(false, "Parse error"),
            ApalacheOutcome::Fail("apalache-failed")
        );
    }
}
