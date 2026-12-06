//! Runs the TLC model checker on one TLA+ model (`.tla` or literate `.tla.md`)
//! with its sibling `.cfg` configuration.
//!
//! TLC is found in this order: the program that `AEP_TLA_TLC` names, `tlc` or
//! `tlc2` on PATH, then `java` on PATH with the jar that `AEP_TLA_TLC_JAR` or
//! `TLA2TOOLS_JAR` names, `/opt/tla/tla2tools.jar` or
//! `/usr/share/java/tla2tools.jar`.

use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

static RUN_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TlcMetrics {
    pub states_generated: Option<u64>,
    pub distinct_states: Option<u64>,
    pub depth: Option<u64>,
    pub duration_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// TLC explored every reachable state and found no violation.
    Pass(TlcMetrics),
    /// No TLC program could be found.
    Missing,
    /// TLC ran and did not pass. The reason names the class of the failure.
    Fail(&'static str),
}

impl Outcome {
    pub fn is_pass(&self) -> bool {
        matches!(self, Outcome::Pass(_))
    }

    pub fn metrics(&self) -> Option<TlcMetrics> {
        match self {
            Outcome::Pass(m) => Some(*m),
            _ => None,
        }
    }
}

enum Tool {
    Bin(PathBuf),
    Jar { java: PathBuf, jar: PathBuf },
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

fn find_tool() -> Option<Tool> {
    if let Ok(raw) = std::env::var("AEP_TLA_TLC") {
        let p = PathBuf::from(raw);
        if p.is_file() {
            return Some(Tool::Bin(p));
        }
    }
    if let Some(p) = which_bin("tlc").or_else(|| which_bin("tlc2")) {
        return Some(Tool::Bin(p));
    }
    let java = which_bin("java")?;
    let named = std::env::var("AEP_TLA_TLC_JAR")
        .ok()
        .or_else(|| std::env::var("TLA2TOOLS_JAR").ok())
        .map(PathBuf::from);
    let jar = match named {
        Some(j) => j,
        None => [
            PathBuf::from("/opt/tla/tla2tools.jar"),
            PathBuf::from("/usr/share/java/tla2tools.jar"),
        ]
        .into_iter()
        .find(|p| p.is_file())?,
    };
    if !jar.is_file() {
        return None;
    }
    Some(Tool::Jar { java, jar })
}

/// True when a TLC program can be found.
pub fn available() -> bool {
    find_tool().is_some()
}

/// Extract generated states, distinct states and search depth from TLC output.
pub fn parse_metrics(text: &str, duration_ms: u64) -> TlcMetrics {
    let mut states_generated = None;
    let mut distinct_states = None;
    let mut depth = None;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.contains("states generated") && trimmed.contains("distinct states found") {
            let tokens: Vec<&str> = trimmed.split_whitespace().collect();
            for (idx, tok) in tokens.iter().enumerate() {
                if *tok == "states" && idx > 0 {
                    if let Some(next) = tokens.get(idx + 1) {
                        if next.starts_with("generated") {
                            let num = tokens[idx - 1].replace(',', "");
                            if let Ok(v) = num.parse::<u64>() {
                                states_generated = Some(v);
                            }
                        }
                    }
                }
                if *tok == "distinct" && idx > 0 {
                    let num = tokens[idx - 1].replace(',', "");
                    if let Ok(v) = num.parse::<u64>() {
                        distinct_states = Some(v);
                    }
                }
            }
        }
        if let Some(rest) = trimmed.strip_prefix("The depth of the complete state graph search is ")
        {
            let num = rest.trim_end_matches('.').replace(',', "");
            if let Ok(v) = num.parse::<u64>() {
                depth = Some(v);
            }
        }
    }

    TlcMetrics {
        states_generated,
        distinct_states,
        depth,
        duration_ms,
    }
}

/// Classify the output of one TLC run. A violation wins over every other text, so a
/// run that reports a violation never passes.
pub fn classify(success: bool, text: &str) -> Outcome {
    classify_with_duration(success, text, 0)
}

pub fn classify_with_duration(success: bool, text: &str, duration_ms: u64) -> Outcome {
    if text.contains("Deadlock reached") {
        return Outcome::Fail("tlc-deadlock");
    }
    if text.contains("Temporal properties were violated")
        || text
            .lines()
            .any(|line| line.contains("Temporal propert") && line.contains("violated"))
    {
        return Outcome::Fail("tlc-liveness");
    }
    if text.contains(" is violated") {
        return Outcome::Fail("tlc-safety");
    }
    if success && text.contains("Model checking completed. No error has been found.") {
        return Outcome::Pass(parse_metrics(text, duration_ms));
    }
    Outcome::Fail("tlc-failed")
}

/// Model check in-memory `tla_text` and `cfg_text` under module name `module`.
/// Used both for literate `.tla.md` specs and mutation tests.
pub fn check_model_text(module: &str, tla_text: &str, cfg_text: &str) -> Outcome {
    let Some(tool) = find_tool() else {
        return Outcome::Missing;
    };
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = RUN_SEQ.fetch_add(1, Ordering::Relaxed);
    let work = std::env::temp_dir().join(format!(
        "aep-tla-work-{}-{}-{seq}",
        std::process::id(),
        stamp
    ));
    let meta = work.join("meta");
    if std::fs::create_dir_all(&meta).is_err() {
        return Outcome::Fail("tlc-workdir");
    }
    let tla_name = format!("{module}.tla");
    let cfg_name = format!("{module}.cfg");
    if std::fs::write(work.join(&tla_name), tla_text).is_err()
        || std::fs::write(work.join(&cfg_name), cfg_text).is_err()
    {
        let _ = std::fs::remove_dir_all(&work);
        return Outcome::Fail("tlc-workdir");
    }
    let outcome = run_tlc_in_dir(tool, &work, &meta, &tla_name, &cfg_name);
    let _ = std::fs::remove_dir_all(&work);
    outcome
}

fn run_tlc_in_dir(tool: Tool, dir: &Path, meta: &Path, file_name: &str, cfg_name: &str) -> Outcome {
    let mut cmd = match tool {
        Tool::Bin(bin) => Command::new(bin),
        Tool::Jar { java, jar } => {
            let mut c = Command::new(java);
            c.arg("-cp").arg(jar).arg("tlc2.TLC");
            c
        }
    };
    let started = Instant::now();
    let output = cmd
        .arg("-config")
        .arg(cfg_name)
        .arg("-workers")
        .arg("1")
        .arg("-cleanup")
        .arg("-metadir")
        .arg(meta)
        .arg(file_name)
        .current_dir(dir)
        .stdin(Stdio::null())
        .output();
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let Ok(output) = output else {
        return Outcome::Fail("tlc-exec");
    };
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push('\n');
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    classify_with_duration(output.status.success(), &text, duration_ms)
}

/// Model check `tla` (`.tla` or `.tla.md`) with an explicit `.cfg` file.
pub fn check_model_with_cfg(tla: &Path, cfg: &Path) -> Outcome {
    let Ok(raw) = std::fs::read_to_string(tla) else {
        return Outcome::Fail("tlc-path");
    };
    let Some(tla_text) = crate::extract_tla_source(tla, &raw) else {
        return Outcome::Fail("tlc-path");
    };
    let Ok(cfg_text) = std::fs::read_to_string(cfg) else {
        return Outcome::Fail("tlc-path");
    };
    let module = crate::model_stem(tla);
    check_model_text(&module, &tla_text, &cfg_text)
}

/// Model check `tla` (`.tla` or `.tla.md`) with its sibling `.cfg`.
pub fn check_model(tla: &Path) -> Outcome {
    if crate::is_literate_tla_path(tla) {
        let Ok(raw) = std::fs::read_to_string(tla) else {
            return Outcome::Fail("tlc-path");
        };
        let Some(tla_text) = crate::extract_tla_source(tla, &raw) else {
            return Outcome::Fail("tlc-path");
        };
        let cfg_path = crate::sibling_cfg_path(tla);
        let Ok(cfg_text) = std::fs::read_to_string(&cfg_path) else {
            return Outcome::Fail("tlc-path");
        };
        let module = crate::model_stem(tla);
        return check_model_text(&module, &tla_text, &cfg_text);
    }
    let Some(tool) = find_tool() else {
        return Outcome::Missing;
    };
    let Some(dir) = tla.parent() else {
        return Outcome::Fail("tlc-path");
    };
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let Some(file_name) = tla.file_name().and_then(|s| s.to_str()) else {
        return Outcome::Fail("tlc-path");
    };
    let cfg = crate::sibling_cfg_path(tla);
    let Some(cfg_name) = cfg.file_name().and_then(|s| s.to_str()) else {
        return Outcome::Fail("tlc-path");
    };
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = RUN_SEQ.fetch_add(1, Ordering::Relaxed);
    let meta = std::env::temp_dir().join(format!(
        "aep-tla-verify-{}-{}-{seq}",
        std::process::id(),
        stamp
    ));
    let outcome = run_tlc_in_dir(tool, dir, &meta, file_name, cfg_name);
    let _ = std::fs::remove_dir_all(&meta);
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn violations_never_pass() {
        let done = "Model checking completed. No error has been found.\n130 states generated, 97 distinct states found, 0 states left on queue.\nThe depth of the complete state graph search is 16.";
        assert_eq!(
            classify(true, done),
            Outcome::Pass(TlcMetrics {
                states_generated: Some(130),
                distinct_states: Some(97),
                depth: Some(16),
                duration_ms: 0,
            })
        );
        assert_eq!(classify(false, done), Outcome::Fail("tlc-failed"));
        assert_eq!(
            classify(true, &format!("Error: Deadlock reached.\n{done}")),
            Outcome::Fail("tlc-deadlock")
        );
        assert_eq!(
            classify(false, "Error: Invariant TypeOK is violated."),
            Outcome::Fail("tlc-safety")
        );
        assert_eq!(
            classify(false, "Error: Action property P is violated."),
            Outcome::Fail("tlc-safety")
        );
        assert_eq!(
            classify(false, "Error: Temporal properties were violated."),
            Outcome::Fail("tlc-liveness")
        );
        assert_eq!(
            classify(
                false,
                "Error: Temporal properties PulseEnds and DockReturns were violated."
            ),
            Outcome::Fail("tlc-liveness")
        );
        assert_eq!(classify(false, "Parse error"), Outcome::Fail("tlc-failed"));
    }
}
