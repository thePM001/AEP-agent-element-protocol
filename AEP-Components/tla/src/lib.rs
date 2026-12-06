use sha2::Digest;
use sha2::Sha256;
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;

pub mod apalache;
pub mod gap;
pub mod tlc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Off,
    Warn,
    Strict,
}

pub struct UnknownProfile(pub String);

impl Profile {
    pub fn from_env() -> Result<Self, UnknownProfile> {
        let raw = std::env::var("AEP_TLA_PROFILE").unwrap_or_default();
        Self::parse(&raw)
    }
    pub fn parse(raw: &str) -> Result<Self, UnknownProfile> {
        let t = raw.trim().to_ascii_lowercase();
        if t.is_empty() || t == "off" {
            return Ok(Profile::Off);
        }
        if t == "warn" {
            return Ok(Profile::Warn);
        }
        if t == "strict" {
            return Ok(Profile::Strict);
        }
        Err(UnknownProfile(t))
    }
    pub fn label(self) -> &'static str {
        if matches!(self, Profile::Off) {
            return "off";
        }
        if matches!(self, Profile::Warn) {
            return "warn";
        }
        "strict"
    }
}

/// True when `path` is a literate TLA+ document ending with `.tla.md`.
pub fn is_literate_tla_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.ends_with(".tla.md"))
}

/// True when `path` is either a raw `.tla` module or a literate `.tla.md` spec.
pub fn is_tla_model_path(path: &Path) -> bool {
    is_literate_tla_path(path) || path.extension().is_some_and(|e| e == "tla")
}

#[path = "spec.rs"]
mod spec;
pub use spec::*;

struct SummaryRow {
    model: String,
    verdict: String,
    reason: String,
    metrics: Option<tlc::TlcMetrics>,
    digest: String,
}

struct RunConfig {
    profile: Profile,
    solver: apalache::SolverKind,
    audit_path: PathBuf,
    summary_md: Option<PathBuf>,
    targets: Vec<String>,
}

fn parse_cli(args: Vec<String>) -> Result<RunConfig, (i32, String)> {
    let profile = match Profile::from_env() {
        Ok(p) => p,
        Err(UnknownProfile(raw)) => {
            return Err((
                2,
                format!("aep-tla-verify: unknown profile {raw:?}: use off, warn or strict"),
            ));
        }
    };
    let mut solver = match apalache::SolverKind::from_env() {
        Ok(s) => s,
        Err(apalache::UnknownSolver(raw)) => {
            return Err((
                2,
                format!("aep-tla-verify: unknown solver {raw:?}: use tlc, apalache or both"),
            ));
        }
    };
    let mut audit_path = std::env::var("AEP_TLA_AUDIT_PATH")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from("target")
                .join("aep-tla-verify")
                .join("audit.rec")
        });
    let mut summary_md = std::env::var("AEP_TLA_SUMMARY_MD")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let mut targets = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--audit-path" => {
                let Some(v) = args.get(i + 1) else {
                    return Err((
                        2,
                        String::from("aep-tla-verify: --audit-path needs a value"),
                    ));
                };
                audit_path = PathBuf::from(v);
                i += 2;
            }
            "--summary-md" => {
                let Some(v) = args.get(i + 1) else {
                    return Err((
                        2,
                        String::from("aep-tla-verify: --summary-md needs a value"),
                    ));
                };
                summary_md = Some(PathBuf::from(v));
                i += 2;
            }
            "--solver" => {
                let Some(v) = args.get(i + 1) else {
                    return Err((2, String::from("aep-tla-verify: --solver needs a value")));
                };
                match apalache::SolverKind::parse(v) {
                    Ok(s) => solver = s,
                    Err(apalache::UnknownSolver(raw)) => {
                        return Err((
                            2,
                            format!(
                                "aep-tla-verify: unknown solver {raw:?}: use tlc, apalache or both"
                            ),
                        ));
                    }
                }
                i += 2;
            }
            other => {
                targets.push(other.to_string());
                i += 1;
            }
        }
    }
    Ok(RunConfig {
        profile,
        solver,
        audit_path,
        summary_md,
        targets,
    })
}

/// The model and GAP files the arguments name. A path that does not exist is
/// returned in the third list, so a misspelled path denies instead of checking nothing.
fn collect_files(args: &[String]) -> (Vec<PathBuf>, Vec<PathBuf>, Vec<String>) {
    let mut models = Vec::new();
    let mut gaps = Vec::new();
    let mut missing = Vec::new();
    for a in args {
        let p = PathBuf::from(a);
        if p.is_file() {
            if p.extension().is_some_and(|e| e == "gap") {
                gaps.push(p);
            } else {
                models.push(p);
            }
        } else if p.is_dir() {
            gather_dir(&p, &mut models);
        } else {
            missing.push(a.clone());
        }
    }
    models.sort();
    gaps.sort();
    (models, gaps, missing)
}

fn gather_dir(dir: &Path, out: &mut Vec<PathBuf>) {
    let rd = match fs::read_dir(dir) {
        Ok(v) => v,
        Err(_) => return,
    };
    for ent in rd {
        let ent = match ent {
            Ok(v) => v,
            Err(_) => continue,
        };
        let p = ent.path();
        if p.is_dir() {
            gather_dir(&p, out);
        } else if is_tla_model_path(&p) {
            out.push(p);
        }
    }
}

fn write_audit(audit_path: &Path, row: &str) -> std::io::Result<()> {
    if let Some(parent) = audit_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(audit_path)?;
    f.write_all(row.as_bytes())
}

struct VerdictRow<'a> {
    model: &'a str,
    tool: &'a str,
    verdict: &'a str,
    reason: &'a str,
    digest: &'a str,
    metrics: Option<tlc::TlcMetrics>,
}

fn report(cfg: &RunConfig, summary: &mut Vec<SummaryRow>, v: VerdictRow<'_>) -> bool {
    let VerdictRow {
        model,
        tool,
        verdict,
        reason,
        digest,
        metrics,
    } = v;
    match metrics {
        Some(m) => {
            let sg = m
                .states_generated
                .map(|v| v.to_string())
                .unwrap_or_else(|| String::from("-"));
            let ds = m
                .distinct_states
                .map(|v| v.to_string())
                .unwrap_or_else(|| String::from("-"));
            let dp = m
                .depth
                .map(|v| v.to_string())
                .unwrap_or_else(|| String::from("-"));
            println!(
                "aep-tla-verify: {model} {verdict} {reason} (profile {}, states {sg}, distinct {ds}, depth {dp}, {} ms)",
                cfg.profile.label(),
                m.duration_ms
            );
        }
        None => {
            println!(
                "aep-tla-verify: {model} {verdict} {reason} (profile {})",
                cfg.profile.label()
            );
        }
    }
    summary.push(SummaryRow {
        model: model.to_string(),
        verdict: verdict.to_string(),
        reason: reason.to_string(),
        metrics,
        digest: digest.to_string(),
    });
    let row = audit_row_with_metrics(
        cfg.profile.label(),
        model,
        tool,
        verdict,
        reason,
        digest,
        metrics,
    );
    if let Err(err) = write_audit(&cfg.audit_path, &row) {
        eprintln!(
            "aep-tla-verify: audit write failed at {}: {err}",
            cfg.audit_path.display()
        );
        if cfg.profile == Profile::Strict {
            return false;
        }
    }
    true
}

fn write_summary_md(path: &Path, rows: &[SummaryRow]) -> std::io::Result<()> {
    let mut body = String::new();
    body.push_str("## AEP 2.9 TLA+ Verification Summary\n\n");
    body.push_str("| Model | Verdict | Reason | States | Distinct | Depth | Duration (ms) | Combined SHA-256 |\n");
    body.push_str("| - | - | - | - | - | - | - | - |\n");
    for r in rows {
        let (sg, ds, dp, dur) = match r.metrics {
            Some(m) => (
                m.states_generated
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| String::from("-")),
                m.distinct_states
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| String::from("-")),
                m.depth
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| String::from("-")),
                m.duration_ms.to_string(),
            ),
            None => (
                String::from("-"),
                String::from("-"),
                String::from("-"),
                String::from("-"),
            ),
        };
        let short_digest: String = r.digest.chars().take(12).collect();
        body.push_str(&format!(
            "| `{}` | {} | `{}` | {} | {} | {} | {} | `{}` |\n",
            r.model, r.verdict, r.reason, sg, ds, dp, dur, short_digest
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    f.write_all(body.as_bytes())
}

fn report_plain(
    cfg: &RunConfig,
    summary: &mut Vec<SummaryRow>,
    model: &str,
    tool: &str,
    verdict: &str,
    reason: &str,
    digest: &str,
) -> bool {
    report(
        cfg,
        summary,
        VerdictRow {
            model,
            tool,
            verdict,
            reason,
            digest,
            metrics: None,
        },
    )
}

/// Checks one model file (`.tla` or `.tla.md`). Returns true when the model passes.
fn check_model(cfg: &RunConfig, summary: &mut Vec<SummaryRow>, path: &Path) -> bool {
    let model = match path.file_name() {
        Some(n) => n.to_string_lossy().into_owned(),
        None => String::from("-"),
    };
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(_) => {
            report_plain(
                cfg,
                summary,
                &model,
                "aep-tla-verify",
                "deny",
                "read-failed",
                "-",
            );
            return false;
        }
    };
    let raw_digest = digest_hex(&bytes);
    let Ok(raw_text) = String::from_utf8(bytes) else {
        report_plain(
            cfg,
            summary,
            &model,
            "aep-tla-verify",
            "deny",
            "not-utf8",
            &raw_digest,
        );
        return false;
    };
    let Some(text) = extract_tla_source(path, &raw_text) else {
        report_plain(
            cfg,
            summary,
            &model,
            "aep-tla-verify",
            "deny",
            "malformed-literate-fence",
            &raw_digest,
        );
        return false;
    };
    let Some(name) = module_name(&text) else {
        report_plain(
            cfg,
            summary,
            &model,
            "aep-tla-verify",
            "deny",
            "malformed-module",
            &raw_digest,
        );
        return false;
    };
    let stem = model_stem(path);
    if stem != name {
        report_plain(
            cfg,
            summary,
            &model,
            "aep-tla-verify",
            "deny",
            "module-name-mismatch",
            &raw_digest,
        );
        return false;
    }
    let cfg_path = sibling_cfg_path(path);
    let cfg_bytes = fs::read(&cfg_path).ok();
    let cfg_text = cfg_bytes
        .as_ref()
        .and_then(|b| std::str::from_utf8(b).ok())
        .map(str::to_string);
    let digest = match cfg_bytes.as_deref() {
        Some(cb) => combined_digest_hex(text.as_bytes(), cb),
        None => raw_digest,
    };
    let problems = config_problems(&text, cfg_text.as_deref());
    if !problems.is_empty() {
        report_plain(
            cfg,
            summary,
            &model,
            "aep-tla-verify",
            "deny",
            &problems.join(","),
            &digest,
        );
        return false;
    }
    if !parse_models_header(&raw_text).is_empty() {
        if let Some(repo_root) = find_repo_root(path) {
            let drift = validate_models_header(&raw_text, &repo_root);
            if !drift.is_empty() {
                report_plain(
                    cfg,
                    summary,
                    &model,
                    "aep-tla-verify",
                    "deny",
                    "models-header-drift",
                    &digest,
                );
                return false;
            }
        }
    }
    if cfg.profile == Profile::Off {
        return report_plain(
            cfg,
            summary,
            &model,
            "aep-tla-verify",
            "allow",
            "l0-module",
            &digest,
        );
    }

    let mut passed = true;
    if cfg.solver.runs_tlc() {
        match tlc::check_model(path) {
            tlc::Outcome::Pass(metrics) => {
                if !report(
                    cfg,
                    summary,
                    VerdictRow {
                        model: &model,
                        tool: "tlc",
                        verdict: "allow",
                        reason: "tlc-pass",
                        digest: &digest,
                        metrics: Some(metrics),
                    },
                ) {
                    passed = false;
                }
            }
            tlc::Outcome::Missing => {
                if cfg.profile == Profile::Strict {
                    report_plain(cfg, summary, &model, "tlc", "deny", "tlc-missing", &digest);
                    passed = false;
                } else {
                    eprintln!(
                        "aep-tla-verify: warning: TLC is not installed, {model} was checked for shape only"
                    );
                    if !report_plain(cfg, summary, &model, "tlc", "allow", "tlc-missing", &digest) {
                        passed = false;
                    }
                }
            }
            tlc::Outcome::Fail(reason) => {
                report_plain(cfg, summary, &model, "tlc", "deny", reason, &digest);
                passed = false;
            }
        }
        let (fixed_cfg, buggy_cfgs) = sibling_vacuity_cfgs(path);
        if let Some(fixed_path) = fixed_cfg {
            let fixed_label = fixed_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| format!("{stem}_Fixed.cfg"));
            let fixed_bytes = fs::read(&fixed_path).ok();
            let fixed_text = fixed_bytes
                .as_ref()
                .and_then(|b| std::str::from_utf8(b).ok())
                .map(str::to_string);
            let fixed_digest = match fixed_bytes.as_deref() {
                Some(cb) => combined_digest_hex(text.as_bytes(), cb),
                None => digest.clone(),
            };
            let fixed_problems = config_problems(&text, fixed_text.as_deref());
            if !fixed_problems.is_empty() {
                report_plain(
                    cfg,
                    summary,
                    &fixed_label,
                    "aep-tla-verify",
                    "deny",
                    &fixed_problems.join(","),
                    &fixed_digest,
                );
                passed = false;
            } else {
                match tlc::check_model_with_cfg(path, &fixed_path) {
                    tlc::Outcome::Pass(metrics) => {
                        if !report(
                            cfg,
                            summary,
                            VerdictRow {
                                model: &fixed_label,
                                tool: "tlc",
                                verdict: "allow",
                                reason: "tlc-fixed-pass",
                                digest: &fixed_digest,
                                metrics: Some(metrics),
                            },
                        ) {
                            passed = false;
                        }
                    }
                    tlc::Outcome::Missing => {
                        if cfg.profile == Profile::Strict {
                            report_plain(
                                cfg,
                                summary,
                                &fixed_label,
                                "tlc",
                                "deny",
                                "tlc-missing",
                                &fixed_digest,
                            );
                            passed = false;
                        }
                    }
                    tlc::Outcome::Fail(reason) => {
                        report_plain(
                            cfg,
                            summary,
                            &fixed_label,
                            "tlc",
                            "deny",
                            reason,
                            &fixed_digest,
                        );
                        passed = false;
                    }
                }
            }
        }
        for buggy_path in buggy_cfgs {
            let buggy_label = buggy_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| format!("{stem}_Buggy.cfg"));
            let buggy_digest = match fs::read(&buggy_path) {
                Ok(cb) => combined_digest_hex(text.as_bytes(), &cb),
                Err(_) => digest.clone(),
            };
            match tlc::check_model_with_cfg(path, &buggy_path) {
                tlc::Outcome::Fail(reason) => {
                    if !report_plain(
                        cfg,
                        summary,
                        &buggy_label,
                        "tlc",
                        "allow",
                        &format!("buggy-rejected:{reason}"),
                        &buggy_digest,
                    ) {
                        passed = false;
                    }
                }
                tlc::Outcome::Pass(metrics) => {
                    report(
                        cfg,
                        summary,
                        VerdictRow {
                            model: &buggy_label,
                            tool: "tlc",
                            verdict: "deny",
                            reason: "vacuous-buggy-cfg",
                            digest: &buggy_digest,
                            metrics: Some(metrics),
                        },
                    );
                    passed = false;
                }
                tlc::Outcome::Missing => {
                    if cfg.profile == Profile::Strict {
                        report_plain(
                            cfg,
                            summary,
                            &buggy_label,
                            "tlc",
                            "deny",
                            "tlc-missing",
                            &buggy_digest,
                        );
                        passed = false;
                    }
                }
            }
        }
    }

    if cfg.solver.runs_apalache() {
        match apalache::check_model(path) {
            apalache::ApalacheOutcome::Pass => {
                if !report_plain(
                    cfg,
                    summary,
                    &model,
                    "apalache",
                    "allow",
                    "apalache-pass",
                    &digest,
                ) {
                    passed = false;
                }
            }
            apalache::ApalacheOutcome::MissingApalache => {
                if cfg.profile == Profile::Strict {
                    report_plain(
                        cfg,
                        summary,
                        &model,
                        "apalache",
                        "deny",
                        "apalache-missing",
                        &digest,
                    );
                    passed = false;
                } else {
                    eprintln!(
                        "aep-tla-verify: warning: Apalache is not installed, skipping symbolic check for {model}"
                    );
                    report_plain(
                        cfg,
                        summary,
                        &model,
                        "apalache",
                        "allow",
                        "apalache-missing",
                        &digest,
                    );
                }
            }
            apalache::ApalacheOutcome::MissingZ3 => {
                if cfg.profile == Profile::Strict {
                    report_plain(
                        cfg,
                        summary,
                        &model,
                        "apalache",
                        "deny",
                        "z3-missing",
                        &digest,
                    );
                    passed = false;
                } else {
                    eprintln!(
                        "aep-tla-verify: warning: Z3 is not installed, skipping symbolic check for {model}"
                    );
                    report_plain(
                        cfg,
                        summary,
                        &model,
                        "apalache",
                        "allow",
                        "z3-missing",
                        &digest,
                    );
                }
            }
            apalache::ApalacheOutcome::Fail(reason) => {
                report_plain(cfg, summary, &model, "apalache", "deny", reason, &digest);
                passed = false;
            }
        }
    }

    passed
}

/// Inspect a `.gap` policy for an optional `metadata.tla_plus` sibling model.
fn check_gap_policy(cfg: &RunConfig, summary: &mut Vec<SummaryRow>, gap_path: &Path) -> bool {
    let name = gap_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| String::from("-"));
    let Ok(bytes) = fs::read(gap_path) else {
        report_plain(
            cfg,
            summary,
            &name,
            "aep-tla-verify",
            "deny",
            "gap-read-failed",
            "-",
        );
        return false;
    };
    let digest = digest_hex(&bytes);
    let Ok(text) = String::from_utf8(bytes) else {
        report_plain(
            cfg,
            summary,
            &name,
            "aep-tla-verify",
            "deny",
            "gap-not-utf8",
            &digest,
        );
        return false;
    };
    let Some(rel) = gap::extract_gap_tla_plus(&text) else {
        return report_plain(
            cfg,
            summary,
            &name,
            "aep-tla-verify",
            "allow",
            "gap-no-tla-plus",
            &digest,
        );
    };
    if cfg.profile == Profile::Off {
        return report_plain(
            cfg,
            summary,
            &name,
            "aep-tla-verify",
            "allow",
            "gap-ignored-off",
            &digest,
        );
    }
    let resolved = match gap::resolve_sibling_model(gap_path, &rel) {
        Ok(p) => p,
        Err(reason) => {
            report_plain(
                cfg,
                summary,
                &name,
                "aep-tla-verify",
                "deny",
                reason,
                &digest,
            );
            return false;
        }
    };
    if !resolved.is_file() {
        if cfg.profile == Profile::Strict {
            report_plain(
                cfg,
                summary,
                &name,
                "aep-tla-verify",
                "deny",
                "gap-tla-missing",
                &digest,
            );
            return false;
        }
        eprintln!(
            "aep-tla-verify: warning: GAP sibling TLA+ file {} is missing",
            resolved.display()
        );
        return report_plain(
            cfg,
            summary,
            &name,
            "aep-tla-verify",
            "allow",
            "gap-tla-missing",
            &digest,
        );
    }
    check_model(cfg, summary, &resolved)
}

pub fn run(args: Vec<String>) -> i32 {
    let cfg = match parse_cli(args) {
        Ok(c) => c,
        Err((code, msg)) => {
            let default_audit = PathBuf::from("target")
                .join("aep-tla-verify")
                .join("audit.rec");
            let row = audit_row("unknown", "-", "aep-tla-verify", "deny", &msg, "-");
            let _ = write_audit(&default_audit, &row);
            eprintln!("{msg}");
            return code;
        }
    };
    if cfg.targets.is_empty() {
        eprintln!(
            "usage: aep-tla-verify [--audit-path PATH] [--summary-md PATH] [--solver tlc|apalache|both] <model.tla | model.tla.md | policy.gap | folder>..."
        );
        return 2;
    }
    let (models, gaps, missing) = collect_files(&cfg.targets);
    let mut summary = Vec::new();
    let mut denied = false;
    for m in &missing {
        report_plain(
            &cfg,
            &mut summary,
            m,
            "aep-tla-verify",
            "deny",
            "path-missing",
            "-",
        );
        denied = true;
    }
    if models.is_empty() && gaps.is_empty() && missing.is_empty() {
        let decision = if cfg.profile == Profile::Strict {
            denied = true;
            "deny"
        } else {
            "allow"
        };
        if !report_plain(
            &cfg,
            &mut summary,
            "-",
            "aep-tla-verify",
            decision,
            "no-files",
            "-",
        ) {
            denied = true;
        }
        return if denied { 1 } else { 0 };
    }
    for path in &models {
        if !check_model(&cfg, &mut summary, path) {
            denied = true;
        }
    }
    for gap_path in &gaps {
        if !check_gap_policy(&cfg, &mut summary, gap_path) {
            denied = true;
        }
    }
    if let Some(ref sum_path) = cfg.summary_md {
        if let Err(err) = write_summary_md(sum_path, &summary) {
            eprintln!(
                "aep-tla-verify: summary write failed at {}: {err}",
                sum_path.display()
            );
            if cfg.profile == Profile::Strict {
                denied = true;
            }
        }
    }
    if denied {
        1
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC_FAIR: &str = "---- MODULE M ----\nVARIABLES v\nInit == v = 0\nNext == v' = 1 - v\nSpec == Init /\\ [][Next]_v /\\ WF_v(Next)\nTypeOK == v \\in {0, 1}\nLive == []<>(v = 1)\n====\n";
    const CFG_GOOD: &str =
        "SPECIFICATION Spec\nINVARIANT TypeOK\nPROPERTY Live\nCHECK_DEADLOCK TRUE\n";

    #[test]
    fn profile_values() {
        assert!(Profile::parse("").ok() == Some(Profile::Off));
        assert!(Profile::parse("off").ok() == Some(Profile::Off));
        assert!(Profile::parse("warn").ok() == Some(Profile::Warn));
        assert!(Profile::parse("strict").ok() == Some(Profile::Strict));
        assert!(Profile::parse("nope").is_err());
    }

    #[test]
    fn shape_ok() {
        assert!(named_module("---- MODULE Foo ----\n"));
        assert_eq!(
            module_name("\\* note\n---- MODULE Foo_2 ----\n").as_deref(),
            Some("Foo_2")
        );
    }

    #[test]
    fn shape_bad() {
        assert!(!named_module("hello"));
        assert!(!named_module("---- MODULE ----"));
        assert!(!named_module("---- MODULE Foo-Bar ----"));
    }

    #[test]
    fn config_good_passes() {
        assert!(config_problems(SPEC_FAIR, Some(CFG_GOOD)).is_empty());
    }

    #[test]
    fn config_missing_denies() {
        assert_eq!(config_problems(SPEC_FAIR, None), vec!["cfg-missing"]);
    }

    #[test]
    fn deadlock_off_denies() {
        let cfg = CFG_GOOD.replace("CHECK_DEADLOCK TRUE", "CHECK_DEADLOCK FALSE");
        assert_eq!(
            config_problems(SPEC_FAIR, Some(&cfg)),
            vec!["deadlock-check-off"]
        );
        let absent = CFG_GOOD.replace("CHECK_DEADLOCK TRUE\n", "");
        assert_eq!(
            config_problems(SPEC_FAIR, Some(&absent)),
            vec!["deadlock-check-off"]
        );
        let both = format!("{CFG_GOOD}CHECK_DEADLOCK FALSE\n");
        assert_eq!(
            config_problems(SPEC_FAIR, Some(&both)),
            vec!["deadlock-check-off"]
        );
    }

    #[test]
    fn commented_deadlock_line_does_not_count() {
        let cfg = CFG_GOOD.replace("CHECK_DEADLOCK TRUE", "\\* CHECK_DEADLOCK TRUE");
        assert_eq!(
            config_problems(SPEC_FAIR, Some(&cfg)),
            vec!["deadlock-check-off"]
        );
    }

    #[test]
    fn commented_fairness_does_not_count() {
        let commented = "---- MODULE M ----\nVARIABLES v\nInit == v = 0\nNext == v' = 1 - v\n\\* WF_v(Next)\n(* SF_v(Next) *)\nSpec == Init /\\ [][Next]_v\nTypeOK == v \\in {0, 1}\nLive == []<>(v = 1)\n====\n";
        assert_eq!(
            config_problems(commented, Some(CFG_GOOD)),
            vec!["no-fairness"]
        );
    }

    #[test]
    fn undefined_cfg_symbol_denies() {
        let cfg = CFG_GOOD.replace("INVARIANT TypeOK", "INVARIANT MissingInv");
        assert_eq!(
            config_problems(SPEC_FAIR, Some(&cfg)),
            vec!["undefined-cfg-symbol"]
        );
    }

    #[test]
    fn liveness_needs_property_and_fairness() {
        let no_prop = CFG_GOOD.replace("PROPERTY Live\n", "");
        assert_eq!(
            config_problems(SPEC_FAIR, Some(&no_prop)),
            vec!["no-property"]
        );
        let unfair = "---- MODULE M ----\nVARIABLES v\nInit == v = 0\nNext == v' = 1 - v\nSpec == Init /\\ [][Next]_v\nTypeOK == v \\in {0, 1}\nLive == []<>(v = 1)\n====\n";
        assert_eq!(config_problems(unfair, Some(CFG_GOOD)), vec!["no-fairness"]);
    }

    #[test]
    fn invariant_and_spec_required() {
        let cfg = "PROPERTY Live\nCHECK_DEADLOCK TRUE\n";
        assert_eq!(
            config_problems(SPEC_FAIR, Some(cfg)),
            vec!["no-specification", "no-invariant"]
        );
    }

    #[test]
    fn combined_digest_changes_when_cfg_changes() {
        let d1 = combined_digest_hex(b"tla", b"CHECK_DEADLOCK TRUE\n");
        let d2 = combined_digest_hex(b"tla", b"CHECK_DEADLOCK FALSE\n");
        assert_ne!(d1, d2);
        assert_eq!(d1.len(), 64);
    }

    #[test]
    fn literate_fence_extracts_module() {
        let md = "# Spec\n\n```tla\n---- MODULE Demo ----\n====\n```\n";
        let got = extract_tla_source(Path::new("specs/Demo.tla.md"), md);
        assert_eq!(got.as_deref(), Some("---- MODULE Demo ----\n====\n"));
        assert_eq!(model_stem(Path::new("specs/Demo.tla.md")), "Demo");
        assert_eq!(
            sibling_cfg_path(Path::new("specs/Demo.tla.md")),
            PathBuf::from("specs/Demo.cfg")
        );
    }

    #[test]
    fn aep_sec_020_strict_profile_denies_empty_directory() {
        let empty =
            std::env::temp_dir().join(format!("aep-tla-empty-strict-{}", std::process::id()));
        let _ = fs::remove_dir_all(&empty);
        fs::create_dir_all(&empty).expect("create empty dir");
        let audit = empty.join("audit.rec");
        let code = run(vec![
            String::from("--profile"),
            String::from("strict"),
            String::from("--audit-path"),
            audit.display().to_string(),
            empty.display().to_string(),
        ]);
        let _ = fs::remove_dir_all(&empty);
        assert_eq!(
            code, 1,
            "strict profile must refuse empty directory with exit code 1"
        );
    }
}
