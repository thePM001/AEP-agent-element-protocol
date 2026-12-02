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

/// The expected TLA+ module stem for a `.tla` or `.tla.md` path.
pub fn model_stem(path: &Path) -> String {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return String::new();
    };
    if let Some(stem) = name.strip_suffix(".tla.md") {
        return stem.to_string();
    }
    if let Some(stem) = name.strip_suffix(".tla") {
        return stem.to_string();
    }
    path.file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Path of the sibling `.cfg` file beside a `.tla` or `.tla.md` model.
pub fn sibling_cfg_path(path: &Path) -> PathBuf {
    let stem = model_stem(path);
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.join(format!("{stem}.cfg")),
        _ => PathBuf::from(format!("{stem}.cfg")),
    }
}

/// Extract TLA+ source from either a raw `.tla` file or the first fenced
/// `tla` block of a literate `.tla.md` specification.
pub fn extract_tla_source(path: &Path, raw: &str) -> Option<String> {
    if !is_literate_tla_path(path) {
        return Some(raw.to_string());
    }
    let mut in_fence = false;
    let mut out = String::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if !in_fence {
            if trimmed == "```tla" || trimmed == "```TLA" {
                in_fence = true;
            }
            continue;
        }
        if trimmed == "```" {
            return Some(out);
        }
        out.push_str(line);
        out.push('\n');
    }
    None
}

/// Remove TLA+ line comments (`\* ...`) and nested block comments (`(* ... *)`).
pub fn strip_tla_comments(tla_text: &str) -> String {
    let bytes = tla_text.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut block_depth = 0usize;

    while i < len {
        if block_depth > 0 {
            if i + 1 < len && bytes[i] == b'(' && bytes[i + 1] == b'*' {
                block_depth += 1;
                i += 2;
                continue;
            }
            if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b')' {
                block_depth -= 1;
                i += 2;
                continue;
            }
            if bytes[i] == b'\n' {
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if i + 1 < len && bytes[i] == b'(' && bytes[i + 1] == b'*' {
            block_depth = 1;
            i += 2;
            continue;
        }
        if i + 1 < len && bytes[i] == b'\\' && bytes[i + 1] == b'*' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if let Some(ch) = tla_text[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Extract operator names declared with `Name ==` or `Name(...) ==` from
/// comment-stripped TLA+ text.
pub fn defined_identifiers(stripped_tla: &str) -> HashSet<String> {
    let mut defs = HashSet::new();
    for line in stripped_tla.lines() {
        let t = line.trim();
        let Some(lhs) = t.split("==").next() else {
            continue;
        };
        if !t.contains("==") {
            continue;
        }
        let lhs = lhs.trim();
        let ident = match lhs.find('(') {
            Some(at) => lhs[..at].trim(),
            None => lhs,
        };
        if !ident.is_empty() && ident.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            defs.insert(ident.to_string());
        }
    }
    defs
}

/// The name of the first well formed `---- MODULE Name ----` line, if any.
pub fn module_name(text: &str) -> Option<String> {
    for line in text.lines() {
        let t = line.trim();
        if t.len() < 12 {
            continue;
        }
        if !t.starts_with("----") {
            continue;
        }
        if !t.ends_with("----") {
            continue;
        }
        let inner = t.trim_matches('-').trim();
        let Some(rest) = inner.strip_prefix("MODULE ") else {
            continue;
        };
        let rest = rest.trim();
        if rest.is_empty() {
            continue;
        }
        if rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Some(rest.to_string());
        }
    }
    None
}

pub fn named_module(text: &str) -> bool {
    module_name(text).is_some()
}

/// The walls a model and its configuration must pass before a model check means
/// what the public text says: the deadlock check is on, the configuration names
/// at least one invariant and one temporal property, every named specification,
/// invariant and property symbol exists in the module and the specification
/// states an uncommented fairness condition.
///
/// Returns the deny reasons, empty when the model passes every wall.
pub fn config_problems(tla_text: &str, cfg_text: Option<&str>) -> Vec<&'static str> {
    let mut problems = Vec::new();
    let Some(cfg) = cfg_text else {
        problems.push("cfg-missing");
        return problems;
    };
    let stripped = strip_tla_comments(tla_text);
    let defs = defined_identifiers(&stripped);
    let mut deadlock_on = false;
    let mut deadlock_off = false;
    let mut invariants = 0usize;
    let mut properties = 0usize;
    let mut specification = false;
    let mut referenced_symbols: Vec<String> = Vec::new();
    let mut active_list: Option<&str> = None;

    for raw_line in cfg.lines() {
        let line = match raw_line.find("\\*") {
            Some(at) => &raw_line[..at],
            None => raw_line,
        };
        let mut words = line.split_whitespace();
        let Some(key) = words.next() else {
            continue;
        };
        let value = words.next();
        match key {
            "CHECK_DEADLOCK" => {
                active_list = None;
                match value {
                    Some("TRUE") => deadlock_on = true,
                    _ => deadlock_off = true,
                }
            }
            "INVARIANT" | "INVARIANTS" => {
                active_list = Some("INVARIANT");
                if let Some(v) = value {
                    invariants += 1;
                    referenced_symbols.push(v.to_string());
                }
            }
            "PROPERTY" | "PROPERTIES" => {
                active_list = Some("PROPERTY");
                if let Some(v) = value {
                    properties += 1;
                    referenced_symbols.push(v.to_string());
                }
            }
            "SPECIFICATION" => {
                active_list = None;
                if let Some(v) = value {
                    specification = true;
                    referenced_symbols.push(v.to_string());
                }
            }
            "CONSTANT" | "CONSTANTS" | "INIT" | "NEXT" | "SYMMETRY" | "CONSTRAINT"
            | "CONSTRAINTS" | "ACTION_CONSTRAINT" | "ACTION_CONSTRAINTS" | "VIEW" | "ALIAS" => {
                active_list = None;
            }
            other => {
                if let Some(kind) = active_list {
                    if kind == "INVARIANT" {
                        invariants += 1;
                        referenced_symbols.push(other.to_string());
                    } else if kind == "PROPERTY" {
                        properties += 1;
                        referenced_symbols.push(other.to_string());
                    }
                }
            }
        }
    }
    if deadlock_off || !deadlock_on {
        problems.push("deadlock-check-off");
    }
    if !specification {
        problems.push("no-specification");
    }
    if invariants == 0 {
        problems.push("no-invariant");
    }
    if properties == 0 {
        problems.push("no-property");
    }
    if !(stripped.contains("WF_") || stripped.contains("SF_")) {
        problems.push("no-fairness");
    }
    if !defs.is_empty() && referenced_symbols.iter().any(|sym| !defs.contains(sym)) {
        problems.push("undefined-cfg-symbol");
    }
    problems
}

pub fn combined_digest_hex(tla_bytes: &[u8], cfg_bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(tla_bytes);
    hasher.update(b"\n:cfg:\n");
    hasher.update(cfg_bytes);
    let out = hasher.finalize();
    let mut s = String::with_capacity(64);
    for b in out {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn digest_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let out = hasher.finalize();
    let mut s = String::with_capacity(64);
    for b in out {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub fn audit_row(
    profile: &str,
    model: &str,
    tool: &str,
    verdict: &str,
    reason: &str,
    digest: &str,
) -> String {
    audit_row_with_metrics(profile, model, tool, verdict, reason, digest, None)
}

pub fn audit_row_with_metrics(
    profile: &str,
    model: &str,
    tool: &str,
    verdict: &str,
    reason: &str,
    digest: &str,
    metrics: Option<tlc::TlcMetrics>,
) -> String {
    let mut row = String::new();
    row.push_str("profile: ");
    row.push_str(profile);
    row.push('\n');
    row.push_str("model: ");
    row.push_str(model);
    row.push('\n');
    row.push_str("tool: ");
    row.push_str(tool);
    row.push('\n');
    row.push_str("verdict: ");
    row.push_str(verdict);
    row.push('\n');
    row.push_str("reason: ");
    row.push_str(reason);
    row.push('\n');
    row.push_str("digest: ");
    row.push_str(digest);
    row.push('\n');
    if let Some(m) = metrics {
        if let Some(sg) = m.states_generated {
            row.push_str(&format!("states_generated: {sg}\n"));
        }
        if let Some(ds) = m.distinct_states {
            row.push_str(&format!("distinct_states: {ds}\n"));
        }
        if let Some(dp) = m.depth {
            row.push_str(&format!("depth: {dp}\n"));
        }
        row.push_str(&format!("duration_ms: {}\n", m.duration_ms));
    }
    row
}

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
