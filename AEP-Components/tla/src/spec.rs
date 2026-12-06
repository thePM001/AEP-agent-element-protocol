use super::*;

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

/// Discover optional paired `<Stem>_Fixed.cfg` and `<Stem>_Buggy*.cfg` vacuity
/// configurations sitting beside `path`.
pub fn sibling_vacuity_cfgs(path: &Path) -> (Option<PathBuf>, Vec<PathBuf>) {
    let stem = model_stem(path);
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let fixed_name = format!("{stem}_Fixed.cfg");
    let fixed_candidate = dir.join(&fixed_name);
    let fixed = fixed_candidate.is_file().then_some(fixed_candidate);
    let buggy_prefix = format!("{stem}_Buggy");
    let mut buggy = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if !p.is_file() {
                continue;
            }
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                if name.starts_with(&buggy_prefix) && name.ends_with(".cfg") {
                    buggy.push(p);
                }
            }
        }
    }
    buggy.sort();
    (fixed, buggy)
}

/// Extract repo-relative source file paths declared by `Models:` or `\* Models:`
/// headers in a `.tla` or `.tla.md` file.
pub fn parse_models_header(raw: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        let rest = trimmed
            .strip_prefix("\\* Models:")
            .or_else(|| trimmed.strip_prefix("Models:"));
        let Some(rest) = rest else {
            continue;
        };
        for item in rest.split(',') {
            let cleaned = item.trim().trim_matches('`');
            if !cleaned.is_empty() && seen.insert(cleaned.to_string()) {
                out.push(cleaned.to_string());
            }
        }
    }
    out
}

/// Walk upward from `start` to locate the enclosing repository root.
pub fn find_repo_root(start: &Path) -> Option<PathBuf> {
    let abs = fs::canonicalize(start).unwrap_or_else(|_| start.to_path_buf());
    let mut cur = if abs.is_file() {
        abs.parent().map(Path::to_path_buf)
    } else {
        Some(abs)
    };
    while let Some(dir) = cur {
        if dir.join("Cargo.toml").is_file() && dir.join("AEP-Components").is_dir() {
            return Some(dir);
        }
        cur = dir.parent().map(Path::to_path_buf);
    }
    None
}

/// Validate every path declared in a `Models:` header against `repo_root`.
/// Returns any invalid or missing paths; an empty vector means zero drift.
pub fn validate_models_header(raw: &str, repo_root: &Path) -> Vec<String> {
    let mut problems = Vec::new();
    for rel in parse_models_header(raw) {
        let p = Path::new(&rel);
        let invalid = p.is_absolute()
            || rel.contains('\\')
            || p.components()
                .any(|c| matches!(c, std::path::Component::ParentDir));
        if invalid {
            problems.push(format!("invalid-model-path:{rel}"));
            continue;
        }
        if !repo_root.join(p).is_file() {
            problems.push(format!("missing-model-path:{rel}"));
        }
    }
    problems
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

pub(super) fn digest_hex(bytes: &[u8]) -> String {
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
