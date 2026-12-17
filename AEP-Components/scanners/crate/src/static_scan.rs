//! Pure-Rust deterministic repository static AI-safety scanner (`model`, `llmio`, `agent`, `iac`).
//!
//! Executes linear-time ReDoS-free pack automata across repository trees or `--changed-only`
//! git diffs, suppresses verified safe-guard idioms (`weights_only=True`, `SafeLoader`),
//! redacts every secret and PII token before findings leave the scanner and never relies on
//! external Crisp binaries or runtime Python.

use crate::redact::{redact_match, RedactionPolicy};
use crate::rules::{compiled_table, Severity};
use crate::static_rules::{
    static_packs_loaded, static_registry, CompiledStaticPack, CompiledStaticRule, StaticPack,
};
use crate::static_taint::scan_llmio_taint_flow;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::Instant;

pub const DEFAULT_STATIC_MAX_FILE_BYTES: usize = 1024 * 1024;
pub const DEFAULT_STATIC_MAX_FILES: usize = 10_000;
pub const DEFAULT_STATIC_MAX_FINDINGS: usize = 512;

const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    "dist",
    "build",
    ".next",
    "vendor",
    "__pycache__",
    ".venv",
    ".cargo",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FailOnThreshold {
    Hard,
    Soft,
    None,
}

impl FailOnThreshold {
    pub fn as_str(self) -> &'static str {
        match self {
            FailOnThreshold::Hard => "hard",
            FailOnThreshold::Soft => "soft",
            FailOnThreshold::None => "none",
        }
    }

    pub fn parse_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "hard" | "error" | "high" | "critical" => Some(FailOnThreshold::Hard),
            "soft" | "warning" | "warn" | "any" | "medium" | "low" => Some(FailOnThreshold::Soft),
            "none" | "off" => Some(FailOnThreshold::None),
            _ => None,
        }
    }

    pub fn blocks(self, hard_count: usize, soft_count: usize) -> bool {
        match self {
            FailOnThreshold::Hard => hard_count > 0,
            FailOnThreshold::Soft => hard_count > 0 || soft_count > 0,
            FailOnThreshold::None => false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct StaticScanConfig {
    pub packs: BTreeSet<StaticPack>,
    pub fail_on: FailOnThreshold,
    pub changed_only: bool,
    pub base_ref: Option<String>,
    pub scrub_sensitive: bool,
    pub max_file_bytes: usize,
    pub max_files: usize,
    pub max_findings: usize,
}

impl Default for StaticScanConfig {
    fn default() -> Self {
        Self {
            packs: StaticPack::ALL.into_iter().collect(),
            fail_on: FailOnThreshold::Hard,
            changed_only: false,
            base_ref: None,
            scrub_sensitive: true,
            max_file_bytes: DEFAULT_STATIC_MAX_FILE_BYTES,
            max_files: DEFAULT_STATIC_MAX_FILES,
            max_findings: DEFAULT_STATIC_MAX_FINDINGS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticFinding {
    pub rule_id: String,
    pub pack: String,
    pub category: String,
    pub severity: Severity,
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub end_column: usize,
    #[serde(rename = "match")]
    pub matched: String,
    pub snippet: String,
    pub message: String,
    pub redacted: bool,
    pub sensitivity_weight: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticScanReport {
    pub root: String,
    pub packs: Vec<String>,
    pub changed_only: bool,
    pub fail_on: String,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub hard_findings: usize,
    pub soft_findings: usize,
    pub passed: bool,
    pub blocked: bool,
    pub scan_duration_us: u64,
    pub findings: Vec<StaticFinding>,
}

fn sensitive_rule_indices() -> &'static [usize] {
    static INDICES: OnceLock<Vec<usize>> = OnceLock::new();
    INDICES.get_or_init(|| {
        compiled_table()
            .rules
            .iter()
            .enumerate()
            .filter(|(_, r)| r.redact != RedactionPolicy::None)
            .map(|(idx, _)| idx)
            .collect()
    })
}

fn non_regex_rule_set() -> &'static BTreeSet<usize> {
    static SET: OnceLock<BTreeSet<usize>> = OnceLock::new();
    SET.get_or_init(|| {
        compiled_table()
            .non_regex_rule_indices
            .iter()
            .copied()
            .collect()
    })
}

/// Scrub any secret or PII token present inside a matched substring or source snippet
/// using a cached sensitive-rule index list and RegexSet prefilter for low overhead.
pub fn scrub_sensitive_text(input: &str) -> (String, bool) {
    let table = compiled_table();
    let mut out = input.to_string();
    let mut changed = false;

    let candidate_regex_rules: Option<BTreeSet<usize>> = table.regex_set.as_ref().map(|rset| {
        rset.matches(input.as_bytes())
            .into_iter()
            .filter_map(|pat_idx| table.regex_rule_indices.get(pat_idx).copied())
            .collect()
    });
    let non_regex_set = non_regex_rule_set();

    for &idx in sensitive_rule_indices() {
        if let Some(ref hit_set) = candidate_regex_rules {
            if !hit_set.contains(&idx) && !non_regex_set.contains(&idx) {
                continue;
            }
        }
        let Some(rule) = table.rules.get(idx) else {
            continue;
        };
        let hits = rule.find_matches(&out, 8);
        if hits.is_empty() {
            continue;
        }
        for (_, matched) in hits {
            if matched.is_empty() || matched.contains("[REDACTED") {
                continue;
            }
            let replacement = redact_match(&matched, rule.redact, &rule.category);
            if replacement == matched {
                continue;
            }
            if let Some(pos) = out.find(&matched) {
                out.replace_range(pos..pos + matched.len(), &replacement);
                changed = true;
            }
        }
    }
    (out, changed)
}

fn file_eligible_for_pack(rel_path: &str, pack: StaticPack) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    let ext = file_name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");

    match pack {
        StaticPack::Model => matches!(ext, "py" | "ipynb" | "rs" | "ts" | "js" | "mjs" | "sh"),
        StaticPack::LlmIo => matches!(
            ext,
            "py" | "rs" | "ts" | "tsx" | "js" | "mjs" | "cjs" | "go" | "sh"
        ),
        StaticPack::Agent => matches!(
            ext,
            "json"
                | "yaml"
                | "yml"
                | "toml"
                | "gaplune"
                | "gap"
                | "py"
                | "ts"
                | "js"
                | "mjs"
                | "rs"
                | "env"
        ),
        StaticPack::Iac => {
            file_name.starts_with("dockerfile")
                || file_name.starts_with("containerfile")
                || file_name.starts_with("docker-compose")
                || matches!(
                    ext,
                    "yaml"
                        | "yml"
                        | "tf"
                        | "hcl"
                        | "json"
                        | "toml"
                        | "sh"
                        | "py"
                        | "env"
                        | "conf"
                        | "service"
                )
        }
    }
}

fn is_comment_only_line(trimmed: &str) -> bool {
    trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with('#')
}

fn is_suppressed_by_safeguard(rule_id: &str, matched: &str, full_line: &str) -> bool {
    match rule_id {
        "model_torch_load_unconstrained" => {
            if !full_line.contains("weights_only") {
                return false;
            }
            let compact: String = full_line
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect();
            compact.contains("weights_only=True") || compact.contains("weights_only=False")
        }
        "model_yaml_unsafe_load" => {
            if matched.contains("unsafe_load") || matched.contains("full_load") {
                return false;
            }
            full_line.contains("SafeLoader")
                || full_line.contains("CSafeLoader")
                || full_line.contains("BaseLoader")
        }
        _ => false,
    }
}

fn describe_rule_message(rule: &CompiledStaticRule) -> String {
    match rule.id.as_str() {
        "model_pickle_load" | "model_shelve_open" | "model_marshal_loads" => {
            "Unsafe Python binary deserialization can execute arbitrary code when loading untrusted model artifacts.".to_string()
        }
        "model_torch_load_weights_only_false" | "model_torch_load_unconstrained" => {
            "torch.load without weights_only=True permits arbitrary pickle code execution during checkpoint loading.".to_string()
        }
        "model_numpy_allow_pickle" => {
            "numpy.load with allow_pickle=True enables arbitrary code execution from untrusted array files.".to_string()
        }
        "model_joblib_load" => {
            "joblib.load deserializes pickle streams and permits arbitrary code execution on untrusted model files.".to_string()
        }
        "model_hf_trust_remote_code" => {
            "trust_remote_code=True executes arbitrary remote Python code fetched from model repositories.".to_string()
        }
        "model_yaml_unsafe_load" => {
            "yaml.load without SafeLoader permits arbitrary object instantiation and code execution.".to_string()
        }
        "model_keras_unsafe_load" => {
            "load_model with safe_mode=False permits arbitrary Lambda deserialization code execution.".to_string()
        }
        "llmio_shell_exec_direct" | "llmio_rust_shell_command_direct" | "llmio_subprocess_shell_true" => {
            "Unvalidated LLM output or shell=True execution flows into an OS command sink.".to_string()
        }
        "llmio_eval_exec_direct" => {
            "Unvalidated LLM output flows directly into a dynamic code evaluation sink.".to_string()
        }
        "llmio_sql_sink_direct" | "llmio_sql_fstring_interpolation" => {
            "Unvalidated LLM output flows directly into a SQL execution sink without parameterization.".to_string()
        }
        "llmio_html_sink_direct" => {
            "Unvalidated LLM output flows directly into an unsafe HTML rendering sink.".to_string()
        }
        "llmio_system_prompt_concat" => {
            "Untrusted user input is concatenated directly into a system prompt template.".to_string()
        }
        "agent_ambient_root_bypass" | "agent_unrestricted_permission_mode" => {
            "Agent configuration grants ambient root privileges or bypasses sandbox permission checks.".to_string()
        }
        "agent_wildcard_tool_or_shell_allowlist" => {
            "Agent configuration grants wildcard tool or shell command execution privileges.".to_string()
        }
        "agent_disabled_governance_check" => {
            "Agent configuration disables signature, sandbox or Admit governance verification.".to_string()
        }
        "agent_unpinned_remote_npx_tool" => {
            "Agent configuration executes an unpinned remote package runner with automatic install (-y).".to_string()
        }
        "agent_unbounded_nodelet_limits" => {
            "Extension manifest declares zero fuel, memory or timeout bounds (DENY on miss).".to_string()
        }
        "agent_hardcoded_api_secret" | "iac_plaintext_secret_env" => {
            "Hardcoded credential detected in configuration or infrastructure manifest (redacted).".to_string()
        }
        "iac_open_ai_port_wildcard_bind" | "iac_open_ingress_cidr_zero" => {
            "AI inference, vector or orchestration service binds publicly on 0.0.0.0 instead of loopback.".to_string()
        }
        "iac_privileged_container_or_host_ns" | "iac_dockerfile_root_user" => {
            "Container or Kubernetes manifest runs privileged, as root or mounts the host Docker socket.".to_string()
        }
        "iac_unauthenticated_ai_service" => {
            "AI notebook or inference service disables authentication or exposes an unauthenticated public share.".to_string()
        }
        "iac_public_model_storage_acl" => {
            "Model weight or artifact storage declares public-read or allUsers access.".to_string()
        }
        "iac_unpinned_latest_image" => {
            "Container image uses mutable :latest tag without an immutable SHA-256 digest pin.".to_string()
        }
        _ => format!("Static AI-safety violation detected for rule {}.", rule.id),
    }
}

fn collect_git_changed_files(root: &Path, base_ref: Option<&str>) -> Result<Vec<PathBuf>, String> {
    let check = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--is-inside-work-tree"])
        .output()
        .map_err(|e| format!("failed to execute git for --changed-only: {e}"))?;
    if !check.status.success() {
        return Err(format!(
            "--changed-only requires a git working tree (DENY on miss at '{}')",
            root.display()
        ));
    }

    let mut rel_paths: BTreeSet<String> = BTreeSet::new();
    if let Some(base) = base_ref {
        let diff_out = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["diff", "--name-only", "--diff-filter=ACMRTUXB", base])
            .output()
            .map_err(|e| format!("git diff failed: {e}"))?;
        if !diff_out.status.success() {
            let err = String::from_utf8_lossy(&diff_out.stderr);
            return Err(format!("git diff against '{base}' failed: {}", err.trim()));
        }
        for line in String::from_utf8_lossy(&diff_out.stdout).lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                rel_paths.insert(trimmed.to_string());
            }
        }
    }

    let status_out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["status", "--porcelain=v1", "-z"])
        .output()
        .map_err(|e| format!("git status failed: {e}"))?;
    if !status_out.status.success() {
        return Err("git status --porcelain failed (DENY on miss)".to_string());
    }
    let bytes = status_out.stdout;
    let mut parts = bytes.split(|&b| b == 0).peekable();
    while let Some(entry) = parts.next() {
        if entry.len() < 4 {
            continue;
        }
        let status = &entry[..2];
        // Skip deleted files.
        if status == b" D" || status == b"D " || status == b"DD" {
            continue;
        }
        let path_bytes = &entry[3..];
        let path_str = String::from_utf8_lossy(path_bytes).to_string();
        if status[0] == b'R' || status[0] == b'C' {
            // In -z porcelain output, rename/copy carries the original path in the next entry.
            let _ = parts.next();
        }
        if !path_str.is_empty() {
            rel_paths.insert(path_str);
        }
    }

    let mut files = Vec::new();
    for rel in rel_paths {
        let candidate = root.join(&rel);
        if candidate.is_file() {
            files.push(candidate);
        }
    }
    Ok(files)
}

fn walk_tree_deterministic(dir: &Path, out: &mut Vec<PathBuf>, max_files: usize) {
    if out.len() >= max_files {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.filter_map(Result::ok).map(|e| e.path()).collect();
    entries.sort();

    for path in entries {
        if out.len() >= max_files {
            break;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if SKIP_DIRS.contains(&name) {
                continue;
            }
            walk_tree_deterministic(&path, out, max_files);
        } else if meta.is_file() {
            out.push(path);
        }
    }
}

fn normalize_rel_path(root: &Path, file: &Path) -> String {
    let rel = file.strip_prefix(root).unwrap_or(file);
    let mut s = rel.to_string_lossy().replace('\\', "/");
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped.to_string();
    }
    if s.is_empty() {
        file.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("input")
            .to_string()
    } else {
        s
    }
}

/// Scan a single text buffer with the requested static AI-safety rule packs.
pub fn scan_text_static(
    rel_path: &str,
    content: &str,
    config: &StaticScanConfig,
) -> Vec<StaticFinding> {
    let reg = static_registry();
    let eligible_packs: Vec<(StaticPack, &CompiledStaticPack)> = config
        .packs
        .iter()
        .copied()
        .filter(|&pack| file_eligible_for_pack(rel_path, pack))
        .filter_map(|pack| reg.packs.get(&pack).map(|compiled| (pack, compiled)))
        .collect();
    let mut findings = Vec::new();

    for (line_idx, raw_line) in content.lines().enumerate() {
        let line_no = line_idx + 1;
        let trimmed = raw_line.trim();
        if is_comment_only_line(trimmed) {
            continue;
        }

        for &(pack, compiled_pack) in &eligible_packs {
            let matched_indices: Vec<usize> = if let Some(ref rset) = compiled_pack.regex_set {
                rset.matches(raw_line.as_bytes()).into_iter().collect()
            } else {
                (0..compiled_pack.rules.len()).collect()
            };

            for rule_idx in matched_indices {
                let Some(rule) = compiled_pack.rules.get(rule_idx) else {
                    continue;
                };
                for m in rule.regex.find_iter(raw_line) {
                    if findings.len() >= config.max_findings {
                        return findings;
                    }
                    let raw_match = m.as_str();
                    if is_suppressed_by_safeguard(&rule.id, raw_match, raw_line) {
                        continue;
                    }
                    let col_start = raw_line[..m.start()].chars().count() + 1;
                    let col_end = raw_line[..m.end()].chars().count() + 1;

                    let mut redacted = rule.redact != RedactionPolicy::None;
                    let base_matched = redact_match(raw_match, rule.redact, &rule.category);
                    let (final_matched, match_scrubbed) = if config.scrub_sensitive {
                        scrub_sensitive_text(&base_matched)
                    } else {
                        (base_matched, false)
                    };
                    let snippet_raw = if trimmed.chars().take(181).count() > 180 {
                        let prefix: String = trimmed.chars().take(177).collect();
                        format!("{prefix}...")
                    } else {
                        trimmed.to_string()
                    };
                    let (final_snippet, snippet_scrubbed) = if config.scrub_sensitive {
                        scrub_sensitive_text(&snippet_raw)
                    } else {
                        (snippet_raw, false)
                    };
                    if match_scrubbed || snippet_scrubbed {
                        redacted = true;
                    }

                    findings.push(StaticFinding {
                        rule_id: rule.id.clone(),
                        pack: pack.as_str().to_string(),
                        category: rule.category.clone(),
                        severity: rule.default_severity,
                        file: rel_path.to_string(),
                        line: line_no,
                        column: col_start,
                        end_column: col_end.max(col_start + 1),
                        matched: final_matched,
                        snippet: final_snippet,
                        message: describe_rule_message(rule),
                        redacted,
                        sensitivity_weight: rule.sensitivity_weight,
                    });
                }
            }
        }
    }

    if eligible_packs.iter().any(|(p, _)| *p == StaticPack::LlmIo)
        && findings.len() < config.max_findings
    {
        let existing_keys: BTreeSet<(usize, String)> = findings
            .iter()
            .map(|f| (f.line, f.category.clone()))
            .collect();
        let remaining = config.max_findings.saturating_sub(findings.len());
        for tf in scan_llmio_taint_flow(rel_path, content, config.scrub_sensitive, remaining) {
            if !existing_keys.contains(&(tf.line, tf.category.clone())) {
                findings.push(tf);
            }
        }
    }

    findings
}

/// Scan a file or repository directory deterministically using the configured static rule packs.
pub fn scan_path_static(
    target: &Path,
    config: &StaticScanConfig,
) -> Result<StaticScanReport, String> {
    let start = Instant::now();
    if !static_packs_loaded() {
        return Err(format!(
            "static AI-safety rule packs failed to load (DENY on miss): {:?}",
            static_registry().load_errors
        ));
    }
    if !target.exists() {
        return Err(format!("scan target '{}' does not exist", target.display()));
    }

    let (root, files) = if target.is_file() {
        let parent = target.parent().unwrap_or(target).to_path_buf();
        (parent, vec![target.to_path_buf()])
    } else if config.changed_only {
        let changed = collect_git_changed_files(target, config.base_ref.as_deref())?;
        (target.to_path_buf(), changed)
    } else {
        let mut collected = Vec::new();
        walk_tree_deterministic(target, &mut collected, config.max_files);
        (target.to_path_buf(), collected)
    };

    let mut files_scanned = 0usize;
    let mut files_skipped = 0usize;
    let mut findings: Vec<StaticFinding> = Vec::new();

    for file in files {
        let Ok(meta) = fs::metadata(&file) else {
            files_skipped += 1;
            continue;
        };
        if usize::try_from(meta.len()).unwrap_or(usize::MAX) > config.max_file_bytes {
            files_skipped += 1;
            continue;
        }
        let Ok(bytes) = fs::read(&file) else {
            files_skipped += 1;
            continue;
        };
        let probe_len = bytes.len().min(8192);
        if bytes[..probe_len].contains(&0) {
            files_skipped += 1;
            continue;
        }
        let Ok(text) = String::from_utf8(bytes) else {
            files_skipped += 1;
            continue;
        };
        let rel = normalize_rel_path(&root, &file);
        files_scanned += 1;
        let mut file_findings = scan_text_static(&rel, &text, config);
        findings.append(&mut file_findings);
        if findings.len() >= config.max_findings {
            findings.truncate(config.max_findings);
            break;
        }
    }

    findings.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.column.cmp(&b.column))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    let hard_findings = findings
        .iter()
        .filter(|f| f.severity == Severity::Hard)
        .count();
    let soft_findings = findings
        .iter()
        .filter(|f| f.severity == Severity::Soft)
        .count();
    let blocked = config.fail_on.blocks(hard_findings, soft_findings);
    let elapsed_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);

    Ok(StaticScanReport {
        root: root.display().to_string(),
        packs: config
            .packs
            .iter()
            .map(|p| p.as_str().to_string())
            .collect(),
        changed_only: config.changed_only,
        fail_on: config.fail_on.as_str().to_string(),
        files_scanned,
        files_skipped,
        hard_findings,
        soft_findings,
        passed: !blocked,
        blocked,
        scan_duration_us: elapsed_us,
        findings,
    })
}

/// Format a deterministic human-readable CLI report with zero unredacted secrets or PII.
pub fn format_static_text_report(report: &StaticScanReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "aep-scanners static AI-safety audit: root={} files_scanned={} hard={} soft={} verdict={}",
        report.root,
        report.files_scanned,
        report.hard_findings,
        report.soft_findings,
        if report.blocked { "DENY" } else { "ALLOW" }
    ));
    for f in &report.findings {
        let sev = match f.severity {
            Severity::Hard => "HARD",
            Severity::Soft => "SOFT",
        };
        lines.push(format!(
            "[{sev}] {}:{}:{} {} ({}) - {} | match={}",
            f.file, f.line, f.column, f.rule_id, f.category, f.message, f.matched
        ));
    }
    lines.join("\n")
}
