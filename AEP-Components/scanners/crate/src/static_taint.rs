//! Pure-Rust O(N) linear-time intra-file taint flow tracker for multi-line LLM-to-sink flows.
//!
//! Tracks bounded sets of identifiers assigned from LLM completion/response sources
//! across Python, TypeScript/JavaScript and Rust source files and flags unvalidated flows
//! into shell, dynamic eval/exec and unparameterized SQL sinks with mandatory redaction.

use crate::rules::Severity;
use crate::static_scan::{scrub_sensitive_text, StaticFinding};
use std::collections::BTreeSet;

const MAX_TAINTED_IDENTS: usize = 64;

const LLM_SOURCE_TOKENS: &[&str] = &[
    "choices[0]",
    ".message.content",
    "chat.completions.create",
    "messages.create",
    "generate_content(",
    "llm_output",
    "llm_response",
    "model_output",
    "model_response",
    "assistant_reply",
    "ai_response",
    "agent_output",
    "completion.text",
    "response.text",
];

const SANITIZER_TOKENS: &[&str] = &[
    "shlex.quote(",
    "shell_escape(",
    "escape_html(",
    "sanitize_",
    "sql_quote(",
];

const SHELL_SINK_TOKENS: &[&str] = &[
    "os.system(",
    "os.popen(",
    "subprocess.run(",
    "subprocess.Popen(",
    "subprocess.call(",
    "subprocess.check_output(",
    "subprocess.check_call(",
    "child_process.exec(",
    "execSync(",
    "spawnSync(",
    "Command::new(\"sh\")",
    "Command::new(\"bash\")",
];

const EVAL_SINK_TOKENS: &[&str] = &[
    "eval(",
    "exec(",
    "new Function(",
    "vm.runInNewContext(",
    "vm.runInThisContext(",
];

const SQL_SINK_TOKENS: &[&str] = &[
    "cursor.execute(",
    "db.execute(",
    "conn.execute(",
    "session.execute(",
    ".query(",
    "sqlx::query(",
];

const IGNORED_KEYWORDS: &[&str] = &[
    "if", "elif", "else", "for", "while", "return", "import", "from", "def", "class", "fn", "pub",
    "use", "let", "mut", "const", "var", "async", "await", "match", "try", "catch",
];

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_valid_ident(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.len() < 2 {
        return false;
    }
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    if !bytes.iter().all(|&b| is_ident_char(b)) {
        return false;
    }
    !IGNORED_KEYWORDS.contains(&token)
}

/// Exact ASCII identifier boundary lookup avoiding substring false positives.
fn expr_uses_ident(expr: &str, ident: &str) -> bool {
    let hay = expr.as_bytes();
    let needle = ident.as_bytes();
    if needle.is_empty() || needle.len() > hay.len() {
        return false;
    }
    let mut offset = 0usize;
    while let Some(rel) = expr[offset..].find(ident) {
        let start = offset + rel;
        let end = start + needle.len();
        let left_ok = start == 0 || !is_ident_char(hay[start - 1]);
        let right_ok = end == hay.len() || !is_ident_char(hay[end]);
        if left_ok && right_ok {
            return true;
        }
        offset = start + 1;
    }
    false
}

/// Parse a simple variable assignment `lhs = rhs` across Python, JS/TS and Rust lines.
fn parse_assignment(trimmed: &str) -> Option<(&str, &str)> {
    // Locate first single `=` not part of `==`, `!=`, `<=`, `>=` or `=>` via fast `find`.
    let bytes = trimmed.as_bytes();
    let mut eq_idx = None;
    let mut offset = 0usize;
    while let Some(rel) = trimmed[offset..].find('=') {
        let i = offset + rel;
        let prev = if i > 0 { bytes[i - 1] } else { 0 };
        let next = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
        if prev != b'='
            && prev != b'!'
            && prev != b'<'
            && prev != b'>'
            && next != b'='
            && next != b'>'
        {
            eq_idx = Some(i);
            break;
        }
        offset = i + 1;
    }
    let idx = eq_idx?;
    let lhs_raw = trimmed[..idx].trim();
    let rhs = trimmed[idx + 1..].trim();
    if rhs.is_empty() {
        return None;
    }

    // Strip optional declaration prefixes (`let mut `, `let `, `const `, `var `) and type annotations.
    let mut lhs = lhs_raw;
    for prefix in ["let mut ", "let ", "const ", "var "] {
        if let Some(rest) = lhs.strip_prefix(prefix) {
            lhs = rest.trim();
            break;
        }
    }
    if let Some((name_part, _ty)) = lhs.split_once(':') {
        lhs = name_part.trim();
    }
    if is_valid_ident(lhs) {
        Some((lhs, rhs))
    } else {
        None
    }
}

fn is_parameterized_sql_call(line: &str) -> bool {
    let has_placeholder = line.contains('?') || line.contains("$1") || line.contains("%s");
    let has_param_arg = line.contains(", (") || line.contains(", [") || line.contains(", &");
    has_placeholder && has_param_arg
}

fn detect_sink_hit(
    line: &str,
    tainted: &BTreeSet<String>,
) -> Option<(&'static str, &'static str, &'static str, u32, usize, String)> {
    let checks: [(&[&str], &str, &str, &str, u32); 3] = [
        (
            SHELL_SINK_TOKENS,
            "llmio_taint_shell_sink",
            "llmio:shell_injection",
            "Multi-line tainted LLM output flows into an OS command execution sink.",
            98,
        ),
        (
            EVAL_SINK_TOKENS,
            "llmio_taint_eval_sink",
            "llmio:code_execution",
            "Multi-line tainted LLM output flows into a dynamic code evaluation sink.",
            98,
        ),
        (
            SQL_SINK_TOKENS,
            "llmio_taint_sql_sink",
            "llmio:sql_injection",
            "Multi-line tainted LLM output flows into an unparameterized SQL execution sink.",
            96,
        ),
    ];

    for (sinks, rule_id, category, message, weight) in checks {
        for &sink in sinks {
            if let Some(sink_pos) = line.find(sink) {
                if rule_id == "llmio_taint_sql_sink" && is_parameterized_sql_call(line) {
                    continue;
                }
                let args_slice = &line[sink_pos..];
                for ident in tainted {
                    if expr_uses_ident(args_slice, ident) {
                        return Some((
                            rule_id,
                            category,
                            message,
                            weight,
                            sink_pos,
                            format!("{sink}..{ident}"),
                        ));
                    }
                }
            }
        }
    }
    None
}

/// Run the linear-time intra-file taint flow pass over a single eligible source file.
pub fn scan_llmio_taint_flow(
    rel_path: &str,
    content: &str,
    scrub_sensitive: bool,
    max_findings: usize,
) -> Vec<StaticFinding> {
    let mut tainted: BTreeSet<String> = BTreeSet::new();
    let mut findings = Vec::new();

    for (line_idx, raw_line) in content.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
            || trimmed.starts_with('#')
        {
            continue;
        }

        if let Some((lhs, rhs)) = parse_assignment(trimmed) {
            let sanitized = SANITIZER_TOKENS.iter().any(|tok| rhs.contains(tok));
            if sanitized {
                tainted.remove(lhs);
            } else {
                let from_source = LLM_SOURCE_TOKENS.iter().any(|tok| rhs.contains(tok));
                let from_tainted = tainted.iter().any(|ident| expr_uses_ident(rhs, ident));
                if from_source || from_tainted {
                    if tainted.len() < MAX_TAINTED_IDENTS {
                        tainted.insert(lhs.to_string());
                    }
                } else {
                    tainted.remove(lhs);
                }
            }
        }

        if tainted.is_empty() {
            continue;
        }

        if let Some((rule_id, category, message, weight, sink_pos, raw_match)) =
            detect_sink_hit(raw_line, &tainted)
        {
            if findings.len() >= max_findings {
                break;
            }
            let col_start = raw_line[..sink_pos].chars().count() + 1;
            let col_end = col_start + raw_match.chars().count();
            let snippet_raw = if trimmed.chars().take(181).count() > 180 {
                let prefix: String = trimmed.chars().take(177).collect();
                format!("{prefix}...")
            } else {
                trimmed.to_string()
            };
            let (final_matched, m_redacted) = if scrub_sensitive {
                scrub_sensitive_text(&raw_match)
            } else {
                (raw_match, false)
            };
            let (final_snippet, s_redacted) = if scrub_sensitive {
                scrub_sensitive_text(&snippet_raw)
            } else {
                (snippet_raw, false)
            };

            findings.push(StaticFinding {
                rule_id: rule_id.to_string(),
                pack: "llmio".to_string(),
                category: category.to_string(),
                severity: Severity::Hard,
                file: rel_path.to_string(),
                line: line_idx + 1,
                column: col_start,
                end_column: col_end.max(col_start + 1),
                matched: final_matched,
                snippet: final_snippet,
                message: message.to_string(),
                redacted: m_redacted || s_redacted,
                sensitivity_weight: weight,
            });
        }
    }
    findings
}
