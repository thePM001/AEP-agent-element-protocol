//! Comment-aware Lean 4 source scanner and `#print axioms` output verifier.
//!
//! Enforces zero `sorry` / `admit` placeholders, zero custom `axiom` declarations,
//! zero kernel-bypass attributes and strict adherence to standard Lean 4 axioms
//! (`propext`, `Quot.sound` and `Classical.choice`).

use crate::manifest::STANDARD_AXIOMS;
use std::collections::BTreeSet;

/// Outcome of scanning one or more `.lean` source files.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceAudit {
    pub files_scanned: usize,
    pub sorry_count: usize,
    pub custom_axiom_count: usize,
    pub bypass_count: usize,
    pub findings: Vec<String>,
}

/// Outcome of auditing Lean 4 `#print axioms` command output.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AxiomOutputAudit {
    pub theorems_verified: usize,
    pub disallowed_axiom_count: usize,
    pub missing_theorem_count: usize,
    pub findings: Vec<String>,
}

/// Strip Lean 4 line comments (`--`), nested block comments (`/- ... -/`) and
/// double-quoted string literals while preserving newlines for exact line numbers.
#[must_use]
pub fn strip_lean_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut block_depth = 0usize;
    let mut in_line_comment = false;
    let mut in_string = false;

    while i < len {
        let b = bytes[i];
        let next = bytes.get(i + 1).copied();

        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
                out.push('\n');
            } else {
                out.push(' ');
            }
            i += 1;
            continue;
        }

        if block_depth > 0 {
            if b == b'/' && next == Some(b'-') {
                block_depth += 1;
                out.push_str("  ");
                i += 2;
            } else if b == b'-' && next == Some(b'/') {
                block_depth -= 1;
                out.push_str("  ");
                i += 2;
            } else if b == b'\n' {
                out.push('\n');
                i += 1;
            } else {
                out.push(' ');
                i += 1;
            }
            continue;
        }

        if in_string {
            if b == b'\\' && i + 1 < len {
                out.push_str("  ");
                i += 2;
            } else if b == b'"' {
                in_string = false;
                out.push(' ');
                i += 1;
            } else if b == b'\n' {
                out.push('\n');
                i += 1;
            } else {
                out.push(' ');
                i += 1;
            }
            continue;
        }

        if b == b'-' && next == Some(b'-') {
            in_line_comment = true;
            out.push_str("  ");
            i += 2;
            continue;
        }

        if b == b'/' && next == Some(b'-') {
            block_depth = 1;
            out.push_str("  ");
            i += 2;
            continue;
        }

        if b == b'"' {
            in_string = true;
            out.push(' ');
            i += 1;
            continue;
        }

        if let Some(ch) = src[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

fn is_ident_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '\'' || ch == '.'
}

fn extract_tokens(line: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let mut start: Option<usize> = None;
    for (idx, ch) in line.char_indices() {
        if is_ident_char(ch) {
            if start.is_none() {
                start = Some(idx);
            }
        } else if let Some(s) = start.take() {
            tokens.push(&line[s..idx]);
        }
    }
    if let Some(s) = start {
        tokens.push(&line[s..]);
    }
    tokens
}

/// Scan a single `.lean` source file for `sorry`, `admit`, custom `axiom`
/// declarations and Lean kernel bypass constructs.
#[must_use]
pub fn scan_lean_source(rel_path: &str, src: &str) -> SourceAudit {
    let stripped = strip_lean_comments_and_strings(src);
    let mut audit = SourceAudit {
        files_scanned: 1,
        ..SourceAudit::default()
    };

    for (zero_idx, line) in stripped.lines().enumerate() {
        let line_no = zero_idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let tokens = extract_tokens(trimmed);
        for tok in &tokens {
            if *tok == "sorry" || *tok == "sorryAx" {
                audit.sorry_count += 1;
                audit
                    .findings
                    .push(format!("{rel_path}:{line_no}:sorry-placeholder:{tok}"));
            }
            if *tok == "admit" {
                audit.sorry_count += 1;
                audit
                    .findings
                    .push(format!("{rel_path}:{line_no}:admit-tactic"));
            }
            if *tok == "axiom" {
                audit.custom_axiom_count += 1;
                audit
                    .findings
                    .push(format!("{rel_path}:{line_no}:custom-axiom-decl"));
            }
            if *tok == "Lean.ofReduceBool" || *tok == "Lean.trustCompiler" {
                audit.custom_axiom_count += 1;
                audit.bypass_count += 1;
                audit
                    .findings
                    .push(format!("{rel_path}:{line_no}:compiler-trust-bypass:{tok}"));
            }
            if *tok == "unsafe" {
                audit.bypass_count += 1;
                audit
                    .findings
                    .push(format!("{rel_path}:{line_no}:unsafe-lean-decl"));
            }
        }

        if trimmed.contains("implemented_by") || trimmed.contains("@[extern") {
            audit.bypass_count += 1;
            audit
                .findings
                .push(format!("{rel_path}:{line_no}:kernel-extern-bypass"));
        }
    }

    audit
}

/// Merge two `SourceAudit` summaries.
pub fn merge_source_audit(acc: &mut SourceAudit, other: SourceAudit) {
    acc.files_scanned += other.files_scanned;
    acc.sorry_count += other.sorry_count;
    acc.custom_axiom_count += other.custom_axiom_count;
    acc.bypass_count += other.bypass_count;
    acc.findings.extend(other.findings);
}

/// Extract non-commented `theorem <name>` declarations from a Lean 4 source file.
#[must_use]
pub fn extract_declared_theorems(src: &str) -> BTreeSet<String> {
    let stripped = strip_lean_comments_and_strings(src);
    let mut declared = BTreeSet::new();
    for line in stripped.lines() {
        let tokens = extract_tokens(line.trim());
        for pair in tokens.windows(2) {
            if pair[0] == "theorem" && !pair[1].is_empty() {
                declared.insert(pair[1].to_string());
            }
        }
    }
    declared
}

/// Parse Lean 4 `#print axioms` output and verify every expected theorem depends
/// strictly on `STANDARD_AXIOMS` (`propext`, `Quot.sound` and `Classical.choice`).
#[must_use]
pub fn parse_print_axioms_output(stdout: &str, expected_theorems: &[String]) -> AxiomOutputAudit {
    let mut audit = AxiomOutputAudit::default();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        let Some(rest) = line.strip_prefix('\'') else {
            continue;
        };
        let Some((thm, tail)) = rest.split_once('\'') else {
            continue;
        };
        let tail = tail.trim();
        if tail == "does not depend on any axioms" {
            seen.insert(thm.to_string());
            continue;
        }
        if let Some(list_part) = tail.strip_prefix("depends on axioms:") {
            seen.insert(thm.to_string());
            let inner = list_part
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']');
            for raw_ax in inner.split(',') {
                let ax = raw_ax.trim();
                if ax.is_empty() {
                    continue;
                }
                if !STANDARD_AXIOMS.contains(&ax) {
                    audit.disallowed_axiom_count += 1;
                    audit.findings.push(format!("disallowed-axiom:{thm}:{ax}"));
                }
            }
        }
    }

    for expected in expected_theorems {
        if seen.contains(expected) {
            audit.theorems_verified += 1;
        } else {
            audit.missing_theorem_count += 1;
            audit
                .findings
                .push(format!("missing-theorem-axiom-check:{expected}"));
        }
    }

    audit
}

fn strip_rust_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut block_depth = 0usize;
    let mut in_line_comment = false;
    let mut in_string = false;

    while i < len {
        let b = bytes[i];
        let next = bytes.get(i + 1).copied();

        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
                out.push('\n');
            } else {
                out.push(' ');
            }
            i += 1;
            continue;
        }
        if block_depth > 0 {
            if b == b'/' && next == Some(b'*') {
                block_depth += 1;
                out.push_str("  ");
                i += 2;
            } else if b == b'*' && next == Some(b'/') {
                block_depth -= 1;
                out.push_str("  ");
                i += 2;
            } else if b == b'\n' {
                out.push('\n');
                i += 1;
            } else {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        if in_string {
            if b == b'\\' && i + 1 < len {
                out.push_str("  ");
                i += 2;
            } else if b == b'"' {
                in_string = false;
                out.push(' ');
                i += 1;
            } else if b == b'\n' {
                out.push('\n');
                i += 1;
            } else {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        if b == b'/' && next == Some(b'/') {
            in_line_comment = true;
            out.push_str("  ");
            i += 2;
            continue;
        }
        if b == b'/' && next == Some(b'*') {
            block_depth = 1;
            out.push_str("  ");
            i += 2;
            continue;
        }
        if b == b'"' {
            in_string = true;
            out.push(' ');
            i += 1;
            continue;
        }
        if let Some(ch) = src[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Count unsafe Rust constructs in a Rust source file (ignoring comments and strings).
#[must_use]
pub fn count_rust_unsafe_tokens(src: &str) -> usize {
    let stripped = strip_rust_comments_and_strings(src);
    let mut count = 0usize;
    for raw_line in stripped.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let words: Vec<&str> = trimmed
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '{'))
            .filter(|w| !w.is_empty())
            .collect();
        for pair in words.windows(2) {
            if pair[0] == "unsafe" && matches!(pair[1], "{" | "fn" | "impl" | "trait" | "extern") {
                count += 1;
            }
        }
    }
    count
}
