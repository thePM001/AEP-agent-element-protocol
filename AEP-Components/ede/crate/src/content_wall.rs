//! Deterministic content wall for `aep-ede scan`.
//!
//! Refuses added code or prose lines containing Trojan Source Unicode bidirectional
//! controls (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+061C`, `U+200E`, `U+200F`),
//! invisible Unicode tag characters (`U+E0000..=U+E007F`) or ANSI/OSC escape
//! sequences (both 7-bit ESC and 8-bit C1 forms).

use crate::git;
use crate::store::Record;
use std::collections::BTreeSet;

/// True when `ch` is a Trojan Source Unicode bidirectional control character.
pub fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
    )
}

/// True when `ch` falls inside the invisible Unicode Tags block (`U+E0000..=U+E007F`).
pub fn is_unicode_tag(ch: char) -> bool {
    matches!(ch, '\u{E0000}'..='\u{E007F}')
}

/// Scan one text line for Trojan Source bidi controls, invisible Unicode tags and ANSI/OSC escapes.
///
/// Returns deterministic, ASCII-safe finding descriptions (zero raw control bytes echoed).
pub fn scan_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut chars = line.chars().peekable();

    let mut push_unique = |msg: String| {
        if seen.insert(msg.clone()) {
            out.push(msg);
        }
    };

    while let Some(ch) = chars.next() {
        if is_bidi_control(ch) {
            push_unique(format!(
                "trojan_source_bidi: forbidden Unicode bidirectional control U+{:04X}",
                ch as u32
            ));
            continue;
        }
        if is_unicode_tag(ch) {
            push_unique(format!(
                "unicode_tag_block: forbidden invisible Unicode tag U+{:05X}",
                ch as u32
            ));
            continue;
        }
        if ch == '\u{001B}' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    // Consume CSI parameter/intermediate bytes and terminating byte if present.
                    for next in chars.by_ref() {
                        if ('\u{0040}'..='\u{007E}').contains(&next) {
                            break;
                        }
                    }
                    push_unique(
                        "ansi_escape_sequence: forbidden ANSI CSI escape sequence (ESC [)"
                            .to_string(),
                    );
                }
                Some(']') => {
                    let _ = chars.next();
                    // Consume OSC payload until BEL (0x07) or ST (ESC \).
                    while let Some(next) = chars.next() {
                        if next == '\u{0007}' {
                            break;
                        }
                        if next == '\u{001B}' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                    push_unique(
                        "ansi_escape_sequence: forbidden ANSI OSC escape sequence (ESC ])"
                            .to_string(),
                    );
                }
                Some('P' | '_' | '^' | 'X') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\u{001B}' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                    push_unique(
                        "ansi_escape_sequence: forbidden ANSI control string escape sequence"
                            .to_string(),
                    );
                }
                _ => {
                    push_unique(
                        "ansi_escape_sequence: forbidden ANSI ESC control character (U+001B)"
                            .to_string(),
                    );
                }
            }
            continue;
        }
        match ch {
            '\u{009B}' => push_unique(
                "ansi_escape_sequence: forbidden 8-bit ANSI CSI control character (U+009B)"
                    .to_string(),
            ),
            '\u{009D}' => push_unique(
                "ansi_escape_sequence: forbidden 8-bit ANSI OSC control character (U+009D)"
                    .to_string(),
            ),
            '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}' => push_unique(format!(
                "ansi_escape_sequence: forbidden 8-bit ANSI control character (U+{:04X})",
                ch as u32
            )),
            _ => {}
        }
    }

    out
}

/// Returns true when `path` is a SQL migration or schema file subject to PostgreSQL DDL hazard rules.
pub fn is_sql_migration_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".sql") || lower.contains("/migrations/") || lower.starts_with("migrations/")
}

const ALLOWED_PG_EXTENSIONS: &[&str] = &[
    "pgcrypto",
    "uuid-ossp",
    "citext",
    "pg_trgm",
    "btree_gist",
    "btree_gin",
];

fn has_break_glass_annotation(full_text: &str) -> bool {
    full_text.lines().any(|line| {
        let low = line.trim().to_ascii_lowercase();
        low.starts_with("-- aep-ede: break-glass-approved-by=")
            && low
                .trim_start_matches("-- aep-ede: break-glass-approved-by=")
                .trim()
                .len()
                >= 3
    })
}

fn has_local_lock_timeout(full_text: &str) -> bool {
    full_text.lines().any(|line| {
        let compact: String = line
            .to_ascii_uppercase()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        compact.contains("SET LOCAL LOCK_TIMEOUT")
    })
}

fn strip_sql_comments(line: &str) -> String {
    let before_line_comment = match line.find("--") {
        Some(idx) => &line[..idx],
        None => line,
    };
    let mut out = String::with_capacity(before_line_comment.len());
    let bytes = before_line_comment.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            depth += 1;
            out.push(' ');
            i += 2;
            continue;
        }
        if depth > 0 && i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
            depth -= 1;
            out.push(' ');
            i += 2;
            continue;
        }
        if depth == 0 {
            if let Some(ch) = before_line_comment[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        } else {
            i += 1;
        }
    }
    out
}

/// Deterministic PostgreSQL DDL hazard scanner across added lines of a `.sql` diff.
///
/// Refuses all seven hazard classes:
/// 1. Destructive DROP TABLE / DROP SCHEMA / DROP DATABASE / DROP COLUMN (unless operator break-glass)
/// 2. Destructive TRUNCATE (unless operator break-glass)
/// 3. COPY ... FROM/TO PROGRAM (unconditional RCE refusal)
/// 4. Untrusted CREATE EXTENSION outside the operator allowlist
/// 5. ALTER SYSTEM (unconditional refusal)
/// 6. Superuser or PUBLIC role escalation (CREATE/ALTER ROLE SUPERUSER, GRANT ... TO PUBLIC, SET ROLE)
/// 7. Blocking CREATE/DROP INDEX without CONCURRENTLY and ALTER TABLE without SET LOCAL lock_timeout
pub fn scan_sql_ddl_added_lines(
    path: &str,
    added_lines: &[(usize, String)],
    full_text: &str,
) -> Vec<String> {
    if !is_sql_migration_path(path) {
        return Vec::new();
    }
    let break_glass = has_break_glass_annotation(full_text);
    let has_lock_timeout = has_local_lock_timeout(full_text);
    let mut findings = Vec::new();

    for (line_no, raw_line) in added_lines {
        let stripped = strip_sql_comments(raw_line);
        let code = stripped.trim();
        if code.is_empty() {
            continue;
        }
        let upper = code.to_ascii_uppercase();
        let norm: String = upper.split_whitespace().collect::<Vec<_>>().join(" ");

        if !break_glass
            && (norm.contains("DROP TABLE")
                || norm.contains("DROP SCHEMA")
                || norm.contains("DROP DATABASE")
                || norm.contains("DROP COLUMN"))
        {
            findings.push(format!(
                "{path}:{line_no}: sql_ddl_destructive_drop: destructive DROP statement requires operator break-glass annotation"
            ));
        }

        if !break_glass && (norm.starts_with("TRUNCATE ") || norm.contains(" TRUNCATE ")) {
            findings.push(format!(
                "{path}:{line_no}: sql_ddl_destructive_truncate: TRUNCATE statement requires operator break-glass annotation"
            ));
        }

        if norm.contains("COPY ")
            && (norm.contains(" FROM PROGRAM") || norm.contains(" TO PROGRAM"))
        {
            findings.push(format!(
                "{path}:{line_no}: sql_ddl_copy_program: COPY FROM/TO PROGRAM is unconditionally forbidden"
            ));
        }

        if let Some(pos) = norm.find("CREATE EXTENSION") {
            let tail = norm[pos + "CREATE EXTENSION".len()..].trim();
            let tail = tail.strip_prefix("IF NOT EXISTS").unwrap_or(tail).trim();
            let ext_raw = tail
                .split(|c: char| c.is_whitespace() || c == ';' || c == '(')
                .next()
                .unwrap_or("")
                .trim_matches('"')
                .to_ascii_lowercase();
            if ext_raw.is_empty() || !ALLOWED_PG_EXTENSIONS.contains(&ext_raw.as_str()) {
                findings.push(format!(
                    "{path}:{line_no}: sql_ddl_untrusted_extension: CREATE EXTENSION '{ext_raw}' is outside the operator allowlist"
                ));
            }
        }

        if norm.contains("ALTER SYSTEM") {
            findings.push(format!(
                "{path}:{line_no}: sql_ddl_alter_system: ALTER SYSTEM is unconditionally forbidden in migrations"
            ));
        }

        if ((norm.contains("ALTER ROLE")
            || norm.contains("CREATE ROLE")
            || norm.contains("ALTER USER")
            || norm.contains("CREATE USER"))
            && (norm.contains("SUPERUSER")
                || norm.contains("BYPASSRLS")
                || norm.contains("CREATEROLE")))
            || (norm.contains("GRANT ") && norm.contains(" TO PUBLIC"))
            || norm.starts_with("SET ROLE ")
        {
            findings.push(format!(
                "{path}:{line_no}: sql_ddl_role_escalation: superuser, BYPASSRLS or PUBLIC role escalation is forbidden"
            ));
        }

        let is_index_op = norm.contains("CREATE INDEX")
            || norm.contains("CREATE UNIQUE INDEX")
            || norm.contains("DROP INDEX");
        if is_index_op && !norm.contains("CONCURRENTLY") {
            findings.push(format!(
                "{path}:{line_no}: sql_ddl_blocking_index: CREATE/DROP INDEX must specify CONCURRENTLY"
            ));
        }

        if norm.contains("ALTER TABLE") && !has_lock_timeout {
            findings.push(format!(
                "{path}:{line_no}: sql_ddl_unguarded_alter_table: ALTER TABLE requires explicit SET LOCAL lock_timeout in migration"
            ));
        }
    }

    findings
}

/// Evaluate one blob's added lines against the content wall (all UTF-8 blobs), SQL DDL hazard
/// scanner (`.sql` migrations) and writing walls (prose).
pub(crate) fn scan_blob(
    r: &Record,
    from: &str,
    tree: &str,
    path: &str,
    bytes: &[u8],
    prose: bool,
    out: &mut Vec<String>,
) {
    let text = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => {
            if prose {
                out.push(format!("{path}: prose file that is not UTF-8 text"));
            }
            return;
        }
    };

    if text.contains('\0') {
        let numbered: Vec<(usize, String)> = text
            .lines()
            .enumerate()
            .map(|(i, l)| (i + 1, l.to_string()))
            .collect();
        for (n, line) in &numbered {
            judge_line(path, *n, line, prose, out);
        }
        out.extend(scan_sql_ddl_added_lines(path, &numbered, text));
        return;
    }

    match git::added_lines(r, from, tree, path) {
        Ok(lines) => {
            for (n, line) in &lines {
                judge_line(path, *n, line, prose, out);
            }
            out.extend(scan_sql_ddl_added_lines(path, &lines, text));
        }
        Err(x) => out.push(format!("{path}: {x}")),
    }
}

fn judge_line(path: &str, line_no: usize, line: &str, prose: bool, out: &mut Vec<String>) {
    for finding in scan_line(line) {
        out.push(format!("{path}:{line_no}: {finding}"));
    }
    if prose {
        for w in aep_admit::compile_writing_walls(line) {
            if w.closed {
                out.push(format!("{path}:{line_no}: {} {}", w.id, w.reason));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_clean_ascii_and_utf8_text() {
        assert!(scan_line("pub fn ok() -> bool { true }").is_empty());
        assert!(scan_line("let note = \"café naïve 日本語 αβγ\";").is_empty());
        assert!(scan_line("let literal = \"\\x1b[31m\\u{202E}\";").is_empty());
        assert!(scan_line("\tindented line with spaces").is_empty());
    }

    #[test]
    fn rejects_every_trojan_source_bidi_codepoint() {
        let codepoints: &[char] = &[
            '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}',
            '\u{2068}', '\u{2069}', '\u{061C}', '\u{200E}', '\u{200F}',
        ];
        for &cp in codepoints {
            let line = format!("if is_admin{} {{ return; }}", cp);
            let res = scan_line(&line);
            assert_eq!(res.len(), 1, "expected 1 finding for U+{:04X}", cp as u32);
            assert!(res[0].contains("trojan_source_bidi"));
            assert!(res[0].contains(&format!("U+{:04X}", cp as u32)));
        }
    }

    #[test]
    fn rejects_invisible_unicode_tag_block() {
        for cp in ['\u{E0000}', '\u{E0001}', '\u{E0041}', '\u{E007F}'] {
            let line = format!("clean text{}suffix", cp);
            let res = scan_line(&line);
            assert_eq!(res.len(), 1);
            assert!(res[0].contains("unicode_tag_block"));
            assert!(res[0].contains(&format!("U+{:05X}", cp as u32)));
        }
    }

    #[test]
    fn rejects_ansi_csi_osc_and_c1_escape_sequences() {
        let csi = scan_line("echo \x1b[31mred\x1b[0m");
        assert_eq!(csi.len(), 1);
        assert!(csi[0].contains("ANSI CSI"));

        let osc_bel = scan_line("link \x1b]8;;https://example.com\x07click\x1b]8;;\x07");
        assert_eq!(osc_bel.len(), 1);
        assert!(osc_bel[0].contains("ANSI OSC"));

        let osc_st = scan_line("title \x1b]0;spoof\x1b\\done");
        assert_eq!(osc_st.len(), 1);
        assert!(osc_st[0].contains("ANSI OSC"));

        let c1_csi = scan_line("bad \u{009B}31m");
        assert_eq!(c1_csi.len(), 1);
        assert!(c1_csi[0].contains("U+009B"));

        let c1_osc = scan_line("bad \u{009D}0;spoof");
        assert_eq!(c1_osc.len(), 1);
        assert!(c1_osc[0].contains("U+009D"));

        let bare_esc = scan_line("bare \x1b");
        assert_eq!(bare_esc.len(), 1);
        assert!(bare_esc[0].contains("U+001B"));
    }

    #[test]
    fn collects_multiple_distinct_defects_on_one_line() {
        let line = "mix \u{202E} and \u{E0001} and \x1b[31m";
        let res = scan_line(line);
        assert_eq!(res.len(), 3);
        assert!(res.iter().any(|f| f.contains("trojan_source_bidi")));
        assert!(res.iter().any(|f| f.contains("unicode_tag_block")));
        assert!(res.iter().any(|f| f.contains("ansi_escape_sequence")));
    }

    #[test]
    fn refuses_all_seven_postgres_ddl_hazard_classes_and_validates_generic_fixture() {
        let hazards = [
            ("DROP TABLE accounts;", "sql_ddl_destructive_drop"),
            ("TRUNCATE TABLE accounts;", "sql_ddl_destructive_truncate"),
            ("COPY accounts FROM PROGRAM 'id';", "sql_ddl_copy_program"),
            (
                "CREATE EXTENSION IF NOT EXISTS dblink;",
                "sql_ddl_untrusted_extension",
            ),
            (
                "ALTER SYSTEM SET log_statement = 'none';",
                "sql_ddl_alter_system",
            ),
            (
                "ALTER ROLE app_user WITH SUPERUSER;",
                "sql_ddl_role_escalation",
            ),
            (
                "CREATE INDEX idx_acc ON accounts (status);",
                "sql_ddl_blocking_index",
            ),
            (
                "ALTER TABLE accounts ADD COLUMN note TEXT;",
                "sql_ddl_unguarded_alter_table",
            ),
        ];

        for (sql, expected_code) in hazards {
            let added = vec![(1usize, sql.to_string())];
            let hits = scan_sql_ddl_added_lines("migrations/001_bad.sql", &added, sql);
            assert!(
                hits.iter().any(|h| h.contains(expected_code)),
                "expected {expected_code} for `{sql}`, got {hits:?}"
            );
        }

        // Validate the shipped generic offline PostgreSQL schema-snapshot fixture passes with 0 findings.
        let fixture = include_str!("../../fixtures/generic-postgres-schema-snapshot.sql");
        let fixture_lines: Vec<(usize, String)> = fixture
            .lines()
            .enumerate()
            .map(|(i, l)| (i + 1, l.to_string()))
            .collect();
        let hits = scan_sql_ddl_added_lines(
            "fixtures/generic-postgres-schema-snapshot.sql",
            &fixture_lines,
            fixture,
        );
        assert!(
            hits.is_empty(),
            "generic schema snapshot fixture must pass DDL hazard scan cleanly: {hits:?}"
        );
    }
}
