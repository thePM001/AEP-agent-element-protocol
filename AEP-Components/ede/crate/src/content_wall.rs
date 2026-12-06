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

/// Evaluate one blob's added lines against the content wall (all UTF-8 blobs) and writing walls (prose).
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
        for (idx, line) in text.lines().enumerate() {
            judge_line(path, idx + 1, line, prose, out);
        }
        return;
    }

    match git::added_lines(r, from, tree, path) {
        Ok(lines) => {
            for (n, line) in lines {
                judge_line(path, n, &line, prose, out);
            }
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
}
