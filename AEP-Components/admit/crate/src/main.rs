// CLI: one wall per line id=<id> closed=<true|false> reason=<text> (tab or space separated).
// writing_text=<prose> compiles writing.gap into Admit walls on this pass.
// agent_id= action= permission=agent:action compile the GAP agent permission wall on this pass.
// Prints allow= and closed=<id>|<reason> lines. Closed set is sorted.
// DENY on miss: malformed lines, missing/unknown closed values and empty wall sets close.

use aep_admit::{
    admit_collect_all_strict, compile_agent_permission_wall, compile_writing_walls, AdmitResult,
    AdmitWall, AgentPermission,
};
use std::io::{self, Read};

const WALL_PARSE_ERROR: &str = "admit.parse";

fn parse_closed_strict(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "closed" => Some(true),
        "false" | "0" | "no" | "open" => Some(false),
        _ => None,
    }
}

fn split_wall_fields(line: &str) -> Vec<(&str, &str)> {
    if line.contains('\t') {
        let mut pairs = Vec::new();
        for part in line.split('\t') {
            if let Some((k, v)) = part.split_once('=') {
                pairs.push((k.trim(), v.trim()));
            }
        }
        return pairs;
    }
    // Space-separated format: id=<id> closed=<bool> reason=<multi word text>
    // Collect key=value boundaries while allowing spaces inside reason=<text>.
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut keys: Vec<(usize, &str, usize)> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if i == 0 || bytes[i - 1].is_ascii_whitespace() {
            let tail = &line[i..];
            for k in ["id=", "closed=", "reason="] {
                if tail.starts_with(k) {
                    keys.push((i, &k[..k.len() - 1], i + k.len()));
                    break;
                }
            }
        }
        i += 1;
    }
    for (idx, &(_, key, val_start)) in keys.iter().enumerate() {
        let val_end = if idx + 1 < keys.len() {
            keys[idx + 1].0
        } else {
            line.len()
        };
        out.push((key, line[val_start..val_end].trim()));
    }
    out
}

pub fn parse_line(line: &str) -> Vec<AdmitWall> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') || line.starts_with('@') {
        return Vec::new();
    }
    if let Some(text) = line.strip_prefix("writing_text=") {
        return compile_writing_walls(text);
    }
    let mut id = String::new();
    let mut closed_val: Option<Option<bool>> = None;
    let mut reason = String::new();
    for (k, v) in split_wall_fields(line) {
        match k {
            "id" => id = v.to_string(),
            "closed" => closed_val = Some(parse_closed_strict(v)),
            "reason" => reason = v.to_string(),
            _ => {}
        }
    }
    if id.is_empty() {
        return vec![AdmitWall::close(
            WALL_PARSE_ERROR,
            format!("malformed wall line missing id: {line}"),
        )];
    }
    match closed_val {
        Some(Some(false)) => vec![AdmitWall::open(id)],
        Some(Some(true)) => vec![AdmitWall::close(id, reason)],
        Some(None) => vec![AdmitWall::close(
            id,
            if reason.is_empty() {
                String::from("unrecognized closed flag; DENY on miss")
            } else {
                reason
            },
        )],
        None => vec![AdmitWall::close(
            id,
            if reason.is_empty() {
                String::from("missing closed flag; DENY on miss")
            } else {
                reason
            },
        )],
    }
}

pub fn evaluate_stdin_text(buf: &str) -> AdmitResult {
    let mut walls: Vec<AdmitWall> = Vec::new();
    let mut agent_id = String::new();
    let mut action = String::new();
    let mut records: Vec<AgentPermission> = Vec::new();
    for line in buf.lines() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("agent_id=") {
            agent_id = v.trim().to_string();
            continue;
        }
        if let Some(v) = t.strip_prefix("action=") {
            action = v.trim().to_string();
            continue;
        }
        if let Some(v) = t.strip_prefix("permission=") {
            if let Some((a, act)) = v.split_once(':') {
                records.push(AgentPermission {
                    agent_id: a.trim().to_string(),
                    action: act.trim().to_string(),
                });
            }
            continue;
        }
        walls.extend(parse_line(line));
    }
    if !action.is_empty() {
        walls.push(compile_agent_permission_wall(&agent_id, &action, &records));
    }
    admit_collect_all_strict(&walls)
}

fn main() {
    let mut buf = String::new();
    if let Err(err) = io::stdin().read_to_string(&mut buf) {
        eprintln!("stdin read failed: {err}");
        std::process::exit(1);
    }
    let result = evaluate_stdin_text(&buf);
    let mut out = String::from("allow=");
    out.push_str(if result.allow { "true" } else { "false" });
    out.push('\n');
    for wall in &result.closed {
        out.push_str("closed=");
        out.push_str(&wall.id);
        out.push('|');
        out.push_str(&wall.reason);
        out.push('\n');
    }
    print!("{}", out);
}

#[cfg(test)]
mod tests {
    use super::*;
    use aep_admit::WALL_ADMIT_EMPTY_SET;

    #[test]
    fn parses_space_and_tab_wall_lines_identically() {
        let space = parse_line("id=dag.parents closed=true reason=missing parent");
        let tab = parse_line("id=dag.parents\tclosed=true\treason=missing parent");
        assert_eq!(space, tab);
        assert_eq!(space.len(), 1);
        assert!(space[0].closed);
        assert_eq!(space[0].id, "dag.parents");
        assert_eq!(space[0].reason, "missing parent");

        let open_space = parse_line("id=rate closed=false");
        assert_eq!(open_space.len(), 1);
        assert!(!open_space[0].closed);
    }

    #[test]
    fn missing_or_unknown_closed_and_malformed_lines_close() {
        let missing = parse_line("id=w1");
        assert_eq!(missing.len(), 1);
        assert!(missing[0].closed);

        let unknown = parse_line("id=w2 closed=maybe");
        assert_eq!(unknown.len(), 1);
        assert!(unknown[0].closed);

        let malformed = parse_line("closed=false reason=no id");
        assert_eq!(malformed.len(), 1);
        assert!(malformed[0].closed);
        assert_eq!(malformed[0].id, WALL_PARSE_ERROR);
    }

    #[test]
    fn empty_stdin_denies_on_miss() {
        let res = evaluate_stdin_text("# comment only\n\n");
        assert!(!res.allow);
        assert!(res.closed.iter().any(|w| w.id == WALL_ADMIT_EMPTY_SET));
    }
}
