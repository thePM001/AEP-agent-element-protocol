use super::*;

pub(super) fn contains_char(text: &str, ch: char) -> bool {
    text.chars().any(|c| c == ch)
}

pub(super) fn has_email(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut i = 0usize;
    while i < n {
        if chars[i] == '@' {
            let mut l = i;
            while l > 0
                && (chars[l - 1].is_ascii_alphanumeric()
                    || chars[l - 1] == '.'
                    || chars[l - 1] == '_'
                    || chars[l - 1] == '+'
                    || chars[l - 1] == '-')
            {
                l -= 1;
            }
            let mut r = i + 1;
            let mut dot = false;
            while r < n && (chars[r].is_ascii_alphanumeric() || chars[r] == '.' || chars[r] == '-')
            {
                if chars[r] == '.' {
                    dot = true;
                }
                r += 1;
            }
            if i > l && r > i + 1 && dot {
                return true;
            }
        }
        i += 1;
    }
    false
}

pub(super) fn has_ssn(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut i = 0usize;
    while i + 11 <= n {
        if chars[i].is_ascii_digit()
            && chars[i + 1].is_ascii_digit()
            && chars[i + 2].is_ascii_digit()
            && chars[i + 3] == '-'
            && chars[i + 4].is_ascii_digit()
            && chars[i + 5].is_ascii_digit()
            && chars[i + 6] == '-'
            && chars[i + 7].is_ascii_digit()
            && chars[i + 8].is_ascii_digit()
            && chars[i + 9].is_ascii_digit()
            && chars[i + 10].is_ascii_digit()
        {
            return true;
        }
        i += 1;
    }
    false
}

pub(super) fn has_credit_card(text: &str) -> bool {
    scan_rules::rule("credit_card", text)
}

pub(super) fn has_phone(text: &str) -> bool {
    scan_rules::rule("phone", text)
}

pub(super) fn lower_contains(text: &str, needle: &str) -> bool {
    text.to_ascii_lowercase().contains(needle)
}

pub(crate) fn join_parts(parts: &[&str]) -> String {
    let mut s = String::new();
    for part in parts {
        s.push_str(part);
    }
    s
}

pub(super) fn has_secret(text: &str) -> bool {
    scan_rules::class("secrets", text)
}

pub(super) fn has_injection(text: &str) -> bool {
    scan_rules::class("injection", text)
}

pub(super) fn has_public_bind(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    let all4 = join_parts(&["0.0.", "0.0"]);
    low.contains(&all4) || low.contains("[::]") || low.contains("::0")
}

pub(super) fn has_forbidden_unicode(text: &str) -> bool {
    contains_char(text, '\u{2014}')
        || contains_char(text, '\u{2013}')
        || contains_char(text, '\u{202e}')
        || contains_char(text, '\u{200b}')
}

pub(super) fn has_mta_client(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    let a = join_parts(&["node", "mai", "ler"]);
    let b = join_parts(&["smt", "p", "lib"]);
    let c = join_parts(&["send", "mai", "l"]);
    let d = join_parts(&["create", "transport"]);
    let e = join_parts(&["php", "mai", "ler"]);
    let f = join_parts(&["send", "raw", "email"]);
    low.contains(&a)
        || low.contains(&b)
        || low.contains(&c)
        || low.contains(&d)
        || low.contains(&e)
        || low.contains(&f)
}

pub(super) fn has_mta_url(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    let a = join_parts(&["smt", "p://"]);
    let b = join_parts(&["smt", "ps://"]);
    low.contains(&a) || low.contains(&b)
}

pub(super) fn has_submission_port(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    let p25 = join_parts(&[":", "25"]);
    let p465 = join_parts(&[":", "465"]);
    let p_sub = join_parts(&[":", "58", "7"]);
    let w25 = join_parts(&["port ", "25"]);
    let w465 = join_parts(&["port ", "465"]);
    let w_sub = join_parts(&["port ", "58", "7"]);
    low.contains(&p25)
        || low.contains(&p465)
        || low.contains(&p_sub)
        || low.contains(&w25)
        || low.contains(&w465)
        || low.contains(&w_sub)
}

pub(super) fn has_npm_registry(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    low.contains("registry.npmjs") || low.contains("npm install") || low.contains("npm publish")
}

pub(super) fn tool_name(event: &Value) -> String {
    for key in ["tool", "tool_name", "name", "action"] {
        if let Some(s) = event.get(key).and_then(|v| v.as_str()) {
            return s.to_string();
        }
        if let Some(s) = event
            .get("payload")
            .and_then(|pl| pl.get(key))
            .and_then(|v| v.as_str())
        {
            return s.to_string();
        }
    }
    String::new()
}

pub(super) fn path_looks_source(event: &Value, text: &str) -> bool {
    let mut paths = Vec::new();
    for key in ["path", "file", "target"] {
        if let Some(s) = event.get(key).and_then(|v| v.as_str()) {
            paths.push(s.to_string());
        }
        if let Some(s) = event
            .get("payload")
            .and_then(|pl| pl.get(key))
            .and_then(|v| v.as_str())
        {
            paths.push(s.to_string());
        }
    }
    if paths.is_empty() {
        return false;
    }
    let blob = if text.is_empty() {
        paths.join("\n")
    } else {
        text.to_string()
    };
    let low = blob.to_ascii_lowercase();
    let py_ext = join_parts(&[".", "py"]);
    low.contains(".rs") || low.contains(".ts") || low.contains(".go") || low.contains(&py_ext)
}

pub(super) fn json_flag(event: &Value, key: &str) -> Option<bool> {
    if let Some(v) = event.get(key) {
        return v.as_bool();
    }
    if let Some(pl) = event.get("payload") {
        if let Some(v) = pl.get(key) {
            return v.as_bool();
        }
    }
    None
}

pub(super) fn json_str(event: &Value, key: &str) -> Option<String> {
    if let Some(s) = event.get(key).and_then(|v| v.as_str()) {
        return Some(s.to_string());
    }
    if let Some(s) = event
        .get("payload")
        .and_then(|pl| pl.get(key))
        .and_then(|v| v.as_str())
    {
        return Some(s.to_string());
    }
    None
}

pub(super) fn has_raw_ip(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut i = 0usize;
    while i < n {
        if chars[i].is_ascii_digit() {
            let mut parts = 0u8;
            let mut j = i;
            let mut ok = true;
            while parts < 4 && j < n && ok {
                let mut val: u32 = 0;
                let mut digits = 0u8;
                while j < n && chars[j].is_ascii_digit() {
                    val = val * 10 + chars[j].to_digit(10).unwrap_or(0);
                    digits += 1;
                    j += 1;
                    if digits > 3 {
                        ok = false;
                        break;
                    }
                }
                if digits == 0 || val > 255 {
                    ok = false;
                    break;
                }
                parts += 1;
                if parts < 4 {
                    if j < n && chars[j] == '.' {
                        j += 1;
                    } else {
                        ok = false;
                        break;
                    }
                }
            }
            if ok && parts == 4 {
                return true;
            }
        }
        i += 1;
    }
    false
}

pub(super) fn guard_active(gap: &LoadedGap, input: &PolicySystemCompileInput) -> bool {
    let g = gap.guard.trim().to_ascii_lowercase();
    if g.is_empty() || g == "true" {
        return true;
    }
    if g == "deployment_attempt" {
        let ap = input.action_path.to_ascii_lowercase();
        let et = input.event_type.to_ascii_lowercase();
        if ap.contains("deploy") || et.contains("deploy") {
            return true;
        }
        if json_flag(&input.event, "deployment_attempt") == Some(true) {
            return true;
        }
        return false;
    }
    let ap = input.action_path.to_ascii_lowercase();
    let et = input.event_type.to_ascii_lowercase();
    ap.contains(&g) || et.contains(&g)
}

pub(super) fn is_lrp(gap: &LoadedGap) -> bool {
    if gap.lrp_id.is_some() {
        return true;
    }
    LRP_STEMS.contains(&gap.stem.as_str())
}

pub(super) fn operator_lrp_enabled(gap: &LoadedGap, input: &PolicySystemCompileInput) -> bool {
    if input.operator_lrp_ids.is_empty() {
        return false;
    }
    if input.operator_lrp_ids.iter().any(|s| s == &gap.stem) {
        return true;
    }
    if let Some(id) = &gap.lrp_id {
        if input.operator_lrp_ids.iter().any(|s| s == id) {
            return true;
        }
    }
    false
}

pub(super) fn lrp_enabled(gap: &LoadedGap, input: &PolicySystemCompileInput) -> bool {
    if operator_lrp_enabled(gap, input) {
        return true;
    }
    if input.lrp_ids.is_empty() {
        return false;
    }
    if input.lrp_ids.iter().any(|s| s == &gap.stem) {
        return true;
    }
    if let Some(id) = &gap.lrp_id {
        if input.lrp_ids.iter().any(|s| s == id) {
            return true;
        }
    }
    false
}

pub(super) fn json_i64(event: &Value, key: &str) -> Option<i64> {
    if let Some(v) = event.get(key).and_then(|x| x.as_i64()) {
        return Some(v);
    }
    event
        .get("payload")
        .and_then(|pl| pl.get(key))
        .and_then(|x| x.as_i64())
}

pub(super) fn json_string_list(event: &Value, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(v) = event.get(key) {
        out.extend(value_string_list(v));
    }
    if let Some(pl) = event.get("payload") {
        if let Some(v) = pl.get(key) {
            out.extend(value_string_list(v));
        }
    }
    out
}

pub(super) fn parse_hex_rgb(raw: &str) -> Option<(u8, u8, u8)> {
    let s = raw.trim().strip_prefix('#').unwrap_or(raw.trim());
    if s.len() != 6 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let r = u8::from_str_radix(&s[0..2], 16).ok()?;
    let g = u8::from_str_radix(&s[2..4], 16).ok()?;
    let b = u8::from_str_radix(&s[4..6], 16).ok()?;
    Some((r, g, b))
}

pub(super) fn min_brightness_f0f0f0_closed(event: &Value) -> bool {
    for key in ["text_color", "foreground", "foreground_color", "font_color"] {
        if let Some(val) = json_str(event, key) {
            match parse_hex_rgb(&val) {
                Some((r, g, b)) => {
                    if r < 0xF0 || g < 0xF0 || b < 0xF0 {
                        return true;
                    }
                }
                None => return true,
            }
        }
    }
    false
}

pub(super) fn is_high_risk(event: &Value) -> bool {
    json_str(event, "risk_class")
        .map(|s| {
            s.trim().eq_ignore_ascii_case("high_risk") || s.trim().eq_ignore_ascii_case("high")
        })
        .unwrap_or(false)
}

/// Every writing rule decision comes from the one compiled wall set in aep-admit.
/// Unknown slugs under writing close (DENY on miss).
pub(super) fn writing_rule_closed(slug: &str, text: &str, event: &Value) -> bool {
    if slug == "min_brightness_f0f0f0" {
        return min_brightness_f0f0f0_closed(event);
    }
    if !aep_admit::WRITING_RULES.iter().any(|r| r.id == slug) {
        return true;
    }
    text.lines()
        .any(|line| aep_admit::line_closes_rule(slug, line))
}

pub(super) fn non_frame_wire(wire: &str) -> bool {
    !aep_admit_channel_order_walls::wire_is_allowed_frame(wire)
}
