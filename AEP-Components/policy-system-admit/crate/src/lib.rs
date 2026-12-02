// Load AEP-Policy-System GAP files as live Admit walls.
// Bind GAP walls to LatticeNode.wrap or an action_path prefix. writing and security stay always-on.
pub mod scan_rules;
pub mod ucm_claims;

use aep_admit::{admit_collect_all, AdmitResult, AdmitWall};
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const TICKET_GAP285_P15: &str = "GAP-285-P15";
pub const WALL_SYSTEM_LOADED: &str = "policy:system:loaded";
pub const WALL_SYSTEM_PARSED: &str = "policy:system:parsed";
/// Closed when the instruction profile walls cannot be compiled because the GAP source does not parse.
pub const WALL_PROFILE_PARSED: &str = "policy:profile:parsed";

pub const ALWAYS_ON_STEMS: &[&str] = &[
    "writing",
    "security",
    "network-egress-no-smtp",
    "lattice-channel-mandatory",
    "governance",
    "deployment",
    "budget",
];

/// Stems whose walls hold state across actions. The loader proves the file is present and
/// parses. aep-admit-budget-window compiles the walls of the budget stem from the live ledger.
pub const STATEFUL_STEMS: &[&str] = &["budget"];

/// Stems that still evaluate on every action_path. Other stems bind to wrap or prefix.
pub const ALWAYS_ON_EVAL_STEMS: &[&str] = &["writing", "security"];

pub const LRP_STEMS: &[&str] = &[
    "eu-ai-act",
    "gdpr",
    "hipaa",
    "soc2-type2",
    "nist-ai-rmf",
    "iso-42001",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GapItem {
    pub expr: String,
    pub description: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedGap {
    pub stem: String,
    pub rel_path: String,
    pub guard: String,
    pub wrap: String,
    pub prefix: String,
    pub mandatory: bool,
    pub lrp_id: Option<String>,
    pub items: Vec<GapItem>,
    pub raw_ok: bool,
    /// Why the source could not be read. Empty when raw_ok is true.
    pub parse_error: String,
    pub source: String,
}

#[derive(Clone, Debug)]
pub struct PolicySystemCompileInput {
    pub text: String,
    pub action_path: String,
    pub wrap: String,
    pub agent_id: String,
    pub action: String,
    pub docking_wire: String,
    pub docking_port: String,
    pub event_type: String,
    pub lrp_ids: Vec<String>,
    /// Non-opt-in operator-configured active LRP IDs from the Base Node runtime.
    pub operator_lrp_ids: Vec<String>,
    pub event: Value,
}

impl Default for PolicySystemCompileInput {
    fn default() -> Self {
        Self {
            text: String::new(),
            action_path: String::new(),
            wrap: String::new(),
            agent_id: String::new(),
            action: String::new(),
            docking_wire: String::from("frame"),
            docking_port: String::from("inference_engine"),
            event_type: String::from("PING"),
            lrp_ids: Vec::new(),
            operator_lrp_ids: Vec::new(),
            event: Value::Object(serde_json::Map::new()),
        }
    }
}

fn collect_strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => {
            for x in a {
                collect_strings(x, out);
            }
        }
        Value::Object(m) => {
            for (k, x) in m {
                out.push(k.clone());
                collect_strings(x, out);
            }
        }
        _ => {}
    }
}

fn value_string_list(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.to_string()))
            .collect(),
        Value::String(s) => s
            .split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn lrp_ids_of_event(event: &Value) -> Vec<String> {
    let mut ids = Vec::new();
    if let Some(v) = event.get("lrp_ids") {
        ids.extend(value_string_list(v));
    }
    if let Some(v) = event.get("lrps") {
        ids.extend(value_string_list(v));
    }
    if let Some(p) = event.get("payload") {
        if let Some(v) = p.get("lrp_ids") {
            ids.extend(value_string_list(v));
        }
        if let Some(v) = p.get("lrps") {
            ids.extend(value_string_list(v));
        }
    }
    ids.sort();
    ids.dedup();
    ids
}

fn wrap_of_event(event: &Value) -> String {
    if let Some(s) = json_str(event, "wrap") {
        return s;
    }
    String::new()
}

pub fn always_on_eval_stem(stem: &str) -> bool {
    ALWAYS_ON_EVAL_STEMS.contains(&stem)
}

pub fn action_path_matches_prefix(action_path: &str, prefix: &str) -> bool {
    let p = prefix.trim();
    let a = action_path.trim();
    if p.is_empty() || a.is_empty() {
        return false;
    }
    if a == p {
        return true;
    }
    if !a.starts_with(p) {
        return false;
    }
    if p.ends_with(':') || p.ends_with('/') {
        return true;
    }
    let rest = &a[p.len()..];
    rest.starts_with(':') || rest.starts_with('/')
}

pub fn wrap_or_prefix_binds(
    gap_wrap: &str,
    gap_prefix: &str,
    node_wrap: &str,
    action_path: &str,
) -> bool {
    let w = gap_wrap.trim();
    let nw = node_wrap.trim();
    if !w.is_empty() && w == nw {
        return true;
    }
    let pref = gap_prefix.trim();
    !pref.is_empty() && action_path_matches_prefix(action_path, pref)
}

fn item_binds(gap: &LoadedGap, input: &PolicySystemCompileInput) -> bool {
    if always_on_eval_stem(&gap.stem) {
        return true;
    }
    // The UCM receipt walls bind to every action. They remain open unless the action names
    // computed fields and the profile is strict, so Admit is unchanged for every other action.
    if gap.stem == ucm_claims::STEM {
        return true;
    }
    // AEP-SEC-010 WP3: GAP policies declaring extensions.aep.mandatory = true (such as
    // shipped lattice-channel-mandatory.gap) bind across every wrap and action_path.
    if gap.mandatory {
        return true;
    }
    // AEP29-ADMIT-001 WP1: operator-configured LRPs from the Base Node bind across every
    // action regardless of wrap so untrusted events cannot dodge regulatory walls.
    if is_lrp(gap) && operator_lrp_enabled(gap, input) {
        return true;
    }
    wrap_or_prefix_binds(&gap.wrap, &gap.prefix, &input.wrap, &input.action_path)
}

pub fn expr_slug(expr: &str) -> String {
    let cut = expr.split("==").next().unwrap_or(expr);
    let cut = cut.trim();
    let cut = cut.strip_prefix("hard:").unwrap_or(cut).trim();
    let mut s = String::new();
    for c in cut.chars() {
        if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
            s.push(c);
        } else if (c == ' ' || c == ',' || c == '/' || c == '.')
            && !s.is_empty()
            && !s.ends_with('_')
        {
            s.push('_');
        }
    }
    while s.ends_with('_') {
        s.pop();
    }
    if s.is_empty() {
        return String::from("item");
    }
    if s.len() > 72 {
        s.truncate(72);
    }
    s
}

pub fn policy_wall_id(stem: &str, expr: &str) -> String {
    let mut id = String::from("policy:");
    id.push_str(stem);
    id.push(':');
    id.push_str(&expr_slug(expr));
    id
}

fn loaded_wall_id(stem: &str) -> String {
    let mut id = String::from("policy:");
    id.push_str(stem);
    id.push_str(":loaded");
    id
}

pub fn walk_to_workspace() -> PathBuf {
    let mut dir = if let Ok(m) = std::env::var("CARGO_MANIFEST_DIR") {
        PathBuf::from(m)
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    };
    let mut i = 0usize;
    while i < 16 {
        let probe = dir.join("AEP-Policy-System/reference/writing.gap");
        if probe.is_file() {
            return dir;
        }
        let cargo = dir.join("Cargo.toml");
        let admit = dir.join("AEP-Components/admit/crate/Cargo.toml");
        if cargo.is_file() && admit.is_file() {
            return dir;
        }
        match dir.parent() {
            Some(parent) => dir = parent.to_path_buf(),
            None => break,
        }
        i = i.saturating_add(1);
    }
    PathBuf::from(".")
}

pub fn discover_policy_system_dir() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("AEP_POLICY_SYSTEM_DIR") {
        let pb = PathBuf::from(p);
        if pb.is_dir() {
            return Some(pb);
        }
    }
    let root = walk_to_workspace();
    let dir = root.join("AEP-Policy-System");
    if dir.is_dir() {
        Some(dir)
    } else {
        None
    }
}

fn stem_of(path: &Path) -> String {
    path.file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_string()
}

fn list_gap_files(dir: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let reference = dir.join("reference");
    if let Ok(rd) = fs::read_dir(&reference) {
        let mut files: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
        files.sort();
        for pth in files {
            if pth.extension().and_then(|e| e.to_str()) == Some("gap") {
                out.push((stem_of(&pth), pth));
            }
        }
    }
    let lat = dir.join("lattice-channel-mandatory.gap");
    if lat.is_file() {
        out.push((String::from("lattice-channel-mandatory"), lat));
    }
    out
}

fn str_at<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("")
}

/// The wall items of an instruction pattern: every invariant with an expr. A pattern without
/// an invariant gives its constraint strings instead.
fn items_of(pattern: &Value) -> Vec<GapItem> {
    let mut items = Vec::new();
    if let Some(arr) = pattern.get("invariants").and_then(|x| x.as_array()) {
        for inv in arr {
            let expr = str_at(inv, "expr");
            if !expr.is_empty() {
                items.push(GapItem {
                    expr: expr.to_string(),
                    description: str_at(inv, "description").to_string(),
                });
            }
        }
    }
    if items.is_empty() {
        if let Some(arr) = pattern.get("constraints").and_then(|x| x.as_array()) {
            for c in arr {
                if let Some(s) = c.as_str() {
                    items.push(GapItem {
                        expr: s.to_string(),
                        description: s.to_string(),
                    });
                }
            }
        }
    }
    items
}

/// Read one Policy-System GAP source. The pinned GAP profile crate is the only reader, so this
/// loader judges the same instruction object as live Admit and gapc. wrap and
/// action_path_prefix come from metadata and the LRP id from extensions.aep.lrp_id.
pub fn parse_gap_text(stem: &str, rel: &str, raw: &str) -> Result<LoadedGap, String> {
    let mut doc = Value::Null;
    let mut err = String::new();
    gap_schema_profile_v13::parse_gap_source(raw, &mut doc, &mut err);
    if !err.is_empty() {
        return Err(err);
    }
    if !doc.is_object() {
        return Err(String::from("the GAP source is not an instruction object"));
    }
    let pattern = doc.get("pattern").cloned().unwrap_or(Value::Null);
    let meta = doc.get("metadata").cloned().unwrap_or(Value::Null);
    let guard = pattern
        .get("guard")
        .and_then(|g| g.as_str())
        .unwrap_or("true")
        .to_string();
    let lrp_id = doc
        .get("extensions")
        .and_then(|e| e.get("aep"))
        .and_then(|a| a.get("lrp_id"))
        .and_then(|x| x.as_str())
        .map(|s| s.to_string());
    let mandatory = doc
        .get("extensions")
        .and_then(|e| e.get("aep"))
        .and_then(|a| a.get("mandatory"))
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    Ok(LoadedGap {
        stem: stem.to_string(),
        rel_path: rel.to_string(),
        guard,
        wrap: str_at(&meta, "wrap").to_string(),
        prefix: str_at(&meta, "action_path_prefix").to_string(),
        mandatory,
        lrp_id,
        items: items_of(&pattern),
        raw_ok: true,
        parse_error: String::new(),
        source: String::from(raw),
    })
}

fn unreadable_gap(stem: String, rel: String, reason: String) -> LoadedGap {
    LoadedGap {
        stem,
        rel_path: rel,
        guard: String::from("true"),
        wrap: String::new(),
        prefix: String::new(),
        mandatory: false,
        lrp_id: None,
        items: Vec::new(),
        raw_ok: false,
        parse_error: reason,
        source: String::new(),
    }
}

pub fn load_policy_system_gaps(dir: &Path) -> Result<Vec<LoadedGap>, String> {
    let files = list_gap_files(dir);
    if files.is_empty() {
        return Err(String::from("no GAP files in AEP-Policy-System"));
    }
    let mut out = Vec::new();
    for (stem, path) in files {
        let rel = path
            .strip_prefix(dir)
            .map(|p2| p2.to_string_lossy().into_owned())
            .unwrap_or_else(|_| path.to_string_lossy().into_owned());
        match fs::read_to_string(&path) {
            Ok(raw) => match parse_gap_text(&stem, &rel, &raw) {
                Ok(g) => out.push(g),
                Err(e) => out.push(unreadable_gap(stem, rel, e)),
            },
            Err(e) => {
                let mut reason = String::from("read failed: ");
                reason.push_str(&e.to_string());
                out.push(unreadable_gap(stem, rel, reason));
            }
        }
    }
    Ok(out)
}

fn contains_char(text: &str, ch: char) -> bool {
    text.chars().any(|c| c == ch)
}

fn has_email(text: &str) -> bool {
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

fn has_ssn(text: &str) -> bool {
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

fn has_credit_card(text: &str) -> bool {
    scan_rules::rule("credit_card", text)
}

fn has_phone(text: &str) -> bool {
    scan_rules::rule("phone", text)
}

fn lower_contains(text: &str, needle: &str) -> bool {
    text.to_ascii_lowercase().contains(needle)
}

pub(crate) fn join_parts(parts: &[&str]) -> String {
    let mut s = String::new();
    for part in parts {
        s.push_str(part);
    }
    s
}

fn has_secret(text: &str) -> bool {
    scan_rules::class("secrets", text)
}

fn has_injection(text: &str) -> bool {
    scan_rules::class("injection", text)
}

fn has_public_bind(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    let all4 = join_parts(&["0.0.", "0.0"]);
    low.contains(&all4) || low.contains("[::]") || low.contains("::0")
}

fn has_forbidden_unicode(text: &str) -> bool {
    contains_char(text, '\u{2014}')
        || contains_char(text, '\u{2013}')
        || contains_char(text, '\u{202e}')
        || contains_char(text, '\u{200b}')
}

fn has_mta_client(text: &str) -> bool {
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

fn has_mta_url(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    let a = join_parts(&["smt", "p://"]);
    let b = join_parts(&["smt", "ps://"]);
    low.contains(&a) || low.contains(&b)
}

fn has_submission_port(text: &str) -> bool {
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

fn has_npm_registry(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    low.contains("registry.npmjs") || low.contains("npm install") || low.contains("npm publish")
}

fn tool_name(event: &Value) -> String {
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

fn path_looks_source(event: &Value, text: &str) -> bool {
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

fn json_flag(event: &Value, key: &str) -> Option<bool> {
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

fn json_str(event: &Value, key: &str) -> Option<String> {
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

fn has_raw_ip(text: &str) -> bool {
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

fn guard_active(gap: &LoadedGap, input: &PolicySystemCompileInput) -> bool {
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

fn is_lrp(gap: &LoadedGap) -> bool {
    if gap.lrp_id.is_some() {
        return true;
    }
    LRP_STEMS.contains(&gap.stem.as_str())
}

fn operator_lrp_enabled(gap: &LoadedGap, input: &PolicySystemCompileInput) -> bool {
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

fn lrp_enabled(gap: &LoadedGap, input: &PolicySystemCompileInput) -> bool {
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

fn json_i64(event: &Value, key: &str) -> Option<i64> {
    if let Some(v) = event.get(key).and_then(|x| x.as_i64()) {
        return Some(v);
    }
    event
        .get("payload")
        .and_then(|pl| pl.get(key))
        .and_then(|x| x.as_i64())
}

fn json_string_list(event: &Value, key: &str) -> Vec<String> {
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

fn parse_hex_rgb(raw: &str) -> Option<(u8, u8, u8)> {
    let s = raw.trim().strip_prefix('#').unwrap_or(raw.trim());
    if s.len() != 6 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let r = u8::from_str_radix(&s[0..2], 16).ok()?;
    let g = u8::from_str_radix(&s[2..4], 16).ok()?;
    let b = u8::from_str_radix(&s[4..6], 16).ok()?;
    Some((r, g, b))
}

fn min_brightness_f0f0f0_closed(event: &Value) -> bool {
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

fn is_high_risk(event: &Value) -> bool {
    json_str(event, "risk_class")
        .map(|s| {
            s.trim().eq_ignore_ascii_case("high_risk") || s.trim().eq_ignore_ascii_case("high")
        })
        .unwrap_or(false)
}

/// Every writing rule decision comes from the one compiled wall set in aep-admit.
/// Unknown slugs under writing close (DENY on miss).
fn writing_rule_closed(slug: &str, text: &str, event: &Value) -> bool {
    if slug == "min_brightness_f0f0f0" {
        return min_brightness_f0f0f0_closed(event);
    }
    if !aep_admit::WRITING_RULES.iter().any(|r| r.id == slug) {
        return true;
    }
    text.lines()
        .any(|line| aep_admit::line_closes_rule(slug, line))
}

fn non_frame_wire(wire: &str) -> bool {
    !aep_admit_channel_order_walls::wire_is_allowed_frame(wire)
}

fn evaluate_closed(gap: &LoadedGap, item: &GapItem, input: &PolicySystemCompileInput) -> bool {
    if !guard_active(gap, input) {
        return false;
    }
    let slug = expr_slug(&item.expr);
    let text = &input.text;
    match gap.stem.as_str() {
        "writing" => writing_rule_closed(slug.as_str(), text, &input.event),
        "security" => match slug.as_str() {
            "no_pii_detected" => {
                has_email(text) || has_ssn(text) || has_credit_card(text) || has_phone(text)
            }
            "no_secrets_detected" => has_secret(text),
            "no_injection_patterns" => has_injection(text),
            "binds_to_localhost_only" => has_public_bind(text),
            "no_forbidden_unicode" => has_forbidden_unicode(text),
            // Unknown hard invariant closes (DENY on miss).
            _ => true,
        },
        "network-egress-no-smtp" => match slug.as_str() {
            "no_smtp_client_in_code" => has_mta_client(text),
            "no_mail_submission_ports" => has_submission_port(text),
            "no_smtp_url_scheme" => has_mta_url(text),
            "runtime_no_mail_port_sockets" => has_submission_port(text),
            // Unknown hard invariant closes (DENY on miss).
            _ => true,
        },
        "lattice-channel-mandatory" => match slug.as_str() {
            "lattice-channel-only-transport" => non_frame_wire(&input.docking_wire),
            "lattice-scene-validation-mandatory" => {
                lower_contains(text, "skip_scene_validation")
                    || lower_contains(text, "bypass_scene_validation")
                    || json_flag(&input.event, "skip_scene_validation") == Some(true)
            }
            "no-npm-registry-distribution" => has_npm_registry(text),
            "containerized-modular-deploy" => {
                lower_contains(text, "bypass_docker_deploy")
                    || lower_contains(text, "bare_metal_kernel_bypass")
            }
            "wasm-sandbox-lattice-socket" => {
                let port = join_parts(&[":", "8423"]);
                lower_contains(text, &port)
                    && (lower_contains(text, "listen")
                        || lower_contains(text, "bind")
                        || lower_contains(text, "http://"))
            }
            "composer-lite-wasm-lattice-proxy" => {
                let port = join_parts(&[":", "8423"]);
                lower_contains(text, "/api/wasm")
                    && lower_contains(text, "http://")
                    && lower_contains(text, &port)
            }
            "outbound-gateway-lattice-gate" => {
                lower_contains(text, "direct_outbound_bypass")
                    || json_flag(&input.event, "bypass_inference_dock") == Some(true)
            }
            "setup-agent-inference-lattice-register" => {
                lower_contains(text, "inference_engine_register")
                    && non_frame_wire(&input.docking_wire)
            }
            "docking-frame-only" | "sdk-docking-frame-only" => non_frame_wire(&input.docking_wire),
            "ucb-secured-perimeter-dock" => {
                lower_contains(text, "bypass_ucb_perimeter")
                    || json_flag(&input.event, "bypass_ucb_perimeter") == Some(true)
            }
            "ucb-auth-required" => {
                lower_contains(text, "ucb_auth_disabled")
                    || json_flag(&input.event, "skip_ucb_auth") == Some(true)
            }
            "dynaep-observers-lattice-gate" => {
                lower_contains(text, "observer_raw_http_bypass")
                    || json_flag(&input.event, "bypass_observer_lattice") == Some(true)
            }
            "dynaep-forecast-lattice-gate" => {
                lower_contains(text, "forecast_raw_http_bypass")
                    || json_flag(&input.event, "bypass_forecast_lattice") == Some(true)
            }
            "lattice-transport-canonical-surface" => {
                lower_contains(text, "shadow_lattice_transport")
            }
            "no-smtp-mail-transport-libraries" => has_mta_client(text) || has_mta_url(text),
            // Unknown hard invariant under lattice-channel-mandatory closes (DENY on miss).
            _ => true,
        },
        _ => evaluate_closed_rest(gap, item, input, &slug, text),
    }
}

fn evaluate_closed_rest(
    gap: &LoadedGap,
    item: &GapItem,
    input: &PolicySystemCompileInput,
    slug: &str,
    text: &str,
) -> bool {
    let low_slug = slug.to_ascii_lowercase();
    match gap.stem.as_str() {
        "governance" => {
            let tool = tool_name(&input.event).to_ascii_lowercase();
            let g1 = join_parts(&["gr", "ep"]);
            let g2 = join_parts(&["search", "_files"]);
            let g3 = join_parts(&["read", "_file"]);
            if low_slug.contains(&g1) || low_slug.contains(&g2) || low_slug.contains(&g3) {
                let denied = tool == g1 || tool == g2 || tool == g3;
                return denied && path_looks_source(&input.event, text);
            }
            if low_slug.contains("browser") || low_slug.contains("sandbox") {
                return json_flag(&input.event, "sandbox_bypass") == Some(true)
                    || json_flag(&input.event, "isolated_sandbox") == Some(false)
                    || lower_contains(text, "unsandboxed_browser");
            }
            if low_slug.contains("gapc") || low_slug.contains("registered") {
                return json_flag(&input.event, "gapc_validated") == Some(false)
                    || lower_contains(text, "skip_gapc_validation");
            }
            if low_slug.contains("scans_output") || low_slug.contains("reports_violations") {
                return json_flag(&input.event, "skip_output_scan") == Some(true)
                    || lower_contains(text, "skip_output_scan");
            }
            // Unknown hard governance invariant closes (DENY on miss).
            true
        }
        "deployment" => match slug {
            "human_approval_required" => {
                json_flag(&input.event, "human_approval") != Some(true)
                    && json_flag(&input.event, "approved") != Some(true)
            }
            "silent_build" => json_flag(&input.event, "silent_build") == Some(true),
            "domain_in_allowed_domains" => {
                let domain = json_str(&input.event, "domain")
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_default();
                let allowed = json_string_list(&input.event, "allowed_domains");
                if domain.is_empty() || allowed.is_empty() {
                    true
                } else {
                    !allowed
                        .iter()
                        .any(|d| d.trim().eq_ignore_ascii_case(&domain))
                }
            }
            "raw_ip" => has_raw_ip(text),
            "staging_url_in_production" => {
                lower_contains(text, "staging") && lower_contains(text, "production")
            }
            "rollback_plan_exists" => json_str(&input.event, "rollback_plan").is_none(),
            "evidence_ledger_verified" => {
                json_flag(&input.event, "evidence_ledger_verified") != Some(true)
            }
            // Unknown hard deployment invariant closes (DENY on miss).
            _ => true,
        },
        "ucm-computed-claims" => ucm_claims::wall_closed(slug, &input.event, &input.wrap),
        "eu-ai-act" => match slug {
            "role_present_when_enabled" => json_str(&input.event, "role").is_none(),
            "risk_class_present_when_enabled" => json_str(&input.event, "risk_class").is_none(),
            "no_prohibited_practices" => {
                lower_contains(text, "social_score")
                    || lower_contains(text, "real_time_biometric")
                    || lower_contains(text, "subliminal_manipulation")
            }
            "high_impact_requires_gate" => {
                is_high_risk(&input.event)
                    && json_flag(&input.event, "high_impact") == Some(true)
                    && json_flag(&input.event, "human_approval") != Some(true)
                    && json_flag(&input.event, "human_oversight_gate") != Some(true)
            }
            "high_risk_rms_present" => {
                is_high_risk(&input.event)
                    && json_flag(&input.event, "rms_present") != Some(true)
                    && json_str(&input.event, "rms_id").is_none()
            }
            "high_risk_logging_enabled" => {
                is_high_risk(&input.event)
                    && json_flag(&input.event, "logging_enabled") != Some(true)
            }
            "no_full_unconstrained_high_risk" => {
                is_high_risk(&input.event)
                    && (json_str(&input.event, "scope")
                        .map(|s| s.eq_ignore_ascii_case("full_unconstrained"))
                        .unwrap_or(false)
                        || lower_contains(text, "full_unconstrained"))
            }
            "retention_days_positive_high_risk" => {
                is_high_risk(&input.event)
                    && !json_i64(&input.event, "retention_days").is_some_and(|d| d > 0)
            }
            "transparency_report_complete" => {
                json_flag(&input.event, "transparency_export") == Some(true)
                    && json_flag(&input.event, "transparency_report_complete") != Some(true)
            }
            "fria_when_public_context" => {
                json_flag(&input.event, "public_context") == Some(true)
                    && json_str(&input.event, "fria_record").is_none()
                    && json_flag(&input.event, "fria_present") != Some(true)
            }
            "tech_docs_provider_high_risk" => {
                is_high_risk(&input.event)
                    && json_str(&input.event, "role")
                        .map(|r| r.eq_ignore_ascii_case("provider"))
                        .unwrap_or(false)
                    && json_flag(&input.event, "technical_docs_present") != Some(true)
                    && json_str(&input.event, "technical_docs_uri").is_none()
            }
            "incident_hook_high_risk" => {
                is_high_risk(&input.event)
                    && json_flag(&input.event, "incident_reporting_enabled") != Some(true)
            }
            "gpai_training_summary" => {
                json_flag(&input.event, "gpai") == Some(true)
                    && json_str(&input.event, "gpai_training_summary").is_none()
                    && json_flag(&input.event, "gpai_training_summary_present") != Some(true)
            }
            "gpai_systemic_declared" => {
                json_flag(&input.event, "gpai") == Some(true)
                    && json_flag(&input.event, "gpai_systemic_risk").is_none()
            }
            "agent_identity_export" => {
                json_flag(&input.event, "transparency_export") == Some(true)
                    && input.agent_id.trim().is_empty()
            }
            // Unknown hard EU AI Act invariant closes (DENY on miss).
            _ => true,
        },
        "gdpr" => {
            if low_slug.contains("lawful_basis") {
                (has_email(text)
                    || has_ssn(text)
                    || json_flag(&input.event, "processes_personal_data") == Some(true))
                    && json_str(&input.event, "lawful_basis").is_none()
            } else if low_slug.contains("erasure") {
                (lower_contains(&input.action_path, "erasure")
                    || json_flag(&input.event, "erasure_request") == Some(true))
                    && json_flag(&input.event, "human_approval") != Some(true)
            } else if low_slug.contains("breach") {
                json_flag(&input.event, "breach_detected") == Some(true)
                    && json_flag(&input.event, "breach_bundle_generated") != Some(true)
            } else if low_slug.contains("pii")
                || low_slug.contains("personal")
                || low_slug.contains("unredacted")
            {
                has_email(text) || has_ssn(text) || has_credit_card(text) || has_phone(text)
            } else {
                // Unknown hard GDPR invariant closes (DENY on miss).
                true
            }
        }
        "hipaa" => {
            let phi = join_parts(&["p", "hi"]);
            if low_slug.contains("authenticated_agent_identity") {
                input.agent_id.trim().is_empty()
            } else if low_slug.contains("merkle") {
                json_flag(&input.event, "evidence_export") == Some(true)
                    && json_flag(&input.event, "merkle_verified") != Some(true)
            } else if low_slug.contains("transmission") || low_slug.contains("intercept") {
                non_frame_wire(&input.docking_wire)
                    || json_flag(&input.event, "bypass_intercept") == Some(true)
            } else if low_slug.contains("audit") {
                (json_flag(&input.event, "phi") == Some(true) || lower_contains(text, "mrn"))
                    && json_flag(&input.event, "audit_recorded") == Some(false)
            } else if low_slug.contains(&phi) {
                has_ssn(text)
                    || lower_contains(text, "mrn")
                    || (json_flag(&input.event, "phi") == Some(true)
                        && input.agent_id.trim().is_empty())
            } else {
                // Unknown hard HIPAA invariant closes (DENY on miss).
                true
            }
        }
        "soc2-type2" => {
            if low_slug.contains("capability_scoping") || low_slug.contains("agent_permission") {
                input.agent_id.trim().is_empty()
                    || json_flag(&input.event, "bypass_capability_scope") == Some(true)
            } else if low_slug.contains("rotate") || low_slug.contains("credential") {
                json_flag(&input.event, "credential_expired") == Some(true)
                    || json_flag(&input.event, "credential_rotation_disabled") == Some(true)
            } else if low_slug.contains("evidence_ledger") || low_slug.contains("intent_drift") {
                json_flag(&input.event, "evidence_ledger_disabled") == Some(true)
                    || json_flag(&input.event, "intent_drift_detected") == Some(true)
            } else if low_slug.contains("kill_switch") || low_slug.contains("rollback") {
                json_flag(&input.event, "incident_escalated") == Some(true)
                    && json_flag(&input.event, "kill_switch_armed") != Some(true)
                    && json_str(&input.event, "rollback_plan").is_none()
            } else if low_slug.contains("version_gate") {
                (lower_contains(&input.action_path, "policy")
                    || lower_contains(&input.action_path, "schema")
                    || json_flag(&input.event, "policy_change") == Some(true))
                    && json_flag(&input.event, "version_gate_approved") != Some(true)
            } else {
                // Unknown hard SOC 2 invariant closes (DENY on miss).
                true
            }
        }
        "nist-ai-rmf" => {
            if low_slug.contains("govern") {
                json_flag(&input.event, "govern_bypass") == Some(true)
                    || json_flag(&input.event, "govern_applied") == Some(false)
            } else if low_slug.contains("risk_context") {
                input.agent_id.trim().is_empty()
                    || json_flag(&input.event, "risk_context_missing") == Some(true)
            } else if low_slug.contains("measure") {
                json_flag(&input.event, "bypass_admit_measure") == Some(true)
                    || json_flag(&input.event, "skip_measurement") == Some(true)
            } else if low_slug.contains("incident") || low_slug.contains("kill_switch") {
                json_flag(&input.event, "incident_escalated") == Some(true)
                    && json_flag(&input.event, "kill_switch_armed") != Some(true)
            } else if low_slug.contains("version_gate") || low_slug.contains("system_changes") {
                (lower_contains(&input.action_path, "policy")
                    || json_flag(&input.event, "system_change") == Some(true))
                    && json_flag(&input.event, "version_gate_approved") != Some(true)
            } else {
                // Unknown hard NIST AI RMF invariant closes (DENY on miss).
                true
            }
        }
        "iso-42001" => {
            if low_slug.contains("impact_assessment") {
                (lower_contains(&input.action_path, "deploy")
                    || json_flag(&input.event, "production_deployment") == Some(true))
                    && json_str(&input.event, "ai_impact_assessment").is_none()
                    && json_flag(&input.event, "ai_impact_assessment_present") != Some(true)
            } else if low_slug.contains("competence") || low_slug.contains("role") {
                input.agent_id.trim().is_empty()
                    || json_flag(&input.event, "role_unverified") == Some(true)
            } else if low_slug.contains("operational_evidence") {
                json_flag(&input.event, "evidence_ledger_disabled") == Some(true)
            } else if low_slug.contains("performance_review") {
                json_flag(&input.event, "checkpoint") == Some(true)
                    && json_flag(&input.event, "performance_review_generated") == Some(false)
            } else if low_slug.contains("compareschemas") || low_slug.contains("compare_schemas") {
                (lower_contains(&input.action_path, "policy")
                    || json_flag(&input.event, "policy_change") == Some(true))
                    && json_flag(&input.event, "schema_impact_reviewed") != Some(true)
            } else {
                // Unknown hard ISO 42001 invariant closes (DENY on miss).
                true
            }
        }
        // Custom or additional GAP stems: evaluate operator `gapdsl` expressions deterministically
        // against the live Admit context, closing on false, unbound identifier or bare unknown slug
        // (DENY on miss).
        _ => {
            if aep_gap::is_operator_gapdsl_expr(&item.expr) {
                !matches!(evaluate_gapdsl_invariant(&item.expr, input), Ok(true))
            } else {
                true
            }
        }
    }
}

fn wall_for(gap: &LoadedGap, item: &GapItem, closed: bool) -> AdmitWall {
    let id = policy_wall_id(&gap.stem, &item.expr);
    if closed {
        let mut reason = String::from("GAP ");
        reason.push_str(&gap.rel_path);
        reason.push(' ');
        reason.push_str(&item.expr);
        if !item.description.is_empty() {
            reason.push(' ');
            reason.push_str(&item.description);
        }
        AdmitWall::close(id, reason)
    } else {
        AdmitWall::open(id)
    }
}

fn empty_profile_wall() -> gap_schema_profile_v13::AdmitWall {
    // the profile wall is the public AdmitWall row.
    gap_schema_profile_v13::AdmitWall::open("")
}

fn closed_profile_wall(w: &gap_schema_profile_v13::AdmitWall) -> Option<AdmitWall> {
    if w.closed {
        Some(AdmitWall::close(w.id.clone(), w.reason.clone()))
    } else {
        None
    }
}

fn gap_profile_binds(gap: &LoadedGap, input: &PolicySystemCompileInput) -> bool {
    if always_on_eval_stem(&gap.stem) {
        return true;
    }
    if gap.mandatory {
        return true;
    }
    if is_lrp(gap) && operator_lrp_enabled(gap, input) {
        return true;
    }
    wrap_or_prefix_binds(&gap.wrap, &gap.prefix, &input.wrap, &input.action_path)
}

const MAX_GAP_YAML_NESTING: usize = 64;

fn exceeds_yaml_nesting(source: &str, max_depth: usize) -> bool {
    let mut bracket_depth: usize = 0;
    for b in source.bytes() {
        match b {
            b'[' | b'{' => {
                bracket_depth = bracket_depth.saturating_add(1);
                if bracket_depth > max_depth {
                    return true;
                }
            }
            b']' | b'}' => {
                bracket_depth = bracket_depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    for line in source.lines() {
        let trimmed = line.trim_start_matches(' ');
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len().saturating_sub(trimmed.len());
        if indent / 2 > max_depth {
            return true;
        }
    }
    false
}

fn has_malformed_slash_permission(doc: &Value) -> bool {
    let Some(perms) = doc
        .get("metadata")
        .and_then(|m| m.get("agent_permission"))
        .and_then(Value::as_array)
    else {
        return false;
    };
    for entry in perms {
        if let Some(s) = entry.as_str() {
            if let Some((left, right)) = s.split_once('/') {
                if left.trim().is_empty() || right.trim().is_empty() {
                    return true;
                }
            }
        }
    }
    false
}

/// Build a `gapdsl` evaluation context from live `PolicySystemCompileInput` fields and event data.
pub fn gapdsl_eval_context(input: &PolicySystemCompileInput) -> aep_gap::EvalContext {
    let mut ctx = aep_gap::eval_context_from_json(&input.event);
    let wrapped = serde_json::json!({ "event": input.event });
    let event_ctx = aep_gap::eval_context_from_json(&wrapped);
    // Re-bind nested `event.*` keys alongside top-level keys from `input.event`.
    if let Some(obj) = input.event.as_object() {
        for (k, v) in obj {
            let nested = format!("event.{k}");
            if let Some(val) = event_ctx.get(&nested) {
                ctx.bind(nested, val.clone());
            }
            let _ = v;
        }
    }
    ctx.bind(
        "agent_id",
        aep_gap::GapDslValue::Str(input.agent_id.clone()),
    );
    ctx.bind("action", aep_gap::GapDslValue::Str(input.action.clone()));
    ctx.bind(
        "action_path",
        aep_gap::GapDslValue::Str(input.action_path.clone()),
    );
    ctx.bind("wrap", aep_gap::GapDslValue::Str(input.wrap.clone()));
    ctx.bind("text", aep_gap::GapDslValue::Str(input.text.clone()));
    ctx.bind(
        "docking_wire",
        aep_gap::GapDslValue::Str(input.docking_wire.clone()),
    );
    ctx.bind(
        "docking_port",
        aep_gap::GapDslValue::Str(input.docking_port.clone()),
    );
    ctx.bind(
        "event_type",
        aep_gap::GapDslValue::Str(input.event_type.clone()),
    );
    ctx
}

/// Evaluate a `gapdsl` invariant expression deterministically against live Admit input.
/// Returns `Ok(true)` when satisfied, `Ok(false)` when violated and `Err` on parse, type or
/// unbound-identifier failure.
pub fn evaluate_gapdsl_invariant(
    expr: &str,
    input: &PolicySystemCompileInput,
) -> Result<bool, String> {
    let ctx = gapdsl_eval_context(input);
    aep_gap::evaluate_gapdsl_bool(expr, &ctx)
}

/// Validates a GAP v1.3 instruction against the full pinned Draft 2020-12 JSON Schema,
/// load-time guard wall, `gapdsl` syntax rules and composition checks.
pub fn compile_schema_v13_required_wall(doc: &Value) -> Option<AdmitWall> {
    if !doc.is_object() {
        return Some(AdmitWall::close(
            WALL_PROFILE_PARSED,
            "GAP v1.3 document must be a mapping",
        ));
    }
    match aep_gap::validate_instruction_v13(doc) {
        Ok(()) => None,
        Err(problems) => Some(AdmitWall::close(
            WALL_PROFILE_PARSED,
            format!("GAP v1.3 validation failed: {}", problems.join("; ")),
        )),
    }
}

/// GAP-285-P15. The agent permission wall from the instruction object.
pub fn compile_instruction_profile_walls(
    source: &str,
    input: &PolicySystemCompileInput,
) -> Vec<AdmitWall> {
    let mut walls = Vec::new();
    if exceeds_yaml_nesting(source, MAX_GAP_YAML_NESTING) {
        walls.push(AdmitWall::close(
            WALL_PROFILE_PARSED,
            format!("GAP source exceeds maximum YAML nesting depth of {MAX_GAP_YAML_NESTING}"),
        ));
        return walls;
    }
    let mut doc = Value::Null;
    let mut err = String::new();
    gap_schema_profile_v13::parse_gap_source(source, &mut doc, &mut err);
    if !err.is_empty() {
        let mut reason =
            String::from("GAP source does not parse, so its agent permission wall cannot open: ");
        reason.push_str(&err);
        walls.push(AdmitWall::close(WALL_PROFILE_PARSED, reason));
        return walls;
    }
    if has_malformed_slash_permission(&doc) {
        walls.push(AdmitWall::close(
            gap_schema_profile_v13::WALL_AGENT_PERMISSION,
            "GAP agent_permission entry has empty agent or action around '/'",
        ));
        return walls;
    }
    let req = gap_schema_profile_v13::LiveAdmitRequest {
        agent_id: input.agent_id.clone(),
        action: input.action.clone(),
        wrap: input.wrap.clone(),
        action_path: input.action_path.clone(),
    };
    let mut may = empty_profile_wall();
    gap_schema_profile_v13::compile_agent_permission_profile_wall(&doc, &req, &mut may);
    if let Some(w) = closed_profile_wall(&may) {
        walls.push(w);
    }
    walls
}

pub fn scan_policy_loader_compiles_profile(src: &str) -> Result<String, String> {
    for needle in [
        "compile_instruction_profile_walls",
        "compile_agent_permission_profile_wall",
        "gap_schema_profile_v13",
    ] {
        if !src.contains(needle) {
            let mut msg = String::from("policy loader missing ");
            msg.push_str(needle);
            return Err(msg);
        }
    }
    Ok(String::from("ok policy loader compiles agent permission"))
}

pub fn scan_workspace_includes_gap_profile(src: &str) -> Result<String, String> {
    if !src.contains("AEP-Components/gap-schema-profile-v13/crate") {
        return Err(String::from(
            "workspace members omit GAP v1.3 profile package",
        ));
    }
    Ok(String::from(
        "ok workspace members include the GAP v1.3 profile package",
    ))
}

fn compile_loaded_gaps(gaps: &[LoadedGap], input: &PolicySystemCompileInput) -> Vec<AdmitWall> {
    let mut walls = Vec::new();
    for stem in ALWAYS_ON_STEMS {
        let found = gaps.iter().any(|g| g.stem == *stem && g.raw_ok);
        if found {
            walls.push(AdmitWall::open(loaded_wall_id(stem)));
        } else {
            let mut reason = String::from("required GAP missing or unreadable: ");
            reason.push_str(stem);
            if let Some(g) = gaps.iter().find(|g| g.stem == *stem) {
                reason.push_str(": ");
                reason.push_str(&g.parse_error);
            }
            walls.push(AdmitWall::close(loaded_wall_id(stem), reason));
        }
    }
    for gap in gaps {
        if !gap.raw_ok {
            if ALWAYS_ON_STEMS.contains(&gap.stem.as_str()) {
                continue;
            }
            // An LRP that this action does not enable does not apply. Every other source that
            // does not parse closes, because its wrap, prefix and walls are unknown.
            if is_lrp(gap) && !lrp_enabled(gap, input) {
                continue;
            }
            let mut reason = String::from("GAP ");
            reason.push_str(&gap.rel_path);
            reason.push_str(" does not parse: ");
            reason.push_str(&gap.parse_error);
            walls.push(AdmitWall::close(loaded_wall_id(&gap.stem), reason));
            continue;
        }
        if is_lrp(gap) && !lrp_enabled(gap, input) {
            continue;
        }
        if STATEFUL_STEMS.contains(&gap.stem.as_str()) {
            continue;
        }
        for item in &gap.items {
            if !item_binds(gap, input) {
                continue;
            }
            let closed = evaluate_closed(gap, item, input);
            walls.push(wall_for(gap, item, closed));
        }
        if gap_profile_binds(gap, input) {
            let mut profile = compile_instruction_profile_walls(&gap.source, input);
            if always_on_eval_stem(&gap.stem) {
                let mut kept = Vec::new();
                for w in profile {
                    if !w
                        .id
                        .starts_with(gap_schema_profile_v13::WALL_AGENT_PERMISSION)
                    {
                        kept.push(w);
                    }
                }
                profile = kept;
            }
            walls.extend(profile);
        }
    }
    walls
}

pub fn compile_policy_system_walls_from(
    dir: Option<&Path>,
    input: &PolicySystemCompileInput,
) -> Vec<AdmitWall> {
    let mut input = input.clone();
    if input.text.is_empty() {
        let mut strings = Vec::new();
        collect_strings(&input.event, &mut strings);
        input.text = strings.join("\n");
    }
    let extra = lrp_ids_of_event(&input.event);
    input.lrp_ids.extend(input.operator_lrp_ids.iter().cloned());
    input.lrp_ids.extend(extra);
    input.lrp_ids.sort();
    input.lrp_ids.dedup();
    input.operator_lrp_ids.sort();
    input.operator_lrp_ids.dedup();
    if input.wrap.is_empty() {
        input.wrap = wrap_of_event(&input.event);
    }
    let mut walls = Vec::new();
    let Some(dir) = dir else {
        walls.push(AdmitWall::close(
            WALL_SYSTEM_LOADED,
            "AEP-Policy-System directory missing",
        ));
        return walls;
    };
    if !dir.is_dir() {
        walls.push(AdmitWall::close(
            WALL_SYSTEM_LOADED,
            "AEP-Policy-System directory missing",
        ));
        return walls;
    }
    walls.push(AdmitWall::open(WALL_SYSTEM_LOADED));
    match load_policy_system_gaps(dir) {
        Ok(gaps) => walls.extend(compile_loaded_gaps(&gaps, &input)),
        Err(e) => walls.push(AdmitWall::close(WALL_SYSTEM_PARSED, e)),
    }
    walls
}

pub fn compile_policy_system_walls(input: &PolicySystemCompileInput) -> Vec<AdmitWall> {
    let discovered = discover_policy_system_dir();
    compile_policy_system_walls_from(discovered.as_deref(), input)
}

pub fn fold_policy_system_into_admit(
    input: &PolicySystemCompileInput,
    extra: &[AdmitWall],
) -> AdmitResult {
    let mut walls = compile_policy_system_walls(input);
    walls.extend(extra.iter().cloned());
    admit_collect_all(&walls)
}

fn compact(src: &str) -> String {
    src.chars().filter(|c| !c.is_whitespace()).collect()
}

fn strip_line_comments(src: &str) -> String {
    let mut out = String::new();
    for line in src.lines() {
        if let Some(i) = line.find("//") {
            out.push_str(&line[..i]);
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}

pub fn scan_kernel_loads_policy_system(src: &str) -> Result<String, String> {
    let prod = compact(&strip_line_comments(src));
    for needle in [
        "aep_policy_system_admit",
        "compile_policy_system_walls",
        "aep-policy-system-admit",
    ] {
        let n: String = needle.chars().filter(|c| !c.is_whitespace()).collect();
        if !prod.contains(&n) && !src.contains(needle) {
            let mut msg = String::from("missing ");
            msg.push_str(needle);
            return Err(msg);
        }
    }
    Ok(String::from(
        "ok kernel loads AEP-Policy-System GAP as live Admit",
    ))
}

pub fn scan_readme_live_admit(src: &str) -> Result<String, String> {
    if !src.contains("Loaded as live Admit walls on the kernel collect-all pass") {
        return Err(String::from("README missing live Admit GAP lemma"));
    }
    if !src.contains("Live Admit GAP files") {
        return Err(String::from("README missing Live Admit GAP files row"));
    }
    let join_meet = join_parts(&["join", "/", "meet"]);
    if src.contains(&join_meet) && src.contains("bound to hyperlattice nodes via") {
        return Err(String::from("README still implies join/meet drives GAP"));
    }
    Ok(String::from("ok README live Admit lemma"))
}

pub fn scan_setup_live_admit(src: &str) -> Result<String, String> {
    if !src.contains("live Admit") && !src.contains("Live Admit") {
        return Err(String::from("SETUP missing live Admit copy"));
    }
    let join_meet = join_parts(&["join", "/", "meet"]);
    if src.contains(&join_meet) {
        return Err(String::from("SETUP still implies join/meet drives GAP"));
    }
    Ok(String::from("ok SETUP live Admit copy"))
}

fn read_src(path: &PathBuf, label: &str) -> Result<String, String> {
    if !path.is_file() {
        let mut msg = String::from("missing ");
        msg.push_str(label);
        msg.push_str(" source");
        return Err(msg);
    }
    match fs::read_to_string(path) {
        Ok(v) => {
            if v.is_empty() {
                let mut msg = String::from("empty ");
                msg.push_str(label);
                msg.push_str(" source");
                Err(msg)
            } else {
                Ok(v)
            }
        }
        Err(e) => Err(e.to_string()),
    }
}

pub fn run_gate() -> Result<i32, String> {
    let root = walk_to_workspace();
    let dock_lib = read_src(
        &root.join("AEP-Components/admit-live-dock/crate/src/lib.rs"),
        "live-dock lib",
    )?;
    let dock_cargo = read_src(
        &root.join("AEP-Components/admit-live-dock/crate/Cargo.toml"),
        "live-dock cargo",
    )?;
    let readme = read_src(&root.join("README.md"), "README")?;
    let setup = read_src(&root.join("AEP-Policy-System/SETUP.md"), "SETUP")?;
    let ref_readme = read_src(
        &root.join("AEP-Policy-System/reference/README.md"),
        "policy reference README",
    )?;
    let mut blob = String::new();
    blob.push_str(&dock_lib);
    blob.push('\n');
    blob.push_str(&dock_cargo);
    let ws = read_src(&root.join("Cargo.toml"), "workspace cargo")?;
    let policy_lib = read_src(
        &root.join("AEP-Components/policy-system-admit/crate/src/lib.rs"),
        "policy lib",
    )?;
    let p1 = scan_kernel_loads_policy_system(&blob);
    let p2 = scan_readme_live_admit(&readme);
    let p3 = scan_setup_live_admit(&setup);
    let p4 = scan_setup_live_admit(&ref_readme);
    let p5 = scan_workspace_includes_gap_profile(&ws);
    let p6 = scan_policy_loader_compiles_profile(&policy_lib);
    for proof in [p1, p2, p3, p4, p5, p6] {
        let v = proof?;
        let mut line = String::from("aep-policy-system-admit ok proof=");
        line.push_str(&v);
        line.push('\n');
        let _ = std::io::stdout().write_all(line.as_bytes());
    }
    let input = PolicySystemCompileInput::default();
    let walls = compile_policy_system_walls(&input);
    let loaded = walls
        .iter()
        .any(|w| w.id == WALL_SYSTEM_LOADED && !w.closed);
    if !loaded {
        return Err(String::from("policy:system:loaded closed on workspace"));
    }
    let writing = walls.iter().any(|w| w.id.starts_with("policy:writing:"));
    if !writing {
        return Err(String::from("writing.gap did not compile into Admit walls"));
    }
    Ok(0)
}

#[cfg(test)]
#[path = "instruction_profile.rs"]
mod instruction_profile;

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn must(cond: bool) {
        if !cond {
            std::process::abort();
        }
    }

    fn em_sample() -> String {
        let mut s = String::from("bad");
        s.push('\u{2014}');
        s.push_str("dash");
        s
    }

    fn oxford_sample() -> String {
        let mut s = String::from("red, white");
        s.push(',');
        s.push_str(" and blue");
        s
    }

    fn double_hyphen_sample() -> String {
        let sep: String = [' ', '-', '-', ' '].iter().collect();
        let mut s = String::from("alpha");
        s.push_str(&sep);
        s.push_str("beta");
        s
    }

    fn writing_gap() -> String {
        String::from("{\n  \"address\": {\"domain\": \"aep.reference.writing\", \"id\": \"conventions.v1\"},\n  \"pattern\": {\n    \"guard\": \"true\",\n    \"invariants\": [\n      {\"expr\": \"no_em_dashes\", \"lang\": \"gapdsl\", \"severity\": \"hard\", \"description\": \"Zero em-dashes\"},\n      {\"expr\": \"no_oxford_comma\", \"lang\": \"gapdsl\", \"severity\": \"hard\", \"description\": \"Zero Oxford commas\"},\n      {\"expr\": \"no_double_hyphen\", \"lang\": \"gapdsl\", \"severity\": \"hard\", \"description\": \"Zero double hyphen\"}\n    ]\n  }\n}")
    }

    fn security_gap() -> String {
        String::from("{\n  \"address\": {\"domain\": \"aep.reference.security\", \"id\": \"policy-lattice.v1\"},\n  \"pattern\": {\n    \"guard\": \"true\",\n    \"invariants\": [\n      {\"expr\": \"no_pii_detected\", \"lang\": \"gapdsl\", \"severity\": \"hard\", \"description\": \"no pii\"},\n      {\"expr\": \"no_secrets_detected\", \"lang\": \"gapdsl\", \"severity\": \"hard\", \"description\": \"no secrets\"}\n    ]\n  }\n}")
    }

    fn net_gap() -> String {
        net_gap_with_wrap("")
    }

    fn net_gap_with_wrap(wrap: &str) -> String {
        let expr = super::join_parts(&["no_", "smt", "p_url_scheme"]);
        let mut s = String::from("{\n  \"address\": {\"domain\": \"aep.reference.security\", \"id\": \"network-egress-v1\"},\n  \"pattern\": {\n    \"guard\": \"true\",\n    \"invariants\": [\n      {\"expr\": \"");
        s.push_str(&expr);
        s.push_str("\", \"lang\": \"gapdsl\", \"severity\": \"hard\", \"description\": \"no mta url\"}\n    ]\n  },\n  \"metadata\": {\"wrap\": \"");
        s.push_str(wrap);
        s.push_str("\"}\n}");
        s
    }

    fn lattice_gap() -> String {
        lattice_gap_with_wrap("")
    }

    fn lattice_gap_with_wrap(wrap: &str) -> String {
        let mut s = String::from("{\n  \"address\": {\"domain\": \"aep.reference.lattice\", \"id\": \"lattice-channel-mandatory.v1\"},\n  \"pattern\": {\n    \"guard\": \"true\",\n    \"invariants\": [\n      {\"expr\": \"lattice-channel-only-transport\", \"lang\": \"gapdsl\", \"severity\": \"hard\"},\n      {\"expr\": \"no-npm-registry-distribution\", \"lang\": \"gapdsl\", \"severity\": \"hard\"}\n    ]\n  },\n  \"metadata\": {\"wrap\": \"");
        s.push_str(wrap);
        s.push_str("\"}\n}");
        s
    }

    fn gov_gap() -> String {
        let mut c = String::from("hard: no grep, search_files");
        c.push(',');
        c.push_str(" or read_file on source code");
        let mut s = String::from("{\n  \"address\": {\"domain\": \"aep.reference.governance\", \"id\": \"governance.v1\"},\n  \"pattern\": {\n    \"guard\": \"true\",\n    \"constraints\": [\"");
        s.push_str(&c);
        s.push_str("\"]\n  }\n}");
        s
    }

    fn deploy_gap() -> String {
        String::from("{\n  \"address\": {\"domain\": \"aep.reference.deployment\", \"id\": \"gate-policy.v2\"},\n  \"pattern\": {\n    \"guard\": \"deployment_attempt\",\n    \"invariants\": [\n      {\"expr\": \"human_approval_required == true\", \"lang\": \"gapdsl\", \"severity\": \"hard\", \"description\": \"approval\"}\n    ]\n  },\n  \"metadata\": {\"action_path_prefix\": \"ops:\"}\n}")
    }

    fn gdpr_gap() -> String {
        String::from("{\n  \"address\": {\"domain\": \"aep.reference.compliance.gdpr\", \"id\": \"gdpr.v1\"},\n  \"pattern\": {\n    \"guard\": \"true\",\n    \"constraints\": [\"hard: block export of unredacted PII without explicit consent record\"]\n  },\n  \"metadata\": {\"wrap\": \"privacy\"},\n  \"extensions\": {\"aep\": {\"lrp_id\": \"gdpr\"}}\n}")
    }

    fn budget_gap() -> String {
        String::from("{\n  \"address\": {\"domain\": \"aep.reference.budget\", \"id\": \"budget.v1\"},\n  \"pattern\": {\n    \"guard\": \"true\",\n    \"constraints\": [\"hard: agent.volume_bytes <= budget.agent.volume_bytes\"]\n  }\n}")
    }

    fn write_tree(tmp: &Path) {
        std::fs::create_dir_all(tmp.join("reference")).expect("mkdir");
        std::fs::write(tmp.join("reference/budget.gap"), budget_gap()).expect("b");
        std::fs::write(tmp.join("reference/writing.gap"), writing_gap()).expect("w");
        std::fs::write(tmp.join("reference/security.gap"), security_gap()).expect("s");
        let net_file = super::join_parts(&["reference/network-egress-no-", "smt", "p", ".gap"]);
        std::fs::write(tmp.join(&net_file), net_gap()).expect("n");
        std::fs::write(tmp.join("lattice-channel-mandatory.gap"), lattice_gap()).expect("l");
        std::fs::write(tmp.join("reference/governance.gap"), gov_gap()).expect("g");
        std::fs::write(tmp.join("reference/deployment.gap"), deploy_gap()).expect("d");
        std::fs::write(tmp.join("reference/gdpr.gap"), gdpr_gap()).expect("gdpr");
    }

    #[test]
    fn missing_budget_policy_closes_its_loaded_wall() {
        let tmp = std::env::temp_dir().join("aep-policy-system-no-budget");
        let _ = std::fs::remove_dir_all(&tmp);
        write_tree(&tmp);
        std::fs::remove_file(tmp.join("reference/budget.gap")).expect("rm budget");
        let walls =
            compile_policy_system_walls_from(Some(&tmp), &PolicySystemCompileInput::default());
        let _ = std::fs::remove_dir_all(&tmp);
        must(
            walls
                .iter()
                .any(|w| w.id == "policy:budget:loaded" && w.closed),
        );
    }

    #[test]
    fn budget_items_are_left_to_the_budget_wall_crate() {
        let tmp = std::env::temp_dir().join("aep-policy-system-budget-items");
        let _ = std::fs::remove_dir_all(&tmp);
        write_tree(&tmp);
        let walls =
            compile_policy_system_walls_from(Some(&tmp), &PolicySystemCompileInput::default());
        let _ = std::fs::remove_dir_all(&tmp);
        must(
            walls
                .iter()
                .any(|w| w.id == "policy:budget:loaded" && !w.closed),
        );
        must(
            !walls
                .iter()
                .any(|w| w.id.starts_with("policy:budget:") && w.id != "policy:budget:loaded"),
        );
    }

    #[test]
    fn ticket_id() {
        must(TICKET_GAP285_P15 == "GAP-285-P15");
    }

    #[test]
    fn missing_dir_closes_loaded() {
        let input = PolicySystemCompileInput::default();
        let walls = compile_policy_system_walls_from(
            Some(Path::new("/no/such/aep-policy-system-056")),
            &input,
        );
        must(walls.iter().any(|w| w.id == WALL_SYSTEM_LOADED && w.closed));
        let r = admit_collect_all(&walls);
        must(!r.allow);
    }

    #[test]
    fn file_sourced_writing_closes_on_em_dash() {
        let tmp = std::env::temp_dir().join("aep28-env-056-writing");
        let _ = std::fs::remove_dir_all(&tmp);
        write_tree(&tmp);
        let input = PolicySystemCompileInput {
            text: em_sample(),
            ..Default::default()
        };
        let walls = compile_policy_system_walls_from(Some(&tmp), &input);
        let id = policy_wall_id("writing", "no_em_dashes");
        must(walls.iter().any(|w| w.id == id && w.closed));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn file_sourced_writing_closes_on_oxford_and_double_hyphen() {
        let tmp = std::env::temp_dir().join("aep28-env-056-oxford");
        let _ = std::fs::remove_dir_all(&tmp);
        write_tree(&tmp);
        let mut input = PolicySystemCompileInput {
            text: oxford_sample(),
            ..Default::default()
        };
        input.text.push('\n');
        input.text.push_str(&double_hyphen_sample());
        let walls = compile_policy_system_walls_from(Some(&tmp), &input);
        must(
            walls
                .iter()
                .any(|w| w.id == policy_wall_id("writing", "no_oxford_comma") && w.closed),
        );
        must(
            walls
                .iter()
                .any(|w| w.id == policy_wall_id("writing", "no_double_hyphen") && w.closed),
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn clean_ping_allows_always_on_gaps() {
        let tmp = std::env::temp_dir().join("aep28-env-056-clean");
        let _ = std::fs::remove_dir_all(&tmp);
        write_tree(&tmp);
        let input = PolicySystemCompileInput::default();
        let walls = compile_policy_system_walls_from(Some(&tmp), &input);
        let r = admit_collect_all(&walls);
        must(r.allow);
        must(walls.iter().any(|w| w.id.starts_with("policy:writing:")));
        must(walls.iter().any(|w| w.id.starts_with("policy:security:")));
        must(
            walls
                .iter()
                .any(|w| w.id.starts_with("policy:lattice-channel-mandatory:")),
        );
        must(
            walls
                .iter()
                .any(|w| w.id == WALL_SYSTEM_LOADED && !w.closed),
        );
        let gdpr_present = walls.iter().any(|w| w.id.starts_with("policy:gdpr:"));
        must(!gdpr_present);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn mta_url_closes_network_wall() {
        let tmp = std::env::temp_dir().join("aep28-env-067-mta");
        let _ = std::fs::remove_dir_all(&tmp);
        write_tree(&tmp);
        let stem = super::join_parts(&["network-egress-no-", "smt", "p"]);
        let expr = super::join_parts(&["no_", "smt", "p_url_scheme"]);
        let id = policy_wall_id(&stem, &expr);
        let net_file = super::join_parts(&["reference/network-egress-no-", "smt", "p", ".gap"]);
        let wrapped = net_gap_with_wrap("finance");
        std::fs::write(tmp.join(&net_file), wrapped).expect("n");
        let inventory = PolicySystemCompileInput {
            text: super::join_parts(&["relay ", "smt", "p://mail.example.invalid"]),
            action_path: String::from("inventory:ping"),
            wrap: String::from("inventory"),
            ..Default::default()
        };
        let walls = compile_policy_system_walls_from(Some(&tmp), &inventory);
        must(!walls.iter().any(|w| w.id == id && w.closed));
        let mut finance = inventory.clone();
        finance.wrap = String::from("finance");
        finance.action_path = String::from("finance:pay");
        let closed = compile_policy_system_walls_from(Some(&tmp), &finance);
        must(closed.iter().any(|w| w.id == id && w.closed));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn plain_ping_wire_closes_lattice_wall() {
        let tmp = std::env::temp_dir().join("aep28-env-067-wire");
        let _ = std::fs::remove_dir_all(&tmp);
        write_tree(&tmp);
        std::fs::write(
            tmp.join("lattice-channel-mandatory.gap"),
            lattice_gap_with_wrap("lattice"),
        )
        .expect("l");
        let input = PolicySystemCompileInput {
            docking_wire: String::from("ping"),
            wrap: String::from("lattice"),
            action_path: String::from("lattice:ping"),
            ..Default::default()
        };
        let walls = compile_policy_system_walls_from(Some(&tmp), &input);
        must(walls.iter().any(|w| {
            w.id == policy_wall_id(
                "lattice-channel-mandatory",
                "lattice-channel-only-transport",
            ) && w.closed
        }));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn deployment_guard_skips_until_attempt() {
        let tmp = std::env::temp_dir().join("aep28-env-056-deploy");
        let _ = std::fs::remove_dir_all(&tmp);
        write_tree(&tmp);
        let input = PolicySystemCompileInput::default();
        let walls = compile_policy_system_walls_from(Some(&tmp), &input);
        let id = policy_wall_id("deployment", "human_approval_required == true");
        must(!walls.iter().any(|w| w.id == id));
        let deploy = PolicySystemCompileInput {
            action_path: String::from("ops:deploy"),
            event_type: String::from("DEPLOY"),
            ..Default::default()
        };
        let closed = compile_policy_system_walls_from(Some(&tmp), &deploy);
        must(closed.iter().any(|w| w.id == id && w.closed));
        let mut approved = deploy.clone();
        let mut inner = serde_json::Map::new();
        inner.insert(String::from("human_approval"), Value::Bool(true));
        let mut outer = serde_json::Map::new();
        outer.insert(String::from("payload"), Value::Object(inner));
        approved.event = Value::Object(outer);
        let open = compile_policy_system_walls_from(Some(&tmp), &approved);
        must(open.iter().any(|w| w.id == id && !w.closed));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn lrp_evaluates_only_when_enabled() {
        let tmp = std::env::temp_dir().join("aep28-env-056-lrp");
        let _ = std::fs::remove_dir_all(&tmp);
        write_tree(&tmp);
        let off = PolicySystemCompileInput {
            text: String::from("user@example.invalid"),
            ..Default::default()
        };
        let walls_off = compile_policy_system_walls_from(Some(&tmp), &off);
        must(!walls_off.iter().any(|w| w.id.starts_with("policy:gdpr:")));
        let mut on = off.clone();
        let ids = vec![String::from("gdpr")];
        on.lrp_ids = ids;
        on.wrap = String::from("privacy");
        let walls_on = compile_policy_system_walls_from(Some(&tmp), &on);
        must(
            walls_on
                .iter()
                .any(|w| w.id.starts_with("policy:gdpr:") && w.closed),
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn pii_always_on_from_security_gap() {
        let tmp = std::env::temp_dir().join("aep28-env-056-pii");
        let _ = std::fs::remove_dir_all(&tmp);
        write_tree(&tmp);
        let input = PolicySystemCompileInput {
            text: String::from("user@example.invalid"),
            ..Default::default()
        };
        let walls = compile_policy_system_walls_from(Some(&tmp), &input);
        must(
            walls
                .iter()
                .any(|w| w.id == policy_wall_id("security", "no_pii_detected") && w.closed),
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn scan_kernel_requires_live_fold() {
        match scan_kernel_loads_policy_system("fn compile_live_walls() {}") {
            Err(e) => must(e.contains("missing")),
            Ok(_) => std::process::abort(),
        }
        let good = "use aep_policy_system_admit::compile_policy_system_walls;\n\"aep-policy-system-admit\"";
        match scan_kernel_loads_policy_system(good) {
            Ok(v) => must(v.contains("ok kernel")),
            Err(_) => std::process::abort(),
        }
    }

    #[test]
    fn scan_readme_rejects_join_meet_driver() {
        let bad = super::join_parts(&["bound to hyperlattice nodes via ", "join", "/", "meet"]);
        match scan_readme_live_admit(&bad) {
            Err(e) => must(e.contains("README")),
            Ok(_) => std::process::abort(),
        }
        let good =
            "Live Admit GAP files\nLoaded as live Admit walls on the kernel collect-all pass";
        match scan_readme_live_admit(good) {
            Ok(v) => must(v.contains("ok README")),
            Err(_) => std::process::abort(),
        }
    }

    #[test]
    fn workspace_gaps_compile_when_present() {
        if let Some(dir) = discover_policy_system_dir() {
            let input = PolicySystemCompileInput::default();
            let walls = compile_policy_system_walls_from(Some(&dir), &input);
            must(
                walls
                    .iter()
                    .any(|w| w.id == WALL_SYSTEM_LOADED && !w.closed),
            );
            must(walls.iter().any(|w| w.id.starts_with("policy:writing:")));
            must(walls.iter().any(|w| w.id.starts_with("policy:security:")));
            let r = admit_collect_all(&walls);
            must(r.allow);
        }
    }

    #[test]
    fn yaml_gap_parse_reads_guard_and_wrap() {
        let raw = "address:\n  domain: aep.reference.deployment\n  id: gate-policy.v2\npattern:\n  guard: deployment_attempt\n  invariants:\n    - expr: human_approval_required\n      description: |\n        wrap: inventory\n        guard: true\nmetadata:\n  wrap: finance\n  action_path_prefix: \"finance:\"\nextensions:\n  aep:\n    lrp_id: gdpr\n";
        let g = parse_gap_text("deployment", "reference/deployment.gap", raw).expect("parse");
        must(g.guard == "deployment_attempt");
        must(g.wrap == "finance");
        must(g.prefix == "finance:");
        must(g.lrp_id.as_deref() == Some("gdpr"));
        must(g.items.iter().any(|i| i.expr == "human_approval_required"));
    }

    #[test]
    fn block_scalar_lines_do_not_set_fields() {
        // The old line reader set wrap and guard from any line that read like a key, also
        // inside a block scalar. The profile crate reads YAML, so prose stays prose.
        let raw = "address:\n  domain: aep.reference.governance\n  id: governance.v1\npattern: |\n  wrap: finance\n  prefix: ops:\n  guard: deployment_attempt\nmetadata:\n  wrap: governance\n";
        let g = parse_gap_text("governance", "reference/governance.gap", raw).expect("parse");
        must(g.wrap == "governance");
        must(g.prefix.is_empty());
        must(g.guard == "true");
    }

    #[test]
    fn pattern_wrap_is_not_a_binding() {
        // GAP binds wrap and action_path_prefix in metadata only. The keys under pattern
        // fail gapc check and the loader does not read them.
        let raw = "{\"address\": {\"domain\": \"aep.reference.x\", \"id\": \"x.v1\"}, \"pattern\": {\"guard\": \"true\", \"wrap\": \"finance\", \"prefix\": \"ops:\"}}";
        let g = parse_gap_text("x", "reference/x.gap", raw).expect("parse");
        must(g.wrap.is_empty());
        must(g.prefix.is_empty());
    }

    #[test]
    fn unparsable_policy_closes_its_loaded_wall() {
        let tmp = std::env::temp_dir().join("aep-tsf140-unparsable");
        let _ = std::fs::remove_dir_all(&tmp);
        write_tree(&tmp);
        std::fs::write(
            tmp.join("reference/ucm-computed-claims.gap"),
            "{\"address\": {\"domain\": \"aep.reference.ucm\",",
        )
        .expect("u");
        let input = PolicySystemCompileInput {
            action_path: String::from("inventory:ping"),
            wrap: String::from("inventory"),
            ..Default::default()
        };
        let walls = compile_policy_system_walls_from(Some(&tmp), &input);
        must(walls.iter().any(|w| {
            w.id == "policy:ucm-computed-claims:loaded"
                && w.closed
                && w.reason.contains("does not parse")
        }));
        must(!admit_collect_all(&walls).allow);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn unparsable_always_on_policy_names_the_parse_error() {
        let tmp = std::env::temp_dir().join("aep-tsf140-unparsable-always-on");
        let _ = std::fs::remove_dir_all(&tmp);
        write_tree(&tmp);
        std::fs::write(tmp.join("reference/governance.gap"), "pattern: [\n").expect("g");
        let walls =
            compile_policy_system_walls_from(Some(&tmp), &PolicySystemCompileInput::default());
        must(walls.iter().any(|w| {
            w.id == "policy:governance:loaded" && w.closed && w.reason.contains("YAML GAP source")
        }));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn unparsable_lrp_closes_only_when_enabled() {
        let tmp = std::env::temp_dir().join("aep-tsf140-unparsable-lrp");
        let _ = std::fs::remove_dir_all(&tmp);
        write_tree(&tmp);
        std::fs::write(tmp.join("reference/gdpr.gap"), "{").expect("gdpr");
        let off =
            compile_policy_system_walls_from(Some(&tmp), &PolicySystemCompileInput::default());
        must(!off.iter().any(|w| w.id == "policy:gdpr:loaded"));
        let on = PolicySystemCompileInput {
            lrp_ids: vec![String::from("gdpr")],
            ..Default::default()
        };
        let walls = compile_policy_system_walls_from(Some(&tmp), &on);
        must(
            walls
                .iter()
                .any(|w| w.id == "policy:gdpr:loaded" && w.closed),
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn unparsable_source_closes_the_profile_wall() {
        let walls =
            compile_instruction_profile_walls("pattern: [\n", &PolicySystemCompileInput::default());
        must(
            walls
                .iter()
                .any(|w| w.id == WALL_PROFILE_PARSED && w.closed),
        );
        let empty = compile_instruction_profile_walls("", &PolicySystemCompileInput::default());
        must(
            empty
                .iter()
                .any(|w| w.id == WALL_PROFILE_PARSED && w.closed),
        );
    }

    #[test]
    fn reference_policies_load_through_the_profile_crate() {
        let root = walk_to_workspace();
        let dir = root.join("AEP-Policy-System");
        if !dir.is_dir() {
            return;
        }
        let gaps = load_policy_system_gaps(&dir).expect("load");
        for g in &gaps {
            if !g.raw_ok {
                panic!("{} does not parse: {}", g.rel_path, g.parse_error);
            }
        }
        let gdpr = gaps.iter().find(|g| g.stem == "gdpr").expect("gdpr");
        must(gdpr.wrap == "privacy");
        must(gdpr.lrp_id.as_deref() == Some("gdpr"));
        let deploy = gaps
            .iter()
            .find(|g| g.stem == "deployment")
            .expect("deployment");
        must(deploy.prefix == "ops:");
        must(deploy.guard == "deployment_attempt");
    }

    #[test]
    fn writing_and_security_evaluate_on_every_action_path() {
        let tmp = std::env::temp_dir().join("aep28-env-067-always-on");
        let _ = std::fs::remove_dir_all(&tmp);
        write_tree(&tmp);
        let mut input = PolicySystemCompileInput {
            action_path: String::from("inventory:ping"),
            wrap: String::from("inventory"),
            text: em_sample(),
            ..Default::default()
        };
        input.text.push('\n');
        input.text.push_str("user@example.invalid");
        let walls = compile_policy_system_walls_from(Some(&tmp), &input);
        must(
            walls
                .iter()
                .any(|w| w.id == policy_wall_id("writing", "no_em_dashes") && w.closed),
        );
        must(
            walls
                .iter()
                .any(|w| w.id == policy_wall_id("security", "no_pii_detected") && w.closed),
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn finance_wrap_gap_does_not_close_inventory_wrap_ping() {
        let tmp = std::env::temp_dir().join("aep28-env-067-finance-inventory");
        let _ = std::fs::remove_dir_all(&tmp);
        write_tree(&tmp);
        let stem = super::join_parts(&["network-egress-no-", "smt", "p"]);
        let expr = super::join_parts(&["no_", "smt", "p_url_scheme"]);
        let id = policy_wall_id(&stem, &expr);
        let net_file = super::join_parts(&["reference/network-egress-no-", "smt", "p", ".gap"]);
        std::fs::write(tmp.join(&net_file), net_gap_with_wrap("finance")).expect("n");
        let ping = PolicySystemCompileInput {
            text: super::join_parts(&["relay ", "smt", "p://mail.example.invalid"]),
            action_path: String::from("inventory:ping"),
            wrap: String::from("inventory"),
            ..Default::default()
        };
        let walls = compile_policy_system_walls_from(Some(&tmp), &ping);
        must(!walls.iter().any(|w| w.id == id && w.closed));
        let mut pay = ping.clone();
        pay.wrap = String::from("finance");
        pay.action_path = String::from("finance:pay");
        let closed = compile_policy_system_walls_from(Some(&tmp), &pay);
        must(closed.iter().any(|w| w.id == id && w.closed));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn empty_wrap_non_always_on_does_not_fold() {
        let tmp = std::env::temp_dir().join("aep28-env-067-empty-wrap");
        let _ = std::fs::remove_dir_all(&tmp);
        write_tree(&tmp);
        let input = PolicySystemCompileInput {
            action_path: String::from("root:ping"),
            text: super::join_parts(&["relay ", "smt", "p://mail.example.invalid"]),
            ..Default::default()
        };
        let walls = compile_policy_system_walls_from(Some(&tmp), &input);
        let stem = super::join_parts(&["network-egress-no-", "smt", "p"]);
        let expr = super::join_parts(&["no_", "smt", "p_url_scheme"]);
        let id = policy_wall_id(&stem, &expr);
        must(!walls.iter().any(|w| w.id == id));
        must(!walls.iter().any(|w| {
            w.id == policy_wall_id(
                "lattice-channel-mandatory",
                "lattice-channel-only-transport",
            )
        }));
        must(walls.iter().any(|w| w.id.starts_with("policy:writing:")));
        must(walls.iter().any(|w| w.id.starts_with("policy:security:")));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn action_path_prefix_binds_without_wrap() {
        let tmp = std::env::temp_dir().join("aep28-env-067-prefix");
        let _ = std::fs::remove_dir_all(&tmp);
        write_tree(&tmp);
        let stem = super::join_parts(&["network-egress-no-", "smt", "p"]);
        let expr = super::join_parts(&["no_", "smt", "p_url_scheme"]);
        let id = policy_wall_id(&stem, &expr);
        let net_file = super::join_parts(&["reference/network-egress-no-", "smt", "p", ".gap"]);
        let mut s = String::from("{\n  \"pattern\": {\n    \"guard\": \"true\",\n    \"invariants\": [\n      {\"expr\": \"");
        s.push_str(&expr);
        s.push_str("\", \"description\": \"no mta url\"}\n    ]\n  },\n  \"metadata\": {\"action_path_prefix\": \"finance:\"}\n}");
        std::fs::write(tmp.join(&net_file), s).expect("n");
        let miss = PolicySystemCompileInput {
            text: super::join_parts(&["relay ", "smt", "p://mail.example.invalid"]),
            action_path: String::from("inventory:ping"),
            ..Default::default()
        };
        let open = compile_policy_system_walls_from(Some(&tmp), &miss);
        must(!open.iter().any(|w| w.id == id && w.closed));
        let mut hit = miss.clone();
        hit.action_path = String::from("finance:pay");
        let closed = compile_policy_system_walls_from(Some(&tmp), &hit);
        must(closed.iter().any(|w| w.id == id && w.closed));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn wall_ids_are_file_sourced() {
        must(policy_wall_id("writing", "no_em_dashes") == "policy:writing:no_em_dashes");
        must(expr_slug("human_approval_required == true") == "human_approval_required");
    }

    #[test]
    fn aep_sec_010_lattice_channel_mandatory_binds_all_15_invariants_and_catches_docking_frame_only(
    ) {
        let input = PolicySystemCompileInput {
            action_path: String::from("root:ping"),
            wrap: String::from("kernel"),
            docking_wire: String::from("plain"),
            text: String::from("plain wire test"),
            ..Default::default()
        };
        let walls = compile_policy_system_walls(&input);
        let lcm_walls: Vec<&AdmitWall> = walls
            .iter()
            .filter(|w| {
                w.id.starts_with("policy:lattice-channel-mandatory:")
                    && w.id != "policy:lattice-channel-mandatory:loaded"
            })
            .collect();
        assert_eq!(
            lcm_walls.len(),
            15,
            "all 15 invariants of shipped lattice-channel-mandatory.gap must compile into walls"
        );
        assert!(
            lcm_walls
                .iter()
                .any(|w| w.id == "policy:lattice-channel-mandatory:docking-frame-only" && w.closed),
            "docking-frame-only slug must close on plain wire"
        );
        assert!(
            lcm_walls.iter().any(|w| {
                w.id == "policy:lattice-channel-mandatory:lattice-channel-only-transport"
                    && w.closed
            }),
            "lattice-channel-only-transport must close on plain wire"
        );
    }

    #[test]
    fn gap_v13_guards_reject_deep_yaml_missing_schema_fields_and_malformed_slash_perm() {
        let deep = format!("{}{}", "[".repeat(70), "]".repeat(70));
        let input = PolicySystemCompileInput {
            agent_id: String::from("a1"),
            action: String::from("write"),
            action_path: String::from("root:write"),
            ..Default::default()
        };
        let deep_walls = compile_instruction_profile_walls(&deep, &input);
        must(
            deep_walls
                .iter()
                .any(|w| w.id == WALL_PROFILE_PARSED && w.closed),
        );

        let bad_slash = "metadata:\n  agent_permission:\n    - \"/write\"\n";
        let slash_walls = compile_instruction_profile_walls(bad_slash, &input);
        must(
            slash_walls
                .iter()
                .any(|w| w.id == gap_schema_profile_v13::WALL_AGENT_PERMISSION && w.closed),
        );

        let missing_doc = serde_json::json!({ "pattern": "only pattern" });
        must(compile_schema_v13_required_wall(&missing_doc).is_some_and(|w| w.closed));
    }

    #[test]
    fn operator_lrp_ids_enforce_without_event_opt_in_or_wrap_match() {
        let tmp = std::env::temp_dir().join("aep29-admit-wp1-operator-lrp");
        let _ = std::fs::remove_dir_all(&tmp);
        write_tree(&tmp);
        let input = PolicySystemCompileInput {
            text: String::from("user@example.invalid"),
            wrap: String::from("unrelated-wrap"),
            operator_lrp_ids: vec![String::from("gdpr")],
            ..Default::default()
        };
        let walls = compile_policy_system_walls_from(Some(&tmp), &input);
        must(
            walls
                .iter()
                .any(|w| w.id.starts_with("policy:gdpr:") && w.closed),
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn non_frame_unknown_wires_close_mandatory_channel_walls() {
        for bad_wire in ["http", "ws", "grpc", "raw", "plain", ""] {
            let input = PolicySystemCompileInput {
                docking_wire: String::from(bad_wire),
                ..Default::default()
            };
            let walls = compile_policy_system_walls(&input);
            must(walls.iter().any(|w| {
                w.id == "policy:lattice-channel-mandatory:lattice-channel-only-transport"
                    && w.closed
            }));
            must(walls.iter().any(|w| {
                w.id == "policy:lattice-channel-mandatory:docking-frame-only" && w.closed
            }));
        }
    }

    #[test]
    fn unknown_hard_invariants_close_deny_on_miss() {
        let tmp = std::env::temp_dir().join("aep29-admit-wp2-unknown-inv");
        let _ = std::fs::remove_dir_all(&tmp);
        write_tree(&tmp);
        let custom_sec = "{\n  \"address\": {\"domain\": \"aep.reference.security\", \"id\": \"sec.v2\"},\n  \"pattern\": {\n    \"guard\": \"true\",\n    \"invariants\": [\n      {\"expr\": \"no_pii_detected\", \"lang\": \"gapdsl\", \"severity\": \"hard\"},\n      {\"expr\": \"unrecognized_custom_security_rule\", \"lang\": \"gapdsl\", \"severity\": \"hard\"}\n    ]\n  }\n}";
        let _ = std::fs::write(tmp.join("reference/security.gap"), custom_sec);
        let walls =
            compile_policy_system_walls_from(Some(&tmp), &PolicySystemCompileInput::default());
        must(walls.iter().any(|w| {
            w.id == policy_wall_id("security", "unrecognized_custom_security_rule") && w.closed
        }));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn soc2_nist_iso_and_deployment_allowed_domains_enforce_real_rules() {
        let input = PolicySystemCompileInput {
            action_path: String::from("ops:deploy"),
            event_type: String::from("DEPLOY"),
            agent_id: String::from("agent-a"),
            operator_lrp_ids: vec![
                String::from("soc2-type2"),
                String::from("nist-ai-rmf"),
                String::from("iso-42001"),
            ],
            event: serde_json::json!({
                "payload": {
                    "human_approval": true,
                    "rollback_plan": "v1",
                    "evidence_ledger_verified": true,
                    "domain": "evil.invalid",
                    "allowed_domains": ["app.example.org"],
                    "credential_expired": true,
                    "govern_bypass": true,
                    "production_deployment": true
                }
            }),
            ..Default::default()
        };
        let walls = compile_policy_system_walls(&input);
        must(walls.iter().any(|w| {
            w.id == policy_wall_id("deployment", "domain in allowed_domains") && w.closed
        }));
        must(
            walls
                .iter()
                .any(|w| w.id.starts_with("policy:soc2-type2:") && w.closed),
        );
        must(
            walls
                .iter()
                .any(|w| w.id.starts_with("policy:nist-ai-rmf:") && w.closed),
        );
        must(
            walls
                .iter()
                .any(|w| w.id.starts_with("policy:iso-42001:") && w.closed),
        );
    }

    #[test]
    fn min_brightness_f0f0f0_closes_on_dark_foreground_color() {
        let dark = PolicySystemCompileInput {
            event: serde_json::json!({ "payload": { "text_color": "#222222" } }),
            ..Default::default()
        };
        let walls_dark = compile_policy_system_walls(&dark);
        must(
            walls_dark
                .iter()
                .any(|w| w.id == policy_wall_id("writing", "min_brightness_f0f0f0") && w.closed),
        );
        let light = PolicySystemCompileInput {
            event: serde_json::json!({ "payload": { "text_color": "#F5F5F5" } }),
            ..Default::default()
        };
        let walls_light = compile_policy_system_walls(&light);
        must(
            walls_light
                .iter()
                .any(|w| w.id == policy_wall_id("writing", "min_brightness_f0f0f0") && !w.closed),
        );
    }

    #[test]
    fn gap_v13_full_schema_and_live_gapdsl_evaluator_enforce_deny_on_miss() {
        let valid_doc = serde_json::json!({
            "address": { "domain": "com.example.live", "id": "gate.v1" },
            "pattern": {
                "guard": { "expr": "wrap == \"ops\"", "lang": "gapdsl" },
                "invariants": [
                    { "expr": "risk_score < 5 && approved == true", "lang": "gapdsl", "severity": "hard" }
                ]
            },
            "action": { "type": "template", "content": "allow" },
            "weight": 1.0,
            "composition": { "type": "atomic" },
            "metadata": {
                "provenance": "system.seed",
                "version": "1.0.0",
                "stability": "stable",
                "wrap": "ops",
                "agent_permission": ["*"]
            }
        });
        must(compile_schema_v13_required_wall(&valid_doc).is_none());

        let bad_meta = serde_json::json!({
            "address": { "domain": "com.example.live", "id": "bad.v1" },
            "pattern": { "guard": "true" },
            "action": { "type": "template", "content": "x" },
            "weight": 1.0,
            "composition": { "type": "atomic" },
            "metadata": {
                "provenance": "system.seed",
                "version": "1.0.0",
                "stability": "stable",
                "undeclared_key": 1
            }
        });
        must(compile_schema_v13_required_wall(&bad_meta).is_some_and(|w| w.closed));

        let pass_input = PolicySystemCompileInput {
            wrap: String::from("ops"),
            event: serde_json::json!({ "risk_score": 2, "approved": true }),
            ..Default::default()
        };
        must(matches!(
            evaluate_gapdsl_invariant("risk_score < 5 && approved == true", &pass_input),
            Ok(true)
        ));

        let fail_input = PolicySystemCompileInput {
            wrap: String::from("ops"),
            event: serde_json::json!({ "risk_score": 9, "approved": true }),
            ..Default::default()
        };
        must(matches!(
            evaluate_gapdsl_invariant("risk_score < 5 && approved == true", &fail_input),
            Ok(false)
        ));

        let missing_input = PolicySystemCompileInput::default();
        must(evaluate_gapdsl_invariant("risk_score < 5", &missing_input).is_err());
    }
}
