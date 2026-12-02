use super::*;

pub(super) const MAX_GAP_YAML_NESTING: usize = 64;

pub(super) fn exceeds_yaml_nesting(source: &str, max_depth: usize) -> bool {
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

pub(super) fn has_malformed_slash_permission(doc: &Value) -> bool {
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

pub(super) fn stem_of(path: &Path) -> String {
    path.file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_string()
}

pub(super) fn list_gap_files(dir: &Path) -> Vec<(String, PathBuf)> {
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

pub(super) fn str_at<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("")
}

/// The wall items of an instruction pattern: every invariant with an expr. A pattern without
/// an invariant gives its constraint strings instead.
pub(super) fn items_of(pattern: &Value) -> Vec<GapItem> {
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
