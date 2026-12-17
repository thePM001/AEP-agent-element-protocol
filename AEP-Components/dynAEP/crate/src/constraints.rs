//! Declarative Action Lattice constraint evaluation, forbidden sequences and
//! sliding-window per-agent rate limiting.
//!
//! Every unknown constraint type, missing field or unrecognized condition closes
//! the wall (`DENY on miss`).

use crate::{wall, AdmitWall, LatticeEvent, Snapshot};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// One declarative constraint on a `LatticeNode` (loaded from YAML `constraints`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct LatticeConstraint {
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub field: Option<String>,
    #[serde(default)]
    pub condition: Option<String>,
    #[serde(default)]
    pub min: Option<f64>,
    #[serde(default)]
    pub max: Option<f64>,
    #[serde(default)]
    pub pattern: Option<String>,
    #[serde(default)]
    pub allowed_values: Vec<serde_json::Value>,
    #[serde(default)]
    pub description: Option<String>,
}

/// Ordered forbidden action pair `[prior_action, forbidden_next_action]`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct ForbiddenSequence {
    pub prior: String,
    pub forbidden_next: String,
    #[serde(default)]
    pub reason: String,
}

/// Sliding-window rate limit configuration for an agent or category.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RateLimitConfig {
    pub max_events: usize,
    pub window_ms: i64,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_events: 10,
            window_ms: 1_000,
        }
    }
}

/// Per-agent sliding-window event rate tracker using bridge-authoritative time.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SlidingWindowRateLimiter {
    /// Keyed by `agent_id` (or `"unbound"`).
    timestamps_ms: BTreeMap<String, VecDeque<i64>>,
}

impl SlidingWindowRateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Count events within `[now_ms - window_ms, now_ms]` without mutating state.
    pub fn count_in_window(&self, key: &str, now_ms: i64, window_ms: i64) -> usize {
        if window_ms <= 0 {
            return usize::MAX;
        }
        let cutoff = now_ms.saturating_sub(window_ms);
        self.timestamps_ms
            .get(key)
            .map(|q| q.iter().filter(|&&ts| ts >= cutoff && ts <= now_ms).count())
            .unwrap_or(0)
    }

    /// Check whether admitting one more event at `now_ms` stays within `cfg`.
    pub fn check(&self, key: &str, now_ms: i64, cfg: &RateLimitConfig) -> Result<usize, String> {
        if cfg.window_ms <= 0 || cfg.max_events == 0 {
            return Err(String::from("invalid rate limit config; DENY on miss"));
        }
        let current = self.count_in_window(key, now_ms, cfg.window_ms);
        if current >= cfg.max_events {
            Err(format!(
                "rate limit exceeded for '{key}': {current} events in {} ms (max {})",
                cfg.window_ms, cfg.max_events
            ))
        } else {
            Ok(current)
        }
    }

    /// Record an admitted event at `now_ms` and prune timestamps older than `window_ms`.
    pub fn record(&mut self, key: &str, now_ms: i64, window_ms: i64) {
        let q = self.timestamps_ms.entry(key.to_string()).or_default();
        if window_ms > 0 {
            let cutoff = now_ms.saturating_sub(window_ms);
            while let Some(&front) = q.front() {
                if front < cutoff {
                    q.pop_front();
                } else {
                    break;
                }
            }
        }
        q.push_back(now_ms);
    }

    pub fn clear(&mut self) {
        self.timestamps_ms.clear();
    }
}

/// Evaluate all declarative YAML constraints on a node with strict `DENY on miss`.
pub fn wall_constraints(
    event: &LatticeEvent,
    snap: &Snapshot,
    registered_agents: &BTreeSet<String>,
    custom_hook_satisfied: bool,
) -> AdmitWall {
    let Some(node) = snap.lattice_nodes.get(&event.action_path) else {
        return wall(
            "dag.constraints",
            "dag",
            true,
            "membership wall covers miss",
        );
    };
    if node.constraints.is_empty() {
        return wall("dag.constraints", "dag", true, "no constraints");
    }

    let mut violations: Vec<String> = Vec::new();
    for c in &node.constraints {
        match c.kind.as_str() {
            "required_field" => eval_required_field(c, &event.payload, &mut violations),
            "min_value" | "max_value" | "range" => {
                eval_numeric_bounds(c, &event.payload, &mut violations)
            }
            "threshold" => eval_threshold(c, &event.payload, &mut violations),
            "authorization" => {
                eval_authorization(c, &event.payload, registered_agents, &mut violations)
            }
            "regex" => eval_regex(c, &event.payload, &mut violations),
            "enum" => eval_enum(c, &event.payload, &mut violations),
            "custom" => {
                if !custom_hook_satisfied {
                    violations.push(String::from(
                        "custom constraint requires a passing validation hook or System-1 verdict; DENY on miss",
                    ));
                }
            }
            other => {
                violations.push(format!("unknown constraint type '{other}'; DENY on miss"));
            }
        }
    }

    if violations.is_empty() {
        wall("dag.constraints", "dag", true, "constraints satisfied")
    } else {
        wall("dag.constraints", "dag", false, &violations.join("; "))
    }
}

/// Evaluate ordered forbidden action pairs against satisfied actions.
pub fn wall_forbidden_sequence(
    event: &LatticeEvent,
    snap: &Snapshot,
    forbidden: &[ForbiddenSequence],
) -> AdmitWall {
    if forbidden.is_empty() {
        return wall(
            "dag.forbidden_sequence",
            "dag",
            true,
            "no forbidden sequences configured",
        );
    }
    let mut hits: Vec<String> = Vec::new();
    for pair in forbidden {
        if pair.forbidden_next == event.action_path
            && crate::action_is_satisfied(snap, &pair.prior, &event.agent_id)
        {
            if pair.reason.is_empty() {
                hits.push(format!(
                    "forbidden sequence: '{}' must not follow '{}'",
                    pair.forbidden_next, pair.prior
                ));
            } else {
                hits.push(format!(
                    "forbidden sequence: '{}' must not follow '{}' ({})",
                    pair.forbidden_next, pair.prior, pair.reason
                ));
            }
        }
    }
    if hits.is_empty() {
        wall("dag.forbidden_sequence", "dag", true, "sequence allowed")
    } else {
        wall("dag.forbidden_sequence", "dag", false, &hits.join("; "))
    }
}

/// Evaluate per-agent sliding-window rate limit wall.
pub fn wall_rate_limit(
    event: &LatticeEvent,
    bridge_ts_ms: i64,
    limiter: &SlidingWindowRateLimiter,
    cfg: Option<&RateLimitConfig>,
) -> AdmitWall {
    let Some(cfg) = cfg else {
        return wall("dag.rate_limit", "dag", true, "no rate limit configured");
    };
    let key = crate::agent_partition_id(&event.agent_id);
    match limiter.check(key, bridge_ts_ms, cfg) {
        Ok(_) => wall("dag.rate_limit", "dag", true, "within rate limit"),
        Err(reason) => wall("dag.rate_limit", "dag", false, &reason),
    }
}

fn eval_required_field(
    c: &LatticeConstraint,
    payload: &serde_json::Value,
    violations: &mut Vec<String>,
) {
    let Some(ref field) = c.field else {
        violations.push(String::from(
            "required_field constraint missing field name; DENY on miss",
        ));
        return;
    };
    let Some(val) = payload.get(field) else {
        violations.push(format!("missing required field '{field}'"));
        return;
    };
    match c.condition.as_deref() {
        None => {
            let present = match val {
                serde_json::Value::Null => false,
                serde_json::Value::String(s) => !s.trim().is_empty(),
                _ => true,
            };
            if !present {
                violations.push(format!("missing required field '{field}'"));
            }
        }
        Some("true") => {
            if *val != serde_json::Value::Bool(true) {
                violations.push(format!("field '{field}' must be boolean true"));
            }
        }
        Some("non_empty") => {
            let empty = match val {
                serde_json::Value::Null => true,
                serde_json::Value::String(s) => s.is_empty(),
                serde_json::Value::Array(a) => a.is_empty(),
                serde_json::Value::Object(m) => m.is_empty(),
                _ => false,
            };
            if empty {
                violations.push(format!("field '{field}' must be non-empty"));
            }
        }
        Some(other) => {
            violations.push(format!(
                "unknown required_field condition '{other}' for '{field}'; DENY on miss"
            ));
        }
    }
}

fn eval_numeric_bounds(
    c: &LatticeConstraint,
    payload: &serde_json::Value,
    violations: &mut Vec<String>,
) {
    let Some(ref field) = c.field else {
        violations.push(String::from(
            "numeric bound constraint missing field name; DENY on miss",
        ));
        return;
    };
    let val = payload.get(field).and_then(parse_f64_value);
    match val {
        Some(n) if n.is_finite() => {
            if let Some(min) = c.min {
                if n < min {
                    violations.push(format!("field '{field}' {n} below min {min}"));
                }
            }
            if let Some(max) = c.max {
                if n > max {
                    violations.push(format!("field '{field}' {n} above max {max}"));
                }
            }
        }
        _ => violations.push(format!("field '{field}' missing or non-finite")),
    }
}

fn parse_f64_value(v: &serde_json::Value) -> Option<f64> {
    if let Some(n) = v.as_f64() {
        return Some(n);
    }
    if let Some(s) = v.as_str() {
        return s.trim().parse::<f64>().ok();
    }
    None
}

fn eval_threshold(
    c: &LatticeConstraint,
    payload: &serde_json::Value,
    violations: &mut Vec<String>,
) {
    let (Some(ref field), Some(ref cond)) = (&c.field, &c.condition) else {
        violations.push(String::from(
            "threshold constraint missing field or condition; DENY on miss",
        ));
        return;
    };
    let Some(val) = payload.get(field) else {
        violations.push(format!("threshold field '{field}' is missing"));
        return;
    };

    if cond == "exists" {
        return;
    }
    if cond == "defined" {
        if val.is_null() {
            violations.push(format!("field '{field}' is null"));
        }
        return;
    }
    if cond == "true" {
        let ok = *val == serde_json::Value::Bool(true) || val.as_str() == Some("true");
        if !ok {
            violations.push(format!("field '{field}' is not true"));
        }
        return;
    }
    if cond == "within_range" {
        let Some(v) = parse_f64_value(val).filter(|x| x.is_finite()) else {
            violations.push(format!("field '{field}' is not finite numeric"));
            return;
        };
        // Bounds must come strictly from the constraint definition, never from event payloads.
        let (Some(min_v), Some(max_v)) = (
            c.min.filter(|x| x.is_finite()),
            c.max.filter(|x| x.is_finite()),
        ) else {
            violations.push(format!(
                "within_range requires numeric min and max on the constraint definition for '{field}'"
            ));
            return;
        };
        if min_v > max_v {
            violations.push(format!(
                "within_range invalid bounds for '{field}': min {min_v} > max {max_v}"
            ));
            return;
        }
        if v < min_v || v > max_v {
            violations.push(format!(
                "field '{field}' ({v}) outside range {min_v}..={max_v}"
            ));
        }
        return;
    }
    if let Some(rest) = cond.strip_prefix("between ") {
        let parts: Vec<&str> = rest.split(" and ").collect();
        if parts.len() == 2 {
            if let (Ok(min_v), Ok(max_v)) = (
                parts[0].trim().parse::<f64>(),
                parts[1].trim().parse::<f64>(),
            ) {
                if !min_v.is_finite() || !max_v.is_finite() || min_v > max_v {
                    violations.push(format!("invalid between bounds '{cond}' for '{field}'"));
                    return;
                }
                match parse_f64_value(val).filter(|x| x.is_finite()) {
                    Some(v) => {
                        if v < min_v || v > max_v {
                            violations.push(format!(
                                "field '{field}' ({v}) is not between {min_v} and {max_v}"
                            ));
                        }
                    }
                    None => violations.push(format!("field '{field}' is not numeric")),
                }
                return;
            }
        }
    }

    for (prefix, op) in [
        (">= ", "ge"),
        ("<= ", "le"),
        ("== ", "eq"),
        ("> ", "gt"),
        ("< ", "lt"),
    ] {
        if let Some(num_str) = cond.strip_prefix(prefix) {
            let Ok(bound) = num_str.trim().parse::<f64>() else {
                violations.push(format!(
                    "non-numeric threshold bound in '{cond}' for '{field}'"
                ));
                return;
            };
            if !bound.is_finite() {
                violations.push(format!("non-finite threshold bound in '{cond}'"));
                return;
            }
            let Some(v) = parse_f64_value(val).filter(|x| x.is_finite()) else {
                violations.push(format!("field '{field}' is not numeric"));
                return;
            };
            let ok = match op {
                "ge" => v >= bound,
                "le" => v <= bound,
                "eq" => (v - bound).abs() <= f64::EPSILON,
                "gt" => v > bound,
                "lt" => v < bound,
                _ => false,
            };
            if !ok {
                violations.push(format!("field '{field}' ({v}) failed condition '{cond}'"));
            }
            return;
        }
    }

    violations.push(format!(
        "unknown threshold condition '{cond}' for '{field}'; DENY on miss"
    ));
}

fn eval_authorization(
    c: &LatticeConstraint,
    payload: &serde_json::Value,
    registered_agents: &BTreeSet<String>,
    violations: &mut Vec<String>,
) {
    let (Some(ref field), Some(ref cond)) = (&c.field, &c.condition) else {
        violations.push(String::from(
            "authorization constraint missing field or condition; DENY on miss",
        ));
        return;
    };
    let Some(val) = payload.get(field) else {
        violations.push(format!("authorization field '{field}' is missing"));
        return;
    };
    if cond == "matches_registered" {
        let Some(agent_name) = val.as_str().filter(|s| !s.is_empty()) else {
            violations.push(format!(
                "authorization field '{field}' must be a non-empty agent id"
            ));
            return;
        };
        if registered_agents.is_empty() {
            violations.push(String::from(
                "matches_registered requires server-registered agents; DENY on miss",
            ));
            return;
        }
        if !registered_agents.contains(agent_name) {
            violations.push(format!(
                "agent '{agent_name}' does not match any server-registered agent"
            ));
        }
        return;
    }
    violations.push(format!(
        "unknown authorization condition '{cond}' for '{field}'; DENY on miss"
    ));
}

fn cached_regex(pat: &str) -> Option<Regex> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    const MAX_CACHED_REGEXES: usize = 1024;
    static CACHE: OnceLock<Mutex<HashMap<String, Option<Regex>>>> = OnceLock::new();
    let map_lock = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = map_lock.lock() {
        if let Some(cached) = guard.get(pat) {
            return cached.clone();
        }
    }
    let compiled = Regex::new(pat).ok();
    if let Ok(mut guard) = map_lock.lock() {
        if guard.len() >= MAX_CACHED_REGEXES {
            guard.clear();
        }
        guard.insert(pat.to_string(), compiled.clone());
    }
    compiled
}

fn eval_regex(c: &LatticeConstraint, payload: &serde_json::Value, violations: &mut Vec<String>) {
    let Some(ref field) = c.field else {
        violations.push(String::from("regex constraint missing field; DENY on miss"));
        return;
    };
    let Some(pat) = c.pattern.as_deref().or(c.condition.as_deref()) else {
        violations.push(format!(
            "regex constraint for '{field}' missing pattern; DENY on miss"
        ));
        return;
    };
    let Some(re) = cached_regex(pat) else {
        violations.push(format!(
            "invalid regex pattern '{pat}' for '{field}'; DENY on miss"
        ));
        return;
    };
    match payload.get(field).and_then(|v| v.as_str()) {
        Some(text) if re.is_match(text) => {}
        Some(_) => violations.push(format!("field '{field}' did not match pattern '{pat}'")),
        None => violations.push(format!("field '{field}' missing or not a string")),
    }
}

fn eval_enum(c: &LatticeConstraint, payload: &serde_json::Value, violations: &mut Vec<String>) {
    let Some(ref field) = c.field else {
        violations.push(String::from("enum constraint missing field; DENY on miss"));
        return;
    };
    if c.allowed_values.is_empty() {
        violations.push(format!(
            "enum constraint for '{field}' has empty allowed_values; DENY on miss"
        ));
        return;
    }
    match payload.get(field) {
        Some(val) if c.allowed_values.contains(val) => {}
        Some(_) => violations.push(format!("field '{field}' value not in allowed_values")),
        None => violations.push(format!("field '{field}' is missing")),
    }
}

/// Linear-time segment glob matcher supporting `*` (one colon-delimited segment)
/// and `**` (zero or more segments) without dynamic regex compilation.
pub fn path_matches_glob(glob: &str, action_path: &str) -> bool {
    if glob.is_empty() || action_path.is_empty() {
        return false;
    }
    let g_segs: Vec<&str> = glob.split(':').collect();
    let p_segs: Vec<&str> = action_path.split(':').collect();
    let m = g_segs.len();
    let n = p_segs.len();
    // DP table dp[i][j]: first i glob segments match first j path segments.
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[0][0] = true;
    for i in 1..=m {
        if g_segs[i - 1] == "**" {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..=m {
        for j in 1..=n {
            if g_segs[i - 1] == "**" {
                dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
            } else if g_segs[i - 1] == "*" || g_segs[i - 1] == p_segs[j - 1] {
                dp[i][j] = dp[i - 1][j - 1];
            }
        }
    }
    dp[m][n]
}
