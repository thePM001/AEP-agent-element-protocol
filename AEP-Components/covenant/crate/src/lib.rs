//! Rust covenant parser, collect-all AdmitWall compiler and evaluator for AEP 2.9 Component 04.
//!
//! Mirrors `AEP-Components/covenant/lib/{parser,evaluator}.ts` with DENY-on-miss semantics:
//! - Every require, hard forbid and permit rule is collected in one pass (zero short-circuiting).
//! - Soft forbids record warnings only and never bypass subsequent hard forbids or missing permits.
//! - Partial signature metadata (signature without signing_public_key or vice versa) closes.
//! - Multi-condition `&&` clauses are supported.

use aep_admit::{admit_collect_all, AdmitResult, AdmitWall};
use aep_lattice_crypto::{mldsa65_sign_detached, mldsa65_verify_detached, SignKeypair};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const MAX_PATTERN_LEN: usize = 128;
pub const COVENANT_SIG_DOMAIN_V1: &[u8] = b"aep.covenant.sig.v1\0";
const REGEX_SIZE_LIMIT: usize = 65_536;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConditionOp {
    Eq,
    Ne,
    Gt,
    Lt,
    Ge,
    Le,
    In,
    Matches,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConditionValue {
    Single(String),
    List(Vec<String>),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Condition {
    pub field: String,
    pub op: ConditionOp,
    pub value: ConditionValue,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleKind {
    Permit,
    Forbid,
    Require,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    Hard,
    Soft,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CovenantRule {
    pub kind: RuleKind,
    pub action: String,
    pub conditions: Vec<Condition>,
    pub severity: Option<Severity>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CovenantSpec {
    pub name: String,
    pub rules: Vec<CovenantRule>,
    pub signature: Option<String>,
    pub signing_public_key: Option<String>,
    pub require_signature: bool,
    /// Ignored during deserialization; only set by [`CovenantSpec::verify_signature`].
    #[serde(skip)]
    pub signature_verified: Option<bool>,
    /// Private digest of the exact verified `(name, rules, require_signature)` tuple.
    #[serde(skip)]
    verified_digest: Option<[u8; 32]>,
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

impl CovenantSpec {
    pub fn new(name: impl Into<String>, rules: Vec<CovenantRule>) -> Self {
        Self {
            name: name.into(),
            rules,
            signature: None,
            signing_public_key: None,
            require_signature: false,
            signature_verified: None,
            verified_digest: None,
        }
    }

    /// Deterministic domain-separated SHA-256 digest of covenant rules and signature policy.
    pub fn signing_digest(&self) -> Result<[u8; 32], String> {
        let body = serde_json::to_vec(&(&self.name, &self.rules, self.require_signature))
            .map_err(|e| format!("serialize covenant: {e}"))?;
        let mut h = Sha256::new();
        h.update(COVENANT_SIG_DOMAIN_V1);
        h.update(&body);
        Ok(h.finalize().into())
    }

    /// Sign this covenant in place with an ML-DSA-65 keypair and record the verified digest.
    pub fn sign_with(&mut self, kp: &SignKeypair) -> Result<(), String> {
        let digest = self.signing_digest()?;
        let sig = mldsa65_sign_detached(&digest, kp).map_err(|e| format!("sign covenant: {e}"))?;
        self.signing_public_key = Some(hex::encode(&kp.public));
        self.signature = Some(hex::encode(sig));
        self.signature_verified = Some(true);
        self.verified_digest = Some(digest);
        Ok(())
    }

    /// Cryptographically verify `signature` against `signing_public_key` and pinned
    /// `trusted_public_keys_hex` (`DENY on miss`). Mutating fields invalidates verification.
    pub fn verify_signature(&mut self, trusted_public_keys_hex: &[String]) -> Result<(), String> {
        self.signature_verified = Some(false);
        self.verified_digest = None;
        if trusted_public_keys_hex.is_empty() {
            return Err(String::from("no trusted covenant signing keys configured"));
        }
        let sig_hex = self
            .signature
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| String::from("covenant missing signature"))?;
        let pk_hex = self
            .signing_public_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| String::from("covenant missing signing_public_key"))?;
        let pk_bytes =
            hex::decode(pk_hex).map_err(|_| String::from("invalid signing_public_key hex"))?;
        let sig_bytes = hex::decode(sig_hex).map_err(|_| String::from("invalid signature hex"))?;
        let trusted = trusted_public_keys_hex.iter().any(|tk| {
            hex::decode(tk.trim())
                .map(|tb| !tb.is_empty() && ct_eq_bytes(&tb, &pk_bytes))
                .unwrap_or(false)
        });
        if !trusted {
            return Err(String::from(
                "covenant signing_public_key is not in trusted keys",
            ));
        }
        let digest = self.signing_digest()?;
        mldsa65_verify_detached(&digest, &sig_bytes, &pk_bytes)
            .map_err(|e| format!("covenant ML-DSA-65 signature verification failed: {e}"))?;
        self.signature_verified = Some(true);
        self.verified_digest = Some(digest);
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CovenantContext {
    pub action: String,
    pub input: BTreeMap<String, String>,
    pub attrs: BTreeMap<String, String>,
}

impl CovenantContext {
    pub fn from_event(action: &str, event: &Value) -> Self {
        let mut ctx = Self {
            action: action.to_string(),
            input: BTreeMap::new(),
            attrs: BTreeMap::new(),
        };
        if let Some(obj) = event.as_object() {
            for (k, v) in obj {
                if k == "payload" {
                    continue;
                }
                if let Some(s) = scalar_to_string(v) {
                    ctx.attrs.insert(k.clone(), s);
                }
            }
            if let Some(payload) = obj.get("payload").and_then(|p| p.as_object()) {
                for (k, v) in payload {
                    if let Some(s) = scalar_to_string(v) {
                        ctx.input.insert(k.clone(), s);
                    }
                }
            }
        }
        ctx
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CovenantEvalResult {
    pub allowed: bool,
    pub reason: String,
    pub soft_warnings: Vec<String>,
    pub admit: AdmitResult,
}

fn scalar_to_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_string()),
        _ => None,
    }
}

fn parse_op(raw: &str) -> Result<ConditionOp, String> {
    match raw {
        "==" => Ok(ConditionOp::Eq),
        "!=" => Ok(ConditionOp::Ne),
        ">" => Ok(ConditionOp::Gt),
        "<" => Ok(ConditionOp::Lt),
        ">=" => Ok(ConditionOp::Ge),
        "<=" => Ok(ConditionOp::Le),
        "in" => Ok(ConditionOp::In),
        "matches" => Ok(ConditionOp::Matches),
        _ => Err(format!("Invalid condition operator: \"{raw}\"")),
    }
}

fn is_ident(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_action_token(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
}

fn strip_quotes(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        Some(t[1..t.len() - 1].to_string())
    } else {
        None
    }
}

fn split_and_clauses(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut bracket_depth: usize = 0;
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '"' && (i == 0 || chars[i - 1] != '\\') {
            in_quotes = !in_quotes;
            cur.push(ch);
            i += 1;
            continue;
        }
        if !in_quotes {
            if ch == '[' {
                bracket_depth += 1;
            } else if ch == ']' {
                bracket_depth = bracket_depth.saturating_sub(1);
            }
            if bracket_depth == 0 && ch == '&' && i + 1 < chars.len() && chars[i + 1] == '&' {
                out.push(cur.trim().to_string());
                cur.clear();
                i += 2;
                continue;
            }
        }
        cur.push(ch);
        i += 1;
    }
    out.push(cur.trim().to_string());
    out
}

fn parse_single_condition(clause: &str) -> Result<Condition, String> {
    let trimmed = clause.trim();
    if let Some((lhs, rhs)) = trimmed.split_once(" in ") {
        let field = lhs.trim();
        let rhs = rhs.trim();
        if is_ident(field) && rhs.starts_with('[') && rhs.ends_with(']') {
            let inner = &rhs[1..rhs.len() - 1];
            let values: Vec<String> = inner
                .split(',')
                .map(|v| {
                    let t = v.trim();
                    strip_quotes(t).unwrap_or_else(|| t.to_string())
                })
                .filter(|v| !v.is_empty())
                .collect();
            return Ok(Condition {
                field: field.to_string(),
                op: ConditionOp::In,
                value: ConditionValue::List(values),
            });
        }
    }
    if let Some((lhs, rhs)) = trimmed.split_once(" matches ") {
        let field = lhs.trim();
        if is_ident(field) {
            if let Some(pat) = strip_quotes(rhs) {
                return Ok(Condition {
                    field: field.to_string(),
                    op: ConditionOp::Matches,
                    value: ConditionValue::Single(pat),
                });
            }
        }
    }
    for op_str in ["==", "!=", ">=", "<=", ">", "<"] {
        if let Some((lhs, rhs)) = trimmed.split_once(op_str) {
            let field = lhs.trim();
            if is_ident(field) {
                if let Some(val) = strip_quotes(rhs) {
                    return Ok(Condition {
                        field: field.to_string(),
                        op: parse_op(op_str)?,
                        value: ConditionValue::Single(val),
                    });
                }
            }
        }
    }
    Err(format!("Invalid condition: \"{trimmed}\""))
}

/// Parse a covenant DSL source into a `CovenantSpec`.
pub fn parse_covenant(source: &str) -> Result<CovenantSpec, String> {
    let mut name = String::new();
    let mut rules = Vec::new();
    let mut in_block = false;

    for raw in source.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        if let Some(rest) = line.strip_prefix("covenant ") {
            let rest = rest.trim();
            if let Some(declared) = rest.strip_suffix('{') {
                let declared = declared.trim();
                if is_ident(declared) {
                    if !name.is_empty() {
                        return Err(format!(
                            "Multiple covenants in one source not allowed (already parsing \"{name}\", found \"{declared}\")"
                        ));
                    }
                    name = declared.to_string();
                    in_block = true;
                    continue;
                }
            }
        }
        if in_block && line == "}" {
            in_block = false;
            continue;
        }
        if !in_block {
            continue;
        }
        let Some(body) = line.strip_suffix(';') else {
            return Err(format!("Invalid covenant rule: \"{line}\""));
        };
        let body = body.trim();
        let (body, severity) = if let Some(b) = body.strip_suffix("[hard]") {
            (b.trim(), Some(Severity::Hard))
        } else if let Some(b) = body.strip_suffix("[soft]") {
            (b.trim(), Some(Severity::Soft))
        } else {
            (body, None)
        };
        let (kind, rest) = if let Some(r) = body.strip_prefix("permit ") {
            (RuleKind::Permit, r.trim())
        } else if let Some(r) = body.strip_prefix("forbid ") {
            (RuleKind::Forbid, r.trim())
        } else if let Some(r) = body.strip_prefix("require ") {
            (RuleKind::Require, r.trim())
        } else {
            return Err(format!("Invalid covenant rule: \"{line}\""));
        };
        if kind == RuleKind::Require {
            let cond = parse_single_condition(rest)
                .map_err(|_| format!("Invalid require condition: \"{rest}\""))?;
            if matches!(cond.op, ConditionOp::In | ConditionOp::Matches) {
                return Err(format!("Invalid require condition: \"{rest}\""));
            }
            rules.push(CovenantRule {
                kind,
                action: cond.field.clone(),
                conditions: vec![cond],
                severity,
            });
            continue;
        }
        let (action_part, cond_part) = if let Some(open) = rest.find('(') {
            if !rest.ends_with(')') {
                return Err(format!("Invalid action expression: \"{rest}\""));
            }
            (
                rest[..open].trim(),
                Some(rest[open + 1..rest.len() - 1].trim()),
            )
        } else {
            (rest, None)
        };
        if !is_action_token(action_part) {
            return Err(format!("Invalid action expression: \"{rest}\""));
        }
        let mut conditions = Vec::new();
        if let Some(cond_str) = cond_part {
            for clause in split_and_clauses(cond_str) {
                if clause.is_empty() {
                    return Err(format!("Invalid condition: \"{cond_str}\""));
                }
                conditions.push(parse_single_condition(&clause)?);
            }
        }
        rules.push(CovenantRule {
            kind,
            action: action_part.to_string(),
            conditions,
            severity,
        });
    }

    if name.is_empty() {
        return Err(String::from(
            "No covenant name found. Expected: covenant Name { ... }",
        ));
    }
    Ok(CovenantSpec::new(name, rules))
}

/// Guard against overly long or nested-quantifier patterns (ReDoS protection).
pub fn is_safe_pattern(pattern: &str) -> bool {
    if pattern.is_empty() || pattern.len() > MAX_PATTERN_LEN {
        return false;
    }
    let bytes = pattern.as_bytes();
    let mut in_group = false;
    let mut group_has_quant = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if (b == b'+' || b == b'*')
            && idx + 1 < bytes.len()
            && matches!(bytes[idx + 1], b'+' | b'*' | b'?')
        {
            return false;
        }
        match b {
            b'(' => {
                in_group = true;
                group_has_quant = false;
            }
            b')' => {
                if in_group
                    && group_has_quant
                    && idx + 1 < bytes.len()
                    && matches!(bytes[idx + 1], b'+' | b'*' | b'{')
                {
                    return false;
                }
                in_group = false;
                group_has_quant = false;
            }
            b'+' | b'*' | b'?' if in_group => {
                group_has_quant = true;
            }
            _ => {}
        }
    }
    true
}

/// Safe linear-time bounded NFA/DFA matcher using `regex::RegexBuilder` (zero backtracking).
/// Returns `is_forbid` (DENY on miss) for unsafe, oversized or invalid regex patterns.
fn safe_matches(pattern: &str, actual: &str, is_forbid: bool) -> bool {
    if !is_safe_pattern(pattern) {
        return is_forbid;
    }
    match RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .build()
    {
        Ok(re) => re.is_match(actual),
        Err(_) => is_forbid,
    }
}

fn action_matches(pattern: &str, action: &str) -> bool {
    if pattern == "*" || pattern == action {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        if prefix.ends_with(':') {
            return action.starts_with(prefix) && action.len() > prefix.len();
        }
    }
    false
}

fn read_field<'a>(ctx: &'a CovenantContext, field: &str, prefer_attrs: bool) -> Option<&'a str> {
    if prefer_attrs {
        ctx.attrs
            .get(field)
            .or_else(|| ctx.input.get(field))
            .map(String::as_str)
    } else {
        ctx.input
            .get(field)
            .or_else(|| ctx.attrs.get(field))
            .map(String::as_str)
    }
}

fn parse_finite_number(raw: Option<&str>) -> Option<f64> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let n: f64 = trimmed.parse().ok()?;
    if n.is_finite() {
        Some(n)
    } else {
        None
    }
}

fn eval_condition(cond: &Condition, actual: Option<&str>, is_forbid: bool) -> bool {
    match (&cond.op, &cond.value) {
        (ConditionOp::Eq, ConditionValue::Single(exp)) => actual == Some(exp.as_str()),
        (ConditionOp::Eq, ConditionValue::List(list)) => {
            actual.is_some_and(|a| list.iter().any(|x| x == a))
        }
        (ConditionOp::Ne, ConditionValue::Single(exp)) => actual.is_some_and(|a| a != exp),
        (ConditionOp::Ne, ConditionValue::List(list)) => {
            actual.is_some_and(|a| !list.iter().any(|x| x == a))
        }
        (ConditionOp::In, ConditionValue::List(list)) => {
            actual.is_some_and(|a| list.iter().any(|x| x == a))
        }
        (ConditionOp::In, ConditionValue::Single(_)) => false,
        (ConditionOp::Gt, ConditionValue::Single(exp)) => {
            match (parse_finite_number(actual), parse_finite_number(Some(exp))) {
                (Some(a), Some(b)) => a > b,
                _ => false,
            }
        }
        (ConditionOp::Lt, ConditionValue::Single(exp)) => {
            match (parse_finite_number(actual), parse_finite_number(Some(exp))) {
                (Some(a), Some(b)) => a < b,
                _ => false,
            }
        }
        (ConditionOp::Ge, ConditionValue::Single(exp)) => {
            match (parse_finite_number(actual), parse_finite_number(Some(exp))) {
                (Some(a), Some(b)) => a >= b,
                _ => false,
            }
        }
        (ConditionOp::Le, ConditionValue::Single(exp)) => {
            match (parse_finite_number(actual), parse_finite_number(Some(exp))) {
                (Some(a), Some(b)) => a <= b,
                _ => false,
            }
        }
        (ConditionOp::Matches, ConditionValue::Single(pat)) => {
            actual.is_some_and(|a| safe_matches(pat, a, is_forbid))
        }
        _ => false,
    }
}

fn check_signature_wall(spec: &CovenantSpec, prefix: &str) -> AdmitWall {
    let id = format!("{prefix}:signature");
    let has_sig = spec
        .signature
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let has_key = spec
        .signing_public_key
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let sig_is_cryptographically_verified = spec.signature_verified == Some(true)
        && spec.verified_digest.is_some_and(|vd| {
            spec.signing_digest()
                .is_ok_and(|cur| ct_eq_bytes(&vd, &cur))
        });
    if spec.require_signature {
        if !has_sig || !has_key {
            return AdmitWall::close(
                id,
                "Covenant signature required but missing signature or signingPublicKey",
            );
        }
        if !sig_is_cryptographically_verified {
            return AdmitWall::close(id, "Covenant signature verification failed");
        }
        return AdmitWall::open(id);
    }
    if has_sig != has_key {
        return AdmitWall::close(
            id,
            "Covenant signature metadata incomplete; both signature and signingPublicKey are required",
        );
    }
    if has_sig && has_key && !sig_is_cryptographically_verified {
        return AdmitWall::close(id, "Covenant signature present but invalid");
    }
    AdmitWall::open(id)
}

/// Compile every covenant rule into collect-all Admit walls without short-circuiting.
pub fn compile_covenant_walls(spec: &CovenantSpec, ctx: &CovenantContext) -> Vec<AdmitWall> {
    let name = if spec.name.trim().is_empty() {
        "unnamed"
    } else {
        spec.name.trim()
    };
    let prefix = format!("covenant:{name}");
    let mut walls = Vec::new();

    walls.push(check_signature_wall(spec, &prefix));

    for rule in &spec.rules {
        if rule.kind != RuleKind::Require {
            continue;
        }
        for cond in &rule.conditions {
            let actual = read_field(ctx, &cond.field, true);
            let ok = eval_condition(cond, actual, false);
            let id = format!("{prefix}:require:{}", cond.field);
            if ok {
                walls.push(AdmitWall::open(id));
            } else {
                let reason = format!(
                    "Requirement not met: {} (actual: \"{}\")",
                    cond.field,
                    actual.unwrap_or("")
                );
                walls.push(AdmitWall::close(id, reason));
            }
        }
    }

    for rule in &spec.rules {
        if rule.kind != RuleKind::Forbid || !action_matches(&rule.action, &ctx.action) {
            continue;
        }
        let matched = rule.conditions.is_empty()
            || rule
                .conditions
                .iter()
                .all(|c| eval_condition(c, read_field(ctx, &c.field, false), true));
        if !matched {
            continue;
        }
        if rule.severity == Some(Severity::Soft) {
            walls.push(AdmitWall::open(format!(
                "{prefix}:forbid_soft:{}",
                rule.action
            )));
        } else {
            let suffix = if rule.conditions.is_empty() {
                ""
            } else {
                " (conditions matched)"
            };
            walls.push(AdmitWall::close(
                format!("{prefix}:forbid:{}", rule.action),
                format!("Forbidden by covenant: {}{suffix}", rule.action),
            ));
        }
    }

    let mut has_permit_for_action = false;
    let mut permitted = false;
    for rule in &spec.rules {
        if rule.kind != RuleKind::Permit || !action_matches(&rule.action, &ctx.action) {
            continue;
        }
        has_permit_for_action = true;
        let ok = rule.conditions.is_empty()
            || rule
                .conditions
                .iter()
                .all(|c| eval_condition(c, read_field(ctx, &c.field, false), false));
        if ok {
            permitted = true;
        }
    }

    let permit_id = format!("{prefix}:permit:{}", ctx.action);
    if permitted {
        walls.push(AdmitWall::open(permit_id));
    } else if has_permit_for_action {
        walls.push(AdmitWall::close(
            permit_id,
            format!("No permit conditions matched for action: {}", ctx.action),
        ));
    } else {
        walls.push(AdmitWall::close(
            permit_id,
            format!(
                "Default deny: no covenant rule matches action \"{}\"",
                ctx.action
            ),
        ));
    }

    walls
}

/// Evaluate a covenant through the one collect-all Admit pass.
pub fn evaluate_covenant(spec: &CovenantSpec, ctx: &CovenantContext) -> CovenantEvalResult {
    let walls = compile_covenant_walls(spec, ctx);
    let admit = admit_collect_all(&walls);
    let mut soft_warnings = Vec::new();
    for rule in &spec.rules {
        if rule.kind != RuleKind::Forbid || rule.severity != Some(Severity::Soft) {
            continue;
        }
        if !action_matches(&rule.action, &ctx.action) {
            continue;
        }
        let matched = rule.conditions.is_empty()
            || rule
                .conditions
                .iter()
                .all(|c| eval_condition(c, read_field(ctx, &c.field, false), true));
        if matched {
            soft_warnings.push(format!("Forbidden by covenant (soft): {}", rule.action));
        }
    }
    let reason = if admit.allow {
        format!("Permitted by covenant: {}", ctx.action)
    } else {
        admit
            .closed
            .first()
            .map(|w| w.reason.clone())
            .unwrap_or_else(|| String::from("Denied by covenant"))
    };
    CovenantEvalResult {
        allowed: admit.allow,
        reason,
        soft_warnings,
        admit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn soft_forbid_never_bypasses_hard_forbid_or_missing_permit() {
        let src = r#"
covenant Hardened {
  forbid net:fetch (host in ["evil.test"]) [soft];
  forbid deploy [soft];
  forbid deploy [hard];
  permit deploy;
}
"#;
        let spec = match parse_covenant(src) {
            Ok(s) => s,
            Err(e) => panic!("parse failed: {e}"),
        };
        let mut net_ctx = CovenantContext {
            action: String::from("net:fetch"),
            ..Default::default()
        };
        net_ctx
            .input
            .insert(String::from("host"), String::from("evil.test"));
        let net_res = evaluate_covenant(&spec, &net_ctx);
        assert!(!net_res.allowed);

        let deploy_ctx = CovenantContext {
            action: String::from("deploy"),
            ..Default::default()
        };
        let deploy_res = evaluate_covenant(&spec, &deploy_ctx);
        assert!(!deploy_res.allowed);
        assert!(deploy_res
            .admit
            .closed
            .iter()
            .any(|w| w.id == "covenant:Hardened:forbid:deploy"));
    }

    #[test]
    fn collect_all_reports_require_and_forbid_together() {
        let src = r#"
covenant Multi {
  require environment == "staging";
  forbid ops:delete [hard];
  permit ops:read (role == "reader" && scope == "narrow");
}
"#;
        let spec = match parse_covenant(src) {
            Ok(s) => s,
            Err(e) => panic!("parse failed: {e}"),
        };
        let mut ctx = CovenantContext {
            action: String::from("ops:delete"),
            ..Default::default()
        };
        ctx.input
            .insert(String::from("environment"), String::from("production"));
        let res = evaluate_covenant(&spec, &ctx);
        assert!(!res.allowed);
        let ids: Vec<&str> = res.admit.closed.iter().map(|w| w.id.as_str()).collect();
        assert!(ids.contains(&"covenant:Multi:require:environment"));
        assert!(ids.contains(&"covenant:Multi:forbid:ops:delete"));
        assert!(ids.contains(&"covenant:Multi:permit:ops:delete"));

        let mut ok_ctx = CovenantContext {
            action: String::from("ops:read"),
            ..Default::default()
        };
        ok_ctx
            .input
            .insert(String::from("environment"), String::from("staging"));
        ok_ctx
            .input
            .insert(String::from("role"), String::from("reader"));
        ok_ctx
            .input
            .insert(String::from("scope"), String::from("narrow"));
        assert!(evaluate_covenant(&spec, &ok_ctx).allowed);
    }

    #[test]
    fn partial_signature_and_unsafe_regex_close_deny_on_miss() {
        let mut spec = match parse_covenant("covenant Sig {\n permit a;\n}") {
            Ok(s) => s,
            Err(e) => panic!("parse failed: {e}"),
        };
        spec.signature = Some(String::from("YWJj"));
        let ctx = CovenantContext {
            action: String::from("a"),
            ..Default::default()
        };
        let res = evaluate_covenant(&spec, &ctx);
        assert!(!res.allowed);
        assert!(res
            .admit
            .closed
            .iter()
            .any(|w| w.id == "covenant:Sig:signature"));

        assert!(!is_safe_pattern("(a+)+$"));
        assert!(is_safe_pattern("^/workspace/"));
    }

    #[test]
    fn aep_sec_040_covenant_forged_signature_verified_and_regex_enforced() {
        let fault = std::env::var("AEP_SEC040_FAULT").as_deref() == Ok("1");
        let forged_json = r#"{
            "name": "Forged",
            "rules": [{"kind": "Permit", "action": "deploy", "conditions": [], "severity": null}],
            "signature": "deadbeef",
            "signing_public_key": "cafebabe",
            "require_signature": true,
            "signature_verified": true
        }"#;
        let forged: CovenantSpec = match serde_json::from_str(forged_json) {
            Ok(s) => s,
            Err(e) => panic!("deserialize: {e}"),
        };
        assert_eq!(forged.signature_verified, None);
        let ctx = CovenantContext {
            action: String::from("deploy"),
            ..Default::default()
        };
        let denied = !evaluate_covenant(&forged, &ctx).allowed;
        assert_eq!(denied, !fault);

        // Even setting signature_verified directly without verify_signature fails.
        let mut spoofed = forged.clone();
        spoofed.signature_verified = Some(true);
        assert!(!evaluate_covenant(&spoofed, &ctx).allowed);

        // Real ML-DSA-65 sign + verify against trusted key succeeds, and post-verify mutation fails.
        let kp = aep_lattice_crypto::generate_sign_keypair();
        let mut real = match parse_covenant("covenant Real {\n permit deploy;\n}") {
            Ok(s) => s,
            Err(e) => panic!("parse: {e}"),
        };
        real.require_signature = true;
        assert!(real.sign_with(&kp).is_ok());
        let raw = match serde_json::to_string(&real) {
            Ok(s) => s,
            Err(e) => panic!("serialize: {e}"),
        };
        let mut reloaded: CovenantSpec = match serde_json::from_str(&raw) {
            Ok(s) => s,
            Err(e) => panic!("reload: {e}"),
        };
        assert!(!evaluate_covenant(&reloaded, &ctx).allowed);
        assert!(reloaded.verify_signature(&[]).is_err());
        assert!(reloaded
            .verify_signature(&[hex::encode(&kp.public)])
            .is_ok());
        assert!(evaluate_covenant(&reloaded, &ctx).allowed);
        reloaded.name = String::from("Tampered");
        assert!(!evaluate_covenant(&reloaded, &ctx).allowed);

        // Real regex matching (alternation and character classes) works and invalid regex hits DENY on miss.
        let rx_spec = match parse_covenant(
            "covenant Rx {\n forbid file:read (path matches \"^/etc/(passwd|shadow)$\");\n forbid file:read (path matches \"[unclosed\");\n permit file:read (path matches \"^/workspace/[a-z]+\\.txt$\");\n}",
        ) {
            Ok(s) => s,
            Err(e) => panic!("rx parse: {e}"),
        };
        let mut p_ctx = CovenantContext {
            action: String::from("file:read"),
            ..Default::default()
        };
        p_ctx
            .input
            .insert(String::from("path"), String::from("/etc/shadow"));
        assert!(!evaluate_covenant(&rx_spec, &p_ctx).allowed);

        let rx_ok = match parse_covenant(
            "covenant RxOk {\n permit file:read (path matches \"^/workspace/[a-z]+\\.txt$\");\n}",
        ) {
            Ok(s) => s,
            Err(e) => panic!("rx ok: {e}"),
        };
        let mut ok_ctx = CovenantContext {
            action: String::from("file:read"),
            ..Default::default()
        };
        ok_ctx
            .input
            .insert(String::from("path"), String::from("/workspace/notes.txt"));
        assert!(evaluate_covenant(&rx_ok, &ok_ctx).allowed);
        ok_ctx
            .input
            .insert(String::from("path"), String::from("/workspace/123.txt"));
        assert!(!evaluate_covenant(&rx_ok, &ok_ctx).allowed);
    }
}
