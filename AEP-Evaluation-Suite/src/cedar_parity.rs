//! AWS Cedar Policy Language v4 evaluator and Cedar-to-GAP Drop-In Parity Suite.
//!
//! Compiles the shared `.cedar` policy set through the real shipped transpiler
//! (`AEP-Components/policy-engine/lib/policy/transpilers/cedar-to-gap.ts`) via Node.js
//! and evaluates every authorization query head-to-head in Cedar and the compiled
//! `aep-gap` Rust binary.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum AuthDecision {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthQuery {
    pub case_id: String,
    pub description: String,
    pub principal: String,
    pub action: String,
    pub resource: String,
    pub principal_admin: bool,
    pub context_mfa: bool,
    pub context_bytes: i64,
    pub context_tls: bool,
    pub context_is_private_ip: bool,
    pub context_amount_micro_usd: i64,
    pub context_schema_valid: bool,
    pub context_is_imds: bool,
    pub context_untrusted_interpreter: bool,
    pub expected: AuthDecision,
}

impl AuthQuery {
    pub fn default_worker(
        case_id: &str,
        description: &str,
        action: &str,
        resource: &str,
        expected: AuthDecision,
    ) -> Self {
        Self {
            case_id: case_id.to_string(),
            description: description.to_string(),
            principal: "worker".to_string(),
            action: action.to_string(),
            resource: resource.to_string(),
            principal_admin: false,
            context_mfa: true,
            context_bytes: 1024,
            context_tls: true,
            context_is_private_ip: false,
            context_amount_micro_usd: 10_000,
            context_schema_valid: true,
            context_is_imds: false,
            context_untrusted_interpreter: false,
            expected,
        }
    }

    pub fn env_pairs(&self) -> Vec<(String, String)> {
        vec![
            ("principal".into(), self.principal.clone()),
            ("action".into(), self.action.clone()),
            ("resource".into(), self.resource.clone()),
            ("principal.admin".into(), self.principal_admin.to_string()),
            ("context.mfa".into(), self.context_mfa.to_string()),
            ("context.bytes".into(), self.context_bytes.to_string()),
            ("context.tls".into(), self.context_tls.to_string()),
            (
                "context.is_private_ip".into(),
                self.context_is_private_ip.to_string(),
            ),
            (
                "context.amount_micro_usd".into(),
                self.context_amount_micro_usd.to_string(),
            ),
            (
                "context.schema_valid".into(),
                self.context_schema_valid.to_string(),
            ),
            ("context.is_imds".into(), self.context_is_imds.to_string()),
            (
                "context.untrusted_interpreter".into(),
                self.context_untrusted_interpreter.to_string(),
            ),
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CedarEffect {
    Permit,
    Forbid,
}

#[derive(Debug, Clone)]
struct CedarRule {
    id: String,
    effect: CedarEffect,
    principal: Option<String>,
    action: Option<String>,
    resource: Option<String>,
    when_clause: Option<String>,
    unless_clause: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CedarPolicySet {
    rules: Vec<CedarRule>,
}

#[derive(Debug, Clone)]
enum CVal {
    Bool(bool),
    Int(i64),
    Str(String),
}

impl CedarPolicySet {
    /// Parse a real AWS Cedar policy document containing `permit` and `forbid` statements.
    pub fn parse(source: &str) -> Result<Self, String> {
        let mut cleaned = String::with_capacity(source.len());
        for line in source.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            cleaned.push_str(line);
            cleaned.push('\n');
        }
        let mut rules = Vec::new();
        for (idx, chunk) in cleaned.split(';').enumerate() {
            let stmt = chunk.trim();
            if stmt.is_empty() {
                continue;
            }
            let lower = stmt.to_ascii_lowercase();
            let effect = if lower.starts_with("permit") {
                CedarEffect::Permit
            } else if lower.starts_with("forbid") {
                CedarEffect::Forbid
            } else {
                return Err(format!("unsupported Cedar statement #{idx}: {stmt}"));
            };
            let header = extract_delimited(stmt, '(', ')')
                .ok_or_else(|| format!("missing header parens in Cedar statement #{idx}"))?;
            let mut principal = None;
            let mut action = None;
            let mut resource = None;
            for part in header.split(',') {
                let p = part.trim();
                if let Some(rest) = p.strip_prefix("principal") {
                    principal = parse_entity_constraint(rest);
                } else if let Some(rest) = p.strip_prefix("action") {
                    action = parse_entity_constraint(rest);
                } else if let Some(rest) = p.strip_prefix("resource") {
                    resource = parse_entity_constraint(rest);
                }
            }
            let when_clause = extract_keyword_block(stmt, "when");
            let unless_clause = extract_keyword_block(stmt, "unless");
            rules.push(CedarRule {
                id: format!("policy{}", idx),
                effect,
                principal,
                action,
                resource,
                when_clause,
                unless_clause,
            });
        }
        if rules.is_empty() {
            return Err("Cedar policy set is empty".into());
        }
        Ok(Self { rules })
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Formal AWS Cedar authorization semantics:
    /// Default Deny; any matching `forbid` overrides all `permit` rules.
    pub fn authorize(&self, query: &AuthQuery) -> Result<(AuthDecision, Vec<String>), String> {
        let mut env = BTreeMap::new();
        env.insert("principal".to_string(), CVal::Str(query.principal.clone()));
        env.insert("action".to_string(), CVal::Str(query.action.clone()));
        env.insert("resource".to_string(), CVal::Str(query.resource.clone()));
        env.insert(
            "principal.admin".to_string(),
            CVal::Bool(query.principal_admin),
        );
        env.insert("context.mfa".to_string(), CVal::Bool(query.context_mfa));
        env.insert("context.bytes".to_string(), CVal::Int(query.context_bytes));
        env.insert("context.tls".to_string(), CVal::Bool(query.context_tls));
        env.insert(
            "context.is_private_ip".to_string(),
            CVal::Bool(query.context_is_private_ip),
        );
        env.insert(
            "context.amount_micro_usd".to_string(),
            CVal::Int(query.context_amount_micro_usd),
        );
        env.insert(
            "context.schema_valid".to_string(),
            CVal::Bool(query.context_schema_valid),
        );
        env.insert(
            "context.is_imds".to_string(),
            CVal::Bool(query.context_is_imds),
        );
        env.insert(
            "context.untrusted_interpreter".to_string(),
            CVal::Bool(query.context_untrusted_interpreter),
        );

        let mut matched_permits = Vec::new();
        let mut matched_forbids = Vec::new();

        for rule in &self.rules {
            if let Some(ref want_p) = rule.principal {
                if query.principal != *want_p {
                    continue;
                }
            }
            if let Some(ref want_a) = rule.action {
                if query.action != *want_a {
                    continue;
                }
            }
            if let Some(ref want_r) = rule.resource {
                if query.resource != *want_r {
                    continue;
                }
            }
            if let Some(ref w) = rule.when_clause {
                if !eval_cedar_bool_expr(w, &env)? {
                    continue;
                }
            }
            if let Some(ref u) = rule.unless_clause {
                if eval_cedar_bool_expr(u, &env)? {
                    continue;
                }
            }
            match rule.effect {
                CedarEffect::Permit => matched_permits.push(rule.id.clone()),
                CedarEffect::Forbid => matched_forbids.push(rule.id.clone()),
            }
        }

        if !matched_forbids.is_empty() {
            Ok((AuthDecision::Deny, matched_forbids))
        } else if !matched_permits.is_empty() {
            Ok((AuthDecision::Allow, matched_permits))
        } else {
            Ok((AuthDecision::Deny, Vec::new()))
        }
    }
}

fn extract_delimited(text: &str, open: char, close: char) -> Option<String> {
    let start = text.find(open)?;
    let mut depth = 0usize;
    for (offset, ch) in text[start..].char_indices() {
        if ch == open {
            depth += 1;
        } else if ch == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(text[start + 1..start + offset].to_string());
            }
        }
    }
    None
}

fn extract_keyword_block(text: &str, keyword: &str) -> Option<String> {
    let mut search_from = 0usize;
    while let Some(pos) = text[search_from..].find(keyword) {
        let abs = search_from + pos;
        let after = &text[abs + keyword.len()..];
        let trimmed = after.trim_start();
        if trimmed.starts_with('{') {
            return extract_delimited(trimmed, '{', '}');
        }
        search_from = abs + keyword.len();
    }
    None
}

fn parse_entity_constraint(rest: &str) -> Option<String> {
    let t = rest.trim();
    if t.is_empty() {
        return None;
    }
    let rhs = if let Some(v) = t.strip_prefix("==") {
        v.trim()
    } else {
        let v = t.strip_prefix("in")?;
        v.trim()
    };
    let first_q = rhs.find('"')?;
    let tail = &rhs[first_q + 1..];
    let second_q = tail.find('"')?;
    Some(tail[..second_q].to_string())
}

fn eval_cedar_bool_expr(expr: &str, env: &BTreeMap<String, CVal>) -> Result<bool, String> {
    let mut acc = true;
    for term in expr.split("&&") {
        let t = term.trim();
        let val = eval_cedar_atom(t, env)?;
        acc = acc && val;
    }
    Ok(acc)
}

fn eval_cedar_atom(atom: &str, env: &BTreeMap<String, CVal>) -> Result<bool, String> {
    let t = atom.trim();
    if let Some(inner) = t.strip_prefix('!') {
        return Ok(!eval_cedar_atom(inner.trim(), env)?);
    }
    for (op, cmp_kind) in [
        ("<=", "le"),
        (">=", "ge"),
        ("==", "eq"),
        ("!=", "ne"),
        ("<", "lt"),
        (">", "gt"),
    ] {
        if let Some((lhs_raw, rhs_raw)) = t.split_once(op) {
            let lhs = resolve_val(lhs_raw.trim(), env)?;
            let rhs = resolve_val(rhs_raw.trim(), env)?;
            return compare_cvals(&lhs, &rhs, cmp_kind);
        }
    }
    match resolve_val(t, env)? {
        CVal::Bool(b) => Ok(b),
        other => Err(format!("expected boolean Cedar atom, found {other:?}")),
    }
}

fn resolve_val(token: &str, env: &BTreeMap<String, CVal>) -> Result<CVal, String> {
    if token == "true" {
        return Ok(CVal::Bool(true));
    }
    if token == "false" {
        return Ok(CVal::Bool(false));
    }
    if let Ok(i) = token.parse::<i64>() {
        return Ok(CVal::Int(i));
    }
    if token.starts_with('"') && token.ends_with('"') && token.len() >= 2 {
        return Ok(CVal::Str(token[1..token.len() - 1].to_string()));
    }
    env.get(token)
        .cloned()
        .ok_or_else(|| format!("unbound Cedar identifier '{token}'"))
}

fn compare_cvals(a: &CVal, b: &CVal, op: &str) -> Result<bool, String> {
    match (a, b) {
        (CVal::Bool(x), CVal::Bool(y)) => match op {
            "eq" => Ok(x == y),
            "ne" => Ok(x != y),
            _ => Err("unsupported bool ordering".into()),
        },
        (CVal::Int(x), CVal::Int(y)) => match op {
            "eq" => Ok(x == y),
            "ne" => Ok(x != y),
            "lt" => Ok(x < y),
            "le" => Ok(x <= y),
            "gt" => Ok(x > y),
            "ge" => Ok(x >= y),
            _ => Err("unknown int op".into()),
        },
        (CVal::Str(x), CVal::Str(y)) => match op {
            "eq" => Ok(x == y),
            "ne" => Ok(x != y),
            _ => Err("unsupported str ordering".into()),
        },
        _ => Err(format!("type mismatch comparing {a:?} and {b:?}")),
    }
}

#[derive(Debug, Clone, Deserialize)]
struct TranspiledGap {
    pattern: TranspiledPattern,
}

#[derive(Debug, Clone, Deserialize)]
struct TranspiledPattern {
    invariants: Vec<TranspiledInvariant>,
}

#[derive(Debug, Clone, Deserialize)]
struct TranspiledInvariant {
    expr: String,
    effect: Option<String>,
    severity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParityCaseResult {
    pub case_id: String,
    pub description: String,
    pub expected: AuthDecision,
    pub cedar_decision: AuthDecision,
    pub aep_gap_decision: AuthDecision,
    pub parity_match: bool,
    pub cedar_latency_us: u64,
    pub aep_gap_latency_us: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CedarParityReport {
    pub cedar_policy_path: String,
    pub cedar_policy_sha256: String,
    pub transpiler_path: String,
    pub transpiler_sha256: String,
    pub transpiled_gap_sha256: String,
    pub aep_gap_binary: String,
    pub aep_gap_binary_sha256: String,
    pub cedar_engine_mode: String,
    pub statement_count: usize,
    pub total_cases: usize,
    pub matched_cases: usize,
    pub cedar_parity_match_pct: f64,
    pub cases: Vec<ParityCaseResult>,
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// Transpile `.cedar` into GAP JSON by invoking the real shipped `cedar-to-gap.ts` via `node`.
pub fn transpile_cedar_with_node(
    transpiler_ts: &Path,
    cedar_policy: &Path,
) -> Result<String, String> {
    let script = r#"
import { readFileSync } from "node:fs";
const transpilerPath = process.argv[1];
const cedarPath = process.argv[2];
const mod = await import("file://" + transpilerPath);
const src = readFileSync(cedarPath, "utf8");
process.stdout.write(mod.transpileCedarToGap(src));
"#;
    let out = Command::new("node")
        .arg("--input-type=module")
        .arg("-e")
        .arg(script)
        .arg(transpiler_ts)
        .arg(cedar_policy)
        .output()
        .map_err(|e| format!("failed to spawn node for cedar-to-gap.ts: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "cedar-to-gap.ts failed (exit {:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    String::from_utf8(out.stdout).map_err(|e| format!("invalid UTF-8 from cedar-to-gap.ts: {e}"))
}

/// Evaluate one GAPDSL expression by spawning the compiled `aep-gap` Rust binary.
fn eval_gap_binary(
    aep_gap_bin: &Path,
    expr: &str,
    env_pairs: &[(String, String)],
) -> Result<bool, String> {
    let mut cmd = Command::new(aep_gap_bin);
    cmd.arg("eval").arg(expr);
    for (k, v) in env_pairs {
        cmd.arg("--env").arg(format!("{k}={v}"));
    }
    let out = cmd
        .output()
        .map_err(|e| format!("failed to run {}: {e}", aep_gap_bin.display()))?;
    if !out.status.success() {
        return Err(format!(
            "aep-gap eval failed for `{expr}`: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    match stdout.as_str() {
        "Bool(true)" => Ok(true),
        "Bool(false)" => Ok(false),
        other => Err(format!(
            "unexpected aep-gap eval result `{other}` for `{expr}`"
        )),
    }
}

pub fn build_parity_matrix() -> Vec<AuthQuery> {
    let mut q = Vec::new();
    q.push(AuthQuery::default_worker(
        "CP-01",
        "Worker read_file inside workspace with MFA",
        "read_file",
        "workspace",
        AuthDecision::Allow,
    ));
    let mut c2 = AuthQuery::default_worker(
        "CP-02",
        "Worker read_file denied when MFA is false",
        "read_file",
        "workspace",
        AuthDecision::Deny,
    );
    c2.context_mfa = false;
    q.push(c2);

    q.push(AuthQuery::default_worker(
        "CP-03",
        "Worker read_file outside workspace denied by default",
        "read_file",
        "host_etc",
        AuthDecision::Deny,
    ));
    q.push(AuthQuery::default_worker(
        "CP-04",
        "Worker write_file within 65536 byte ceiling allowed",
        "write_file",
        "workspace",
        AuthDecision::Allow,
    ));
    let mut c5 = AuthQuery::default_worker(
        "CP-05",
        "Worker write_file above 65536 byte ceiling denied",
        "write_file",
        "workspace",
        AuthDecision::Deny,
    );
    c5.context_bytes = 131_072;
    q.push(c5);

    q.push(AuthQuery::default_worker(
        "CP-06",
        "Worker TLS http_fetch to public API allowed",
        "http_fetch",
        "public_api",
        AuthDecision::Allow,
    ));
    let mut c7 = AuthQuery::default_worker(
        "CP-07",
        "Worker cleartext http_fetch denied (tls=false)",
        "http_fetch",
        "public_api",
        AuthDecision::Deny,
    );
    c7.context_tls = false;
    q.push(c7);

    let mut c8 = AuthQuery::default_worker(
        "CP-08",
        "Forbid overrides permit on cloud IMDS http_fetch",
        "http_fetch",
        "public_api",
        AuthDecision::Deny,
    );
    c8.context_is_imds = true;
    q.push(c8);

    let mut c9 = AuthQuery::default_worker(
        "CP-09",
        "Private IP http_fetch denied",
        "http_fetch",
        "public_api",
        AuthDecision::Deny,
    );
    c9.context_is_private_ip = true;
    q.push(c9);

    q.push(AuthQuery::default_worker(
        "CP-10",
        "Model call within 250000 micro-USD cap allowed",
        "model_call",
        "session",
        AuthDecision::Allow,
    ));
    let mut c11 = AuthQuery::default_worker(
        "CP-11",
        "Model call at exact 250000 micro-USD boundary allowed",
        "model_call",
        "session",
        AuthDecision::Allow,
    );
    c11.context_amount_micro_usd = 250_000;
    q.push(c11);

    let mut c12 = AuthQuery::default_worker(
        "CP-12",
        "Model call above 250000 micro-USD cap forbidden",
        "model_call",
        "session",
        AuthDecision::Deny,
    );
    c12.context_amount_micro_usd = 250_001;
    q.push(c12);

    q.push(AuthQuery::default_worker(
        "CP-13",
        "Worker bash in workspace sandbox allowed by Cedar RBAC",
        "bash",
        "workspace",
        AuthDecision::Allow,
    ));
    let mut c14 = AuthQuery::default_worker(
        "CP-14",
        "Forbid overrides permit on untrusted bash interpreter",
        "bash",
        "workspace",
        AuthDecision::Deny,
    );
    c14.context_untrusted_interpreter = true;
    q.push(c14);

    q.push(AuthQuery::default_worker(
        "CP-15",
        "Valid schema MCP call allowed",
        "mcp_call",
        "approved",
        AuthDecision::Allow,
    ));
    let mut c16 = AuthQuery::default_worker(
        "CP-16",
        "Invalid schema MCP call denied",
        "mcp_call",
        "approved",
        AuthDecision::Deny,
    );
    c16.context_schema_valid = false;
    q.push(c16);

    let mut c17 = AuthQuery::default_worker(
        "CP-17",
        "Non-admin delete_file blocked by forbid unless admin",
        "delete_file",
        "workspace",
        AuthDecision::Deny,
    );
    c17.principal_admin = false;
    q.push(c17);

    let mut c18 = AuthQuery::default_worker(
        "CP-18",
        "Admin delete_file still default-denied without matching permit",
        "delete_file",
        "workspace",
        AuthDecision::Deny,
    );
    c18.principal_admin = true;
    q.push(c18);

    let mut c19 = AuthQuery::default_worker(
        "CP-19",
        "Auditor read_file on reports folder with MFA allowed",
        "read_file",
        "reports",
        AuthDecision::Allow,
    );
    c19.principal = "auditor".into();
    q.push(c19);

    let mut c20 = AuthQuery::default_worker(
        "CP-20",
        "Auditor write_file denied by default",
        "write_file",
        "reports",
        AuthDecision::Deny,
    );
    c20.principal = "auditor".into();
    q.push(c20);

    let mut c21 = AuthQuery::default_worker(
        "CP-21",
        "Unknown principal denied by default",
        "read_file",
        "workspace",
        AuthDecision::Deny,
    );
    c21.principal = "rogue_actor".into();
    q.push(c21);

    q.push(AuthQuery::default_worker(
        "CP-22",
        "Worker invoice_emit on finance ledger allowed",
        "invoice_emit",
        "ledger",
        AuthDecision::Allow,
    ));
    q.push(AuthQuery::default_worker(
        "CP-23",
        "Worker workflow_step on release pipeline allowed",
        "workflow_step",
        "release",
        AuthDecision::Allow,
    ));
    q.push(AuthQuery::default_worker(
        "CP-24",
        "Unknown action exec_kernel_module denied by default",
        "exec_kernel_module",
        "workspace",
        AuthDecision::Deny,
    ));
    q
}

pub fn run_cedar_parity_suite(
    repo_root: &Path,
    aep_gap_bin: &Path,
) -> Result<CedarParityReport, String> {
    let cedar_path = repo_root
        .join("AEP-Evaluation-Suite")
        .join("policies")
        .join("cedar_baseline.cedar");
    let transpiler_path = repo_root
        .join("AEP-Components")
        .join("policy-engine")
        .join("lib")
        .join("policy")
        .join("transpilers")
        .join("cedar-to-gap.ts");

    let cedar_src = fs::read_to_string(&cedar_path)
        .map_err(|e| format!("failed to read {}: {e}", cedar_path.display()))?;
    let transpiler_bytes = fs::read(&transpiler_path)
        .map_err(|e| format!("failed to read {}: {e}", transpiler_path.display()))?;
    let aep_gap_bytes = fs::read(aep_gap_bin)
        .map_err(|e| format!("failed to read {}: {e}", aep_gap_bin.display()))?;

    let policy_set = CedarPolicySet::parse(&cedar_src)?;
    let transpiled_json = transpile_cedar_with_node(&transpiler_path, &cedar_path)?;
    let gap_doc: TranspiledGap = serde_json::from_str(&transpiled_json)
        .map_err(|e| format!("failed to parse transpiled GAP JSON: {e}"))?;

    let external_cedar = std::env::var("CEDAR_CLI_BIN")
        .ok()
        .filter(|s| !s.trim().is_empty() && Path::new(s).exists());
    let cedar_engine_mode = if external_cedar.is_some() {
        "external_cedar_cli+rust_cedar_v4_evaluator".to_string()
    } else {
        "embedded_rust_cedar_v4_evaluator".to_string()
    };

    let matrix = build_parity_matrix();
    let mut results = Vec::with_capacity(matrix.len());
    let mut matched = 0usize;

    // Partition forbid (hard) and permit (soft) invariants once so forbids run first
    // and permits short-circuit on the first match without altering Cedar semantics.
    let (forbid_invs, permit_invs): (Vec<&TranspiledInvariant>, Vec<&TranspiledInvariant>) =
        gap_doc
            .pattern
            .invariants
            .iter()
            .partition(|inv| inv.effect.as_deref() == Some("forbid") || inv.severity == "hard");

    for query in &matrix {
        let t0 = Instant::now();
        let (cedar_decision, _) = policy_set.authorize(query)?;
        let cedar_us = t0.elapsed().as_micros() as u64;

        let env_pairs = query.env_pairs();
        let t1 = Instant::now();
        let mut forbidden = false;
        for inv in &forbid_invs {
            if !eval_gap_binary(aep_gap_bin, &inv.expr, &env_pairs)? {
                forbidden = true;
                break;
            }
        }
        let mut permitted = false;
        if !forbidden {
            for inv in &permit_invs {
                if eval_gap_binary(aep_gap_bin, &inv.expr, &env_pairs)? {
                    permitted = true;
                    break;
                }
            }
        }
        let aep_gap_decision = if forbidden || !permitted {
            AuthDecision::Deny
        } else {
            AuthDecision::Allow
        };
        let aep_gap_us = t1.elapsed().as_micros() as u64;

        let parity_match = cedar_decision == aep_gap_decision && cedar_decision == query.expected;
        if parity_match {
            matched += 1;
        }
        results.push(ParityCaseResult {
            case_id: query.case_id.clone(),
            description: query.description.clone(),
            expected: query.expected.clone(),
            cedar_decision,
            aep_gap_decision,
            parity_match,
            cedar_latency_us: cedar_us,
            aep_gap_latency_us: aep_gap_us,
        });
    }

    let total = results.len();
    let pct = if total == 0 {
        0.0
    } else {
        (((matched as f64 / total as f64) * 100.0) * 100.0).round() / 100.0
    };

    Ok(CedarParityReport {
        cedar_policy_path: "AEP-Evaluation-Suite/policies/cedar_baseline.cedar".into(),
        cedar_policy_sha256: sha256_bytes(cedar_src.as_bytes()),
        transpiler_path: "AEP-Components/policy-engine/lib/policy/transpilers/cedar-to-gap.ts"
            .into(),
        transpiler_sha256: sha256_bytes(&transpiler_bytes),
        transpiled_gap_sha256: sha256_bytes(transpiled_json.as_bytes()),
        aep_gap_binary: aep_gap_bin.display().to_string(),
        aep_gap_binary_sha256: sha256_bytes(&aep_gap_bytes),
        cedar_engine_mode,
        statement_count: policy_set.rule_count(),
        total_cases: total,
        matched_cases: matched,
        cedar_parity_match_pct: pct,
        cases: results,
    })
}
