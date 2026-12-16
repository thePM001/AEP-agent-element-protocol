//! Opt-in pure-Rust static AI-safety rule packs (`model`, `llmio`, `agent`, `iac`).
//!
//! Each pack is stored under `AEP-Components/scanners/rules/static-<pack>-rules.json`
//! and conforms strictly to `scan-rule-table.schema.json` with linear-time ReDoS-free
//! regexes, zero Crisp dependencies and zero impact on the live runtime Admit hot path.

use crate::redact::RedactionPolicy;
use crate::rules::Severity;
use regex::bytes::{RegexSet as ByteRegexSet, RegexSetBuilder as ByteRegexSetBuilder};
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

pub const STATIC_MODEL_RULES_PATH: &str = "AEP-Components/scanners/rules/static-model-rules.json";
pub const STATIC_LLMIO_RULES_PATH: &str = "AEP-Components/scanners/rules/static-llmio-rules.json";
pub const STATIC_AGENT_RULES_PATH: &str = "AEP-Components/scanners/rules/static-agent-rules.json";
pub const STATIC_IAC_RULES_PATH: &str = "AEP-Components/scanners/rules/static-iac-rules.json";

pub const STATIC_MODEL_RULES_JSON: &str = include_str!("../../rules/static-model-rules.json");
pub const STATIC_LLMIO_RULES_JSON: &str = include_str!("../../rules/static-llmio-rules.json");
pub const STATIC_AGENT_RULES_JSON: &str = include_str!("../../rules/static-agent-rules.json");
pub const STATIC_IAC_RULES_JSON: &str = include_str!("../../rules/static-iac-rules.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StaticPack {
    Agent,
    Iac,
    LlmIo,
    Model,
}

impl StaticPack {
    pub const ALL: [StaticPack; 4] = [
        StaticPack::Model,
        StaticPack::LlmIo,
        StaticPack::Agent,
        StaticPack::Iac,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            StaticPack::Model => "model",
            StaticPack::LlmIo => "llmio",
            StaticPack::Agent => "agent",
            StaticPack::Iac => "iac",
        }
    }

    pub fn parse_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "model" | "models" => Some(StaticPack::Model),
            "llmio" | "llm-io" | "llm_io" => Some(StaticPack::LlmIo),
            "agent" | "agents" => Some(StaticPack::Agent),
            "iac" | "infra" => Some(StaticPack::Iac),
            _ => None,
        }
    }

    pub fn table_path(self) -> &'static str {
        match self {
            StaticPack::Model => STATIC_MODEL_RULES_PATH,
            StaticPack::LlmIo => STATIC_LLMIO_RULES_PATH,
            StaticPack::Agent => STATIC_AGENT_RULES_PATH,
            StaticPack::Iac => STATIC_IAC_RULES_PATH,
        }
    }

    pub fn raw_json(self) -> &'static str {
        match self {
            StaticPack::Model => STATIC_MODEL_RULES_JSON,
            StaticPack::LlmIo => STATIC_LLMIO_RULES_JSON,
            StaticPack::Agent => STATIC_AGENT_RULES_JSON,
            StaticPack::Iac => STATIC_IAC_RULES_JSON,
        }
    }
}

#[derive(Debug, Deserialize)]
struct RawStaticTable {
    schema_id: String,
    table_version: u32,
    format: String,
    id: String,
    one_source: String,
    consumers: Vec<RawConsumer>,
    rules: Vec<RawStaticRule>,
}

#[derive(Debug, Deserialize)]
struct RawConsumer {
    path: String,
    role: String,
}

#[derive(Debug, Deserialize)]
struct RawStaticRule {
    id: String,
    class: String,
    category: String,
    default_severity: Severity,
    redact: RedactionPolicy,
    sensitivity_weight: u32,
    ts: RawTsPattern,
    admit: Value,
}

#[derive(Debug, Deserialize)]
struct RawTsPattern {
    pattern: String,
    flags: String,
}

pub struct CompiledStaticRule {
    pub id: String,
    pub pack: StaticPack,
    pub class: String,
    pub category: String,
    pub default_severity: Severity,
    pub redact: RedactionPolicy,
    pub sensitivity_weight: u32,
    pub pattern: String,
    pub case_insensitive: bool,
    pub regex: Regex,
}

pub struct CompiledStaticPack {
    pub pack: StaticPack,
    pub schema_id: String,
    pub rules: Vec<CompiledStaticRule>,
    pub regex_set: Option<ByteRegexSet>,
}

pub struct StaticRuleRegistry {
    pub packs: BTreeMap<StaticPack, CompiledStaticPack>,
    pub load_errors: Vec<String>,
}

/// Reject regex constructs incompatible with linear-time evaluation or prone to ReDoS:
/// lookarounds (`(?=`, `(?!`, `(?<=`, `(?<!`), backreferences (`\1`..`\9`) and nested quantifiers.
pub fn assert_linear_safe_pattern(pattern: &str) -> Result<(), String> {
    if pattern.is_empty() {
        return Err("empty regex pattern".to_string());
    }
    let bytes = pattern.as_bytes();
    let mut i = 0usize;
    let mut in_char_class = false;
    let mut group_has_quant: Vec<bool> = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            if i + 1 < bytes.len() {
                let next = bytes[i + 1];
                if !in_char_class && (b'1'..=b'9').contains(&next) {
                    return Err(format!(
                        "backreference \\{} is forbidden in linear-time pattern",
                        char::from(next)
                    ));
                }
                i += 2;
                continue;
            }
            return Err("dangling escape in regex pattern".to_string());
        }
        if in_char_class {
            if b == b']' {
                in_char_class = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'[' => in_char_class = true,
            b'(' => {
                if i + 2 < bytes.len() && bytes[i + 1] == b'?' {
                    let third = bytes[i + 2];
                    if third == b'=' || third == b'!' {
                        return Err("lookahead is forbidden in linear-time pattern".to_string());
                    }
                    if third == b'<'
                        && i + 3 < bytes.len()
                        && (bytes[i + 3] == b'=' || bytes[i + 3] == b'!')
                    {
                        return Err("lookbehind is forbidden in linear-time pattern".to_string());
                    }
                }
                group_has_quant.push(false);
            }
            b')' => {
                let inner_quant = group_has_quant.pop().unwrap_or(false);
                let followed_by_unbounded =
                    i + 1 < bytes.len() && (bytes[i + 1] == b'+' || bytes[i + 1] == b'*');
                if inner_quant && followed_by_unbounded {
                    return Err("nested quantifier ReDoS hazard detected".to_string());
                }
                if inner_quant || followed_by_unbounded {
                    if let Some(parent) = group_has_quant.last_mut() {
                        *parent = true;
                    }
                }
            }
            b'+' | b'*' => {
                if let Some(cur) = group_has_quant.last_mut() {
                    *cur = true;
                }
            }
            _ => {}
        }
        i += 1;
    }
    Ok(())
}

fn is_valid_rule_id(id: &str) -> bool {
    let mut chars = id.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() {
        return false;
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn check_allowed_keys(
    obj: &serde_json::Map<String, Value>,
    allowed: &[&str],
    context: &str,
) -> Result<(), String> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("{context}: unexpected property '{k}'"));
        }
    }
    Ok(())
}

/// Strictly validate a static rule pack JSON document against `scan-rule-table.schema.json`.
pub fn validate_static_pack_json(raw_json: &str, expected_pack: StaticPack) -> Result<(), String> {
    let val: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("invalid JSON table: {e}"))?;
    let Some(root) = val.as_object() else {
        return Err("rule table root must be a JSON object".to_string());
    };
    check_allowed_keys(
        root,
        &[
            "schema_id",
            "table_version",
            "format",
            "id",
            "one_source",
            "consumers",
            "rules",
        ],
        "root",
    )?;

    let parsed: RawStaticTable =
        serde_json::from_value(val.clone()).map_err(|e| format!("schema decode failed: {e}"))?;

    if parsed.schema_id.trim().is_empty() {
        return Err("schema_id must be non-empty".to_string());
    }
    if parsed.table_version != 2 {
        return Err(format!(
            "expected table_version 2, got {}",
            parsed.table_version
        ));
    }
    if parsed.format != "json" {
        return Err(format!("expected format 'json', got '{}'", parsed.format));
    }
    if parsed.id != "scan-rule-table" {
        return Err(format!(
            "expected id 'scan-rule-table', got '{}'",
            parsed.id
        ));
    }
    if parsed.one_source.trim().is_empty() {
        return Err("one_source must be non-empty".to_string());
    }
    if parsed.consumers.is_empty() {
        return Err("consumers must be non-empty".to_string());
    }
    if let Some(consumers_arr) = root.get("consumers").and_then(Value::as_array) {
        for (idx, c) in consumers_arr.iter().enumerate() {
            let Some(cobj) = c.as_object() else {
                return Err(format!("consumers[{idx}] must be an object"));
            };
            check_allowed_keys(cobj, &["path", "role"], &format!("consumers[{idx}]"))?;
        }
    }
    for c in &parsed.consumers {
        if c.path.trim().is_empty() || c.role.trim().is_empty() {
            return Err("consumer path and role must be non-empty".to_string());
        }
    }
    if parsed.rules.is_empty() {
        return Err("rules array must be non-empty".to_string());
    }

    if let Some(rules_arr) = root.get("rules").and_then(Value::as_array) {
        for (idx, rval) in rules_arr.iter().enumerate() {
            let Some(robj) = rval.as_object() else {
                return Err(format!("rules[{idx}] must be an object"));
            };
            check_allowed_keys(
                robj,
                &[
                    "id",
                    "class",
                    "category",
                    "default_severity",
                    "redact",
                    "sensitivity_weight",
                    "ts",
                    "admit",
                ],
                &format!("rules[{idx}]"),
            )?;
            if let Some(ts_obj) = robj.get("ts").and_then(Value::as_object) {
                check_allowed_keys(ts_obj, &["pattern", "flags"], &format!("rules[{idx}].ts"))?;
            }
        }
    }

    let mut seen_ids = BTreeSet::new();
    for rule in &parsed.rules {
        if !is_valid_rule_id(&rule.id) {
            return Err(format!("invalid rule id '{}'", rule.id));
        }
        if !seen_ids.insert(rule.id.clone()) {
            return Err(format!("duplicate rule id '{}'", rule.id));
        }
        if rule.class != expected_pack.as_str() {
            return Err(format!(
                "rule '{}' has class '{}', expected '{}'",
                rule.id,
                rule.class,
                expected_pack.as_str()
            ));
        }
        if rule.category.len() < 3 {
            return Err(format!("rule '{}' category too short", rule.id));
        }
        if !(1..=100).contains(&rule.sensitivity_weight) {
            return Err(format!(
                "rule '{}' sensitivity_weight {} out of range 1..=100",
                rule.id, rule.sensitivity_weight
            ));
        }
        if !rule
            .ts
            .flags
            .chars()
            .all(|c| matches!(c, 'g' | 'i' | 'm' | 's' | 'u'))
        {
            return Err(format!(
                "rule '{}' has invalid ts.flags '{}'",
                rule.id, rule.ts.flags
            ));
        }
        assert_linear_safe_pattern(&rule.ts.pattern)
            .map_err(|e| format!("rule '{}' ts.pattern: {e}", rule.id))?;

        let kind = rule
            .admit
            .get("kind")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("rule '{}' missing admit.kind", rule.id))?;
        if kind != "regex" {
            return Err(format!(
                "rule '{}' static pack requires admit.kind=regex",
                rule.id
            ));
        }
        let pat = rule
            .admit
            .get("pattern")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("rule '{}' missing admit.pattern", rule.id))?;
        assert_linear_safe_pattern(pat)
            .map_err(|e| format!("rule '{}' admit.pattern: {e}", rule.id))?;
        let ci = rule
            .admit
            .get("ci")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        RegexBuilder::new(pat)
            .case_insensitive(ci)
            .size_limit(2 * 1024 * 1024)
            .dfa_size_limit(2 * 1024 * 1024)
            .build()
            .map_err(|e| format!("rule '{}' failed Rust linear regex compile: {e}", rule.id))?;
    }
    Ok(())
}

fn compile_pack(pack: StaticPack) -> Result<CompiledStaticPack, String> {
    let raw_json = pack.raw_json();
    validate_static_pack_json(raw_json, pack)?;
    let parsed: RawStaticTable =
        serde_json::from_str(raw_json).map_err(|e| format!("parse {}: {e}", pack.as_str()))?;

    let mut rules = Vec::with_capacity(parsed.rules.len());
    let mut set_patterns = Vec::with_capacity(parsed.rules.len());

    for raw in parsed.rules {
        let pat = raw
            .admit
            .get("pattern")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("rule '{}' missing pattern", raw.id))?;
        let ci = raw
            .admit
            .get("ci")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let regex = RegexBuilder::new(pat)
            .case_insensitive(ci)
            .size_limit(2 * 1024 * 1024)
            .dfa_size_limit(2 * 1024 * 1024)
            .build()
            .map_err(|e| format!("rule '{}' compile error: {e}", raw.id))?;
        let wrapped = if ci {
            format!("(?i:{pat})")
        } else {
            pat.to_string()
        };
        set_patterns.push(wrapped);
        rules.push(CompiledStaticRule {
            id: raw.id,
            pack,
            class: raw.class,
            category: raw.category,
            default_severity: raw.default_severity,
            redact: raw.redact,
            sensitivity_weight: raw.sensitivity_weight,
            pattern: pat.to_string(),
            case_insensitive: ci,
            regex,
        });
    }

    let regex_set = ByteRegexSetBuilder::new(&set_patterns)
        .unicode(false)
        .size_limit(4 * 1024 * 1024)
        .dfa_size_limit(4 * 1024 * 1024)
        .build()
        .ok();

    Ok(CompiledStaticPack {
        pack,
        schema_id: parsed.schema_id,
        rules,
        regex_set,
    })
}

pub fn static_registry() -> &'static StaticRuleRegistry {
    static REGISTRY: OnceLock<StaticRuleRegistry> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        let mut packs = BTreeMap::new();
        let mut load_errors = Vec::new();
        let mut global_ids = BTreeSet::new();

        for pack in StaticPack::ALL {
            match compile_pack(pack) {
                Ok(compiled) => {
                    for r in &compiled.rules {
                        if !global_ids.insert(r.id.clone()) {
                            load_errors.push(format!("duplicate static rule id '{}'", r.id));
                        }
                    }
                    packs.insert(pack, compiled);
                }
                Err(err) => {
                    load_errors.push(format!("{}: {err}", pack.as_str()));
                }
            }
        }
        StaticRuleRegistry { packs, load_errors }
    })
}

pub fn static_packs_loaded() -> bool {
    let reg = static_registry();
    reg.load_errors.is_empty() && reg.packs.len() == StaticPack::ALL.len()
}

pub fn static_rule_count() -> usize {
    static_registry()
        .packs
        .values()
        .map(|p| p.rules.len())
        .sum()
}

pub fn static_rule_by_id(id: &str) -> Option<&'static CompiledStaticRule> {
    for pack in static_registry().packs.values() {
        for r in &pack.rules {
            if r.id == id {
                return Some(r);
            }
        }
    }
    None
}
