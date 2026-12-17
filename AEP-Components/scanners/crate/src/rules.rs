//! Single-source rule compiler and linear-time matcher for `scan-rule-table.json`.
//! Compiles literal rules into Aho-Corasick automata and regex rules into linear-time
//! Rust NFA/DFA regexes (immune to catastrophic ReDoS).

use crate::normalizer::normalize_for_scanning;
use crate::redact::{redact_match, RedactionPolicy};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use regex::bytes::{RegexSet as ByteRegexSet, RegexSetBuilder as ByteRegexSetBuilder};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::sync::OnceLock;

pub const RULE_TABLE_PATH: &str = "AEP-Components/scanners/rules/scan-rule-table.json";
pub const RULE_TABLE_JSON: &str = include_str!("../../rules/scan-rule-table.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Hard,
    Soft,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub scanner: String,
    pub category: String,
    pub severity: Severity,
    #[serde(rename = "match")]
    pub matched: String,
    pub position: usize,
}

#[derive(Debug, Deserialize)]
struct RawRuleTable {
    table_version: u32,
    rules: Vec<RawRule>,
}

#[derive(Debug, Deserialize)]
struct RawRule {
    id: String,
    class: String,
    category: String,
    default_severity: Severity,
    redact: RedactionPolicy,
    sensitivity_weight: u32,
    admit: Value,
}

/// Lazily compiled ASCII linear-time regex. Compiled only when `RegexSet`
/// reports a hit on this rule, keeping cold-start latency minimal.
struct LazyRegex {
    pattern: String,
    ci: bool,
    compiled: OnceLock<Option<Regex>>,
}

impl LazyRegex {
    fn new(pattern: impl Into<String>, ci: bool) -> Self {
        Self {
            pattern: pattern.into(),
            ci,
            compiled: OnceLock::new(),
        }
    }

    fn get(&self) -> Option<&Regex> {
        self.compiled
            .get_or_init(|| compile_regex(&self.pattern, self.ci))
            .as_ref()
    }
}

enum CompiledMatcher {
    Email(LazyRegex),
    Phone(LazyRegex),
    Luhn(LazyRegex),
    Ssn(LazyRegex),
    Ipv4(LazyRegex),
    Chars {
        chars: Vec<char>,
        all_non_ascii: bool,
    },
    Literal {
        ac: AhoCorasick,
    },
    AllAny {
        all: Vec<String>,
        any: Vec<String>,
        ci: bool,
    },
    PrefixLen {
        prefix: String,
        min_text_len: usize,
        ci: bool,
    },
    Regex(LazyRegex),
    Invalid,
}

pub struct CompiledRule {
    pub id: String,
    pub class: String,
    pub category: String,
    pub default_severity: Severity,
    pub redact: RedactionPolicy,
    pub sensitivity_weight: u32,
    matcher: CompiledMatcher,
}

pub struct CompiledRuleTable {
    pub table_version: u32,
    pub rules: Vec<CompiledRule>,
    /// Multi-pattern linear-time ASCII byte prefilter for all regex-based rules.
    pub regex_set: Option<ByteRegexSet>,
    /// Maps RegexSet pattern index -> index in `rules`.
    pub regex_rule_indices: Vec<usize>,
    /// Indices in `rules` that use non-regex matchers (Aho-Corasick, Chars, AllAny, PrefixLen).
    pub non_regex_rule_indices: Vec<usize>,
}

fn compile_regex(pattern: &str, ci: bool) -> Option<Regex> {
    // Prefer ASCII byte mode to match the ByteRegexSet prefilter; fall back to
    // UTF-8 Unicode mode when a pattern uses a negated class that can match invalid UTF-8.
    RegexBuilder::new(pattern)
        .unicode(false)
        .case_insensitive(ci)
        .size_limit(2 * 1024 * 1024)
        .dfa_size_limit(2 * 1024 * 1024)
        .build()
        .or_else(|_| {
            RegexBuilder::new(pattern)
                .case_insensitive(ci)
                .size_limit(2 * 1024 * 1024)
                .dfa_size_limit(2 * 1024 * 1024)
                .build()
        })
        .ok()
}

fn compile_ac(patterns: &[String], ci: bool) -> Option<AhoCorasick> {
    if patterns.is_empty() {
        return None;
    }
    AhoCorasickBuilder::new()
        .ascii_case_insensitive(ci)
        .build(patterns)
        .ok()
}

fn compile_matcher(spec: &Value) -> CompiledMatcher {
    let kind = spec.get("kind").and_then(Value::as_str).unwrap_or("");
    let ci = spec.get("ci").and_then(Value::as_bool).unwrap_or(false);
    match kind {
        "email" => CompiledMatcher::Email(LazyRegex::new(
            r"\b[a-zA-Z0-9_][a-zA-Z0-9._%+-]{0,63}@[a-zA-Z0-9-]{1,63}(?:\.[a-zA-Z0-9-]{1,63}){0,6}\.[a-zA-Z]{2,24}\b",
            false,
        )),
        "phone" => CompiledMatcher::Phone(LazyRegex::new(
            r"(?:\+?1[-.\s])?(?:\([2-9]\d{2}\)|\b[2-9]\d{2})[-.\s]?\d{3}[-.\s]?\d{4}\b",
            false,
        )),
        "luhn" => CompiledMatcher::Luhn(LazyRegex::new(r"\b(?:\d{4}[-\s]?){3}\d{1,4}\b", false)),
        "ssn" => CompiledMatcher::Ssn(LazyRegex::new(r"\b\d{3}-\d{2}-\d{4}\b", false)),
        "ipv4" => CompiledMatcher::Ipv4(LazyRegex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", false)),
        "chars" => {
            let chars = spec
                .get("codepoints")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_u64)
                        .filter_map(|cp| u32::try_from(cp).ok())
                        .filter_map(char::from_u32)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let all_non_ascii = chars.iter().all(|c| !c.is_ascii());
            CompiledMatcher::Chars {
                chars,
                all_non_ascii,
            }
        }
        "literal" => {
            let needle = spec.get("text").and_then(Value::as_str).unwrap_or("");
            if needle.is_empty() {
                return CompiledMatcher::Invalid;
            }
            compile_ac(&[needle.to_string()], ci).map_or(CompiledMatcher::Invalid, |ac| {
                CompiledMatcher::Literal { ac }
            })
        }
        "any_literal" => {
            let texts: Vec<String> = spec
                .get("texts")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            compile_ac(&texts, ci).map_or(CompiledMatcher::Invalid, |ac| CompiledMatcher::Literal {
                ac,
            })
        }
        "all_any" => {
            let all: Vec<String> = spec
                .get("all")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|s| {
                            if ci {
                                s.to_ascii_lowercase()
                            } else {
                                s.to_string()
                            }
                        })
                        .collect()
                })
                .unwrap_or_default();
            let any: Vec<String> = spec
                .get("any")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|s| {
                            if ci {
                                s.to_ascii_lowercase()
                            } else {
                                s.to_string()
                            }
                        })
                        .collect()
                })
                .unwrap_or_default();
            CompiledMatcher::AllAny { all, any, ci }
        }
        "prefix_len" => {
            let prefix = spec.get("prefix").and_then(Value::as_str).unwrap_or("");
            let min_text_len = spec
                .get("min_text_len")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(1);
            if prefix.is_empty() {
                return CompiledMatcher::Invalid;
            }
            CompiledMatcher::PrefixLen {
                prefix: if ci {
                    prefix.to_ascii_lowercase()
                } else {
                    prefix.to_string()
                },
                min_text_len,
                ci,
            }
        }
        "regex" => {
            let pat = spec.get("pattern").and_then(Value::as_str).unwrap_or("");
            if pat.is_empty() {
                return CompiledMatcher::Invalid;
            }
            CompiledMatcher::Regex(LazyRegex::new(pat, ci))
        }
        _ => CompiledMatcher::Invalid,
    }
}

fn regex_source_for_matcher(matcher: &CompiledMatcher) -> Option<(&str, bool)> {
    match matcher {
        CompiledMatcher::Email(lr)
        | CompiledMatcher::Phone(lr)
        | CompiledMatcher::Luhn(lr)
        | CompiledMatcher::Ssn(lr)
        | CompiledMatcher::Ipv4(lr)
        | CompiledMatcher::Regex(lr) => Some((lr.pattern.as_str(), lr.ci)),
        _ => None,
    }
}

pub fn compiled_table() -> &'static CompiledRuleTable {
    static TABLE: OnceLock<CompiledRuleTable> = OnceLock::new();
    TABLE.get_or_init(
        || match serde_json::from_str::<RawRuleTable>(RULE_TABLE_JSON) {
            Ok(raw) => {
                let rules: Vec<CompiledRule> = raw
                    .rules
                    .into_iter()
                    .map(|r| CompiledRule {
                        id: r.id,
                        class: r.class,
                        category: r.category,
                        default_severity: r.default_severity,
                        redact: r.redact,
                        sensitivity_weight: r.sensitivity_weight,
                        matcher: compile_matcher(&r.admit),
                    })
                    .collect();
                let mut regex_patterns = Vec::new();
                let mut regex_rule_indices = Vec::new();
                let mut non_regex_rule_indices = Vec::new();
                for (idx, r) in rules.iter().enumerate() {
                    if let Some((pat, is_ci)) = regex_source_for_matcher(&r.matcher) {
                        let wrapped = if is_ci {
                            format!("(?i:{pat})")
                        } else {
                            pat.to_string()
                        };
                        regex_patterns.push(wrapped);
                        regex_rule_indices.push(idx);
                    } else {
                        non_regex_rule_indices.push(idx);
                    }
                }
                // Keep the multi-pattern prefilter in compact ASCII byte mode so cold
                // starts inside aep-ucb-validate and WASM stay within fuel/latency bounds.
                let regex_set = ByteRegexSetBuilder::new(&regex_patterns)
                    .unicode(false)
                    .size_limit(4 * 1024 * 1024)
                    .dfa_size_limit(4 * 1024 * 1024)
                    .build()
                    .ok();
                CompiledRuleTable {
                    table_version: raw.table_version,
                    rules,
                    regex_set,
                    regex_rule_indices,
                    non_regex_rule_indices,
                }
            }
            Err(_) => CompiledRuleTable {
                table_version: 0,
                rules: Vec::new(),
                regex_set: None,
                regex_rule_indices: Vec::new(),
                non_regex_rule_indices: Vec::new(),
            },
        },
    )
}

pub fn rule_table_loaded() -> bool {
    !compiled_table().rules.is_empty()
}

pub fn admit_rule_count() -> usize {
    compiled_table()
        .rules
        .iter()
        .filter(|r| !matches!(r.matcher, CompiledMatcher::Invalid))
        .count()
}

pub fn classes() -> BTreeSet<&'static str> {
    compiled_table()
        .rules
        .iter()
        .map(|r| r.class.as_str())
        .collect()
}

pub fn sensitivity_weight_for_class(class_name: &str) -> u32 {
    compiled_table()
        .rules
        .iter()
        .filter(|r| r.class == class_name)
        .map(|r| r.sensitivity_weight)
        .max()
        .unwrap_or(0)
}

pub fn luhn_valid(candidate: &str) -> bool {
    let digits: Vec<u32> = candidate.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    // ISO/IEC 7812 payment-card IIN/BIN prefix guard prevents 13-digit Unix millisecond
    // timestamps (17...) from matching as credit card PANs.
    let first = digits[0];
    let first4 = digits[0] * 1000 + digits[1] * 100 + digits[2] * 10 + digits[3];
    let valid_iin =
        matches!(first, 3..=6) || (digits.len() == 16 && (2221..=2720).contains(&first4));
    if !valid_iin {
        return false;
    }
    let mut sum = 0u32;
    let mut alt = false;
    for &d in digits.iter().rev() {
        let mut n = d;
        if alt {
            n *= 2;
            if n > 9 {
                n -= 9;
            }
        }
        sum += n;
        alt = !alt;
    }
    sum.is_multiple_of(10)
}

fn ssn_valid(candidate: &str) -> bool {
    let parts: Vec<&str> = candidate.split('-').collect();
    if parts.len() != 3 {
        return false;
    }
    let Ok(area) = parts[0].parse::<u16>() else {
        return false;
    };
    let Ok(group) = parts[1].parse::<u16>() else {
        return false;
    };
    let Ok(serial) = parts[2].parse::<u16>() else {
        return false;
    };
    !(area == 0 || area == 666 || area >= 900 || group == 0 || serial == 0)
}

fn ipv4_valid(candidate: &str) -> bool {
    let mut count = 0u8;
    for part in candidate.split('.') {
        if part.is_empty() || part.len() > 3 {
            return false;
        }
        if part.parse::<u8>().is_err() {
            return false;
        }
        count += 1;
    }
    count == 4
}

impl CompiledRule {
    pub fn find_matches(&self, text: &str, max_hits: usize) -> Vec<(usize, String)> {
        let mut hits = Vec::new();
        match &self.matcher {
            CompiledMatcher::Email(lr)
            | CompiledMatcher::Phone(lr)
            | CompiledMatcher::Regex(lr) => {
                if let Some(re) = lr.get() {
                    for m in re.find_iter(text).take(max_hits) {
                        hits.push((m.start(), m.as_str().to_string()));
                    }
                }
            }
            CompiledMatcher::Luhn(lr) => {
                if let Some(re) = lr.get() {
                    for m in re.find_iter(text) {
                        if luhn_valid(m.as_str()) {
                            hits.push((m.start(), m.as_str().to_string()));
                            if hits.len() >= max_hits {
                                break;
                            }
                        }
                    }
                }
            }
            CompiledMatcher::Ssn(lr) => {
                if let Some(re) = lr.get() {
                    for m in re.find_iter(text) {
                        if ssn_valid(m.as_str()) {
                            hits.push((m.start(), m.as_str().to_string()));
                            if hits.len() >= max_hits {
                                break;
                            }
                        }
                    }
                }
            }
            CompiledMatcher::Ipv4(lr) => {
                if let Some(re) = lr.get() {
                    for m in re.find_iter(text) {
                        if ipv4_valid(m.as_str()) {
                            hits.push((m.start(), m.as_str().to_string()));
                            if hits.len() >= max_hits {
                                break;
                            }
                        }
                    }
                }
            }
            CompiledMatcher::Chars {
                chars,
                all_non_ascii,
            } => {
                if *all_non_ascii && text.is_ascii() {
                    return hits;
                }
                for (pos, ch) in text.char_indices() {
                    if chars.contains(&ch) {
                        hits.push((pos, format!("U+{:04X}", ch as u32)));
                        if hits.len() >= max_hits {
                            break;
                        }
                    }
                }
            }
            CompiledMatcher::Literal { ac } => {
                for m in ac.find_iter(text).take(max_hits) {
                    hits.push((m.start(), text[m.start()..m.end()].to_string()));
                }
            }
            CompiledMatcher::AllAny { all, any, ci } => {
                let hay: Cow<'_, str> = if *ci {
                    Cow::Owned(text.to_ascii_lowercase())
                } else {
                    Cow::Borrowed(text)
                };
                if all.iter().all(|needle| hay.contains(needle.as_str()))
                    && (any.is_empty() || any.iter().any(|needle| hay.contains(needle.as_str())))
                {
                    let pos = all
                        .first()
                        .and_then(|needle| hay.find(needle.as_str()))
                        .unwrap_or(0);
                    hits.push((pos, all.join("+")));
                }
            }
            CompiledMatcher::PrefixLen {
                prefix,
                min_text_len,
                ci,
            } => {
                let hay: Cow<'_, str> = if *ci {
                    Cow::Owned(text.to_ascii_lowercase())
                } else {
                    Cow::Borrowed(text)
                };
                let mut search_from = 0usize;
                while let Some(rel) = hay[search_from..].find(prefix.as_str()) {
                    let start = search_from + rel;
                    let prev_is_word = hay[..start]
                        .chars()
                        .next_back()
                        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
                    if !prev_is_word {
                        let token: String = text[start..]
                            .chars()
                            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                            .collect();
                        if token.chars().count() >= *min_text_len {
                            hits.push((start, token));
                            if hits.len() >= max_hits {
                                break;
                            }
                        }
                    }
                    search_from = start + prefix.len();
                }
            }
            CompiledMatcher::Invalid => {}
        }
        hits
    }

    pub fn matches(&self, text: &str) -> bool {
        !self.find_matches(text, 1).is_empty()
    }
}

fn variant_matches_candidate_rules(
    table: &CompiledRuleTable,
    text: &str,
    mut pred: impl FnMut(&CompiledRule) -> bool,
) -> bool {
    let norm = normalize_for_scanning(text);
    let mut variants: Vec<&str> = Vec::with_capacity(2 + norm.decoded_segments.len());
    variants.push(text);
    if norm.canonical != text {
        variants.push(&norm.canonical);
    }
    for seg in &norm.decoded_segments {
        variants.push(seg.as_str());
    }
    for &idx in &table.non_regex_rule_indices {
        if let Some(r) = table.rules.get(idx) {
            if pred(r) && variants.iter().any(|v| r.matches(v)) {
                return true;
            }
        }
    }
    if let Some(ref rset) = table.regex_set {
        let mut checked: BTreeSet<usize> = BTreeSet::new();
        for v in &variants {
            for pat_idx in rset.matches(v.as_bytes()).iter() {
                if let Some(&rule_idx) = table.regex_rule_indices.get(pat_idx) {
                    if checked.insert(rule_idx) {
                        if let Some(r) = table.rules.get(rule_idx) {
                            if pred(r) && variants.iter().any(|vv| r.matches(vv)) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        return false;
    }
    for r in &table.rules {
        if pred(r) && variants.iter().any(|v| r.matches(v)) {
            return true;
        }
    }
    false
}

/// True when one rule id matches raw or normalized text.
pub fn rule(id: &str, text: &str) -> bool {
    variant_matches_candidate_rules(compiled_table(), text, |r| r.id == id)
}

/// True when any rule of one class matches raw or normalized text.
pub fn class(name: &str, text: &str) -> bool {
    variant_matches_candidate_rules(compiled_table(), text, |r| r.class == name)
}

const LIFECYCLE_HOOKS: &[&str] = &[
    "preinstall",
    "install",
    "postinstall",
    "prepare",
    "prepublish",
    "prepublishOnly",
    "postuninstall",
];

fn suspicious_lifecycle_re() -> &'static Option<Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        compile_regex(
            r"\b(?:curl|wget|nc|netcat|bash\s+-c|sh\s+-c|node\s+-e|python[23]?\s+-c|powershell|eval|exec)\b",
            true,
        )
    })
}

/// Inspect JSON package/lockfile content for risky npm lifecycle hooks and non-standard registries.
pub fn scan_supply_chain_json(text: &str) -> Vec<Finding> {
    let trimmed = text.trim();
    if !trimmed.starts_with('{')
        || (!trimmed.contains("\"scripts\"") && !trimmed.contains("\"resolved\""))
    {
        return Vec::new();
    }
    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    collect_supply_chain_value(&val, &mut findings, 0);
    findings
}

fn collect_supply_chain_value(val: &Value, findings: &mut Vec<Finding>, depth: usize) {
    if depth > 16 || findings.len() >= 32 {
        return;
    }
    match val {
        Value::Object(map) => {
            if let Some(Value::Object(scripts)) = map.get("scripts") {
                for hook in LIFECYCLE_HOOKS {
                    if let Some(Value::String(cmd)) = scripts.get(*hook) {
                        if let Some(re) = suspicious_lifecycle_re() {
                            if re.is_match(cmd) {
                                findings.push(Finding {
                                    rule_id: format!("sc_lifecycle_{hook}"),
                                    scanner: String::from("supply-chain"),
                                    category: format!("supplychain:script:{hook}"),
                                    severity: Severity::Hard,
                                    matched: redact_match(
                                        &format!("{hook}: {cmd}"),
                                        RedactionPolicy::None,
                                        "supplychain:script",
                                    ),
                                    position: 0,
                                });
                            }
                        }
                    }
                }
            }
            if let Some(Value::String(resolved)) = map.get("resolved") {
                let lower = resolved.to_ascii_lowercase();
                let allowed_registry = lower.starts_with("https://registry.npmjs.org/")
                    || lower.starts_with("https://registry.yarnpkg.com/");
                let looks_remote_or_git = lower.starts_with("http://")
                    || lower.starts_with("https://")
                    || lower.starts_with("git+")
                    || lower.starts_with("git://")
                    || lower.starts_with("ssh://")
                    || lower.starts_with("file:");
                if looks_remote_or_git && !allowed_registry {
                    findings.push(Finding {
                        rule_id: String::from("sc_non_standard_registry"),
                        scanner: String::from("supply-chain"),
                        category: String::from("supplychain:registry:non_standard"),
                        severity: Severity::Hard,
                        matched: redact_match(
                            resolved,
                            RedactionPolicy::None,
                            "supplychain:registry",
                        ),
                        position: 0,
                    });
                }
            }
            for child in map.values() {
                collect_supply_chain_value(child, findings, depth + 1);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_supply_chain_value(item, findings, depth + 1);
            }
        }
        _ => {}
    }
}

pub fn make_finding(rule: &CompiledRule, raw_match: &str, position: usize) -> Finding {
    Finding {
        rule_id: rule.id.clone(),
        scanner: rule.class.clone(),
        category: rule.category.clone(),
        severity: rule.default_severity,
        matched: redact_match(raw_match, rule.redact, &rule.category),
        position,
    }
}

#[cfg(test)]
mod aep_perf_001_tests {
    use super::*;

    #[test]
    fn aep_perf_001_class_and_rule_match_unicode_prefilter() {
        let table = compiled_table();
        assert!(table.regex_set.is_some(), "unicode regex_set must compile");
        assert!(class("secrets", "AWS_SECRET_ACCESS_KEY=wxyz"));
        assert!(class("secrets", "café AWS_SECRET_ACCESS_KEY=wxyz"));
        assert!(!class(
            "secrets",
            "ordinary benign prose without credentials"
        ));
        assert!(!rule("nonexistent_rule_id", "AWS_SECRET_ACCESS_KEY=wxyz"));
    }
}
