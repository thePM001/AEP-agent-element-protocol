//! Collect-all linear-time scanner pipeline with bounded input size and tact latency budgets.

use crate::normalizer::normalize_for_scanning;
use crate::redact::{redact_match, RedactionPolicy};
use crate::rules::{
    compiled_table, make_finding, rule_table_loaded, scan_supply_chain_json, Finding, Severity,
};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::time::Instant;

pub const DEFAULT_MAX_INPUT_BYTES: usize = 256 * 1024;
pub const DEFAULT_MAX_FINDINGS: usize = 128;
pub const DEFAULT_MAX_SCAN_US: u64 = 1_000_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanPolicy {
    pub enabled_classes: BTreeSet<String>,
    #[serde(default)]
    pub custom_needles: Vec<String>,
    pub max_input_bytes: usize,
    pub max_findings: usize,
    pub max_scan_us: u64,
}

impl ScanPolicy {
    /// Core security classes enforced by default on the kernel envelope `scanner.bundle` wall.
    pub fn default_envelope() -> Self {
        let classes = [
            "secrets",
            "pii",
            "injection",
            "prompt-injection",
            "jailbreak",
            "supply-chain",
            "malware",
            "urls",
            "cbrn",
        ]
        .into_iter()
        .map(ToString::to_string)
        .collect();
        Self {
            enabled_classes: classes,
            custom_needles: Vec::new(),
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_findings: DEFAULT_MAX_FINDINGS,
            max_scan_us: DEFAULT_MAX_SCAN_US,
        }
    }

    /// Perimeter security classes enforced on UCB external ingress/egress.
    pub fn ucb_perimeter() -> Self {
        Self::default_envelope()
    }

    /// Enable every rule class in `scan-rule-table.json`.
    pub fn all_classes() -> Self {
        let classes = crate::rules::classes()
            .into_iter()
            .map(ToString::to_string)
            .collect();
        Self {
            enabled_classes: classes,
            custom_needles: Vec::new(),
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_findings: DEFAULT_MAX_FINDINGS,
            max_scan_us: DEFAULT_MAX_SCAN_US,
        }
    }

    pub fn with_custom_needles(mut self, needles: Vec<String>) -> Self {
        self.custom_needles = needles;
        self
    }

    pub fn with_max_input_bytes(mut self, max_bytes: usize) -> Self {
        self.max_input_bytes = max_bytes;
        self
    }

    pub fn with_max_scan_us(mut self, max_us: u64) -> Self {
        self.max_scan_us = max_us;
        self
    }
}

impl Default for ScanPolicy {
    fn default() -> Self {
        Self::default_envelope()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanResult {
    pub passed: bool,
    pub hard_blocked: bool,
    pub findings: Vec<Finding>,
    pub scan_duration_us: u64,
    pub normalized_passes: u8,
}

impl ScanResult {
    pub fn hard_findings(&self) -> Vec<&Finding> {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Hard)
            .collect()
    }

    pub fn summary_categories(&self) -> Vec<String> {
        let mut cats = BTreeSet::new();
        for f in &self.findings {
            if f.severity == Severity::Hard {
                cats.insert(f.category.clone());
            }
        }
        cats.into_iter().collect()
    }
}

pub struct ScannerPipeline {
    policy: ScanPolicy,
    custom_needles: Vec<String>,
    custom_ac: Option<AhoCorasick>,
}

impl ScannerPipeline {
    pub fn new(policy: ScanPolicy) -> Self {
        let custom_needles: Vec<String> = policy
            .custom_needles
            .iter()
            .filter(|n| !n.is_empty())
            .cloned()
            .collect();
        let custom_ac = if custom_needles.is_empty() {
            None
        } else {
            AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .build(&custom_needles)
                .ok()
        };
        Self {
            policy,
            custom_needles,
            custom_ac,
        }
    }

    pub fn default_envelope() -> Self {
        Self::new(ScanPolicy::default_envelope())
    }

    pub fn policy(&self) -> &ScanPolicy {
        &self.policy
    }

    /// Execute collect-all scanning across raw, canonical normalized and decoded Base64 segments.
    /// Oversized input, missing rule tables or exceeded tact latency emit a hard finding (DENY on miss).
    pub fn scan(&self, content: &str) -> ScanResult {
        // Ensure one-time static rule compilation completes before measuring per-scan latency.
        let table = compiled_table();
        let start = Instant::now();
        let mut findings: Vec<Finding> = Vec::new();
        let mut seen: Option<HashSet<(String, String, String)>> = None;

        if !rule_table_loaded() {
            findings.push(Finding {
                rule_id: String::from("scanner_table_missing"),
                scanner: String::from("pipeline"),
                category: String::from("scanner:exception"),
                severity: Severity::Hard,
                matched: String::from("scan-rule-table failed to load (DENY on miss)"),
                position: 0,
            });
            return Self::finish(findings, start, 0);
        }

        if content.len() > self.policy.max_input_bytes {
            findings.push(Finding {
                rule_id: String::from("scanner_input_limit"),
                scanner: String::from("pipeline"),
                category: String::from("scanner:input_limit_exceeded"),
                severity: Severity::Hard,
                matched: format!(
                    "input {} bytes exceeds limit {} bytes",
                    content.len(),
                    self.policy.max_input_bytes
                ),
                position: 0,
            });
            return Self::finish(findings, start, 0);
        }

        let norm = normalize_for_scanning(content);
        let mut variants: Vec<&str> = Vec::with_capacity(2 + norm.decoded_segments.len());
        variants.push(content);
        if norm.canonical != content {
            variants.push(&norm.canonical);
        }
        for seg in &norm.decoded_segments {
            variants.push(seg.as_str());
        }

        let mut push_unique = |f: Finding| {
            if findings.len() >= self.policy.max_findings {
                return;
            }
            let key = (f.rule_id.clone(), f.category.clone(), f.matched.clone());
            if seen.get_or_insert_with(HashSet::new).insert(key) {
                findings.push(f);
            }
        };

        if let Some(regex_set) = &table.regex_set {
            for variant in &variants {
                for pat_idx in regex_set.matches(variant.as_bytes()).iter() {
                    if let Some(&rule_idx) = table.regex_rule_indices.get(pat_idx) {
                        if let Some(rule) = table.rules.get(rule_idx) {
                            if self.policy.enabled_classes.contains(&rule.class) {
                                for (pos, raw_hit) in rule.find_matches(variant, 8) {
                                    push_unique(make_finding(rule, &raw_hit, pos));
                                }
                            }
                        }
                    }
                }
            }
            for &rule_idx in &table.non_regex_rule_indices {
                if let Some(rule) = table.rules.get(rule_idx) {
                    if !self.policy.enabled_classes.contains(&rule.class) {
                        continue;
                    }
                    for variant in &variants {
                        for (pos, raw_hit) in rule.find_matches(variant, 8) {
                            push_unique(make_finding(rule, &raw_hit, pos));
                        }
                    }
                }
            }
        } else {
            for rule in &table.rules {
                if !self.policy.enabled_classes.contains(&rule.class) {
                    continue;
                }
                for variant in &variants {
                    for (pos, raw_hit) in rule.find_matches(variant, 8) {
                        push_unique(make_finding(rule, &raw_hit, pos));
                    }
                }
            }
        }

        if self.policy.enabled_classes.contains("supply-chain") {
            for variant in &variants {
                for f in scan_supply_chain_json(variant) {
                    push_unique(f);
                }
            }
        }

        if let Some(ref ac) = self.custom_ac {
            for variant in &variants {
                for m in ac.find_iter(variant) {
                    let idx = m.pattern().as_usize();
                    let needle = self
                        .custom_needles
                        .get(idx)
                        .map_or("custom", String::as_str);
                    push_unique(Finding {
                        rule_id: format!("custom_needle_{idx}"),
                        scanner: String::from("custom"),
                        category: String::from("scanner:custom_needle"),
                        severity: Severity::Hard,
                        matched: redact_match(
                            needle,
                            RedactionPolicy::None,
                            "scanner:custom_needle",
                        ),
                        position: m.start(),
                    });
                }
            }
        }

        let elapsed_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
        if self.policy.max_scan_us > 0 && elapsed_us > self.policy.max_scan_us {
            push_unique(Finding {
                rule_id: String::from("scanner_budget_exceeded"),
                scanner: String::from("pipeline"),
                category: String::from("scanner:budget_exceeded"),
                severity: Severity::Hard,
                matched: format!(
                    "scan took {} us (budget {} us)",
                    elapsed_us, self.policy.max_scan_us
                ),
                position: 0,
            });
        }

        Self::finish(findings, start, norm.passes)
    }

    fn finish(findings: Vec<Finding>, start: Instant, normalized_passes: u8) -> ScanResult {
        let elapsed_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
        let hard_blocked = findings.iter().any(|f| f.severity == Severity::Hard);
        let passed = findings.is_empty();
        ScanResult {
            passed,
            hard_blocked,
            findings,
            scan_duration_us: elapsed_us,
            normalized_passes,
        }
    }
}
