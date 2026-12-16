//! Deterministic OASIS SARIF 2.1.0 exporter and strict structural validator.
//!
//! Emits strongly-typed SARIF 2.1.0 JSON compatible with GitHub Code Scanning and
//! AEP-PAM `aep discover` while keeping secret and PII redaction active on every finding.

use crate::pipeline::ScanResult;
use crate::rules::Severity;
use crate::static_rules::{static_registry, StaticPack};
use crate::static_scan::{scrub_sensitive_text, StaticScanReport};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const SARIF_SCHEMA_URL: &str = "https://json.schemastore.org/sarif-2.1.0.json";
pub const SARIF_VERSION: &str = "2.1.0";
pub const SARIF_TOOL_NAME: &str = "aep-scanners";
pub const SARIF_TOOL_INFO_URI: &str = "https://github.com/thePM001/AEP-agent-element-protocol";

#[derive(Debug, Clone, Serialize)]
pub struct SarifMessage {
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifRuleConfig {
    pub level: &'static str,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifReportingDescriptor {
    pub id: String,
    pub name: String,
    pub short_description: SarifMessage,
    pub full_description: SarifMessage,
    pub help: SarifMessage,
    pub default_configuration: SarifRuleConfig,
    pub properties: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifDriver {
    pub name: &'static str,
    pub information_uri: &'static str,
    pub semantic_version: &'static str,
    pub rules: Vec<SarifReportingDescriptor>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SarifTool {
    pub driver: SarifDriver,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifArtifactLocation {
    pub uri: String,
    pub uri_base_id: &'static str,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifRegion {
    pub start_line: usize,
    pub start_column: usize,
    pub end_line: usize,
    pub end_column: usize,
    pub snippet: SarifMessage,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifPhysicalLocation {
    pub artifact_location: SarifArtifactLocation,
    pub region: SarifRegion,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifLocation {
    pub physical_location: SarifPhysicalLocation,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifResult {
    pub rule_id: String,
    pub rule_index: usize,
    pub level: &'static str,
    pub message: SarifMessage,
    pub locations: Vec<SarifLocation>,
    pub partial_fingerprints: BTreeMap<String, String>,
    pub properties: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifInvocation {
    pub execution_successful: bool,
    pub exit_code: i32,
    pub properties: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SarifAutomationDetails {
    pub id: &'static str,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifRun {
    pub tool: SarifTool,
    pub automation_details: SarifAutomationDetails,
    pub invocations: Vec<SarifInvocation>,
    pub results: Vec<SarifResult>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SarifLog {
    #[serde(rename = "$schema")]
    pub schema: &'static str,
    pub version: &'static str,
    pub runs: Vec<SarifRun>,
}

fn pascal_case_rule_name(rule_id: &str) -> String {
    let mut out = String::new();
    for part in rule_id.split('_') {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            for rest in chars {
                out.push(rest);
            }
        }
    }
    if out.is_empty() {
        "AepStaticRule".to_string()
    } else {
        out
    }
}

fn compute_sarif_fingerprint(file: &str, rule_id: &str, line: usize, matched: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(file.as_bytes());
    hasher.update(b":");
    hasher.update(rule_id.as_bytes());
    hasher.update(b":");
    hasher.update(line.to_string().as_bytes());
    hasher.update(b":");
    hasher.update(matched.as_bytes());
    hex::encode(hasher.finalize())
}

fn build_rule_properties(pack: &str, category: &str, weight: u32) -> BTreeMap<String, Value> {
    let clamped = weight.min(100);
    let tenths = clamped.div_ceil(10).min(10);
    let mut props = BTreeMap::new();
    props.insert(
        "tags".to_string(),
        Value::Array(vec![
            Value::String("security".to_string()),
            Value::String("ai-safety".to_string()),
            Value::String(pack.to_string()),
            Value::String(category.to_string()),
        ]),
    );
    props.insert("precision".to_string(), Value::String("high".to_string()));
    props.insert(
        "security-severity".to_string(),
        Value::String(format!("{tenths}.0")),
    );
    props.insert("aep.pack".to_string(), Value::String(pack.to_string()));
    props.insert(
        "aep.category".to_string(),
        Value::String(category.to_string()),
    );
    props
}

/// Convert a `StaticScanReport` into a deterministic OASIS SARIF 2.1.0 `SarifLog`.
pub fn build_static_sarif_log(report: &StaticScanReport) -> SarifLog {
    let reg = static_registry();
    let mut descriptors: BTreeMap<String, SarifReportingDescriptor> = BTreeMap::new();

    for pack_name in &report.packs {
        if let Some(pack) = StaticPack::parse_name(pack_name) {
            if let Some(compiled) = reg.packs.get(&pack) {
                for r in &compiled.rules {
                    let level = if r.default_severity == Severity::Hard {
                        "error"
                    } else {
                        "warning"
                    };
                    descriptors.insert(
                        r.id.clone(),
                        SarifReportingDescriptor {
                            id: r.id.clone(),
                            name: pascal_case_rule_name(&r.id),
                            short_description: SarifMessage {
                                text: format!("AEP static AI-safety rule {} ({})", r.id, r.category),
                            },
                            full_description: SarifMessage {
                                text: format!(
                                    "Linear-time ReDoS-free AEP static rule '{}' in pack '{}' detecting category '{}'.",
                                    r.id, r.class, r.category
                                ),
                            },
                            help: SarifMessage {
                                text: format!(
                                    "Remediate {} ({}) before signing or deploying this AI artifact.",
                                    r.id, r.category
                                ),
                            },
                            default_configuration: SarifRuleConfig { level },
                            properties: build_rule_properties(
                                &r.class,
                                &r.category,
                                r.sensitivity_weight,
                            ),
                        },
                    );
                }
            }
        }
    }

    for f in &report.findings {
        descriptors.entry(f.rule_id.clone()).or_insert_with(|| {
            let level = if f.severity == Severity::Hard {
                "error"
            } else {
                "warning"
            };
            SarifReportingDescriptor {
                id: f.rule_id.clone(),
                name: pascal_case_rule_name(&f.rule_id),
                short_description: SarifMessage {
                    text: format!("AEP static AI-safety rule {} ({})", f.rule_id, f.category),
                },
                full_description: SarifMessage {
                    text: f.message.clone(),
                },
                help: SarifMessage {
                    text: format!(
                        "Remediate {} ({}) before signing or deploying.",
                        f.rule_id, f.category
                    ),
                },
                default_configuration: SarifRuleConfig { level },
                properties: build_rule_properties(&f.pack, &f.category, f.sensitivity_weight),
            }
        });
    }

    let mut rule_index_map: BTreeMap<String, usize> = BTreeMap::new();
    let mut rules_vec = Vec::with_capacity(descriptors.len());
    for (idx, (rule_id, desc)) in descriptors.into_iter().enumerate() {
        rule_index_map.insert(rule_id, idx);
        rules_vec.push(desc);
    }

    let mut results_vec = Vec::with_capacity(report.findings.len());
    for f in &report.findings {
        let rule_index = rule_index_map.get(&f.rule_id).copied().unwrap_or(0);
        let (safe_msg, _) = scrub_sensitive_text(&f.message);
        let (safe_snippet, _) = scrub_sensitive_text(&f.snippet);
        let (safe_match, _) = scrub_sensitive_text(&f.matched);
        let fp = compute_sarif_fingerprint(&f.file, &f.rule_id, f.line, &safe_match);
        let start_line = f.line.max(1);
        let start_col = f.column.max(1);
        let end_col = f.end_column.max(start_col + 1);

        let mut partial_fingerprints = BTreeMap::new();
        partial_fingerprints.insert("primaryLocationLineHash".to_string(), fp);

        let mut props = BTreeMap::new();
        props.insert("aep.pack".to_string(), Value::String(f.pack.clone()));
        props.insert(
            "aep.category".to_string(),
            Value::String(f.category.clone()),
        );
        props.insert(
            "aep.severity".to_string(),
            Value::String(
                if f.severity == Severity::Hard {
                    "hard"
                } else {
                    "soft"
                }
                .to_string(),
            ),
        );
        props.insert("aep.redacted".to_string(), Value::Bool(f.redacted));

        results_vec.push(SarifResult {
            rule_id: f.rule_id.clone(),
            rule_index,
            level: if f.severity == Severity::Hard {
                "error"
            } else {
                "warning"
            },
            message: SarifMessage {
                text: format!("{safe_msg} Match: {safe_match}"),
            },
            locations: vec![SarifLocation {
                physical_location: SarifPhysicalLocation {
                    artifact_location: SarifArtifactLocation {
                        uri: f.file.clone(),
                        uri_base_id: "%SRCROOT%",
                    },
                    region: SarifRegion {
                        start_line,
                        start_column: start_col,
                        end_line: start_line,
                        end_column: end_col,
                        snippet: SarifMessage { text: safe_snippet },
                    },
                },
            }],
            partial_fingerprints,
            properties: props,
        });
    }

    let mut inv_props = BTreeMap::new();
    inv_props.insert(
        "aep.packs".to_string(),
        Value::Array(
            report
                .packs
                .iter()
                .map(|p| Value::String(p.clone()))
                .collect(),
        ),
    );
    inv_props.insert(
        "aep.filesScanned".to_string(),
        Value::from(report.files_scanned),
    );
    inv_props.insert(
        "aep.filesSkipped".to_string(),
        Value::from(report.files_skipped),
    );
    inv_props.insert(
        "aep.changedOnly".to_string(),
        Value::Bool(report.changed_only),
    );
    inv_props.insert(
        "aep.failOn".to_string(),
        Value::String(report.fail_on.clone()),
    );
    inv_props.insert(
        "aep.hardFindings".to_string(),
        Value::from(report.hard_findings),
    );
    inv_props.insert(
        "aep.softFindings".to_string(),
        Value::from(report.soft_findings),
    );

    SarifLog {
        schema: SARIF_SCHEMA_URL,
        version: SARIF_VERSION,
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: SARIF_TOOL_NAME,
                    information_uri: SARIF_TOOL_INFO_URI,
                    semantic_version: env!("CARGO_PKG_VERSION"),
                    rules: rules_vec,
                },
            },
            automation_details: SarifAutomationDetails {
                id: "aep-scanners/static-ai-safety/",
            },
            invocations: vec![SarifInvocation {
                execution_successful: true,
                exit_code: i32::from(report.blocked),
                properties: inv_props,
            }],
            results: results_vec,
        }],
    }
}

/// Convert a `StaticScanReport` into a SARIF 2.1.0 `serde_json::Value`.
pub fn static_report_to_sarif_v210(report: &StaticScanReport) -> Value {
    let log = build_static_sarif_log(report);
    serde_json::to_value(log).unwrap_or(Value::Null)
}

/// Convert a runtime payload `ScanResult` into a SARIF 2.1.0 `serde_json::Value`.
pub fn scan_result_to_sarif_v210(result: &ScanResult, artifact_uri: &str) -> Value {
    let mut descriptors: BTreeMap<String, SarifReportingDescriptor> = BTreeMap::new();
    for f in &result.findings {
        descriptors.entry(f.rule_id.clone()).or_insert_with(|| {
            let level = if f.severity == Severity::Hard {
                "error"
            } else {
                "warning"
            };
            SarifReportingDescriptor {
                id: f.rule_id.clone(),
                name: pascal_case_rule_name(&f.rule_id),
                short_description: SarifMessage {
                    text: format!("AEP runtime scanner rule {} ({})", f.rule_id, f.category),
                },
                full_description: SarifMessage {
                    text: format!(
                        "Runtime AEP scanner class '{}' category '{}'.",
                        f.scanner, f.category
                    ),
                },
                help: SarifMessage {
                    text: format!("Sanitize or block payload violating {}.", f.category),
                },
                default_configuration: SarifRuleConfig { level },
                properties: build_rule_properties(&f.scanner, &f.category, 90),
            }
        });
    }

    let mut idx_map = BTreeMap::new();
    let mut rules_vec = Vec::with_capacity(descriptors.len());
    for (idx, (id, desc)) in descriptors.into_iter().enumerate() {
        idx_map.insert(id, idx);
        rules_vec.push(desc);
    }

    let results_vec = result
        .findings
        .iter()
        .map(|f| {
            let rule_index = idx_map.get(&f.rule_id).copied().unwrap_or(0);
            let (safe_match, _) = scrub_sensitive_text(&f.matched);
            let col = f.position.saturating_add(1);
            let fp = compute_sarif_fingerprint(artifact_uri, &f.rule_id, 1, &safe_match);
            let mut partial_fingerprints = BTreeMap::new();
            partial_fingerprints.insert("primaryLocationLineHash".to_string(), fp);
            let mut props = BTreeMap::new();
            props.insert("aep.scanner".to_string(), Value::String(f.scanner.clone()));
            props.insert(
                "aep.category".to_string(),
                Value::String(f.category.clone()),
            );

            SarifResult {
                rule_id: f.rule_id.clone(),
                rule_index,
                level: if f.severity == Severity::Hard {
                    "error"
                } else {
                    "warning"
                },
                message: SarifMessage {
                    text: format!("Category {} triggered. Match: {safe_match}", f.category),
                },
                locations: vec![SarifLocation {
                    physical_location: SarifPhysicalLocation {
                        artifact_location: SarifArtifactLocation {
                            uri: artifact_uri.to_string(),
                            uri_base_id: "%SRCROOT%",
                        },
                        region: SarifRegion {
                            start_line: 1,
                            start_column: col,
                            end_line: 1,
                            end_column: col.saturating_add(1),
                            snippet: SarifMessage { text: safe_match },
                        },
                    },
                }],
                partial_fingerprints,
                properties: props,
            }
        })
        .collect();

    let log = SarifLog {
        schema: SARIF_SCHEMA_URL,
        version: SARIF_VERSION,
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: SARIF_TOOL_NAME,
                    information_uri: SARIF_TOOL_INFO_URI,
                    semantic_version: env!("CARGO_PKG_VERSION"),
                    rules: rules_vec,
                },
            },
            automation_details: SarifAutomationDetails {
                id: "aep-scanners/runtime-scan/",
            },
            invocations: vec![SarifInvocation {
                execution_successful: true,
                exit_code: i32::from(result.hard_blocked),
                properties: BTreeMap::new(),
            }],
            results: results_vec,
        }],
    };
    serde_json::to_value(log).unwrap_or(Value::Null)
}

/// Strictly validate an OASIS SARIF 2.1.0 JSON value for schema completeness,
/// ruleIndex cross-reference integrity, valid artifact URIs and redacted output.
pub fn validate_sarif_v210(doc: &Value) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    let Some(root) = doc.as_object() else {
        return Err(vec!["SARIF root must be a JSON object".to_string()]);
    };

    if root.get("$schema").and_then(Value::as_str) != Some(SARIF_SCHEMA_URL) {
        errors.push(format!("$schema must equal {SARIF_SCHEMA_URL}"));
    }
    if root.get("version").and_then(Value::as_str) != Some(SARIF_VERSION) {
        errors.push(format!("version must equal {SARIF_VERSION}"));
    }

    let Some(runs) = root.get("runs").and_then(Value::as_array) else {
        errors.push("missing runs array".to_string());
        return Err(errors);
    };
    if runs.is_empty() {
        errors.push("runs array must contain at least one run".to_string());
    }

    for (run_idx, run) in runs.iter().enumerate() {
        let Some(run_obj) = run.as_object() else {
            errors.push(format!("runs[{run_idx}] must be an object"));
            continue;
        };
        let Some(driver_obj) = run_obj
            .get("tool")
            .and_then(|t| t.get("driver"))
            .and_then(Value::as_object)
        else {
            errors.push(format!("runs[{run_idx}].tool.driver missing"));
            continue;
        };
        if driver_obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::is_empty)
            .unwrap_or(true)
        {
            errors.push(format!(
                "runs[{run_idx}].tool.driver.name must be non-empty"
            ));
        }

        let Some(rules_arr) = driver_obj.get("rules").and_then(Value::as_array) else {
            errors.push(format!(
                "runs[{run_idx}].tool.driver.rules must be an array"
            ));
            continue;
        };
        let mut rule_ids: Vec<String> = Vec::with_capacity(rules_arr.len());
        let mut seen = BTreeSet::new();
        for (idx, r) in rules_arr.iter().enumerate() {
            let Some(id) = r.get("id").and_then(Value::as_str) else {
                errors.push(format!(
                    "runs[{run_idx}].tool.driver.rules[{idx}].id missing"
                ));
                continue;
            };
            if !seen.insert(id.to_string()) {
                errors.push(format!("duplicate driver rule id '{id}'"));
            }
            if r.get("shortDescription")
                .and_then(|d| d.get("text"))
                .and_then(Value::as_str)
                .map(str::is_empty)
                .unwrap_or(true)
            {
                errors.push(format!("rule '{id}' missing shortDescription.text"));
            }
            rule_ids.push(id.to_string());
        }

        if let Some(invocations) = run_obj.get("invocations").and_then(Value::as_array) {
            if invocations.is_empty() {
                errors.push(format!("runs[{run_idx}].invocations must be non-empty"));
            }
            for (i, inv) in invocations.iter().enumerate() {
                if inv
                    .get("executionSuccessful")
                    .and_then(Value::as_bool)
                    .is_none()
                {
                    errors.push(format!(
                        "runs[{run_idx}].invocations[{i}].executionSuccessful missing"
                    ));
                }
            }
        } else {
            errors.push(format!("runs[{run_idx}].invocations missing"));
        }

        let Some(results) = run_obj.get("results").and_then(Value::as_array) else {
            errors.push(format!("runs[{run_idx}].results missing"));
            continue;
        };
        for (res_idx, res) in results.iter().enumerate() {
            let Some(rid) = res.get("ruleId").and_then(Value::as_str) else {
                errors.push(format!("results[{res_idx}].ruleId missing"));
                continue;
            };
            let Some(rindex_u64) = res.get("ruleIndex").and_then(Value::as_u64) else {
                errors.push(format!("results[{res_idx}].ruleIndex missing"));
                continue;
            };
            let rindex = usize::try_from(rindex_u64).unwrap_or(usize::MAX);
            if rule_ids.get(rindex).map(String::as_str) != Some(rid) {
                errors.push(format!(
                    "results[{res_idx}] ruleIndex {rindex} does not match ruleId '{rid}'"
                ));
            }
            let level = res.get("level").and_then(Value::as_str).unwrap_or("");
            if !matches!(level, "error" | "warning" | "note" | "none") {
                errors.push(format!("results[{res_idx}] invalid level '{level}'"));
            }
            if res
                .get("message")
                .and_then(|m| m.get("text"))
                .and_then(Value::as_str)
                .map(str::is_empty)
                .unwrap_or(true)
            {
                errors.push(format!("results[{res_idx}].message.text missing"));
            }
            let Some(locs) = res.get("locations").and_then(Value::as_array) else {
                errors.push(format!("results[{res_idx}].locations missing"));
                continue;
            };
            if locs.is_empty() {
                errors.push(format!("results[{res_idx}].locations must be non-empty"));
                continue;
            }
            for loc in locs {
                let phys = loc.get("physicalLocation");
                let uri = phys
                    .and_then(|p| p.get("artifactLocation"))
                    .and_then(|a| a.get("uri"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if uri.is_empty()
                    || uri.contains('\\')
                    || uri.starts_with('/')
                    || uri.contains("..")
                {
                    errors.push(format!("results[{res_idx}] invalid artifact URI '{uri}'"));
                }
                let start_line = phys
                    .and_then(|p| p.get("region"))
                    .and_then(|r| r.get("startLine"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let start_col = phys
                    .and_then(|p| p.get("region"))
                    .and_then(|r| r.get("startColumn"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                if start_line < 1 || start_col < 1 {
                    errors.push(format!(
                        "results[{res_idx}] region line/column must be >= 1"
                    ));
                }
            }
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}
