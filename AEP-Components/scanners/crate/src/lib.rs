//! AEP 2.9 Component 12 - Linear-Time Rust Content Scanners (`aep-scanners`).

pub mod normalizer;
pub mod pipeline;
pub mod redact;
pub mod rules;
pub mod sarif;
pub mod static_rules;
pub mod static_scan;
pub mod static_taint;
pub mod stream;

pub use normalizer::{normalize_for_scanning, NormalizedInput};
pub use pipeline::{
    ScanPolicy, ScanResult, ScannerPipeline, DEFAULT_MAX_FINDINGS, DEFAULT_MAX_INPUT_BYTES,
    DEFAULT_MAX_SCAN_US,
};
pub use redact::{redact_match, RedactionPolicy};
pub use rules::{
    admit_rule_count, class, classes, compiled_table, luhn_valid, rule, rule_table_loaded,
    scan_supply_chain_json, sensitivity_weight_for_class, Finding, Severity, RULE_TABLE_JSON,
    RULE_TABLE_PATH,
};
pub use sarif::{
    build_static_sarif_log, scan_result_to_sarif_v210, static_report_to_sarif_v210,
    validate_sarif_v210, SarifLog, SARIF_SCHEMA_URL, SARIF_TOOL_NAME, SARIF_VERSION,
};
pub use static_rules::{
    assert_linear_safe_pattern, static_packs_loaded, static_registry, static_rule_by_id,
    static_rule_count, validate_static_pack_json, CompiledStaticPack, CompiledStaticRule,
    StaticPack, StaticRuleRegistry, STATIC_AGENT_RULES_JSON, STATIC_AGENT_RULES_PATH,
    STATIC_IAC_RULES_JSON, STATIC_IAC_RULES_PATH, STATIC_LLMIO_RULES_JSON, STATIC_LLMIO_RULES_PATH,
    STATIC_MODEL_RULES_JSON, STATIC_MODEL_RULES_PATH,
};
pub use static_scan::{
    format_static_text_report, scan_path_static, scan_text_static, scrub_sensitive_text,
    FailOnThreshold, StaticFinding, StaticScanConfig, StaticScanReport, DEFAULT_STATIC_MAX_FILES,
    DEFAULT_STATIC_MAX_FILE_BYTES, DEFAULT_STATIC_MAX_FINDINGS,
};
pub use static_taint::scan_llmio_taint_flow;
pub use stream::{SlidingWindowScanner, DEFAULT_OVERLAP_BYTES};
