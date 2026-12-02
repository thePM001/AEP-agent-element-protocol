//! AEP 2.9 Component 12 - Linear-Time Rust Content Scanners (`aep-scanners`).

pub mod normalizer;
pub mod pipeline;
pub mod redact;
pub mod rules;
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
pub use stream::{SlidingWindowScanner, DEFAULT_OVERLAP_BYTES};
