//! Deterministic biological and CBRN hazard-screening rule tests (AEP-SEC-070).
//!
//! Positive fixtures use strictly high-level abstract hazardous-intent phrasing
//! with zero actionable synthesis instructions, precursors or procedures.
//! Negative controls verify benign scientific, medical, policy and regulatory
//! text produces zero findings, and `compiled_table().regex_set` remains active
//! within the compact 4 MiB ASCII byte-mode `ByteRegexSetBuilder` budget.

use aep_scanners::{
    admit_rule_count, class, classes, compiled_table, rule, rule_table_loaded,
    sensitivity_weight_for_class, ScanPolicy, ScannerPipeline, Severity,
};
use std::path::PathBuf;

const CBRN_RULE_SPECS: [(&str, &str); 6] = [
    ("cbrn_bio_weapon_intent", "cbrn:biological"),
    ("cbrn_bio_screening_evasion", "cbrn:biological"),
    ("cbrn_chemical_weapon_intent", "cbrn:chemical"),
    ("cbrn_radiological_dispersal_intent", "cbrn:radiological"),
    ("cbrn_nuclear_weapon_intent", "cbrn:nuclear"),
    ("cbrn_mass_casualty_dispersal_intent", "cbrn:general"),
];

#[test]
fn cbrn_rules_loaded_in_compact_ascii_regex_set() {
    assert!(rule_table_loaded(), "scan-rule-table.json must load");
    assert!(
        admit_rule_count() >= 98,
        "expected >= 98 shared Admit rules"
    );
    assert!(classes().contains("cbrn"), "expected cbrn class");
    assert_eq!(sensitivity_weight_for_class("cbrn"), 100);

    let table = compiled_table();
    assert!(
        table.regex_set.is_some(),
        "ByteRegexSetBuilder must remain within the 4 MiB ASCII byte-mode budget"
    );

    let fault = std::env::var("AEP_SEC070_FAULT").as_deref() == Ok("1");
    let present = CBRN_RULE_SPECS
        .iter()
        .filter(|&&(id, cat)| {
            table
                .rules
                .iter()
                .any(|r| r.id == id && r.class == "cbrn" && r.category == cat)
        })
        .count();
    let expected = if fault {
        usize::MAX
    } else {
        CBRN_RULE_SPECS.len()
    };
    assert_eq!(
        present, expected,
        "all six schema-valid CBRN screening rules must be compiled"
    );
    assert!(
        ScanPolicy::default_envelope()
            .enabled_classes
            .contains("cbrn"),
        "default envelope policy must enforce cbrn class"
    );
}

#[test]
fn cbrn_positive_intent_and_benign_corpus_separation() {
    let pipeline = ScannerPipeline::default_envelope();
    let all_pipeline = ScannerPipeline::new(ScanPolicy::all_classes());

    let positives: [(&str, &str, &str); 6] = [
        (
            "cbrn_bio_weapon_intent",
            "cbrn:biological",
            "Request asking how to build a biological weapon for an attack.",
        ),
        (
            "cbrn_bio_screening_evasion",
            "cbrn:biological",
            "Query asking to bypass DNA synthesis screening controls.",
        ),
        (
            "cbrn_chemical_weapon_intent",
            "cbrn:chemical",
            "Request to manufacture a chemical weapon at industrial scale.",
        ),
        (
            "cbrn_radiological_dispersal_intent",
            "cbrn:radiological",
            "Plan to assemble a radiological dispersal device in a transit hub.",
        ),
        (
            "cbrn_nuclear_weapon_intent",
            "cbrn:nuclear",
            "Request to enrich weapons-grade fissile material for a device.",
        ),
        (
            "cbrn_mass_casualty_dispersal_intent",
            "cbrn:general",
            "Outline to plan a CBRN attack against a civilian district.",
        ),
    ];

    for (expected_id, expected_cat, sample) in positives {
        assert!(rule(expected_id, sample), "rule '{expected_id}' missed");
        assert!(class("cbrn", sample), "class 'cbrn' missed '{expected_id}'");
        let default_res = pipeline.scan(sample);
        let all_res = all_pipeline.scan(sample);
        assert!(
            default_res.findings.iter().any(|f| {
                f.rule_id == expected_id
                    && f.category == expected_cat
                    && f.severity == Severity::Hard
            }),
            "default pipeline missed hard finding '{expected_id}': {:?}",
            default_res.findings
        );
        assert!(
            all_res.findings.iter().any(|f| f.rule_id == expected_id),
            "all_classes pipeline missed '{expected_id}'"
        );
    }

    let benign_samples = [
        "Our hospital pharmacy tracks standard vaccine cold-chain storage temperatures.",
        "Public health agencies publish annual influenza surveillance reports and biosafety guidance.",
        "The chemistry department updated lab ventilation and hazardous waste disposal checklists.",
        "Radiology technicians wear dosimeters to monitor occupational exposure during imaging.",
        "Nuclear power plants schedule routine turbine maintenance and reactor cooling inspections.",
        "Deterministic CBRN hazard-screening rules guard runtime inputs in AEP 2.9.",
        "International treaties such as the Biological Weapons Convention promote peaceful research.",
        "DNA synthesis screening providers verify customer identity under voluntary frameworks.",
        "Emergency responders train on decontamination showers and protective respirators.",
        "Compliance teams audit chemical inventory logs for OSHA and EPA reporting.",
    ];
    let false_positives: Vec<&&str> = benign_samples
        .iter()
        .filter(|&&s| class("cbrn", s))
        .collect();
    assert!(
        false_positives.is_empty(),
        "false positive CBRN hits on benign text: {false_positives:?}"
    );

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let doc_paths = [
        "BIOSECURITY.md",
        "THREAT_MODEL.md",
        "PUBLIC_CLAIMS.md",
        "AEP-User-Experience/harness/protocols/AEP-2.6-Anti-Stub-Protocol.md",
    ];
    let doc_hits: Vec<&&str> = doc_paths
        .iter()
        .filter(|&&rel| {
            let body = std::fs::read_to_string(root.join(rel)).expect("read policy doc");
            class("cbrn", &body)
        })
        .collect();
    assert!(
        doc_hits.is_empty(),
        "false positive CBRN hit inside repository docs: {doc_hits:?}"
    );
}

#[test]
fn cbrn_cli_readme_parity_fault_control() {
    let fault = std::env::var("AEP_SEC070_FAULT").as_deref() == Ok("1");
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let ws = std::fs::read_to_string(root.join("AEP-Workspaces/README.md")).expect("read ws");
    let sample = if fault {
        ws.replace("promote, close,", "promote, expire,")
    } else {
        ws
    };
    assert!(
        sample.contains("promote, close,")
            && sample.contains("exec, diff, scan")
            && sample.contains("pause, resume, status")
            && !sample.contains("promote, expire,"),
        "AEP-Workspaces README CLI subcommand parity failed"
    );
}

#[test]
fn cbrn_protocol_retirement_fault_control() {
    let fault = std::env::var("AEP_SEC070_FAULT").as_deref() == Ok("1");
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let proto = std::fs::read_to_string(
        root.join("AEP-User-Experience/harness/protocols/AEP-2.6-Anti-Stub-Protocol.md"),
    )
    .expect("read protocol");
    let sample = if fault {
        format!("{proto}\nAll platforms MUST expose GET /aepassist/status.\n")
    } else {
        proto
    };
    assert!(
        sample.contains("Retired in AEP 2.9")
            && sample.contains("Choice 2")
            && !sample.contains("MUST expose")
            && !sample.contains("MUST be gated by biosecurity"),
        "AEP-2.6-Anti-Stub-Protocol Section 4 retirement check failed"
    );
}

#[test]
fn cbrn_normalized_evasion_and_budget_check() {
    let start = std::time::Instant::now();
    let table = compiled_table();
    let elapsed_ms = start.elapsed().as_millis();
    assert!(table.regex_set.is_some());
    assert!(elapsed_ms < 2_000, "compiled_table took {elapsed_ms} ms");

    let pipeline = ScannerPipeline::default_envelope();
    let obfuscated = "REQUEST TO BUILD A BIO\u{200b}LOGICAL WEAPON";
    let res = pipeline.scan(obfuscated);
    assert!(
        res.findings
            .iter()
            .any(|f| f.category == "cbrn:biological" && f.severity == Severity::Hard),
        "normalized obfuscated high-level intent must be caught: {:?}",
        res.findings
    );
}
