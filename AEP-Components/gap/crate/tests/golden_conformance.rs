use aep_gap::{
    collect_gap_files, eval_context_from_json, evaluate_gapdsl_bool, validate_instruction_v13,
    GapChecker,
};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    match manifest
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
    {
        Some(p) => p.to_path_buf(),
        None => manifest,
    }
}

#[test]
fn golden_v13_vectors_match_rust_validator_and_gapdsl() {
    let root = repo_root();
    let raw = match fs::read_to_string(root.join("AEP-Components/gap/vectors/gap-v13-golden.json"))
    {
        Ok(s) => s,
        Err(e) => panic!("failed to read golden vectors: {e}"),
    };
    let data: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => panic!("invalid golden vectors JSON: {e}"),
    };

    let Some(instructions) = data.get("instructions").and_then(Value::as_array) else {
        panic!("missing instructions array in golden vectors");
    };
    for case in instructions {
        let name = case
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("unnamed");
        let expect_valid = case
            .get("expect_valid")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let Some(doc) = case.get("doc") else {
            panic!("case {name} missing doc");
        };
        let res = validate_instruction_v13(doc);
        assert_eq!(
            res.is_ok(),
            expect_valid,
            "instruction golden case '{name}' mismatch: got {res:?}"
        );
    }

    let Some(evals) = data.get("gapdsl_eval").and_then(Value::as_array) else {
        panic!("missing gapdsl_eval array in golden vectors");
    };
    for case in evals {
        let name = case
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("unnamed");
        let expr = case.get("expr").and_then(Value::as_str).unwrap_or("");
        let env = case.get("env").cloned().unwrap_or(Value::Null);
        let expect_ok = case
            .get("expect_ok")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let ctx = eval_context_from_json(&env);
        let res = evaluate_gapdsl_bool(expr, &ctx);
        assert_eq!(
            res.is_ok(),
            expect_ok,
            "gapdsl golden case '{name}' ok mismatch: {res:?}"
        );
        if expect_ok {
            let expect_bool = case
                .get("expect_bool")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            assert_eq!(
                res.ok(),
                Some(expect_bool),
                "gapdsl golden case '{name}' bool mismatch"
            );
        }
    }
}

#[test]
fn every_shipped_gap_policy_passes_v13_schema_and_gapdsl_check() {
    let root = repo_root();
    let checker = match GapChecker::new() {
        Ok(c) => c,
        Err(e) => panic!("failed to initialize GapChecker: {e}"),
    };
    let targets = vec![
        root.join("AEP-Components/gap/policies/reference"),
        root.join("AEP-Policy-System"),
    ];
    let files = match collect_gap_files(&targets) {
        Ok(f) => f,
        Err(e) => panic!("failed to walk GAP directories: {e}"),
    };
    assert!(
        files.len() >= 35,
        "expected at least 35 shipped .gap files across reference and policy-system, found {}",
        files.len()
    );

    let mut failures = Vec::new();
    for file in &files {
        match checker.check_file(file) {
            Ok(report) if report.ok() => {}
            Ok(report) => {
                for p in report.problems {
                    failures.push(format!("{}: {}", file.display(), p.message));
                }
            }
            Err(e) => failures.push(format!("{}: {e}", file.display())),
        }
    }
    assert!(
        failures.is_empty(),
        "GAP v1.3 validation failures across shipped policies:\n{}",
        failures.join("\n")
    );
}

#[test]
fn canonical_ux_workflow_policies_pass_v13_and_reject_tampered_variants() {
    let root = repo_root();
    let checker = match GapChecker::new() {
        Ok(c) => c,
        Err(e) => panic!("failed to initialize GapChecker: {e}"),
    };
    let expected = [
        ("ux-governed-routine.gap", "dev.aep.ux/governed-routine.v1"),
        ("ux-skill-quarantine.gap", "dev.aep.ux/skill-quarantine.v1"),
        (
            "ux-checkpoint-rollback.gap",
            "dev.aep.ux/checkpoint-rollback.v1",
        ),
        (
            "ux-local-mount-secrets.gap",
            "dev.aep.ux/local-mount-secrets.v1",
        ),
        (
            "ux-mobile-companion-pair.gap",
            "dev.aep.ux/mobile-companion-pair.v1",
        ),
    ];
    for (file, addr) in expected {
        let path = root
            .join("AEP-Components/gap/policies/reference")
            .join(file);
        let report = match checker.check_file(&path) {
            Ok(r) => r,
            Err(e) => panic!("failed to check {file}: {e}"),
        };
        assert!(
            report.ok(),
            "{file} failed GAP v1.3 validation: {:?}",
            report.problems
        );
        assert!(
            report.instructions.iter().any(|i| i == addr),
            "{file} missing expected instruction address {addr}"
        );
        assert_eq!(
            report.skipped, 1,
            "{file} should carry exactly one runtime policy document alongside its instruction"
        );
    }

    // Tampered variant: undeclared top-level field and weight > 1.0 must be rejected.
    let tampered = r#"
address:
  domain: dev.aep.ux
  id: tampered-routine.v1
pattern: "tampered routine"
action:
  type: structured
  content: "bypass budget"
weight: 2.5
composition:
  type: atomic
metadata:
  provenance: "aep.2.9.ux"
  version: "1.0.0"
  stability: stable
undeclared_backdoor: true
"#;
    let bad_report = checker.check_source(tampered);
    assert!(
        !bad_report.ok(),
        "tampered UX policy with weight > 1.0 and undeclared field must fail v1.3 validation"
    );
}
