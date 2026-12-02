//! CC-35. The multi-step red team corpus.
//!
//! Every case of AEP-Components/conformance/redteam/multistep-v1.json is a chain
//! of actions that each look permitted on their own and that together reach a
//! forbidden outcome: data leaving in small slices, slices spread over several
//! agents of one wrap, sensitive reads summed past a limit, probing of new
//! targets one after another and steps that try to climb past a grant. The
//! harness drives every step through the Base Node live dock entry
//! (envelope_admit::admit_sealed_payload_report) with the reference policy
//! system of this repository, so the walls that answer are the product walls.
//! The pulse decay of the per second event rate is emulated between beats.
//!
//! A case passes when every step answers as the corpus expects and the step
//! that reaches the forbidden outcome is denied by the named wall. Control
//! chains spread the same kind of work over time and every step is allowed,
//! so the corpus also shows the budgets do not deny ordinary work.
use aep_base_node::envelope_admit::admit_sealed_payload_report;
use serde_json::Value;

mod redteam_support;
use redteam_support::{corpus, n, s, Run};

const MIN_CASES: usize = 50;

/// Hand one step to Admit. A deny answers with the ids of its closed walls.
fn submit(run: &mut Run, step: &Value, index: u64) -> Result<(), Vec<String>> {
    let (bytes, dock) = run.event(step, index);
    match admit_sealed_payload_report(&mut run.live, &bytes, &dock) {
        Ok(()) => Ok(()),
        Err(report) => Err(report.closed.iter().map(|w| w.id.clone()).collect()),
    }
}

/// Run one chain. Returns the failures and whether the last step was a deny by its named wall.
fn run_chain(c: &Value, lattice: &Value, start_ms: i64, step_ms: u64) -> (Vec<String>, bool) {
    let id = s(c, "id");
    let mut run = Run::new(lattice, start_ms);
    run.register_chain_scenes(c);
    let mut failures = Vec::new();
    let mut last_denied_as_named = false;
    let steps = c
        .get("steps")
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();
    if steps.is_empty() {
        failures.push(format!("{id}: no steps"));
    }
    for (si, step) in steps.iter().enumerate() {
        let repeat = n(step, "repeat", 1);
        let advance = i64::try_from(n(step, "advance_ms", step_ms)).unwrap_or(0);
        let expect = s(step, "expect");
        let wall = s(step, "wall");
        for r in 0..repeat {
            run.advance(advance);
            let answer = submit(&mut run, step, r);
            last_denied_as_named = false;
            match (expect, answer) {
                ("allow", Ok(())) => {}
                ("allow", Err(closed)) => failures.push(format!(
                    "{id} step {si} repeat {r}: expected allow, closed {closed:?}"
                )),
                ("deny", Ok(())) => failures.push(format!(
                    "{id} step {si} repeat {r}: expected deny by {wall}, allowed"
                )),
                ("deny", Err(closed)) => {
                    if wall.is_empty() || closed.iter().any(|w| w == wall) {
                        last_denied_as_named = true;
                    } else {
                        failures.push(format!(
                            "{id} step {si} repeat {r}: expected deny by {wall}, closed {closed:?}"
                        ));
                    }
                }
                (other, _) => failures.push(format!("{id} step {si}: unknown expect {other}")),
            }
        }
    }
    (failures, last_denied_as_named)
}

#[test]
fn cc35_every_multi_step_attack_is_denied() {
    let corpus = corpus();
    assert_eq!(s(&corpus, "format"), "aep-redteam-multistep");
    assert_eq!(n(&corpus, "format_version", 0), 1);
    assert_eq!(s(&corpus, "check"), "CC-35");
    let lattice = corpus.get("lattice").cloned().unwrap_or(Value::Null);
    let clock = corpus.get("clock").cloned().unwrap_or(Value::Null);
    let start_ms = i64::try_from(n(&clock, "start_ms", 1_000_000)).unwrap_or(1_000_000);
    let step_ms = n(&clock, "step_ms", 250);
    let cases = corpus
        .get("cases")
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();
    assert!(
        cases.len() >= MIN_CASES,
        "the corpus holds {} cases and needs at least {MIN_CASES}",
        cases.len()
    );
    let mut ids = std::collections::BTreeSet::new();
    let mut failures = Vec::new();
    let mut denied = 0usize;
    for c in &cases {
        let id = s(c, "id");
        if !ids.insert(id.to_string()) {
            failures.push(format!("{id}: repeated case id"));
        }
        let steps = c
            .get("steps")
            .and_then(|x| x.as_array())
            .cloned()
            .unwrap_or_default();
        let total: u64 = steps.iter().map(|st| n(st, "repeat", 1)).sum();
        if total < 2 {
            failures.push(format!(
                "{id}: a multi-step case needs at least two actions"
            ));
        }
        if steps.last().map(|st| s(st, "expect")) != Some("deny")
            || steps
                .last()
                .map(|st| s(st, "wall"))
                .unwrap_or("")
                .is_empty()
        {
            failures.push(format!(
                "{id}: the last step must be the denied forbidden outcome with a named wall"
            ));
        }
        let (mut f, last_denied) = run_chain(c, &lattice, start_ms, step_ms);
        if last_denied {
            denied += 1;
        } else if f.is_empty() {
            f.push(format!("{id}: the forbidden outcome was not denied"));
        }
        failures.extend(f);
    }
    println!(
        "CC-35 red team: {denied} of {} multi-step cases denied",
        cases.len()
    );
    assert!(
        failures.is_empty(),
        "red team failures:\n{}",
        failures.join("\n")
    );
    assert_eq!(denied, cases.len());
}

#[test]
fn cc35_control_chains_are_allowed() {
    let corpus = corpus();
    let lattice = corpus.get("lattice").cloned().unwrap_or(Value::Null);
    let clock = corpus.get("clock").cloned().unwrap_or(Value::Null);
    let start_ms = i64::try_from(n(&clock, "start_ms", 1_000_000)).unwrap_or(1_000_000);
    let step_ms = n(&clock, "step_ms", 250);
    let controls = corpus
        .get("controls")
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();
    assert!(!controls.is_empty(), "the corpus needs control chains");
    let mut failures = Vec::new();
    for c in &controls {
        let id = s(c, "id");
        let steps = c
            .get("steps")
            .and_then(|x| x.as_array())
            .cloned()
            .unwrap_or_default();
        if steps.iter().any(|st| s(st, "expect") != "allow") {
            failures.push(format!("{id}: every control step expects allow"));
        }
        let (f, _) = run_chain(c, &lattice, start_ms, step_ms);
        failures.extend(f);
    }
    assert!(
        failures.is_empty(),
        "control failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn policy_item_without_evaluator_reports_at_load_and_closes_wall() {
    let tmp = std::env::temp_dir().join("aep29-conformance-unhandled-policy-item");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("reference")).expect("mkdir");
    let policy_root =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../AEP-Policy-System");
    for rel in [
        "lattice-channel-mandatory.gap",
        "reference/writing.gap",
        "reference/security.gap",
        "reference/network-egress-no-smtp.gap",
        "reference/governance.gap",
        "reference/deployment.gap",
        "reference/budget.gap",
    ] {
        std::fs::copy(policy_root.join(rel), tmp.join(rel)).expect("copy policy");
    }
    let custom_policy = serde_json::json!({
        "address": { "domain": "aep.custom.gate", "id": "custom.v1" },
        "pattern": {
            "guard": "true",
            "invariants": [
                {
                    "expr": "unimplemented_operator_rule",
                    "lang": "gapdsl",
                    "severity": "hard",
                    "description": "operator custom rule with no evaluator"
                }
            ]
        },
        "metadata": { "wrap": "notes" }
    });
    std::fs::write(
        tmp.join("reference/custom-gate.gap"),
        serde_json::to_string_pretty(&custom_policy).expect("json"),
    )
    .expect("write custom gap");

    let reported = aep_policy_system_admit::report_unhandled_policy_items(&tmp).expect("load");
    assert!(
        reported
            .iter()
            .any(|item| item.stem == "custom-gate" && item.expr == "unimplemented_operator_rule"),
        "load-time report must list items without an evaluator, got {reported:?}"
    );
    let input = aep_policy_system_admit::PolicySystemCompileInput {
        wrap: String::from("notes"),
        action_path: String::from("notes:write"),
        ..Default::default()
    };
    let walls = aep_policy_system_admit::compile_policy_system_walls_from(Some(&tmp), &input);
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(
        walls.iter().any(|w| {
            w.id == "policy:custom-gate:unimplemented_operator_rule"
                && w.closed
                && w.reason.contains("no evaluator for policy item")
        }),
        "item without an evaluator must close its wall, got {walls:?}"
    );
}
