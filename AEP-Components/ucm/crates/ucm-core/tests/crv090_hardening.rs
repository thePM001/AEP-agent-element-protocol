//! UCM evaluation hardening tests: pre-allocation bounds, checked arithmetic, depth limits,
//! wall-time sampling, money display scale, input-operation checks and type-error conversions.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test crate: a failed unwrap here is a failed test"
)]

use aep_ucm_core::ast::Op;
use aep_ucm_core::{evaluate, load_program, ops, Library, Limits, Program, Ty, UcmError, Value};
use num_bigint::BigInt;
use serde_json::{json, Value as J};

fn run_ucm(src: &str, inputs: J, limits: Limits) -> aep_ucm_core::Result<aep_ucm_core::Outcome> {
    let lib = Library::builtin().expect("lib");
    let p = load_program(Some(src), None)?;
    evaluate(&p, &inputs, limits, &lib)
}

#[test]
fn verif01_four_dos_programs_rejected_before_allocation() {
    // 1. allocate with one trillion parts must fail on budget before allocating.
    let err = run_ucm(
        "allocate(money(\"10.00\", \"USD\"), 1000000000000, 2)",
        json!({}),
        Limits::DEFAULT,
    )
    .expect_err("1T allocate must fail");
    assert!(
        matches!(err, UcmError::BudgetExceeded { .. }),
        "expected budget error for allocate, got {err:?}"
    );

    // 2. identity(4294967296): n*n wraps in unchecked release arithmetic and must fail on budget.
    let err = run_ucm("identity(4294967296)", json!({}), Limits::DEFAULT)
        .expect_err("huge identity must fail");
    assert!(
        matches!(err, UcmError::BudgetExceeded { .. }),
        "expected budget error for identity, got {err:?}"
    );

    // 3. Lowest 64-bit unit exponent (i64::MIN): must return a unit error without overflow/hang.
    let err = run_ucm(
        "q(1, \"m^-9223372036854775808\")",
        json!({}),
        Limits::DEFAULT,
    )
    .expect_err("i64::MIN unit exponent must fail");
    assert!(
        matches!(err, UcmError::Unit(_)),
        "expected unit error for i64::MIN exponent, got {err:?}"
    );

    // 4. Huge range whose y - x overflows i64: must fail on budget before collecting.
    let err = run_ucm(
        "range(-9000000000000000000, 9000000000000000000)",
        json!({}),
        Limits::DEFAULT,
    )
    .expect_err("huge range must fail");
    assert!(
        matches!(err, UcmError::BudgetExceeded { .. }),
        "expected budget error for huge range, got {err:?}"
    );

    // 5. Checked dimension scaling: raising a quantity to an overflowing exponent is a unit error.
    let err = run_ucm("q(1, \"m\") ^ 1000", json!({}), Limits::DEFAULT)
        .expect_err("overflowing dimension exponent must fail");
    assert!(
        matches!(err, UcmError::Unit(_)),
        "expected unit error for dimension overflow, got {err:?}"
    );
}

#[test]
fn verif01_concat_checks_budget_before_extending() {
    let lim = Limits {
        len: 10,
        ..Limits::DEFAULT
    };
    let err = run_ucm("concat(range(0, 8), range(0, 8))", json!({}), lim)
        .expect_err("concat above len budget must fail");
    assert!(
        matches!(err, UcmError::BudgetExceeded { .. }),
        "expected budget error for concat, got {err:?}"
    );
}

#[test]
fn verif05_deep_operator_chains_let_chains_and_nested_types_are_parse_errors() {
    // Long sum chain (100 terms).
    let long_sum = vec!["1"; 100].join(" + ");
    let err = load_program(Some(&long_sum), None).expect_err("100-term sum must fail parse");
    assert!(
        matches!(err, UcmError::Parse { .. }),
        "expected parse error for long sum, got {err:?}"
    );

    // Long product, and, or chains.
    let long_mul = vec!["2"; 100].join(" * ");
    assert!(matches!(
        load_program(Some(&long_mul), None),
        Err(UcmError::Parse { .. })
    ));
    let long_and = vec!["true"; 100].join(" and ");
    assert!(matches!(
        load_program(Some(&long_and), None),
        Err(UcmError::Parse { .. })
    ));
    let long_or = vec!["false"; 100].join(" or ");
    assert!(matches!(
        load_program(Some(&long_or), None),
        Err(UcmError::Parse { .. })
    ));

    // 65 and 70 let bindings must both be parse errors so no unverifiable receipt is ever emitted.
    for count in [65usize, 70usize] {
        let mut src = String::new();
        src.push_str("let v0 = 1;\n");
        for i in 1..count {
            src.push_str(&format!("let v{i} = v{};\n", i - 1));
        }
        src.push_str(&format!("v{}", count - 1));
        let err = load_program(Some(&src), None).expect_err("deep let chain must fail parse");
        assert!(
            matches!(err, UcmError::Parse { .. }),
            "expected parse error for {count} lets, got {err:?}"
        );
    }

    // Deep nested input type in text, JSON and Ty::parse.
    let deep_ty = format!("{}int{}", "vector[".repeat(70), "]".repeat(70));
    let src = format!("input x: {deep_ty};\nx");
    assert!(
        matches!(load_program(Some(&src), None), Err(UcmError::Parse { .. })),
        "deep nested input type must be a parse error"
    );
    let json_prog = json!({
        "ucm": "ucm-program-v1",
        "inputs": [{ "name": "x", "type": deep_ty }],
        "body": { "var": "x" }
    });
    assert!(
        matches!(Program::from_json(&json_prog), Err(UcmError::Form(_))),
        "deep nested input type JSON must fail form check"
    );
    assert!(
        matches!(Ty::parse(&deep_ty), Err(UcmError::Type(_))),
        "Ty::parse must reject deeply nested vector types"
    );

    // Every program accepted near the depth limit must round-trip cleanly through JSON.
    let mut ok_lets = String::from("let v0 = 1;\n");
    for i in 1..50 {
        ok_lets.push_str(&format!("let v{i} = v{};\n", i - 1));
    }
    ok_lets.push_str("v49");
    let parsed = load_program(Some(&ok_lets), None).expect("50 lets should parse");
    let roundtrip = Program::from_json(&parsed.to_json()).expect("50 lets must decode from JSON");
    assert_eq!(parsed, roundtrip);
}

#[test]
fn verif06_rounded_money_keeps_trailing_zero_scale() {
    let out = run_ucm(
        "input p: money[EUR];\nround(p * 3, 2, \"half_even\")",
        json!({ "p": "21.50 EUR" }),
        Limits::DEFAULT,
    )
    .expect("rounded money");
    let r = out.result_json();
    assert_eq!(r["type"], "money");
    assert_eq!(r["currency"], "EUR");
    assert_eq!(r["decimal"], "64.50");

    let alloc = run_ucm(
        "allocate(money(\"10.00\", \"EUR\"), 2, 2)",
        json!({}),
        Limits::DEFAULT,
    )
    .expect("allocate");
    let items = alloc.result_json()["items"]
        .as_array()
        .expect("items")
        .clone();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["decimal"], "5.00");
    assert_eq!(items[1]["decimal"], "5.00");
}

#[test]
fn verif03_wall_time_budget_enforced_inside_large_builtin() {
    // With a 0 ms wall-time budget, large range construction must halt with BudgetExceeded.
    let lim = Limits {
        millis: 0,
        ..Limits::DEFAULT
    };
    let err = run_ucm("range(0, 50000)", json!({}), lim)
        .expect_err("zero-ms wall budget must stop large builtin");
    assert!(
        matches!(err, UcmError::BudgetExceeded { .. }),
        "expected budget exceeded, got {err:?}"
    );
}

#[test]
fn verif04_program_input_operation_classification() {
    let cases = [
        ("64.54", false),
        ("money(\"64.54\", \"EUR\")", false),
        (
            "round(money(\"59.70\", \"EUR\") * 0.081, 2, \"half_even\")",
            false,
        ),
        ("input x: decimal;\nx", false),
        ("input x: decimal;\nlet y = x;\ny", false),
        ("input x: decimal;\n64.54", false),
        ("input x: decimal;\nlet _ = x + 1;\n64.54", false),
        ("input x: decimal;\n1 + 2", false),
        ("input p: money[EUR];\nround(p * 3, 2, \"half_even\")", true),
        ("input d: date;\nadd_days(d, 30)", true),
        ("input xs: vector[int];\nmap(xs, x => x + 1)", true),
    ];
    for (src, want) in cases {
        let p = load_program(Some(src), None).expect("parse");
        assert_eq!(
            p.has_input_operation(),
            want,
            "has_input_operation mismatch for: {src}"
        );
    }
}

#[test]
fn track_f_ops_returns_type_error_instead_of_silent_zero() {
    let bad = ops::apply(
        Op::Mul,
        &[
            Value::Money(
                aep_ucm_core::num::rat_int(BigInt::from(10)),
                "EUR".into(),
                None,
            ),
            Value::Text("not-a-number".into()),
        ],
        false,
        false,
        64,
    );
    assert!(
        matches!(bad, Err(UcmError::Type(_))),
        "expected Type error on non-numeric multiply, got {bad:?}"
    );

    let bad_div = ops::apply(
        Op::Div,
        &[
            Value::Money(
                aep_ucm_core::num::rat_int(BigInt::from(10)),
                "EUR".into(),
                None,
            ),
            Value::Bool(true),
        ],
        false,
        false,
        64,
    );
    assert!(
        matches!(bad_div, Err(UcmError::Type(_))),
        "expected Type error on non-numeric divide, got {bad_div:?}"
    );
}
