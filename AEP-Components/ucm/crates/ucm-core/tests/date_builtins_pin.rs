use aep_ucm_core::value::parse_input;
use aep_ucm_core::{evaluate, load_program, Library, Limits, Result, Ty};
use serde_json::{json, Value as J};

fn run_ucm(src: &str, inputs: J) -> Result<J> {
    let lib = Library::builtin()?;
    let prog = load_program(Some(src), None)?;
    let out = evaluate(&prog, &inputs, Limits::DEFAULT, &lib)?;
    Ok(out.result_json())
}

#[test]
fn date_value_json_and_parse_input_pin() -> Result<()> {
    let parsed = parse_input(&Ty::Date, &json!("2026-11-07"))?;
    assert_eq!(
        parsed.to_json(),
        json!({ "type": "date", "value": "2026-11-07" })
    );
    assert!(parse_input(&Ty::Date, &json!("2026-02-29")).is_err());
    assert!(parse_input(&Ty::Date, &json!("not-a-date")).is_err());
    Ok(())
}

#[test]
fn every_date_and_time_builtin_is_pinned() -> Result<()> {
    assert_eq!(
        run_ucm(r#"date("2026-11-07")"#, json!({}))?,
        json!({ "type": "date", "value": "2026-11-07" })
    );
    assert_eq!(
        run_ucm("date(2026, 11, 7)", json!({}))?,
        json!({ "type": "date", "value": "2026-11-07" })
    );
    assert_eq!(
        run_ucm(r#"year(date("2026-11-07"))"#, json!({}))?,
        json!({ "type": "int", "value": "2026" })
    );
    assert_eq!(
        run_ucm(r#"month(date("2026-11-07"))"#, json!({}))?,
        json!({ "type": "int", "value": "11" })
    );
    assert_eq!(
        run_ucm(r#"day(date("2026-11-07"))"#, json!({}))?,
        json!({ "type": "int", "value": "7" })
    );
    // 2026-11-07 is Saturday (ISO weekday 6).
    assert_eq!(
        run_ucm(r#"weekday(date("2026-11-07"))"#, json!({}))?,
        json!({ "type": "int", "value": "6" })
    );
    // 2026-11-07 is ordinal day 311; 2028-12-31 is 366.
    assert_eq!(
        run_ucm(r#"day_of_year(date("2026-11-07"))"#, json!({}))?,
        json!({ "type": "int", "value": "311" })
    );
    assert_eq!(
        run_ucm(r#"day_of_year(date("2028-12-31"))"#, json!({}))?,
        json!({ "type": "int", "value": "366" })
    );
    assert_eq!(
        run_ucm(r#"add_days(date("2026-11-07"), 30)"#, json!({}))?,
        json!({ "type": "date", "value": "2026-12-07" })
    );
    assert_eq!(
        run_ucm(r#"add_months(date("2026-01-31"), 1)"#, json!({}))?,
        json!({ "type": "date", "value": "2026-02-28" })
    );
    assert_eq!(
        run_ucm(
            r#"days_between(date("2026-01-01"), date("2026-11-07"))"#,
            json!({})
        )?,
        json!({ "type": "int", "value": "310" })
    );
    assert_eq!(
        run_ucm("is_leap_year(2028)", json!({}))?,
        json!({ "type": "bool", "value": "true" })
    );
    assert_eq!(
        run_ucm("is_leap_year(2026)", json!({}))?,
        json!({ "type": "bool", "value": "false" })
    );
    assert_eq!(
        run_ucm(
            r#"local_date(instant_utc("2026-11-07T23:30:00Z"), "Asia/Tokyo")"#,
            json!({})
        )?,
        json!({ "type": "date", "value": "2026-11-08" })
    );
    assert_eq!(
        run_ucm(
            r#"local_text(instant("2026-03-29T03:30", "Europe/Zurich"), "America/New_York")"#,
            json!({})
        )?,
        json!({ "type": "text", "value": "2026-03-28T21:30:00-04:00" })
    );
    assert_eq!(
        run_ucm(
            "input d: date;\nadd_days(d, 1)",
            json!({ "d": "2026-11-07" })
        )?,
        json!({ "type": "date", "value": "2026-11-08" })
    );
    Ok(())
}
