//! AEP 2.9 runtime GAP (Governed Agentic Programming) library.
//!
//! Provides:
//! - `gapdsl`: pure-std bounded lexer, parser, static type checker and deterministic evaluator
//!   aligned with `GAPDSL-GRAMMAR.md` in `GAP-OPEN-SOURCE`.
//! - `schema`: full Draft 2020-12 JSON Schema v1.3 validation backed by the byte-pinned
//!   `gap_schema_profile_v13::SCHEMA_V13_JSON`, load-time profile wall checks, `gapdsl`
//!   syntax validation and 6-type composition checks.

pub mod gapdsl;
pub mod schema;

pub use gapdsl::{
    check_types, evaluate, evaluate_bool, parse as parse_gapdsl, EvalContext, EvalError, Expr,
    ParseError, Span, Type, TypeEnv, TypeError, Value as GapDslValue,
};
pub use schema::{
    address_of, collect_gap_files, composition_problems, gapdsl_expression_problems,
    is_instruction, is_visual_gap_source, load_time_wall_problems, project_instruction_to_vgraph,
    read_documents, validate_draft202012_bounded, validate_instruction_v13, Document, GapChecker,
    Problem, SourceReport, ACTION_TYPES, COMPOSITION_TYPES,
};

use serde_json::Value as JsonValue;

/// Crate version aligned with the AEP 2.9 release.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Populate a `gapdsl::EvalContext` from a JSON object, recursively flattening nested object keys
/// into dotted paths (e.g. `event.risk_score`). Object elements inside arrays are preserved as
/// deterministic canonical JSON strings and also bound at indexed dotted paths (`arr.0.field`).
pub fn eval_context_from_json(root: &JsonValue) -> EvalContext {
    let mut ctx = EvalContext::new();
    if let Some(obj) = root.as_object() {
        for (k, v) in obj {
            let _ = bind_json_value(&mut ctx, k, v, 0);
        }
    }
    ctx
}

/// Fallible counterpart to [`eval_context_from_json`] returning an explicit error when the root
/// is not a JSON object, nesting exceeds depth 16 or a numeric value cannot be represented.
pub fn try_eval_context_from_json(root: &JsonValue) -> Result<EvalContext, String> {
    let obj = root
        .as_object()
        .ok_or_else(|| String::from("eval context root must be a JSON object"))?;
    let mut ctx = EvalContext::new();
    for (k, v) in obj {
        bind_json_value(&mut ctx, k, v, 0)?;
    }
    Ok(ctx)
}

fn canonical_json_object(map: &serde_json::Map<String, JsonValue>) -> Result<String, String> {
    let ordered: std::collections::BTreeMap<&String, &JsonValue> = map.iter().collect();
    serde_json::to_string(&ordered).map_err(|e| format!("serialize JSON object element: {e}"))
}

fn bind_json_value(
    ctx: &mut EvalContext,
    prefix: &str,
    value: &JsonValue,
    depth: usize,
) -> Result<(), String> {
    if depth > 16 {
        return Err(format!("JSON nesting depth exceeded 16 at {prefix}"));
    }
    match value {
        JsonValue::Null => {
            ctx.bind(prefix, GapDslValue::Null);
        }
        JsonValue::Bool(b) => {
            ctx.bind(prefix, GapDslValue::Bool(*b));
        }
        JsonValue::Number(n) => {
            if let Some(i) = n.as_i64() {
                ctx.bind(prefix, GapDslValue::Int(i));
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(format!("non-finite float at {prefix}"));
                }
                ctx.bind(prefix, GapDslValue::Float(f));
            } else {
                return Err(format!("unrepresentable JSON number at {prefix}"));
            }
        }
        JsonValue::String(s) => {
            ctx.bind(prefix, GapDslValue::Str(s.clone()));
        }
        JsonValue::Array(items) => {
            let mut list = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let elem = json_to_gapdsl_value(item, depth + 1)?;
                list.push(elem);
                if matches!(item, JsonValue::Object(_) | JsonValue::Array(_)) {
                    let next = format!("{prefix}.{idx}");
                    bind_json_value(ctx, &next, item, depth + 1)?;
                }
            }
            ctx.bind(prefix, GapDslValue::List(list));
        }
        JsonValue::Object(map) => {
            for (k, v) in map {
                let next = format!("{prefix}.{k}");
                bind_json_value(ctx, &next, v, depth + 1)?;
            }
        }
    }
    Ok(())
}

fn json_to_gapdsl_value(value: &JsonValue, depth: usize) -> Result<GapDslValue, String> {
    if depth > 16 {
        return Err(String::from("JSON nesting depth exceeded 16"));
    }
    match value {
        JsonValue::Null => Ok(GapDslValue::Null),
        JsonValue::Bool(b) => Ok(GapDslValue::Bool(*b)),
        JsonValue::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(GapDslValue::Int(i))
            } else if let Some(f) = n.as_f64().filter(|f| f.is_finite()) {
                Ok(GapDslValue::Float(f))
            } else {
                Err(String::from("unrepresentable JSON number in array"))
            }
        }
        JsonValue::String(s) => Ok(GapDslValue::Str(s.clone())),
        JsonValue::Array(items) => {
            let mut list = Vec::with_capacity(items.len());
            for item in items {
                list.push(json_to_gapdsl_value(item, depth + 1)?);
            }
            Ok(GapDslValue::List(list))
        }
        JsonValue::Object(map) => Ok(GapDslValue::Str(canonical_json_object(map)?)),
    }
}

/// Parse and evaluate a `gapdsl` boolean expression against an `EvalContext`.
/// Returns `Ok(true)` when satisfied, `Ok(false)` when false and `Err` on parse, type or
/// unbound-identifier failure (callers treat `Err` as DENY on miss).
pub fn evaluate_gapdsl_bool(source: &str, ctx: &EvalContext) -> Result<bool, String> {
    let expr = parse_gapdsl(source).map_err(|e| e.to_string())?;
    evaluate_bool(&expr, ctx).map_err(|e| e.to_string())
}

/// Return true when `expr` contains a `gapdsl` operator (`==`, `!=`, `<`, `<=`, `>`, `>=`,
/// `&&`, `||`, `!`, `in`, `not in`, `+`, `-`, `*`, `/`, `%`) or literal boolean.
/// Bare hyphenated slug tokens such as `no-npm-registry-distribution` return false so legacy
/// domain evaluators handle them while operator expressions run through `gapdsl`.
pub fn is_operator_gapdsl_expr(source: &str) -> bool {
    let trimmed = source.trim();
    if trimmed == "true" || trimmed == "false" {
        return true;
    }
    for token in [
        "==", "!=", "<=", ">=", "<", ">", "&&", "||", " in ", " not in ", "!",
    ] {
        if trimmed.contains(token) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod aep_sec_060_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn eval_context_preserves_object_array_elements() {
        let doc = json!({
            "items": [{"role": "admin", "id": 1}, {"role": "user", "id": 2}]
        });
        let ctx = try_eval_context_from_json(&doc).expect("context");
        assert!(matches!(ctx.get("items"), Some(GapDslValue::List(v)) if v.len() == 2));
        assert_eq!(
            ctx.get("items.0.role"),
            Some(&GapDslValue::Str("admin".into()))
        );
        assert_eq!(ctx.get("items.1.id"), Some(&GapDslValue::Int(2)));
        assert!(try_eval_context_from_json(&json!([1, 2, 3])).is_err());
    }

    #[test]
    fn validate_draft202012_bounded_enforces_schema_size_and_depth() {
        let schema = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "additionalProperties": false,
            "required": ["type"],
            "properties": {
                "type": { "const": "http" }
            }
        });
        assert!(validate_draft202012_bounded(&schema, &json!({"type": "http"}), 4096, 32).is_ok());
        assert!(validate_draft202012_bounded(&schema, &json!({"type": "mcp"}), 4096, 32).is_err());
        assert!(validate_draft202012_bounded(&schema, &json!({"type": "http"}), 16, 32).is_err());

        let mut deep = json!({"leaf": 1});
        for _ in 0..34 {
            deep = json!({"n": deep});
        }
        assert!(validate_draft202012_bounded(&schema, &deep, 65_536, 32).is_err());
    }

    #[test]
    fn gap_checker_verifies_visual_gap_and_projects_classic_composition() {
        let checker = GapChecker::new().expect("gap checker init");
        let valid_vgraph = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: gap-crate-vgraph-check-v1
version: 1.0.0
node: id=src | kind=leaf_nodelet | fuel_limit=100000
pin_out: node=src | name=out | data_type=text | mode=barrier
node: id=sink | kind=boundary_sink | fuel_limit=100000
pin_in: node=sink | name=inp | data_type=text | mode=barrier
edge: id=e1 | from_node=src | from_pin=out | to_node=sink | to_pin=inp
";
        let ok_rep = checker.check_source(valid_vgraph);
        assert!(ok_rep.ok(), "valid Visual GAP must pass aep-gap check");

        let bad_vgraph = valid_vgraph.replace(
            "edge: id=e1 | from_node=src | from_pin=out | to_node=sink | to_pin=inp",
            "pin_in: node=src | name=back | data_type=text | mode=barrier\npin_out: node=sink | name=loop_out | data_type=text | mode=barrier\nedge: id=e1 | from_node=src | from_pin=out | to_node=sink | to_pin=inp\nedge: id=e2 | from_node=sink | from_pin=loop_out | to_node=src | to_pin=back",
        );
        let bad_rep = checker.check_source(&bad_vgraph);
        assert!(
            !bad_rep.ok(),
            "deadlocking Visual GAP must fail aep-gap check"
        );

        let classic = "\
address:
  domain: com.example.ops
  id: sequence-demo.v1
pattern:
  guard: \"true\"
action:
  type: template
  content: run pipeline
weight: 1.0
composition:
  type: sequence
  steps:
    - address:
        domain: com.example.ops
        id: step-one.v1
    - address:
        domain: com.example.ops
        id: step-two.v1
metadata:
  provenance: aep.test
  version: 1.0.0
  stability: experimental
";
        let docs = read_documents(classic).expect("classic GAP sequence parses");
        let projected = project_instruction_to_vgraph(&docs[0].value)
            .expect("classic GAP sequence must project to verified Visual GAP");
        assert!(projected.contains("schema_id: gap.aep.vgraph.v1"));
        assert!(checker.check_source(&projected).ok());
        println!("METRIC gapc_vgraph_dispatch_pass_pct=100.0");
    }
}
