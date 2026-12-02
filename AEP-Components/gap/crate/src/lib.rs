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
    is_instruction, load_time_wall_problems, read_documents, validate_instruction_v13, Document,
    GapChecker, Problem, SourceReport, ACTION_TYPES, COMPOSITION_TYPES,
};

use serde_json::Value as JsonValue;

/// Crate version aligned with the AEP 2.9 release.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Populate a `gapdsl::EvalContext` from a JSON object, recursively flattening nested object keys
/// into dotted paths (e.g. `event.risk_score`).
pub fn eval_context_from_json(root: &JsonValue) -> EvalContext {
    let mut ctx = EvalContext::new();
    if let Some(obj) = root.as_object() {
        for (k, v) in obj {
            bind_json_value(&mut ctx, k, v, 0);
        }
    }
    ctx
}

fn bind_json_value(ctx: &mut EvalContext, prefix: &str, value: &JsonValue, depth: usize) {
    if depth > 16 {
        return;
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
                ctx.bind(prefix, GapDslValue::Float(f));
            }
        }
        JsonValue::String(s) => {
            ctx.bind(prefix, GapDslValue::Str(s.clone()));
        }
        JsonValue::Array(items) => {
            let mut list = Vec::with_capacity(items.len());
            for item in items {
                if let Some(v) = json_to_gapdsl_value(item, depth + 1) {
                    list.push(v);
                }
            }
            ctx.bind(prefix, GapDslValue::List(list));
        }
        JsonValue::Object(map) => {
            for (k, v) in map {
                let next = format!("{prefix}.{k}");
                bind_json_value(ctx, &next, v, depth + 1);
            }
        }
    }
}

fn json_to_gapdsl_value(value: &JsonValue, depth: usize) -> Option<GapDslValue> {
    if depth > 16 {
        return None;
    }
    match value {
        JsonValue::Null => Some(GapDslValue::Null),
        JsonValue::Bool(b) => Some(GapDslValue::Bool(*b)),
        JsonValue::Number(n) => {
            if let Some(i) = n.as_i64() {
                Some(GapDslValue::Int(i))
            } else {
                n.as_f64().map(GapDslValue::Float)
            }
        }
        JsonValue::String(s) => Some(GapDslValue::Str(s.clone())),
        JsonValue::Array(items) => {
            let mut list = Vec::with_capacity(items.len());
            for item in items {
                list.push(json_to_gapdsl_value(item, depth + 1)?);
            }
            Some(GapDslValue::List(list))
        }
        JsonValue::Object(_) => None,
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
