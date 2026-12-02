//! Deterministic pure-Rust JSON Schema validator for UCB Reverse-API delegation
//! (Paper 005 and UCB Security Grading Notes, AEP29-UCB-002).
//!
//! Evaluates schema constraints in collect-all mode with bounded recursion depth
//! so external model outputs cannot bypass structural contracts or exhaust stack.

use aep_wall_set_backpressure::{ClosedWall, DenyReport, CLASS_STRUCTURAL};
use serde_json::Value;

/// Maximum recursion depth for schema and value traversal.
pub const MAX_SCHEMA_DEPTH: usize = 32;

/// Maximum collected violations per validation pass.
const MAX_VIOLATIONS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaViolation {
    pub path: String,
    pub message: String,
}

/// Validate that a caller-supplied schema is a well-formed JSON object or boolean
/// within recursion depth bounds.
pub fn validate_schema_definition(schema: &Value) -> Result<(), String> {
    if !schema.is_object() && !schema.is_boolean() {
        return Err(String::from("schema must be a JSON object or boolean"));
    }
    check_depth(schema, 0)
}

fn check_depth(value: &Value, depth: usize) -> Result<(), String> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err(format!(
            "schema nesting depth exceeds maximum of {MAX_SCHEMA_DEPTH}"
        ));
    }
    match value {
        Value::Array(arr) => {
            for item in arr {
                check_depth(item, depth + 1)?;
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                check_depth(v, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Validate `instance` against `schema` in collect-all mode.
pub fn validate_json_schema(schema: &Value, instance: &Value) -> Result<(), Vec<SchemaViolation>> {
    if let Err(msg) = validate_schema_definition(schema) {
        return Err(vec![SchemaViolation {
            path: String::from("$"),
            message: msg,
        }]);
    }
    let mut out = Vec::new();
    validate_node(schema, instance, "$", 0, &mut out);
    if out.is_empty() {
        Ok(())
    } else {
        Err(out)
    }
}

/// Convert collected schema violations into a kernel-shape `DenyReport`.
pub fn schema_violations_to_deny(violations: &[SchemaViolation]) -> DenyReport {
    let closed: Vec<ClosedWall> = violations
        .iter()
        .map(|v| {
            ClosedWall::with_class(
                "ucb.delegate.schema",
                format!("{}: {}", v.path, v.message),
                CLASS_STRUCTURAL,
            )
        })
        .collect();
    let summary = violations
        .first()
        .map(|v| {
            format!(
                "delegate output failed JSON schema at {}: {}",
                v.path, v.message
            )
        })
        .unwrap_or_else(|| String::from("delegate output failed JSON schema"));
    DenyReport::from_error_and_closed(&summary, &closed)
}

fn push_violation(out: &mut Vec<SchemaViolation>, path: &str, message: impl Into<String>) {
    if out.len() < MAX_VIOLATIONS {
        out.push(SchemaViolation {
            path: path.to_string(),
            message: message.into(),
        });
    }
}

fn value_matches_type(value: &Value, ty: &str) -> bool {
    match ty {
        "null" => value.is_null(),
        "boolean" => value.is_boolean(),
        "integer" => match value.as_i64() {
            Some(_) => true,
            None => match value.as_u64() {
                Some(_) => true,
                None => value
                    .as_f64()
                    .is_some_and(|f| f.is_finite() && f.fract() == 0.0),
            },
        },
        "number" => value.is_number(),
        "string" => value.is_string(),
        "array" => value.is_array(),
        "object" => value.is_object(),
        _ => false,
    }
}

fn validate_node(
    schema: &Value,
    instance: &Value,
    path: &str,
    depth: usize,
    out: &mut Vec<SchemaViolation>,
) {
    if out.len() >= MAX_VIOLATIONS {
        return;
    }
    if depth > MAX_SCHEMA_DEPTH {
        push_violation(
            out,
            path,
            format!("instance or schema depth exceeded {MAX_SCHEMA_DEPTH}"),
        );
        return;
    }
    if let Some(b) = schema.as_bool() {
        if !b {
            push_violation(out, path, "disallowed by false schema");
        }
        return;
    }
    let Some(obj) = schema.as_object() else {
        push_violation(out, path, "invalid non-object schema");
        return;
    };

    if let Some(expected_type) = obj.get("type") {
        let matched = match expected_type {
            Value::String(t) => value_matches_type(instance, t),
            Value::Array(arr) => arr
                .iter()
                .filter_map(Value::as_str)
                .any(|t| value_matches_type(instance, t)),
            _ => false,
        };
        if !matched {
            push_violation(out, path, format!("expected type {expected_type}"));
        }
    }

    if let Some(allowed) = obj.get("enum").and_then(Value::as_array) {
        if !allowed.iter().any(|candidate| candidate == instance) {
            push_violation(out, path, "value is not in enum");
        }
    }

    if let Some(expected_const) = obj.get("const") {
        if instance != expected_const {
            push_violation(out, path, "value does not match const");
        }
    }

    if let Some(s) = instance.as_str() {
        let char_len = s.chars().count();
        if let Some(min) = obj.get("minLength").and_then(Value::as_u64) {
            if (char_len as u64) < min {
                push_violation(
                    out,
                    path,
                    format!("string length {char_len} < minLength {min}"),
                );
            }
        }
        if let Some(max) = obj.get("maxLength").and_then(Value::as_u64) {
            if (char_len as u64) > max {
                push_violation(
                    out,
                    path,
                    format!("string length {char_len} > maxLength {max}"),
                );
            }
        }
    }

    if let Some(n) = instance.as_f64() {
        if let Some(min) = obj.get("minimum").and_then(Value::as_f64) {
            if n < min {
                push_violation(out, path, format!("number {n} < minimum {min}"));
            }
        }
        if let Some(max) = obj.get("maximum").and_then(Value::as_f64) {
            if n > max {
                push_violation(out, path, format!("number {n} > maximum {max}"));
            }
        }
        if let Some(min) = obj.get("exclusiveMinimum").and_then(Value::as_f64) {
            if n <= min {
                push_violation(out, path, format!("number {n} <= exclusiveMinimum {min}"));
            }
        }
        if let Some(max) = obj.get("exclusiveMaximum").and_then(Value::as_f64) {
            if n >= max {
                push_violation(out, path, format!("number {n} >= exclusiveMaximum {max}"));
            }
        }
    }

    if let Some(arr) = instance.as_array() {
        if let Some(min) = obj.get("minItems").and_then(Value::as_u64) {
            if (arr.len() as u64) < min {
                push_violation(
                    out,
                    path,
                    format!("array len {} < minItems {min}", arr.len()),
                );
            }
        }
        if let Some(max) = obj.get("maxItems").and_then(Value::as_u64) {
            if (arr.len() as u64) > max {
                push_violation(
                    out,
                    path,
                    format!("array len {} > maxItems {max}", arr.len()),
                );
            }
        }
        if obj.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
            'outer: for i in 0..arr.len() {
                for j in (i + 1)..arr.len() {
                    if arr[i] == arr[j] {
                        push_violation(out, path, "array contains duplicate items");
                        break 'outer;
                    }
                }
            }
        }
        let prefix_len = if let Some(prefix) = obj.get("prefixItems").and_then(Value::as_array) {
            for (idx, (sub, item)) in prefix.iter().zip(arr.iter()).enumerate() {
                let child = format!("{path}[{idx}]");
                validate_node(sub, item, &child, depth + 1, out);
            }
            prefix.len()
        } else {
            0
        };
        if let Some(items_schema) = obj.get("items") {
            for (idx, item) in arr.iter().enumerate().skip(prefix_len) {
                let child = format!("{path}[{idx}]");
                validate_node(items_schema, item, &child, depth + 1, out);
            }
        }
    }

    if let Some(map) = instance.as_object() {
        if let Some(min) = obj.get("minProperties").and_then(Value::as_u64) {
            if (map.len() as u64) < min {
                push_violation(
                    out,
                    path,
                    format!("object keys {} < minProperties {min}", map.len()),
                );
            }
        }
        if let Some(max) = obj.get("maxProperties").and_then(Value::as_u64) {
            if (map.len() as u64) > max {
                push_violation(
                    out,
                    path,
                    format!("object keys {} > maxProperties {max}", map.len()),
                );
            }
        }
        if let Some(required) = obj.get("required").and_then(Value::as_array) {
            for req_key in required.iter().filter_map(Value::as_str) {
                if !map.contains_key(req_key) {
                    push_violation(out, path, format!("missing required property '{req_key}'"));
                }
            }
        }
        let props = obj.get("properties").and_then(Value::as_object);
        let additional = obj.get("additionalProperties");
        for (k, v) in map {
            let child = format!("{path}.{k}");
            if let Some(sub) = props.and_then(|p| p.get(k)) {
                validate_node(sub, v, &child, depth + 1, out);
            } else if let Some(add_schema) = additional {
                validate_node(add_schema, v, &child, depth + 1, out);
            }
        }
    }

    if let Some(all_of) = obj.get("allOf").and_then(Value::as_array) {
        for sub in all_of {
            validate_node(sub, instance, path, depth + 1, out);
        }
    }
    if let Some(any_of) = obj.get("anyOf").and_then(Value::as_array) {
        let ok = any_of.iter().any(|sub| {
            let mut probe = Vec::new();
            validate_node(sub, instance, path, depth + 1, &mut probe);
            probe.is_empty()
        });
        if !ok {
            push_violation(out, path, "value did not match anyOf branch");
        }
    }
    if let Some(one_of) = obj.get("oneOf").and_then(Value::as_array) {
        let matches = one_of
            .iter()
            .filter(|sub| {
                let mut probe = Vec::new();
                validate_node(sub, instance, path, depth + 1, &mut probe);
                probe.is_empty()
            })
            .count();
        if matches != 1 {
            push_violation(
                out,
                path,
                format!("value matched {matches} branches of oneOf (expected 1)"),
            );
        }
    }
    if let Some(not_schema) = obj.get("not") {
        let mut probe = Vec::new();
        validate_node(not_schema, instance, path, depth + 1, &mut probe);
        if probe.is_empty() {
            push_violation(out, path, "value matched disallowed 'not' schema");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn validates_required_types_additional_properties_and_bounds() {
        let schema = json!({
            "type": "object",
            "required": ["answer", "confidence"],
            "additionalProperties": false,
            "properties": {
                "answer": { "type": "string", "minLength": 2, "maxLength": 40 },
                "confidence": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                "tags": { "type": "array", "items": { "type": "string" }, "maxItems": 3 }
            }
        });

        let good = json!({"answer": "verified", "confidence": 0.9, "tags": ["a", "b"]});
        assert!(validate_json_schema(&schema, &good).is_ok());

        let wrong_key = json!({"wrong_key": 1});
        let errs = validate_json_schema(&schema, &wrong_key).unwrap_err();
        assert!(errs
            .iter()
            .any(|e| e.message.contains("missing required property 'answer'")));
        assert!(errs
            .iter()
            .any(|e| e.message.contains("missing required property 'confidence'")));
        assert!(errs.iter().any(|e| e.path == "$.wrong_key"));

        let out_of_range = json!({"answer": "x", "confidence": 1.5, "tags": ["a", "b", "c", "d"]});
        let errs = validate_json_schema(&schema, &out_of_range).unwrap_err();
        assert_eq!(errs.len(), 3, "{errs:?}");
    }

    #[test]
    fn enforces_combinators_and_depth_limit() {
        let schema = json!({
            "oneOf": [
                { "type": "object", "required": ["ok"], "properties": { "ok": { "const": true } } },
                { "type": "object", "required": ["code"], "properties": { "code": { "type": "integer" } } }
            ]
        });
        assert!(validate_json_schema(&schema, &json!({"ok": true})).is_ok());
        assert!(validate_json_schema(&schema, &json!({"ok": true, "code": 2})).is_err());

        let mut deep = json!({"type": "string"});
        for _ in 0..40 {
            deep = json!({"properties": {"a": deep}});
        }
        assert!(validate_schema_definition(&deep).is_err());
    }
}
