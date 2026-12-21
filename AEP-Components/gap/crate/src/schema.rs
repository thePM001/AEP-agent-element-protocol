//! Full GAP meta-schema v1.3 runtime validator, `gapdsl` syntax checker and composition verifier.
//!
//! Uses the byte-pinned `gap_schema_profile_v13::SCHEMA_V13_JSON` with Draft 2020-12 JSON Schema
//! validation, `gapdsl::parse` over structured guards and invariants and load-time profile walls.

use crate::gapdsl;
use gap_schema_profile_v13::{compile_guard_wall, read_gap_documents, AdmitWall, SCHEMA_V13_JSON};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// The six native GAP composition types.
pub const COMPOSITION_TYPES: &[&str] = &[
    "atomic",
    "sequence",
    "conditional",
    "loop",
    "parallel",
    "abstraction",
];

/// The five native GAP action types declared in `gap-meta-schema-v1.3.json`.
pub const ACTION_TYPES: &[&str] = &["template", "structured", "code", "reference", "pipeline"];

/// One parsed document from a `.gap` source with its zero-based document index.
#[derive(Clone, Debug, PartialEq)]
pub struct Document {
    pub index: usize,
    pub value: Value,
}

/// One validation finding for a `.gap` source. `document` is `None` for whole-source errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    pub document: Option<usize>,
    pub message: String,
}

/// Full check report for one `.gap` source.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceReport {
    pub instructions: Vec<String>,
    pub skipped: usize,
    pub problems: Vec<Problem>,
}

impl SourceReport {
    pub fn ok(&self) -> bool {
        self.problems.is_empty()
    }
}

/// Cached Draft 2020-12 validator compiled from the pinned GAP v1.3 meta-schema.
static SHARED_VALIDATOR: OnceLock<Result<jsonschema::Validator, String>> = OnceLock::new();

fn shared_validator() -> Result<&'static jsonschema::Validator, String> {
    let res = SHARED_VALIDATOR.get_or_init(|| {
        let schema: Value = serde_json::from_str(SCHEMA_V13_JSON)
            .map_err(|e| format!("embedded GAP meta schema v1.3 is invalid JSON: {e}"))?;
        jsonschema::draft202012::new(&schema)
            .map_err(|e| format!("embedded GAP meta schema v1.3 failed to compile: {e}"))
    });
    match res {
        Ok(v) => Ok(v),
        Err(e) => Err(e.clone()),
    }
}

/// Runtime GAP v1.3 checker.
pub struct GapChecker {
    validator: &'static jsonschema::Validator,
}

impl GapChecker {
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            validator: shared_validator()?,
        })
    }

    /// Return sorted Draft 2020-12 JSON Schema v1.3 errors for one instruction document.
    pub fn schema_errors(&self, instruction: &Value) -> Vec<String> {
        let mut out: Vec<String> = self
            .validator
            .iter_errors(instruction)
            .map(|e| {
                let path = e.instance_path.to_string();
                let at = if path.is_empty() {
                    String::from("/")
                } else {
                    path
                };
                format!("schema {at}: {e}")
            })
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Validate one instruction value against JSON Schema v1.3, load-time walls, `gapdsl` syntax
    /// and structural composition rules.
    pub fn validate_instruction(&self, doc: &Value) -> Vec<String> {
        let mut problems = self.schema_errors(doc);
        problems.extend(load_time_wall_problems(doc));
        problems.extend(composition_problems(doc));
        problems
    }

    /// Validate a complete `.gap` source text (single JSON or multi-document YAML).
    pub fn check_source(&self, source: &str) -> SourceReport {
        let mut report = SourceReport::default();
        let docs = match read_documents(source) {
            Ok(d) => d,
            Err(e) => {
                report.problems.push(Problem {
                    document: None,
                    message: e,
                });
                return report;
            }
        };
        let mut instruction_count = 0usize;
        for doc in &docs {
            if !is_instruction(&doc.value) {
                report.skipped += 1;
                continue;
            }
            instruction_count += 1;
            report.instructions.push(address_of(&doc.value));
            for message in self.validate_instruction(&doc.value) {
                report.problems.push(Problem {
                    document: Some(doc.index),
                    message,
                });
            }
        }
        if instruction_count == 0 {
            report.problems.push(Problem {
                document: None,
                message: String::from(
                    "no GAP instruction document: an instruction has an address object with domain and id",
                ),
            });
        }
        report
    }

    /// Validate a single `.gap` file on disk.
    pub fn check_file(&self, path: &Path) -> Result<SourceReport, String> {
        let source = fs::read_to_string(path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        Ok(self.check_source(&source))
    }
}

/// Validate one parsed GAP v1.3 instruction JSON value using the cached Draft 2020-12 validator,
/// load-time walls, `gapdsl` syntax checks and composition checks.
pub fn validate_instruction_v13(doc: &Value) -> Result<(), Vec<String>> {
    let checker = GapChecker::new().map_err(|e| vec![e])?;
    let problems = checker.validate_instruction(doc);
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// Measure JSON container nesting depth iteratively up to `limit`, returning `Err` once exceeded.
fn check_value_depth(root: &Value, max_depth: usize, label: &str) -> Result<(), String> {
    let mut stack: Vec<(&Value, usize)> = vec![(root, 0)];
    while let Some((node, depth)) = stack.pop() {
        if depth > max_depth {
            return Err(format!(
                "{label} exceeds max JSON nesting depth {max_depth}"
            ));
        }
        match node {
            Value::Array(items) => {
                let next = depth.saturating_add(1);
                if next > max_depth {
                    return Err(format!(
                        "{label} exceeds max JSON nesting depth {max_depth}"
                    ));
                }
                for item in items {
                    if matches!(item, Value::Array(_) | Value::Object(_)) {
                        stack.push((item, next));
                    }
                }
            }
            Value::Object(map) => {
                let next = depth.saturating_add(1);
                if next > max_depth {
                    return Err(format!(
                        "{label} exceeds max JSON nesting depth {max_depth}"
                    ));
                }
                for value in map.values() {
                    if matches!(value, Value::Array(_) | Value::Object(_)) {
                        stack.push((value, next));
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Validate an arbitrary JSON `instance` against a Draft 2020-12 `schema` under explicit
/// serialized byte and container nesting depth caps (reusing the crate's `jsonschema` 0.30 engine).
pub fn validate_draft202012_bounded(
    schema: &Value,
    instance: &Value,
    max_bytes: usize,
    max_depth: usize,
) -> Result<(), Vec<String>> {
    if max_bytes == 0 || max_depth == 0 {
        return Err(vec![String::from(
            "bounded schema validator requires positive max_bytes and max_depth",
        )]);
    }
    if !schema.is_object() {
        return Err(vec![String::from(
            "Draft 2020-12 schema must be a JSON object",
        )]);
    }

    let mut problems = Vec::new();
    match serde_json::to_vec(schema) {
        Ok(bytes) if bytes.len() > max_bytes => {
            problems.push(format!(
                "schema size {} bytes exceeds cap {}",
                bytes.len(),
                max_bytes
            ));
        }
        Ok(_) => {}
        Err(e) => problems.push(format!("schema serialization failed: {e}")),
    }
    match serde_json::to_vec(instance) {
        Ok(bytes) if bytes.len() > max_bytes => {
            problems.push(format!(
                "instance size {} bytes exceeds cap {}",
                bytes.len(),
                max_bytes
            ));
        }
        Ok(_) => {}
        Err(e) => problems.push(format!("instance serialization failed: {e}")),
    }
    if let Err(e) = check_value_depth(schema, max_depth, "schema") {
        problems.push(e);
    }
    if let Err(e) = check_value_depth(instance, max_depth, "instance") {
        problems.push(e);
    }
    if !problems.is_empty() {
        return Err(problems);
    }

    let validator = jsonschema::draft202012::new(schema)
        .map_err(|e| vec![format!("Draft 2020-12 schema failed to compile: {e}")])?;
    let mut errs: Vec<String> = validator
        .iter_errors(instance)
        .map(|e| {
            let path = e.instance_path.to_string();
            let at = if path.is_empty() {
                String::from("/")
            } else {
                path
            };
            format!("schema {at}: {e}")
        })
        .collect();
    errs.sort();
    errs.dedup();
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs)
    }
}

/// Parse a `.gap` source text into documents using the pinned live kernel reader.
pub fn read_documents(source: &str) -> Result<Vec<Document>, String> {
    let mut values = Vec::new();
    let mut err = String::new();
    read_gap_documents(source, &mut values, &mut err);
    if !err.is_empty() {
        return Err(err);
    }
    Ok(values
        .into_iter()
        .enumerate()
        .map(|(index, value)| Document { index, value })
        .collect())
}

/// Return true when `v` carries a non-empty `address.domain` and `address.id`.
pub fn is_instruction(v: &Value) -> bool {
    let address = v.get("address");
    let domain = address
        .and_then(|a| a.get("domain"))
        .and_then(Value::as_str);
    let id = address.and_then(|a| a.get("id")).and_then(Value::as_str);
    matches!((domain, id), (Some(d), Some(i)) if !d.is_empty() && !i.is_empty())
}

/// Return `domain/id` for an instruction document.
pub fn address_of(v: &Value) -> String {
    let domain = v
        .get("address")
        .and_then(|a| a.get("domain"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let id = v
        .get("address")
        .and_then(|a| a.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    format!("{domain}/{id}")
}

/// Check load-time walls (`compile_guard_wall`) and `gapdsl` syntax on `pattern.guard` and
/// `pattern.invariants`.
pub fn load_time_wall_problems(doc: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut guard = AdmitWall::open("");
    compile_guard_wall(doc, &mut guard);
    if guard.closed {
        out.push(format!("wall {} closed: {}", guard.id, guard.reason));
    }
    out.extend(gapdsl_expression_problems(doc));
    out
}

/// Validate structured `gapdsl` expressions in `pattern.guard` and `pattern.invariants`.
pub fn gapdsl_expression_problems(doc: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let Some(pattern) = doc.get("pattern").and_then(Value::as_object) else {
        return out;
    };
    if let Some(guard) = pattern.get("guard").and_then(Value::as_object) {
        check_constraint_gapdsl("pattern.guard", guard, &mut out);
    }
    if let Some(invariants) = pattern.get("invariants").and_then(Value::as_array) {
        for (i, item) in invariants.iter().enumerate() {
            if let Some(obj) = item.as_object() {
                check_constraint_gapdsl(&format!("pattern.invariants[{i}]"), obj, &mut out);
            }
        }
    }
    out
}

fn check_constraint_gapdsl(
    path: &str,
    obj: &serde_json::Map<String, Value>,
    out: &mut Vec<String>,
) {
    let lang = obj.get("lang").and_then(Value::as_str).unwrap_or("gapdsl");
    if lang != "gapdsl" {
        return;
    }
    let Some(expr) = obj.get("expr").and_then(Value::as_str) else {
        return;
    };
    if let Err(err) = gapdsl::parse(expr) {
        out.push(format!("gapdsl {path}: {err}"));
    }
}

fn step_address(step: &Value) -> Option<String> {
    if let Some(s) = step.as_str() {
        return Some(s.to_string());
    }
    let obj = step.as_object()?;
    let domain = obj.get("domain").and_then(Value::as_str)?;
    let id = obj.get("id").and_then(Value::as_str)?;
    Some(format!("{domain}/{id}"))
}

/// Validate structural composition invariants beyond raw JSON Schema, including self-cycle
/// rejection and loop/conditional guard syntax.
pub fn composition_problems(doc: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let Some(comp) = doc.get("composition").and_then(Value::as_object) else {
        return out;
    };
    let self_addr = address_of(doc);
    let comp_type = comp.get("type").and_then(Value::as_str).unwrap_or("");
    if !COMPOSITION_TYPES.contains(&comp_type) {
        out.push(format!("composition: unknown type '{comp_type}'"));
        return out;
    }

    let mut refs = BTreeSet::new();
    if let Some(steps) = comp.get("steps").and_then(Value::as_array) {
        for (i, step) in steps.iter().enumerate() {
            if let Some(s) = step_address(step) {
                if s == self_addr && comp_type != "loop" {
                    out.push(format!(
                        "composition.steps[{i}]: direct self-reference '{s}' is forbidden in '{comp_type}'"
                    ));
                }
                refs.insert(s);
            }
        }
    }
    if let Some(branches) = comp.get("branches").and_then(Value::as_array) {
        for (i, b) in branches.iter().enumerate() {
            if let Some(s) = step_address(b) {
                if s == self_addr {
                    out.push(format!(
                        "composition.branches[{i}]: direct self-reference '{s}' is forbidden in '{comp_type}'"
                    ));
                }
                refs.insert(s);
            }
        }
    }
    if comp_type == "loop" {
        if let Some(max_iter) = comp.get("max_iterations").and_then(Value::as_i64) {
            if max_iter <= 0 {
                out.push(String::from("composition.max_iterations must be positive"));
            }
        }
        if let Some(cond) = comp.get("condition").and_then(Value::as_str) {
            if !cond.trim().is_empty() {
                if let Err(err) = gapdsl::parse(cond) {
                    out.push(format!("composition.condition: {err}"));
                }
            }
        }
    }
    if comp_type == "conditional" {
        if let Some(cond) = comp.get("condition").and_then(Value::as_str) {
            if !cond.trim().is_empty() {
                if let Err(err) = gapdsl::parse(cond) {
                    out.push(format!("composition.condition: {err}"));
                }
            }
        }
    }
    let _ = refs;
    out
}

/// Walk files or directories and return sorted `.gap` file paths.
pub fn collect_gap_files(paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    for p in paths {
        collect_one(p, &mut out)?;
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn collect_one(path: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if path.is_file() {
        out.push(path.to_path_buf());
        return Ok(());
    }
    if path.is_dir() {
        let mut entries: Vec<PathBuf> = fs::read_dir(path)
            .map_err(|e| format!("failed to read directory {}: {e}", path.display()))?
            .filter_map(|e| e.ok().map(|ent| ent.path()))
            .collect();
        entries.sort();
        for entry in entries {
            if entry.is_dir() {
                collect_one(&entry, out)?;
            } else if entry.extension().and_then(|e| e.to_str()) == Some("gap") {
                out.push(entry);
            }
        }
        return Ok(());
    }
    Err(format!("path does not exist: {}", path.display()))
}
