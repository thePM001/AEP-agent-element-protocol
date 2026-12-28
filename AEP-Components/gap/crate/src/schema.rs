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

    /// Validate a complete `.gap` source text (classic YAML/JSON GAP v1.3 or Visual GAP `gap.aep.vgraph.v1`).
    pub fn check_source(&self, source: &str) -> SourceReport {
        if is_visual_gap_source(source) {
            return check_visual_gap_source(source);
        }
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

/// Return true when a `.gap` source declares Visual GAP (`schema_id: gap.aep.vgraph.v1`).
pub fn is_visual_gap_source(source: &str) -> bool {
    let trimmed = source.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return false;
    }
    trimmed
        .lines()
        .take(16)
        .any(|line| line.trim() == format!("schema_id: {}", aep_vgraph_ir::VGRAPH_SCHEMA_ID))
}

fn check_visual_gap_source(source: &str) -> SourceReport {
    let mut report = SourceReport::default();
    let topo = match aep_vgraph_ir::parse_topology_gap(source) {
        Ok(t) => t,
        Err(e) => {
            report.problems.push(Problem {
                document: Some(0),
                message: format!("visual gap parse error: {e}"),
            });
            return report;
        }
    };
    match aep_vgraph_ir::verify_topology_collect_all(&topo) {
        Ok(verified) => {
            report
                .instructions
                .push(format!("vgraph:{}", verified.topology.header.topology_id));
        }
        Err(errs) => {
            for e in errs {
                report.problems.push(Problem {
                    document: Some(0),
                    message: format!("visual gap verify error: {e}"),
                });
            }
        }
    }
    report
}

fn sanitize_vgraph_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "unit".to_string()
    } else {
        trimmed
    }
}

/// Deterministically project a classic GAP v1.3 instruction (`atomic`, `sequence`, `conditional`,
/// `loop`, `parallel` or `abstraction`) into a canonical verified Visual GAP (`gap.aep.vgraph.v1`)
/// topology string.
pub fn project_instruction_to_vgraph(doc: &Value) -> Result<String, String> {
    let addr = address_of(doc);
    let topo_id = format!("projected-{}", sanitize_vgraph_ident(&addr));
    let comp_type = doc
        .get("composition")
        .and_then(|c| c.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("atomic");

    let mut out = String::new();
    out.push_str(&format!("schema_id: {}\n", aep_vgraph_ir::VGRAPH_SCHEMA_ID));
    out.push_str(&format!("kind: {}\n", aep_vgraph_ir::VGRAPH_KIND));
    out.push_str(&format!("format: {}\n", aep_vgraph_ir::VGRAPH_FORMAT));
    out.push_str("json: prohibited\n");
    out.push_str(&format!("topology_id: {topo_id}\n"));
    out.push_str("version: 1.0.0\n");

    match comp_type {
        "sequence" => {
            let steps = doc
                .get("composition")
                .and_then(|c| c.get("steps"))
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if steps.is_empty() {
                out.push_str(
                    "node: id=step_0 | kind=leaf_nodelet | fuel_limit=250000 | x=420 | y=280\n",
                );
                out.push_str(
                    "pin_out: node=step_0 | name=out | data_type=structured | mode=barrier\n",
                );
            } else {
                for (i, step) in steps.iter().enumerate() {
                    let label = step
                        .get("address")
                        .and_then(|a| a.get("id"))
                        .and_then(Value::as_str)
                        .map(sanitize_vgraph_ident)
                        .unwrap_or_else(|| format!("step_{i}"));
                    let id = format!("s{i}_{label}");
                    let x = 220 + i * 260;
                    out.push_str(&format!(
                        "node: id={id} | kind=leaf_nodelet | component_ref=gap:{label} | fuel_limit=250000 | x={x} | y=280\n"
                    ));
                    if i > 0 {
                        out.push_str(&format!(
                            "pin_in: node={id} | name=inp | data_type=structured | mode=barrier\n"
                        ));
                    }
                    out.push_str(&format!(
                        "pin_out: node={id} | name=out | data_type=structured | mode=barrier\n"
                    ));
                    if i > 0 {
                        let prev_label = steps[i - 1]
                            .get("address")
                            .and_then(|a| a.get("id"))
                            .and_then(Value::as_str)
                            .map(sanitize_vgraph_ident)
                            .unwrap_or_else(|| format!("step_{}", i - 1));
                        let prev_id = format!("s{}_{prev_label}", i - 1);
                        out.push_str(&format!(
                            "edge: id=e_seq_{i} | from_node={prev_id} | from_pin=out | to_node={id} | to_pin=inp\n"
                        ));
                    }
                }
            }
        }
        "parallel" => {
            let branches = doc
                .get("composition")
                .and_then(|c| c.get("branches"))
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            out.push_str(
                "node: id=fanout | kind=leaf_nodelet | fuel_limit=150000 | x=220 | y=300\n",
            );
            out.push_str(
                "pin_out: node=fanout | name=dispatch | data_type=structured | mode=stream\n",
            );
            out.push_str(
                "node: id=merge_sink | kind=boundary_sink | fuel_limit=150000 | x=980 | y=300\n",
            );
            let count = branches.len().max(2);
            for i in 0..count {
                let id = format!("branch_{i}");
                let y = 160 + i * 140;
                out.push_str(&format!(
                    "node: id={id} | kind=leaf_nodelet | fuel_limit=250000 | x=600 | y={y}\n"
                ));
                out.push_str(&format!(
                    "pin_in: node={id} | name=inp | data_type=structured | mode=stream\n"
                ));
                out.push_str(&format!(
                    "pin_out: node={id} | name=res | data_type=receipt | mode=barrier\n"
                ));
                out.push_str(&format!(
                    "pin_in: node=merge_sink | name=in_{i} | data_type=receipt | mode=barrier\n"
                ));
                out.push_str(&format!(
                    "edge: id=e_fan_{i} | from_node=fanout | from_pin=dispatch | to_node={id} | to_pin=inp\n"
                ));
                out.push_str(&format!(
                    "edge: id=e_join_{i} | from_node={id} | from_pin=res | to_node=merge_sink | to_pin=in_{i}\n"
                ));
            }
        }
        "loop" => {
            let max_iter = doc
                .get("composition")
                .and_then(|c| c.get("max_iterations"))
                .and_then(Value::as_u64)
                .unwrap_or(8)
                .max(1);
            out.push_str(&format!(
                "node: id=loop_body | kind=leaf_nodelet | fuel_limit=300000 | max_iterations={max_iter} | x=480 | y=280\n"
            ));
            out.push_str(
                "pin_in: node=loop_body | name=state_in | data_type=structured | mode=stream\n",
            );
            out.push_str(
                "pin_out: node=loop_body | name=state_out | data_type=structured | mode=stream\n",
            );
            out.push_str(
                "node: id=loop_check | kind=leaf_nodelet | fuel_limit=150000 | x=820 | y=280\n",
            );
            out.push_str(
                "pin_in: node=loop_check | name=candidate | data_type=structured | mode=stream\n",
            );
            out.push_str(
                "pin_out: node=loop_check | name=retry | data_type=structured | mode=stream\n",
            );
            out.push_str("edge: id=e_fwd | from_node=loop_body | from_pin=state_out | to_node=loop_check | to_pin=candidate\n");
            out.push_str("edge: id=e_back | from_node=loop_check | from_pin=retry | to_node=loop_body | to_pin=state_in\n");
        }
        "conditional" => {
            out.push_str(
                "node: id=guard | kind=leaf_nodelet | fuel_limit=150000 | x=260 | y=300\n",
            );
            out.push_str(
                "pin_out: node=guard | name=branch_sel | data_type=structured | mode=barrier\n",
            );
            out.push_str(
                "node: id=then_branch | kind=leaf_nodelet | fuel_limit=250000 | x=640 | y=200\n",
            );
            out.push_str(
                "pin_in: node=then_branch | name=inp | data_type=structured | mode=barrier\n",
            );
            out.push_str(
                "pin_out: node=then_branch | name=out | data_type=receipt | mode=barrier\n",
            );
            out.push_str(
                "node: id=else_branch | kind=leaf_nodelet | fuel_limit=250000 | x=640 | y=400\n",
            );
            out.push_str(
                "pin_in: node=else_branch | name=inp | data_type=structured | mode=barrier\n",
            );
            out.push_str(
                "pin_out: node=else_branch | name=out | data_type=receipt | mode=barrier\n",
            );
            out.push_str(
                "node: id=join_sink | kind=boundary_sink | fuel_limit=100000 | x=1020 | y=300\n",
            );
            out.push_str(
                "pin_in: node=join_sink | name=then_in | data_type=receipt | mode=barrier\n",
            );
            out.push_str(
                "pin_in: node=join_sink | name=else_in | data_type=receipt | mode=barrier\n",
            );
            out.push_str("edge: id=e_then | from_node=guard | from_pin=branch_sel | to_node=then_branch | to_pin=inp\n");
            out.push_str("edge: id=e_else | from_node=guard | from_pin=branch_sel | to_node=else_branch | to_pin=inp\n");
            out.push_str("edge: id=e_join_t | from_node=then_branch | from_pin=out | to_node=join_sink | to_pin=then_in\n");
            out.push_str("edge: id=e_join_e | from_node=else_branch | from_pin=out | to_node=join_sink | to_pin=else_in\n");
        }
        "abstraction" => {
            let mname = sanitize_vgraph_ident(&addr);
            out.push_str(&format!("macro_def: name={mname} | max_depth=3\n"));
            out.push_str(&format!(
                "macro_pin_in: macro={mname} | name=inp | data_type=structured | mode=barrier\n"
            ));
            out.push_str(&format!(
                "macro_pin_out: macro={mname} | name=out | data_type=receipt | mode=barrier\n"
            ));
            out.push_str(&format!(
                "macro_node: macro={mname} | id=body | kind=leaf_nodelet | fuel_limit=250000\n"
            ));
            out.push_str(&format!(
                "macro_node_pin_in: macro={mname} | node=body | name=inp | data_type=structured | mode=barrier\n"
            ));
            out.push_str(&format!(
                "macro_node_pin_out: macro={mname} | node=body | name=out | data_type=receipt | mode=barrier\n"
            ));
            out.push_str(&format!(
                "macro_edge: macro={mname} | id=mi | from_node=macro_in | from_pin=inp | to_node=body | to_pin=inp\n"
            ));
            out.push_str(&format!(
                "macro_edge: macro={mname} | id=mo | from_node=body | from_pin=out | to_node=macro_out | to_pin=out\n"
            ));
            out.push_str(
                "node: id=input_src | kind=leaf_nodelet | fuel_limit=100000 | x=240 | y=300\n",
            );
            out.push_str(
                "pin_out: node=input_src | name=inp | data_type=structured | mode=barrier\n",
            );
            out.push_str(&format!(
                "node: id=inst | kind=macro_instance | macro_name={mname} | x=640 | y=300\n"
            ));
            out.push_str("pin_in: node=inst | name=inp | data_type=structured | mode=barrier\n");
            out.push_str("pin_out: node=inst | name=out | data_type=receipt | mode=barrier\n");
            out.push_str(
                "node: id=sink | kind=boundary_sink | fuel_limit=100000 | x=1040 | y=300\n",
            );
            out.push_str("pin_in: node=sink | name=out | data_type=receipt | mode=barrier\n");
            out.push_str(
                "edge: id=e_in | from_node=input_src | from_pin=inp | to_node=inst | to_pin=inp\n",
            );
            out.push_str(
                "edge: id=e_out | from_node=inst | from_pin=out | to_node=sink | to_pin=out\n",
            );
        }
        _ => {
            let unit_id = sanitize_vgraph_ident(&addr);
            out.push_str(&format!(
                "node: id={unit_id} | kind=leaf_nodelet | component_ref=gap:{unit_id} | fuel_limit=250000 | x=520 | y=280\n"
            ));
            out.push_str(&format!(
                "pin_out: node={unit_id} | name=receipt | data_type=receipt | mode=barrier\n"
            ));
            out.push_str(
                "node: id=sink | kind=boundary_sink | fuel_limit=100000 | x=960 | y=280\n",
            );
            out.push_str("pin_in: node=sink | name=receipt | data_type=receipt | mode=barrier\n");
            out.push_str(&format!(
                "edge: id=e_out | from_node={unit_id} | from_pin=receipt | to_node=sink | to_pin=receipt\n"
            ));
        }
    }

    let parsed = aep_vgraph_ir::parse_topology_gap(&out)
        .map_err(|e| format!("projected topology parse error: {e}"))?;
    let _ = aep_vgraph_ir::verify_topology(&parsed)
        .map_err(|e| format!("projected topology verify error: {e}"))?;
    Ok(out)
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
