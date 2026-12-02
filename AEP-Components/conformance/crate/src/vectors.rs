//! Normative run of the language neutral conformance vectors.
//!
//! The vector files under `AEP-Components/conformance/vectors/v2` (and the legacy
//! `v1` folder kept until the release after next) pin what the Rust kernel does.
//! Every other implementation (the TypeScript helpers or a third party) passes when
//! it gives the same answers. This module runs every case of every suite against the
//! kernel, so a vector that drifts from the kernel fails here.

use crate::temp_docking_runtime;
use aep_base_node::{
    docking_port_specs, enforce_writing_text, lint_writing_prose, process_request,
    DockFrameResponse,
};
use aep_lattice_channel::DockingPort;
use aep_potomitan::{detect_network_mode, status, PlaneProof};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The vector file format this runner reads.
pub const FORMAT: &str = "aep-conformance-vectors";
/// The latest format version this runner reads. A new version is a new folder.
pub const FORMAT_VERSION: u64 = 2;
/// Format versions this runner accepts. Format version 1 remains until the release after next.
pub const SUPPORTED_FORMAT_VERSIONS: &[u64] = &[1, 2];
/// Every suite of the conformance vectors. The kernel implements all of them.
pub const SUITES: &[&str] = &[
    "agentmesh-identity",
    "base-node-pulse",
    "dock-answer",
    "dock-deny",
    "dock-request",
    "dock-socket",
    "economics-governance",
    "evidence-ledger-helix",
    "intent-ledger-geometry",
    "mesh-mode",
    "writing",
];

/// The latest vectors folder (v2) of this source tree.
pub fn default_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../vectors/v2")
}

/// The legacy format version 1 vectors folder of this source tree.
#[cfg(test)]
pub fn v1_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../vectors/v1")
}

#[derive(Debug, Clone)]
pub struct Case {
    pub suite: String,
    pub id: String,
    pub input: Value,
    pub expect: Value,
}

#[derive(Debug, Serialize)]
pub struct CaseFailure {
    pub suite: String,
    pub id: String,
    pub error: String,
}

#[derive(Debug, Serialize, Default)]
pub struct SuiteCount {
    pub cases: usize,
    pub failed: usize,
}

#[derive(Debug, Serialize)]
pub struct VectorReport {
    pub format: &'static str,
    pub format_version: u64,
    pub implementation: &'static str,
    pub vectors: usize,
    pub passed: usize,
    pub failed: usize,
    pub suites: BTreeMap<String, SuiteCount>,
    pub failures: Vec<CaseFailure>,
}

fn field<'a>(doc: &'a Value, key: &str, file: &Path) -> Result<&'a Value, String> {
    doc.get(key)
        .ok_or_else(|| format!("{}: missing {key}", file.display()))
}

/// Read and check every vector file in a folder. A file with another format, an
/// unsupported or mixed format_version, a suite outside the supported table, a
/// duplicate case id or a case without input and expect is an error, so a broken
/// file never passes by running nothing.
pub fn load_cases_with_version(dir: &Path) -> Result<(u64, Vec<Case>), String> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("json"))
        .collect();
    files.sort();
    let mut seen_suites = BTreeSet::new();
    let mut detected_version: Option<u64> = None;
    let mut out = Vec::new();
    for file in files {
        let text =
            std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        let doc: Value =
            serde_json::from_str(&text).map_err(|e| format!("{}: {e}", file.display()))?;
        if field(&doc, "format", &file)? != FORMAT {
            return Err(format!("{}: format is not {FORMAT}", file.display()));
        }
        let version = field(&doc, "format_version", &file)?
            .as_u64()
            .ok_or_else(|| {
                format!(
                    "{}: format_version is not an unsigned integer",
                    file.display()
                )
            })?;
        if !SUPPORTED_FORMAT_VERSIONS.contains(&version) {
            return Err(format!(
                "{}: unsupported format_version {version}",
                file.display()
            ));
        }
        if let Some(prev) = detected_version {
            if prev != version {
                return Err(format!(
                    "{}: format_version {version} does not match folder version {prev}",
                    file.display()
                ));
            }
        } else {
            detected_version = Some(version);
        }
        if field(&doc, "normative", &file)? != "rust" {
            return Err(format!("{}: normative is not rust", file.display()));
        }
        let suite = field(&doc, "suite", &file)?
            .as_str()
            .ok_or_else(|| format!("{}: suite is not a string", file.display()))?
            .to_string();
        if !SUITES.contains(&suite.as_str()) {
            return Err(format!("{}: unknown suite {suite}", file.display()));
        }
        if !seen_suites.insert(suite.clone()) {
            return Err(format!(
                "{}: suite {suite} is declared twice",
                file.display()
            ));
        }
        let cases = field(&doc, "cases", &file)?
            .as_array()
            .ok_or_else(|| format!("{}: cases is not an array", file.display()))?;
        if cases.is_empty() {
            return Err(format!("{}: suite {suite} has no cases", file.display()));
        }
        let mut ids = BTreeSet::new();
        for c in cases {
            let id = c
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("{}: a case has no id", file.display()))?
                .to_string();
            if !ids.insert(id.clone()) {
                return Err(format!("{}: duplicate case id {id}", file.display()));
            }
            let input = c
                .get("input")
                .cloned()
                .ok_or_else(|| format!("{suite}/{id}: no input"))?;
            let expect = c
                .get("expect")
                .cloned()
                .ok_or_else(|| format!("{suite}/{id}: no expect"))?;
            out.push(Case {
                suite: suite.clone(),
                id,
                input,
                expect,
            });
        }
    }
    for suite in SUITES {
        if !seen_suites.contains(*suite) {
            return Err(format!("{}: suite {suite} is missing", dir.display()));
        }
    }
    Ok((detected_version.unwrap_or(FORMAT_VERSION), out))
}

#[cfg(test)]
pub fn load_cases(dir: &Path) -> Result<Vec<Case>, String> {
    load_cases_with_version(dir).map(|(_, cases)| cases)
}

fn str_input<'a>(case: &'a Case, key: &str) -> Result<&'a str, String> {
    case.input
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("input.{key} is not a string"))
}

fn dock_socket(case: &Case) -> Result<Value, String> {
    let port = str_input(case, "port")?;
    let parsed: Result<DockingPort, _> = serde_json::from_value(json!(port));
    let Ok(parsed) = parsed else {
        return Ok(json!({ "error": "unknown_dock" }));
    };
    let base = "aep-socket-base";
    let spec = docking_port_specs(base)
        .into_iter()
        .find(|s| s.port == parsed)
        .ok_or_else(|| format!("kernel binds no socket for {port}"))?;
    let suffix = spec
        .listen_path
        .strip_prefix(&format!("{base}/"))
        .ok_or_else(|| {
            format!(
                "listen path {} is not under the socket base",
                spec.listen_path
            )
        })?;
    Ok(json!({ "suffix": suffix }))
}

fn dock_request(case: &Case) -> Result<Value, String> {
    let line = str_input(case, "line")?;
    let (_dir, rt) = temp_docking_runtime()?;
    let resp = process_request(&rt, &DockingPort::ValidationEngine, line);
    if resp.event_id.is_some() {
        return Err(format!(
            "a plain request recorded event {:?}",
            resp.event_id
        ));
    }
    // The answer the dock writes back must read the same way to a caller.
    let wire = serde_json::to_string(&resp).map_err(|e| e.to_string())?;
    let read_back = DockFrameResponse::verdict_of_line(&wire);
    if read_back != resp.verdict() {
        return Err(format!(
            "dock answer reads as {read_back:?} on the wire but {:?} in the kernel",
            resp.verdict()
        ));
    }
    Ok(json!({
        "verdict": resp.verdict(),
        "error": resp.error.unwrap_or_default(),
    }))
}

fn dock_answer(case: &Case) -> Result<Value, String> {
    let line = str_input(case, "line")?;
    Ok(json!({ "verdict": DockFrameResponse::verdict_of_line(line) }))
}

fn dock_deny(case: &Case) -> Result<Value, String> {
    let line = str_input(case, "line")?;
    let parsed: Result<DockFrameResponse, _> = serde_json::from_str(line.trim());
    let Ok(resp) = parsed else {
        return Ok(json!({
            "verdict": "malformed",
            "valid_deny": false,
        }));
    };
    let Some(deny) = resp.deny.as_ref() else {
        return Ok(json!({
            "verdict": resp.verdict(),
            "valid_deny": false,
        }));
    };
    Ok(json!({
        "verdict": resp.verdict(),
        "valid_deny": true,
        "closed_count": deny.closed.len(),
        "reseal_required": deny.reseal_required,
    }))
}

fn mesh_mode(case: &Case) -> Result<Value, String> {
    let internet_up = case
        .input
        .get("internet_up")
        .and_then(Value::as_bool)
        .ok_or("input.internet_up is not a bool")?;
    let peers = case
        .input
        .get("mesh_peers")
        .and_then(Value::as_u64)
        .ok_or("input.mesh_peers is not an unsigned integer")?;
    let peers = u32::try_from(peers).map_err(|_| "input.mesh_peers is above u32")?;
    let plane = plane_input(&case.input)?;
    let mode = detect_network_mode(internet_up, peers);
    Ok(json!({ "mode": mode, "reachable": status(mode, peers, plane).reachable }))
}

/// The optional `plane` input: what a bound packet plane proved. Absent means no plane
/// is bound.
fn plane_input(input: &Value) -> Result<PlaneProof, String> {
    let Some(plane) = input.get("plane") else {
        return Ok(PlaneProof::unbound());
    };
    let bound = plane
        .get("bound")
        .and_then(Value::as_bool)
        .ok_or("input.plane.bound is not a bool")?;
    let proven = plane
        .get("proven_peers")
        .and_then(Value::as_u64)
        .ok_or("input.plane.proven_peers is not an unsigned integer")?;
    let proven_peers =
        u32::try_from(proven).map_err(|_| "input.plane.proven_peers is above u32")?;
    Ok(PlaneProof {
        bound,
        proven_peers,
        routes: 0,
    })
}

fn writing(case: &Case) -> Result<Value, String> {
    let text = str_input(case, "text")?;
    let violations: Vec<Value> = lint_writing_prose(text)
        .into_iter()
        .map(|v| json!({ "rule": v.rule, "line": v.line }))
        .collect();
    let enforced = enforce_writing_text(text);
    Ok(json!({
        "violations": violations,
        "fixed": enforced.text,
        "ok_after_fix": enforced.ok,
    }))
}

fn agentmesh_identity(case: &Case) -> Result<Value, String> {
    let kind = case
        .input
        .get("kind")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("{}: missing kind", case.id))?;
    match kind {
        "spiffe" => {
            let uri = case
                .input
                .get("uri")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("{}: missing uri", case.id))?;
            let valid_label = |s: &str| {
                !s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            };
            if let Some(rest) = uri.strip_prefix("spiffe://") {
                let parts: Vec<&str> = rest.split('/').collect();
                if parts.len() == 3
                    && valid_label(parts[0])
                    && (parts[1] == "agent" || parts[1] == "dock")
                    && valid_label(parts[2])
                {
                    let rebuilt =
                        aep_agentmesh::expected_spiffe_uri(parts[0], parts[2], parts[1] == "dock");
                    if rebuilt == uri {
                        return Ok(serde_json::json!({
                            "valid": true,
                            "trust_domain": parts[0],
                            "kind": parts[1],
                            "name": parts[2],
                        }));
                    }
                }
            }
            Ok(serde_json::json!({ "valid": false }))
        }
        "did_canonical" => {
            let doc_val = case
                .input
                .get("document")
                .ok_or_else(|| format!("{}: missing document", case.id))?;
            let doc: aep_agentmesh::DidDocument = serde_json::from_value(doc_val.clone())
                .map_err(|e| format!("{}: parse did document: {e}", case.id))?;
            let canon = aep_agentmesh::did::canonical_did_signing_payload(&doc)
                .map_err(|e| format!("{}: canonicalize did: {e}", case.id))?;
            Ok(serde_json::json!({ "canonical_json": canon }))
        }
        "revocation_serial" => {
            let raw = case
                .input
                .get("raw_serial")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("{}: missing raw_serial", case.id))?;
            Ok(serde_json::json!({
                "normalized": aep_agentmesh::revocation::RevocationStore::normalize_hex(raw)
            }))
        }
        other => Err(format!(
            "{}: unknown agentmesh-identity kind {other}",
            case.id
        )),
    }
}

fn intent_ledger_geometry(case: &Case) -> Result<Value, String> {
    let kind = case
        .input
        .get("kind")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("{}: missing kind", case.id))?;
    match kind {
        "path_normalize" => {
            let p = case.input["path"].as_str().unwrap_or("");
            match aep_intent_ledger::path_metric::normalize_repo_path(p, None) {
                Ok(norm) => Ok(json!({
                    "ok": true,
                    "normalized": norm,
                    "component": aep_intent_ledger::path_metric::path_to_component(&norm),
                })),
                Err(_) => Ok(json!({ "ok": false })),
            }
        }
        "ultrametric" => {
            let a = case.input["a"].as_str().unwrap_or("");
            let b = case.input["b"].as_str().unwrap_or("");
            Ok(json!({
                "lca_depth": aep_intent_ledger::path_metric::lca_depth(a, b),
                "distance": aep_intent_ledger::path_metric::ultrametric_distance(a, b),
            }))
        }
        "commit_geometry" => {
            let declared: Vec<String> = case.input["declared_paths"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let actual: Vec<String> = case.input["actual_paths"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let mut fca = aep_intent_ledger::fca::FormalContext::with_window(64);
            if let Some(hist) = case.input["history"].as_array() {
                for h in hist {
                    let hid = h["intent_id"].as_str().unwrap_or("INT-H");
                    let comps: BTreeSet<String> = h["components"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str().map(String::from))
                                .collect()
                        })
                        .unwrap_or_default();
                    fca.add_object(hid, comps);
                }
            }
            let policy = aep_intent_ledger::GeometryPolicy {
                allowance_steps: case.input["allowance_steps"].as_u64().unwrap_or(1) as u32,
                max_betti_0: case.input["max_betti_0"].as_u64().unwrap_or(1) as usize,
                ..aep_intent_ledger::GeometryPolicy::default()
            };
            let v = aep_intent_ledger::evaluate_commit_geometry(
                &declared,
                &[],
                &actual,
                None,
                &aep_intent_ledger::topology::DependencyGraph::aep_default(),
                &fca,
                &policy,
            )
            .map_err(|e| format!("{}: {e}", case.id))?;
            Ok(json!({
                "allowed": v.allowed,
                "betti_0": v.betti_0,
                "morphological_distance": v.morpho.morphological_distance,
                "breached": v.morpho.breached,
                "missing_implied": v.fca.missing_implied,
            }))
        }
        "canonical_hash" => {
            let rec = &case.input["record"];
            let prev = case.input["prev_hash"].as_str().unwrap_or("");
            let h1 = aep_intent_ledger::chain::hash_record_canonical(rec, prev)
                .map_err(|e| format!("{}: {e}", case.id))?;
            let reordered = json!({
                "intent_id": "INT-VEC-1",
                "nested": { "a": [1, 2], "b": true },
                "a_field": "alpha",
                "z_field": 2
            });
            let h2 = aep_intent_ledger::chain::hash_record_canonical(&reordered, prev)
                .map_err(|e| format!("{}: {e}", case.id))?;
            Ok(json!({
                "canonical_sha256_len": h1.len(),
                "reordered_equal": h1 == h2,
            }))
        }
        other => Err(format!(
            "{}: unknown intent-ledger-geometry kind {other}",
            case.id
        )),
    }
}

fn evidence_ledger_helix(case: &Case) -> Result<Value, String> {
    let kind = case
        .input
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{}: missing kind", case.id))?;
    match kind {
        "session_id_guard" => {
            let sid = case.input["session_id"].as_str().unwrap_or("");
            Ok(json!({
                "valid": aep_evidence_ledger::validate_session_id(sid).is_ok()
            }))
        }
        "rfc6962_tail_guard" => {
            let leaves: Vec<String> = case.input["leaves"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let root = aep_evidence_ledger::rfc6962_compute_root(&leaves);
            let mut dup = leaves.clone();
            if let Some(last) = leaves.last().cloned() {
                dup.push(last);
            }
            let dup_root = aep_evidence_ledger::rfc6962_compute_root(&dup);
            let all_ok = leaves.iter().enumerate().all(|(i, leaf)| {
                aep_evidence_ledger::generate_inclusion_proof(&leaves, i)
                    .map(|p| aep_evidence_ledger::verify_inclusion_proof(leaf, &p, &root))
                    .unwrap_or(false)
            });
            Ok(json!({
                "root_len": root.len(),
                "tail_dup_differs": root != dup_root,
                "all_inclusion_proofs_valid": all_ok,
            }))
        }
        "rfc6962_consistency" => {
            let leaves: Vec<String> = case.input["leaves"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let old_size = case.input["old_size"].as_u64().unwrap_or(0) as usize;
            let old_root = aep_evidence_ledger::rfc6962_compute_root(&leaves[..old_size]);
            let new_root = aep_evidence_ledger::rfc6962_compute_root(&leaves);
            let proof = aep_evidence_ledger::generate_consistency_proof(&leaves, old_size)
                .ok_or_else(|| "consistency proof failed".to_string())?;
            let valid = aep_evidence_ledger::verify_consistency_proof(
                &old_root,
                old_size,
                &new_root,
                leaves.len(),
                &proof,
            );
            let mut bad_old = old_root.clone();
            let rep = if bad_old.starts_with('0') { "1" } else { "0" };
            bad_old.replace_range(0..1, rep);
            let tampered_rejected = !aep_evidence_ledger::verify_consistency_proof(
                &bad_old,
                old_size,
                &new_root,
                leaves.len(),
                &proof,
            );
            Ok(json!({
                "valid": valid,
                "tampered_old_root_rejected": tampered_rejected,
            }))
        }
        "helix_lifecycle" => {
            let sid = case.input["session_id"].as_str().unwrap_or("conformance");
            let max_pitch = case.input["max_pitch"].as_u64().map(|v| v as usize);
            let mut ledger = aep_evidence_ledger::HelicalLedger::new(sid, max_pitch)
                .map_err(|e| e.to_string())?;
            let e1 = ledger
                .append_entry(aep_evidence_ledger::EntryAppendInput {
                    ts: "2026-12-02T08:00:00.000Z".into(),
                    actor_id: "agent-a".into(),
                    entry_type: "session:start".into(),
                    parents: None,
                    anchor_verif_id: None,
                    compensates_vertex_id: None,
                    data: json!({"policy": "strict"}),
                    state_ref: None,
                    tokens: None,
                    cost: None,
                    policy_scope_hash: None,
                })
                .map_err(|e| e.to_string())?;
            let _e2a = ledger
                .append_entry(aep_evidence_ledger::EntryAppendInput {
                    ts: "2026-12-02T08:00:01.000Z".into(),
                    actor_id: "agent-a".into(),
                    entry_type: "action:evaluate".into(),
                    parents: Some(vec![e1.vertex_id.clone()]),
                    anchor_verif_id: None,
                    compensates_vertex_id: None,
                    data: json!({"decision": "allow"}),
                    state_ref: None,
                    tokens: Some(aep_evidence_ledger::TokenUsage {
                        input: 10,
                        output: 5,
                        total: 15,
                    }),
                    cost: None,
                    policy_scope_hash: None,
                })
                .map_err(|e| e.to_string())?;
            let _e2b = ledger
                .append_entry(aep_evidence_ledger::EntryAppendInput {
                    ts: "2026-12-02T08:00:01.500Z".into(),
                    actor_id: "agent-b".into(),
                    entry_type: "model:call".into(),
                    parents: Some(vec![e1.vertex_id.clone()]),
                    anchor_verif_id: None,
                    compensates_vertex_id: None,
                    data: json!({"provider": "local"}),
                    state_ref: None,
                    tokens: None,
                    cost: None,
                    policy_scope_hash: None,
                })
                .map_err(|e| e.to_string())?;
            let equiv_rejected = ledger
                .append_entry(aep_evidence_ledger::EntryAppendInput {
                    ts: "2026-12-02T08:00:01.600Z".into(),
                    actor_id: "agent-a".into(),
                    entry_type: "action:evaluate".into(),
                    parents: Some(vec![e1.vertex_id.clone()]),
                    anchor_verif_id: None,
                    compensates_vertex_id: None,
                    data: json!({"decision": "forged-fork"}),
                    state_ref: None,
                    tokens: None,
                    cost: None,
                    policy_scope_hash: None,
                })
                .is_err();
            let _r1 = ledger
                .seal_verification_rung(aep_evidence_ledger::VerificationRungInput {
                    ts: "2026-12-02T08:00:02.000Z".into(),
                    kind: aep_evidence_ledger::VerificationKind::MerkleCheckpoint,
                    witness_id: "witness-1".into(),
                    entry_frontier: None,
                    verif_parents: None,
                    metadata: json!({"turn": 1}),
                    signatures: Vec::new(),
                })
                .map_err(|e| e.to_string())?;
            let _e3 = ledger
                .append_entry(aep_evidence_ledger::EntryAppendInput {
                    ts: "2026-12-02T08:00:03.000Z".into(),
                    actor_id: "agent-a".into(),
                    entry_type: "workflow:phase_verdict".into(),
                    parents: None,
                    anchor_verif_id: None,
                    compensates_vertex_id: None,
                    data: json!({"joined": true}),
                    state_ref: None,
                    tokens: None,
                    cost: None,
                    policy_scope_hash: None,
                })
                .map_err(|e| e.to_string())?;
            let _r2 = ledger
                .seal_verification_rung(aep_evidence_ledger::VerificationRungInput {
                    ts: "2026-12-02T08:00:04.000Z".into(),
                    kind: aep_evidence_ledger::VerificationKind::MerkleCheckpoint,
                    witness_id: "witness-2".into(),
                    entry_frontier: None,
                    verif_parents: None,
                    metadata: json!({"turn": 2}),
                    signatures: Vec::new(),
                })
                .map_err(|e| e.to_string())?;

            let rep = ledger.verify_helix(&aep_evidence_ledger::HelixVerifyOptions::default());

            let mut t_tok = ledger.clone();
            t_tok.entries[1].tokens = Some(aep_evidence_ledger::TokenUsage {
                input: 999,
                output: 999,
                total: 1998,
            });
            let tok_rejected = !t_tok
                .verify_helix(&aep_evidence_ledger::HelixVerifyOptions::default())
                .valid;

            let mut t_ts = ledger.clone();
            t_ts.entries[0].ts = "2099-01-01T00:00:00.000Z".into();
            let ts_rejected = !t_ts
                .verify_helix(&aep_evidence_ledger::HelixVerifyOptions::default())
                .valid;

            Ok(json!({
                "valid": rep.valid,
                "acyclic_union": rep.acyclic_union,
                "entry_count": rep.entry_count,
                "verif_count": rep.verif_count,
                "unverified_pitch": rep.unverified_pitch,
                "latest_helical_turn": rep.latest_helical_turn,
                "max_causal_depth": rep.max_causal_depth,
                "tampered_tokens_rejected": tok_rejected,
                "tampered_ts_rejected": ts_rejected,
                "equivocation_rejected": equiv_rejected,
            }))
        }
        "helix_pitch_overflow" => {
            let sid = case.input["session_id"].as_str().unwrap_or("pitch");
            let max_pitch = case.input["max_pitch"].as_u64().map(|v| v as usize);
            let mut ledger = aep_evidence_ledger::HelicalLedger::new(sid, max_pitch)
                .map_err(|e| e.to_string())?;
            for i in 0..2 {
                let _ = ledger
                    .append_entry(aep_evidence_ledger::EntryAppendInput {
                        ts: format!("2026-12-02T08:00:0{i}.000Z"),
                        actor_id: "agent-a".into(),
                        entry_type: "action:evaluate".into(),
                        parents: None,
                        anchor_verif_id: None,
                        compensates_vertex_id: None,
                        data: json!({"i": i}),
                        state_ref: None,
                        tokens: None,
                        cost: None,
                        policy_scope_hash: None,
                    })
                    .map_err(|e| e.to_string())?;
            }
            let third_refused = ledger
                .append_entry(aep_evidence_ledger::EntryAppendInput {
                    ts: "2026-12-02T08:00:03.000Z".into(),
                    actor_id: "agent-a".into(),
                    entry_type: "action:evaluate".into(),
                    parents: None,
                    anchor_verif_id: None,
                    compensates_vertex_id: None,
                    data: json!({"i": 2}),
                    state_ref: None,
                    tokens: None,
                    cost: None,
                    policy_scope_hash: None,
                })
                .is_err();
            Ok(json!({ "third_entry_refused": third_refused }))
        }
        other => Err(format!(
            "{}: unknown evidence-ledger-helix kind {other}",
            case.id
        )),
    }
}

fn economics_governance(case: &Case) -> Result<Value, String> {
    let kind = case
        .input
        .get("kind")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("{}: missing kind", case.id))?;
    match kind {
        "exact_usage_cost" => {
            let provider = case.input["provider"].as_str().unwrap_or("");
            let model = case.input["model"].as_str().unwrap_or("");
            let p_usd = case.input["prompt_usd_per_m"].as_f64().unwrap_or(0.0);
            let c_usd = case.input["completion_usd_per_m"].as_f64().unwrap_or(0.0);
            let cr_usd = case.input["cache_read_usd_per_m"].as_f64();
            let cw_usd = case.input["cache_write_usd_per_m"].as_f64();
            let price =
                aep_economics::ModelPrice::from_usd_per_million(p_usd, c_usd, cr_usd, cw_usd)
                    .map_err(|e| format!("{}: {e}", case.id))?;
            let entry = aep_economics::PriceCatalogEntry {
                provider: provider.to_string(),
                model: model.to_string(),
                price,
                context_window: None,
                max_output_tokens: None,
                capabilities: Vec::new(),
            };
            let est = aep_economics::estimate_cost_from_usage(
                case.input["input_tokens"].as_u64().unwrap_or(0),
                case.input["output_tokens"].as_u64().unwrap_or(0),
                case.input["cache_read_tokens"].as_u64().unwrap_or(0),
                case.input["cache_write_tokens"].as_u64().unwrap_or(0),
                &entry,
            );
            Ok(json!({
                "prompt_micro_usd": est.prompt_micro_usd.raw() as u64,
                "completion_micro_usd": est.completion_micro_usd.raw() as u64,
                "cache_read_micro_usd": est.cache_read_micro_usd.raw() as u64,
                "cache_write_micro_usd": est.cache_write_micro_usd.raw() as u64,
                "total_micro_usd": est.total_micro_usd.raw() as u64,
                "formatted_usd": est.total_micro_usd.format_usd(),
            }))
        }
        "unknown_model_lookup" => {
            let catalog = aep_economics::PriceCatalog::default();
            let provider = case.input["provider"].as_str().unwrap_or("");
            let model = case.input["model"].as_str().unwrap_or("");
            Ok(json!({ "allowed": catalog.resolve_strict(provider, model).is_ok() }))
        }
        "facilitator_url_guard" => {
            let url = case.input["url"].as_str().unwrap_or("");
            Ok(json!({ "allowed": aep_economics::validate_facilitator_url(url).is_ok() }))
        }
        "x402_challenge_scan" => {
            let header = case.input["header"].as_str().unwrap_or("");
            Ok(json!({ "allowed": aep_economics::parse_payment_required_header(header).is_ok() }))
        }
        "billing_redaction" => {
            let text = case.input["text"].as_str().unwrap_or("");
            let scrubbed = aep_economics::redact_billing_text(text);
            Ok(json!({ "leaks_secret": scrubbed.contains("super-secret-token-99999") }))
        }
        "dynaep_causal_order" => {
            let seq = case.input["sequence"]
                .as_array()
                .ok_or_else(|| format!("{}: missing sequence", case.id))?;
            let mut guard = aep_economics::EconomicsDynAepGuard::new(
                "sess-conf",
                10_000,
                &[String::from("agent-conf")],
            );
            let mut all_allowed = true;
            for step in seq {
                let path = step.as_str().unwrap_or("");
                if guard
                    .evaluate_and_apply(path, "agent-conf", 10_000, json!({}))
                    .is_err()
                {
                    all_allowed = false;
                    break;
                }
            }
            Ok(json!({ "all_allowed": all_allowed }))
        }
        "x402_idempotency_key" => {
            let sid = case.input["session_id"].as_str().unwrap_or("");
            let seq = case.input["batch_seq"].as_u64().unwrap_or(0);
            let amt = case.input["amount_micro_usd"].as_u64().unwrap_or(0);
            let ids: Vec<String> = case.input["payment_ids"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let k1 = aep_economics::compute_settlement_idempotency_key(
                sid,
                seq,
                aep_economics::MicroUsd::new(amt as u128),
                &ids,
            );
            let k2 = aep_economics::compute_settlement_idempotency_key(
                sid,
                seq,
                aep_economics::MicroUsd::new(amt as u128),
                &ids,
            );
            Ok(json!({
                "key_len": k1.len(),
                "deterministic": k1 == k2
            }))
        }
        other => Err(format!(
            "{}: unknown economics-governance kind {other}",
            case.id
        )),
    }
}

fn base_node_pulse(case: &Case) -> Result<Value, String> {
    use aep_base_node_pulse::{
        check_stamp_window, fate_at, freeze_temporal_snapshot_dual, hold_age_ms, CapsuleFate,
        PulseQueue, QueuedCapsule, MAX_AGE_MS, MAX_DRIFT_MS, MAX_FRAME_AGE_SECS,
        MAX_FRAME_FUTURE_SKEW_SECS, PULSE_MS, QUEUE_CAP_BYTES, QUEUE_CAP_CAPSULES,
        QUEUE_SIGNER_SHARE_BYTES, QUEUE_SIGNER_SHARE_CAPSULES,
    };
    let op = str_input(case, "op")?;
    match op {
        "constants" => Ok(json!({
            "pulse_ms": PULSE_MS,
            "max_drift_ms": MAX_DRIFT_MS,
            "max_age_ms": MAX_AGE_MS,
            "max_frame_age_secs": MAX_FRAME_AGE_SECS,
            "max_frame_future_skew_secs": MAX_FRAME_FUTURE_SKEW_SECS,
            "queue_cap_capsules": QUEUE_CAP_CAPSULES,
            "queue_cap_bytes": QUEUE_CAP_BYTES,
            "queue_signer_share_capsules": QUEUE_SIGNER_SHARE_CAPSULES,
            "queue_signer_share_bytes": QUEUE_SIGNER_SHARE_BYTES,
        })),
        "fate_at" => {
            let bridge = case.input["bridge_ts_ms"]
                .as_i64()
                .ok_or("input.bridge_ts_ms")?;
            let arrival_mono = case.input["arrival_mono_ms"]
                .as_i64()
                .ok_or("input.arrival_mono_ms")?;
            let now_mono = case.input["now_mono_ms"]
                .as_i64()
                .ok_or("input.now_mono_ms")?;
            let req_drift = case.input["requested_drift_ms"].as_i64().unwrap_or(0);
            let req_age = case.input["requested_age_ms"].as_i64().unwrap_or(0);
            let freeze = freeze_temporal_snapshot_dual(bridge, arrival_mono, 1, req_drift, req_age);
            let fate = match fate_at(now_mono, &freeze) {
                CapsuleFate::Ready => "Ready",
                CapsuleFate::Wait => "Wait",
                CapsuleFate::Aged => "Aged",
            };
            Ok(json!({
                "fate": fate,
                "hold_age_ms": hold_age_ms(now_mono, &freeze),
                "effective_drift_ms": freeze.max_drift_ms,
                "effective_age_ms": freeze.max_age_ms,
            }))
        }
        "check_stamp_window" => {
            let kernel_wall = case.input["kernel_wall_ms"]
                .as_i64()
                .ok_or("input.kernel_wall_ms")?;
            let stamp = case.input["stamp_ms"].as_i64().ok_or("input.stamp_ms")?;
            let req_drift = case.input["requested_drift_ms"].as_i64().unwrap_or(0);
            let req_age = case.input["requested_age_ms"].as_i64().unwrap_or(0);
            match check_stamp_window(stamp, kernel_wall, req_drift, req_age) {
                None => Ok(json!({ "open": true })),
                Some((wall_id, _)) => Ok(json!({ "open": false, "wall_id": wall_id })),
            }
        }
        "simulate_beat" => {
            let now_mono = case.input["now_mono_ms"]
                .as_i64()
                .ok_or("input.now_mono_ms")?;
            let caps = case.input["capsules"].as_array().ok_or("input.capsules")?;
            let mut q = PulseQueue::new();
            for item in caps {
                let digest = item["digest"].as_str().ok_or("digest")?.to_string();
                let agent_id = item["agent_id"].as_str().ok_or("agent_id")?.to_string();
                let seq = item["sequence_number"].as_i64().unwrap_or(0);
                let bytes = item["byte_len"].as_u64().unwrap_or(1) as usize;
                let arrival = item["arrival_mono_ms"].as_i64().ok_or("arrival_mono_ms")?;
                let freeze =
                    freeze_temporal_snapshot_dual(arrival, arrival, 0, MAX_DRIFT_MS, MAX_AGE_MS);
                q.enqueue(QueuedCapsule {
                    digest,
                    agent_id,
                    sequence_number: seq,
                    byte_len: bytes,
                    freeze,
                })
                .map_err(|e| e.as_str().to_string())?;
            }
            let rel = q.beat(now_mono);
            let ready_digests: Vec<String> = rel.ready.into_iter().map(|c| c.digest).collect();
            let aged_digests: Vec<String> = rel.aged.into_iter().map(|c| c.digest).collect();
            Ok(json!({
                "ready_digests": ready_digests,
                "aged_digests": aged_digests,
                "remaining_len": q.len(),
            }))
        }
        "collect_protocol" => {
            let digest = str_input(case, "digest")?;
            let ok = case.input["ok"].as_bool().unwrap_or(false);
            let pending = case.input["pending"].as_bool();
            let has_digest = case.input["has_digest"].as_bool().unwrap_or(false);
            let has_event_id = case.input["has_event_id"].as_bool().unwrap_or(false);
            let has_deny = case.input["has_deny"].as_bool().unwrap_or(false);
            Ok(json!({
                "collect_line": aep_dock_post_beat_collect::collect_line(digest),
                "is_pending_enqueue_ack": aep_dock_post_beat_collect::is_pending_enqueue_ack(
                    ok, pending, has_digest, has_event_id, has_deny
                ),
                "is_enqueue_ack": aep_dock_post_beat_collect::is_enqueue_ack(
                    ok, has_digest, has_event_id, has_deny
                ),
            }))
        }
        other => Err(format!("{}: unknown base-node-pulse op {other}", case.id)),
    }
}

/// The kernel answer of one case.
pub fn kernel_answer(case: &Case) -> Result<Value, String> {
    match case.suite.as_str() {
        "agentmesh-identity" => agentmesh_identity(case),
        "base-node-pulse" => base_node_pulse(case),
        "dock-socket" => dock_socket(case),
        "dock-request" => dock_request(case),
        "dock-answer" => dock_answer(case),
        "dock-deny" => dock_deny(case),
        "economics-governance" => economics_governance(case),
        "evidence-ledger-helix" => evidence_ledger_helix(case),
        "intent-ledger-geometry" => intent_ledger_geometry(case),
        "mesh-mode" => mesh_mode(case),
        "writing" => writing(case),
        other => Err(format!("unknown suite {other}")),
    }
}

/// Compare one answer with its expectation. `error_prefix` matches the start of
/// `error`, for refusals whose tail is a parser message of the implementation.
pub fn matches(expect: &Value, got: &Value) -> Result<(), String> {
    let (Some(want), Some(have)) = (expect.as_object(), got.as_object()) else {
        return if expect == got {
            Ok(())
        } else {
            Err(format!("want {expect} got {got}"))
        };
    };
    for (key, value) in want {
        if key == "error_prefix" {
            let prefix = value.as_str().ok_or("error_prefix is not a string")?;
            let err = have
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if !err.starts_with(prefix) {
                return Err(format!("error {err:?} does not start with {prefix:?}"));
            }
            continue;
        }
        match have.get(key) {
            Some(v) if v == value => {}
            Some(v) => return Err(format!("{key}: want {value} got {v}")),
            None => return Err(format!("{key}: missing, want {value}")),
        }
    }
    Ok(())
}

pub fn run(dir: &Path) -> Result<VectorReport, String> {
    let (format_version, cases) = load_cases_with_version(dir)?;
    let mut suites: BTreeMap<String, SuiteCount> = BTreeMap::new();
    let mut failures = Vec::new();
    for case in &cases {
        let count = suites.entry(case.suite.clone()).or_default();
        count.cases += 1;
        let outcome = kernel_answer(case).and_then(|got| matches(&case.expect, &got));
        if let Err(error) = outcome {
            count.failed += 1;
            failures.push(CaseFailure {
                suite: case.suite.clone(),
                id: case.id.clone(),
                error,
            });
        }
    }
    Ok(VectorReport {
        format: FORMAT,
        format_version,
        implementation: "rust-kernel",
        vectors: cases.len(),
        passed: cases.len() - failures.len(),
        failed: failures.len(),
        suites,
        failures,
    })
}

/// `aep-conformance vectors [dir]`: print the report as JSON, exit 0 only when every
/// vector passes.
pub fn run_cli(dir: &Path) -> i32 {
    match run(dir) {
        Ok(report) => {
            for f in &report.failures {
                eprintln!("FAIL vector {}/{} - {}", f.suite, f.id, f.error);
            }
            eprintln!(
                "vectors {} passed {} failed {} ({})",
                report.vectors,
                report.passed,
                report.failed,
                dir.display()
            );
            match serde_json::to_string_pretty(&report) {
                Ok(text) => println!("{text}"),
                Err(err) => {
                    eprintln!("FAIL vector report could not be written as JSON - {err}");
                    return 2;
                }
            }
            if report.failed > 0 {
                1
            } else {
                0
            }
        }
        Err(err) => {
            eprintln!("FAIL vectors could not be read - {err}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_vector_matches_the_kernel() {
        for (expected_version, dir) in [(2_u64, default_dir()), (1_u64, v1_dir())] {
            let report = run(&dir).expect("vectors load");
            let failures: Vec<String> = report
                .failures
                .iter()
                .map(|f| format!("{}/{}: {}", f.suite, f.id, f.error))
                .collect();
            assert!(failures.is_empty(), "v{expected_version}: {failures:#?}");
            assert_eq!(report.format_version, expected_version);
            assert_eq!(report.suites.len(), SUITES.len());
            assert!(report.vectors > 0);
        }
    }

    #[test]
    fn v2_complete_deny_and_http_cases_roundtrip_kernel_wire_shape() {
        let cases = load_cases(&default_dir()).expect("v2 vectors load");
        let mut checked = 0usize;
        for case in cases.iter().filter(|c| c.suite == "dock-answer") {
            let line = str_input(case, "line").expect("line");
            let expect_verdict = case.expect["verdict"].as_str().expect("verdict");
            if case.id.starts_with("deny-complete-")
                || case.id.starts_with("http-complete-")
                || case.id.starts_with("http-minimal-")
            {
                let parsed: DockFrameResponse = serde_json::from_str(line.trim())
                    .expect("complete v2 case must parse as DockFrameResponse");
                let rewired = serde_json::to_string(&parsed).expect("kernel wire serialize");
                assert_eq!(
                    DockFrameResponse::verdict_of_line(&rewired),
                    parsed.verdict(),
                    "roundtrip verdict drift on {}",
                    case.id
                );
                let got_str = serde_json::to_value(parsed.verdict()).unwrap();
                assert_eq!(got_str.as_str(), Some(expect_verdict), "{}", case.id);
                checked += 1;
            }
        }
        assert!(
            checked >= 6,
            "expected complete deny and http cases in v2, got {checked}"
        );
    }

    #[test]
    fn error_prefix_matches_only_the_start() {
        let want = json!({ "verdict": "refused", "error_prefix": "invalid JSON: " });
        assert!(matches(
            &want,
            &json!({ "verdict": "refused", "error": "invalid JSON: eof" })
        )
        .is_ok());
        assert!(matches(
            &want,
            &json!({ "verdict": "refused", "error": "x invalid JSON: " })
        )
        .is_err());
        assert!(matches(
            &want,
            &json!({ "verdict": "admitted", "error": "invalid JSON: " })
        )
        .is_err());
    }

    #[test]
    fn a_broken_vector_folder_is_an_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(
            load_cases(dir.path()).is_err(),
            "an empty folder runs nothing"
        );
        std::fs::write(
            dir.path().join("x.json"),
            r#"{"format":"aep-conformance-vectors","format_version":3,"normative":"rust","suite":"mesh-mode","cases":[]}"#,
        )
        .expect("write");
        let err = load_cases(dir.path()).expect_err("version 3 is not read");
        assert!(err.contains("format_version"), "{err}");

        // Mixed format versions in one folder must be refused.
        let mixed = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            mixed.path().join("a.json"),
            r#"{"format":"aep-conformance-vectors","format_version":1,"normative":"rust","suite":"mesh-mode","cases":[{"id":"a","input":{},"expect":{}}]}"#,
        )
        .expect("write");
        std::fs::write(
            mixed.path().join("b.json"),
            r#"{"format":"aep-conformance-vectors","format_version":2,"normative":"rust","suite":"dock-socket","cases":[{"id":"b","input":{},"expect":{}}]}"#,
        )
        .expect("write");
        let err = load_cases(mixed.path()).expect_err("mixed versions must fail");
        assert!(err.contains("format_version"), "{err}");
    }

    #[test]
    fn a_wrong_expectation_fails() {
        let case = Case {
            suite: "mesh-mode".into(),
            id: "wrong".into(),
            input: json!({ "internet_up": false, "mesh_peers": 0 }),
            expect: json!({ "mode": "potomitan", "reachable": true }),
        };
        let got = kernel_answer(&case).expect("answer");
        assert!(matches(&case.expect, &got).is_err());
    }
}
