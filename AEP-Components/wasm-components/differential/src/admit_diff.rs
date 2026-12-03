//! Byte-for-byte differential verification of `aep:admit@2.9.0` against the native
//! `aep-admit`, `aep-envelope` and `aep-kernel-types` crates.

use crate::admit_world::exports::aep::admit::gate::{Verdict as WitVerdict, WallInput};
use crate::admit_world::Admit;
use crate::{create_admit_linker, AdmitHostState, HostError, DEFAULT_CALL_FUEL};
use aep_admit::{admit_collect_all, admit_collect_all_strict, compile_writing_walls, AdmitWall};
use aep_envelope::{admit as envelope_admit, EnvelopeAction, Snapshot};
use aep_kernel_types::{from_closed, AdmitResult, ClosedWall};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use wasmtime::component::Component;
use wasmtime::{Engine, Store};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct NormalizedClosedWall {
    id: String,
    reason: String,
    wall_class: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct NormalizedVerdict {
    allow: bool,
    closed_walls: Vec<NormalizedClosedWall>,
    closed_ids: Vec<String>,
    closed_set_key: String,
    deny_report_json: Option<String>,
}

fn native_verdict(res: &AdmitResult) -> NormalizedVerdict {
    let closed_kernel: Vec<ClosedWall> = res
        .closed
        .iter()
        .map(|w| ClosedWall::new(w.id.clone(), w.reason.clone()))
        .collect();
    let closed_walls = closed_kernel
        .iter()
        .map(|cw| NormalizedClosedWall {
            id: cw.id.clone(),
            reason: cw.reason.clone(),
            wall_class: cw.class.clone(),
        })
        .collect();
    let deny_report_json = if res.allow {
        None
    } else {
        serde_json::to_string(&from_closed(&closed_kernel)).ok()
    };
    NormalizedVerdict {
        allow: res.allow,
        closed_walls,
        closed_ids: res.closed_ids(),
        closed_set_key: res.closed_set_key(),
        deny_report_json,
    }
}

fn from_wit_verdict(v: WitVerdict) -> NormalizedVerdict {
    NormalizedVerdict {
        allow: v.allow,
        closed_walls: v
            .closed_walls
            .into_iter()
            .map(|w| NormalizedClosedWall {
                id: w.id,
                reason: w.reason,
                wall_class: w.wall_class,
            })
            .collect(),
        closed_ids: v.closed_ids,
        closed_set_key: v.closed_set_key,
        deny_report_json: v.deny_report_json,
    }
}

fn assert_same(
    suite: &str,
    case: &str,
    native: &NormalizedVerdict,
    wasm: &NormalizedVerdict,
) -> Result<(), HostError> {
    let native_bytes = serde_json::to_vec(native).map_err(|e| HostError::Vector(e.to_string()))?;
    let wasm_bytes = serde_json::to_vec(wasm).map_err(|e| HostError::Vector(e.to_string()))?;
    if native_bytes != wasm_bytes {
        return Err(HostError::Mismatch {
            suite: suite.into(),
            case: case.into(),
            detail: format!(
                "native != wasm\n  native: {}\n  wasm:   {}",
                String::from_utf8_lossy(&native_bytes),
                String::from_utf8_lossy(&wasm_bytes)
            ),
        });
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct AdmitDiffReport {
    pub admit_golden_writing_cases: usize,
    pub admit_golden_collect_cases: usize,
    pub envelope_v1_cases: usize,
    pub conformance_writing_cases: usize,
    pub total_cases: usize,
}

#[derive(Debug, Deserialize)]
struct EnvelopePayload {
    action: EnvelopeAction,
    snapshot: Snapshot,
}

fn refill_fuel(store: &mut Store<AdmitHostState>) -> Result<(), HostError> {
    store
        .set_fuel(DEFAULT_CALL_FUEL)
        .map_err(|e| HostError::Runtime(e.to_string()))
}

/// Run the Admit golden conformance suite, Unified Validation Envelope v1 vectors and
/// v2 writing conformance vectors once natively and once through `admit.wasm`, proving
/// byte-identical verdicts and deny reports.
pub fn run_admit_differential(
    engine: &Engine,
    component: &Component,
    repo_root: &Path,
) -> Result<AdmitDiffReport, HostError> {
    let linker = create_admit_linker(engine)?;
    let mut store = Store::new(engine, AdmitHostState::new(0, "2026-12-03T00:00:00Z"));
    refill_fuel(&mut store)?;
    let instance = Admit::instantiate(&mut store, component, &linker)
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    let gate = instance.aep_admit_gate();

    // 1. Admit golden vectors (writing_cases + collect_all_cases).
    let golden_path = repo_root.join("AEP-Components/admit/vectors/admit-golden.json");
    let golden_raw = std::fs::read_to_string(&golden_path).map_err(|source| HostError::Read {
        path: golden_path.display().to_string(),
        source,
    })?;
    let golden: Value =
        serde_json::from_str(&golden_raw).map_err(|e| HostError::Vector(e.to_string()))?;

    let writing_cases = golden["writing_cases"]
        .as_array()
        .ok_or_else(|| HostError::Vector("admit-golden.json missing writing_cases".into()))?;
    for case in writing_cases {
        let name = case["name"].as_str().unwrap_or("unnamed");
        let text = case["text"].as_str().unwrap_or("");
        let native = native_verdict(&admit_collect_all(&compile_writing_walls(text)));
        refill_fuel(&mut store)?;
        let wasm_raw = gate
            .call_check_writing(&mut store, text)
            .map_err(|e| HostError::Runtime(e.to_string()))?;
        let wasm = from_wit_verdict(wasm_raw);
        assert_same("admit-golden/writing", name, &native, &wasm)?;
    }

    let collect_cases = golden["collect_all_cases"]
        .as_array()
        .ok_or_else(|| HostError::Vector("admit-golden.json missing collect_all_cases".into()))?;
    let mut collect_count = 0usize;
    for case in collect_cases {
        let name = case["name"].as_str().unwrap_or("unnamed");
        let strict = case["strict"].as_bool().unwrap_or(false);
        let walls: Vec<AdmitWall> = case["walls"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|w| {
                        let id = w["id"].as_str().unwrap_or("");
                        let closed = w["closed"].as_bool().unwrap_or(true);
                        let reason = w["reason"].as_str().unwrap_or("");
                        if closed {
                            AdmitWall::close(id, reason)
                        } else {
                            AdmitWall::open(id)
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();

        for (suffix, wall_slice) in [
            ("fwd", walls.clone()),
            ("rev", walls.iter().rev().cloned().collect::<Vec<_>>()),
        ] {
            let native_res = if strict {
                admit_collect_all_strict(&wall_slice)
            } else {
                admit_collect_all(&wall_slice)
            };
            let native = native_verdict(&native_res);
            let wit_walls: Vec<WallInput> = wall_slice
                .iter()
                .map(|w| WallInput {
                    id: w.id.clone(),
                    closed: w.closed,
                    reason: w.reason.clone(),
                })
                .collect();
            refill_fuel(&mut store)?;
            let wasm_raw = gate
                .call_collect_all(&mut store, &wit_walls, strict)
                .map_err(|e| HostError::Runtime(e.to_string()))?;
            let wasm = from_wit_verdict(wasm_raw);
            assert_same(
                "admit-golden/collect_all",
                &format!("{name}:{suffix}"),
                &native,
                &wasm,
            )?;
            collect_count += 1;
        }
    }

    // 2. Unified Validation Envelope v1 golden vectors (+ malformed JSON deny check).
    let env_path = repo_root.join("AEP-Components/envelope/vectors/envelope-v1.json");
    let env_raw = std::fs::read_to_string(&env_path).map_err(|source| HostError::Read {
        path: env_path.display().to_string(),
        source,
    })?;
    let env_doc: Value =
        serde_json::from_str(&env_raw).map_err(|e| HostError::Vector(e.to_string()))?;
    let env_vectors = env_doc["vectors"]
        .as_array()
        .ok_or_else(|| HostError::Vector("envelope-v1.json missing vectors".into()))?;
    for vec_case in env_vectors {
        let id = vec_case["id"].as_str().unwrap_or("unnamed");
        let req_obj = serde_json::json!({
            "action": vec_case["action"],
            "snapshot": vec_case["snapshot"],
        });
        let req_json =
            serde_json::to_string(&req_obj).map_err(|e| HostError::Vector(e.to_string()))?;
        let parsed: EnvelopePayload =
            serde_json::from_str(&req_json).map_err(|e| HostError::Vector(e.to_string()))?;
        let native = native_verdict(&envelope_admit(&parsed.action, &parsed.snapshot));
        refill_fuel(&mut store)?;
        let wasm_raw = gate
            .call_judge(&mut store, &req_json)
            .map_err(|e| HostError::Runtime(e.to_string()))?;
        let wasm = from_wit_verdict(wasm_raw);
        assert_same("envelope-v1", id, &native, &wasm)?;
    }

    // Malformed envelope JSON must deny cleanly (no trap, allow = false).
    refill_fuel(&mut store)?;
    let malformed_verdict = gate
        .call_judge(&mut store, "{not valid json")
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    if malformed_verdict.allow
        || !malformed_verdict
            .closed_ids
            .iter()
            .any(|id| id == "admit.malformed_envelope")
    {
        return Err(HostError::Mismatch {
            suite: "envelope-v1".into(),
            case: "malformed_json_deny".into(),
            detail: format!("expected DENY on malformed JSON, got {malformed_verdict:?}"),
        });
    }

    // 3. Conformance v2 writing vectors.
    let conf_writing_path = repo_root.join("AEP-Components/conformance/vectors/v2/writing.json");
    let conf_raw =
        std::fs::read_to_string(&conf_writing_path).map_err(|source| HostError::Read {
            path: conf_writing_path.display().to_string(),
            source,
        })?;
    let conf_doc: Value =
        serde_json::from_str(&conf_raw).map_err(|e| HostError::Vector(e.to_string()))?;
    let conf_cases = conf_doc["cases"]
        .as_array()
        .ok_or_else(|| HostError::Vector("v2/writing.json missing cases".into()))?;
    for case in conf_cases {
        let id = case["id"].as_str().unwrap_or("unnamed");
        let text = case["input"]["text"].as_str().unwrap_or("");
        let native = native_verdict(&admit_collect_all(&compile_writing_walls(text)));
        refill_fuel(&mut store)?;
        let wasm_raw = gate
            .call_check_writing(&mut store, text)
            .map_err(|e| HostError::Runtime(e.to_string()))?;
        let wasm = from_wit_verdict(wasm_raw);
        assert_same("conformance-v2/writing", id, &native, &wasm)?;
    }

    let envelope_count = env_vectors.len() + 1;
    let total = writing_cases.len() + collect_count + envelope_count + conf_cases.len();
    Ok(AdmitDiffReport {
        admit_golden_writing_cases: writing_cases.len(),
        admit_golden_collect_cases: collect_count,
        envelope_v1_cases: envelope_count,
        conformance_writing_cases: conf_cases.len(),
        total_cases: total,
    })
}
