//! Byte-for-byte differential verification of `aep:ucm@2.9.0` against the native
//! `aep-ucm-core`, `aep-ucm-receipt` and `aep-ucm-lookup` crates.

use crate::ucm_world::Ucm;
use crate::{create_ucm_linker, HostError, UcmHostState, DEFAULT_CALL_FUEL};
use aep_lattice_crypto::{generate_sign_keypair, mldsa65_sign_detached};
use aep_ucm_core::{
    canon, evaluate, explain as ucm_explain, input_digest, load_program, program_hash, Library,
    Limits,
};
use aep_ucm_lookup::Index;
use aep_ucm_receipt::{
    issue_with_signer, node_id_for, receipt_digest, verify_replay, verify_signature, ActionBinding,
    ProgramSource, ReceiptError,
};
use serde::Serialize;
use serde_json::{json, Value as J};
use std::path::Path;
use wasmtime::component::Component;
use wasmtime::{Engine, Store};

const FIXED_ISSUED_AT: &str = "2026-12-03T00:00:00Z";

#[derive(Debug, Clone, Serialize)]
pub struct UcmDiffReport {
    pub vector_files: usize,
    pub vector_cases: usize,
    pub receipt_cases: usize,
    pub explain_cases: usize,
    pub lookup_cases: usize,
    pub total_cases: usize,
}

fn refill_fuel(store: &mut Store<UcmHostState>) -> Result<(), HostError> {
    store
        .set_fuel(DEFAULT_CALL_FUEL)
        .map_err(|e| HostError::Runtime(e.to_string()))
}

fn assert_json_bytes_equal(
    suite: &str,
    case: &str,
    native: &J,
    wasm_raw: &str,
) -> Result<(), HostError> {
    let native_bytes = serde_json::to_vec(native).map_err(|e| HostError::Vector(e.to_string()))?;
    if native_bytes.as_slice() != wasm_raw.as_bytes() {
        return Err(HostError::Mismatch {
            suite: suite.into(),
            case: case.into(),
            detail: format!(
                "native != wasm\n  native: {}\n  wasm:   {}",
                String::from_utf8_lossy(&native_bytes),
                wasm_raw
            ),
        });
    }
    Ok(())
}

/// Run every UCM conformance vector file plus host-signed receipt issuance, signature/replay
/// verification, explain and System-1 lookup natively and inside Wasmtime, proving
/// byte-identical results and receipt digests.
pub fn run_ucm_differential(
    engine: &Engine,
    component: &Component,
    repo_root: &Path,
) -> Result<UcmDiffReport, HostError> {
    let key = generate_sign_keypair();
    let public_hex = hex::encode(&key.public);
    let node_id = node_id_for(&public_hex);
    let lib = Library::builtin().map_err(|e| HostError::Vector(e.to_string()))?;
    let index = Index::build(&lib);

    let linker = create_ucm_linker(engine)?;
    let mut store = Store::new(engine, UcmHostState::new(key.clone(), FIXED_ISSUED_AT));
    refill_fuel(&mut store)?;
    let instance = Ucm::instantiate(&mut store, component, &linker)
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    let ucm = instance.aep_ucm_engine();

    // 1. All UCM vector files under AEP-Components/ucm/vectors/*.json.
    let vectors_dir = repo_root.join("AEP-Components/ucm/vectors");
    let mut files: Vec<_> = std::fs::read_dir(&vectors_dir)
        .map_err(|source| HostError::Read {
            path: vectors_dir.display().to_string(),
            source,
        })?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    files.sort();

    let mut vector_cases = 0usize;
    for file in &files {
        let raw = std::fs::read_to_string(file).map_err(|source| HostError::Read {
            path: file.display().to_string(),
            source,
        })?;
        let doc: J = serde_json::from_str(&raw).map_err(|e| HostError::Vector(e.to_string()))?;
        let suite = doc["suite"].as_str().unwrap_or("ucm");
        let cases = doc["cases"]
            .as_array()
            .ok_or_else(|| HostError::Vector(format!("{}: missing cases", file.display())))?;

        for c in cases {
            let id = c["id"].as_str().unwrap_or("unnamed");
            let key_name = format!("{suite}/{id}");
            let inputs = c.get("inputs").cloned().unwrap_or_else(|| json!({}));
            let (program_str, program_json) = match c.get("program") {
                Some(J::String(s)) => (Some(s.as_str()), None),
                Some(other) => (None, Some(other)),
                None => {
                    return Err(HostError::Vector(format!("{key_name}: missing program")));
                }
            };

            let mut req_map = serde_json::Map::new();
            if let Some(s) = program_str {
                req_map.insert("program".into(), J::String(s.to_string()));
            }
            if let Some(j) = program_json {
                req_map.insert("program_json".into(), j.clone());
            }
            req_map.insert("inputs".into(), inputs.clone());
            let req_json = serde_json::to_string(&J::Object(req_map))
                .map_err(|e| HostError::Vector(e.to_string()))?;

            let native_outcome = load_program(program_str, program_json).and_then(|p| {
                let o = evaluate(&p, &inputs, Limits::DEFAULT, &lib)?;
                let r = o.result_json();
                let rd = canon::digest(&r)?;
                let ph = program_hash(&p)?;
                let ind = input_digest(&inputs)?;
                Ok(json!({
                    "result": r,
                    "result_digest": rd,
                    "program_hash": ph,
                    "input_digest": ind,
                }))
            });

            refill_fuel(&mut store)?;
            let wasm_outcome = ucm
                .call_eval(&mut store, &req_json)
                .map_err(|e| HostError::Runtime(e.to_string()))?;

            match (native_outcome, wasm_outcome) {
                (Ok(nat_val), Ok(wasm_str)) => {
                    assert_json_bytes_equal("ucm-vectors", &key_name, &nat_val, &wasm_str)?;
                    if let Some(expect) = c.get("expect") {
                        if &nat_val["result"] != expect {
                            return Err(HostError::Mismatch {
                                suite: "ucm-vectors".into(),
                                case: key_name,
                                detail: format!("expected {expect}, got {}", nat_val["result"]),
                            });
                        }
                    }
                }
                (Err(nat_err), Err(wasm_err_str)) => {
                    let nat_err_json = json!({
                        "code": nat_err.code(),
                        "message": nat_err.to_string(),
                    });
                    assert_json_bytes_equal(
                        "ucm-vectors",
                        &key_name,
                        &nat_err_json,
                        &wasm_err_str,
                    )?;
                    if let Some(want_code) = c.get("error").and_then(J::as_str) {
                        if nat_err.code() != want_code {
                            return Err(HostError::Mismatch {
                                suite: "ucm-vectors".into(),
                                case: key_name,
                                detail: format!(
                                    "expected error code {want_code}, got {}",
                                    nat_err.code()
                                ),
                            });
                        }
                    }
                }
                (nat, wasm) => {
                    return Err(HostError::Mismatch {
                        suite: "ucm-vectors".into(),
                        case: key_name,
                        detail: format!("outcome kind diverged: native={nat:?}, wasm={wasm:?}"),
                    });
                }
            }
            vector_cases += 1;
        }
    }

    // 2. Host-signed UCM receipts (private key stays strictly on the host via aep:host/signer).
    let receipt_programs = [
        (
            "money_rounding_bound",
            "input p: money[EUR];\nround(p * 1.081, 2, \"half_even\")",
            json!({ "p": "19.90 EUR" }),
            Some("sess-wasm-01"),
            Some("ab".repeat(32)),
        ),
        (
            "date_add_days",
            "input d: date;\nadd_days(d, 30)",
            json!({ "d": "2026-11-07" }),
            None,
            None,
        ),
        (
            "linear_sum",
            "input n: int;\nsum(range(0, n))",
            json!({ "n": "50" }),
            Some("sess-wasm-02"),
            None,
        ),
    ];

    let trusted = vec![public_hex.clone()];
    let mut receipt_cases = 0usize;
    for (name, prog_text, inputs, session_id, manifest_digest) in receipt_programs {
        let program =
            load_program(Some(prog_text), None).map_err(|e| HostError::Vector(e.to_string()))?;
        let outcome = evaluate(&program, &inputs, Limits::DEFAULT, &lib)
            .map_err(|e| HostError::Vector(e.to_string()))?;
        let binding = ActionBinding {
            session_id: session_id.map(str::to_string),
            manifest_digest: manifest_digest.clone(),
        };
        let native_receipt = issue_with_signer(
            &node_id,
            &public_hex,
            FIXED_ISSUED_AT,
            &program,
            &inputs,
            &outcome,
            &lib,
            ProgramSource::Agent,
            &binding,
            |msg| {
                mldsa65_sign_detached(msg, &key)
                    .map(hex::encode)
                    .map_err(|e| ReceiptError::Key(e.to_string()))
            },
        )
        .map_err(|e| HostError::Vector(e.to_string()))?;
        let native_digest =
            receipt_digest(&native_receipt).map_err(|e| HostError::Vector(e.to_string()))?;

        let req = json!({
            "program": prog_text,
            "inputs": inputs,
            "sign": true,
            "program_source": "agent",
            "session_id": session_id,
            "manifest_digest": manifest_digest,
        });
        refill_fuel(&mut store)?;
        let wasm_eval_raw = ucm
            .call_eval(&mut store, &req.to_string())
            .map_err(|e| HostError::Runtime(e.to_string()))?
            .map_err(|e| HostError::Mismatch {
                suite: "ucm-receipts".into(),
                case: name.into(),
                detail: format!("wasm signed eval failed: {e}"),
            })?;
        let wasm_eval: J =
            serde_json::from_str(&wasm_eval_raw).map_err(|e| HostError::Vector(e.to_string()))?;

        let wasm_receipt = &wasm_eval["receipt"];
        let wasm_digest = wasm_eval["receipt_digest"].as_str().unwrap_or("");
        if wasm_receipt["receipt_id"] != native_receipt["receipt_id"]
            || wasm_receipt["result_digest"] != native_receipt["result_digest"]
            || wasm_receipt["program_hash"] != native_receipt["program_hash"]
            || wasm_receipt["input_digest"] != native_receipt["input_digest"]
        {
            return Err(HostError::Mismatch {
                suite: "ucm-receipts".into(),
                case: name.into(),
                detail: "receipt body fields or receipt_id diverged between native and wasm".into(),
            });
        }
        // Native kernel must verify and replay the WASM-issued receipt with byte-identical digest.
        let native_replay_check =
            verify_replay(wasm_receipt, &trusted, &lib).map_err(|e| HostError::Mismatch {
                suite: "ucm-receipts".into(),
                case: format!("{name}/native-replay-of-wasm"),
                detail: e.to_string(),
            })?;
        let recomputed_wasm_digest =
            receipt_digest(wasm_receipt).map_err(|e| HostError::Vector(e.to_string()))?;
        if recomputed_wasm_digest != wasm_digest {
            return Err(HostError::Mismatch {
                suite: "ucm-receipts".into(),
                case: format!("{name}/digest-self-check"),
                detail: format!(
                    "native receipt_digest {recomputed_wasm_digest} != wasm {wasm_digest}"
                ),
            });
        }

        // Cross-check deterministic signature equality when ML-DSA-65 signing is deterministic.
        if wasm_receipt["signature"] == native_receipt["signature"] && wasm_digest != native_digest
        {
            return Err(HostError::Mismatch {
                suite: "ucm-receipts".into(),
                case: format!("{name}/deterministic-digest"),
                detail: format!("native digest {native_digest} != wasm digest {wasm_digest}"),
            });
        }

        // Verify native receipt inside WASM (both signature-only and full replay).
        for replay in [false, true] {
            let verify_req = json!({
                "receipt": native_receipt,
                "trusted_keys": trusted,
                "replay": replay,
            });
            let nat_check = if replay {
                verify_replay(&native_receipt, &trusted, &lib)
            } else {
                verify_signature(&native_receipt, &trusted)
            }
            .map_err(|e| HostError::Vector(e.to_string()))?;
            let nat_resp = json!({
                "receipt_id": nat_check.receipt_id,
                "node_id": nat_check.node_id,
                "trusted": nat_check.trusted,
                "receipt_digest": native_digest,
            });
            refill_fuel(&mut store)?;
            let wasm_verify_raw = ucm
                .call_verify(&mut store, &verify_req.to_string())
                .map_err(|e| HostError::Runtime(e.to_string()))?
                .map_err(|e| HostError::Mismatch {
                    suite: "ucm-receipts".into(),
                    case: format!("{name}/verify(replay={replay})"),
                    detail: e,
                })?;
            assert_json_bytes_equal(
                "ucm-receipts",
                &format!("{name}/verify(replay={replay})"),
                &nat_resp,
                &wasm_verify_raw,
            )?;
            let _ = native_replay_check.trusted;
            receipt_cases += 1;
        }

        // Tampered receipt must be refused with the exact same error code natively and in WASM.
        let mut tampered = native_receipt.clone();
        tampered["result_digest"] = J::String("0".repeat(64));
        let nat_err = verify_signature(&tampered, &trusted)
            .err()
            .ok_or_else(|| HostError::Vector("tampered receipt unexpectedly verified".into()))?;
        let nat_err_json = json!({
            "code": nat_err.code(),
            "message": nat_err.to_string(),
        });
        let tampered_req = json!({
            "receipt": tampered,
            "trusted_keys": trusted,
            "replay": false,
        });
        refill_fuel(&mut store)?;
        let wasm_err_raw = match ucm
            .call_verify(&mut store, &tampered_req.to_string())
            .map_err(|e| HostError::Runtime(e.to_string()))?
        {
            Err(e) => e,
            Ok(ok) => {
                return Err(HostError::Mismatch {
                    suite: "ucm-receipts".into(),
                    case: format!("{name}/tampered"),
                    detail: format!("wasm unexpectedly verified tampered receipt: {ok}"),
                });
            }
        };
        assert_json_bytes_equal(
            "ucm-receipts",
            &format!("{name}/tampered"),
            &nat_err_json,
            &wasm_err_raw,
        )?;
        receipt_cases += 1;
    }

    // 3. Explain parity.
    let explain_programs = [
        "input p: money[EUR];\nround(p * 1.081, 2, \"half_even\")",
        "input d: date;\nadd_days(d, 30)",
    ];
    for (idx, prog_text) in explain_programs.iter().enumerate() {
        let program =
            load_program(Some(prog_text), None).map_err(|e| HostError::Vector(e.to_string()))?;
        let nat = ucm_explain(&program, &lib).map_err(|e| HostError::Vector(e.to_string()))?;
        let req = json!({ "program": prog_text });
        refill_fuel(&mut store)?;
        let wasm_raw = ucm
            .call_explain(&mut store, &req.to_string())
            .map_err(|e| HostError::Runtime(e.to_string()))?
            .map_err(|e| HostError::Mismatch {
                suite: "ucm-explain".into(),
                case: format!("explain_{idx}"),
                detail: e,
            })?;
        assert_json_bytes_equal("ucm-explain", &format!("explain_{idx}"), &nat, &wasm_raw)?;
    }

    // 4. Lookup parity.
    let lookup_queries = [
        "monthly mortgage payment on a loan",
        "convert 12 miles to kilometres",
        "speed of light",
    ];
    for query in lookup_queries {
        let ranked = index.search(query, 5);
        let nat = index.reply(query, "tier1", &ranked);
        let req = json!({ "query": query, "k": 5 });
        refill_fuel(&mut store)?;
        let wasm_raw = ucm
            .call_lookup(&mut store, &req.to_string())
            .map_err(|e| HostError::Runtime(e.to_string()))?
            .map_err(|e| HostError::Mismatch {
                suite: "ucm-lookup".into(),
                case: query.into(),
                detail: e,
            })?;
        assert_json_bytes_equal("ucm-lookup", query, &nat, &wasm_raw)?;
    }

    let total = vector_cases + receipt_cases + explain_programs.len() + lookup_queries.len();
    Ok(UcmDiffReport {
        vector_files: files.len(),
        vector_cases,
        receipt_cases,
        explain_cases: explain_programs.len(),
        lookup_cases: lookup_queries.len(),
        total_cases: total,
    })
}
