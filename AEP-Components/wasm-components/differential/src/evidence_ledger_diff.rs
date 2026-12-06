//! Byte-for-byte differential verification of `aep:evidence-ledger@2.9.0` against native
//! `aep-evidence-ledger::merkle` plus generator for real offline browser verification fixtures.

use crate::{create_policy_linker, HostError, PolicyHostState, DEFAULT_CALL_FUEL};
use aep_evidence_ledger::merkle::{
    compute_root, generate_consistency_proof, generate_inclusion_proof, verify_consistency_proof,
    verify_inclusion_proof,
};
use aep_lattice_crypto::{generate_sign_keypair, mldsa65_sign_detached};
use aep_ucm_core::{evaluate, load_program, Library, Limits};
use aep_ucm_receipt::{
    issue_with_signer, node_id_for, receipt_digest, ActionBinding, ProgramSource, ReceiptError,
};
use serde_json::{json, Value as J};
use std::path::Path;
use wasmtime::component::Component;
use wasmtime::{Engine, Store};

/// Run native-vs-Wasmtime differential verification across RFC 6962 roots, inclusion proofs,
/// consistency proofs, JSON bundles and 1-byte tamper cases.
pub fn run_evidence_ledger_differential(
    engine: &Engine,
    component: &Component,
) -> Result<usize, HostError> {
    let linker = create_policy_linker(engine)?;
    let mut store = Store::new(engine, PolicyHostState::new());
    store
        .set_fuel(DEFAULT_CALL_FUEL)
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    let inst =
        crate::evidence_ledger_world::EvidenceLedger::instantiate(&mut store, component, &linker)
            .map_err(|e| HostError::Runtime(e.to_string()))?;
    let verifier = inst.aep_evidence_ledger_verifier();

    let leaves: Vec<String> = (0..8)
        .map(|i| format!("evidence-vertex:{i:04}:session-diff"))
        .collect();

    let mut cases = 0usize;
    for n in 0..=leaves.len() {
        let slice = &leaves[..n];
        let native_root = compute_root(slice);
        store
            .set_fuel(DEFAULT_CALL_FUEL)
            .map_err(|e| HostError::Runtime(e.to_string()))?;
        let wasm_root = verifier
            .call_compute_root(&mut store, slice)
            .map_err(|e| HostError::Runtime(e.to_string()))?;
        if native_root != wasm_root {
            return Err(HostError::Mismatch {
                suite: "evidence-ledger/root".into(),
                case: format!("n={n}"),
                detail: format!("native={native_root} != wasm={wasm_root}"),
            });
        }
        cases += 1;

        for idx in 0..n {
            let proof = generate_inclusion_proof(slice, idx).unwrap_or_default();
            let nat_ok = verify_inclusion_proof(&slice[idx], &proof, &native_root);
            store
                .set_fuel(DEFAULT_CALL_FUEL)
                .map_err(|e| HostError::Runtime(e.to_string()))?;
            let wasm_ok = verifier
                .call_verify_inclusion(&mut store, &slice[idx], &proof, &native_root)
                .map_err(|e| HostError::Runtime(e.to_string()))?;
            if nat_ok != wasm_ok || !nat_ok {
                return Err(HostError::Mismatch {
                    suite: "evidence-ledger/inclusion".into(),
                    case: format!("n={n},idx={idx}"),
                    detail: format!("native={nat_ok}, wasm={wasm_ok}"),
                });
            }
            cases += 1;

            // 1-byte tampered leaf must fail identically.
            let bad_leaf = format!("{}X", slice[idx]);
            let nat_bad = verify_inclusion_proof(&bad_leaf, &proof, &native_root);
            store
                .set_fuel(DEFAULT_CALL_FUEL)
                .map_err(|e| HostError::Runtime(e.to_string()))?;
            let wasm_bad = verifier
                .call_verify_inclusion(&mut store, &bad_leaf, &proof, &native_root)
                .map_err(|e| HostError::Runtime(e.to_string()))?;
            if nat_bad != wasm_bad || nat_bad {
                return Err(HostError::Mismatch {
                    suite: "evidence-ledger/inclusion-tamper".into(),
                    case: format!("n={n},idx={idx}"),
                    detail: format!("native={nat_bad}, wasm={wasm_bad}"),
                });
            }
            cases += 1;
        }

        for m in 0..=n {
            let old_root = compute_root(&leaves[..m]);
            let cproof = generate_consistency_proof(slice, m).unwrap_or_default();
            let nat_c = verify_consistency_proof(&old_root, m, &native_root, n, &cproof);
            store
                .set_fuel(DEFAULT_CALL_FUEL)
                .map_err(|e| HostError::Runtime(e.to_string()))?;
            let wasm_c = verifier
                .call_verify_consistency(
                    &mut store,
                    &old_root,
                    m as u32,
                    &native_root,
                    n as u32,
                    &cproof,
                )
                .map_err(|e| HostError::Runtime(e.to_string()))?;
            if nat_c != wasm_c || !nat_c {
                return Err(HostError::Mismatch {
                    suite: "evidence-ledger/consistency".into(),
                    case: format!("m={m},n={n}"),
                    detail: format!("native={nat_c}, wasm={wasm_c}"),
                });
            }
            cases += 1;
        }
    }

    // Verify full JSON bundle (valid + 1-byte tampered leaf).
    let old_root = compute_root(&leaves[..4]);
    let new_root = compute_root(&leaves);
    let inc = generate_inclusion_proof(&leaves, 5).unwrap_or_default();
    let cons = generate_consistency_proof(&leaves, 4).unwrap_or_default();
    let valid_bundle = json!({
        "leaf": leaves[5],
        "inclusion_proof": inc,
        "root": new_root,
        "consistency": {
            "old_root": old_root,
            "old_size": 4,
            "new_root": new_root,
            "new_size": leaves.len(),
            "proof": cons,
        }
    });
    store
        .set_fuel(DEFAULT_CALL_FUEL)
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    let ok_res = verifier
        .call_verify_bundle(&mut store, &valid_bundle.to_string())
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    if ok_res.is_err() {
        return Err(HostError::Mismatch {
            suite: "evidence-ledger/bundle".into(),
            case: "valid".into(),
            detail: format!("expected Ok, got {ok_res:?}"),
        });
    }
    cases += 1;

    let mut bad_bundle = valid_bundle;
    bad_bundle["leaf"] = json!("evidence-vertex:0005:session-tampered");
    store
        .set_fuel(DEFAULT_CALL_FUEL)
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    let err_res = verifier
        .call_verify_bundle(&mut store, &bad_bundle.to_string())
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    if err_res.is_ok() {
        return Err(HostError::Mismatch {
            suite: "evidence-ledger/bundle".into(),
            case: "tampered".into(),
            detail: "expected Err on tampered bundle".into(),
        });
    }
    cases += 1;

    Ok(cases)
}

/// Emit real signed cryptographic fixtures for offline browser verification:
/// - Real ML-DSA-65 signed `ucm-receipt-v1` + trusted key list
/// - Real RFC 6962 Evidence Ledger Merkle inclusion + consistency proof bundle
/// - Real detached ML-DSA-65 Lattice signature + public key + payload
pub fn emit_browser_fixtures(out_path: &Path) -> Result<String, HostError> {
    // 1. Real ML-DSA-65 signed UCM receipt.
    let ucm_key = generate_sign_keypair();
    let ucm_pub_hex = hex::encode(&ucm_key.public);
    let ucm_node_id = node_id_for(&ucm_pub_hex);
    let prog_src = "input price: money[EUR];\nround(price * 1.081, 2, \"half_even\")";
    let inputs = json!({ "price": "100.00 EUR" });
    let prog = load_program(Some(prog_src), None).map_err(|e| HostError::Vector(e.to_string()))?;
    let lib = Library::builtin().map_err(|e| HostError::Vector(e.to_string()))?;
    let out = evaluate(&prog, &inputs, Limits::DEFAULT, &lib)
        .map_err(|e| HostError::Vector(e.to_string()))?;
    let binding = ActionBinding {
        session_id: Some("offline-browser-demo-session".to_string()),
        manifest_digest: Some(
            "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_string(),
        ),
    };
    let receipt = issue_with_signer(
        &ucm_node_id,
        &ucm_pub_hex,
        "2026-12-06T00:00:00Z",
        &prog,
        &inputs,
        &out,
        &lib,
        ProgramSource::Agent,
        &binding,
        |payload| {
            mldsa65_sign_detached(payload, &ucm_key)
                .map(hex::encode)
                .map_err(|e| ReceiptError::Key(e.to_string()))
        },
    )
    .map_err(|e| HostError::Vector(e.to_string()))?;
    let expected_receipt_digest =
        receipt_digest(&receipt).map_err(|e| HostError::Vector(e.to_string()))?;
    let trusted_keys = json!([ucm_pub_hex]);

    // 2. Real RFC 6962 Evidence Ledger inclusion + consistency proof bundle.
    let leaves: Vec<String> = vec![
        "aep.evidence.v1|seq=1|action=root:init|verdict=ALLOW".into(),
        "aep.evidence.v1|seq=2|action=ucm:eval|verdict=ALLOW".into(),
        "aep.evidence.v1|seq=3|action=admit:check|verdict=ALLOW".into(),
        "aep.evidence.v1|seq=4|action=lattice:seal|verdict=ALLOW".into(),
        "aep.evidence.v1|seq=5|action=ledger:commit|verdict=ALLOW".into(),
    ];
    let old_root = compute_root(&leaves[..3]);
    let new_root = compute_root(&leaves);
    let inclusion_proof = generate_inclusion_proof(&leaves, 2).unwrap_or_default();
    let consistency_proof = generate_consistency_proof(&leaves, 3).unwrap_or_default();
    let merkle_bundle = json!({
        "leaf": leaves[2],
        "inclusion_proof": inclusion_proof,
        "root": new_root,
        "consistency": {
            "old_root": old_root,
            "old_size": 3,
            "new_root": new_root,
            "new_size": leaves.len(),
            "proof": consistency_proof
        }
    });

    // 3. Real detached ML-DSA-65 Lattice signature.
    let lat_key = generate_sign_keypair();
    let lat_payload = "aep.lattice.v1|offline-browser-demo-payload|seq=1";
    let lat_sig = mldsa65_sign_detached(lat_payload.as_bytes(), &lat_key)
        .map_err(|e| HostError::Vector(e.to_string()))?;

    let doc: J = json!({
        "schema": "aep.wasm.browser.fixtures.v1",
        "ucm": {
            "receipt": receipt,
            "trusted_keys": trusted_keys,
            "expected_receipt_digest": expected_receipt_digest
        },
        "evidence_ledger": merkle_bundle,
        "lattice": {
            "key_id": "demo-node-key",
            "public_key_hex": hex::encode(&lat_key.public),
            "payload_utf8": lat_payload,
            "signature_hex": hex::encode(&lat_sig)
        }
    });

    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| HostError::Read {
            path: parent.display().to_string(),
            source,
        })?;
    }
    let body = serde_json::to_string_pretty(&doc).map_err(|e| HostError::Vector(e.to_string()))?;
    std::fs::write(out_path, &body).map_err(|source| HostError::Read {
        path: out_path.display().to_string(),
        source,
    })?;
    Ok(json!({
        "status": "ok",
        "out": out_path.display().to_string(),
        "ucm_receipt_digest": expected_receipt_digest,
        "merkle_root": new_root,
        "lattice_key_id": "demo-node-key"
    })
    .to_string())
}
