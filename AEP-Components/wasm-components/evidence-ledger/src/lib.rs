//! Thin WebAssembly component (`aep:evidence-ledger@2.9.0`) delegating directly to the pure
//! RFC 6962 Merkle verification functions in `aep-evidence-ledger` with zero host imports.

#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code, unused_imports))]

use aep_evidence_ledger::merkle::{compute_root, verify_consistency_proof, verify_inclusion_proof};
use serde::Deserialize;
use serde_json::json;

#[derive(Debug, Deserialize)]
struct ConsistencySection {
    old_root: String,
    old_size: usize,
    new_root: String,
    new_size: usize,
    proof: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ProofBundle {
    leaf: String,
    inclusion_proof: Vec<String>,
    root: String,
    #[serde(default)]
    consistency: Option<ConsistencySection>,
}

/// Pure core bundle verifier shared by unit tests, differential verification and the WIT export.
pub fn verify_bundle_json(bundle_json: &str) -> Result<String, String> {
    let bundle: ProofBundle = serde_json::from_str(bundle_json).map_err(|err| {
        json!({
            "valid": false,
            "code": "invalid_json",
            "message": format!("bundle JSON parse error: {err}")
        })
        .to_string()
    })?;

    let inclusion_ok = verify_inclusion_proof(&bundle.leaf, &bundle.inclusion_proof, &bundle.root);
    if !inclusion_ok {
        return Err(json!({
            "valid": false,
            "code": "inclusion_proof_invalid",
            "message": "RFC 6962 inclusion proof does not match the claimed Merkle root"
        })
        .to_string());
    }

    let mut consistency_checked = false;
    if let Some(c) = &bundle.consistency {
        consistency_checked = true;
        if c.new_root.trim() != bundle.root.trim() {
            return Err(json!({
                "valid": false,
                "code": "consistency_root_mismatch",
                "message": "consistency new_root does not equal bundle root"
            })
            .to_string());
        }
        let ok =
            verify_consistency_proof(&c.old_root, c.old_size, &c.new_root, c.new_size, &c.proof);
        if !ok {
            return Err(json!({
                "valid": false,
                "code": "consistency_proof_invalid",
                "message": "RFC 6962 consistency proof failed verification"
            })
            .to_string());
        }
    }

    Ok(json!({
        "valid": true,
        "root": bundle.root.trim(),
        "inclusion_verified": true,
        "consistency_verified": consistency_checked
    })
    .to_string())
}

#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code, clippy::undocumented_unsafe_blocks, clippy::all)]
mod component {
    use super::*;

    // SAFETY: Generated strictly by `wit-bindgen` for the WebAssembly Component Model ABI.
    // No hand-written `unsafe` code exists anywhere in this crate.
    mod bindings {
        wit_bindgen::generate!({
            world: "evidence-ledger",
            path: "../../wit/evidence-ledger",
        });
    }

    use bindings::exports::aep::evidence_ledger::verifier::Guest;

    struct EvidenceLedgerComponent;

    impl Guest for EvidenceLedgerComponent {
        fn compute_root(leaves: Vec<String>) -> String {
            compute_root(&leaves)
        }

        fn verify_inclusion(leaf: String, proof: Vec<String>, root: String) -> bool {
            verify_inclusion_proof(&leaf, &proof, &root)
        }

        fn verify_consistency(
            old_root: String,
            old_size: u32,
            new_root: String,
            new_size: u32,
            proof: Vec<String>,
        ) -> bool {
            verify_consistency_proof(
                &old_root,
                old_size as usize,
                &new_root,
                new_size as usize,
                &proof,
            )
        }

        fn verify_bundle(bundle_json: String) -> Result<String, String> {
            verify_bundle_json(&bundle_json)
        }
    }

    bindings::export!(EvidenceLedgerComponent with_types_in bindings);
}

#[cfg(test)]
mod tests {
    use super::*;
    use aep_evidence_ledger::merkle::{generate_consistency_proof, generate_inclusion_proof};

    #[test]
    fn verifies_real_rfc6962_bundle_and_rejects_one_byte_tamper() {
        let leaves = vec![
            "entry:0001:session-alpha".to_string(),
            "entry:0002:session-alpha".to_string(),
            "entry:0003:session-alpha".to_string(),
            "entry:0004:session-alpha".to_string(),
            "entry:0005:session-alpha".to_string(),
        ];
        let old_root = compute_root(&leaves[..3]);
        let new_root = compute_root(&leaves);
        let inc = generate_inclusion_proof(&leaves, 2).unwrap_or_default();
        let cons = generate_consistency_proof(&leaves, 3).unwrap_or_default();

        let bundle = json!({
            "leaf": leaves[2],
            "inclusion_proof": inc,
            "root": new_root,
            "consistency": {
                "old_root": old_root,
                "old_size": 3,
                "new_root": new_root,
                "new_size": 5,
                "proof": cons
            }
        });
        assert!(verify_bundle_json(&bundle.to_string()).is_ok());

        let mut tampered_leaf = bundle.clone();
        tampered_leaf["leaf"] = json!("entry:0003:session-alphb");
        assert!(verify_bundle_json(&tampered_leaf.to_string()).is_err());

        let mut tampered_root = bundle.clone();
        let mut chars: Vec<char> = new_root.chars().collect();
        chars[0] = if chars[0] == '0' { '1' } else { '0' };
        let bad_root: String = chars.into_iter().collect();
        tampered_root["root"] = json!(bad_root);
        assert!(verify_bundle_json(&tampered_root.to_string()).is_err());
    }
}
