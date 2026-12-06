//! Thin WebAssembly component (`aep:lattice@2.9.0`) delegating directly to
//! `aep-lattice-crypto` and `aep-lattice-channel` for public-key-only verification
//! and canonical frame digests. Private keys never enter this component.

#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code, unused_imports))]

use aep_lattice_channel::{frame_binding_from, frame_digest, LatticeChannelFrame};
use aep_lattice_crypto::{
    kem_fingerprint, mldsa65_verify_detached, verify_capsule_signature,
    verify_capsule_signature_with_binding, PQEncryptedCapsule,
};
use serde::Serialize;

/// Pure Rust verification outcome shared by the WASM export and native differential checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CoreVerifyOutcome {
    pub valid: bool,
    pub reason: Option<String>,
    pub frame_digest: Option<String>,
    pub kem_fingerprint: Option<String>,
}

fn deny_outcome(reason: impl Into<String>) -> CoreVerifyOutcome {
    CoreVerifyOutcome {
        valid: false,
        reason: Some(reason.into()),
        frame_digest: None,
        kem_fingerprint: None,
    }
}

/// Verify a `PQEncryptedCapsule` JSON signature with an explicit public verifying key.
pub fn verify_capsule_json(
    capsule_json: &str,
    public_key: Option<&[u8]>,
    binding: Option<&[u8]>,
) -> CoreVerifyOutcome {
    let Some(pub_key) = public_key else {
        return deny_outcome("trusted public key not found");
    };
    let capsule: PQEncryptedCapsule = match serde_json::from_str(capsule_json) {
        Ok(c) => c,
        Err(err) => return deny_outcome(format!("capsule JSON parse error: {err}")),
    };
    let res = match binding {
        Some(b) => verify_capsule_signature_with_binding(&capsule, pub_key, b),
        None => verify_capsule_signature(&capsule, pub_key),
    };
    match res {
        Ok(()) => CoreVerifyOutcome {
            valid: true,
            reason: None,
            frame_digest: None,
            kem_fingerprint: Some(kem_fingerprint(pub_key)),
        },
        Err(err) => deny_outcome(format!("capsule verification failed: {err}")),
    }
}

/// Verify a `LatticeChannelFrame` JSON signature and canonical frame binding with an explicit public key.
pub fn verify_frame_json(frame_json: &str, public_key: Option<&[u8]>) -> CoreVerifyOutcome {
    let Some(pub_key) = public_key else {
        return deny_outcome("trusted public key not found");
    };
    let frame: LatticeChannelFrame = match serde_json::from_str(frame_json) {
        Ok(f) => f,
        Err(err) => return deny_outcome(format!("frame JSON parse error: {err}")),
    };
    let binding = match frame_binding_from(&frame) {
        Ok(b) => b,
        Err(err) => return deny_outcome(format!("invalid frame header binding: {err}")),
    };
    let digest = match frame_digest(&frame) {
        Ok(d) => d,
        Err(err) => return deny_outcome(format!("frame digest error: {err}")),
    };
    match verify_capsule_signature_with_binding(&frame.capsule, pub_key, &binding) {
        Ok(()) => CoreVerifyOutcome {
            valid: true,
            reason: None,
            frame_digest: Some(digest),
            kem_fingerprint: Some(kem_fingerprint(pub_key)),
        },
        Err(err) => deny_outcome(format!("frame signature verification failed: {err}")),
    }
}

/// Compute the deterministic canonical SHA-256 hex digest of a `LatticeChannelFrame` JSON.
pub fn compute_frame_digest(frame_json: &str) -> Result<String, String> {
    let frame: LatticeChannelFrame =
        serde_json::from_str(frame_json).map_err(|err| format!("frame JSON parse error: {err}"))?;
    frame_digest(&frame).map_err(|err| format!("frame digest error: {err}"))
}

/// Verify a detached ML-DSA-65 signature over payload bytes with an explicit public key.
pub fn verify_detached_bytes(
    payload: &[u8],
    signature: &[u8],
    public_key: Option<&[u8]>,
) -> CoreVerifyOutcome {
    let Some(pub_key) = public_key else {
        return deny_outcome("trusted public key not found");
    };
    match mldsa65_verify_detached(payload, signature, pub_key) {
        Ok(()) => CoreVerifyOutcome {
            valid: true,
            reason: None,
            frame_digest: None,
            kem_fingerprint: Some(kem_fingerprint(pub_key)),
        },
        Err(err) => deny_outcome(format!("detached signature verification failed: {err}")),
    }
}

#[cfg(target_arch = "wasm32")]
mod component {
    use super::*;

    // SAFETY: Generated strictly by `wit-bindgen` for the WebAssembly Component Model ABI.
    // No hand-written `unsafe` code exists anywhere in this crate.
    #[allow(unsafe_code, clippy::undocumented_unsafe_blocks, clippy::all)]
    mod bindings {
        wit_bindgen::generate!({
            world: "lattice",
            path: "../../wit/lattice",
            generate_all,
        });
    }

    use bindings::aep::host::keys;
    use bindings::exports::aep::lattice::verifier::{Guest, VerifyOutcome};

    fn to_wit(out: CoreVerifyOutcome) -> VerifyOutcome {
        VerifyOutcome {
            valid: out.valid,
            reason: out.reason,
            frame_digest: out.frame_digest,
            kem_fingerprint: out.kem_fingerprint,
        }
    }

    struct LatticeComponent;

    impl Guest for LatticeComponent {
        fn verify_capsule(
            capsule_json: String,
            key_id: String,
            binding: Option<Vec<u8>>,
        ) -> VerifyOutcome {
            let pk = keys::get_public_key(&key_id);
            to_wit(verify_capsule_json(
                &capsule_json,
                pk.as_deref(),
                binding.as_deref(),
            ))
        }

        fn verify_frame(frame_json: String, key_id: String) -> VerifyOutcome {
            let pk = keys::get_public_key(&key_id);
            to_wit(verify_frame_json(&frame_json, pk.as_deref()))
        }

        fn frame_digest(frame_json: String) -> Result<String, String> {
            compute_frame_digest(&frame_json)
        }

        fn verify_detached(payload: Vec<u8>, signature: Vec<u8>, key_id: String) -> VerifyOutcome {
            let pk = keys::get_public_key(&key_id);
            to_wit(verify_detached_bytes(&payload, &signature, pk.as_deref()))
        }
    }

    #[allow(unsafe_code, clippy::undocumented_unsafe_blocks, clippy::all)]
    mod export_impl {
        use super::{bindings, LatticeComponent};
        bindings::export!(LatticeComponent with_types_in bindings);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_key_denies_as_value() {
        let out = verify_detached_bytes(b"hello", b"sig", None);
        assert!(!out.valid);
        assert!(out.reason.is_some());
    }

    #[test]
    fn detached_signature_verifies_and_tamper_fails() {
        let kp = aep_lattice_crypto::generate_sign_keypair();
        let sig = aep_lattice_crypto::mldsa65_sign_detached(b"aep-kernel", &kp).expect("sign");
        let ok = verify_detached_bytes(b"aep-kernel", &sig, Some(&kp.public));
        assert!(ok.valid);
        let bad = verify_detached_bytes(b"aep-kernel!", &sig, Some(&kp.public));
        assert!(!bad.valid);
    }
}
