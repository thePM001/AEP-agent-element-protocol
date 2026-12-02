//! Verified Timestamp Authority (TSA) receipt validation and Strand B `tsa_witness` sealing.
//!
//! Refuses unsigned or simulated (`local:`, `offline:`, `tsa-failed:`) tokens under strict
//! validation (DENY on miss) and verifies cryptographic ML-DSA-65 or Ed25519 TSA signatures
//! against pinned trust anchors over `(target_hash, issued_at, tsa_id)`.

use crate::canonical::canonical_json_string;
use crate::crypto::{verify_witness_signature, WitnessSignature};
use crate::helix::{
    HelicalLedger, HelixError, VerificationKind, VerificationRungInput, VerificationVertex,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TsaError {
    #[error("simulated or failed TSA token refused (DENY on miss): {0}")]
    SimulatedTokenRefused(String),
    #[error("TSA receipt target hash mismatch: expected {expected}, got {got}")]
    TargetHashMismatch { expected: String, got: String },
    #[error("untrusted TSA authority key for {0} (DENY on miss)")]
    UntrustedAuthority(String),
    #[error("invalid TSA cryptographic signature from {0} (DENY on miss)")]
    InvalidSignature(String),
    #[error("helix error: {0}")]
    Helix(#[from] HelixError),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTsaReceipt {
    pub tsa_id: String,
    pub target_hash: String,
    pub issued_at: String,
    pub serial: String,
    pub token: String,
    pub signature: WitnessSignature,
}

/// Build the canonical payload bytes signed by a trusted TSA.
pub fn tsa_signing_payload(
    tsa_id: &str,
    target_hash: &str,
    issued_at: &str,
    serial: &str,
) -> Result<Vec<u8>, TsaError> {
    let canon = canonical_json_string(&json!({
        "issued_at": issued_at,
        "serial": serial,
        "target_hash": target_hash,
        "tsa_id": tsa_id,
    }))?;
    Ok(canon.into_bytes())
}

/// Strictly verify a signed TSA receipt against pinned trust anchors (DENY on miss).
pub fn verify_tsa_receipt(
    receipt: &SignedTsaReceipt,
    expected_target_hash: &str,
    trusted_tsa_keys: &BTreeMap<String, String>,
) -> Result<(), TsaError> {
    let tok = receipt.token.trim();
    if tok.is_empty()
        || tok.starts_with("local:")
        || tok.starts_with("offline:")
        || tok.starts_with("tsa-failed:")
    {
        return Err(TsaError::SimulatedTokenRefused(tok.to_string()));
    }
    if receipt.target_hash != expected_target_hash {
        return Err(TsaError::TargetHashMismatch {
            expected: expected_target_hash.to_string(),
            got: receipt.target_hash.clone(),
        });
    }
    match trusted_tsa_keys.get(&receipt.tsa_id) {
        Some(pinned) if pinned.eq_ignore_ascii_case(&receipt.signature.public_key_hex) => {}
        _ => return Err(TsaError::UntrustedAuthority(receipt.tsa_id.clone())),
    }
    let payload = tsa_signing_payload(
        &receipt.tsa_id,
        &receipt.target_hash,
        &receipt.issued_at,
        &receipt.serial,
    )?;
    if !verify_witness_signature(&payload, &receipt.signature) {
        return Err(TsaError::InvalidSignature(receipt.tsa_id.clone()));
    }
    Ok(())
}

/// Seal a verified TSA receipt onto Strand B as a `tsa_witness` vertex.
pub fn seal_tsa_witness(
    ledger: &mut HelicalLedger,
    receipt: &SignedTsaReceipt,
    expected_target_hash: &str,
    trusted_tsa_keys: &BTreeMap<String, String>,
    rung_signatures: Vec<WitnessSignature>,
) -> Result<VerificationVertex, TsaError> {
    verify_tsa_receipt(receipt, expected_target_hash, trusted_tsa_keys)?;
    let verif = ledger.seal_verification_rung(VerificationRungInput {
        ts: receipt.issued_at.clone(),
        kind: VerificationKind::TsaWitness,
        witness_id: receipt.tsa_id.clone(),
        entry_frontier: None,
        verif_parents: None,
        metadata: json!({
            "issued_at": receipt.issued_at,
            "serial": receipt.serial,
            "target_hash": receipt.target_hash,
            "token": receipt.token,
            "tsa_id": receipt.tsa_id,
        }),
        signatures: rung_signatures,
    })?;
    Ok(verif)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Ed25519WitnessKey;

    #[test]
    fn tsa_verifier_accepts_anchored_receipt_and_rejects_simulated_tokens() {
        let key = Ed25519WitnessKey::generate("tsa-eu-1").ok();
        assert!(key.is_some());
        let Some(k) = key else { return };

        let target = "sha256:1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
        let payload =
            tsa_signing_payload("tsa-eu-1", target, "2026-12-02T08:05:00.000Z", "SER-1").ok();
        assert!(payload.is_some());
        let Some(p) = payload else { return };
        let sig = k.sign(&p).ok();
        assert!(sig.is_some());
        let Some(s) = sig else { return };

        let mut anchors = BTreeMap::new();
        anchors.insert("tsa-eu-1".to_string(), k.public_hex.clone());

        let receipt = SignedTsaReceipt {
            tsa_id: "tsa-eu-1".into(),
            target_hash: target.into(),
            issued_at: "2026-12-02T08:05:00.000Z".into(),
            serial: "SER-1".into(),
            token: "tsa:verified-ser-1".into(),
            signature: s.clone(),
        };
        assert!(verify_tsa_receipt(&receipt, target, &anchors).is_ok());

        // Simulated local token must be refused (DENY on miss).
        let mut fake = receipt.clone();
        fake.token = "local:deadbeef".into();
        assert!(matches!(
            verify_tsa_receipt(&fake, target, &anchors),
            Err(TsaError::SimulatedTokenRefused(_))
        ));

        // Untrusted authority must be refused.
        assert!(matches!(
            verify_tsa_receipt(&receipt, target, &BTreeMap::new()),
            Err(TsaError::UntrustedAuthority(_))
        ));
    }
}
