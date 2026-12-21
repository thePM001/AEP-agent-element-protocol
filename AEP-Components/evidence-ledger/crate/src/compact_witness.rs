//! Compact HTTP-header-safe `extensions.aep` witness references (`< 750` bytes JSON) linking
//! x402 v2 `PAYMENT-RESPONSE` headers to detached full ML-DSA-65 `VerificationVertex` records.

use crate::canonical::{canonical_json_string, sha256_hex};
use crate::crypto::{
    verify_witness_signature_pinned, Ed25519WitnessKey, WitnessSignature, ALG_ED25519,
    ALG_ML_DSA_65,
};
use crate::helix::{compute_verif_vertex_id, HelixError, VerificationVertex};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
use base64::Engine;
use serde::{Deserialize, Serialize};

pub const COMPACT_WITNESS_VERSION_V1: &str = "1";
/// Strict JSON byte ceiling for compact HTTP header witness payloads (`< 750` bytes).
pub const MAX_COMPACT_HEADER_WITNESS_JSON_BYTES: usize = 750;

/// Compact HTTP-header-safe `extensions.aep` witness reference (`< 750` bytes JSON) linking
/// a `PAYMENT-RESPONSE` header to the detached full ML-DSA-65 `VerificationVertex` at `witness_uri`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactHeaderWitness {
    pub version: String,
    pub verif_id: String,
    pub helical_turn: u64,
    pub merkle_root: String,
    pub witness_sha256: String,
    pub key_id: String,
    pub ed25519_sig_b64u: String,
    pub witness_uri: String,
}

fn validate_compact_witness_uri(uri: &str, verif_id: &str) -> Result<(), HelixError> {
    if !uri.starts_with("https://") || uri.len() > 256 {
        return Err(HelixError::CompactWitness(String::from(
            "witness_uri must be a bounded https:// URI (<= 256 bytes)",
        )));
    }
    if uri.contains("..")
        || uri.contains('%')
        || uri.contains('\\')
        || uri.contains('"')
        || uri.contains('?')
        || uri.contains('#')
        || uri.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return Err(HelixError::CompactWitness(String::from(
            "witness_uri contains forbidden traversal or control bytes",
        )));
    }
    let Some(prefix) = uri.strip_suffix(verif_id) else {
        return Err(HelixError::CompactWitness(format!(
            "witness_uri must end with '/v1/witnesses/{verif_id}'"
        )));
    };
    if !prefix.ends_with("/v1/witnesses/") {
        return Err(HelixError::CompactWitness(format!(
            "witness_uri must end with '/v1/witnesses/{verif_id}'"
        )));
    }
    Ok(())
}

fn validate_compact_key_id(key_id: &str) -> Result<(), HelixError> {
    if key_id.is_empty()
        || key_id.len() > 64
        || !key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(HelixError::CompactWitness(String::from(
            "key_id must be 1..=64 safe ASCII characters",
        )));
    }
    Ok(())
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a
        .iter()
        .zip(b.iter())
        .fold(0u8, |acc, (&x, &y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// Convert a signed `VerificationVertex` into a compact `< 750`-byte `CompactHeaderWitness`
/// suitable for HTTP `PAYMENT-RESPONSE` `extensions.aep` headers.
///
/// Computes `witness_sha256` over the canonical sorted-key JSON of `verif` and encodes the
/// vertex's `Ed25519` witness signature (preferring `witness_id == key_id`) as 86-char
/// Base64URL-no-pad. Returns `Err` (`DENY on miss`) if no valid 64-byte `Ed25519` signature
/// is attached or if the serialized compact JSON reaches 750 bytes.
pub fn to_compact_header_witness(
    verif: &VerificationVertex,
    witness_uri: &str,
    key_id: &str,
) -> Result<CompactHeaderWitness, HelixError> {
    validate_compact_key_id(key_id)?;
    validate_compact_witness_uri(witness_uri, &verif.verif_id)?;
    if verif.merkle_root.len() != 64
        || !verif
            .merkle_root
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(HelixError::CompactWitness(String::from(
            "merkle_root must be 64 lowercase hex characters",
        )));
    }

    let ed_sig = verif
        .signatures
        .iter()
        .find(|s| s.algorithm.eq_ignore_ascii_case(ALG_ED25519) && s.witness_id == key_id)
        .or_else(|| {
            verif
                .signatures
                .iter()
                .find(|s| s.algorithm.eq_ignore_ascii_case(ALG_ED25519))
        })
        .ok_or_else(|| {
            HelixError::CompactWitness(String::from(
                "VerificationVertex missing Ed25519 WitnessSignature required for compact header",
            ))
        })?;

    let sig_bytes = hex::decode(ed_sig.signature_hex.trim()).map_err(|_| {
        HelixError::CompactWitness(String::from("invalid Ed25519 signature hex on vertex"))
    })?;
    if sig_bytes.len() != 64 || sig_bytes.iter().all(|&b| b == 0) {
        return Err(HelixError::CompactWitness(String::from(
            "Ed25519 signature must be 64 non-zero bytes",
        )));
    }

    let canon_val = serde_json::to_value(verif)?;
    let canon_json = canonical_json_string(&canon_val)?;
    let witness_sha256 = sha256_hex(canon_json.as_bytes());
    let compact = CompactHeaderWitness {
        version: String::from(COMPACT_WITNESS_VERSION_V1),
        verif_id: verif.verif_id.clone(),
        helical_turn: verif.helical_turn,
        merkle_root: verif.merkle_root.clone(),
        witness_sha256,
        key_id: key_id.to_string(),
        ed25519_sig_b64u: B64U.encode(&sig_bytes),
        witness_uri: witness_uri.to_string(),
    };
    let compact_bytes = serde_json::to_vec(&compact)?;
    if compact_bytes.len() >= MAX_COMPACT_HEADER_WITNESS_JSON_BYTES {
        return Err(HelixError::CompactWitness(format!(
            "compact header witness JSON {} bytes must stay < {MAX_COMPACT_HEADER_WITNESS_JSON_BYTES}",
            compact_bytes.len()
        )));
    }
    Ok(compact)
}

/// Sign `verif.verif_id.as_bytes()` with `ed25519_key`, attach it to a cloned vertex, and return
/// both the canonical detached vertex JSON bytes and its compact `< 750`-byte `CompactHeaderWitness`.
pub fn to_compact_header_witness_signed(
    verif: &VerificationVertex,
    witness_uri: &str,
    key_id: &str,
    ed25519_key: &Ed25519WitnessKey,
) -> Result<(CompactHeaderWitness, Vec<u8>), HelixError> {
    let mut with_ed = verif.clone();
    let has_ed = with_ed
        .signatures
        .iter()
        .any(|s| s.algorithm.eq_ignore_ascii_case(ALG_ED25519) && s.witness_id == key_id);
    if !has_ed {
        let mut sig = ed25519_key
            .sign(with_ed.verif_id.as_bytes())
            .map_err(|e| HelixError::CompactWitness(e.to_string()))?;
        sig.witness_id = key_id.to_string();
        with_ed.signatures.push(sig);
    }
    let compact = to_compact_header_witness(&with_ed, witness_uri, key_id)?;
    let canon_val = serde_json::to_value(&with_ed)?;
    let canon_json = canonical_json_string(&canon_val)?;
    Ok((compact, canon_json.into_bytes()))
}

/// Verify a detached `VerificationVertex` JSON payload against its compact header witness
/// plus pinned Ed25519 (and optional ML-DSA-65) witness public keys (`DENY on miss`).
pub fn verify_compact_header_witness(
    compact: &CompactHeaderWitness,
    detached_verif_json: &[u8],
    pinned_ed25519_pub_hex: &str,
    pinned_mldsa65_pub_hex: Option<&str>,
) -> Result<VerificationVertex, HelixError> {
    let computed = sha256_hex(detached_verif_json);
    if !ct_eq_bytes(computed.as_bytes(), compact.witness_sha256.as_bytes()) {
        return Err(HelixError::CompactWitness(String::from(
            "detached witness body SHA-256 mismatch against compact witness_sha256 (DENY on miss)",
        )));
    }
    let verif: VerificationVertex = serde_json::from_slice(detached_verif_json)?;
    if verif.verif_id != compact.verif_id
        || verif.helical_turn != compact.helical_turn
        || verif.merkle_root != compact.merkle_root
    {
        return Err(HelixError::CompactWitness(String::from(
            "detached VerificationVertex fields mismatch compact header",
        )));
    }
    let expected_id = compute_verif_vertex_id(&verif)?;
    if expected_id != verif.verif_id {
        return Err(HelixError::CompactWitness(String::from(
            "detached VerificationVertex verif_id tamper detected",
        )));
    }
    let ed_sig_bytes = B64U
        .decode(compact.ed25519_sig_b64u.as_bytes())
        .map_err(|_| HelixError::CompactWitness(String::from("bad ed25519_sig_b64u")))?;
    let synthetic_ed = WitnessSignature {
        algorithm: String::from(ALG_ED25519),
        witness_id: compact.key_id.clone(),
        public_key_hex: pinned_ed25519_pub_hex.to_string(),
        signature_hex: hex::encode(&ed_sig_bytes),
    };
    if !verify_witness_signature_pinned(
        verif.verif_id.as_bytes(),
        &synthetic_ed,
        pinned_ed25519_pub_hex,
    ) {
        return Err(HelixError::CompactWitness(String::from(
            "compact Ed25519 signature verification failed against pinned key",
        )));
    }
    if let Some(mldsa_pub) = pinned_mldsa65_pub_hex {
        let mldsa_sig = verif
            .signatures
            .iter()
            .find(|s| s.algorithm.eq_ignore_ascii_case(ALG_ML_DSA_65))
            .ok_or_else(|| {
                HelixError::CompactWitness(String::from(
                    "detached VerificationVertex missing ML-DSA-65 signature",
                ))
            })?;
        if !verify_witness_signature_pinned(verif.verif_id.as_bytes(), mldsa_sig, mldsa_pub) {
            return Err(HelixError::CompactWitness(String::from(
                "detached ML-DSA-65 signature verification failed against pinned key",
            )));
        }
    }
    Ok(verif)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::helix::{
        CostRecord, EntryAppendInput, HelicalLedger, VerificationKind, VerificationRungInput,
    };
    use serde_json::json;

    #[test]
    fn compact_header_witness_and_optional_cost_micro_usd_preserve_backward_compat() {
        let mut ledger = HelicalLedger::new("sess-compact-01", Some(4)).expect("ledger");

        // Legacy CostRecord JSON without cost_micro_usd deserializes cleanly and skips None on serialize.
        let legacy_cost: CostRecord = serde_json::from_str(
            r#"{"input_cost":0.001,"output_cost":0.002,"total_cost":0.003,"currency":"USD"}"#,
        )
        .expect("legacy cost");
        assert_eq!(legacy_cost.cost_micro_usd, None);
        assert!(!serde_json::to_string(&legacy_cost)
            .expect("ser")
            .contains("cost_micro_usd"));

        // Exact integer micro-USD cost record serializes cost_micro_usd alongside legacy f64 fields.
        let micro_cost = CostRecord {
            input_cost: 0.004,
            output_cost: 0.006,
            total_cost: 0.01,
            currency: String::from("USD"),
            cost_micro_usd: Some(10_000),
        };
        let micro_json = serde_json::to_string(&micro_cost).expect("micro ser");
        assert!(micro_json.contains(r#""cost_micro_usd":10000"#));
        let roundtrip: CostRecord = serde_json::from_str(&micro_json).expect("micro de");
        assert_eq!(roundtrip.cost_micro_usd, Some(10_000));

        let _ = ledger
            .append_entry(EntryAppendInput {
                ts: "2026-12-21T08:00:00Z".into(),
                actor_id: "agent-buyer".into(),
                entry_type: "x402:settled".into(),
                parents: None,
                anchor_verif_id: None,
                compensates_vertex_id: None,
                data: json!({"sku": "aep-starter-addon-v1"}),
                state_ref: None,
                tokens: None,
                cost: Some(micro_cost),
                policy_scope_hash: None,
            })
            .expect("entry");

        let mut rung = ledger
            .seal_verification_rung(VerificationRungInput {
                ts: "2026-12-21T08:00:01Z".into(),
                kind: VerificationKind::PqAttestation,
                witness_id: "fa-vending-mint-mldsa65-v1".into(),
                entry_frontier: None,
                verif_parents: None,
                metadata: json!({"rail": "base-usdc"}),
                signatures: Vec::new(),
            })
            .expect("rung");

        let mldsa = crate::crypto::MlDsaWitnessKey::generate("fa-vending-mint-mldsa65-v1");
        let ed = crate::crypto::Ed25519WitnessKey::generate("fa-witness-ed25519-01").expect("ed");
        let mldsa_sig = mldsa.sign(rung.verif_id.as_bytes()).expect("mldsa sign");
        rung.signatures.push(mldsa_sig);

        let witness_uri = format!(
            "https://api.fa.newlisbon.agency/v1/witnesses/{}",
            rung.verif_id
        );
        // Without Ed25519 signature, to_compact_header_witness MUST fail (DENY on miss).
        assert!(to_compact_header_witness(&rung, &witness_uri, "fa-witness-ed25519-01").is_err());

        let (compact, detached_bytes) =
            to_compact_header_witness_signed(&rung, &witness_uri, "fa-witness-ed25519-01", &ed)
                .expect("signed compact witness");
        let compact_json = serde_json::to_vec(&compact).expect("compact json");
        assert!(
            compact_json.len() < MAX_COMPACT_HEADER_WITNESS_JSON_BYTES,
            "compact witness {} bytes must be < 750",
            compact_json.len()
        );
        assert_eq!(compact.ed25519_sig_b64u.len(), 86);
        assert_eq!(compact.verif_id, rung.verif_id);

        // Full verification passes against pinned Ed25519 plus ML-DSA-65 keys.
        let verified = verify_compact_header_witness(
            &compact,
            &detached_bytes,
            &ed.public_hex,
            Some(&mldsa.public_hex),
        )
        .expect("verify detached");
        assert_eq!(verified.verif_id, rung.verif_id);

        // 1-byte flip in detached vertex body MUST fail (DENY on miss).
        let mut flipped = detached_bytes;
        flipped[0] ^= 0x01;
        assert!(verify_compact_header_witness(
            &compact,
            &flipped,
            &ed.public_hex,
            Some(&mldsa.public_hex),
        )
        .is_err());
    }
}
