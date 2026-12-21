//! Compact `extensions.aep` KYA request metadata and detached Evidence Ledger witness references.
//!
//! AgentMesh certificates in AEP 2.9 use local X.509 issuance (`identity_mode = "local-issuance"`)
//! and never claim remote attestation.

use crate::AirlockError;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Canonical `identity_mode` string for AgentMesh local issuance workload certificates.
pub const AGENTMESH_IDENTITY_MODE_LOCAL_ISSUANCE: &str = "local-issuance";
/// Canonical `extensions.aep` wire version.
pub const AEP_EXTENSION_VERSION: &str = "1";
/// Maximum serialized compact JSON byte length for `AepKyaRequestExtension` (`<= 512` bytes).
pub const MAX_AEP_KYA_REQUEST_JSON_BYTES: usize = 512;
/// Strict serialized compact JSON ceiling for `AepWitnessResponseExtension` (`< 750` bytes).
pub const MAX_AEP_WITNESS_RESPONSE_JSON_BYTES: usize = 750;
/// Maximum Base64 `PAYMENT-RESPONSE` header length when carrying compact `extensions.aep` (`<= 2 KiB`).
pub const MAX_PAYMENT_RESPONSE_HEADER_B64_BYTES: usize = 2048;

/// Returns true iff `s` is exactly 64 lowercase ASCII hex digits (SHA-256).
pub fn is_lowercase_hex_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Strictly validate a path-safe `verif_id` (`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`,
/// zero traversal segments `..`, zero slashes, zero percent-encoding and zero control bytes).
pub fn validate_verif_id(verif_id: &str) -> Result<(), AirlockError> {
    let bytes = verif_id.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return Err(AirlockError::InvalidUri(String::from(
            "verif_id must be 1..=128 ASCII characters",
        )));
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(AirlockError::InvalidUri(String::from(
            "verif_id must start with an ASCII alphanumeric character",
        )));
    }
    if matches!(bytes[bytes.len() - 1], b'.' | b':') {
        return Err(AirlockError::InvalidUri(String::from(
            "verif_id cannot end with '.' or ':'",
        )));
    }
    if verif_id.contains("..") || verif_id.contains("::") {
        return Err(AirlockError::InvalidUri(String::from(
            "verif_id contains forbidden '..' or '::' sequence",
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(AirlockError::InvalidUri(String::from(
            "verif_id contains forbidden path or encoding characters",
        )));
    }
    Ok(())
}

/// Validate a detached witness URI (`https://.../v1/witnesses/<verif_id>`, <= 256 bytes).
pub fn validate_witness_uri(uri: &str, expected_verif_id: &str) -> Result<(), AirlockError> {
    validate_verif_id(expected_verif_id)?;
    if !uri.starts_with("https://") || uri.len() > 256 {
        return Err(AirlockError::InvalidUri(String::from(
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
        return Err(AirlockError::InvalidUri(String::from(
            "witness_uri contains forbidden traversal, encoding or whitespace characters",
        )));
    }
    let Some(prefix) = uri.strip_suffix(expected_verif_id) else {
        return Err(AirlockError::InvalidUri(format!(
            "witness_uri must end with '/v1/witnesses/{expected_verif_id}'"
        )));
    };
    if !prefix.ends_with("/v1/witnesses/") {
        return Err(AirlockError::InvalidUri(format!(
            "witness_uri must end with '/v1/witnesses/{expected_verif_id}'"
        )));
    }
    Ok(())
}

#[inline]
fn airlock_starts_ascii_ci(slice: &[u8], needle_upper: &[u8]) -> bool {
    slice.len() >= needle_upper.len()
        && slice[..needle_upper.len()].eq_ignore_ascii_case(needle_upper)
}

#[inline]
fn airlock_u64_digits(mut value: u64) -> usize {
    let mut digits = 1usize;
    while value >= 10 {
        value /= 10;
        digits += 1;
    }
    digits
}

/// Refuse raw X.509 PEM or DER certificate chains inside compact HTTP headers (`DENY on miss`).
pub fn reject_embedded_x509_chain(raw: &str) -> Result<(), AirlockError> {
    let bytes = raw.as_bytes();
    let check_mii = bytes.len() >= 128;
    for i in 0..bytes.len() {
        let rest = &bytes[i..];
        let hit = match bytes[i] {
            b'-' => {
                airlock_starts_ascii_ci(rest, b"-----BEGIN")
                    || airlock_starts_ascii_ci(rest, b"-----END")
            }
            b'C' | b'c' => airlock_starts_ascii_ci(rest, b"CERTIFICATE"),
            b'P' | b'p' => airlock_starts_ascii_ci(rest, b"PRIVATE KEY"),
            b'M' if check_mii => rest.starts_with(b"MII"),
            _ => false,
        };
        if hit {
            return Err(AirlockError::InvalidJson(String::from(
                "raw X.509 PEM/DER chains are prohibited inside extensions.aep HTTP headers (DENY on miss)",
            )));
        }
    }
    Ok(())
}

fn ct_eq_ascii(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a
        .iter()
        .zip(b.iter())
        .fold(0u8, |acc, (&x, &y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// Compact buyer-side `extensions.aep` KYA request extension carried inside `PAYMENT-SIGNATURE`.
/// Strictly bounded to `<= 512` bytes JSON with AgentMesh `identity_mode = "local-issuance"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AepKyaRequest {
    pub version: String,
    pub identity_mode: String,
    pub spiffe_id: String,
    pub cert_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub did: Option<String>,
    pub capsule_hash: String,
}

/// Canonical cross-repo alias matching `fa_vending_core::x402::AepKyaRequestExtension`.
pub type AepKyaRequestExtension = AepKyaRequest;

impl AepKyaRequest {
    /// Construct a compact local-issuance KYA request extension and validate digest fields.
    /// An empty `did` string maps cleanly to `None` (optional `did`).
    pub fn local_issuance(
        spiffe_id: impl Into<String>,
        cert_sha256: impl Into<String>,
        did: impl Into<String>,
        capsule_hash: impl Into<String>,
    ) -> Result<Self, AirlockError> {
        let did_raw = did.into();
        let did_opt = if did_raw.trim().is_empty() {
            None
        } else {
            Some(did_raw)
        };
        Self::local_issuance_optional_did(spiffe_id, cert_sha256, did_opt, capsule_hash)
    }

    /// Construct a compact local-issuance KYA request extension with explicit optional `did`.
    pub fn local_issuance_optional_did(
        spiffe_id: impl Into<String>,
        cert_sha256: impl Into<String>,
        did: Option<String>,
        capsule_hash: impl Into<String>,
    ) -> Result<Self, AirlockError> {
        let req = Self {
            version: String::from(AEP_EXTENSION_VERSION),
            identity_mode: String::from(AGENTMESH_IDENTITY_MODE_LOCAL_ISSUANCE),
            spiffe_id: spiffe_id.into().trim().to_string(),
            cert_sha256: cert_sha256.into().trim().to_ascii_lowercase(),
            did: did.map(|d| d.trim().to_string()).filter(|d| !d.is_empty()),
            capsule_hash: capsule_hash.into().trim().to_ascii_lowercase(),
        };
        req.validate()?;
        Ok(req)
    }

    /// Parse and validate `extensions.aep` from an untrusted JSON value, refusing PEM/DER chains
    /// and unknown fields (`DENY on miss`).
    pub fn from_extension_value(val: &Value) -> Result<Self, AirlockError> {
        let raw_json =
            serde_json::to_string(val).map_err(|e| AirlockError::InvalidJson(e.to_string()))?;
        reject_embedded_x509_chain(&raw_json)?;
        if raw_json.len() > MAX_AEP_KYA_REQUEST_JSON_BYTES {
            return Err(AirlockError::HeaderTooLarge {
                len: raw_json.len(),
                max: MAX_AEP_KYA_REQUEST_JSON_BYTES,
            });
        }
        let parsed: Self = serde_json::from_value(val.clone())
            .map_err(|e| AirlockError::InvalidJson(format!("extensions.aep: {e}")))?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn validate(&self) -> Result<(), AirlockError> {
        if self.version != AEP_EXTENSION_VERSION {
            return Err(AirlockError::InvalidJson(format!(
                "unsupported extensions.aep version '{}'",
                self.version
            )));
        }
        if self.identity_mode != AGENTMESH_IDENTITY_MODE_LOCAL_ISSUANCE {
            return Err(AirlockError::InvalidJson(format!(
                "extensions.aep.identity_mode must be '{AGENTMESH_IDENTITY_MODE_LOCAL_ISSUANCE}'"
            )));
        }
        reject_embedded_x509_chain(&self.spiffe_id)?;
        if !self.spiffe_id.starts_with("spiffe://")
            || self.spiffe_id.len() > 256
            || self
                .spiffe_id
                .bytes()
                .any(|b| b <= 0x20 || b >= 0x7f || b == b'"' || b == b'\\')
        {
            return Err(AirlockError::InvalidJson(String::from(
                "extensions.aep.spiffe_id must be a bounded spiffe:// URI",
            )));
        }
        if !is_lowercase_hex_sha256(&self.cert_sha256) {
            reject_embedded_x509_chain(&self.cert_sha256)?;
            return Err(AirlockError::InvalidJson(String::from(
                "extensions.aep.cert_sha256 must be 64 lowercase hex characters",
            )));
        }
        if let Some(ref did) = self.did {
            reject_embedded_x509_chain(did)?;
            if !did.starts_with("did:aep:")
                || did.len() > 160
                || did
                    .bytes()
                    .any(|b| b <= 0x20 || b >= 0x7f || b == b'"' || b == b'\\')
            {
                return Err(AirlockError::InvalidJson(String::from(
                    "extensions.aep.did must start with did:aep:",
                )));
            }
        }
        if !is_lowercase_hex_sha256(&self.capsule_hash) {
            reject_embedded_x509_chain(&self.capsule_hash)?;
            return Err(AirlockError::InvalidJson(String::from(
                "extensions.aep.capsule_hash must be 64 lowercase hex characters",
            )));
        }
        let exact_json_len = 83
            + self.version.len()
            + self.identity_mode.len()
            + self.spiffe_id.len()
            + self.cert_sha256.len()
            + self.capsule_hash.len()
            + self.did.as_ref().map_or(0, |d| 9 + d.len());
        if exact_json_len > MAX_AEP_KYA_REQUEST_JSON_BYTES {
            return Err(AirlockError::HeaderTooLarge {
                len: exact_json_len,
                max: MAX_AEP_KYA_REQUEST_JSON_BYTES,
            });
        }
        Ok(())
    }

    /// Serialize validated compact JSON bytes (`<= 512` bytes).
    pub fn to_compact_json_bytes(&self) -> Result<Vec<u8>, AirlockError> {
        self.validate()?;
        serde_json::to_vec(self).map_err(|e| AirlockError::InvalidJson(e.to_string()))
    }
}

/// Compact seller-side `extensions.aep` response extension carried inside `PAYMENT-RESPONSE`.
/// Strictly `< 750` bytes JSON while the full ML-DSA-65 `VerificationVertex` rides at `witness_uri`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AepWitnessResponse {
    pub version: String,
    pub verif_id: String,
    pub helical_turn: u64,
    pub merkle_root: String,
    pub witness_sha256: String,
    pub key_id: String,
    pub ed25519_sig_b64u: String,
    pub witness_uri: String,
}

/// Canonical cross-repo alias matching `fa_vending_core::x402::AepWitnessResponseExtension`.
pub type AepWitnessResponseExtension = AepWitnessResponse;

impl AepWitnessResponse {
    pub fn validate(&self) -> Result<(), AirlockError> {
        if self.version != AEP_EXTENSION_VERSION {
            return Err(AirlockError::InvalidJson(format!(
                "unsupported extensions.aep witness version '{}'",
                self.version
            )));
        }
        validate_verif_id(&self.verif_id)?;
        if !is_lowercase_hex_sha256(&self.merkle_root) {
            return Err(AirlockError::InvalidJson(String::from(
                "extensions.aep.merkle_root must be 64 lowercase hex characters",
            )));
        }
        if !is_lowercase_hex_sha256(&self.witness_sha256) {
            return Err(AirlockError::InvalidJson(String::from(
                "extensions.aep.witness_sha256 must be 64 lowercase hex characters",
            )));
        }
        if self.key_id.is_empty()
            || self.key_id.len() > 64
            || !self
                .key_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
        {
            return Err(AirlockError::InvalidJson(String::from(
                "extensions.aep.key_id must be 1..=64 safe ASCII characters",
            )));
        }
        let sig_b64 = self.ed25519_sig_b64u.as_bytes();
        if sig_b64.len() != 86 {
            return Err(AirlockError::InvalidJson(String::from(
                "extensions.aep.ed25519_sig_b64u must be 86 Base64URL-no-pad chars (64 bytes)",
            )));
        }
        let mut sig_bytes = [0u8; 64];
        let decoded_len = B64U.decode_slice(sig_b64, &mut sig_bytes).map_err(|_| {
            AirlockError::InvalidJson(String::from(
                "extensions.aep.ed25519_sig_b64u must be Base64URL-no-pad",
            ))
        })?;
        if decoded_len != 64 || sig_bytes.iter().all(|&b| b == 0) {
            return Err(AirlockError::InvalidJson(String::from(
                "extensions.aep.ed25519_sig_b64u must decode to 64 non-zero Ed25519 bytes",
            )));
        }
        validate_witness_uri(&self.witness_uri, &self.verif_id)?;
        let exact_json_len = 132
            + self.version.len()
            + self.verif_id.len()
            + airlock_u64_digits(self.helical_turn)
            + self.merkle_root.len()
            + self.witness_sha256.len()
            + self.key_id.len()
            + self.ed25519_sig_b64u.len()
            + self.witness_uri.len();
        if exact_json_len >= MAX_AEP_WITNESS_RESPONSE_JSON_BYTES {
            return Err(AirlockError::HeaderTooLarge {
                len: exact_json_len,
                max: MAX_AEP_WITNESS_RESPONSE_JSON_BYTES - 1,
            });
        }
        Ok(())
    }

    /// Serialize validated compact JSON bytes (`< 750` bytes).
    pub fn to_compact_json_bytes(&self) -> Result<Vec<u8>, AirlockError> {
        self.validate()?;
        serde_json::to_vec(self).map_err(|e| AirlockError::InvalidJson(e.to_string()))
    }

    /// Constant-time SHA-256 verification of detached `VerificationVertex` bytes fetched from `witness_uri`.
    pub fn verify_detached_witness_body(&self, body_bytes: &[u8]) -> Result<(), AirlockError> {
        self.validate()?;
        let computed = Sha256::digest(body_bytes);
        let mut expected = [0u8; 32];
        hex::decode_to_slice(self.witness_sha256.as_bytes(), &mut expected).map_err(|_| {
            AirlockError::InvalidJson(String::from("extensions.aep.witness_sha256 invalid hex"))
        })?;
        if !ct_eq_ascii(computed.as_slice(), &expected) {
            return Err(AirlockError::InvalidJson(String::from(
                "detached witness body SHA-256 mismatch against extensions.aep.witness_sha256 (DENY on miss)",
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn golden_vector_kya_and_witness_parity_and_pem_rejection() -> Result<(), AirlockError> {
        let kya = AepKyaRequestExtension::local_issuance(
            "spiffe://aep.local/workload/coding-agent-01",
            "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
            "did:aep:example-node-001",
            "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce",
        )?;
        let bytes = kya.to_compact_json_bytes()?;
        assert!(bytes.len() <= MAX_AEP_KYA_REQUEST_JSON_BYTES);
        assert_eq!(
            String::from_utf8_lossy(&bytes),
            r#"{"version":"1","identity_mode":"local-issuance","spiffe_id":"spiffe://aep.local/workload/coding-agent-01","cert_sha256":"2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae","did":"did:aep:example-node-001","capsule_hash":"4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce"}"#
        );

        // Optional did omitted cleanly.
        let kya_no_did = AepKyaRequestExtension::local_issuance_optional_did(
            "spiffe://aep.local/workload/coding-agent-01",
            "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
            None,
            "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce",
        )?;
        assert!(kya_no_did.did.is_none());
        let no_did_bytes = kya_no_did.to_compact_json_bytes()?;
        assert!(!String::from_utf8_lossy(&no_did_bytes).contains("\"did\""));

        // Raw PEM embedded in extensions.aep MUST be refused.
        let pem_payload = json!({
            "version": "1",
            "identity_mode": "local-issuance",
            "spiffe_id": "spiffe://aep.local/workload/coding-agent-01",
            "cert_sha256": "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
            "capsule_hash": "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce",
            "cert_pem": "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----"
        });
        assert!(AepKyaRequestExtension::from_extension_value(&pem_payload).is_err());

        // Detached witness validation plus 1-byte tamper refusal.
        let body = br#"{"schema":"aep.evidence.helix.verif.v1","verif_id":"verif-20261221-0001"}"#;
        let witness_sha = hex::encode(Sha256::digest(body));
        let sig_b64u = B64U.encode([0x42u8; 64]);
        let witness = AepWitnessResponseExtension {
            version: String::from("1"),
            verif_id: String::from("verif-20261221-0001"),
            helical_turn: 42,
            merkle_root: "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7000001"
                .to_string(),
            witness_sha256: witness_sha,
            key_id: String::from("fa-witness-ed25519-01"),
            ed25519_sig_b64u: sig_b64u,
            witness_uri: String::from(
                "https://api.fa.newlisbon.agency/v1/witnesses/verif-20261221-0001",
            ),
        };
        assert!(witness.validate().is_ok());
        assert!(witness.verify_detached_witness_body(body).is_ok());
        let mut tampered = body.to_vec();
        tampered[0] ^= 0x01;
        assert!(witness.verify_detached_witness_body(&tampered).is_err());
        Ok(())
    }
}
