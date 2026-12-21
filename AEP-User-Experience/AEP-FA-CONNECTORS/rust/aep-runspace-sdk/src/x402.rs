//! Typed x402 v2 and compact `extensions.aep` HTTP header codecs for `aep-runspace-sdk`.
//!
//! Apache-2.0 clean-room implementation matching `@aep/sdk` (`src/x402.ts`) and NLA Fa
//! (`fa-vending-core::x402`) golden wire vectors with zero third-party `@x402/*` packages.

use crate::types::RunspaceSdkError;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64U};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// HTTP header carrying Base64 JSON x402 v2 payment challenge on HTTP 402 responses.
pub const HEADER_PAYMENT_REQUIRED: &str = "PAYMENT-REQUIRED";
/// HTTP header carrying Base64 JSON x402 v2 signed payment payload on paid retries.
pub const HEADER_PAYMENT_SIGNATURE: &str = "PAYMENT-SIGNATURE";
/// HTTP header carrying Base64 JSON x402 v2 settlement receipt and compact `extensions.aep`.
pub const HEADER_PAYMENT_RESPONSE: &str = "PAYMENT-RESPONSE";
/// Companion facilitator HTTP header carrying Base64 JSON extension responses.
pub const HEADER_EXTENSION_RESPONSES: &str = "EXTENSION-RESPONSES";

/// Maximum outer Base64 header length accepted for x402 v2 envelopes (16 KiB).
pub const MAX_X402_HEADER_BYTES: usize = 16_384;
/// Maximum Base64 length for compact `PAYMENT-RESPONSE` headers carrying `extensions.aep` (2 KiB).
pub const MAX_PAYMENT_RESPONSE_HEADER_B64_BYTES: usize = 2048;
/// Maximum serialized JSON byte length for compact `extensions.aep` KYA requests.
pub const MAX_AEP_KYA_REQUEST_JSON_BYTES: usize = 512;
/// Strict serialized JSON ceiling for compact `extensions.aep` witness responses (`< 750` bytes).
pub const MAX_AEP_WITNESS_RESPONSE_JSON_BYTES: usize = 750;
/// Maximum JSON container nesting depth permitted prior to `serde_json` materialization.
pub const MAX_X402_JSON_DEPTH: usize = 32;
/// Required x402 protocol major version.
pub const X402_VERSION_V2: u8 = 2;
/// Required `identity_mode` for AgentMesh local issuance workload certificates.
pub const AGENTMESH_IDENTITY_MODE_LOCAL_ISSUANCE: &str = "local-issuance";
/// Required `extensions.aep` schema version string.
pub const AEP_EXTENSION_VERSION: &str = "1";

/// Resource descriptor carried inside `PAYMENT-REQUIRED`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct X402Resource {
    pub url: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub mime_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_url: Option<String>,
}

/// One advertised payment rail inside `PAYMENT-REQUIRED.accepts[]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct X402Accept {
    pub scheme: String,
    pub network: String,
    pub amount: String,
    pub asset: String,
    pub pay_to: String,
    pub max_timeout_seconds: u64,
    #[serde(default)]
    pub extra: BTreeMap<String, Value>,
}

/// Decoded HTTP 402 `PAYMENT-REQUIRED` JSON envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct X402PaymentRequired {
    pub x402_version: u8,
    #[serde(default)]
    pub error: String,
    pub resource: X402Resource,
    pub accepts: Vec<X402Accept>,
    #[serde(default)]
    pub extensions: BTreeMap<String, Value>,
}

/// Decoded HTTP 2xx `PAYMENT-RESPONSE` JSON envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct X402PaymentResponse {
    pub success: bool,
    #[serde(default)]
    pub transaction: String,
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub payer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_reason: Option<String>,
    #[serde(default)]
    pub extensions: BTreeMap<String, Value>,
}

/// Compact buyer-side `extensions.aep` KYA request metadata (`<= 512` bytes JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AepKyaRequestExtension {
    pub version: String,
    pub identity_mode: String,
    pub spiffe_id: String,
    pub cert_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub did: Option<String>,
    pub capsule_hash: String,
}

/// Compact seller-side `extensions.aep` witness response metadata (`< 750` bytes JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AepWitnessResponseExtension {
    pub version: String,
    pub verif_id: String,
    pub helical_turn: u64,
    pub merkle_root: String,
    pub witness_sha256: String,
    pub key_id: String,
    pub ed25519_sig_b64u: String,
    pub witness_uri: String,
}

/// Discriminated union parsed from an `extensions.aep` JSON object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AepExtension {
    KyaRequest(AepKyaRequestExtension),
    WitnessResponse(AepWitnessResponseExtension),
}

fn is_lowercase_hex_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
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

fn reject_embedded_x509_chain(raw: &str) -> Result<(), RunspaceSdkError> {
    let upper = raw.to_ascii_uppercase();
    if upper.contains("-----BEGIN")
        || upper.contains("-----END")
        || upper.contains("CERTIFICATE")
        || upper.contains("PRIVATE KEY")
        || (raw.contains("MII") && raw.len() >= 128)
    {
        return Err(RunspaceSdkError::InvalidRequest(String::from(
            "raw X.509 PEM/DER chains are prohibited inside extensions.aep headers",
        )));
    }
    Ok(())
}

fn validate_verif_id(verif_id: &str) -> Result<(), RunspaceSdkError> {
    let bytes = verif_id.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return Err(RunspaceSdkError::InvalidRequest(String::from(
            "verif_id must be 1..=128 ASCII chars",
        )));
    }
    if !bytes[0].is_ascii_alphanumeric() || matches!(bytes[bytes.len() - 1], b'.' | b':') {
        return Err(RunspaceSdkError::InvalidRequest(String::from(
            "verif_id has invalid boundary character",
        )));
    }
    if verif_id.contains("..")
        || verif_id.contains("::")
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(RunspaceSdkError::InvalidRequest(String::from(
            "verif_id contains forbidden traversal or path characters",
        )));
    }
    Ok(())
}

fn validate_witness_uri(uri: &str, expected_verif_id: &str) -> Result<(), RunspaceSdkError> {
    validate_verif_id(expected_verif_id)?;
    if !uri.starts_with("https://") || uri.len() > 256 {
        return Err(RunspaceSdkError::InvalidRequest(String::from(
            "witness_uri must be a bounded https:// URI",
        )));
    }
    if uri.contains("..")
        || uri.contains('%')
        || uri.contains('\\')
        || uri.contains('?')
        || uri.contains('#')
        || uri.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return Err(RunspaceSdkError::InvalidRequest(String::from(
            "witness_uri contains forbidden traversal or control bytes",
        )));
    }
    let suffix = format!("/v1/witnesses/{expected_verif_id}");
    if !uri.ends_with(&suffix) {
        return Err(RunspaceSdkError::InvalidRequest(format!(
            "witness_uri must end with '{suffix}'"
        )));
    }
    Ok(())
}

/// Linear zero-allocation JSON nesting depth scanner run prior to `serde_json` materialization.
pub fn check_x402_json_depth(bytes: &[u8], max_depth: usize) -> Result<usize, RunspaceSdkError> {
    if max_depth == 0 {
        return Err(RunspaceSdkError::InvalidRequest(String::from(
            "JSON depth cap exceeded",
        )));
    }
    let mut depth = 0usize;
    let mut peak = 0usize;
    let mut i = 0usize;
    let len = bytes.len();
    while i < len {
        match bytes[i] {
            b'"' => {
                i += 1;
                while i < len {
                    let b = bytes[i];
                    if b == b'\\' {
                        i = i.saturating_add(2);
                        continue;
                    }
                    if b == b'"' {
                        break;
                    }
                    i += 1;
                }
                if i >= len {
                    return Err(RunspaceSdkError::InvalidRequest(String::from(
                        "unterminated JSON string literal",
                    )));
                }
            }
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err(RunspaceSdkError::InvalidRequest(format!(
                        "JSON nesting depth exceeded {max_depth}"
                    )));
                }
                if depth > peak {
                    peak = depth;
                }
            }
            b'}' | b']' => {
                if depth == 0 {
                    return Err(RunspaceSdkError::InvalidRequest(String::from(
                        "unmatched JSON closing delimiter",
                    )));
                }
                depth -= 1;
            }
            _ => {}
        }
        i += 1;
    }
    if depth != 0 {
        return Err(RunspaceSdkError::InvalidRequest(String::from(
            "unclosed JSON container",
        )));
    }
    Ok(peak)
}

fn decode_b64_json_header<T: for<'de> Deserialize<'de>>(
    raw_b64: &str,
    max_header_bytes: usize,
) -> Result<T, RunspaceSdkError> {
    let trimmed = raw_b64.trim();
    if trimmed.is_empty() {
        return Err(RunspaceSdkError::InvalidRequest(String::from(
            "empty Base64 x402 header",
        )));
    }
    if trimmed.len() > max_header_bytes {
        return Err(RunspaceSdkError::InvalidRequest(format!(
            "x402 header length {} exceeds {} byte cap",
            trimmed.len(),
            max_header_bytes
        )));
    }
    let decoded = B64
        .decode(trimmed.as_bytes())
        .map_err(|e| RunspaceSdkError::InvalidRequest(format!("invalid Base64 header: {e}")))?;
    if decoded.len() > max_header_bytes {
        return Err(RunspaceSdkError::InvalidRequest(format!(
            "decoded x402 JSON {} bytes exceeds {} byte cap",
            decoded.len(),
            max_header_bytes
        )));
    }
    check_x402_json_depth(&decoded, MAX_X402_JSON_DEPTH)?;
    serde_json::from_slice(&decoded)
        .map_err(|e| RunspaceSdkError::InvalidRequest(format!("invalid x402 JSON: {e}")))
}

/// Parse and validate a Base64 JSON `PAYMENT-REQUIRED` x402 v2 header.
pub fn parse_payment_required_header(
    raw_b64: &str,
) -> Result<X402PaymentRequired, RunspaceSdkError> {
    let env: X402PaymentRequired = decode_b64_json_header(raw_b64, MAX_X402_HEADER_BYTES)?;
    if env.x402_version != X402_VERSION_V2 {
        return Err(RunspaceSdkError::InvalidRequest(format!(
            "unsupported x402Version {} (expected 2)",
            env.x402_version
        )));
    }
    if env.resource.url.trim().is_empty() {
        return Err(RunspaceSdkError::InvalidRequest(String::from(
            "PAYMENT-REQUIRED resource.url must be non-empty",
        )));
    }
    if env.accepts.is_empty() {
        return Err(RunspaceSdkError::InvalidRequest(String::from(
            "PAYMENT-REQUIRED accepts array must be non-empty",
        )));
    }
    for accept in &env.accepts {
        let trimmed = accept.amount.trim();
        if trimmed.is_empty()
            || !trimmed.bytes().all(|b| b.is_ascii_digit())
            || trimmed.parse::<u128>().unwrap_or(0) == 0
        {
            return Err(RunspaceSdkError::InvalidRequest(format!(
                "accept.amount '{}' must be a positive decimal integer",
                accept.amount
            )));
        }
    }
    Ok(env)
}

/// Encode an `X402PaymentRequired` envelope into a bounded Base64 JSON header.
pub fn encode_payment_required_header(
    env: &X402PaymentRequired,
) -> Result<String, RunspaceSdkError> {
    let raw =
        serde_json::to_vec(env).map_err(|e| RunspaceSdkError::InvalidRequest(e.to_string()))?;
    let b64 = B64.encode(raw);
    if b64.len() > MAX_X402_HEADER_BYTES {
        return Err(RunspaceSdkError::InvalidRequest(format!(
            "PAYMENT-REQUIRED header {} bytes exceeds {} byte cap",
            b64.len(),
            MAX_X402_HEADER_BYTES
        )));
    }
    Ok(b64)
}

/// Parse and validate a Base64 JSON `PAYMENT-RESPONSE` x402 v2 header.
/// When `extensions.aep` is present, strictly validates the compact witness and enforces `<= 2,048` bytes.
pub fn parse_payment_response_header(
    raw_b64: &str,
) -> Result<X402PaymentResponse, RunspaceSdkError> {
    let trimmed = raw_b64.trim();
    let env: X402PaymentResponse = decode_b64_json_header(trimmed, MAX_X402_HEADER_BYTES)?;
    if let Some(aep_val) = env.extensions.get("aep") {
        if trimmed.len() > MAX_PAYMENT_RESPONSE_HEADER_B64_BYTES {
            return Err(RunspaceSdkError::InvalidRequest(format!(
                "compact PAYMENT-RESPONSE header {} bytes exceeds {} byte cap",
                trimmed.len(),
                MAX_PAYMENT_RESPONSE_HEADER_B64_BYTES
            )));
        }
        let _ = parse_aep_witness_response(aep_val)?;
    }
    Ok(env)
}

/// Encode an `X402PaymentResponse` envelope into a bounded Base64 JSON header.
pub fn encode_payment_response_header(
    env: &X402PaymentResponse,
) -> Result<String, RunspaceSdkError> {
    let cap = if env.extensions.contains_key("aep") {
        if let Some(v) = env.extensions.get("aep") {
            let _ = parse_aep_witness_response(v)?;
        }
        MAX_PAYMENT_RESPONSE_HEADER_B64_BYTES
    } else {
        MAX_X402_HEADER_BYTES
    };
    let raw =
        serde_json::to_vec(env).map_err(|e| RunspaceSdkError::InvalidRequest(e.to_string()))?;
    let b64 = B64.encode(raw);
    if b64.len() > cap {
        return Err(RunspaceSdkError::InvalidRequest(format!(
            "PAYMENT-RESPONSE header {} bytes exceeds {} byte cap",
            b64.len(),
            cap
        )));
    }
    Ok(b64)
}

/// Strictly parse and validate a buyer `extensions.aep` KYA request object.
pub fn parse_aep_kya_request(value: &Value) -> Result<AepKyaRequestExtension, RunspaceSdkError> {
    let raw_json = serde_json::to_string(value)
        .map_err(|e| RunspaceSdkError::InvalidRequest(e.to_string()))?;
    reject_embedded_x509_chain(&raw_json)?;
    if raw_json.len() > MAX_AEP_KYA_REQUEST_JSON_BYTES {
        return Err(RunspaceSdkError::InvalidRequest(format!(
            "extensions.aep KYA request {} bytes exceeds {} byte cap",
            raw_json.len(),
            MAX_AEP_KYA_REQUEST_JSON_BYTES
        )));
    }
    let parsed: AepKyaRequestExtension = serde_json::from_value(value.clone())
        .map_err(|e| RunspaceSdkError::InvalidRequest(format!("extensions.aep KYA: {e}")))?;
    if parsed.version != AEP_EXTENSION_VERSION {
        return Err(RunspaceSdkError::InvalidRequest(format!(
            "unsupported extensions.aep version '{}'",
            parsed.version
        )));
    }
    if parsed.identity_mode != AGENTMESH_IDENTITY_MODE_LOCAL_ISSUANCE {
        return Err(RunspaceSdkError::InvalidRequest(format!(
            "extensions.aep.identity_mode must be '{AGENTMESH_IDENTITY_MODE_LOCAL_ISSUANCE}'"
        )));
    }
    if !parsed.spiffe_id.starts_with("spiffe://")
        || parsed.spiffe_id.len() > 256
        || parsed.spiffe_id.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return Err(RunspaceSdkError::InvalidRequest(String::from(
            "extensions.aep.spiffe_id must be a bounded spiffe:// URI",
        )));
    }
    if !is_lowercase_hex_sha256(&parsed.cert_sha256) {
        return Err(RunspaceSdkError::InvalidRequest(String::from(
            "extensions.aep.cert_sha256 must be 64 lowercase hex chars",
        )));
    }
    if let Some(ref did) = parsed.did {
        if !did.starts_with("did:aep:")
            || did.len() > 160
            || did.bytes().any(|b| b <= 0x20 || b >= 0x7f)
        {
            return Err(RunspaceSdkError::InvalidRequest(String::from(
                "extensions.aep.did must be a bounded did:aep: identifier",
            )));
        }
    }
    if !is_lowercase_hex_sha256(&parsed.capsule_hash) {
        return Err(RunspaceSdkError::InvalidRequest(String::from(
            "extensions.aep.capsule_hash must be 64 lowercase hex chars",
        )));
    }
    Ok(parsed)
}

/// Strictly parse and validate a seller `extensions.aep` compact witness response object.
pub fn parse_aep_witness_response(
    value: &Value,
) -> Result<AepWitnessResponseExtension, RunspaceSdkError> {
    let raw_json = serde_json::to_string(value)
        .map_err(|e| RunspaceSdkError::InvalidRequest(e.to_string()))?;
    if raw_json.len() >= MAX_AEP_WITNESS_RESPONSE_JSON_BYTES {
        return Err(RunspaceSdkError::InvalidRequest(format!(
            "extensions.aep witness {} bytes must stay < {} bytes",
            raw_json.len(),
            MAX_AEP_WITNESS_RESPONSE_JSON_BYTES
        )));
    }
    let parsed: AepWitnessResponseExtension = serde_json::from_value(value.clone())
        .map_err(|e| RunspaceSdkError::InvalidRequest(format!("extensions.aep witness: {e}")))?;
    if parsed.version != AEP_EXTENSION_VERSION {
        return Err(RunspaceSdkError::InvalidRequest(format!(
            "unsupported extensions.aep version '{}'",
            parsed.version
        )));
    }
    validate_verif_id(&parsed.verif_id)?;
    if !is_lowercase_hex_sha256(&parsed.merkle_root) {
        return Err(RunspaceSdkError::InvalidRequest(String::from(
            "extensions.aep.merkle_root must be 64 lowercase hex chars",
        )));
    }
    if !is_lowercase_hex_sha256(&parsed.witness_sha256) {
        return Err(RunspaceSdkError::InvalidRequest(String::from(
            "extensions.aep.witness_sha256 must be 64 lowercase hex chars",
        )));
    }
    if parsed.key_id.is_empty()
        || parsed.key_id.len() > 64
        || !parsed
            .key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(RunspaceSdkError::InvalidRequest(String::from(
            "extensions.aep.key_id must be 1..=64 safe ASCII chars",
        )));
    }
    let sig = B64U
        .decode(parsed.ed25519_sig_b64u.as_bytes())
        .map_err(|_| {
            RunspaceSdkError::InvalidRequest(String::from(
                "extensions.aep.ed25519_sig_b64u must be Base64URL-no-pad",
            ))
        })?;
    if sig.len() != 64 || sig.iter().all(|&b| b == 0) {
        return Err(RunspaceSdkError::InvalidRequest(String::from(
            "extensions.aep.ed25519_sig_b64u must decode to 64 non-zero Ed25519 bytes",
        )));
    }
    validate_witness_uri(&parsed.witness_uri, &parsed.verif_id)?;
    Ok(parsed)
}

/// Parse an `extensions.aep` JSON object into either [`AepExtension::KyaRequest`]
/// or [`AepExtension::WitnessResponse`] (`DENY on miss`).
pub fn parse_aep_extension(value: &Value) -> Result<AepExtension, RunspaceSdkError> {
    let Some(obj) = value.as_object() else {
        return Err(RunspaceSdkError::InvalidRequest(String::from(
            "extensions.aep must be a JSON object",
        )));
    };
    if obj.contains_key("spiffe_id") || obj.contains_key("identity_mode") {
        return Ok(AepExtension::KyaRequest(parse_aep_kya_request(value)?));
    }
    if obj.contains_key("verif_id") || obj.contains_key("witness_sha256") {
        return Ok(AepExtension::WitnessResponse(parse_aep_witness_response(
            value,
        )?));
    }
    Err(RunspaceSdkError::InvalidRequest(String::from(
        "unrecognized extensions.aep payload shape",
    )))
}

/// Verify detached `GET /v1/witnesses/:verif_id` body bytes against `witness.witness_sha256`
/// in constant time (`DENY on miss` on any 1-byte flip).
pub fn verify_detached_witness_sha256(
    witness: &AepWitnessResponseExtension,
    body_bytes: &[u8],
) -> Result<(), RunspaceSdkError> {
    let computed = hex::encode(Sha256::digest(body_bytes));
    if !ct_eq_ascii(computed.as_bytes(), witness.witness_sha256.as_bytes()) {
        return Err(RunspaceSdkError::ReceiptVerificationFailed(String::from(
            "detached witness body SHA-256 mismatch against extensions.aep.witness_sha256",
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rust_ts_golden_vector_x402_headers_and_extensions_aep_parity() {
        let req_env = X402PaymentRequired {
            x402_version: 2,
            error: String::from("payment required"),
            resource: X402Resource {
                url: String::from("https://api.fa.newlisbon.agency/v1/probe/paid"),
                description: String::from("Paid probe"),
                mime_type: String::from("application/json"),
                service_name: Some(String::from("NLA Fa")),
                tags: vec![String::from("aep"), String::from("probe")],
                icon_url: None,
            },
            accepts: vec![X402Accept {
                scheme: String::from("exact"),
                network: String::from("eip155:8453"),
                amount: String::from("1000"),
                asset: String::from("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
                pay_to: String::from("0x111122223333444455556666777788889999aabb"),
                max_timeout_seconds: 300,
                extra: BTreeMap::new(),
            }],
            extensions: BTreeMap::new(),
        };
        let req_b64 = encode_payment_required_header(&req_env).expect("encode req");
        let parsed_req = parse_payment_required_header(&req_b64).expect("parse req");
        assert_eq!(parsed_req, req_env);

        let kya_json = json!({
            "version": "1",
            "identity_mode": "local-issuance",
            "spiffe_id": "spiffe://aep.local/workload/coding-agent-01",
            "cert_sha256": "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
            "did": "did:aep:example-node-001",
            "capsule_hash": "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce"
        });
        let parsed_kya = parse_aep_extension(&kya_json).expect("parse kya");
        assert!(matches!(parsed_kya, AepExtension::KyaRequest(_)));

        // PEM inside extensions.aep MUST fail.
        let pem_kya = json!({
            "version": "1",
            "identity_mode": "local-issuance",
            "spiffe_id": "spiffe://aep.local/workload/coding-agent-01",
            "cert_sha256": "-----BEGIN CERTIFICATE-----",
            "capsule_hash": "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce"
        });
        assert!(parse_aep_extension(&pem_kya).is_err());

        // Detached witness response header <= 2048 bytes + SHA-256 verification.
        let detached_body =
            br#"{"schema":"aep.evidence.helix.verif.v1","verif_id":"verif-20261221-0001"}"#;
        let witness_sha = hex::encode(Sha256::digest(detached_body));
        let sig_b64u = B64U.encode([0x5au8; 64]);
        let mut resp_ext = BTreeMap::new();
        resp_ext.insert(
            String::from("aep"),
            json!({
                "version": "1",
                "verif_id": "verif-20261221-0001",
                "helical_turn": 42,
                "merkle_root": "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7000001",
                "witness_sha256": witness_sha,
                "key_id": "fa-witness-ed25519-01",
                "ed25519_sig_b64u": sig_b64u,
                "witness_uri": "https://api.fa.newlisbon.agency/v1/witnesses/verif-20261221-0001"
            }),
        );
        let resp_env = X402PaymentResponse {
            success: true,
            transaction: String::from(
                "0xabc123000000000000000000000000000000000000000000000000000000def4",
            ),
            network: String::from("eip155:8453"),
            payer: String::from("0x222233334444555566667777888899990000ccdd"),
            error_reason: None,
            extensions: resp_ext,
        };
        let resp_b64 = encode_payment_response_header(&resp_env).expect("encode resp");
        assert!(resp_b64.len() <= MAX_PAYMENT_RESPONSE_HEADER_B64_BYTES);
        let parsed_resp = parse_payment_response_header(&resp_b64).expect("parse resp");
        assert_eq!(parsed_resp, resp_env);

        let aep_val = parsed_resp.extensions.get("aep").expect("aep ext");
        let AepExtension::WitnessResponse(witness) =
            parse_aep_extension(aep_val).expect("parse witness")
        else {
            panic!("expected WitnessResponse");
        };
        assert!(verify_detached_witness_sha256(&witness, detached_body).is_ok());
        let mut flipped = detached_body.to_vec();
        flipped[0] ^= 0x01;
        assert!(verify_detached_witness_sha256(&witness, &flipped).is_err());
    }
}
