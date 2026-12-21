//! Strict x402 v2 Base64 JSON header codecs (`16 KiB` cap, nesting depth `32`, zero external x402 crates).

use crate::AirlockError;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const HEADER_PAYMENT_REQUIRED: &str = "PAYMENT-REQUIRED";
pub const HEADER_PAYMENT_SIGNATURE: &str = "PAYMENT-SIGNATURE";
pub const HEADER_PAYMENT_RESPONSE: &str = "PAYMENT-RESPONSE";
pub const HEADER_EXTENSION_RESPONSES: &str = "EXTENSION-RESPONSES";

pub const MAX_HEADER_BYTES: usize = 16_384;
pub const MAX_JSON_DEPTH: usize = 32;
pub const X402_VERSION_V2: u8 = 2;

/// Resource descriptor carried inside `PAYMENT-REQUIRED` and echoed inside `PAYMENT-SIGNATURE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct X402V2Resource {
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
pub struct X402V2Accept {
    pub scheme: String,
    pub network: String,
    pub amount: String,
    pub asset: String,
    pub pay_to: String,
    pub max_timeout_seconds: u64,
    #[serde(default)]
    pub extra: BTreeMap<String, Value>,
}

impl X402V2Accept {
    /// Parse exact atomic integer amount (`u128`, DENY on empty/non-digit/zero).
    pub fn amount_atomic_u128(&self) -> Result<u128, AirlockError> {
        let trimmed = self.amount.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return Err(AirlockError::InvalidJson(format!(
                "accept.amount must be a positive decimal integer, got '{}'",
                self.amount
            )));
        }
        let val = trimmed
            .parse::<u128>()
            .map_err(|e| AirlockError::InvalidJson(format!("accept.amount overflow: {e}")))?;
        if val == 0 {
            return Err(AirlockError::InvalidJson(String::from(
                "accept.amount must be > 0",
            )));
        }
        Ok(val)
    }

    /// Extract facilitator URL from `accept.extra["facilitator"]` when declared.
    pub fn facilitator_url(&self) -> Option<&str> {
        self.extra
            .get("facilitator")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }
}

/// Structured x402 v2 `extensions.bazaar` Draft 2020-12 discovery envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BazaarExtension {
    pub route_template: String,
    pub info: Value,
    pub schema: Value,
}

/// Optional `extensions.aep402` quote metadata carried inside `PAYMENT-REQUIRED`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Aep402QuoteExtension {
    #[serde(default)]
    pub quote_id: String,
    #[serde(default)]
    pub sku_id: String,
    #[serde(default)]
    pub eur_equivalent_cents: Option<u64>,
    #[serde(default)]
    pub fx_rate_eur_usdc: Option<String>,
    #[serde(default)]
    pub canonical_binding_sha256: Option<String>,
    #[serde(default)]
    pub recommended_nonce_mode: Option<String>,
    #[serde(default)]
    pub finality_tier: Option<String>,
    #[serde(default)]
    pub human_fallback_url: Option<String>,
    #[serde(default)]
    pub quote_expires_at: Option<u64>,
    #[serde(default)]
    pub quote_sig_ref: Option<String>,
}

/// Decoded HTTP 402 `PAYMENT-REQUIRED` JSON envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentRequiredEnvelope {
    pub x402_version: u8,
    #[serde(default)]
    pub error: String,
    pub resource: X402V2Resource,
    pub accepts: Vec<X402V2Accept>,
    #[serde(default)]
    pub extensions: BTreeMap<String, Value>,
}

impl PaymentRequiredEnvelope {
    pub fn aep402_extension(&self) -> Option<Aep402QuoteExtension> {
        self.extensions
            .get("aep402")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
    }

    pub fn bazaar_extension(&self) -> Result<Option<BazaarExtension>, AirlockError> {
        match self.extensions.get("bazaar") {
            None => Ok(None),
            Some(v) => serde_json::from_value(v.clone()).map(Some).map_err(|e| {
                AirlockError::InvalidBazaar(format!("malformed bazaar extension: {e}"))
            }),
        }
    }

    pub fn human_fallback_url(&self) -> Option<String> {
        self.aep402_extension()
            .and_then(|ext| ext.human_fallback_url)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }
}

/// Decoded buyer retry `PAYMENT-SIGNATURE` JSON envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentSignatureEnvelope {
    pub x402_version: u8,
    pub resource: X402V2Resource,
    pub accepted: X402V2Accept,
    pub payload: Value,
    #[serde(default)]
    pub extensions: BTreeMap<String, Value>,
}

/// Decoded upstream HTTP 2xx `PAYMENT-RESPONSE` JSON envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentResponseEnvelope {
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

impl PaymentResponseEnvelope {
    /// Extract and validate the compact `extensions.aep` Evidence Ledger witness reference.
    pub fn aep_witness_extension(
        &self,
    ) -> Result<Option<crate::extensions_aep::AepWitnessResponseExtension>, AirlockError> {
        let Some(aep_val) = self.extensions.get("aep") else {
            return Ok(None);
        };
        let ext: crate::extensions_aep::AepWitnessResponseExtension =
            serde_json::from_value(aep_val.clone()).map_err(|e| {
                AirlockError::InvalidJson(format!("malformed extensions.aep witness: {e}"))
            })?;
        ext.validate()?;
        Ok(Some(ext))
    }
}

/// Decoded companion `EXTENSION-RESPONSES` JSON envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtensionResponsesEnvelope {
    #[serde(default)]
    pub bazaar: Option<Value>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Zero-allocation linear byte scanner enforcing `max_depth` on raw UTF-8 JSON bytes
/// strictly BEFORE `serde_json::from_slice` materialization.
pub fn check_json_depth(bytes: &[u8], max_depth: usize) -> Result<usize, AirlockError> {
    if max_depth == 0 {
        return Err(AirlockError::JsonDepthExceeded { max: 0 });
    }
    let mut depth: usize = 0;
    let mut peak: usize = 0;
    let mut i: usize = 0;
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
                    return Err(AirlockError::InvalidJson(String::from(
                        "unterminated JSON string literal",
                    )));
                }
            }
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err(AirlockError::JsonDepthExceeded { max: max_depth });
                }
                if depth > peak {
                    peak = depth;
                }
            }
            b'}' | b']' => {
                if depth == 0 {
                    return Err(AirlockError::InvalidJson(String::from(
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
        return Err(AirlockError::InvalidJson(String::from(
            "unclosed JSON container",
        )));
    }
    Ok(peak)
}

fn decode_b64_json_bounded<T: for<'de> Deserialize<'de>>(
    raw_b64: &str,
    max_header_bytes: usize,
    max_depth: usize,
) -> Result<T, AirlockError> {
    let cap = max_header_bytes.min(MAX_HEADER_BYTES);
    let trimmed = raw_b64.trim();
    if trimmed.is_empty() {
        return Err(AirlockError::InvalidBase64(String::from(
            "empty x402 Base64 header",
        )));
    }
    if trimmed.len() > cap {
        return Err(AirlockError::HeaderTooLarge {
            len: trimmed.len(),
            max: cap,
        });
    }
    let mut decoded = Vec::with_capacity(((trimmed.len() / 4) * 3).min(cap) + 3);
    B64.decode_vec(trimmed.as_bytes(), &mut decoded)
        .map_err(|e| AirlockError::InvalidBase64(e.to_string()))?;
    if decoded.len() > cap {
        return Err(AirlockError::HeaderTooLarge {
            len: decoded.len(),
            max: cap,
        });
    }
    check_json_depth(&decoded, max_depth.min(MAX_JSON_DEPTH))?;
    serde_json::from_slice(&decoded).map_err(|e| AirlockError::InvalidJson(e.to_string()))
}

fn encode_b64_json_bounded<T: Serialize>(
    value: &T,
    max_header_bytes: usize,
) -> Result<String, AirlockError> {
    let cap = max_header_bytes.min(MAX_HEADER_BYTES);
    let json = serde_json::to_vec(value).map_err(|e| AirlockError::InvalidJson(e.to_string()))?;
    let encoded = B64.encode(&json);
    if encoded.len() > cap {
        return Err(AirlockError::HeaderTooLarge {
            len: encoded.len(),
            max: cap,
        });
    }
    Ok(encoded)
}

/// Decode and bound-check an HTTP 402 `PAYMENT-REQUIRED` Base64 JSON header.
pub fn decode_payment_required_header(
    raw_b64: &str,
    max_header_bytes: usize,
    max_depth: usize,
) -> Result<PaymentRequiredEnvelope, AirlockError> {
    let env: PaymentRequiredEnvelope =
        decode_b64_json_bounded(raw_b64, max_header_bytes, max_depth)?;
    if env.x402_version != X402_VERSION_V2 {
        return Err(AirlockError::UnsupportedVersion(env.x402_version));
    }
    if env.accepts.is_empty() {
        return Err(AirlockError::InvalidJson(String::from(
            "PAYMENT-REQUIRED accepts array must be non-empty",
        )));
    }
    if env.resource.url.trim().is_empty() {
        return Err(AirlockError::InvalidJson(String::from(
            "PAYMENT-REQUIRED resource.url must be non-empty",
        )));
    }
    Ok(env)
}

pub fn encode_payment_required_header(
    env: &PaymentRequiredEnvelope,
) -> Result<String, AirlockError> {
    encode_b64_json_bounded(env, MAX_HEADER_BYTES)
}

/// Decode and bound-check a `PAYMENT-SIGNATURE` Base64 JSON header.
pub fn decode_payment_signature_header(
    raw_b64: &str,
    max_header_bytes: usize,
    max_depth: usize,
) -> Result<PaymentSignatureEnvelope, AirlockError> {
    let env: PaymentSignatureEnvelope =
        decode_b64_json_bounded(raw_b64, max_header_bytes, max_depth)?;
    if env.x402_version != X402_VERSION_V2 {
        return Err(AirlockError::UnsupportedVersion(env.x402_version));
    }
    Ok(env)
}

pub fn encode_payment_signature_header(
    env: &PaymentSignatureEnvelope,
) -> Result<String, AirlockError> {
    encode_b64_json_bounded(env, MAX_HEADER_BYTES)
}

/// Decode and bound-check an upstream `PAYMENT-RESPONSE` Base64 JSON header.
pub fn decode_payment_response_header(
    raw_b64: &str,
    max_header_bytes: usize,
    max_depth: usize,
) -> Result<PaymentResponseEnvelope, AirlockError> {
    decode_b64_json_bounded(raw_b64, max_header_bytes, max_depth)
}

pub fn encode_payment_response_header(
    env: &PaymentResponseEnvelope,
) -> Result<String, AirlockError> {
    encode_b64_json_bounded(env, MAX_HEADER_BYTES)
}

/// Decode and bound-check a facilitator `EXTENSION-RESPONSES` Base64 JSON header.
pub fn decode_extension_responses_header(
    raw_b64: &str,
    max_header_bytes: usize,
    max_depth: usize,
) -> Result<ExtensionResponsesEnvelope, AirlockError> {
    decode_b64_json_bounded(raw_b64, max_header_bytes, max_depth)
}

const FORBIDDEN_APPROVAL_KINDS: &[&str] = &[
    "approve",
    "approvechecked",
    "setauthority",
    "closeaccount",
    "setapprovalforall",
    "delegate",
    "increaseallowance",
];

fn is_forbidden_approval_token(raw: &str) -> bool {
    let mut stack = [0u8; 32];
    let mut len = 0usize;
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() {
            if len >= stack.len() {
                return false;
            }
            stack[len] = b.to_ascii_lowercase();
            len += 1;
        }
    }
    let compact = &stack[..len];
    FORBIDDEN_APPROVAL_KINDS
        .iter()
        .any(|bad| compact == bad.as_bytes())
}

/// Reject allowance-only / delegate / authority-mutation authorizations (EVM `approve`,
/// Solana `ApproveChecked`, `SetAuthority`, `CloseAccount`, `setApprovalForAll`, `delegate`).
pub fn detect_approval_only_authorization(
    accept: &X402V2Accept,
    authorization_kind: Option<&str>,
    payload: Option<&Value>,
) -> Result<(), AirlockError> {
    if is_forbidden_approval_token(&accept.scheme) {
        return Err(AirlockError::ApprovalOnlyRefused(format!(
            "scheme '{}' is allowance-only",
            accept.scheme
        )));
    }
    if let Some(kind) = authorization_kind {
        if is_forbidden_approval_token(kind) {
            return Err(AirlockError::ApprovalOnlyRefused(format!(
                "authorization kind '{kind}' is forbidden"
            )));
        }
    }
    for key in [
        "instruction",
        "method",
        "authorizationKind",
        "authorization_kind",
        "action",
    ] {
        if let Some(v) = accept.extra.get(key).and_then(Value::as_str) {
            if is_forbidden_approval_token(v) {
                return Err(AirlockError::ApprovalOnlyRefused(format!(
                    "accept.extra.{key}='{v}' is forbidden"
                )));
            }
        }
    }
    if let Some(val) = payload {
        scan_payload_for_approval_only(val, 0)?;
    }
    Ok(())
}

fn scan_payload_for_approval_only(val: &Value, depth: usize) -> Result<(), AirlockError> {
    if depth > MAX_JSON_DEPTH {
        return Err(AirlockError::JsonDepthExceeded {
            max: MAX_JSON_DEPTH,
        });
    }
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                if matches!(
                    kl.as_str(),
                    "instruction"
                        | "instructions"
                        | "method"
                        | "authorization_kind"
                        | "authorizationkind"
                        | "function"
                        | "op"
                        | "type"
                ) {
                    if let Some(s) = v.as_str() {
                        if is_forbidden_approval_token(s) {
                            return Err(AirlockError::ApprovalOnlyRefused(format!(
                                "payload.{k}='{s}' is forbidden"
                            )));
                        }
                    }
                }
                scan_payload_for_approval_only(v, depth + 1)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                if let Some(s) = item.as_str() {
                    if is_forbidden_approval_token(s) {
                        return Err(AirlockError::ApprovalOnlyRefused(format!(
                            "payload instruction '{s}' is forbidden"
                        )));
                    }
                }
                scan_payload_for_approval_only(item, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn t04_rejects_oversized_header_and_depth_33_json() {
        let huge = "A".repeat(MAX_HEADER_BYTES + 1);
        assert!(matches!(
            decode_payment_required_header(&huge, MAX_HEADER_BYTES, MAX_JSON_DEPTH),
            Err(AirlockError::HeaderTooLarge { .. })
        ));

        let mut deep_bytes = Vec::new();
        for _ in 0..33 {
            deep_bytes.extend_from_slice(b"{\"a\":");
        }
        deep_bytes.push(b'1');
        deep_bytes.extend(std::iter::repeat_n(b'}', 33));
        assert!(matches!(
            check_json_depth(&deep_bytes, MAX_JSON_DEPTH),
            Err(AirlockError::JsonDepthExceeded { max: 32 })
        ));
        let b64 = B64.encode(&deep_bytes);
        assert!(matches!(
            decode_payment_required_header(&b64, MAX_HEADER_BYTES, MAX_JSON_DEPTH),
            Err(AirlockError::JsonDepthExceeded { max: 32 })
        ));

        // Braces inside JSON string literals do NOT count toward nesting depth.
        let quoted = br#"{"msg":"{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{","ok":true}"#;
        assert_eq!(check_json_depth(quoted, MAX_JSON_DEPTH).ok(), Some(1));
    }

    #[test]
    fn t02_rejects_allowance_only_authorizations() {
        let base_accept = X402V2Accept {
            scheme: String::from("exact"),
            network: String::from("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"),
            amount: String::from("10000"),
            asset: String::from("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"),
            pay_to: String::from("So1anaDocExamp1e111111111111111111111111111"),
            max_timeout_seconds: 300,
            extra: BTreeMap::new(),
        };
        assert!(
            detect_approval_only_authorization(&base_accept, Some("TransferChecked"), None).is_ok()
        );
        for bad in [
            "approve",
            "ApproveChecked",
            "SetAuthority",
            "CloseAccount",
            "delegate",
        ] {
            assert!(matches!(
                detect_approval_only_authorization(&base_accept, Some(bad), None),
                Err(AirlockError::ApprovalOnlyRefused(_))
            ));
        }
        let bad_payload = json!({ "instructions": ["TransferChecked", "ApproveChecked"] });
        assert!(matches!(
            detect_approval_only_authorization(&base_accept, None, Some(&bad_payload)),
            Err(AirlockError::ApprovalOnlyRefused(_))
        ));
    }
}
