//! Open-source AEP 2.9 buyer-side x402 v2 / AEP-402 codecs, linear atomic spend budget
//! conservation and air-gapped external payment signer interface.
//!
//! Security guarantee: Buyer agents inside open-source AEP 2.9 sandboxes carry ONLY an opaque
//! `wallet_handle_id` and NEVER hold raw wallet private keys in sandbox memory.

use crate::scanner_guard::{scan_x402_challenge, validate_facilitator_url};
use crate::types::EconomicsError;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const X402_V2_VERSION: u32 = 2;
pub const HEADER_PAYMENT_REQUIRED_V2: &str = "PAYMENT-REQUIRED";
pub const HEADER_PAYMENT_SIGNATURE_V2: &str = "PAYMENT-SIGNATURE";
pub const HEADER_PAYMENT_RESPONSE_V2: &str = "PAYMENT-RESPONSE";
pub const BASE_MAINNET_CAIP2: &str = "eip155:8453";
pub const BASE_USDC_CONTRACT: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
pub const MAX_PAYMENT_SIGNATURE_HEADER_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct X402V2ResourceInfo {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct X402V2AcceptOption {
    pub scheme: String,
    pub network: String,
    pub amount: String,
    pub asset: String,
    pub pay_to: String,
    pub max_timeout_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct X402V2PaymentRequired {
    pub x402_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub resource: X402V2ResourceInfo,
    pub accepts: Vec<X402V2AcceptOption>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct X402V2PaymentSignature {
    pub x402_version: u32,
    pub accepted: X402V2AcceptOption,
    pub payload: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<X402V2ResourceInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct X402V2PaymentResponse {
    pub success: bool,
    pub transaction: String,
    pub network: String,
    pub payer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aep402_receipt: Option<Value>,
}

fn reject_unsafe_pay_to(pay_to: &str) -> Result<(), EconomicsError> {
    let trimmed = pay_to.trim();
    if trimmed.len() != 42
        || !trimmed.starts_with("0x")
        || !trimmed[2..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(EconomicsError::X402(String::from(
            "x402 v2 payTo must be a 42-char 0x hex EVM address",
        )));
    }
    let body = &trimmed[2..];
    let mut addr = [0u8; 20];
    for (idx, slot) in addr.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&body[idx * 2..idx * 2 + 2], 16).map_err(|_| {
            EconomicsError::X402(String::from("x402 v2 payTo contains invalid hex byte"))
        })?;
    }
    let prefix_zero = addr[..18].iter().all(|&b| b == 0);
    let is_zero = prefix_zero && addr[18] == 0 && addr[19] == 0;
    let is_fa_placeholder = prefix_zero && addr[18] == 0xfa && addr[19] == 0x01;
    if is_zero || is_fa_placeholder {
        return Err(EconomicsError::X402(String::from(
            "x402 v2 placeholder or zero payTo address prohibited (DENY on miss)",
        )));
    }
    Ok(())
}

pub fn validate_accept_option_v2(opt: &X402V2AcceptOption) -> Result<u128, EconomicsError> {
    match opt.scheme.as_str() {
        "exact" | "upto" | "batch-settlement" => {}
        other => {
            return Err(EconomicsError::X402(format!(
                "unsupported x402 v2 scheme: {other}"
            )));
        }
    }
    reject_unsafe_pay_to(&opt.pay_to)?;
    let amount = opt
        .amount
        .trim()
        .parse::<u128>()
        .map_err(|_| EconomicsError::X402(String::from("invalid atomic amount in x402 v2")))?;
    if amount == 0 {
        return Err(EconomicsError::X402(String::from(
            "x402 v2 amount must be > 0",
        )));
    }
    Ok(amount)
}

pub fn encode_payment_required_v2(req: &X402V2PaymentRequired) -> Result<String, EconomicsError> {
    if req.x402_version != X402_V2_VERSION || req.accepts.is_empty() {
        return Err(EconomicsError::X402(String::from(
            "x402 v2 requires version 2 and non-empty accepts",
        )));
    }
    validate_facilitator_url(&req.resource.url)?;
    for opt in &req.accepts {
        validate_accept_option_v2(opt)?;
    }
    let raw = serde_json::to_vec(req)
        .map_err(|e| EconomicsError::X402(format!("encode PAYMENT-REQUIRED v2: {e}")))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(raw))
}

pub fn decode_payment_required_v2(
    header_b64: &str,
) -> Result<X402V2PaymentRequired, EconomicsError> {
    let trimmed = header_b64.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PAYMENT_SIGNATURE_HEADER_BYTES {
        return Err(EconomicsError::X402(String::from(
            "PAYMENT-REQUIRED v2 empty or exceeds 16 KiB cap",
        )));
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
        .map_err(|e| EconomicsError::X402(format!("base64 PAYMENT-REQUIRED v2: {e}")))?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| EconomicsError::X402(String::from("non-UTF8 PAYMENT-REQUIRED v2")))?;
    scan_x402_challenge(text)?;
    let parsed: X402V2PaymentRequired = serde_json::from_str(text)
        .map_err(|e| EconomicsError::X402(format!("JSON PAYMENT-REQUIRED v2: {e}")))?;
    if parsed.x402_version != X402_V2_VERSION || parsed.accepts.is_empty() {
        return Err(EconomicsError::X402(String::from(
            "invalid x402Version or empty accepts in PAYMENT-REQUIRED v2",
        )));
    }
    validate_facilitator_url(&parsed.resource.url)?;
    for opt in &parsed.accepts {
        validate_accept_option_v2(opt)?;
    }
    Ok(parsed)
}

pub fn encode_payment_signature_v2(sig: &X402V2PaymentSignature) -> Result<String, EconomicsError> {
    if sig.x402_version != X402_V2_VERSION {
        return Err(EconomicsError::X402(String::from("x402Version must be 2")));
    }
    validate_accept_option_v2(&sig.accepted)?;
    let raw = serde_json::to_vec(sig)
        .map_err(|e| EconomicsError::X402(format!("encode PAYMENT-SIGNATURE v2: {e}")))?;
    let b64 = base64::engine::general_purpose::STANDARD.encode(raw);
    if b64.len() > MAX_PAYMENT_SIGNATURE_HEADER_BYTES {
        return Err(EconomicsError::X402(String::from(
            "PAYMENT-SIGNATURE v2 exceeds 16 KiB cap",
        )));
    }
    Ok(b64)
}

pub fn decode_payment_signature_v2(
    header_b64: &str,
) -> Result<X402V2PaymentSignature, EconomicsError> {
    let trimmed = header_b64.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PAYMENT_SIGNATURE_HEADER_BYTES {
        return Err(EconomicsError::X402(String::from(
            "PAYMENT-SIGNATURE v2 empty or exceeds 16 KiB cap",
        )));
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
        .map_err(|e| EconomicsError::X402(format!("base64 PAYMENT-SIGNATURE v2: {e}")))?;
    let parsed: X402V2PaymentSignature = serde_json::from_slice(&raw)
        .map_err(|e| EconomicsError::X402(format!("JSON PAYMENT-SIGNATURE v2: {e}")))?;
    if parsed.x402_version != X402_V2_VERSION {
        return Err(EconomicsError::X402(String::from("x402Version must be 2")));
    }
    validate_accept_option_v2(&parsed.accepted)?;
    Ok(parsed)
}

/// Graded linear buyer spend authorization mode (`SingleUse` or `BoundedAtomic(u128)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BuyerPaymentCapGrade {
    SingleUse,
    BoundedAtomic(u128),
}

/// Sandbox-safe payment signing request holding strictly an opaque `wallet_handle_id`
/// (zero private key bytes inside sandbox memory).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirgappedBuyerSignRequest {
    pub session_id: String,
    pub agent_did: String,
    pub wallet_handle_id: String,
    pub accepted: X402V2AcceptOption,
    pub canonical_binding_sha256: String,
    pub quote_id: String,
    pub amount_atomic: u128,
    pub autonomous_per_call_cap_atomic: u128,
    pub human_fallback_url: String,
    pub escalation_checkpoint_id: Option<String>,
}

/// Host-side air-gapped payment signer trait implemented strictly outside sandbox memory.
pub trait AirgappedExternalPaymentSigner {
    fn sign_outside_sandbox(
        &mut self,
        request: &AirgappedBuyerSignRequest,
    ) -> Result<X402V2PaymentSignature, EconomicsError>;
}

/// Open-source linear spend conservation ledger enforcing exact `SingleUse` and
/// `BoundedAtomic(u128)` buyer payment authorization caps without raw wallet keys in sandbox.
#[derive(Debug, Default)]
pub struct BuyerLinearPaymentCoordinator {
    consumed_single_use: BTreeSet<String>,
    bounded_atomic: BTreeMap<String, u128>,
    autonomous_per_call_cap_atomic: u128,
}

impl BuyerLinearPaymentCoordinator {
    pub fn new(autonomous_per_call_cap_atomic: u128) -> Self {
        Self {
            consumed_single_use: BTreeSet::new(),
            bounded_atomic: BTreeMap::new(),
            autonomous_per_call_cap_atomic,
        }
    }

    pub fn register_bounded_atomic(
        &mut self,
        cap_id: impl Into<String>,
        initial_atomic: u128,
    ) -> Result<(), EconomicsError> {
        let id = cap_id.into();
        if id.trim().is_empty() || self.bounded_atomic.contains_key(&id) {
            return Err(EconomicsError::X402(String::from(
                "DENY_LINEAR_VIOLATION: invalid or duplicate cap_id",
            )));
        }
        self.bounded_atomic.insert(id, initial_atomic);
        Ok(())
    }

    pub fn remaining_atomic(&self, cap_id: &str) -> Option<u128> {
        self.bounded_atomic.get(cap_id).copied()
    }

    /// Exact conservation split (`k1 + k2 == k_remaining`) preventing spend amplification.
    pub fn split_bounded_atomic(
        &mut self,
        parent_id: &str,
        child_a: &str,
        k1: u128,
        child_b: &str,
        k2: u128,
    ) -> Result<(u128, u128), EconomicsError> {
        let Some(&rem) = self.bounded_atomic.get(parent_id) else {
            return Err(EconomicsError::X402(String::from(
                "DENY_LINEAR_VIOLATION: parent cap missing",
            )));
        };
        let sum = k1
            .checked_add(k2)
            .ok_or_else(|| EconomicsError::X402(String::from("DENY_LINEAR_VIOLATION: overflow")))?;
        if sum != rem || child_a == child_b || child_a.is_empty() || child_b.is_empty() {
            return Err(EconomicsError::X402(String::from(
                "DENY_LINEAR_VIOLATION: non-conserving atomic split",
            )));
        }
        self.bounded_atomic.insert(parent_id.to_string(), 0);
        self.bounded_atomic.insert(child_a.to_string(), k1);
        self.bounded_atomic.insert(child_b.to_string(), k2);
        Ok((k1, k2))
    }

    /// Authorizes one buyer x402 v2 payment with strict linear conservation and autonomous-cap
    /// escalation gating, delegating signing strictly to an outside-sandbox signer.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_and_sign_v2<S: AirgappedExternalPaymentSigner>(
        &mut self,
        cap_id: &str,
        single_use: bool,
        session_id: &str,
        agent_did: &str,
        wallet_handle_id: &str,
        challenge: &X402V2PaymentRequired,
        canonical_binding_sha256: &str,
        escalation_checkpoint_id: Option<String>,
        signer: &mut S,
    ) -> Result<(X402V2PaymentSignature, String), EconomicsError> {
        let accepted = challenge
            .accepts
            .iter()
            .find(|opt| opt.network == BASE_MAINNET_CAIP2)
            .ok_or_else(|| {
                EconomicsError::X402(String::from("no eip155:8453 Base USDC accept option"))
            })?;
        let amount_atomic = validate_accept_option_v2(accepted)?;
        let quote_id = challenge
            .extensions
            .as_ref()
            .and_then(|e| e.get("aep402"))
            .and_then(|a| a.get("quote_id"))
            .and_then(Value::as_str)
            .unwrap_or("qt_external")
            .to_string();
        let human_fallback_url = challenge
            .extensions
            .as_ref()
            .and_then(|e| e.get("aep402"))
            .and_then(|a| a.get("human_fallback_url"))
            .and_then(Value::as_str)
            .unwrap_or("https://fa.newlisbon.agency/pay")
            .to_string();

        if amount_atomic > self.autonomous_per_call_cap_atomic
            && escalation_checkpoint_id
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            return Err(EconomicsError::X402(format!(
                "ESCALATE_REQUIRED: amount {amount_atomic} exceeds autonomous cap {} (human_fallback_url={human_fallback_url})",
                self.autonomous_per_call_cap_atomic
            )));
        }

        if single_use {
            if self.consumed_single_use.contains(cap_id) {
                return Err(EconomicsError::X402(String::from(
                    "DENY_LINEAR_VIOLATION: single-use payment cap already consumed",
                )));
            }
        } else {
            let Some(&rem) = self.bounded_atomic.get(cap_id) else {
                return Err(EconomicsError::X402(String::from(
                    "DENY_LINEAR_VIOLATION: bounded atomic payment cap missing",
                )));
            };
            if rem < amount_atomic {
                return Err(EconomicsError::X402(String::from(
                    "DENY_LINEAR_VIOLATION: bounded atomic payment cap exhausted",
                )));
            }
        }

        let req = AirgappedBuyerSignRequest {
            session_id: session_id.to_string(),
            agent_did: agent_did.to_string(),
            wallet_handle_id: wallet_handle_id.to_string(),
            accepted: accepted.clone(),
            canonical_binding_sha256: canonical_binding_sha256.to_string(),
            quote_id,
            amount_atomic,
            autonomous_per_call_cap_atomic: self.autonomous_per_call_cap_atomic,
            human_fallback_url,
            escalation_checkpoint_id,
        };
        let signed = signer.sign_outside_sandbox(&req)?;
        let encoded = encode_payment_signature_v2(&signed)?;

        if single_use {
            self.consumed_single_use.insert(cap_id.to_string());
        } else if let Some(rem) = self.bounded_atomic.get_mut(cap_id) {
            *rem -= amount_atomic;
        }
        Ok((signed, encoded))
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    const SAMPLE_TREASURY: &str = "0x1111111111111111111111111111111111111111";
    const CANARY_KEY_HEX: &str = "4b1e9c2a6f083d51a7249c6e1b3054f8d2a96c3e714b508f92d6a4c3e1b7f509";

    struct OutsideSandboxTestSigner {
        secret_hex: String,
        calls: u64,
    }

    impl AirgappedExternalPaymentSigner for OutsideSandboxTestSigner {
        fn sign_outside_sandbox(
            &mut self,
            request: &AirgappedBuyerSignRequest,
        ) -> Result<X402V2PaymentSignature, EconomicsError> {
            self.calls += 1;
            // Derive a deterministic public signature tag without exposing secret_hex.
            let mut h = Sha256::new();
            h.update(self.secret_hex.as_bytes());
            h.update(request.canonical_binding_sha256.as_bytes());
            h.update(self.calls.to_be_bytes());
            let sig_tag = hex::encode(h.finalize());
            Ok(X402V2PaymentSignature {
                x402_version: X402_V2_VERSION,
                accepted: request.accepted.clone(),
                payload: serde_json::json!({
                    "signature": format!("0x{sig_tag}{sig_tag}1b"),
                    "authorization": {
                        "from": "0x2222222222222222222222222222222222222222",
                        "to": request.accepted.pay_to,
                        "value": request.accepted.amount,
                    }
                }),
                resource: None,
                extensions: Some(serde_json::json!({
                    "aep402": { "quote_id": request.quote_id }
                })),
            })
        }
    }

    #[test]
    fn buyer_linear_coordinator_fifty_airgapped_calls_and_escalation_enforcement() {
        let mut coord = BuyerLinearPaymentCoordinator::new(1_000_000);
        coord
            .register_bounded_atomic("cap-29-buyer", 5_000_000)
            .expect("register");
        let mut signer = OutsideSandboxTestSigner {
            secret_hex: CANARY_KEY_HEX.to_string(),
            calls: 0,
        };

        let challenge = X402V2PaymentRequired {
            x402_version: X402_V2_VERSION,
            error: Some("payment required".into()),
            resource: X402V2ResourceInfo {
                url: "https://api.fa.newlisbon.agency/v1/runspaces/hosted".into(),
                description: Some("Hosted Runspace".into()),
                mime_type: Some("application/json".into()),
            },
            accepts: vec![X402V2AcceptOption {
                scheme: "exact".into(),
                network: BASE_MAINNET_CAIP2.into(),
                amount: "100000".into(),
                asset: BASE_USDC_CONTRACT.into(),
                pay_to: SAMPLE_TREASURY.into(),
                max_timeout_seconds: 300,
                extra: None,
            }],
            extensions: Some(serde_json::json!({
                "aep402": {
                    "quote_id": "qt_0123456789abcdef0123",
                    "human_fallback_url": "https://fa.newlisbon.agency/pay/qt_0123456789abcdef0123"
                }
            })),
        };

        for i in 0..50u64 {
            let binding = hex::encode(Sha256::digest(format!("call-{i}").as_bytes()));
            let (signed, b64) = coord
                .authorize_and_sign_v2(
                    "cap-29-buyer",
                    false,
                    "sess-29",
                    "did:aep:buyer-29",
                    "wallet://host-handle-1",
                    &challenge,
                    &binding,
                    None,
                    &mut signer,
                )
                .expect("air-gapped sign ok");
            let json_text = serde_json::to_string(&signed).expect("json");
            assert!(!json_text.contains(CANARY_KEY_HEX));
            assert!(!b64.contains(CANARY_KEY_HEX));
        }
        assert_eq!(coord.remaining_atomic("cap-29-buyer"), Some(0));

        // 51st call MUST deny with DENY_LINEAR_VIOLATION (budget exhausted).
        let over = coord.authorize_and_sign_v2(
            "cap-29-buyer",
            false,
            "sess-29",
            "did:aep:buyer-29",
            "wallet://host-handle-1",
            &challenge,
            &"c".repeat(64),
            None,
            &mut signer,
        );
        assert!(over.is_err());

        // Above autonomous cap without escalation checkpoint MUST refuse.
        let mut big = challenge.clone();
        big.accepts[0].amount = "52920000".into();
        let esc = coord.authorize_and_sign_v2(
            "cap-single-big",
            true,
            "sess-29",
            "did:aep:buyer-29",
            "wallet://host-handle-1",
            &big,
            &"d".repeat(64),
            None,
            &mut signer,
        );
        assert!(esc.is_err());
    }
}
