use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignatureFormat {
    HmacSha256,
    Ed25519,
    MlDsa65,
}

impl SignatureFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HmacSha256 => "hmac-sha256",
            Self::Ed25519 => "ed25519",
            Self::MlDsa65 => "ml-dsa-65",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct X402Config {
    pub enabled: bool,
    pub facilitator_url: String,
    /// Dedicated secret for local HMAC-SHA256 verification (MUST differ from `facilitator_token`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hmac_secret: Option<String>,
    /// Dedicated Bearer token sent to facilitator (MUST differ from `hmac_secret`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facilitator_token: Option<String>,
    pub default_scheme: PaymentScheme,
    pub settlement_cache_seconds: u64,
    pub max_unsettled_micro_usd: MicroUsd,
    /// Require non-empty `nonce` and valid `expires_at_ms` on every verify call (default `true`).
    pub strict_replay: bool,
    /// Maximum allowed future expiry horizon in ms (default 300_000 ms = 5 min).
    pub max_expiry_horizon_ms: i64,
}

impl Default for X402Config {
    fn default() -> Self {
        Self {
            enabled: false,
            facilitator_url: String::from("https://x402.facilitator.example"),
            hmac_secret: None,
            facilitator_token: None,
            default_scheme: PaymentScheme::Exact,
            settlement_cache_seconds: 120,
            max_unsettled_micro_usd: MicroUsd::new(10_000),
            strict_replay: true,
            max_expiry_horizon_ms: 300_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct X402PaymentChallenge {
    pub scheme: PaymentScheme,
    pub amount_micro_usd: MicroUsd,
    pub resource: String,
    pub facilitator_url: String,
    pub expires_at_ms: i64,
}

/// Parse and scan an inbound `X-PAYMENT-REQUIRED` header (key=value semicolon/comma separated or JSON).
/// Rejects SSRF facilitator URLs and injection payloads via Scanners.
pub fn parse_payment_required_header(
    header_value: &str,
) -> Result<X402PaymentChallenge, EconomicsError> {
    scan_x402_challenge(header_value)?;
    let trimmed = header_value.trim();
    let challenge: X402PaymentChallenge = if trimmed.starts_with('{') {
        serde_json::from_str(trimmed).map_err(|e| {
            EconomicsError::X402(format!("invalid JSON X-PAYMENT-REQUIRED header: {e}"))
        })?
    } else {
        let mut scheme: Option<PaymentScheme> = None;
        let mut amount: Option<u128> = None;
        let mut resource = String::new();
        let mut facilitator = String::new();
        let mut expires: Option<i64> = None;
        for part in trimmed.split(';') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let Some((k, v)) = part.split_once('=') else {
                return Err(EconomicsError::X402(format!(
                    "malformed X-PAYMENT-REQUIRED segment: {}",
                    redact_billing_text(part)
                )));
            };
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().trim_matches('"');
            match key.as_str() {
                "scheme" => scheme = Some(PaymentScheme::parse(val)?),
                "amount_micro_usd" | "amount" => {
                    let parsed = val.parse::<u128>().map_err(|_| {
                        EconomicsError::X402(String::from("invalid amount_micro_usd in challenge"))
                    })?;
                    amount = Some(parsed);
                }
                "resource" => resource = val.to_string(),
                "facilitator" | "facilitator_url" => facilitator = val.to_string(),
                "expires_at_ms" | "expires" => {
                    let parsed = val.parse::<i64>().map_err(|_| {
                        EconomicsError::X402(String::from("invalid expires_at_ms in challenge"))
                    })?;
                    expires = Some(parsed);
                }
                _ => {}
            }
        }
        X402PaymentChallenge {
            scheme: scheme
                .ok_or_else(|| EconomicsError::X402(String::from("missing scheme in challenge")))?,
            amount_micro_usd: MicroUsd::new(amount.ok_or_else(|| {
                EconomicsError::X402(String::from("missing amount_micro_usd in challenge"))
            })?),
            resource,
            facilitator_url: facilitator,
            expires_at_ms: expires.ok_or_else(|| {
                EconomicsError::X402(String::from("missing expires_at_ms in challenge"))
            })?,
        }
    };

    if challenge.amount_micro_usd.raw() == 0 {
        return Err(EconomicsError::X402(String::from(
            "challenge amount_micro_usd must be > 0",
        )));
    }
    validate_facilitator_url(&challenge.facilitator_url)?;
    Ok(challenge)
}

/// Format an outbound `X-PAYMENT` header carrying a verified payment authorization.
pub fn format_payment_header(req: &X402VerifyRequest) -> String {
    format!(
        "session_id={}; agent_id={}; scheme={}; amount_micro_usd={}; nonce={}; expires_at_ms={}; sig_fmt={}; sig={}",
        req.session_id,
        req.agent_id,
        req.scheme.as_str(),
        req.amount_micro_usd.raw(),
        req.nonce.as_deref().unwrap_or(""),
        req.expires_at_ms.unwrap_or(0),
        req.signature_format.as_str(),
        req.signature
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct X402AuthorizedPayment {
    pub payment_id: String,
    pub scheme: PaymentScheme,
    pub authorized_micro_usd: MicroUsd,
    pub settled_micro_usd: MicroUsd,
    pub settled: bool,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct X402Session {
    pub session_id: String,
    pub agent_id: String,
    pub scheme: PaymentScheme,
    pub unsettled_micro_usd: MicroUsd,
    pub settled_micro_usd: MicroUsd,
    pub created_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_settled_at_ms: Option<i64>,
    pub batch_seq: u64,
    pub payments: BTreeMap<String, X402AuthorizedPayment>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct X402VerifyRequest {
    pub session_id: String,
    pub agent_id: String,
    pub amount_micro_usd: MicroUsd,
    pub scheme: PaymentScheme,
    pub signature_format: SignatureFormat,
    pub signature: String,
    /// Hex-encoded Ed25519 or ML-DSA-65 public key when using asymmetric signatures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_hex: Option<String>,
    /// Optional AgentMesh `did:aep` document binding the signing key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub did_document: Option<DidDocument>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
}

impl X402VerifyRequest {
    /// Deterministic canonical payload signed by both Rust and TypeScript callers.
    pub fn canonical_signing_payload(&self, sanitized_agent_id: &str) -> String {
        let mut parts = vec![
            self.session_id.clone(),
            sanitized_agent_id.to_string(),
            self.amount_micro_usd.raw().to_string(),
            self.scheme.as_str().to_string(),
        ];
        if let Some(n) = &self.nonce {
            parts.push(n.clone());
        }
        if let Some(exp) = self.expires_at_ms {
            parts.push(exp.to_string());
        }
        parts.join("|")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct X402VerifyResponse {
    pub authorized: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_authorized_micro_usd: Option<MicroUsd>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct X402SettleResponse {
    pub settled: bool,
    pub total_settled_micro_usd: MicroUsd,
    pub refunded_headroom_micro_usd: MicroUsd,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settlement_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct X402Metrics {
    pub total_sessions: u64,
    pub active_sessions: u64,
    pub total_verified_micro_usd: MicroUsd,
    pub total_settled_micro_usd: MicroUsd,
    pub pending_settlements: u64,
    pub failed_verifications: u64,
    pub failed_settlements: u64,
}

/// Structured settlement request handed to a `SettlementFacilitator`.
#[derive(Debug, Clone, Copy)]
pub struct SettlementSubmission<'a> {
    pub facilitator_url: &'a str,
    pub bearer_token: &'a str,
    pub session_id: &'a str,
    pub agent_id: &'a str,
    pub amount_micro_usd: MicroUsd,
    pub scheme: PaymentScheme,
    pub idempotency_key: &'a str,
}

/// Pluggable settlement facilitator transport (allows offline deterministic tests
/// and production HTTPS delivery behind `validate_facilitator_url`).
pub trait SettlementFacilitator {
    fn submit_settlement(&self, req: &SettlementSubmission<'_>) -> Result<String, String>;
}

/// Deterministic in-memory facilitator for conformance and local verification.
#[derive(Debug, Default)]
pub struct LocalDeterministicFacilitator;

impl SettlementFacilitator for LocalDeterministicFacilitator {
    fn submit_settlement(&self, req: &SettlementSubmission<'_>) -> Result<String, String> {
        if let Err(e) = validate_facilitator_url(req.facilitator_url) {
            return Err(e.to_string());
        }
        if req.bearer_token.trim().is_empty() {
            return Err(String::from("missing facilitator_token"));
        }
        let mut h = Sha256::new();
        h.update(req.session_id.as_bytes());
        h.update(b"|");
        h.update(req.agent_id.as_bytes());
        h.update(b"|");
        h.update(req.amount_micro_usd.raw().to_string().as_bytes());
        h.update(b"|");
        h.update(req.scheme.as_str().as_bytes());
        h.update(b"|");
        h.update(req.idempotency_key.as_bytes());
        let digest = hex::encode(h.finalize());
        Ok(format!("st-{}", &digest[..16]))
    }
}

pub fn sanitize_agent_id(agent_id: &str) -> Result<String, EconomicsError> {
    let raw = agent_id.trim();
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return Err(EconomicsError::X402(String::from(
            "Invalid agent_id length",
        )));
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(EconomicsError::X402(String::from(
            "Invalid agent_id start character",
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err(EconomicsError::X402(String::from(
            "Invalid agent_id character",
        )));
    }
    Ok(raw.to_string())
}

pub fn sign_hmac_sha256_hex(secret: &str, payload: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let tag = hmac::sign(&key, payload.as_bytes());
    hex::encode(tag.as_ref())
}

pub fn compute_settlement_idempotency_key(
    session_id: &str,
    batch_seq: u64,
    amount: MicroUsd,
    payment_ids: &[String],
) -> String {
    let mut h = Sha256::new();
    h.update(b"aep-x402-idempotency-v1|");
    h.update(session_id.as_bytes());
    h.update(b"|");
    h.update(batch_seq.to_string().as_bytes());
    h.update(b"|");
    h.update(amount.raw().to_string().as_bytes());
    for pid in payment_ids {
        h.update(b"|");
        h.update(pid.as_bytes());
    }
    hex::encode(h.finalize())
}
