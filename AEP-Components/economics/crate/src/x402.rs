//! Hardened HTTP 402 (x402) nanopayment protocol engine for AEP 2.9 Economics.
//!
//! Features:
//! - Full HTTP 402 header codec (`X-PAYMENT-REQUIRED`, `X-PAYMENT`, `X-PAYMENT-RESPONSE`).
//! - Distinct state machines for `exact`, `upto` (pre-auth ceiling + actual settle/refund)
//!   and `batch-settlement` (enforcing `settlement_cache_seconds` flush window + idempotency key).
//! - Mandatory non-empty `nonce` and bounded `expires_at_ms` evaluated against bridge clock `now_ms`,
//!   with durable WAL replay protection surviving restarts.
//! - Native Ed25519, ML-DSA-65 (`aep-lattice-crypto`), AgentMesh `did:aep` key/revocation binding
//!   and constant-time HMAC-SHA256 (`ring::hmac`) with strict secret separation.
//! - Mandatory `aep-egress-address` + `aep-scanners` validation on `facilitator_url` and HTTP 402 challenges.

use crate::scanner_guard::{redact_billing_text, scan_x402_challenge, validate_facilitator_url};
use crate::store::{EconomicsWalStore, WalRecord};
use crate::types::{EconomicsError, MicroUsd};
use aep_agentmesh::did::{verify_did_document, DidDocument, DidTrustAnchors};
use aep_lattice_crypto::mldsa65_verify_detached;
use ring::hmac;
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PaymentScheme {
    Exact,
    UpTo,
    BatchSettlement,
}

impl PaymentScheme {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::UpTo => "upto",
            Self::BatchSettlement => "batch-settlement",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, EconomicsError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "exact" => Ok(Self::Exact),
            "upto" => Ok(Self::UpTo),
            "batch-settlement" | "batch_settlement" => Ok(Self::BatchSettlement),
            other => Err(EconomicsError::X402(format!(
                "unsupported x402 payment scheme: {other}"
            ))),
        }
    }
}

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

pub struct X402Gateway {
    config: X402Config,
    sessions: BTreeMap<String, X402Session>,
    /// Map `(session_id:nonce) -> expires_at_ms` for bounded TTL replay tracking.
    used_nonces: BTreeMap<String, i64>,
    metrics: X402Metrics,
    payment_counter: u64,
    trust_anchors: Option<DidTrustAnchors>,
    wal: Option<EconomicsWalStore>,
}

impl X402Gateway {
    pub fn new(config: X402Config) -> Self {
        Self {
            config,
            sessions: BTreeMap::new(),
            used_nonces: BTreeMap::new(),
            metrics: X402Metrics::default(),
            payment_counter: 0,
            trust_anchors: None,
            wal: None,
        }
    }

    pub fn with_did_trust_anchors(mut self, anchors: DidTrustAnchors) -> Self {
        self.trust_anchors = Some(anchors);
        self
    }

    /// Attach durable WAL store and replay persisted sessions and nonces (DENY on corrupt WAL).
    pub fn with_wal(mut self, store: EconomicsWalStore) -> Result<Self, EconomicsError> {
        let records = store.load_all()?;
        for rec in records {
            match rec {
                WalRecord::X402SessionOpen {
                    ts_ms,
                    session_id,
                    agent_id,
                    scheme,
                } => {
                    let parsed_scheme =
                        PaymentScheme::parse(&scheme).unwrap_or(self.config.default_scheme);
                    self.sessions.insert(
                        agent_id.clone(),
                        X402Session {
                            session_id,
                            agent_id,
                            scheme: parsed_scheme,
                            unsettled_micro_usd: MicroUsd::ZERO,
                            settled_micro_usd: MicroUsd::ZERO,
                            created_at_ms: ts_ms,
                            last_settled_at_ms: None,
                            batch_seq: 0,
                            payments: BTreeMap::new(),
                        },
                    );
                    self.metrics.total_sessions = self.metrics.total_sessions.saturating_add(1);
                    self.metrics.active_sessions = self.sessions.len() as u64;
                }
                WalRecord::X402NonceUsed {
                    session_id,
                    nonce,
                    expires_at_ms,
                    ..
                } => {
                    self.used_nonces
                        .insert(format!("{session_id}:{nonce}"), expires_at_ms);
                }
                WalRecord::X402Verified {
                    ts_ms,
                    agent_id,
                    payment_id,
                    amount_micro_usd,
                    ..
                } => {
                    if let Some(s) = self.sessions.get_mut(&agent_id) {
                        s.unsettled_micro_usd =
                            s.unsettled_micro_usd.saturating_add(amount_micro_usd);
                        s.payments.insert(
                            payment_id.clone(),
                            X402AuthorizedPayment {
                                payment_id,
                                scheme: s.scheme,
                                authorized_micro_usd: amount_micro_usd,
                                settled_micro_usd: MicroUsd::ZERO,
                                settled: false,
                                created_at_ms: ts_ms,
                            },
                        );
                        self.metrics.total_verified_micro_usd = self
                            .metrics
                            .total_verified_micro_usd
                            .saturating_add(amount_micro_usd);
                    }
                }
                WalRecord::X402Settled {
                    ts_ms,
                    agent_id,
                    amount_micro_usd,
                    ..
                } => {
                    if let Some(s) = self.sessions.get_mut(&agent_id) {
                        s.settled_micro_usd = s.settled_micro_usd.saturating_add(amount_micro_usd);
                        s.unsettled_micro_usd =
                            s.unsettled_micro_usd.saturating_sub(amount_micro_usd);
                        s.last_settled_at_ms = Some(ts_ms);
                        s.batch_seq = s.batch_seq.saturating_add(1);
                        self.metrics.total_settled_micro_usd = self
                            .metrics
                            .total_settled_micro_usd
                            .saturating_add(amount_micro_usd);
                    }
                }
                WalRecord::X402Closed { agent_id, .. } => {
                    self.sessions.remove(&agent_id);
                    self.metrics.active_sessions = self.sessions.len() as u64;
                }
                _ => {}
            }
        }
        self.wal = Some(store);
        Ok(self)
    }

    /// Strict configuration validation enforcing HTTPS/SSRF facilitator check and key separation.
    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if !self.config.enabled {
            return errors;
        }
        if let Err(e) = validate_facilitator_url(&self.config.facilitator_url) {
            errors.push(e.to_string());
        }
        let token = self
            .config
            .facilitator_token
            .as_deref()
            .unwrap_or("")
            .trim();
        if token.is_empty() {
            errors.push(String::from(
                "facilitator_token is required when X402 is enabled",
            ));
        }
        if let Some(hmac) = self.config.hmac_secret.as_deref().map(str::trim) {
            if !hmac.is_empty() && hmac == token {
                errors.push(String::from(
                    "hmac_secret MUST be distinct from facilitator_token (secret separation)",
                ));
            }
        }
        if self.config.max_unsettled_micro_usd.raw() == 0 {
            errors.push(String::from("max_unsettled_micro_usd must be > 0"));
        }
        errors
    }

    pub fn create_session(
        &mut self,
        agent_id: &str,
        scheme: Option<PaymentScheme>,
        now_ms: i64,
    ) -> Result<X402Session, EconomicsError> {
        let safe_agent = sanitize_agent_id(agent_id)?;
        if let Some(existing) = self.sessions.get(&safe_agent) {
            return Ok(existing.clone());
        }
        self.payment_counter = self.payment_counter.saturating_add(1);
        let chosen = scheme.unwrap_or(self.config.default_scheme);
        let session = X402Session {
            session_id: format!("x402-{safe_agent}-{now_ms}-{}", self.payment_counter),
            agent_id: safe_agent.clone(),
            scheme: chosen,
            unsettled_micro_usd: MicroUsd::ZERO,
            settled_micro_usd: MicroUsd::ZERO,
            created_at_ms: now_ms,
            last_settled_at_ms: None,
            batch_seq: 0,
            payments: BTreeMap::new(),
        };
        if let Some(wal) = &self.wal {
            wal.append(&WalRecord::X402SessionOpen {
                ts_ms: now_ms,
                session_id: session.session_id.clone(),
                agent_id: safe_agent.clone(),
                scheme: chosen.as_str().to_string(),
            })?;
        }
        self.sessions.insert(safe_agent, session.clone());
        self.metrics.total_sessions = self.metrics.total_sessions.saturating_add(1);
        self.metrics.active_sessions = self.sessions.len() as u64;
        Ok(session)
    }

    /// Evict expired nonces strictly older than `now_ms` (keeping active nonces intact).
    pub fn evict_expired_nonces(&mut self, now_ms: i64) {
        self.used_nonces.retain(|_, exp| *exp >= now_ms);
    }

    /// Verify and authorize an x402 payment request against bridge clock `now_ms`.
    pub fn verify(
        &mut self,
        request: &X402VerifyRequest,
        now_ms: i64,
        facilitator: &dyn SettlementFacilitator,
    ) -> X402VerifyResponse {
        if !self.config.enabled {
            return X402VerifyResponse {
                authorized: false,
                payment_id: None,
                max_authorized_micro_usd: None,
                reason: Some(String::from("X402 disabled (DENY on miss)")),
            };
        }
        if let Err(e) = validate_facilitator_url(&self.config.facilitator_url) {
            self.metrics.failed_verifications = self.metrics.failed_verifications.saturating_add(1);
            return X402VerifyResponse {
                authorized: false,
                payment_id: None,
                max_authorized_micro_usd: None,
                reason: Some(e.to_string()),
            };
        }

        let agent_id = match sanitize_agent_id(&request.agent_id) {
            Ok(id) => id,
            Err(_) => {
                self.metrics.failed_verifications =
                    self.metrics.failed_verifications.saturating_add(1);
                return deny_verify("Invalid agent_id");
            }
        };

        let Some((session_id, session_scheme, current_unsettled, last_settled, created_at)) =
            self.sessions.get(&agent_id).map(|s| {
                (
                    s.session_id.clone(),
                    s.scheme,
                    s.unsettled_micro_usd,
                    s.last_settled_at_ms,
                    s.created_at_ms,
                )
            })
        else {
            self.metrics.failed_verifications = self.metrics.failed_verifications.saturating_add(1);
            return deny_verify("No active session");
        };

        if request.session_id != session_id {
            self.metrics.failed_verifications = self.metrics.failed_verifications.saturating_add(1);
            return deny_verify("Session mismatch");
        }
        if request.scheme != session_scheme {
            self.metrics.failed_verifications = self.metrics.failed_verifications.saturating_add(1);
            return deny_verify("Payment scheme mismatch");
        }
        if request.amount_micro_usd.raw() == 0 {
            self.metrics.failed_verifications = self.metrics.failed_verifications.saturating_add(1);
            return deny_verify("amount_micro_usd must be positive");
        }

        // Mandatory replay and expiry protection under strict_replay
        if self.config.strict_replay {
            let Some(nonce) = request.nonce.as_deref().map(str::trim) else {
                self.metrics.failed_verifications =
                    self.metrics.failed_verifications.saturating_add(1);
                return deny_verify("Payment nonce required in strict replay mode");
            };
            if nonce.is_empty() {
                self.metrics.failed_verifications =
                    self.metrics.failed_verifications.saturating_add(1);
                return deny_verify("Payment nonce empty");
            }
            let Some(exp) = request.expires_at_ms else {
                self.metrics.failed_verifications =
                    self.metrics.failed_verifications.saturating_add(1);
                return deny_verify("Payment expires_at_ms required in strict replay mode");
            };
            if now_ms > exp {
                self.metrics.failed_verifications =
                    self.metrics.failed_verifications.saturating_add(1);
                return deny_verify("Payment authorization expired");
            }
            if exp > now_ms.saturating_add(self.config.max_expiry_horizon_ms) {
                self.metrics.failed_verifications =
                    self.metrics.failed_verifications.saturating_add(1);
                return deny_verify("Payment expires_at_ms exceeds max allowed horizon");
            }
        } else if let Some(exp) = request.expires_at_ms {
            if now_ms > exp {
                self.metrics.failed_verifications =
                    self.metrics.failed_verifications.saturating_add(1);
                return deny_verify("Payment authorization expired");
            }
        }

        // Verify cryptographic signature BEFORE recording nonce or mutating session
        if let Err(reason) = self.verify_signature(request, &agent_id, now_ms) {
            self.metrics.failed_verifications = self.metrics.failed_verifications.saturating_add(1);
            return deny_verify(&reason);
        }

        // Check and record replay nonce
        if let Some(nonce) = request.nonce.as_deref().map(str::trim) {
            if nonce.is_empty() {
                self.metrics.failed_verifications =
                    self.metrics.failed_verifications.saturating_add(1);
                return deny_verify("Payment nonce replayed or empty");
            }
            let nonce_key = format!("{session_id}:{nonce}");
            if self.used_nonces.contains_key(&nonce_key) {
                self.metrics.failed_verifications =
                    self.metrics.failed_verifications.saturating_add(1);
                return deny_verify("Payment nonce replayed or empty");
            }
            let exp = request
                .expires_at_ms
                .unwrap_or_else(|| now_ms.saturating_add(self.config.max_expiry_horizon_ms));
            if let Some(wal) = &self.wal {
                if let Err(e) = wal.append(&WalRecord::X402NonceUsed {
                    ts_ms: now_ms,
                    session_id: session_id.clone(),
                    nonce: nonce.to_string(),
                    expires_at_ms: exp,
                }) {
                    self.metrics.failed_verifications =
                        self.metrics.failed_verifications.saturating_add(1);
                    return deny_verify(&format!("Durable nonce WAL write failed: {e}"));
                }
            }
            self.used_nonces.insert(nonce_key, exp);
        }

        // Enforce batch-settlement cache flush window or unsettled ceiling auto-settlement
        let batch_window_elapsed = session_scheme == PaymentScheme::BatchSettlement
            && current_unsettled.raw() > 0
            && self.config.settlement_cache_seconds > 0
            && now_ms.saturating_sub(last_settled.unwrap_or(created_at))
                >= (self.config.settlement_cache_seconds as i64).saturating_mul(1000);

        let would_exceed = current_unsettled.saturating_add(request.amount_micro_usd)
            > self.config.max_unsettled_micro_usd;

        if would_exceed || batch_window_elapsed {
            let settle_res = self.settle(&agent_id, now_ms, facilitator);
            if !settle_res.settled {
                self.metrics.failed_verifications =
                    self.metrics.failed_verifications.saturating_add(1);
                return deny_verify("Settlement required");
            }
        }

        // Re-check cap after settlement
        let after_unsettled = self
            .sessions
            .get(&agent_id)
            .map(|s| s.unsettled_micro_usd)
            .unwrap_or(MicroUsd::ZERO);
        if after_unsettled.saturating_add(request.amount_micro_usd)
            > self.config.max_unsettled_micro_usd
        {
            self.metrics.failed_verifications = self.metrics.failed_verifications.saturating_add(1);
            return deny_verify("Exceeds max unsettled after settlement");
        }

        self.payment_counter = self.payment_counter.saturating_add(1);
        let payment_id = format!("pay-{now_ms}-{}", self.payment_counter);
        let remaining_cap = self
            .config
            .max_unsettled_micro_usd
            .saturating_sub(after_unsettled.saturating_add(request.amount_micro_usd));

        if let Some(wal) = &self.wal {
            if let Err(e) = wal.append(&WalRecord::X402Verified {
                ts_ms: now_ms,
                session_id: session_id.clone(),
                agent_id: agent_id.clone(),
                payment_id: payment_id.clone(),
                amount_micro_usd: request.amount_micro_usd,
                max_authorized_micro_usd: remaining_cap,
            }) {
                self.metrics.failed_verifications =
                    self.metrics.failed_verifications.saturating_add(1);
                return deny_verify(&format!("Durable verify WAL write failed: {e}"));
            }
        }

        if let Some(session) = self.sessions.get_mut(&agent_id) {
            session.unsettled_micro_usd = session
                .unsettled_micro_usd
                .saturating_add(request.amount_micro_usd);
            session.payments.insert(
                payment_id.clone(),
                X402AuthorizedPayment {
                    payment_id: payment_id.clone(),
                    scheme: request.scheme,
                    authorized_micro_usd: request.amount_micro_usd,
                    settled_micro_usd: MicroUsd::ZERO,
                    settled: false,
                    created_at_ms: now_ms,
                },
            );
        }
        self.metrics.total_verified_micro_usd = self
            .metrics
            .total_verified_micro_usd
            .saturating_add(request.amount_micro_usd);
        self.metrics.pending_settlements = self.metrics.pending_settlements.saturating_add(1);

        X402VerifyResponse {
            authorized: true,
            payment_id: Some(payment_id),
            max_authorized_micro_usd: Some(remaining_cap),
            reason: None,
        }
    }

    fn verify_signature(
        &self,
        request: &X402VerifyRequest,
        sanitized_agent_id: &str,
        now_ms: i64,
    ) -> Result<(), String> {
        let payload = request.canonical_signing_payload(sanitized_agent_id);
        let sig_bytes = hex::decode(request.signature.trim())
            .map_err(|_| String::from("Payment signature invalid hex"))?;

        // Optional AgentMesh did:aep document verification + key extraction
        let did_bound_pub_hex: Option<String> = if let Some(doc) = &request.did_document {
            let anchors = self.trust_anchors.as_ref().ok_or_else(|| {
                String::from(
                    "DID document supplied but no DidTrustAnchors configured (DENY on miss)",
                )
            })?;
            let now_unix = u64::try_from(now_ms.max(0) / 1000).unwrap_or(0);
            verify_did_document(doc, anchors, now_unix)
                .map_err(|e| format!("AgentMesh did:aep verification failed: {e}"))?;
            doc.verification_method
                .first()
                .map(|vm| vm.public_key_hex.clone())
        } else {
            None
        };

        match request.signature_format {
            SignatureFormat::HmacSha256 => {
                let hmac_secret = self
                    .config
                    .hmac_secret
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        String::from("Dedicated hmac_secret required for HMAC-SHA256 verification")
                    })?;
                if let Some(tok) = self.config.facilitator_token.as_deref().map(str::trim) {
                    if hmac_secret == tok {
                        return Err(String::from(
                            "hmac_secret equals facilitator_token (secret separation violation)",
                        ));
                    }
                }
                let key = hmac::Key::new(hmac::HMAC_SHA256, hmac_secret.as_bytes());
                hmac::verify(&key, payload.as_bytes(), &sig_bytes)
                    .map_err(|_| String::from("Payment signature invalid"))
            }
            SignatureFormat::Ed25519 => {
                let pub_hex = did_bound_pub_hex
                    .as_deref()
                    .or(request.public_key_hex.as_deref())
                    .ok_or_else(|| {
                        String::from("Ed25519 public_key_hex or did_document required")
                    })?;
                let pub_bytes = hex::decode(pub_hex.trim())
                    .map_err(|_| String::from("Invalid Ed25519 public key hex"))?;
                let verifier = UnparsedPublicKey::new(&ED25519, pub_bytes);
                verifier
                    .verify(payload.as_bytes(), &sig_bytes)
                    .map_err(|_| String::from("Ed25519 payment signature invalid"))
            }
            SignatureFormat::MlDsa65 => {
                let pub_hex = did_bound_pub_hex
                    .as_deref()
                    .or(request.public_key_hex.as_deref())
                    .ok_or_else(|| {
                        String::from("ML-DSA-65 public_key_hex or did_document required")
                    })?;
                let pub_bytes = hex::decode(pub_hex.trim())
                    .map_err(|_| String::from("Invalid ML-DSA-65 public key hex"))?;
                mldsa65_verify_detached(payload.as_bytes(), &sig_bytes, &pub_bytes)
                    .map_err(|_| String::from("ML-DSA-65 payment signature invalid"))
            }
        }
    }

    /// Settle an `upto` payment for its actual consumed micro-USD (`<= authorized_micro_usd`),
    /// refunding unused headroom immediately back to the session allowance.
    pub fn settle_upto(
        &mut self,
        agent_id: &str,
        payment_id: &str,
        actual_micro_usd: MicroUsd,
        now_ms: i64,
        facilitator: &dyn SettlementFacilitator,
    ) -> X402SettleResponse {
        let Some(session) = self.sessions.get(agent_id) else {
            self.metrics.failed_settlements = self.metrics.failed_settlements.saturating_add(1);
            return fail_settle("No active session");
        };
        if session.scheme != PaymentScheme::UpTo {
            self.metrics.failed_settlements = self.metrics.failed_settlements.saturating_add(1);
            return fail_settle("settle_upto requires PaymentScheme::UpTo session");
        }
        let Some(payment) = session.payments.get(payment_id) else {
            self.metrics.failed_settlements = self.metrics.failed_settlements.saturating_add(1);
            return fail_settle("Unknown payment_id");
        };
        if payment.settled {
            return fail_settle("Payment already settled");
        }
        if actual_micro_usd > payment.authorized_micro_usd {
            self.metrics.failed_settlements = self.metrics.failed_settlements.saturating_add(1);
            return fail_settle("actual_micro_usd exceeds upto authorized ceiling");
        }
        let authorized = payment.authorized_micro_usd;
        let headroom = authorized.saturating_sub(actual_micro_usd);
        let session_id = session.session_id.clone();
        let batch_seq = session.batch_seq;
        let idem = compute_settlement_idempotency_key(
            &session_id,
            batch_seq,
            actual_micro_usd,
            &[payment_id.to_string()],
        );
        let bearer = self
            .config
            .facilitator_token
            .as_deref()
            .unwrap_or("")
            .trim();
        let settlement_id = match facilitator.submit_settlement(&SettlementSubmission {
            facilitator_url: &self.config.facilitator_url,
            bearer_token: bearer,
            session_id: &session_id,
            agent_id,
            amount_micro_usd: actual_micro_usd,
            scheme: PaymentScheme::UpTo,
            idempotency_key: &idem,
        }) {
            Ok(id) => id,
            Err(err) => {
                self.metrics.failed_settlements = self.metrics.failed_settlements.saturating_add(1);
                return fail_settle(&redact_billing_text(&err));
            }
        };

        if let Some(wal) = &self.wal {
            if let Err(e) = wal.append(&WalRecord::X402Settled {
                ts_ms: now_ms,
                session_id,
                agent_id: agent_id.to_string(),
                settlement_id: settlement_id.clone(),
                amount_micro_usd: actual_micro_usd,
            }) {
                self.metrics.failed_settlements = self.metrics.failed_settlements.saturating_add(1);
                return fail_settle(&format!("WAL write failed: {e}"));
            }
        }

        if let Some(session) = self.sessions.get_mut(agent_id) {
            session.unsettled_micro_usd = session.unsettled_micro_usd.saturating_sub(authorized);
            session.settled_micro_usd = session.settled_micro_usd.saturating_add(actual_micro_usd);
            session.last_settled_at_ms = Some(now_ms);
            session.batch_seq = session.batch_seq.saturating_add(1);
            if let Some(p) = session.payments.get_mut(payment_id) {
                p.settled_micro_usd = actual_micro_usd;
                p.settled = true;
            }
        }
        self.metrics.total_settled_micro_usd = self
            .metrics
            .total_settled_micro_usd
            .saturating_add(actual_micro_usd);
        self.metrics.pending_settlements = self.metrics.pending_settlements.saturating_sub(1);

        X402SettleResponse {
            settled: true,
            total_settled_micro_usd: actual_micro_usd,
            refunded_headroom_micro_usd: headroom,
            settlement_id: Some(settlement_id),
            idempotency_key: Some(idem),
            error: None,
        }
    }

    /// Settle all unsettled micro-USD on an agent session with deterministic idempotency key.
    pub fn settle(
        &mut self,
        agent_id: &str,
        now_ms: i64,
        facilitator: &dyn SettlementFacilitator,
    ) -> X402SettleResponse {
        if !self.config.enabled {
            return X402SettleResponse {
                settled: true,
                total_settled_micro_usd: MicroUsd::ZERO,
                refunded_headroom_micro_usd: MicroUsd::ZERO,
                settlement_id: None,
                idempotency_key: None,
                error: None,
            };
        }
        let Some((session_id, amount, scheme, batch_seq, pending_ids)) =
            self.sessions.get(agent_id).map(|s| {
                let ids: Vec<String> = s
                    .payments
                    .values()
                    .filter(|p| !p.settled)
                    .map(|p| p.payment_id.clone())
                    .collect();
                (
                    s.session_id.clone(),
                    s.unsettled_micro_usd,
                    s.scheme,
                    s.batch_seq,
                    ids,
                )
            })
        else {
            self.metrics.failed_settlements = self.metrics.failed_settlements.saturating_add(1);
            return fail_settle("No active session");
        };

        if amount.raw() == 0 {
            return X402SettleResponse {
                settled: true,
                total_settled_micro_usd: MicroUsd::ZERO,
                refunded_headroom_micro_usd: MicroUsd::ZERO,
                settlement_id: Some(format!("noop-{session_id}")),
                idempotency_key: None,
                error: None,
            };
        }

        let idem = compute_settlement_idempotency_key(&session_id, batch_seq, amount, &pending_ids);
        let bearer = self
            .config
            .facilitator_token
            .as_deref()
            .unwrap_or("")
            .trim();
        let settlement_id = match facilitator.submit_settlement(&SettlementSubmission {
            facilitator_url: &self.config.facilitator_url,
            bearer_token: bearer,
            session_id: &session_id,
            agent_id,
            amount_micro_usd: amount,
            scheme,
            idempotency_key: &idem,
        }) {
            Ok(id) => id,
            Err(err) => {
                self.metrics.failed_settlements = self.metrics.failed_settlements.saturating_add(1);
                return fail_settle(&redact_billing_text(&err));
            }
        };

        if let Some(wal) = &self.wal {
            if let Err(e) = wal.append(&WalRecord::X402Settled {
                ts_ms: now_ms,
                session_id,
                agent_id: agent_id.to_string(),
                settlement_id: settlement_id.clone(),
                amount_micro_usd: amount,
            }) {
                self.metrics.failed_settlements = self.metrics.failed_settlements.saturating_add(1);
                return fail_settle(&format!("WAL write failed: {e}"));
            }
        }

        if let Some(session) = self.sessions.get_mut(agent_id) {
            session.settled_micro_usd = session.settled_micro_usd.saturating_add(amount);
            session.unsettled_micro_usd = session.unsettled_micro_usd.saturating_sub(amount);
            session.last_settled_at_ms = Some(now_ms);
            session.batch_seq = session.batch_seq.saturating_add(1);
            for p in session.payments.values_mut() {
                if !p.settled {
                    p.settled_micro_usd = p.authorized_micro_usd;
                    p.settled = true;
                }
            }
        }
        self.metrics.total_settled_micro_usd =
            self.metrics.total_settled_micro_usd.saturating_add(amount);
        self.metrics.pending_settlements = self
            .metrics
            .pending_settlements
            .saturating_sub(pending_ids.len().max(1) as u64);

        X402SettleResponse {
            settled: true,
            total_settled_micro_usd: amount,
            refunded_headroom_micro_usd: MicroUsd::ZERO,
            settlement_id: Some(settlement_id),
            idempotency_key: Some(idem),
            error: None,
        }
    }

    pub fn close_session(
        &mut self,
        agent_id: &str,
        now_ms: i64,
        facilitator: &dyn SettlementFacilitator,
    ) -> X402SettleResponse {
        let Some(session_id) = self.sessions.get(agent_id).map(|s| s.session_id.clone()) else {
            return X402SettleResponse {
                settled: true,
                total_settled_micro_usd: MicroUsd::ZERO,
                refunded_headroom_micro_usd: MicroUsd::ZERO,
                settlement_id: None,
                idempotency_key: None,
                error: None,
            };
        };
        let res = self.settle(agent_id, now_ms, facilitator);
        let still_owed = self
            .sessions
            .get(agent_id)
            .map(|s| s.unsettled_micro_usd.raw() > 0)
            .unwrap_or(false);
        if !res.settled && still_owed {
            return res;
        }
        if let Some(wal) = &self.wal {
            let _ = wal.append(&WalRecord::X402Closed {
                ts_ms: now_ms,
                session_id,
                agent_id: agent_id.to_string(),
            });
        }
        self.sessions.remove(agent_id);
        self.metrics.active_sessions = self.sessions.len() as u64;
        res
    }

    pub fn session(&self, agent_id: &str) -> Option<&X402Session> {
        self.sessions.get(agent_id)
    }

    pub fn metrics(&self) -> &X402Metrics {
        &self.metrics
    }

    pub fn config(&self) -> &X402Config {
        &self.config
    }
}

fn deny_verify(reason: &str) -> X402VerifyResponse {
    X402VerifyResponse {
        authorized: false,
        payment_id: None,
        max_authorized_micro_usd: None,
        reason: Some(reason.to_string()),
    }
}

fn fail_settle(err: &str) -> X402SettleResponse {
    X402SettleResponse {
        settled: false,
        total_settled_micro_usd: MicroUsd::ZERO,
        refunded_headroom_micro_usd: MicroUsd::ZERO,
        settlement_id: None,
        idempotency_key: None,
        error: Some(err.to_string()),
    }
}
