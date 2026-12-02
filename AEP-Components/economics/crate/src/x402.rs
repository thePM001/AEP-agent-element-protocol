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

#[path = "x402_types.rs"]
mod x402_types;
pub use x402_types::*;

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
