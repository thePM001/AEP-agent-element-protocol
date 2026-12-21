//! Optional self-hosted UCB x402 v2 seller middleware (`seller-ucb` feature, off by default).
//!
//! Intended exclusively for independent open-source AEP 2.9 self-hosters operating outside
//! private managed deployments. Runs behind the Base Node
//! 1,000 ms pulse beat, uses `local-issuance` AgentMesh labels, enforces pre-router `%2F`/`%25`
//! URI rejection, Draft 2020-12 Bazaar validation, unpruned SQLite `x402_nonce_locks`
//! (`direction = 'seller'`) and bounded 30-day ML-DSA-65 signed `RefundClaim` recovery vouchers
//! on post-settlement downstream failures (zero hot refund wallet).

use crate::bazaar::BazaarValidator;
use crate::buyer_firewall::{
    NonceLockAcquisition, NonceLockRecord, NonceLockState, NonceLockStore,
};
use crate::codec::{
    decode_payment_signature_header, detect_approval_only_authorization,
    encode_payment_required_header, encode_payment_response_header, BazaarExtension,
    PaymentRequiredEnvelope, PaymentResponseEnvelope, PaymentSignatureEnvelope, X402V2Accept,
    X402V2Resource, MAX_HEADER_BYTES, MAX_JSON_DEPTH, X402_VERSION_V2,
};
use crate::extensions_aep::{AepKyaRequest, AGENTMESH_IDENTITY_MODE_LOCAL_ISSUANCE};
use crate::uri::{
    canonical_request_digest_sha256, canonicalize_request_path, canonicalize_request_path_cow,
    validate_raw_uri_pre_router,
};
use crate::AirlockError;
use aep_economics::MicroUsd;
use aep_lattice_crypto::{mldsa65_sign_detached, mldsa65_verify_detached, SignKeypair};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Base Node pulse beat interval governing self-hosted UCB seller operations (1,000 ms).
pub const SELLER_UCB_PULSE_BEAT_MS: u64 = 1_000;

/// Maximum TTL for an ML-DSA-65 signed `RefundClaim` recovery voucher (30 days).
pub const REFUND_CLAIM_MAX_TTL_SECS: i64 = 30 * 86_400;

/// Domain separation prefix for ML-DSA-65 `RefundClaim` recovery voucher signatures.
pub const REFUND_CLAIM_SIG_DOMAIN: &[u8] = b"aep-x402-seller-ucb-refund-claim-v1\0";

/// Route pricing and Draft 2020-12 Bazaar metadata for one self-hosted UCB endpoint.
#[derive(Debug, Clone)]
pub struct SellerUcbRoutePricing {
    pub route_path: String,
    pub resource: X402V2Resource,
    pub accept: X402V2Accept,
    pub bazaar: Option<BazaarExtension>,
}

/// Configuration for self-hosted UCB x402 v2 seller middleware (off by default).
#[derive(Debug, Clone)]
pub struct SellerUcbConfig {
    pub routes: Vec<SellerUcbRoutePricing>,
    pub require_bazaar_validation: bool,
    pub max_header_bytes: usize,
    pub max_json_depth: usize,
    pub refund_voucher_ttl_secs: i64,
    pub issuer_did: String,
    pub issuer_spiffe_id: String,
}

impl SellerUcbConfig {
    /// Validate route pricing, Bazaar Draft 2020-12 schemas and bounded voucher TTL.
    pub fn validate(&self) -> Result<(), AirlockError> {
        if self.routes.is_empty() {
            return Err(AirlockError::InvalidJson(String::from(
                "seller-ucb requires at least one monetized route",
            )));
        }
        if self.refund_voucher_ttl_secs <= 0
            || self.refund_voucher_ttl_secs > REFUND_CLAIM_MAX_TTL_SECS
        {
            return Err(AirlockError::InvalidJson(format!(
                "refund_voucher_ttl_secs must be within 1..={REFUND_CLAIM_MAX_TTL_SECS}"
            )));
        }
        if !self.issuer_did.starts_with("did:aep:") {
            return Err(AirlockError::InvalidJson(String::from(
                "issuer_did must start with did:aep:",
            )));
        }
        if !self.issuer_spiffe_id.starts_with("spiffe://") {
            return Err(AirlockError::InvalidJson(String::from(
                "issuer_spiffe_id must start with spiffe://",
            )));
        }
        let lower_did = self.issuer_did.to_ascii_lowercase();
        let lower_spiffe = self.issuer_spiffe_id.to_ascii_lowercase();
        for forbidden_namespace in ["reserved-internal-bay", "reserved-private-bay"] {
            if lower_did.contains(forbidden_namespace) || lower_spiffe.contains(forbidden_namespace)
            {
                return Err(AirlockError::AllowlistDenied(format!(
                    "seller-ucb is strictly forbidden inside '{forbidden_namespace}' namespace (external self-hosters only)"
                )));
            }
        }
        let validator = BazaarValidator::new(self.max_header_bytes, self.max_json_depth);
        for route in &self.routes {
            let _ = canonicalize_request_path(&route.route_path)?;
            let _ = route.accept.amount_atomic_u128()?;
            detect_approval_only_authorization(&route.accept, None, None)?;
            validator.validate_resource(&route.resource)?;
            if let Some(ref bz) = route.bazaar {
                validator.validate_extension(bz)?;
            } else if self.require_bazaar_validation {
                return Err(AirlockError::InvalidBazaar(format!(
                    "route '{}' missing required Draft 2020-12 bazaar extension",
                    route.route_path
                )));
            }
        }
        Ok(())
    }
}

/// Incoming HTTP request evaluated by [`SellerUcbMiddleware`].
#[derive(Debug, Clone)]
pub struct SellerUcbRequest {
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub raw_uri: String,
    pub body: Vec<u8>,
    pub payment_signature_header: Option<String>,
    pub now_unix: i64,
}

/// Verified payment parameters passed to the self-hoster's facilitator or settlement verifier.
#[derive(Debug, Clone)]
pub struct SellerSettlementRequest {
    pub chain_id: String,
    pub auth_nonce: String,
    pub payer_wallet: String,
    pub pay_to: String,
    pub asset: String,
    pub amount_atomic: String,
    pub canonical_request_sha256: String,
    pub envelope: PaymentSignatureEnvelope,
}

/// Settlement receipt returned by [`SellerSettlementVerifier::verify_and_settle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SellerSettlementReceipt {
    pub tx_hash: String,
    pub payer_wallet: String,
    pub network: String,
}

/// Pluggable settlement verifier boundary for independent open-source UCB self-hosters.
pub trait SellerSettlementVerifier: Send + Sync {
    fn verify_and_settle(
        &self,
        request: &SellerSettlementRequest,
    ) -> Result<SellerSettlementReceipt, AirlockError>;
}

/// Bounded 30-day ML-DSA-65 signed recovery voucher emitted on post-settlement downstream abort.
/// Eliminates the need for any hot refund wallet on the UCB host (RPT-FA-003 T-12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefundClaimVoucher {
    pub voucher_id: String,
    pub version: String,
    pub identity_mode: String,
    pub issuer_did: String,
    pub issuer_spiffe_id: String,
    pub chain_id: String,
    pub auth_nonce: String,
    pub tx_hash: String,
    pub payer_wallet: String,
    pub pay_to: String,
    pub amount_atomic: String,
    pub canonical_request_sha256: String,
    pub failure_reason: String,
    pub issued_at_unix: i64,
    pub expires_at_unix: i64,
    pub signature_algorithm: String,
    pub issuer_public_key_b64: String,
    pub signature_b64: String,
}

/// Outcome returned by [`SellerUcbMiddleware::handle_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SellerUcbOutcome {
    PaymentRequired {
        status: u16,
        payment_required_header: String,
        canonical_request_sha256: String,
    },
    Fulfilled {
        status: u16,
        payment_response_header: String,
        body: Vec<u8>,
        tx_hash: String,
        canonical_request_sha256: String,
    },
    ReplayConflict {
        status: u16,
        existing_state: NonceLockState,
        tx_hash: Option<String>,
        voucher_id: Option<String>,
    },
    RefundClaimIssued {
        status: u16,
        voucher: Box<RefundClaimVoucher>,
        reason: String,
    },
    BadRequest {
        status: u16,
        reason: String,
    },
    Denied {
        status: u16,
        reason: String,
    },
}

struct CompiledSellerRoute {
    pricing: SellerUcbRoutePricing,
    expected_amount_u128: u128,
    base_extensions: BTreeMap<String, Value>,
}

/// Self-hosted UCB x402 v2 seller middleware (compiled strictly behind `seller-ucb`).
pub struct SellerUcbMiddleware {
    config: SellerUcbConfig,
    compiled_routes: Vec<CompiledSellerRoute>,
    route_index: BTreeMap<String, usize>,
    voucher_signer: SignKeypair,
    issuer_public_key_b64: String,
}

impl SellerUcbMiddleware {
    pub fn new(config: SellerUcbConfig, voucher_signer: SignKeypair) -> Result<Self, AirlockError> {
        config.validate()?;
        let mut compiled_routes = Vec::with_capacity(config.routes.len());
        let mut route_index = BTreeMap::new();
        for (idx, route) in config.routes.iter().enumerate() {
            let expected_amount_u128 = route.accept.amount_atomic_u128()?;
            let mut base_extensions = BTreeMap::new();
            if let Some(ref bz) = route.bazaar {
                let val = serde_json::to_value(bz)
                    .map_err(|e| AirlockError::InvalidBazaar(format!("serialize bazaar: {e}")))?;
                base_extensions.insert(String::from("bazaar"), val);
            }
            route_index.insert(route.route_path.clone(), idx);
            compiled_routes.push(CompiledSellerRoute {
                pricing: route.clone(),
                expected_amount_u128,
                base_extensions,
            });
        }
        let issuer_public_key_b64 = B64.encode(&voucher_signer.public);
        Ok(Self {
            config,
            compiled_routes,
            route_index,
            voucher_signer,
            issuer_public_key_b64,
        })
    }

    pub fn config(&self) -> &SellerUcbConfig {
        &self.config
    }

    /// Evaluate an incoming HTTP request through pre-router URI validation, canonical request
    /// SHA-256 binding, Draft 2020-12 Bazaar checks, atomic `x402_nonce_locks (direction = seller)`
    /// locking, settlement verification and bounded `RefundClaim` voucher emission on abort.
    pub fn handle_request<F>(
        &self,
        req: &SellerUcbRequest,
        lock_store: &dyn NonceLockStore,
        verifier: &dyn SellerSettlementVerifier,
        fulfill: F,
    ) -> Result<SellerUcbOutcome, AirlockError>
    where
        F: FnOnce(&str, &SellerSettlementReceipt) -> Result<Vec<u8>, String>,
    {
        // 1. Pre-router %2F/%2E/%5C/%00/%25 rejection strictly before route matching or SQLite.
        if let Err(err) = validate_raw_uri_pre_router(&req.raw_uri) {
            return Ok(SellerUcbOutcome::BadRequest {
                status: 400,
                reason: err.to_string(),
            });
        }
        let (raw_path, raw_query) = match req.raw_uri.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (req.raw_uri.as_str(), None),
        };
        let canonical_path = if raw_path.as_bytes().contains(&b'%') {
            match canonicalize_request_path_cow(raw_path) {
                Ok(p) => p,
                Err(err) => {
                    return Ok(SellerUcbOutcome::BadRequest {
                        status: 400,
                        reason: err.to_string(),
                    });
                }
            }
        } else {
            std::borrow::Cow::Borrowed(raw_path)
        };

        // 2. Canonical method + scheme + host + path + sorted query + body SHA-256 digest.
        let canonical_digest = match canonical_request_digest_sha256(
            &req.method,
            &req.scheme,
            &req.host,
            &canonical_path,
            raw_query,
            &req.body,
        ) {
            Ok(d) => d,
            Err(err) => {
                return Ok(SellerUcbOutcome::BadRequest {
                    status: 400,
                    reason: err.to_string(),
                });
            }
        };

        let Some(&route_idx) = self.route_index.get(canonical_path.as_ref()) else {
            return Ok(SellerUcbOutcome::Denied {
                status: 404,
                reason: format!("no monetized seller-ucb route matches '{canonical_path}'"),
            });
        };
        let compiled = &self.compiled_routes[route_idx];
        let route = &compiled.pricing;

        // 3. Unpaid request -> emit HTTP 402 PAYMENT-REQUIRED bound to canonical_digest.
        let Some(raw_sig_hdr) = req
            .payment_signature_header
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            let hdr = build_payment_required_header(compiled, &canonical_digest)?;
            return Ok(SellerUcbOutcome::PaymentRequired {
                status: 402,
                payment_required_header: hdr,
                canonical_request_sha256: canonical_digest,
            });
        };

        // 4. Bounded PAYMENT-SIGNATURE decode (<= 16 KiB, depth <= 32, x402Version == 2).
        let sig_env = match decode_payment_signature_header(
            raw_sig_hdr,
            self.config.max_header_bytes.min(MAX_HEADER_BYTES),
            self.config.max_json_depth.min(MAX_JSON_DEPTH),
        ) {
            Ok(env) => env,
            Err(err) => {
                return Ok(SellerUcbOutcome::BadRequest {
                    status: 400,
                    reason: err.to_string(),
                });
            }
        };

        // 5. Refuse allowance-only authorizations and all-zero signatures prior to settlement.
        if let Err(err) =
            detect_approval_only_authorization(&sig_env.accepted, None, Some(&sig_env.payload))
        {
            return Ok(SellerUcbOutcome::BadRequest {
                status: 400,
                reason: err.to_string(),
            });
        }
        if has_all_zero_signature(&sig_env.payload) {
            return Ok(SellerUcbOutcome::BadRequest {
                status: 400,
                reason: String::from("all-zero payment signature refused prior to settlement"),
            });
        }

        // 6. Enforce exact price, network, asset, payTo and optional local-issuance KYA.
        if let Err(reason) =
            verify_accepted_matches_route(&sig_env, route, compiled.expected_amount_u128)
        {
            return Ok(SellerUcbOutcome::Denied {
                status: 403,
                reason,
            });
        }
        if let Some(aep_val) = sig_env.extensions.get("aep") {
            let kya: AepKyaRequest = match serde_json::from_value(aep_val.clone()) {
                Ok(k) => k,
                Err(e) => {
                    return Ok(SellerUcbOutcome::BadRequest {
                        status: 400,
                        reason: format!("malformed extensions.aep KYA payload: {e}"),
                    });
                }
            };
            if let Err(e) = kya.validate() {
                return Ok(SellerUcbOutcome::BadRequest {
                    status: 400,
                    reason: e.to_string(),
                });
            }
        }
        if let Some(bazaar_val) = sig_env.extensions.get("bazaar") {
            let bz: BazaarExtension = match serde_json::from_value(bazaar_val.clone()) {
                Ok(b) => b,
                Err(e) => {
                    return Ok(SellerUcbOutcome::BadRequest {
                        status: 400,
                        reason: format!("malformed extensions.bazaar payload: {e}"),
                    });
                }
            };
            let validator =
                BazaarValidator::new(self.config.max_header_bytes, self.config.max_json_depth);
            if let Err(e) = validator.validate_extension(&bz) {
                return Ok(SellerUcbOutcome::BadRequest {
                    status: 400,
                    reason: e.to_string(),
                });
            }
        }

        let (auth_nonce, payer_wallet, valid_before_unix) =
            match extract_seller_nonce_fields(&sig_env.payload, req.now_unix) {
                Ok(fields) => fields,
                Err(reason) => {
                    return Ok(SellerUcbOutcome::BadRequest {
                        status: 400,
                        reason,
                    });
                }
            };

        // 7. Atomically acquire unpruned SQLite x402_nonce_locks (direction = 'seller').
        let lock_rec = NonceLockRecord {
            chain_id: sig_env.accepted.network.clone(),
            auth_nonce: auth_nonce.clone(),
            agent_id: payer_wallet.clone(),
            session_id: String::from("seller-ucb"),
            host: req.host.clone(),
            capsule_digest: canonical_digest.clone(),
            payer_wallet: payer_wallet.clone(),
            pay_to: sig_env.accepted.pay_to.clone(),
            amount_atomic: sig_env.accepted.amount.clone(),
            reserved_micro_usd: MicroUsd::ZERO,
            valid_before_unix,
            admit_event_id: 0,
            now_unix: req.now_unix,
        };
        match lock_store.acquire_seller_lock(&lock_rec)? {
            NonceLockAcquisition::Acquired { .. } => {}
            NonceLockAcquisition::AlreadyLocked {
                existing_state,
                tx_hash,
            } => {
                let voucher_id =
                    lock_store.lookup_voucher_id(&sig_env.accepted.network, &auth_nonce)?;
                return Ok(SellerUcbOutcome::ReplayConflict {
                    status: 409,
                    existing_state,
                    tx_hash,
                    voucher_id,
                });
            }
            NonceLockAcquisition::RollingCapExceeded { .. } => {
                return Ok(SellerUcbOutcome::Denied {
                    status: 403,
                    reason: String::from("unexpected rolling cap denial on seller lock"),
                });
            }
        }

        // 8. Verify and settle payment through pluggable verifier.
        let settle_req = SellerSettlementRequest {
            chain_id: sig_env.accepted.network.clone(),
            auth_nonce: auth_nonce.clone(),
            payer_wallet: payer_wallet.clone(),
            pay_to: sig_env.accepted.pay_to.clone(),
            asset: sig_env.accepted.asset.clone(),
            amount_atomic: sig_env.accepted.amount.clone(),
            canonical_request_sha256: canonical_digest.clone(),
            envelope: sig_env.clone(),
        };
        let receipt = match verifier.verify_and_settle(&settle_req) {
            Ok(r) => r,
            Err(err) => {
                let _ = lock_store.mark_seller_released_denied(
                    &sig_env.accepted.network,
                    &auth_nonce,
                    req.now_unix,
                );
                return Ok(SellerUcbOutcome::Denied {
                    status: 403,
                    reason: err.to_string(),
                });
            }
        };

        lock_store.mark_seller_settled(
            &sig_env.accepted.network,
            &auth_nonce,
            Some(&receipt.tx_hash),
            req.now_unix,
        )?;

        // 9. Execute downstream UCB handler; on post-settlement failure emit ML-DSA-65 RefundClaim.
        match fulfill(&canonical_digest, &receipt) {
            Ok(body) => {
                let mut resp_ext = BTreeMap::new();
                resp_ext.insert(
                    String::from("aep"),
                    json!({
                        "version": "1",
                        "identity_mode": AGENTMESH_IDENTITY_MODE_LOCAL_ISSUANCE,
                        "issuer_did": self.config.issuer_did,
                        "issuer_spiffe_id": self.config.issuer_spiffe_id,
                        "pulse_beat_ms": SELLER_UCB_PULSE_BEAT_MS,
                        "canonical_request_sha256": canonical_digest,
                    }),
                );
                let resp_hdr = encode_payment_response_header(&PaymentResponseEnvelope {
                    success: true,
                    transaction: receipt.tx_hash.clone(),
                    network: receipt.network.clone(),
                    payer: receipt.payer_wallet.clone(),
                    error_reason: None,
                    extensions: resp_ext,
                })?;
                Ok(SellerUcbOutcome::Fulfilled {
                    status: 200,
                    payment_response_header: resp_hdr,
                    body,
                    tx_hash: receipt.tx_hash,
                    canonical_request_sha256: canonical_digest,
                })
            }
            Err(downstream_err) => {
                let voucher = self.issue_refund_claim_voucher(
                    &sig_env.accepted.network,
                    &auth_nonce,
                    &receipt.tx_hash,
                    &receipt.payer_wallet,
                    &sig_env.accepted.pay_to,
                    &sig_env.accepted.amount,
                    &canonical_digest,
                    &downstream_err,
                    req.now_unix,
                )?;
                lock_store.mark_refund_claim(
                    &sig_env.accepted.network,
                    &auth_nonce,
                    &voucher.voucher_id,
                    req.now_unix,
                )?;
                Ok(SellerUcbOutcome::RefundClaimIssued {
                    status: 503,
                    voucher: Box::new(voucher),
                    reason: downstream_err,
                })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn issue_refund_claim_voucher(
        &self,
        chain_id: &str,
        auth_nonce: &str,
        tx_hash: &str,
        payer_wallet: &str,
        pay_to: &str,
        amount_atomic: &str,
        canonical_request_sha256: &str,
        failure_reason: &str,
        issued_at_unix: i64,
    ) -> Result<RefundClaimVoucher, AirlockError> {
        let ttl = self
            .config
            .refund_voucher_ttl_secs
            .clamp(1, REFUND_CLAIM_MAX_TTL_SECS);
        let expires_at_unix = issued_at_unix.saturating_add(ttl);
        let bounded_reason: String = failure_reason.chars().take(240).collect();

        let mut id_hasher = Sha256::new();
        id_hasher.update(REFUND_CLAIM_SIG_DOMAIN);
        id_hasher.update(chain_id.as_bytes());
        id_hasher.update(b"\0");
        id_hasher.update(auth_nonce.as_bytes());
        id_hasher.update(b"\0");
        id_hasher.update(tx_hash.as_bytes());
        id_hasher.update(b"\0");
        id_hasher.update(canonical_request_sha256.as_bytes());
        let id_hex = hex::encode(id_hasher.finalize());
        let voucher_id = format!("rc_{}", &id_hex[..32]);

        let signing_bytes = refund_voucher_signing_payload(
            &voucher_id,
            &self.config.issuer_did,
            &self.config.issuer_spiffe_id,
            chain_id,
            auth_nonce,
            tx_hash,
            payer_wallet,
            pay_to,
            amount_atomic,
            canonical_request_sha256,
            &bounded_reason,
            issued_at_unix,
            expires_at_unix,
        );
        let sig = mldsa65_sign_detached(&signing_bytes, &self.voucher_signer).map_err(|e| {
            AirlockError::SignerDenied(format!("ML-DSA-65 refund voucher signing failed: {e}"))
        })?;

        Ok(RefundClaimVoucher {
            voucher_id,
            version: String::from("1"),
            identity_mode: String::from(AGENTMESH_IDENTITY_MODE_LOCAL_ISSUANCE),
            issuer_did: self.config.issuer_did.clone(),
            issuer_spiffe_id: self.config.issuer_spiffe_id.clone(),
            chain_id: chain_id.to_string(),
            auth_nonce: auth_nonce.to_string(),
            tx_hash: tx_hash.to_string(),
            payer_wallet: payer_wallet.to_string(),
            pay_to: pay_to.to_string(),
            amount_atomic: amount_atomic.to_string(),
            canonical_request_sha256: canonical_request_sha256.to_string(),
            failure_reason: bounded_reason,
            issued_at_unix,
            expires_at_unix,
            signature_algorithm: String::from("ML-DSA-65"),
            issuer_public_key_b64: self.issuer_public_key_b64.clone(),
            signature_b64: B64.encode(&sig),
        })
    }
}

/// Cryptographically verify an ML-DSA-65 signed [`RefundClaimVoucher`] and its bounded 30-day TTL.
pub fn verify_refund_claim_voucher(
    voucher: &RefundClaimVoucher,
    now_unix: i64,
) -> Result<(), AirlockError> {
    if voucher.version != "1" {
        return Err(AirlockError::InvalidJson(String::from(
            "unsupported RefundClaimVoucher version",
        )));
    }
    if voucher.identity_mode != AGENTMESH_IDENTITY_MODE_LOCAL_ISSUANCE {
        return Err(AirlockError::InvalidJson(String::from(
            "RefundClaimVoucher identity_mode must be local-issuance",
        )));
    }
    if voucher.signature_algorithm != "ML-DSA-65" {
        return Err(AirlockError::SignerDenied(String::from(
            "RefundClaimVoucher signature_algorithm must be ML-DSA-65",
        )));
    }
    let ttl = voucher
        .expires_at_unix
        .saturating_sub(voucher.issued_at_unix);
    if ttl <= 0 || ttl > REFUND_CLAIM_MAX_TTL_SECS {
        return Err(AirlockError::InvalidJson(String::from(
            "RefundClaimVoucher TTL exceeds bounded 30-day maximum",
        )));
    }
    if now_unix > voucher.expires_at_unix {
        return Err(AirlockError::SignerDenied(String::from(
            "RefundClaimVoucher has expired",
        )));
    }
    let pk = B64
        .decode(voucher.issuer_public_key_b64.as_bytes())
        .map_err(|e| AirlockError::InvalidBase64(format!("voucher public key: {e}")))?;
    let sig = B64
        .decode(voucher.signature_b64.as_bytes())
        .map_err(|e| AirlockError::InvalidBase64(format!("voucher signature: {e}")))?;
    let signing_bytes = refund_voucher_signing_payload(
        &voucher.voucher_id,
        &voucher.issuer_did,
        &voucher.issuer_spiffe_id,
        &voucher.chain_id,
        &voucher.auth_nonce,
        &voucher.tx_hash,
        &voucher.payer_wallet,
        &voucher.pay_to,
        &voucher.amount_atomic,
        &voucher.canonical_request_sha256,
        &voucher.failure_reason,
        voucher.issued_at_unix,
        voucher.expires_at_unix,
    );
    mldsa65_verify_detached(&signing_bytes, &sig, &pk).map_err(|e| {
        AirlockError::SignerDenied(format!("ML-DSA-65 voucher verification failed: {e}"))
    })
}

#[allow(clippy::too_many_arguments)]
fn refund_voucher_signing_payload(
    voucher_id: &str,
    issuer_did: &str,
    issuer_spiffe_id: &str,
    chain_id: &str,
    auth_nonce: &str,
    tx_hash: &str,
    payer_wallet: &str,
    pay_to: &str,
    amount_atomic: &str,
    canonical_request_sha256: &str,
    failure_reason: &str,
    issued_at_unix: i64,
    expires_at_unix: i64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(REFUND_CLAIM_SIG_DOMAIN);
    for field in [
        voucher_id,
        AGENTMESH_IDENTITY_MODE_LOCAL_ISSUANCE,
        issuer_did,
        issuer_spiffe_id,
        chain_id,
        auth_nonce,
        tx_hash,
        payer_wallet,
        pay_to,
        amount_atomic,
        canonical_request_sha256,
        failure_reason,
    ] {
        let len = u32::try_from(field.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    out.extend_from_slice(&issued_at_unix.to_be_bytes());
    out.extend_from_slice(&expires_at_unix.to_be_bytes());
    out
}

fn build_payment_required_header(
    compiled: &CompiledSellerRoute,
    canonical_digest: &str,
) -> Result<String, AirlockError> {
    let mut extensions = compiled.base_extensions.clone();
    extensions.insert(
        String::from("aep402"),
        json!({
            "canonical_binding_sha256": canonical_digest,
            "recommended_nonce_mode": "exact_unique",
            "identity_mode": AGENTMESH_IDENTITY_MODE_LOCAL_ISSUANCE,
            "pulse_beat_ms": SELLER_UCB_PULSE_BEAT_MS,
        }),
    );
    encode_payment_required_header(&PaymentRequiredEnvelope {
        x402_version: X402_VERSION_V2,
        error: String::from("payment required"),
        resource: compiled.pricing.resource.clone(),
        accepts: vec![compiled.pricing.accept.clone()],
        extensions,
    })
}

fn verify_accepted_matches_route(
    sig_env: &PaymentSignatureEnvelope,
    route: &SellerUcbRoutePricing,
    expected: u128,
) -> Result<(), String> {
    if !sig_env
        .accepted
        .scheme
        .eq_ignore_ascii_case(&route.accept.scheme)
    {
        return Err(format!(
            "scheme mismatch: expected '{}', got '{}'",
            route.accept.scheme, sig_env.accepted.scheme
        ));
    }
    if !sig_env
        .accepted
        .network
        .eq_ignore_ascii_case(&route.accept.network)
    {
        return Err(format!(
            "network mismatch: expected '{}', got '{}'",
            route.accept.network, sig_env.accepted.network
        ));
    }
    if !sig_env
        .accepted
        .asset
        .eq_ignore_ascii_case(&route.accept.asset)
    {
        return Err(String::from("asset mismatch for monetized route"));
    }
    if !sig_env
        .accepted
        .pay_to
        .eq_ignore_ascii_case(&route.accept.pay_to)
    {
        return Err(String::from("payTo mismatch for monetized route"));
    }
    let offered = sig_env
        .accepted
        .amount_atomic_u128()
        .map_err(|e| e.to_string())?;
    if offered < expected {
        return Err(format!(
            "offered amount {offered} is below required price {expected}"
        ));
    }
    Ok(())
}

fn has_all_zero_signature(payload: &Value) -> bool {
    let Some(sig) = payload.get("signature").and_then(Value::as_str) else {
        return false;
    };
    let trimmed = sig.trim();
    if trimmed.is_empty() {
        return true;
    }
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    !hex_part.is_empty() && hex_part.bytes().all(|b| b == b'0')
}

fn extract_seller_nonce_fields(
    payload: &Value,
    now_unix: i64,
) -> Result<(String, String, i64), String> {
    let auth_obj = payload.get("authorization").unwrap_or(payload);
    let nonce = auth_obj
        .get("nonce")
        .or_else(|| payload.get("nonce"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .ok_or_else(|| String::from("PAYMENT-SIGNATURE missing bounded payload nonce"))?
        .to_string();
    let payer = auth_obj
        .get("from")
        .or_else(|| payload.get("payer"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .ok_or_else(|| String::from("PAYMENT-SIGNATURE missing payer/from address"))?
        .to_string();
    let valid_before = auth_obj
        .get("validBefore")
        .or_else(|| auth_obj.get("valid_before"))
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
        })
        .unwrap_or_else(|| now_unix.saturating_add(300));
    if valid_before <= now_unix {
        return Err(String::from("PAYMENT-SIGNATURE authorization has expired"));
    }
    Ok((nonce, payer, valid_before))
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
#[path = "seller_ucb_tests.rs"]
mod tests;
