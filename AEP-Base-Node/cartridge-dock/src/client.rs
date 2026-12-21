//! TLS-enforced Vending Mint HTTP client for headless open-source AEP 2.9 nodes
//! (`https://api.fa.newlisbon.agency`).
//!
//! Supports:
//! - Stripe activation-code unlocks (`POST /v1/unlock`), seat listing (`GET /v1/seats`),
//!   seat revocation (`POST /v1/seats/revoke`)
//! - Encrypted `.aep-cart` R2 downloads (`GET /v1/r2/download`, refusing raw `\0asm`)
//! - ML-DSA-65 signed revocation CRL sync (`GET /v1/revocations`)
//! - Autonomous buyer-side x402 v2 USDC unlocks and in-place 30-day renewals (`POST /v1/x402/unlock`)
//!   gated strictly by `aep-x402-airlock` (`BuyerSpendFsm`, rolling 24h budget caps, per-call caps,
//!   allowlist, approval-only ban and isolated host signer `IsolatedPaymentSigner`).

#![forbid(unsafe_code)]

use crate::vault::{
    verify_signed_revocation_snapshot, verify_vending_biscuit_v2_offline, CartridgeVault,
    NodeCartridgeIdentity, SignedRevocationSnapshot, StoredCartridgeBundle,
    DEFAULT_VENDING_MINT_URL,
};
use crate::{
    ct_eq_bytes, CartridgeDockError, CART_V2_MAGIC, ENTITLEMENT_REQUIRED_CODE, FA_PAM_SKU,
    PAM_ENTITLEMENT_REQUIRED_CODE, RAW_WASM_MAGIC,
};
use aep_lattice_crypto::v2::PQEncryptedCapsuleV2;
use reqwest::header::{HeaderMap, HeaderValue, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use url::Url;

/// Canonical x402 v2 HTTP challenge header.
pub const HEADER_PAYMENT_REQUIRED: &str = "PAYMENT-REQUIRED";
/// Canonical x402 v2 HTTP buyer retry payment header.
pub const HEADER_PAYMENT_SIGNATURE: &str = "PAYMENT-SIGNATURE";
/// Canonical x402 v2 HTTP settlement receipt header.
pub const HEADER_PAYMENT_RESPONSE: &str = "PAYMENT-RESPONSE";
/// Canonical x402 v2 HTTP extension responses header.
pub const HEADER_EXTENSION_RESPONSES: &str = "EXTENSION-RESPONSES";

/// Default HTTP request timeout for Vending Mint API calls (15 s).
pub const DEFAULT_VENDING_TIMEOUT_MS: u64 = 15_000;
/// Maximum JSON response body read from Vending Mint (2 MiB).
pub const MAX_VENDING_JSON_BYTES: usize = 2 * 1024 * 1024;
/// Maximum encrypted `.aep-cart` download size from R2 (32 MiB).
pub const MAX_CARTRIDGE_DOWNLOAD_BYTES: usize = 32 * 1024 * 1024;
/// Header carrying Stripe activation code on `GET /v1/seats` (never query parameters).
pub const HEADER_ACTIVATION_CODE: &str = "x-aep-activation-code";
/// Header negotiating clean open-protocol `aep-fa-*` leases and signed CRLs.
pub const HEADER_AEP_PROTOCOL: &str = "x-aep-protocol";
/// Canonical open-protocol wire version value sent via `x-aep-protocol`.
pub const WIRE_PROTOCOL_OPEN_V2: &str = "open-v2";

/// Errors returned by [`VendingMintClient`] (`DENY on miss`).
#[derive(Debug, Clone, Error)]
pub enum CartridgeClientError {
    #[error("TLS policy refused non-HTTPS endpoint '{url}': {reason} (DENY on miss)")]
    TlsRequired { url: String, reason: String },
    #[error("HTTP transport failed: {0}")]
    Transport(String),
    #[error("Vending Mint returned HTTP {status}: {detail}")]
    HttpStatus { status: u16, detail: String },
    #[error("Vending Mint response decode failed: {0}")]
    Decode(String),
    #[error("{code}: {detail}")]
    EntitlementDenied { code: &'static str, detail: String },
    #[error("x402 spend firewall refused payment before signing: {reason}")]
    SpendFirewallDenied {
        reason: String,
        human_fallback_url: Option<String>,
    },
    #[error("vault persistence error: {0}")]
    Vault(String),
}

impl CartridgeClientError {
    pub fn entitlement_code(&self) -> Option<&'static str> {
        match self {
            Self::EntitlementDenied { code, .. } => Some(*code),
            Self::SpendFirewallDenied { .. } => Some(PAM_ENTITLEMENT_REQUIRED_CODE),
            _ => None,
        }
    }
}

/// Configuration for [`VendingMintClient`].
#[derive(Debug, Clone)]
pub struct VendingMintClientConfig {
    pub base_url: String,
    pub timeout_ms: u64,
    pub max_json_bytes: usize,
    pub max_download_bytes: usize,
    /// Strict TLS by default (`false`). Plaintext `http://` is permitted ONLY for loopback
    /// (`127.0.0.1`, `::1`, `localhost`) when explicitly enabled for local test harnesses.
    pub allow_loopback_http: bool,
}

impl Default for VendingMintClientConfig {
    fn default() -> Self {
        Self {
            base_url: String::from(DEFAULT_VENDING_MINT_URL),
            timeout_ms: DEFAULT_VENDING_TIMEOUT_MS,
            max_json_bytes: MAX_VENDING_JSON_BYTES,
            max_download_bytes: MAX_CARTRIDGE_DOWNLOAD_BYTES,
            allow_loopback_http: false,
        }
    }
}

/// Wire response returned by `POST /v1/unlock`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlockWireResponse {
    pub ok: bool,
    pub licence_id: String,
    pub cartridge_id: String,
    pub version: String,
    pub epoch_id: u64,
    pub seat_slot: u32,
    pub active_nodes: u32,
    pub max_active_nodes: u32,
    pub wrapped_mck: PQEncryptedCapsuleV2,
    pub biscuit_lease: String,
    pub lease_expires_at: i64,
    pub forensic_table_b64: String,
    pub forensic_table_sha256: String,
    pub r2_download_url: String,
    pub r2_key: String,
    pub ciphertext_sha256: String,
    pub mint_public_key_hex: String,
}

impl UnlockWireResponse {
    pub fn into_stored_bundle(
        self,
        billing_channel: &str,
        updated_at_unix: i64,
    ) -> StoredCartridgeBundle {
        StoredCartridgeBundle {
            licence_id: self.licence_id,
            cartridge_id: self.cartridge_id,
            version: self.version,
            epoch_id: self.epoch_id,
            seat_slot: self.seat_slot,
            active_nodes: self.active_nodes,
            max_active_nodes: self.max_active_nodes,
            wrapped_mck: self.wrapped_mck,
            biscuit_lease: self.biscuit_lease,
            lease_expires_at: self.lease_expires_at,
            forensic_table_b64: self.forensic_table_b64,
            forensic_table_sha256: self.forensic_table_sha256,
            r2_key: self.r2_key,
            ciphertext_sha256: self.ciphertext_sha256,
            mint_public_key_hex: self.mint_public_key_hex,
            billing_channel: billing_channel.to_string(),
            updated_at_unix,
        }
    }
}

/// Wire response returned by `POST /v1/x402/unlock`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct X402UnlockWireResponse {
    pub ok: bool,
    pub tx_hash: String,
    pub auth_nonce: String,
    pub fsm_state: String,
    pub verification_mode: String,
    pub payment_response_b64: String,
    pub activation_code: String,
    #[serde(default)]
    pub renewed_in_place: bool,
    pub unlock: UnlockWireResponse,
}

/// Single seat entry returned by `GET /v1/seats`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeatActivationEntry {
    pub activation_id: String,
    pub licence_id: String,
    pub node_did: String,
    pub node_kem_public_hex: String,
    pub seat_slot: u32,
    pub status: String,
    pub last_epoch: u64,
    pub activated_at: i64,
    pub last_seen_at: i64,
    #[serde(default)]
    pub revoked_at: Option<i64>,
    #[serde(default)]
    pub revocation_reason: Option<String>,
}

/// Wire response returned by `GET /v1/seats`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeatsWireResponse {
    pub ok: bool,
    pub licence_id: String,
    pub status: String,
    pub active_nodes: u32,
    pub max_active_nodes: u32,
    pub activations: Vec<SeatActivationEntry>,
}

/// Wire response returned by `POST /v1/seats/revoke`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevokeSeatWireResponse {
    pub ok: bool,
    pub licence_id: String,
    pub node_did: String,
    pub active_nodes: u32,
    pub max_active_nodes: u32,
}

/// Request inputs for buyer-side x402 USDC cartridge unlock or in-place renewal.
#[derive(Debug, Clone)]
pub struct X402BuyerUnlockRequest {
    pub agent_id: String,
    pub session_id: String,
    pub cartridge_id: String,
    pub existing_licence_id: Option<String>,
    pub auth_nonce: String,
    pub customer_email: Option<String>,
}

/// Result returned when an autonomous x402 buyer unlock or renewal settles through the spend firewall.
#[derive(Debug, Clone)]
pub struct X402BuyerUnlockOutcome {
    pub response: X402UnlockWireResponse,
    pub settled_micro_usd: u128,
    pub auth_nonce: String,
}

/// Retry HTTP reply returned from [`VendingMintClient`] back to a Layer 2+ x402 payment executor.
#[derive(Debug, Clone)]
pub struct X402RetryReply {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
    pub payment_response_header: Option<String>,
    pub extension_responses_header: Option<String>,
}

/// Settled payment response returned by a Layer 2+ buyer-side x402 spend firewall executor.
#[derive(Debug, Clone)]
pub struct X402SettledReply {
    pub status: u16,
    pub body: Vec<u8>,
    pub settled_micro_usd: u128,
    pub auth_nonce: String,
}

/// Layer-0 trait delegating HTTP 402 `PAYMENT-REQUIRED` evaluation and signing to a Layer 2+/3
/// `aep-x402-airlock` `BuyerSpendFsm` executor without introducing upward Cargo dependencies.
pub trait X402PaymentExecutor: Send + Sync {
    fn settle_402_challenge(
        &self,
        req: &X402BuyerUnlockRequest,
        canonical_resource_url: &str,
        outbound_body: &[u8],
        payment_required_b64: &str,
        now_unix: i64,
        retry_sender: &(dyn Fn(&str) -> Result<X402RetryReply, String> + Send + Sync),
    ) -> Result<X402SettledReply, CartridgeClientError>;
}

/// Validates that `raw_url` obeys strict HTTPS TLS enforcement (refusing `http://` unless
/// `allow_loopback_http` is set AND the host is strictly loopback).
pub fn validate_vending_url(
    raw_url: &str,
    allow_loopback_http: bool,
) -> Result<Url, CartridgeClientError> {
    let trimmed = raw_url.trim();
    let parsed = Url::parse(trimmed).map_err(|e| CartridgeClientError::TlsRequired {
        url: trimmed.to_string(),
        reason: format!("invalid URL: {e}"),
    })?;
    match parsed.scheme() {
        "https" => {
            if parsed.host_str().map(str::is_empty).unwrap_or(true) {
                return Err(CartridgeClientError::TlsRequired {
                    url: trimmed.to_string(),
                    reason: String::from("missing HTTPS host"),
                });
            }
            Ok(parsed)
        }
        "http" if allow_loopback_http => {
            let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
            let is_loopback =
                host == "127.0.0.1" || host == "localhost" || host == "[::1]" || host == "::1";
            if !is_loopback {
                return Err(CartridgeClientError::TlsRequired {
                    url: trimmed.to_string(),
                    reason: format!("plaintext HTTP forbidden for non-loopback host '{host}'"),
                });
            }
            Ok(parsed)
        }
        other => Err(CartridgeClientError::TlsRequired {
            url: trimmed.to_string(),
            reason: format!("scheme '{other}' refused; HTTPS with TLS required"),
        }),
    }
}

fn entitlement_error_for_sku(sku_id: &str) -> &'static str {
    if sku_id == FA_PAM_SKU || sku_id.contains("pam") {
        PAM_ENTITLEMENT_REQUIRED_CODE
    } else {
        ENTITLEMENT_REQUIRED_CODE
    }
}

/// TLS-enforced HTTP client for headless AEP 2.9 cartridge lifecycle operations.
#[derive(Clone)]
pub struct VendingMintClient {
    config: VendingMintClientConfig,
    base_url: Url,
    http: reqwest::Client,
}

impl VendingMintClient {
    pub fn new(config: VendingMintClientConfig) -> Result<Self, CartridgeClientError> {
        let base_url = validate_vending_url(&config.base_url, config.allow_loopback_http)?;
        // Ensure rustls ring CryptoProvider is installed before constructing a rustls Client.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let timeout = Duration::from_millis(config.timeout_ms.max(500));
        let http = reqwest::Client::builder()
            .use_rustls_tls()
            .https_only(!config.allow_loopback_http)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .build()
            .map_err(|e| {
                CartridgeClientError::Transport(format!("HTTP client build failed: {e}"))
            })?;
        Ok(Self {
            config,
            base_url,
            http,
        })
    }

    pub fn base_url(&self) -> &str {
        self.base_url.as_str()
    }

    fn endpoint_url(&self, path: &str) -> Result<Url, CartridgeClientError> {
        let joined = format!(
            "{}/{}",
            self.base_url.as_str().trim_end_matches('/'),
            path.trim_start_matches('/')
        );
        validate_vending_url(&joined, self.config.allow_loopback_http)
    }

    async fn read_bounded_bytes(
        resp: reqwest::Response,
        max_bytes: usize,
    ) -> Result<(u16, HeaderMap, Vec<u8>), CartridgeClientError> {
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        if let Some(cl) = resp.content_length() {
            if cl as usize > max_bytes {
                return Err(CartridgeClientError::Decode(format!(
                    "response Content-Length {cl} exceeds {max_bytes} byte cap"
                )));
            }
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| CartridgeClientError::Transport(format!("body read failed: {e}")))?;
        if bytes.len() > max_bytes {
            return Err(CartridgeClientError::Decode(format!(
                "response body {} bytes exceeds {max_bytes} byte cap",
                bytes.len()
            )));
        }
        Ok((status, headers, bytes.to_vec()))
    }

    /// Calls `POST /v1/unlock` using a Stripe activation code and node ML-KEM-768 public key.
    pub async fn unlock_with_activation_code(
        &self,
        activation_code: &str,
        cartridge_id: &str,
        identity: &NodeCartridgeIdentity,
    ) -> Result<UnlockWireResponse, CartridgeClientError> {
        let url = self.endpoint_url("/v1/unlock")?;
        let payload = serde_json::json!({
            "activation_code": activation_code.trim(),
            "cartridge_id": cartridge_id.trim(),
            "node_did": identity.node_did,
            "node_kem_public_hex": identity.kem_public_hex(),
        });
        let resp = self
            .http
            .post(url)
            .header(HEADER_AEP_PROTOCOL, WIRE_PROTOCOL_OPEN_V2)
            .json(&payload)
            .send()
            .await
            .map_err(|e| CartridgeClientError::Transport(e.to_string()))?;
        let (status, _headers, body) =
            Self::read_bounded_bytes(resp, self.config.max_json_bytes).await?;
        if status == 401 || status == 403 {
            return Err(CartridgeClientError::EntitlementDenied {
                code: entitlement_error_for_sku(cartridge_id),
                detail: String::from_utf8_lossy(&body).trim().to_string(),
            });
        }
        if status != 200 {
            return Err(CartridgeClientError::HttpStatus {
                status,
                detail: String::from_utf8_lossy(&body).trim().to_string(),
            });
        }
        let parsed: UnlockWireResponse = serde_json::from_slice(&body)
            .map_err(|e| CartridgeClientError::Decode(format!("unlock decode failed: {e}")))?;
        if !parsed.ok {
            return Err(CartridgeClientError::EntitlementDenied {
                code: entitlement_error_for_sku(cartridge_id),
                detail: String::from("unlock response returned ok=false"),
            });
        }
        Ok(parsed)
    }

    /// Calls `GET /v1/seats` sending the activation code strictly via `x-aep-activation-code` header.
    pub async fn list_seats(
        &self,
        activation_code: &str,
    ) -> Result<SeatsWireResponse, CartridgeClientError> {
        let url = self.endpoint_url("/v1/seats")?;
        let header_val = HeaderValue::from_str(activation_code.trim()).map_err(|_| {
            CartridgeClientError::Decode(String::from("invalid activation code header"))
        })?;
        let resp = self
            .http
            .get(url)
            .header(HEADER_ACTIVATION_CODE, header_val)
            .send()
            .await
            .map_err(|e| CartridgeClientError::Transport(e.to_string()))?;
        let (status, _headers, body) =
            Self::read_bounded_bytes(resp, self.config.max_json_bytes).await?;
        if status != 200 {
            return Err(CartridgeClientError::HttpStatus {
                status,
                detail: String::from_utf8_lossy(&body).trim().to_string(),
            });
        }
        serde_json::from_slice(&body)
            .map_err(|e| CartridgeClientError::Decode(format!("seats decode failed: {e}")))
    }

    /// Calls `POST /v1/seats/revoke` to free a Base Node seat slot on the licence.
    pub async fn revoke_seat(
        &self,
        activation_code: &str,
        node_did: &str,
        reason: Option<&str>,
    ) -> Result<RevokeSeatWireResponse, CartridgeClientError> {
        let url = self.endpoint_url("/v1/seats/revoke")?;
        let payload = serde_json::json!({
            "activation_code": activation_code.trim(),
            "node_did": node_did.trim(),
            "reason": reason.unwrap_or("headless_cli_revoke"),
        });
        let resp = self
            .http
            .post(url)
            .header(HEADER_AEP_PROTOCOL, WIRE_PROTOCOL_OPEN_V2)
            .json(&payload)
            .send()
            .await
            .map_err(|e| CartridgeClientError::Transport(e.to_string()))?;
        let (status, _headers, body) =
            Self::read_bounded_bytes(resp, self.config.max_json_bytes).await?;
        if status != 200 {
            return Err(CartridgeClientError::HttpStatus {
                status,
                detail: String::from_utf8_lossy(&body).trim().to_string(),
            });
        }
        serde_json::from_slice(&body)
            .map_err(|e| CartridgeClientError::Decode(format!("revoke_seat decode failed: {e}")))
    }

    /// Downloads an encrypted `.aep-cart` blob via `GET /v1/r2/download?...`, enforcing TLS,
    /// refusing plaintext `\0asm`, checking `NLACART2` magic and verifying `expected_ciphertext_sha256`.
    pub async fn download_encrypted_cartridge(
        &self,
        r2_download_url: &str,
        expected_ciphertext_sha256: &str,
    ) -> Result<Vec<u8>, CartridgeClientError> {
        let url = validate_vending_url(r2_download_url, self.config.allow_loopback_http)?;
        let resp = self
            .http
            .get(url)
            .header(HEADER_AEP_PROTOCOL, WIRE_PROTOCOL_OPEN_V2)
            .send()
            .await
            .map_err(|e| CartridgeClientError::Transport(e.to_string()))?;
        let (status, _headers, bytes) =
            Self::read_bounded_bytes(resp, self.config.max_download_bytes).await?;
        if status != 200 {
            return Err(CartridgeClientError::HttpStatus {
                status,
                detail: String::from_utf8_lossy(&bytes).trim().to_string(),
            });
        }
        if bytes.len() >= 4 && bytes[0..4] == RAW_WASM_MAGIC {
            return Err(CartridgeClientError::EntitlementDenied {
                code: PAM_ENTITLEMENT_REQUIRED_CODE,
                detail: String::from("plaintext \\0asm cartridge download refused (DENY on miss)"),
            });
        }
        if bytes.len() < 12 || &bytes[0..8] != CART_V2_MAGIC {
            return Err(CartridgeClientError::EntitlementDenied {
                code: PAM_ENTITLEMENT_REQUIRED_CODE,
                detail: String::from("downloaded cartridge missing NLACART2 encrypted container"),
            });
        }
        let actual_sha = hex::encode(Sha256::digest(&bytes));
        if !ct_eq_bytes(
            actual_sha.as_bytes(),
            expected_ciphertext_sha256
                .trim()
                .to_ascii_lowercase()
                .as_bytes(),
        ) {
            return Err(CartridgeClientError::EntitlementDenied {
                code: PAM_ENTITLEMENT_REQUIRED_CODE,
                detail: String::from("downloaded encrypted cartridge SHA-256 mismatch"),
            });
        }
        Ok(bytes)
    }

    /// Fetches `GET /v1/revocations` and cryptographically verifies its ML-DSA-65 signature and
    /// monotonic `revocation_epoch` before returning.
    pub async fn fetch_signed_revocations(
        &self,
        trusted_issuer_public_keys_hex: &[String],
        min_revocation_epoch: u64,
    ) -> Result<SignedRevocationSnapshot, CartridgeClientError> {
        let url = self.endpoint_url("/v1/revocations")?;
        let resp = self
            .http
            .get(url)
            .header(HEADER_AEP_PROTOCOL, WIRE_PROTOCOL_OPEN_V2)
            .send()
            .await
            .map_err(|e| CartridgeClientError::Transport(e.to_string()))?;
        let (status, _headers, body) =
            Self::read_bounded_bytes(resp, self.config.max_json_bytes).await?;
        if status != 200 {
            return Err(CartridgeClientError::HttpStatus {
                status,
                detail: String::from_utf8_lossy(&body).trim().to_string(),
            });
        }
        let snapshot: SignedRevocationSnapshot = serde_json::from_slice(&body)
            .map_err(|e| CartridgeClientError::Decode(format!("CRL decode failed: {e}")))?;
        verify_signed_revocation_snapshot(
            &snapshot,
            trusted_issuer_public_keys_hex,
            min_revocation_epoch,
        )
        .map_err(|e| CartridgeClientError::EntitlementDenied {
            code: e.code(),
            detail: e.to_string(),
        })?;
        Ok(snapshot)
    }

    /// Executes an autonomous x402 v2 USDC cartridge unlock or in-place renewal (`POST /v1/x402/unlock`)
    /// strictly gated by the provided Layer 2+/3 [`X402PaymentExecutor`].
    ///
    /// If the spend firewall refuses or the price exceeds per-call/rolling budget caps, this returns
    /// [`CartridgeClientError::SpendFirewallDenied`] strictly BEFORE signing.
    pub async fn unlock_or_renew_x402(
        &self,
        req: &X402BuyerUnlockRequest,
        identity: &NodeCartridgeIdentity,
        executor: Arc<dyn X402PaymentExecutor>,
        now_unix: i64,
    ) -> Result<X402BuyerUnlockOutcome, CartridgeClientError> {
        let url = self.endpoint_url("/v1/x402/unlock")?;
        let mut body_obj = serde_json::json!({
            "cartridge_id": req.cartridge_id.trim(),
            "node_did": identity.node_did,
            "node_kem_public_hex": identity.kem_public_hex(),
        });
        if let Some(map) = body_obj.as_object_mut() {
            if let Some(ref email) = req.customer_email {
                map.insert(String::from("customer_email"), serde_json::json!(email));
            }
            if let Some(ref lid) = req.existing_licence_id {
                if !lid.trim().is_empty() {
                    map.insert(String::from("licence_id"), serde_json::json!(lid.trim()));
                }
            }
        }
        let body_bytes = serde_json::to_vec(&body_obj)
            .map_err(|e| CartridgeClientError::Decode(e.to_string()))?;

        // Step 1: Unpaid request to obtain stateless 402 PAYMENT-REQUIRED challenge.
        let initial_resp = self
            .http
            .post(url.clone())
            .header(CONTENT_TYPE, "application/json")
            .header(HEADER_AEP_PROTOCOL, WIRE_PROTOCOL_OPEN_V2)
            .body(body_bytes.clone())
            .send()
            .await
            .map_err(|e| CartridgeClientError::Transport(e.to_string()))?;
        let (init_status, init_headers, init_body) =
            Self::read_bounded_bytes(initial_resp, self.config.max_json_bytes).await?;

        if init_status != 402 {
            return Err(CartridgeClientError::HttpStatus {
                status: init_status,
                detail: String::from_utf8_lossy(&init_body).trim().to_string(),
            });
        }
        let payment_required_b64 = init_headers
            .get(HEADER_PAYMENT_REQUIRED)
            .or_else(|| init_headers.get("payment-required"))
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .ok_or_else(|| {
                CartridgeClientError::Decode(String::from(
                    "HTTP 402 response missing PAYMENT-REQUIRED header",
                ))
            })?;

        // Step 2: Evaluate 402 challenge strictly through the Layer 2+/3 spend-firewall executor
        // inside a blocking worker thread to safely bridge retry HTTP.
        let handle = tokio::runtime::Handle::current();
        let http_clone = self.http.clone();
        let url_str = if self.config.allow_loopback_http && url.scheme() == "http" {
            format!("{DEFAULT_VENDING_MINT_URL}/v1/x402/unlock")
        } else {
            url.as_str().to_string()
        };
        let retry_url = url.clone();
        let max_json_bytes = self.config.max_json_bytes;
        let req_clone = req.clone();
        let body_for_fsm = body_bytes.clone();

        let settled = tokio::task::spawn_blocking(move || {
            let sender = move |payment_signature_b64: &str| -> Result<X402RetryReply, String> {
                let sig_hdr = HeaderValue::from_str(payment_signature_b64)
                    .map_err(|_| String::from("invalid PAYMENT-SIGNATURE header value"))?;
                let client = http_clone.clone();
                let target = retry_url.clone();
                let payload = body_bytes.clone();
                handle.block_on(async move {
                    let resp = client
                        .post(target)
                        .header(CONTENT_TYPE, "application/json")
                        .header(HEADER_AEP_PROTOCOL, WIRE_PROTOCOL_OPEN_V2)
                        .header(HEADER_PAYMENT_SIGNATURE, sig_hdr)
                        .body(payload)
                        .send()
                        .await
                        .map_err(|e| format!("x402 retry HTTP failed: {e}"))?;
                    let (status, headers, bytes) = Self::read_bounded_bytes(resp, max_json_bytes)
                        .await
                        .map_err(|e| e.to_string())?;
                    let content_type = headers
                        .get(CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    let payment_response_header = headers
                        .get(HEADER_PAYMENT_RESPONSE)
                        .or_else(|| headers.get("payment-response"))
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    let extension_responses_header = headers
                        .get(HEADER_EXTENSION_RESPONSES)
                        .or_else(|| headers.get("extension-responses"))
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    Ok(X402RetryReply {
                        status,
                        content_type,
                        body: bytes,
                        payment_response_header,
                        extension_responses_header,
                    })
                })
            };
            executor.settle_402_challenge(
                &req_clone,
                &url_str,
                &body_for_fsm,
                &payment_required_b64,
                now_unix,
                &sender,
            )
        })
        .await
        .map_err(|e| {
            CartridgeClientError::Transport(format!("x402 firewall worker join failed: {e}"))
        })??;

        if settled.status != 200 {
            return Err(CartridgeClientError::HttpStatus {
                status: settled.status,
                detail: String::from_utf8_lossy(&settled.body).trim().to_string(),
            });
        }
        let response: X402UnlockWireResponse = serde_json::from_slice(&settled.body)
            .map_err(|e| CartridgeClientError::Decode(format!("x402 unlock decode failed: {e}")))?;
        if !response.ok {
            return Err(CartridgeClientError::EntitlementDenied {
                code: entitlement_error_for_sku(&req.cartridge_id),
                detail: String::from("x402 unlock returned ok=false"),
            });
        }
        Ok(X402BuyerUnlockOutcome {
            response,
            settled_micro_usd: settled.settled_micro_usd,
            auth_nonce: settled.auth_nonce,
        })
    }

    /// End-to-end helper that unlocks via Stripe activation code, verifies the ML-DSA-65 Biscuit v2
    /// lease, downloads the encrypted `NLACART2` cartridge blob, verifies SHA-256 and persists
    /// everything atomically via `O_NOFOLLOW` into [`CartridgeVault`].
    pub async fn unlock_download_and_persist_stripe(
        &self,
        vault: &CartridgeVault,
        identity: &NodeCartridgeIdentity,
        activation_code: &str,
        cartridge_id: &str,
        trusted_issuer_public_keys_hex: &[String],
        now_unix: i64,
    ) -> Result<(StoredCartridgeBundle, Vec<u8>), CartridgeClientError> {
        let unlock = self
            .unlock_with_activation_code(activation_code, cartridge_id, identity)
            .await?;
        let mut issuers = trusted_issuer_public_keys_hex.to_vec();
        if issuers.is_empty() && !unlock.mint_public_key_hex.trim().is_empty() {
            issuers.push(unlock.mint_public_key_hex.clone());
        }
        let crl = vault
            .load_revocations()
            .map_err(|e| CartridgeClientError::Vault(e.to_string()))?;
        verify_vending_biscuit_v2_offline(
            &unlock.biscuit_lease,
            &issuers,
            &identity.node_did,
            cartridge_id,
            now_unix,
            crl.as_ref(),
            entitlement_error_for_sku(cartridge_id),
        )
        .map_err(
            |e: CartridgeDockError| CartridgeClientError::EntitlementDenied {
                code: e.code(),
                detail: e.to_string(),
            },
        )?;
        let encrypted_blob = self
            .download_encrypted_cartridge(&unlock.r2_download_url, &unlock.ciphertext_sha256)
            .await?;
        let bundle = unlock.into_stored_bundle("stripe", now_unix);
        vault
            .save_encrypted_blob(&bundle.cartridge_id, &encrypted_blob)
            .map_err(|e| CartridgeClientError::Vault(e.to_string()))?;
        vault
            .save_bundle(&bundle)
            .map_err(|e| CartridgeClientError::Vault(e.to_string()))?;
        Ok((bundle, encrypted_blob))
    }

    /// End-to-end helper that unlocks or renews in place via buyer-side x402 USDC strictly gated by
    /// the supplied [`X402PaymentExecutor`], verifies the ML-DSA-65 Biscuit v2 lease, downloads the
    /// encrypted `NLACART2` cartridge blob, checks SHA-256 and persists atomically via `O_NOFOLLOW`.
    pub async fn unlock_download_and_persist_x402(
        &self,
        vault: &CartridgeVault,
        identity: &NodeCartridgeIdentity,
        req: &X402BuyerUnlockRequest,
        executor: Arc<dyn X402PaymentExecutor>,
        trusted_issuer_public_keys_hex: &[String],
        now_unix: i64,
    ) -> Result<(StoredCartridgeBundle, Vec<u8>, X402BuyerUnlockOutcome), CartridgeClientError>
    {
        let outcome = self
            .unlock_or_renew_x402(req, identity, executor, now_unix)
            .await?;
        let mut issuers = trusted_issuer_public_keys_hex.to_vec();
        if issuers.is_empty()
            && !outcome
                .response
                .unlock
                .mint_public_key_hex
                .trim()
                .is_empty()
        {
            issuers.push(outcome.response.unlock.mint_public_key_hex.clone());
        }
        let crl = vault
            .load_revocations()
            .map_err(|e| CartridgeClientError::Vault(e.to_string()))?;
        verify_vending_biscuit_v2_offline(
            &outcome.response.unlock.biscuit_lease,
            &issuers,
            &identity.node_did,
            &req.cartridge_id,
            now_unix,
            crl.as_ref(),
            entitlement_error_for_sku(&req.cartridge_id),
        )
        .map_err(
            |e: CartridgeDockError| CartridgeClientError::EntitlementDenied {
                code: e.code(),
                detail: e.to_string(),
            },
        )?;
        let encrypted_blob = self
            .download_encrypted_cartridge(
                &outcome.response.unlock.r2_download_url,
                &outcome.response.unlock.ciphertext_sha256,
            )
            .await?;
        let bundle = outcome
            .response
            .unlock
            .clone()
            .into_stored_bundle("x402", now_unix);
        vault
            .save_encrypted_blob(&bundle.cartridge_id, &encrypted_blob)
            .map_err(|e| CartridgeClientError::Vault(e.to_string()))?;
        vault
            .save_bundle(&bundle)
            .map_err(|e| CartridgeClientError::Vault(e.to_string()))?;
        Ok((bundle, encrypted_blob, outcome))
    }
}
