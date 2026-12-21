//! AEP 2.9 Apache-2.0 buyer-side x402 v2 spend firewall (`aep-x402-airlock`).
//!
//! Pure-Rust zero-`unsafe` implementation with zero third-party `@x402/*` packages:
//! - Strict x402 v2 Base64 JSON header codecs (`16 KiB` cap, nesting depth `32`).
//! - Bounded fixed-point percent-decoding URI canonicalizer blocking `%2F`, `%2E`, `%5C`, `%00` and `%25`.
//! - Draft 2020-12 `extensions.bazaar` schema validator backed by `aep-gap::validate_draft202012_bounded`.
//! - Compact `extensions.aep` KYA metadata using AgentMesh local issuance workload identities.
//! - Six collect-all `WALL_X402_BUYER_*` Admit walls paired with `WALL_ECONOMICS_*` in `LiveEntry`.
//! - `BuyerSpendFsm` state machine and `IsolatedPaymentSigner` / `UnixSocketSigner` (`SO_PEERCRED`,
//!   `ZeroizeOnDrop`, strictly isolated outside gVisor CAW guest sandboxes).

pub mod bazaar;
pub mod buyer_firewall;
pub mod codec;
pub mod extensions_aep;
#[cfg(feature = "seller-ucb")]
pub mod seller_ucb;
pub mod signer;
pub mod uri;

use thiserror::Error;

/// Unified error type for `aep-x402-airlock` (`DENY on miss`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AirlockError {
    #[error("x402 header exceeds byte cap: {len} > {max}")]
    HeaderTooLarge { len: usize, max: usize },
    #[error("x402 header base64 decode failed: {0}")]
    InvalidBase64(String),
    #[error("x402 JSON nesting depth exceeded cap {max}")]
    JsonDepthExceeded { max: usize },
    #[error("x402 JSON payload invalid: {0}")]
    InvalidJson(String),
    #[error("unsupported x402 version {0} (v2 required)")]
    UnsupportedVersion(u8),
    #[error("allowance-only authorization refused (DENY on miss): {0}")]
    ApprovalOnlyRefused(String),
    #[error("request URI canonicalization refused: {0}")]
    InvalidUri(String),
    #[error("Bazaar extension validation refused: {0}")]
    InvalidBazaar(String),
    #[error("content scanner refused x402 payload: {0}")]
    ScannerDenied(String),
    #[error("allowlist or SSRF check refused: {0}")]
    AllowlistDenied(String),
    #[error("invalid buyer spend FSM transition from {from} to {to}")]
    InvalidFsmTransition { from: String, to: String },
    #[error("nonce lock store refused: {0}")]
    NonceLockDenied(String),
    #[error("isolated host signer refused: {0}")]
    SignerDenied(String),
}

pub use bazaar::{BazaarValidator, MAX_BAZAAR_BYTES, MAX_SCHEMA_DEPTH};
pub use buyer_firewall::{
    compile_x402_buyer_walls, BuyerFirewallConfig, BuyerFsmState, BuyerSpendFsm, FirewallVerdict,
    InMemoryNonceLockStore, NonceLockAcquisition, NonceLockRecord, NonceLockState, NonceLockStore,
    PaymentProposal, X402BuyerAdmitInput, WALL_X402_BUYER_ALLOWLIST, WALL_X402_BUYER_APPROVAL_ONLY,
    WALL_X402_BUYER_HEADER_AND_URI, WALL_X402_BUYER_PER_CALL_CAP, WALL_X402_BUYER_ROLLING_24H,
    WALL_X402_BUYER_SIGNER_ISOLATION,
};
pub use codec::{
    check_json_depth, decode_extension_responses_header, decode_payment_required_header,
    decode_payment_response_header, decode_payment_signature_header,
    detect_approval_only_authorization, encode_payment_required_header,
    encode_payment_response_header, encode_payment_signature_header, Aep402QuoteExtension,
    BazaarExtension, ExtensionResponsesEnvelope, PaymentRequiredEnvelope, PaymentResponseEnvelope,
    PaymentSignatureEnvelope, X402V2Accept, X402V2Resource, HEADER_EXTENSION_RESPONSES,
    HEADER_PAYMENT_REQUIRED, HEADER_PAYMENT_RESPONSE, HEADER_PAYMENT_SIGNATURE, MAX_HEADER_BYTES,
    MAX_JSON_DEPTH, X402_VERSION_V2,
};
pub use extensions_aep::{
    AepKyaRequest, AepWitnessResponse, AGENTMESH_IDENTITY_MODE_LOCAL_ISSUANCE,
};
pub use signer::{
    IsolatedPaymentSigner, PaymentSignRequest, SecretSignBuffer, SignedPaymentPayload,
    UnixSocketSigner, UnixSocketSignerConfig,
};
pub use uri::{
    canonical_request_digest_sha256, canonicalize_request_path, validate_raw_uri_pre_router,
    MAX_PERCENT_DECODE_PASSES,
};
