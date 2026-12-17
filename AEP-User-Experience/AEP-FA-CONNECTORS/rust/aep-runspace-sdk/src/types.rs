//! Strict typed request, response and error definitions for `aep-runspace-sdk`.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Canonical deterministic error code returned on missing or invalid AEP 2.9 entitlement.
pub const ENTITLEMENT_REQUIRED_CODE: &str = "aep.runspace.entitlement_required";
/// Commercial `.aep-cart` v2 SKU identifier for paid AEP 2.9 Runspaces add-on.
pub const RUNSPACES_CARTRIDGE_SKU: &str = "aep-runspaces-addon-v1.aep-cart";
/// Mandatory forensic attribution table length in bytes (4 KiB).
pub const REQUIRED_FORENSIC_TABLE_BYTES: usize = 4096;

/// Target Runspace execution edition behind the unified SDK.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RunspaceEdition {
    Aep30AxNative,
    Aep29DockedCartridge,
}

/// Deterministic typed errors surfaced across all SDK transports.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RunspaceSdkError {
    #[error("{code}: {detail}")]
    EntitlementRequired { code: &'static str, detail: String },
    #[error("verb '{verb_id}' is not projected in session '{session_id}'")]
    VerbNotProjected { session_id: String, verb_id: String },
    #[error("runspace session not found: {session_id}")]
    SessionNotFound { session_id: String },
    #[error("invalid SDK request: {0}")]
    InvalidRequest(String),
    #[error("merkle receipt verification failed: {0}")]
    ReceiptVerificationFailed(String),
    #[error("transport HTTP {status}: {detail}")]
    TransportError { status: u16, detail: String },
    #[error("policy denied ({code}): {detail}")]
    PolicyDenied { code: String, detail: String },
}

impl RunspaceSdkError {
    pub fn entitlement_required(detail: impl Into<String>) -> Self {
        Self::EntitlementRequired {
            code: ENTITLEMENT_REQUIRED_CODE,
            detail: detail.into(),
        }
    }

    pub fn code(&self) -> &str {
        match self {
            Self::EntitlementRequired { code, .. } => code,
            Self::VerbNotProjected { .. } => "aep.runspace.verb_not_projected",
            Self::SessionNotFound { .. } => "aep.runspace.session_not_found",
            Self::InvalidRequest(_) => "aep.runspace.invalid_request",
            Self::ReceiptVerificationFailed(_) => "aep.runspace.receipt_invalid",
            Self::TransportError { .. } => "aep.runspace.transport_error",
            Self::PolicyDenied { code, .. } => code.as_str(),
        }
    }
}

/// Request payload for `openRunspace`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenRunspaceRequest {
    pub session_id: String,
    pub actor_id: String,
    pub initial_state: String,
    pub manifest_gaplune: String,
    #[serde(default)]
    pub allowed_verbs_override: Option<Vec<String>>,
    #[serde(default)]
    pub tenant_cap_usd_cents: Option<u64>,
}

impl OpenRunspaceRequest {
    pub fn validate(&self) -> Result<(), RunspaceSdkError> {
        if self.session_id.trim().is_empty() {
            return Err(RunspaceSdkError::InvalidRequest(
                "session_id must not be empty".into(),
            ));
        }
        if self.actor_id.trim().is_empty() {
            return Err(RunspaceSdkError::InvalidRequest(
                "actor_id must not be empty".into(),
            ));
        }
        if self.initial_state.trim().is_empty() {
            return Err(RunspaceSdkError::InvalidRequest(
                "initial_state must not be empty".into(),
            ));
        }
        if self.manifest_gaplune.trim().is_empty() {
            return Err(RunspaceSdkError::InvalidRequest(
                "manifest_gaplune must not be empty".into(),
            ));
        }
        Ok(())
    }
}

/// Response returned after opening a Runspace session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenRunspaceResponse {
    pub session_id: String,
    pub edition: RunspaceEdition,
    pub current_state: String,
    pub projected_verbs: Vec<String>,
}

/// Public descriptor for one currently projected UCB verb.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectedVerbDescriptor {
    pub verb_id: String,
    pub ucb_target: String,
    pub mutating: bool,
    pub require_dry_run: bool,
    pub rollback_verb: Option<String>,
}

/// Response returned by `projectCapabilities`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectCapabilitiesResponse {
    pub session_id: String,
    pub current_state: String,
    pub projected_verbs: Vec<ProjectedVerbDescriptor>,
}

/// Request payload for `dryRun` or `invokeVerb`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvokeVerbRequest {
    pub verb_id: String,
    pub args: Value,
    pub idempotency_key: String,
    #[serde(default)]
    pub next_state: Option<String>,
    #[serde(default)]
    pub estimated_cost_usd_cents: u64,
    #[serde(default)]
    pub dry_run_only: bool,
}

impl InvokeVerbRequest {
    pub fn validate(&self) -> Result<(), RunspaceSdkError> {
        if self.verb_id.trim().is_empty() {
            return Err(RunspaceSdkError::InvalidRequest(
                "verb_id must not be empty".into(),
            ));
        }
        if self.idempotency_key.trim().is_empty() {
            return Err(RunspaceSdkError::InvalidRequest(
                "idempotency_key must not be empty".into(),
            ));
        }
        Ok(())
    }
}

/// Side-effect-free preview summary returned by `dryRun`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DryRunPreview {
    pub verb_id: String,
    pub allowed: bool,
    pub estimated_cost_usd_cents: u64,
    pub summary: String,
}

/// Response returned by `dryRun`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DryRunResponse {
    pub session_id: String,
    pub preview: DryRunPreview,
}

/// Batch proposal request for `proposeBatch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposeBatchRequest {
    pub steps: Vec<InvokeVerbRequest>,
}

impl ProposeBatchRequest {
    pub fn validate(&self) -> Result<(), RunspaceSdkError> {
        if self.steps.is_empty() {
            return Err(RunspaceSdkError::InvalidRequest(
                "propose_batch requires at least one step".into(),
            ));
        }
        for step in &self.steps {
            step.validate()?;
        }
        Ok(())
    }
}

/// Response returned by `invokeVerb`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvokeVerbResponse {
    pub session_id: String,
    pub step_seq: u64,
    pub verb_id: String,
    pub admitted: bool,
    pub idempotency_key: String,
    pub output: Value,
    pub current_state: String,
    pub projected_verbs: Vec<String>,
    pub receipt: StepReceiptEntry,
    pub merkle_root: String,
}

/// Response returned by `proposeBatch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposeBatchResponse {
    pub session_id: String,
    pub results: Vec<InvokeVerbResponse>,
    pub merkle_root: String,
}

/// Content-addressed receipt entry chained in RFC 6962 order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepReceiptEntry {
    pub step_seq: u64,
    pub leaf_id: String,
    pub prev_leaf_id: String,
    pub actor_id: String,
    pub verb_id: String,
    pub admitted: bool,
    pub cost_micro_usd: u64,
    pub payload_sha256: String,
}

/// Verifiable Merkle receipt bundle returned at teardown or audit inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MerkleReceiptBundle {
    pub session_id: String,
    pub merkle_root: String,
    pub sealed: bool,
    pub entries: Vec<StepReceiptEntry>,
}

/// Sealed teardown response returned by `teardown`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeardownResponse {
    pub session_id: String,
    pub total_steps: usize,
    pub admitted_steps: usize,
    pub denied_steps: usize,
    pub total_cost_micro_usd: u64,
    pub receipts: MerkleReceiptBundle,
}

/// Offline Biscuit lease metadata enforced by `CartridgeDockTransport` on AEP 2.9.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockedLeaseInfo {
    pub sku_id: String,
    pub licence_id: String,
    pub node_did: String,
    pub seat_slot: u32,
    pub max_active_nodes: u32,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub revoked: bool,
    pub biscuit_seal_sha256: String,
    #[serde(default)]
    pub biscuit_signature_hex: String,
    pub forensic_table_bytes: usize,
}
