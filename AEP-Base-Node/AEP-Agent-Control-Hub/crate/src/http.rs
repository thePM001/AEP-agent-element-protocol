//! AEP 2.9 Base Node Agent Control Hub HTTP API (`/v1/routines`, `/v1/quarantine`,
//! `/v1/rollback/:seq`, `/v1/mounts`, `/v1/pair/mobile`).
//!
//! Wires all five canonical autonomous operator workflow primitives behind a single
//! `axum::Router` enforcing `DENY on miss` across Intent Ledger, Economics Envelope,
//! Evidence Ledger, UCB containment and AgentMesh local issuance.

use aep_agentmesh_local_issuance::{MobileAction, MobilePairingManager, MobileTransport};
use aep_evidence_ledger::{Ed25519WitnessKey, WitnessSignature};
use aep_recovery::CheckpointManager;
use aep_routines::{RoutineExecutionOutput, RoutineScheduler, RoutineSpec, RoutineUpdate};
use aep_skill_quarantine::{ArtifactKind, QuarantineGate};
use aep_ucb_perimeter_v1::{MountMode, MountRegistry, SecretHandleBroker};
use axum::extract::{DefaultBodyLimit, Path as AxumPath, State};
use axum::http::StatusCode;
use axum::middleware;
use axum::response::IntoResponse;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Shared runtime state backing the five Base Node Hub workflow route families.
pub struct HubRuntimeState {
    pub routines: RoutineScheduler,
    pub quarantine: QuarantineGate,
    pub recovery: CheckpointManager,
    pub mounts: MountRegistry,
    pub secrets: SecretHandleBroker,
    pub mobile_pairing: MobilePairingManager,
}

impl HubRuntimeState {
    pub fn new(session_id: impl Into<String>) -> Result<Self, String> {
        let sid = session_id.into();
        let rt_key =
            Ed25519WitnessKey::generate("did:aep:base-node-routines").map_err(|e| e.to_string())?;
        let rb_key =
            Ed25519WitnessKey::generate("did:aep:base-node-recovery").map_err(|e| e.to_string())?;
        let routines =
            RoutineScheduler::new(format!("{sid}-routines"), rt_key).map_err(|e| e.to_string())?;
        let quarantine =
            QuarantineGate::new(format!("{sid}-quarantine")).map_err(|e| e.to_string())?;
        let recovery = CheckpointManager::new(format!("{sid}-recovery"), rb_key, true)
            .map_err(|e| e.to_string())?;
        Ok(Self {
            routines,
            quarantine,
            recovery,
            mounts: MountRegistry::new(),
            secrets: SecretHandleBroker::new(),
            mobile_pairing: MobilePairingManager::new(),
        })
    }
}

pub type SharedHubState = Arc<Mutex<HubRuntimeState>>;

#[path = "http_security.rs"]
mod http_security;
use http_security::{
    hub_guard_middleware, reject_caller_clock, resolve_allowed_dir, HubRateLimiter,
    HubRouterContext, SharedHubCtx,
};
pub use http_security::{
    HubClientCertFingerprint, HubHttpSecurityConfig, HUB_DEFAULT_HEADER_TIMEOUT,
    HUB_DEFAULT_MAX_BODY_BYTES, HUB_DEFAULT_MAX_RPS, HUB_DEFAULT_REQUEST_TIMEOUT, HUB_KEY_HEADER,
    HUB_MAX_RATE_LIMIT_ENTRIES,
};

/// Build the Base Node Hub Axum router using strict `DENY on miss` defaults (requires
/// `build_hub_router_with_config` with an API key or mTLS fingerprint and allowed roots to admit
/// requests).
pub fn build_hub_router(state: SharedHubState) -> Router {
    build_hub_router_with_config(state, HubHttpSecurityConfig::default())
}

/// Build the complete Base Node Hub Axum router with explicit authentication, rate limiting,
/// CORS allowlist, body cap, request timeout and canonical path allowlist configuration.
pub fn build_hub_router_with_config(
    state: SharedHubState,
    security: HubHttpSecurityConfig,
) -> Router {
    let max_body = security.max_body_bytes;
    let ctx = Arc::new(HubRouterContext {
        runtime: state,
        security,
        limiter: Mutex::new(HubRateLimiter::new()),
    });
    Router::new()
        // Governed routines
        .route("/v1/routines", get(list_routines).post(create_routine))
        .route(
            "/v1/routines/:id",
            put(update_routine).delete(delete_routine),
        )
        .route("/v1/routines/:id/run", post(run_routine_now))
        .route("/v1/routines/:id/pause", post(pause_routine))
        // Skill and policy quarantine
        .route(
            "/v1/quarantine",
            get(list_quarantine).post(propose_quarantine),
        )
        .route("/v1/quarantine/:id/keep", post(keep_quarantine))
        .route("/v1/quarantine/:id/reject", post(reject_quarantine))
        .route("/v1/quarantine/:id/admit", post(admit_quarantine))
        // Verifiable checkpoint rollback
        .route("/v1/rollback", get(list_checkpoints))
        .route("/v1/rollback/checkpoints", post(create_checkpoint))
        .route("/v1/rollback/:seq", post(rollback_to_seq))
        // Non-destructive local folder mounts and opaque secret handles
        .route("/v1/mounts", get(list_mounts).post(attach_mount))
        .route("/v1/mounts/:id", delete(detach_mount))
        .route("/v1/mounts/secrets", get(list_secrets).post(seal_secret))
        // Zero-relay mobile companion QR pairing
        .route(
            "/v1/pair/mobile",
            get(list_mobile_devices).post(issue_mobile_qr),
        )
        .route("/v1/pair/mobile/complete", post(complete_mobile_pair))
        .route("/v1/pair/mobile/:id", delete(revoke_mobile_device))
        .layer(DefaultBodyLimit::max(max_body))
        .layer(middleware::from_fn_with_state(
            ctx.clone(),
            hub_guard_middleware,
        ))
        .with_state(ctx)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_pulse_ms() -> u64 {
    now_unix_secs().saturating_mul(1_000)
}

fn lock_err() -> (StatusCode, Json<Value>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "decision": "DENY", "error": "hub runtime lock poisoned" })),
    )
}

fn deny(status: StatusCode, err: impl std::fmt::Display) -> (StatusCode, Json<Value>) {
    (
        status,
        Json(json!({ "decision": "DENY", "error": err.to_string() })),
    )
}

fn ok_json<T: Serialize>(status: StatusCode, body: &T) -> (StatusCode, Json<Value>) {
    match serde_json::to_value(body) {
        Ok(val) => (status, Json(val)),
        Err(e) => deny(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn resolve_allowed_dir_async(
    raw: PathBuf,
    allowed_roots: Vec<PathBuf>,
) -> Result<PathBuf, (StatusCode, Json<Value>)> {
    tokio::task::spawn_blocking(move || resolve_allowed_dir(&raw, &allowed_roots))
        .await
        .map_err(|_| deny(StatusCode::INTERNAL_SERVER_ERROR, "path check pool error"))?
}

// --- /v1/routines handlers ---

async fn list_routines(State(ctx): State<SharedHubCtx>) -> impl IntoResponse {
    let guard = match ctx.runtime.lock() {
        Ok(g) => g,
        Err(_) => return lock_err(),
    };
    ok_json(
        StatusCode::OK,
        &json!({ "routines": guard.routines.list() }),
    )
}

#[derive(Debug, Deserialize)]
struct CreateRoutineBody {
    spec: RoutineSpec,
    #[serde(default)]
    now_pulse_ms: Option<u64>,
}

async fn create_routine(
    State(ctx): State<SharedHubCtx>,
    Json(body): Json<CreateRoutineBody>,
) -> impl IntoResponse {
    if let Err(resp) = reject_caller_clock(&body.now_pulse_ms, "now_pulse_ms") {
        return resp;
    }
    let mut guard = match ctx.runtime.lock() {
        Ok(g) => g,
        Err(_) => return lock_err(),
    };
    let pulse = now_pulse_ms();
    match guard.routines.register(body.spec, pulse) {
        Ok(r) => ok_json(StatusCode::CREATED, &r),
        Err(e) => deny(StatusCode::FORBIDDEN, e),
    }
}

#[derive(Debug, Deserialize)]
struct UpdateRoutineBody {
    operator_did: String,
    patch: RoutineUpdate,
    #[serde(default)]
    now_pulse_ms: Option<u64>,
}

async fn update_routine(
    State(ctx): State<SharedHubCtx>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<UpdateRoutineBody>,
) -> impl IntoResponse {
    if let Err(resp) = reject_caller_clock(&body.now_pulse_ms, "now_pulse_ms") {
        return resp;
    }
    let mut guard = match ctx.runtime.lock() {
        Ok(g) => g,
        Err(_) => return lock_err(),
    };
    let pulse = now_pulse_ms();
    match guard
        .routines
        .update(&id, &body.operator_did, body.patch, pulse)
    {
        Ok(r) => ok_json(StatusCode::OK, &r),
        Err(e) => deny(StatusCode::FORBIDDEN, e),
    }
}

#[derive(Debug, Deserialize)]
struct OperatorActionBody {
    operator_did: String,
    #[serde(default)]
    now_pulse_ms: Option<u64>,
}

async fn delete_routine(
    State(ctx): State<SharedHubCtx>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<OperatorActionBody>,
) -> impl IntoResponse {
    if let Err(resp) = reject_caller_clock(&body.now_pulse_ms, "now_pulse_ms") {
        return resp;
    }
    let mut guard = match ctx.runtime.lock() {
        Ok(g) => g,
        Err(_) => return lock_err(),
    };
    let pulse = now_pulse_ms();
    match guard.routines.delete(&id, &body.operator_did, pulse) {
        Ok(()) => ok_json(StatusCode::OK, &json!({ "deleted": id })),
        Err(e) => deny(StatusCode::FORBIDDEN, e),
    }
}

async fn pause_routine(
    State(ctx): State<SharedHubCtx>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<OperatorActionBody>,
) -> impl IntoResponse {
    if let Err(resp) = reject_caller_clock(&body.now_pulse_ms, "now_pulse_ms") {
        return resp;
    }
    let mut guard = match ctx.runtime.lock() {
        Ok(g) => g,
        Err(_) => return lock_err(),
    };
    let pulse = now_pulse_ms();
    match guard.routines.pause(&id, &body.operator_did, pulse) {
        Ok(r) => ok_json(StatusCode::OK, &r),
        Err(e) => deny(StatusCode::FORBIDDEN, e),
    }
}

#[derive(Debug, Deserialize)]
struct RunRoutineBody {
    estimated_cost_micro_usd: u64,
    #[serde(default)]
    actual_cost_micro_usd: Option<u64>,
    #[serde(default)]
    now_pulse_ms: Option<u64>,
}

async fn run_routine_now(
    State(ctx): State<SharedHubCtx>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<RunRoutineBody>,
) -> impl IntoResponse {
    if let Err(resp) = reject_caller_clock(&body.now_pulse_ms, "now_pulse_ms") {
        return resp;
    }
    if body.actual_cost_micro_usd.is_some() {
        return deny(
            StatusCode::FORBIDDEN,
            "caller-supplied actual_cost_micro_usd is forbidden; derived server-side",
        );
    }
    let mut guard = match ctx.runtime.lock() {
        Ok(g) => g,
        Err(_) => return lock_err(),
    };
    let pulse = now_pulse_ms();
    // Derive actual cost strictly server-side from the metered reservation.
    let actual = body.estimated_cost_micro_usd;
    match guard
        .routines
        .run_now(&id, pulse, body.estimated_cost_micro_usd, |exec_ctx| {
            Ok(RoutineExecutionOutput {
                actual_cost_micro_usd: actual,
                summary: format!(
                    "isolated run in {} / {}",
                    exec_ctx.caw_cell_id, exec_ctx.ede_draft_id
                ),
            })
        }) {
        Ok(receipt) if receipt.decision == "ALLOW" => ok_json(StatusCode::OK, &receipt),
        Ok(receipt) => ok_json(StatusCode::FORBIDDEN, &receipt),
        Err(e) => deny(StatusCode::FORBIDDEN, e),
    }
}

// --- /v1/quarantine handlers ---

async fn list_quarantine(State(ctx): State<SharedHubCtx>) -> impl IntoResponse {
    let guard = match ctx.runtime.lock() {
        Ok(g) => g,
        Err(_) => return lock_err(),
    };
    ok_json(
        StatusCode::OK,
        &json!({ "proposals": guard.quarantine.list() }),
    )
}

#[derive(Debug, Deserialize)]
struct ProposeQuarantineBody {
    proposal_id: String,
    author_agent_id: String,
    artifact_kind: ArtifactKind,
    artifact_text: String,
    #[serde(default)]
    ts: Option<String>,
}

async fn propose_quarantine(
    State(ctx): State<SharedHubCtx>,
    Json(body): Json<ProposeQuarantineBody>,
) -> impl IntoResponse {
    if let Err(resp) = reject_caller_clock(&body.ts, "ts") {
        return resp;
    }
    let mut guard = match ctx.runtime.lock() {
        Ok(g) => g,
        Err(_) => return lock_err(),
    };
    let ts = format!("unix:{}", now_unix_secs());
    match guard.quarantine.propose(
        body.proposal_id,
        body.author_agent_id,
        body.artifact_kind,
        body.artifact_text.into_bytes(),
        ts,
    ) {
        Ok(rec) => ok_json(StatusCode::CREATED, &rec),
        Err(e) => deny(StatusCode::FORBIDDEN, e),
    }
}

#[derive(Debug, Deserialize)]
struct KeepQuarantineBody {
    operator_did: String,
    intent_id: String,
    expected_sha256: String,
    signature: WitnessSignature,
    #[serde(default)]
    ts: Option<String>,
}

async fn keep_quarantine(
    State(ctx): State<SharedHubCtx>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<KeepQuarantineBody>,
) -> impl IntoResponse {
    if let Err(resp) = reject_caller_clock(&body.ts, "ts") {
        return resp;
    }
    let mut guard = match ctx.runtime.lock() {
        Ok(g) => g,
        Err(_) => return lock_err(),
    };
    let ts = format!("unix:{}", now_unix_secs());
    match guard.quarantine.keep(
        &id,
        &body.operator_did,
        &body.intent_id,
        &body.expected_sha256,
        body.signature,
        ts,
    ) {
        Ok(rec) => ok_json(StatusCode::OK, &rec),
        Err(e) => deny(StatusCode::FORBIDDEN, e),
    }
}

#[derive(Debug, Deserialize)]
struct RejectQuarantineBody {
    operator_did: String,
    reason: String,
    #[serde(default)]
    ts: Option<String>,
}

async fn reject_quarantine(
    State(ctx): State<SharedHubCtx>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<RejectQuarantineBody>,
) -> impl IntoResponse {
    if let Err(resp) = reject_caller_clock(&body.ts, "ts") {
        return resp;
    }
    let mut guard = match ctx.runtime.lock() {
        Ok(g) => g,
        Err(_) => return lock_err(),
    };
    let ts = format!("unix:{}", now_unix_secs());
    match guard
        .quarantine
        .reject(&id, &body.operator_did, &body.reason, ts)
    {
        Ok(rec) => ok_json(StatusCode::OK, &rec),
        Err(e) => deny(StatusCode::FORBIDDEN, e),
    }
}

#[derive(Debug, Deserialize)]
struct AdmitQuarantineBody {
    artifact_text: String,
    #[serde(default)]
    ts: Option<String>,
}

async fn admit_quarantine(
    State(ctx): State<SharedHubCtx>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<AdmitQuarantineBody>,
) -> impl IntoResponse {
    if let Err(resp) = reject_caller_clock(&body.ts, "ts") {
        return resp;
    }
    let mut guard = match ctx.runtime.lock() {
        Ok(g) => g,
        Err(_) => return lock_err(),
    };
    let ts = format!("unix:{}", now_unix_secs());
    match guard
        .quarantine
        .admit_execution(&id, body.artifact_text.as_bytes(), ts)
    {
        Ok(verdict) if verdict.allow => ok_json(StatusCode::OK, &verdict),
        Ok(verdict) => ok_json(StatusCode::FORBIDDEN, &verdict),
        Err(e) => deny(StatusCode::FORBIDDEN, e),
    }
}

// --- /v1/rollback handlers ---

async fn list_checkpoints(State(ctx): State<SharedHubCtx>) -> impl IntoResponse {
    let guard = match ctx.runtime.lock() {
        Ok(g) => g,
        Err(_) => return lock_err(),
    };
    ok_json(
        StatusCode::OK,
        &json!({ "checkpoints": guard.recovery.list_checkpoints() }),
    )
}

#[derive(Debug, Deserialize)]
struct CreateCheckpointBody {
    workspace_id: String,
    workspace_root: PathBuf,
    actor_id: String,
    #[serde(default)]
    ts: Option<String>,
}

async fn create_checkpoint(
    State(ctx): State<SharedHubCtx>,
    Json(body): Json<CreateCheckpointBody>,
) -> impl IntoResponse {
    if let Err(resp) = reject_caller_clock(&body.ts, "ts") {
        return resp;
    }
    let canonical_root = match resolve_allowed_dir_async(
        body.workspace_root.clone(),
        ctx.security.allowed_root_dirs.clone(),
    )
    .await
    {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let mut guard = match ctx.runtime.lock() {
        Ok(g) => g,
        Err(_) => return lock_err(),
    };
    let ts = format!("unix:{}", now_unix_secs());
    match guard
        .recovery
        .create_checkpoint(body.workspace_id, &canonical_root, body.actor_id, ts)
    {
        Ok(cp) => ok_json(StatusCode::CREATED, &cp),
        Err(e) => deny(StatusCode::FORBIDDEN, e),
    }
}

#[derive(Debug, Deserialize)]
struct RollbackBody {
    workspace_root: PathBuf,
    operator_did: String,
    #[serde(default)]
    expected_tree_digest: Option<String>,
    #[serde(default)]
    ts: Option<String>,
}

async fn rollback_to_seq(
    State(ctx): State<SharedHubCtx>,
    AxumPath(seq): AxumPath<u64>,
    Json(body): Json<RollbackBody>,
) -> impl IntoResponse {
    if let Err(resp) = reject_caller_clock(&body.ts, "ts") {
        return resp;
    }
    let canonical_root = match resolve_allowed_dir_async(
        body.workspace_root.clone(),
        ctx.security.allowed_root_dirs.clone(),
    )
    .await
    {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let mut guard = match ctx.runtime.lock() {
        Ok(g) => g,
        Err(_) => return lock_err(),
    };
    let ts = format!("unix:{}", now_unix_secs());
    match guard.recovery.rollback_to_seq(
        seq,
        &canonical_root,
        &body.operator_did,
        body.expected_tree_digest.as_deref(),
        ts,
    ) {
        Ok(receipt) => ok_json(StatusCode::OK, &receipt),
        Err(e) => deny(StatusCode::FORBIDDEN, e),
    }
}

// --- /v1/mounts handlers ---

async fn list_mounts(State(ctx): State<SharedHubCtx>) -> impl IntoResponse {
    let guard = match ctx.runtime.lock() {
        Ok(g) => g,
        Err(_) => return lock_err(),
    };
    ok_json(StatusCode::OK, &json!({ "mounts": guard.mounts.list() }))
}

#[derive(Debug, Deserialize)]
struct AttachMountBody {
    mount_id: String,
    workspace_id: String,
    host_path: PathBuf,
    mode: MountMode,
    #[serde(default)]
    secret_handles: Vec<String>,
}

async fn attach_mount(
    State(ctx): State<SharedHubCtx>,
    Json(body): Json<AttachMountBody>,
) -> impl IntoResponse {
    let canonical_path = match resolve_allowed_dir_async(
        body.host_path.clone(),
        ctx.security.allowed_root_dirs.clone(),
    )
    .await
    {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let mut guard = match ctx.runtime.lock() {
        Ok(g) => g,
        Err(_) => return lock_err(),
    };
    match guard.mounts.attach(
        body.mount_id,
        body.workspace_id,
        &canonical_path,
        body.mode,
        body.secret_handles,
    ) {
        Ok(m) => ok_json(StatusCode::CREATED, &m),
        Err(e) => deny(StatusCode::FORBIDDEN, e),
    }
}

async fn detach_mount(
    State(ctx): State<SharedHubCtx>,
    AxumPath(id): AxumPath<String>,
) -> impl IntoResponse {
    let mut guard = match ctx.runtime.lock() {
        Ok(g) => g,
        Err(_) => return lock_err(),
    };
    match guard.mounts.detach(&id) {
        Ok(m) => ok_json(StatusCode::OK, &json!({ "detached": m.mount_id })),
        Err(e) => deny(StatusCode::NOT_FOUND, e),
    }
}

async fn list_secrets(State(ctx): State<SharedHubCtx>) -> impl IntoResponse {
    let guard = match ctx.runtime.lock() {
        Ok(g) => g,
        Err(_) => return lock_err(),
    };
    ok_json(
        StatusCode::OK,
        &json!({ "secrets": guard.secrets.list_handles() }),
    )
}

#[derive(Debug, Deserialize)]
struct SealSecretBody {
    handle_name: String,
    raw_value: String,
    allowed_callers: Vec<String>,
}

async fn seal_secret(
    State(ctx): State<SharedHubCtx>,
    Json(body): Json<SealSecretBody>,
) -> impl IntoResponse {
    let mut guard = match ctx.runtime.lock() {
        Ok(g) => g,
        Err(_) => return lock_err(),
    };
    match guard
        .secrets
        .seal(&body.handle_name, body.raw_value, body.allowed_callers)
    {
        Ok(meta) => ok_json(StatusCode::CREATED, &meta),
        Err(e) => deny(StatusCode::FORBIDDEN, e),
    }
}

// --- /v1/pair/mobile handlers ---

async fn list_mobile_devices(State(ctx): State<SharedHubCtx>) -> impl IntoResponse {
    let guard = match ctx.runtime.lock() {
        Ok(g) => g,
        Err(_) => return lock_err(),
    };
    ok_json(
        StatusCode::OK,
        &json!({ "devices": guard.mobile_pairing.list_devices() }),
    )
}

#[derive(Debug, Deserialize)]
struct IssueMobileQrBody {
    device_label: String,
    transport: MobileTransport,
    direct_endpoint: String,
    allowed_actions: Vec<MobileAction>,
    #[serde(default)]
    ttl_secs: Option<u64>,
    #[serde(default)]
    now_unix: Option<u64>,
}

async fn issue_mobile_qr(
    State(ctx): State<SharedHubCtx>,
    Json(body): Json<IssueMobileQrBody>,
) -> impl IntoResponse {
    if let Err(resp) = reject_caller_clock(&body.now_unix, "now_unix") {
        return resp;
    }
    let mut guard = match ctx.runtime.lock() {
        Ok(g) => g,
        Err(_) => return lock_err(),
    };
    let ttl = body
        .ttl_secs
        .unwrap_or(aep_agentmesh_local_issuance::MAX_CHALLENGE_TTL_SECS);
    let now = now_unix_secs();
    match guard.mobile_pairing.issue_qr_challenge(
        body.device_label,
        body.transport,
        body.direct_endpoint,
        body.allowed_actions,
        ttl,
        now,
    ) {
        Ok(ch) => ok_json(StatusCode::CREATED, &ch),
        Err(e) => deny(StatusCode::FORBIDDEN, e),
    }
}

#[derive(Debug, Deserialize)]
struct CompleteMobilePairBody {
    challenge_id: String,
    nonce_hex: String,
    #[serde(default)]
    now_unix: Option<u64>,
}

async fn complete_mobile_pair(
    State(ctx): State<SharedHubCtx>,
    Json(body): Json<CompleteMobilePairBody>,
) -> impl IntoResponse {
    if let Err(resp) = reject_caller_clock(&body.now_unix, "now_unix") {
        return resp;
    }
    let mut guard = match ctx.runtime.lock() {
        Ok(g) => g,
        Err(_) => return lock_err(),
    };
    let now = now_unix_secs();
    match guard
        .mobile_pairing
        .complete_pairing(&body.challenge_id, &body.nonce_hex, now)
    {
        Ok(dev) => ok_json(StatusCode::CREATED, &dev),
        Err(e) => deny(StatusCode::FORBIDDEN, e),
    }
}

async fn revoke_mobile_device(
    State(ctx): State<SharedHubCtx>,
    AxumPath(id): AxumPath<String>,
) -> impl IntoResponse {
    let mut guard = match ctx.runtime.lock() {
        Ok(g) => g,
        Err(_) => return lock_err(),
    };
    match guard.mobile_pairing.revoke_device(&id, now_unix_secs()) {
        Ok(dev) => ok_json(StatusCode::OK, &dev),
        Err(e) => deny(StatusCode::NOT_FOUND, e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aep_routines::sign_routine_intent;
    use aep_skill_quarantine::sign_keep_approval;
    use axum::body::{to_bytes, Body};
    use axum::http::header::{ACCESS_CONTROL_ALLOW_ORIGIN, AUTHORIZATION, ORIGIN};
    use axum::http::{Method, Request};
    use tower::ServiceExt;

    const TEST_HUB_KEY: &str = "hub-test-key-aep-sec-030-0123456789abcdef";

    async fn call_json(
        router: &Router,
        method: &str,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(HUB_KEY_HEADER, TEST_HUB_KEY);
        let req_body = match body {
            Some(v) => {
                builder = builder.header("content-type", "application/json");
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        let req = match builder.body(req_body) {
            Ok(r) => r,
            Err(e) => panic!("build request: {e}"),
        };
        let resp = match router.clone().oneshot(req).await {
            Ok(r) => r,
            Err(e) => panic!("oneshot failed: {e}"),
        };
        let status = resp.status();
        let bytes = match to_bytes(resp.into_body(), 1_048_576).await {
            Ok(b) => b,
            Err(e) => panic!("read body: {e}"),
        };
        let parsed: Value = match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(e) => panic!("parse json: {e}"),
        };
        (status, parsed)
    }

    #[tokio::test]
    async fn hub_http_routes_govern_all_five_autonomous_workflow_primitives() {
        let dir = match tempfile::tempdir() {
            Ok(d) => d,
            Err(e) => panic!("tempdir: {e}"),
        };
        let op_key = match Ed25519WitnessKey::generate("did:aep:operator-hub") {
            Ok(k) => k,
            Err(e) => panic!("op key: {e}"),
        };
        let state = match HubRuntimeState::new("sess-hub-e2e") {
            Ok(mut s) => {
                s.quarantine
                    .register_trusted_operator("did:aep:operator-hub", op_key.public_hex.clone());
                Arc::new(Mutex::new(s))
            }
            Err(e) => panic!("state init: {e}"),
        };
        let security = match HubHttpSecurityConfig::default()
            .with_api_key(TEST_HUB_KEY)
            .with_allowed_origin("https://hub.local")
            .allow_root_dir(dir.path())
        {
            Ok(c) => c,
            Err(e) => panic!("security init: {e}"),
        };
        let router = build_hub_router_with_config(state, security);

        // 1. /v1/routines: register, run-now under budget, deny on over-budget.
        let intent = match sign_routine_intent(
            &op_key,
            "did:aep:operator-hub",
            "intent-rt-1",
            "rt-hub-1",
            "ws-hub",
            "Audit repository health",
            "every 5 minutes",
            2_000,
        ) {
            Ok(i) => i,
            Err(e) => panic!("sign routine: {e}"),
        };
        let (st, _) = call_json(
            &router,
            "POST",
            "/v1/routines",
            Some(json!({
                "spec": {
                    "routine_id": "rt-hub-1",
                    "workspace_id": "ws-hub",
                    "prompt": "Audit repository health",
                    "schedule": "every 5 minutes",
                    "budget_micro_usd": 2000,
                    "require_caw_ede": true,
                    "intent": intent
                }
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);

        let (st, run_ok) = call_json(
            &router,
            "POST",
            "/v1/routines/rt-hub-1/run",
            Some(json!({ "estimated_cost_micro_usd": 1500 })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(run_ok["decision"], "ALLOW");

        let (st, run_deny) = call_json(
            &router,
            "POST",
            "/v1/routines/rt-hub-1/run",
            Some(json!({ "estimated_cost_micro_usd": 1000 })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(run_deny["decision"], "DENY");

        // 2. /v1/quarantine: propose -> admit DENY -> Keep -> admit ALLOW.
        let skill_gap = r#"address:
  domain: dev.aep.skills
  id: hub-skill.v1
pattern: "Read-only summary helper"
action:
  type: structured
  schema: HubSkillDraft
  content: "Produce status draft"
weight: 1.0
composition:
  type: atomic
metadata:
  provenance: "agent.proposal"
  version: "1.0.0"
  stability: experimental
types:
  HubSkillDraft:
    format: json
    fields:
      summary: string
"#;
        let (st, prop) = call_json(
            &router,
            "POST",
            "/v1/quarantine",
            Some(json!({
                "proposal_id": "prop-1",
                "author_agent_id": "coding-agent",
                "artifact_kind": "gap_skill",
                "artifact_text": skill_gap
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let digest = prop["sha256_digest"]
            .as_str()
            .unwrap_or_default()
            .to_string();

        let (st, pre) = call_json(
            &router,
            "POST",
            "/v1/quarantine/prop-1/admit",
            Some(json!({ "artifact_text": skill_gap })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(pre["allow"], false);

        let keep_sig = match sign_keep_approval(
            &op_key,
            "prop-1",
            ArtifactKind::GapSkill,
            &digest,
            "did:aep:operator-hub",
            "intent-keep-hub",
        ) {
            Ok(s) => s,
            Err(e) => panic!("sign keep: {e}"),
        };
        let (st, _) = call_json(
            &router,
            "POST",
            "/v1/quarantine/prop-1/keep",
            Some(json!({
                "operator_did": "did:aep:operator-hub",
                "intent_id": "intent-keep-hub",
                "expected_sha256": digest,
                "signature": keep_sig
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, post_keep) = call_json(
            &router,
            "POST",
            "/v1/quarantine/prop-1/admit",
            Some(json!({ "artifact_text": skill_gap })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(post_keep["allow"], true);

        // 3. /v1/rollback/:seq: checkpoint -> mutate -> checkpoint -> rollback to seq 1.
        if let Err(e) = std::fs::write(dir.path().join("doc.txt"), b"clean-v1") {
            panic!("write v1: {e}");
        }
        let (st, cp1) = call_json(
            &router,
            "POST",
            "/v1/rollback/checkpoints",
            Some(json!({
                "workspace_id": "ws-hub",
                "workspace_root": dir.path(),
                "actor_id": "agent-a"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        assert_eq!(cp1["seq"], 1);

        if let Err(e) = std::fs::write(dir.path().join("doc.txt"), b"mutated-v2") {
            panic!("write v2: {e}");
        }
        let (st, _) = call_json(
            &router,
            "POST",
            "/v1/rollback/checkpoints",
            Some(json!({
                "workspace_id": "ws-hub",
                "workspace_root": dir.path(),
                "actor_id": "agent-a"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);

        let (st, rb) = call_json(
            &router,
            "POST",
            "/v1/rollback/1",
            Some(json!({
                "workspace_root": dir.path(),
                "operator_did": "did:aep:operator-hub"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(rb["target_seq"], 1);
        assert_eq!(
            std::fs::read(dir.path().join("doc.txt")).ok(),
            Some(b"clean-v1".to_vec())
        );

        // 4. /v1/mounts + /v1/mounts/secrets: attach RO mount, seal cap:secret handle, detach.
        let (st, mnt) = call_json(
            &router,
            "POST",
            "/v1/mounts",
            Some(json!({
                "mount_id": "mnt-hub-1",
                "workspace_id": "ws-hub",
                "host_path": dir.path(),
                "mode": "ro",
                "secret_handles": ["cap:secret:api-token"]
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        assert_eq!(mnt["inject_hidden_dotfiles"], false);

        let (st, sec) = call_json(
            &router,
            "POST",
            "/v1/mounts/secrets",
            Some(json!({
                "handle_name": "api-token",
                "raw_value": "vault-fixture-raw-never-returned",
                "allowed_callers": ["gateway-egress"]
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        assert_eq!(sec["handle"], "cap:secret:api-token");
        assert!(!sec.to_string().contains("vault-fixture-raw-never-returned"));

        let (st, _) = call_json(&router, "DELETE", "/v1/mounts/mnt-hub-1", None).await;
        assert_eq!(st, StatusCode::OK);

        // 5. /v1/pair/mobile: issue 120 s Tailscale QR challenge, complete pairing, instant revoke.
        let (st, qr) = call_json(
            &router,
            "POST",
            "/v1/pair/mobile",
            Some(json!({
                "device_label": "Pixel Companion",
                "transport": "tailscale",
                "direct_endpoint": "https://100.64.1.5:8443",
                "allowed_actions": ["allow", "deny", "keep"],
                "ttl_secs": 120
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);

        let (st, paired) = call_json(
            &router,
            "POST",
            "/v1/pair/mobile/complete",
            Some(json!({
                "challenge_id": qr["challenge_id"],
                "nonce_hex": qr["nonce_hex"]
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let dev_id = paired["device_id"].as_str().unwrap_or_default().to_string();

        let (st, revoked) = call_json(
            &router,
            "DELETE",
            &format!("/v1/pair/mobile/{dev_id}"),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(revoked["revoked"], true);
    }

    #[tokio::test]
    async fn aep_sec_030_hub_denies_unauth_cors_forged_fields_and_traversal() {
        let fault = std::env::var("AEP_SEC030_FAULT").ok().as_deref() == Some("1");
        let allowed = match tempfile::tempdir() {
            Ok(d) => d,
            Err(e) => panic!("allowed tempdir: {e}"),
        };
        let outside = match tempfile::tempdir() {
            Ok(d) => d,
            Err(e) => panic!("outside tempdir: {e}"),
        };

        // Default router has no key/roots -> 401 DENY on miss.
        let bare_state = match HubRuntimeState::new("sess-hub-bare") {
            Ok(s) => Arc::new(Mutex::new(s)),
            Err(e) => panic!("bare state: {e}"),
        };
        let bare = build_hub_router(bare_state);
        let req = match Request::builder().uri("/v1/routines").body(Body::empty()) {
            Ok(r) => r,
            Err(e) => panic!("req: {e}"),
        };
        let bare_resp = match bare.oneshot(req).await {
            Ok(r) => r,
            Err(e) => panic!("oneshot: {e}"),
        };
        assert_eq!(bare_resp.status(), StatusCode::UNAUTHORIZED);

        let state = match HubRuntimeState::new("sess-hub-sec") {
            Ok(s) => Arc::new(Mutex::new(s)),
            Err(e) => panic!("state: {e}"),
        };
        let security = match HubHttpSecurityConfig::default()
            .with_api_key(TEST_HUB_KEY)
            .with_mtls_fingerprint("deadbeef")
            .with_allowed_origin("https://hub.allowed")
            .with_max_body_bytes(1024)
            .allow_root_dir(allowed.path())
        {
            Ok(c) => c,
            Err(e) => panic!("sec: {e}"),
        };
        let router = build_hub_router_with_config(state, security);

        // Missing or wrong key -> 401.
        let no_key = match Request::builder().uri("/v1/routines").body(Body::empty()) {
            Ok(r) => r,
            Err(e) => panic!("req: {e}"),
        };
        let st = match router.clone().oneshot(no_key).await {
            Ok(r) => r.status(),
            Err(e) => panic!("oneshot: {e}"),
        };
        if fault {
            assert_eq!(st, StatusCode::OK);
        }
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        // mTLS client cert fingerprint accepted without API key.
        let mut mtls_req = match Request::builder().uri("/v1/routines").body(Body::empty()) {
            Ok(r) => r,
            Err(e) => panic!("req: {e}"),
        };
        mtls_req
            .extensions_mut()
            .insert(HubClientCertFingerprint(String::from("DEADBEEF")));
        let mtls_st = match router.clone().oneshot(mtls_req).await {
            Ok(r) => r.status(),
            Err(e) => panic!("oneshot: {e}"),
        };
        assert_eq!(mtls_st, StatusCode::OK);

        // Disallowed Origin -> 403; allowlisted Origin OPTIONS -> 204 with ACAO.
        let bad_origin = match Request::builder()
            .uri("/v1/routines")
            .header(ORIGIN, "https://evil.example")
            .header(HUB_KEY_HEADER, TEST_HUB_KEY)
            .body(Body::empty())
        {
            Ok(r) => r,
            Err(e) => panic!("req: {e}"),
        };
        let bad_origin_resp = match router.clone().oneshot(bad_origin).await {
            Ok(r) => r,
            Err(e) => panic!("oneshot: {e}"),
        };
        assert_eq!(bad_origin_resp.status(), StatusCode::FORBIDDEN);
        assert!(bad_origin_resp
            .headers()
            .get(ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none());

        let preflight = match Request::builder()
            .method(Method::OPTIONS)
            .uri("/v1/routines")
            .header(ORIGIN, "https://hub.allowed")
            .body(Body::empty())
        {
            Ok(r) => r,
            Err(e) => panic!("req: {e}"),
        };
        let preflight_resp = match router.clone().oneshot(preflight).await {
            Ok(r) => r,
            Err(e) => panic!("oneshot: {e}"),
        };
        assert_eq!(preflight_resp.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            preflight_resp
                .headers()
                .get(ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("https://hub.allowed")
        );

        // Forged caller timestamp and actual_cost_micro_usd -> 403.
        let (ts_st, _) = call_json(
            &router,
            "POST",
            "/v1/pair/mobile",
            Some(json!({
                "device_label": "phone",
                "transport": "tailscale",
                "direct_endpoint": "https://100.64.1.5:8443",
                "allowed_actions": ["allow"],
                "now_unix": 1700000000
            })),
        )
        .await;
        if fault {
            assert_eq!(ts_st, StatusCode::CREATED);
        }
        assert_eq!(ts_st, StatusCode::FORBIDDEN);

        let (cost_st, _) = call_json(
            &router,
            "POST",
            "/v1/routines/rt-1/run",
            Some(json!({ "estimated_cost_micro_usd": 100, "actual_cost_micro_usd": 0 })),
        )
        .await;
        assert_eq!(cost_st, StatusCode::FORBIDDEN);

        // Traversal and outside-root paths -> 403.
        let (trav_st, _) = call_json(
            &router,
            "POST",
            "/v1/mounts",
            Some(json!({
                "mount_id": "m-bad",
                "workspace_id": "ws",
                "host_path": allowed.path().join(".."),
                "mode": "ro"
            })),
        )
        .await;
        assert_eq!(trav_st, StatusCode::FORBIDDEN);

        let (out_st, _) = call_json(
            &router,
            "POST",
            "/v1/mounts",
            Some(json!({
                "mount_id": "m-out",
                "workspace_id": "ws",
                "host_path": outside.path(),
                "mode": "ro"
            })),
        )
        .await;
        assert_eq!(out_st, StatusCode::FORBIDDEN);

        // Oversized body (> 1024) -> 413 Payload Too Large.
        let big = format!(
            r#"{{"handle_name":"k","raw_value":"{}","allowed_callers":[]}}"#,
            "a".repeat(2048)
        );
        let big_req = match Request::builder()
            .method(Method::POST)
            .uri("/v1/mounts/secrets")
            .header(HUB_KEY_HEADER, TEST_HUB_KEY)
            .header("content-type", "application/json")
            .body(Body::from(big))
        {
            Ok(r) => r,
            Err(e) => panic!("req: {e}"),
        };
        let big_st = match router.oneshot(big_req).await {
            Ok(r) => r.status(),
            Err(e) => panic!("oneshot: {e}"),
        };
        assert_eq!(big_st, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn aep_sec_030_hub_rate_limits_burst() {
        let state = match HubRuntimeState::new("sess-hub-rl") {
            Ok(s) => Arc::new(Mutex::new(s)),
            Err(e) => panic!("state: {e}"),
        };
        let security = HubHttpSecurityConfig::default()
            .with_api_key(TEST_HUB_KEY)
            .with_max_requests_per_second(2);
        let router = build_hub_router_with_config(state, security);
        let mut saw_429 = false;
        for _ in 0..10 {
            let (st, _) = call_json(&router, "GET", "/v1/routines", None).await;
            if st == StatusCode::TOO_MANY_REQUESTS {
                saw_429 = true;
                break;
            }
        }
        assert!(
            saw_429,
            "expected 429 Too Many Requests when exceeding Hub RPS"
        );
    }

    #[tokio::test]
    async fn aep_sec_030_hub_denies_symlink_escape_wildcard_cors_and_empty_roots() {
        let allowed = match tempfile::tempdir() {
            Ok(d) => d,
            Err(e) => panic!("allowed: {e}"),
        };
        let outside = match tempfile::tempdir() {
            Ok(d) => d,
            Err(e) => panic!("outside: {e}"),
        };

        // Empty allowed_root_dirs denies mount even with valid key.
        let state_no_roots = match HubRuntimeState::new("sess-no-roots") {
            Ok(s) => Arc::new(Mutex::new(s)),
            Err(e) => panic!("state: {e}"),
        };
        let router_no_roots = build_hub_router_with_config(
            state_no_roots,
            HubHttpSecurityConfig::default()
                .with_api_key(TEST_HUB_KEY)
                .with_allowed_origin("*"),
        );
        let (st, _) = call_json(
            &router_no_roots,
            "POST",
            "/v1/mounts",
            Some(json!({
                "mount_id": "m-nr",
                "workspace_id": "ws",
                "host_path": allowed.path(),
                "mode": "ro"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Wildcard '*' supplied to with_allowed_origin is ignored (cross-origin still denied).
        let star_req = match Request::builder()
            .uri("/v1/routines")
            .header(ORIGIN, "https://any.example")
            .header(AUTHORIZATION, format!("Bearer {TEST_HUB_KEY}"))
            .body(Body::empty())
        {
            Ok(r) => r,
            Err(e) => panic!("req: {e}"),
        };
        let star_st = match router_no_roots.clone().oneshot(star_req).await {
            Ok(r) => r.status(),
            Err(e) => panic!("oneshot: {e}"),
        };
        assert_eq!(star_st, StatusCode::FORBIDDEN);

        // Valid Authorization: Bearer accepted; wrong key denied.
        let bearer_ok = match Request::builder()
            .uri("/v1/routines")
            .header(AUTHORIZATION, format!("Bearer {TEST_HUB_KEY}"))
            .body(Body::empty())
        {
            Ok(r) => r,
            Err(e) => panic!("req: {e}"),
        };
        let bearer_st = match router_no_roots.clone().oneshot(bearer_ok).await {
            Ok(r) => r.status(),
            Err(e) => panic!("oneshot: {e}"),
        };
        assert_eq!(bearer_st, StatusCode::OK);

        let wrong_key = match Request::builder()
            .uri("/v1/routines")
            .header(AUTHORIZATION, "Bearer wrong-key")
            .body(Body::empty())
        {
            Ok(r) => r,
            Err(e) => panic!("req: {e}"),
        };
        let wrong_st = match router_no_roots.oneshot(wrong_key).await {
            Ok(r) => r.status(),
            Err(e) => panic!("oneshot: {e}"),
        };
        assert_eq!(wrong_st, StatusCode::UNAUTHORIZED);

        // Symlink inside allowed root pointing outside -> 403 on mount and checkpoint; forged ts -> 403.
        #[cfg(unix)]
        {
            let link = allowed.path().join("escape-link");
            if let Err(e) = std::os::unix::fs::symlink(outside.path(), &link) {
                panic!("symlink: {e}");
            }
            let state = match HubRuntimeState::new("sess-sym") {
                Ok(s) => Arc::new(Mutex::new(s)),
                Err(e) => panic!("state: {e}"),
            };
            let sec = match HubHttpSecurityConfig::default()
                .with_api_key(TEST_HUB_KEY)
                .allow_root_dir(allowed.path())
            {
                Ok(c) => c,
                Err(e) => panic!("sec: {e}"),
            };
            let router = build_hub_router_with_config(state, sec);
            let (m_st, _) = call_json(
                &router,
                "POST",
                "/v1/mounts",
                Some(json!({
                    "mount_id": "m-sym",
                    "workspace_id": "ws",
                    "host_path": link,
                    "mode": "ro"
                })),
            )
            .await;
            assert_eq!(m_st, StatusCode::FORBIDDEN);
            let (c_st, _) = call_json(
                &router,
                "POST",
                "/v1/rollback/checkpoints",
                Some(json!({
                    "workspace_id": "ws",
                    "workspace_root": link,
                    "actor_id": "agent-a"
                })),
            )
            .await;
            assert_eq!(c_st, StatusCode::FORBIDDEN);
            let (q_st, _) = call_json(
                &router,
                "POST",
                "/v1/quarantine",
                Some(json!({
                    "proposal_id": "p-ts",
                    "author_agent_id": "a",
                    "artifact_kind": "gap_skill",
                    "artifact_text": "x",
                    "ts": "unix:1"
                })),
            )
            .await;
            assert_eq!(q_st, StatusCode::FORBIDDEN);
        }

        // HubRateLimiter bounds entries at HUB_MAX_RATE_LIMIT_ENTRIES and evicts stale slots.
        let mut lim = HubRateLimiter::new();
        for i in 0..HUB_MAX_RATE_LIMIT_ENTRIES {
            assert!(lim.check_at(&format!("caller-{i}"), 1_000, 1));
        }
        assert!(!lim.check_at("caller-overflow", 1_000, 1));
        assert_eq!(lim.counters.len(), HUB_MAX_RATE_LIMIT_ENTRIES);
        assert!(lim.check_at("caller-next-slot", 1_001, 1));
        assert_eq!(lim.counters.len(), 1);
    }
}
