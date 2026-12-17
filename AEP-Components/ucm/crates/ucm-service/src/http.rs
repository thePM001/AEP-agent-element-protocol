//! Loopback HTTP API. POST endpoints need UCM_API_KEY when the operator sets one.

use crate::engine::{ApiError, ApiResult, Engine};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value as J};
use std::sync::Arc;
use tokio::sync::Semaphore;

pub const BODY_LIMIT: usize = 1 << 20;

#[derive(Clone)]
pub struct AppState {
    pub engine: Arc<Engine>,
    pub gate: Arc<Semaphore>,
}

fn respond(r: ApiResult) -> Response {
    match r {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => (
            StatusCode::from_u16(e.status).unwrap_or(StatusCode::BAD_REQUEST),
            Json(e.to_json()),
        )
            .into_response(),
    }
}

/// Constant time comparison so the key check does not leak the key length or prefix by timing.
fn same(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        diff |= (*a.get(i).unwrap_or(&0) ^ *b.get(i).unwrap_or(&0)) as usize;
    }
    std::hint::black_box(diff) == 0
}

fn authorized(st: &AppState, h: &HeaderMap) -> Result<(), ApiError> {
    let Some(want) = &st.engine.cfg.api_key else {
        return Ok(());
    };
    let given = h
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .or_else(|| h.get("x-ucm-api-key").and_then(|v| v.to_str().ok()))
        .unwrap_or("");
    if same(given.as_bytes(), want.as_bytes()) {
        Ok(())
    } else {
        Err(ApiError::new(
            "unauthorized",
            "missing or wrong UCM API key",
            401,
        ))
    }
}

fn parse(body: &Bytes) -> Result<J, ApiError> {
    let v: J = serde_json::from_slice(body)
        .map_err(|e| ApiError::bad("form_error", format!("body is not JSON: {e}")))?;
    if !v.is_object() {
        return Err(ApiError::bad("form_error", "body must be a JSON object"));
    }
    Ok(v)
}

async fn run_blocking(st: &AppState, req: J, f: fn(&Engine, &J) -> ApiResult) -> ApiResult {
    let permit = st
        .gate
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| ApiError::new("busy", "service is shutting down", 503))?;
    let e = st.engine.clone();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f(&e, &req)
    })
    .await
    .unwrap_or_else(|_| Err(ApiError::new("internal", "evaluation thread failed", 500)))
}

async fn health(State(st): State<AppState>) -> Json<J> {
    Json(
        json!({ "ok": true, "service": "aep-ucm", "engine_build": aep_ucm_core::engine_build(), "node_id": st.engine.key.node_id }),
    )
}

async fn capabilities(State(st): State<AppState>) -> Json<J> {
    Json(st.engine.capabilities())
}

async fn catalog(State(st): State<AppState>) -> Json<J> {
    Json(st.engine.catalog())
}

async fn receipt(State(st): State<AppState>, h: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(e) = authorized(&st, &h) {
        return respond(Err(e));
    }
    respond(st.engine.receipt(&id))
}

macro_rules! post_blocking {
    ($name:ident, $f:path) => {
        async fn $name(State(st): State<AppState>, h: HeaderMap, body: Bytes) -> Response {
            if let Err(e) = authorized(&st, &h) {
                return respond(Err(e));
            }
            match parse(&body) {
                Ok(req) => respond(run_blocking(&st, req, $f).await),
                Err(e) => respond(Err(e)),
            }
        }
    };
}

post_blocking!(evaluate, Engine::evaluate);
post_blocking!(verify, Engine::verify);
post_blocking!(explain, Engine::explain);

async fn lookup(State(st): State<AppState>, h: HeaderMap, body: Bytes) -> Response {
    if let Err(e) = authorized(&st, &h) {
        return respond(Err(e));
    }
    match parse(&body) {
        Ok(req) => respond(st.engine.lookup(&req).await),
        Err(e) => respond(Err(e)),
    }
}

async fn mcp(State(st): State<AppState>, h: HeaderMap, body: Bytes) -> Response {
    if let Err(e) = authorized(&st, &h) {
        return respond(Err(e));
    }
    let msg: J = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::OK,
                Json(json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32700, "message": "parse error" } })),
            )
                .into_response()
        }
    };
    let permit = match st.gate.clone().acquire_owned().await {
        Ok(p) => p,
        Err(_) => return respond(Err(ApiError::new("busy", "service is shutting down", 503))),
    };
    match crate::mcp::handle_with_permit(&st.engine, &msg, Some(permit)).await {
        Some(a) => (StatusCode::OK, Json(a)).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

pub fn router(engine: Arc<Engine>) -> Router {
    let gate = Arc::new(Semaphore::new(engine.cfg.max_concurrent.max(1)));
    let st = AppState { engine, gate };
    Router::new()
        .route("/health", get(health))
        .route("/ucm/v1/health", get(health))
        .route("/ucm/v1/capabilities", get(capabilities))
        .route("/ucm/v1/catalog", get(catalog))
        .route("/ucm/v1/receipts/:id", get(receipt))
        .route("/ucm/v1/lookup", post(lookup))
        .route("/ucm/v1/eval", post(evaluate))
        .route("/ucm/v1/verify", post(verify))
        .route("/ucm/v1/explain", post(explain))
        .route("/ucm/v1/mcp", post(mcp))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .with_state(st)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Config;
    use std::sync::mpsc;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn blocking_permit_remains_held_after_request_future_drops() {
        let dir = std::env::temp_dir().join(format!("ucm-permit-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = Config::from_env();
        cfg.data_dir = dir.clone();
        cfg.api_key = None;
        cfg.lattice_record = false;
        cfg.max_concurrent = 1;
        let engine = Engine::open(cfg).expect("open");
        let gate = Arc::new(Semaphore::new(1));
        let st = AppState {
            engine,
            gate: gate.clone(),
        };

        static STARTED_TX: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>> =
            std::sync::Mutex::new(None);
        static RELEASE_RX: std::sync::Mutex<Option<mpsc::Receiver<()>>> =
            std::sync::Mutex::new(None);

        let (stx, srx) = tokio::sync::oneshot::channel();
        let (rtx, rrx) = mpsc::channel();
        *STARTED_TX.lock().expect("lock") = Some(stx);
        *RELEASE_RX.lock().expect("lock") = Some(rrx);

        fn hold_work(_e: &Engine, _req: &J) -> ApiResult {
            if let Some(tx) = STARTED_TX.lock().expect("lock").take() {
                let _ = tx.send(());
            }
            if let Some(rx) = RELEASE_RX.lock().expect("lock").take() {
                let _ = rx.recv();
            }
            Ok(json!({ "ok": true }))
        }

        let handle = tokio::spawn({
            let st_clone = st.clone();
            async move { run_blocking(&st_clone, json!({}), hold_work).await }
        });
        // Wait asynchronously until the blocking closure has started running.
        tokio::time::timeout(std::time::Duration::from_secs(5), srx)
            .await
            .expect("blocking task started")
            .expect("started channel open");
        // Cancel the request future while the blocking work is still in flight.
        handle.abort();
        let _ = handle.await;
        // Permit must still be held by the in-flight blocking task.
        assert_eq!(
            gate.available_permits(),
            0,
            "permit released prematurely when request future aborted"
        );
        // Release the blocking task and wait for permit return.
        rtx.send(()).expect("release");
        let acquired = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            gate.clone().acquire_owned(),
        )
        .await
        .expect("permit returned after blocking work finished")
        .expect("semaphore open");
        drop(acquired);
        assert_eq!(gate.available_permits(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
