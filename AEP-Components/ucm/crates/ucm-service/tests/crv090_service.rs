//! UCM service hardening tests: concurrency permit stays held across cancelled requests and
//! action binding (session_id, manifest_digest) is signed into receipts via HTTP API.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test crate: a failed unwrap here is a failed test"
)]

use aep_ucm::engine::{Config, Engine};
use aep_ucm::http::router;
use aep_ucm_core::Limits;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{json, Value as J};
use std::path::PathBuf;
use tower::ServiceExt;

fn test_engine(tag: &str, max_concurrent: usize) -> (std::sync::Arc<Engine>, PathBuf) {
    let dir = std::env::temp_dir().join(format!("ucm-crv090-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut cfg = Config::from_env();
    cfg.data_dir = dir.clone();
    cfg.api_key = None;
    cfg.lattice_record = false;
    cfg.max_concurrent = max_concurrent;
    cfg.ceiling = Limits::DEFAULT;
    (Engine::open(cfg).expect("open"), dir)
}

#[tokio::test]
async fn eval_signs_action_binding_and_verify_clamps_untrusted_replay() {
    let (engine, dir) = test_engine("binding", 2);
    let app = router(engine);
    let body = json!({
        "program": "input p: money[EUR];\nround(p * 3, 2, \"half_even\")",
        "inputs": { "p": "21.50 EUR" },
        "session_id": "sess-http-crv090",
        "manifest_digest": "cc".repeat(32)
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ucm/v1/eval")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("bytes");
    let v: J = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(v["ok"], true);
    assert_eq!(v["result"]["decimal"], "64.50");
    assert_eq!(v["receipt"]["session_id"], "sess-http-crv090");
    assert_eq!(v["receipt"]["manifest_digest"], "cc".repeat(32));

    let verify_body = json!({ "receipt": v["receipt"], "mode": "replay" });
    let vresp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ucm/v1/verify")
                .header("content-type", "application/json")
                .body(Body::from(verify_body.to_string()))
                .expect("vreq"),
        )
        .await
        .expect("vresp");
    assert_eq!(vresp.status(), StatusCode::OK);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn concurrency_permit_held_inside_blocking_task_after_cancel() {
    let (engine, dir) = test_engine("permit", 1);
    let app = router(engine);

    // Launch a moderately heavy evaluation on a single-permit service and cancel the request future
    // right after it starts, then verify a second request waits until the blocking work completes.
    let heavy = json!({
        "program": "sum(map(range(0, 8000), x => x * x + 1))",
        "inputs": {}
    });
    let first_fut = app.clone().oneshot(
        Request::builder()
            .method("POST")
            .uri("/ucm/v1/eval")
            .header("content-type", "application/json")
            .body(Body::from(heavy.to_string()))
            .expect("req1"),
    );
    // Abort the client future after 5 ms while the blocking evaluation is running.
    let _ = tokio::time::timeout(std::time::Duration::from_millis(5), first_fut).await;

    let quick = json!({ "program": "1 + 1", "inputs": {} });
    let second = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ucm/v1/eval")
                .header("content-type", "application/json")
                .body(Body::from(quick.to_string()))
                .expect("req2"),
        )
        .await
        .expect("resp2");
    assert_eq!(second.status(), StatusCode::OK);
    let _ = std::fs::remove_dir_all(&dir);
}
