//! Optional feature-gated (`seller-ucb`, off by default) Axum hook wiring
//! `aep_x402_airlock::seller_ucb::SellerUcbMiddleware` onto self-hosted UCB endpoints.
//!
//! Intended exclusively for independent open-source AEP 2.9 self-hosters running UCB outside
//! private managed deployments. Always paired with
//! [`crate::x402_egress::PreRouterUriGuardLayer`] so `%2F`/`%2E`/`%5C`/`%00`/`%25` are
//! rejected prior to Axum routing.

use crate::x402_egress::PreRouterUriGuardLayer;
use aep_x402_airlock::seller_ucb::{
    SellerSettlementReceipt, SellerSettlementVerifier, SellerUcbMiddleware, SellerUcbOutcome,
    SellerUcbRequest,
};
use aep_x402_airlock::{
    NonceLockStore, HEADER_PAYMENT_REQUIRED, HEADER_PAYMENT_RESPONSE, HEADER_PAYMENT_SIGNATURE,
};
use axum::body::Bytes;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Shared self-hosted UCB seller hook state (compiled out unless `--features seller-ucb`).
pub struct UcbSellerHook {
    pub middleware: Arc<SellerUcbMiddleware>,
    pub lock_store: Arc<dyn NonceLockStore>,
    pub verifier: Arc<dyn SellerSettlementVerifier>,
    pub default_scheme: String,
    pub default_host: String,
}

impl UcbSellerHook {
    pub fn new(
        middleware: Arc<SellerUcbMiddleware>,
        lock_store: Arc<dyn NonceLockStore>,
        verifier: Arc<dyn SellerSettlementVerifier>,
        default_scheme: impl Into<String>,
        default_host: impl Into<String>,
    ) -> Self {
        Self {
            middleware,
            lock_store,
            verifier,
            default_scheme: default_scheme.into(),
            default_host: default_host.into(),
        }
    }

    /// Evaluate an Axum request against [`SellerUcbMiddleware`] and return an HTTP response.
    pub fn handle_axum_request<F>(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: &Bytes,
        now_unix_override: Option<i64>,
        fulfill: F,
    ) -> Response
    where
        F: FnOnce(&str, &SellerSettlementReceipt) -> Result<Vec<u8>, String>,
    {
        let raw_uri = uri
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| String::from("/"));
        let host = headers
            .get(axum::http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| self.default_host.clone());
        let payment_sig = headers
            .get(HEADER_PAYMENT_SIGNATURE)
            .or_else(|| headers.get("payment-signature"))
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let now_unix = now_unix_override.unwrap_or_else(current_unix_secs);

        let req = SellerUcbRequest {
            method: method.as_str().to_string(),
            scheme: self.default_scheme.clone(),
            host,
            raw_uri,
            body: body.to_vec(),
            payment_signature_header: payment_sig,
            now_unix,
        };

        match self.middleware.handle_request(
            &req,
            self.lock_store.as_ref(),
            self.verifier.as_ref(),
            fulfill,
        ) {
            Ok(outcome) => outcome_to_response(outcome),
            Err(err) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": err.to_string() })),
            )
                .into_response(),
        }
    }

    /// Wrap an Axum service with [`PreRouterUriGuardLayer`] for pre-router `%2F`/`%25` defence.
    pub fn pre_router_layer() -> PreRouterUriGuardLayer {
        PreRouterUriGuardLayer
    }
}

fn outcome_to_response(outcome: SellerUcbOutcome) -> Response {
    match outcome {
        SellerUcbOutcome::PaymentRequired {
            payment_required_header,
            canonical_request_sha256,
            ..
        } => {
            let mut resp = (
                StatusCode::PAYMENT_REQUIRED,
                Json(json!({
                    "ok": false,
                    "status": 402,
                    "error": "payment required",
                    "canonical_request_sha256": canonical_request_sha256,
                })),
            )
                .into_response();
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(HEADER_PAYMENT_REQUIRED.as_bytes()),
                HeaderValue::from_str(&payment_required_header),
            ) {
                resp.headers_mut().insert(name, val);
            }
            resp
        }
        SellerUcbOutcome::Fulfilled {
            payment_response_header,
            body,
            ..
        } => {
            let mut resp = (StatusCode::OK, body).into_response();
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(HEADER_PAYMENT_RESPONSE.as_bytes()),
                HeaderValue::from_str(&payment_response_header),
            ) {
                resp.headers_mut().insert(name, val);
            }
            resp
        }
        SellerUcbOutcome::ReplayConflict {
            existing_state,
            tx_hash,
            voucher_id,
            ..
        } => (
            StatusCode::CONFLICT,
            Json(json!({
                "ok": false,
                "status": 409,
                "error": "payment nonce already locked",
                "state": existing_state.as_sql_str(),
                "tx_hash": tx_hash,
                "voucher_id": voucher_id,
            })),
        )
            .into_response(),
        SellerUcbOutcome::RefundClaimIssued {
            voucher, reason, ..
        } => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "ok": false,
                "status": 503,
                "error": reason,
                "refund_claim": voucher,
            })),
        )
            .into_response(),
        SellerUcbOutcome::BadRequest { reason, .. } => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "status": 400, "error": reason })),
        )
            .into_response(),
        SellerUcbOutcome::Denied { status, reason } => {
            let code = StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN);
            (
                code,
                Json(json!({ "ok": false, "status": status, "error": reason })),
            )
                .into_response()
        }
    }
}

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use aep_lattice_crypto::generate_sign_keypair;
    use aep_x402_airlock::seller_ucb::{
        verify_refund_claim_voucher, RefundClaimVoucher, SellerSettlementRequest, SellerUcbConfig,
        SellerUcbRoutePricing, REFUND_CLAIM_MAX_TTL_SECS,
    };
    use aep_x402_airlock::{
        encode_payment_signature_header, BazaarExtension, InMemoryNonceLockStore,
        PaymentSignatureEnvelope, X402V2Accept, X402V2Resource, MAX_HEADER_BYTES, MAX_JSON_DEPTH,
        X402_VERSION_V2,
    };
    use axum::body::Body;
    use axum::routing::post;
    use axum::Router;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tower::{Layer, ServiceExt};

    struct TestSellerVerifier {
        calls: AtomicUsize,
    }

    impl SellerSettlementVerifier for TestSellerVerifier {
        fn verify_and_settle(
            &self,
            request: &SellerSettlementRequest,
        ) -> Result<SellerSettlementReceipt, aep_x402_airlock::AirlockError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(SellerSettlementReceipt {
                tx_hash: format!("0xucbseller_{}", request.auth_nonce),
                payer_wallet: request.payer_wallet.clone(),
                network: request.chain_id.clone(),
            })
        }
    }

    fn test_hook() -> (
        Arc<UcbSellerHook>,
        SellerUcbRoutePricing,
        Arc<TestSellerVerifier>,
    ) {
        let route = SellerUcbRoutePricing {
            route_path: String::from("/ucb/v1/paid-tool"),
            resource: X402V2Resource {
                url: String::from("https://selfhost.example/ucb/v1/paid-tool"),
                description: String::from("Self-hosted UCB paid endpoint"),
                mime_type: String::from("application/json"),
                service_name: Some(String::from("selfhost-ucb")),
                tags: vec![String::from("ucb")],
                icon_url: None,
            },
            accept: X402V2Accept {
                scheme: String::from("exact"),
                network: String::from("eip155:8453"),
                amount: String::from("15000"),
                asset: String::from("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
                pay_to: String::from("0x111122223333444455556666777788889999aabb"),
                max_timeout_seconds: 300,
                extra: BTreeMap::new(),
            },
            bazaar: Some(BazaarExtension {
                route_template: String::from("/ucb/v1/paid-tool"),
                info: json!({
                    "input": { "type": "http", "method": "POST" },
                    "output": { "type": "json" }
                }),
                schema: json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "required": ["input", "output"]
                }),
            }),
        };
        let mw = Arc::new(
            SellerUcbMiddleware::new(
                SellerUcbConfig {
                    routes: vec![route.clone()],
                    require_bazaar_validation: true,
                    max_header_bytes: MAX_HEADER_BYTES,
                    max_json_depth: MAX_JSON_DEPTH,
                    refund_voucher_ttl_secs: REFUND_CLAIM_MAX_TTL_SECS,
                    issuer_did: String::from("did:aep:selfhost-ucb"),
                    issuer_spiffe_id: String::from("spiffe://selfhost.local/ucb"),
                },
                generate_sign_keypair(),
            )
            .expect("mw"),
        );
        let verifier = Arc::new(TestSellerVerifier {
            calls: AtomicUsize::new(0),
        });
        let hook = Arc::new(UcbSellerHook::new(
            mw,
            Arc::new(InMemoryNonceLockStore::new()),
            verifier.clone(),
            "https",
            "selfhost.example",
        ));
        (hook, route, verifier)
    }

    #[tokio::test]
    async fn axum_seller_hook_enforces_pre_router_400_402_200_409_and_503_refund_claim() {
        let (hook, route, verifier) = test_hook();
        let hook_for_route = Arc::clone(&hook);
        let router = Router::new().route(
            "/ucb/v1/paid-tool",
            post(
                move |method: Method, uri: Uri, headers: HeaderMap, body: Bytes| {
                    let h = Arc::clone(&hook_for_route);
                    async move {
                        let abort = body.as_ref() == b"{\"abort\":true}";
                        h.handle_axum_request(
                            &method,
                            &uri,
                            &headers,
                            &body,
                            Some(1_797_800_000),
                            move |_, _| {
                                if abort {
                                    Err(String::from("downstream tool crashed after settlement"))
                                } else {
                                    Ok(br#"{"ok":true}"#.to_vec())
                                }
                            },
                        )
                    }
                },
            ),
        );
        let svc = UcbSellerHook::pre_router_layer().layer(router);

        // 1. Pre-router %25 double encoding rejected with 400 before routing.
        let bad = svc
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/ucb/v1/%252fpaid-tool")
                    .body(Body::from("{}"))
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

        // 2. Unpaid call returns HTTP 402 with PAYMENT-REQUIRED header.
        let unpaid = svc
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/ucb/v1/paid-tool")
                    .body(Body::from("{}"))
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(unpaid.status(), StatusCode::PAYMENT_REQUIRED);
        assert!(unpaid.headers().contains_key(HEADER_PAYMENT_REQUIRED));

        // 3. Paid call succeeds with HTTP 200 and PAYMENT-RESPONSE; replay returns HTTP 409.
        let sig_ok = encode_payment_signature_header(&PaymentSignatureEnvelope {
            x402_version: X402_VERSION_V2,
            resource: route.resource.clone(),
            accepted: route.accept.clone(),
            payload: json!({
                "authorization": {
                    "from": "0x222233334444555566667777888899990000ccdd",
                    "nonce": "axum-nonce-ok-1",
                    "validBefore": 1_797_900_000i64
                },
                "signature": "0xbeef1234"
            }),
            extensions: BTreeMap::new(),
        })
        .expect("sig");
        let paid = svc
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/ucb/v1/paid-tool")
                    .header(HEADER_PAYMENT_SIGNATURE, sig_ok.as_str())
                    .body(Body::from("{}"))
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(paid.status(), StatusCode::OK);
        assert!(paid.headers().contains_key(HEADER_PAYMENT_RESPONSE));

        let replay = svc
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/ucb/v1/paid-tool")
                    .header(HEADER_PAYMENT_SIGNATURE, sig_ok.as_str())
                    .body(Body::from("{}"))
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(replay.status(), StatusCode::CONFLICT);
        assert_eq!(verifier.calls.load(Ordering::SeqCst), 1);

        // 4. Post-settlement abort emits HTTP 503 with cryptographically valid RefundClaimVoucher.
        let sig_abort = encode_payment_signature_header(&PaymentSignatureEnvelope {
            x402_version: X402_VERSION_V2,
            resource: route.resource,
            accepted: route.accept,
            payload: json!({
                "authorization": {
                    "from": "0x222233334444555566667777888899990000ccdd",
                    "nonce": "axum-nonce-abort-2",
                    "validBefore": 1_797_900_000i64
                },
                "signature": "0xcafe5678"
            }),
            extensions: BTreeMap::new(),
        })
        .expect("sig abort");
        let abort_resp = svc
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/ucb/v1/paid-tool")
                    .header(HEADER_PAYMENT_SIGNATURE, sig_abort.as_str())
                    .body(Body::from("{\"abort\":true}"))
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(abort_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let raw_bytes = axum::body::to_bytes(abort_resp.into_body(), 64 * 1024)
            .await
            .expect("body");
        let parsed: serde_json::Value = serde_json::from_slice(&raw_bytes).expect("json");
        let voucher: RefundClaimVoucher =
            serde_json::from_value(parsed["refund_claim"].clone()).expect("voucher");
        verify_refund_claim_voucher(&voucher, 1_797_800_005).expect("valid ML-DSA-65 voucher");
    }
}
