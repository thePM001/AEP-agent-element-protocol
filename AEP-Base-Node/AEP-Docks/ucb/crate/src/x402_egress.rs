//! Pre-router Tower `%2F`/`%2E`/`%5C`/`%00`/`%25` URI filter and opt-in HTTP 402 buyer
//! spend firewall hook for UCB (`aep-ucb`).

use aep_x402_airlock::buyer_firewall::RetryHttpReply;
use aep_x402_airlock::{
    canonical_request_digest_sha256, validate_raw_uri_pre_router, BuyerFirewallConfig,
    BuyerSpendFsm, FirewallVerdict, IsolatedPaymentSigner, NonceLockStore,
};
use axum::body::Body;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tower::{Layer, Service};

fn bad_uri_response(reason: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "ok": false,
            "error": format!("pre-router URI guard refused request: {reason}"),
            "code": "UCB_INVALID_URI_ENCODING"
        })),
    )
        .into_response()
}

/// Inspect a raw HTTP request URI strictly BEFORE Axum route matching.
/// Rejects `%2F`, `%2E`, `%5C`, `%00`, `%25` (including `%252f` and `%252e%252e`), `..` and `//`
/// with HTTP 400.
pub fn check_raw_uri_before_routing(uri: &axum::http::Uri) -> Result<(), Box<Response>> {
    let raw = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    if let Err(err) = validate_raw_uri_pre_router(raw) {
        return Err(Box::new(bad_uri_response(&err.to_string())));
    }
    Ok(())
}

/// Axum middleware enforcing pre-router percent-encoding rejection on every matched route.
pub async fn ucb_pre_router_uri_guard(req: Request, next: Next) -> Response {
    if let Err(resp) = check_raw_uri_before_routing(req.uri()) {
        return *resp;
    }
    next.run(req).await
}

/// Fallback handler ensuring unmatched double-encoded URIs (such as `/ucb%2Fv1%2Fhealth` or
/// `/ucb/v1/%252e%252e/ingest`) return HTTP 400 BEFORE a 404 or route fallback.
pub async fn ucb_pre_router_uri_fallback(req: Request) -> Response {
    if let Err(resp) = check_raw_uri_before_routing(req.uri()) {
        return *resp;
    }
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "ok": false, "error": "route not found" })),
    )
        .into_response()
}

/// True pre-router Tower `Layer` wrapping an `axum::Router` so `%2F`, `%2E`, `%5C`, `%00` and
/// `%25` double-encoding are rejected with HTTP 400 strictly BEFORE Axum's router runs.
#[derive(Clone, Copy, Debug, Default)]
pub struct PreRouterUriGuardLayer;

impl<S> Layer<S> for PreRouterUriGuardLayer {
    type Service = PreRouterUriGuardService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        PreRouterUriGuardService { inner }
    }
}

/// Tower `Service` created by [`PreRouterUriGuardLayer`].
#[derive(Clone, Debug)]
pub struct PreRouterUriGuardService<S> {
    inner: S,
}

impl<S, B> Service<axum::http::Request<B>> for PreRouterUriGuardService<S>
where
    S: Service<axum::http::Request<B>, Response = Response> + Clone + Send + 'static,
    S::Future: Send + 'static,
    B: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: axum::http::Request<B>) -> Self::Future {
        if let Err(resp) = check_raw_uri_before_routing(req.uri()) {
            return Box::pin(async move { Ok(*resp) });
        }
        let mut inner = self.inner.clone();
        Box::pin(async move { inner.call(req).await })
    }
}

/// Compute canonical SHA-256 request digest binding method, scheme, host, canonicalized path,
/// sorted query parameters and outbound body bytes for UCB egress events.
pub fn compute_egress_canonical_digest(
    method: &str,
    upstream_url: &str,
    body_bytes: &[u8],
) -> Result<String, String> {
    let parsed = reqwest::Url::parse(upstream_url)
        .map_err(|e| format!("invalid upstream URL for canonical digest: {e}"))?;
    let host = parsed.host_str().unwrap_or("");
    canonical_request_digest_sha256(
        method,
        parsed.scheme(),
        host,
        parsed.path(),
        parsed.query(),
        body_bytes,
    )
    .map_err(|e| e.to_string())
}

/// Context passed from UCB `egress_handler` into the opt-in x402 v2 buyer firewall on HTTP 402.
#[derive(Debug, Clone)]
pub struct UcbX402RequestContext {
    pub agent_id: String,
    pub session_id: String,
    pub method: String,
    pub upstream_url: String,
    pub outbound_body: Vec<u8>,
    pub payment_required_b64: String,
    pub auth_nonce: String,
    pub now_unix: i64,
}

/// Retry callback executed on the host after the buyer firewall admits, locks and signs.
pub type UcbRetryFn<'a> = &'a mut (dyn FnMut(&str) -> Result<RetryHttpReply, String> + Send);

/// Opt-in UCB HTTP 402 buyer spend firewall handler boundary.
pub trait UcbX402BuyerHandler: Send + Sync {
    fn handle_402(
        &self,
        ctx: &UcbX402RequestContext,
        retry: UcbRetryFn<'_>,
    ) -> Result<FirewallVerdict, String>;
}

/// Default UCB x402 v2 buyer handler wired directly to `aep-x402-airlock::BuyerSpendFsm`.
pub struct BuyerFirewallUcbHandler {
    pub config: BuyerFirewallConfig,
    pub lock_store: Arc<dyn NonceLockStore>,
    pub signer: Arc<dyn IsolatedPaymentSigner>,
}

impl UcbX402BuyerHandler for BuyerFirewallUcbHandler {
    fn handle_402(
        &self,
        ctx: &UcbX402RequestContext,
        retry: UcbRetryFn<'_>,
    ) -> Result<FirewallVerdict, String> {
        let mut fsm = BuyerSpendFsm::new(self.config.clone());
        fsm.handle_402_challenge(
            &ctx.agent_id,
            &ctx.session_id,
            &ctx.method,
            &ctx.upstream_url,
            &ctx.outbound_body,
            &ctx.payment_required_b64,
            &ctx.auth_nonce,
            ctx.now_unix,
            None,
            self.lock_store.as_ref(),
            self.signer.as_ref(),
            |proposal, buyer_walls| {
                let mut all_walls = buyer_walls;
                let budget = self.config.economics_policy.build_budget_enforcer();
                let econ_in = aep_economics::EconomicsAdmitInput {
                    model_priced: true,
                    proposed_micro_usd: proposal.proposed_micro_usd,
                    x402_proposed_unsettled_micro_usd: Some(proposal.proposed_micro_usd),
                    scanner_clean: proposal.scanner_clean,
                    scanner_reason: proposal.scanner_reason.clone(),
                    causal_parent_satisfied: true,
                    causal_reason: None,
                    scope_ctx: aep_economics::BudgetScopeContext {
                        agent_id: proposal.agent_id.clone(),
                        session_id: proposal.session_id.clone(),
                        ..Default::default()
                    },
                    now_ms: now_unix_to_ms(ctx.now_unix),
                };
                all_walls.extend(aep_economics::compile_economics_walls(
                    Some(&self.config.economics_policy),
                    &budget,
                    &econ_in,
                ));
                let closed: Vec<_> = all_walls.into_iter().filter(|w| w.closed).collect();
                if closed.is_empty() {
                    Ok((1, proposal.canonical_request_sha256.clone()))
                } else {
                    Err(closed)
                }
            },
            |sig_b64| retry(sig_b64),
        )
        .map_err(|e| e.to_string())
    }
}

fn now_unix_to_ms(now_unix: i64) -> i64 {
    now_unix.saturating_mul(1_000)
}

/// Format a [`FirewallVerdict::HumanFallbackReturned`] or refusal into a structured UCB JSON body.
pub fn human_fallback_json(
    human_fallback_url: &str,
    quote_id: Option<&str>,
    proposed_micro_usd: u128,
    max_per_call_micro_usd: u128,
) -> Value {
    json!({
        "ok": false,
        "status": 402,
        "verdict": "HumanFallbackReturned",
        "human_fallback_url": human_fallback_url,
        "quote_id": quote_id,
        "proposed_micro_usd": proposed_micro_usd.to_string(),
        "max_per_call_micro_usd": max_per_call_micro_usd.to_string()
    })
}

/// Ensure `Body` import remains anchored for Tower service tests.
pub type GuardedRequest = axum::http::Request<Body>;

#[cfg(test)]
mod tests {
    use super::*;
    use aep_economics::{load_economics_gap_policy, load_x402_buyer_gap_policy};
    use aep_x402_airlock::{
        encode_payment_required_header, encode_payment_response_header, InMemoryNonceLockStore,
        PaymentRequiredEnvelope, PaymentResponseEnvelope, PaymentSignRequest, SecretSignBuffer,
        SignedPaymentPayload, X402V2Accept, X402V2Resource,
    };
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TestSigner {
        calls: AtomicUsize,
    }

    impl IsolatedPaymentSigner for TestSigner {
        fn is_isolated_outside_caw(&self) -> bool {
            true
        }

        fn sign_payment(
            &self,
            request: &PaymentSignRequest,
        ) -> Result<SignedPaymentPayload, aep_x402_airlock::AirlockError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(SignedPaymentPayload {
                payer_wallet: String::from("0x222233334444555566667777888899990000ccdd"),
                auth_nonce: request.auth_nonce.clone(),
                authorization_kind: String::from("eip3009"),
                payload: json!({ "signature": "0x1234", "nonce": request.auth_nonce }),
                raw_signature: SecretSignBuffer::new(b"1234".to_vec()),
            })
        }
    }

    fn load_ucb_x402_cfg() -> BuyerFirewallConfig {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../..");
        BuyerFirewallConfig {
            buyer_policy: load_x402_buyer_gap_policy(
                &root.join("AEP-Policy-System/reference/x402-buyer-firewall.gap"),
            )
            .expect("x402 buyer policy"),
            economics_policy: load_economics_gap_policy(
                &root.join("AEP-Policy-System/reference/economics.gap"),
            )
            .expect("economics policy"),
            require_bazaar_validation: true,
        }
    }

    #[test]
    fn ucb_buyer_handler_enforces_54_usdc_fallback_and_settles_under_cap() {
        let signer = Arc::new(TestSigner {
            calls: AtomicUsize::new(0),
        });
        let handler = BuyerFirewallUcbHandler {
            config: load_ucb_x402_cfg(),
            lock_store: Arc::new(InMemoryNonceLockStore::new()),
            signer: signer.clone(),
        };

        let mut extra = BTreeMap::new();
        extra.insert(
            String::from("facilitator"),
            Value::String(String::from(
                "https://api.cdp.coinbase.com/platform/v2/x402",
            )),
        );
        let mut ext = BTreeMap::new();
        ext.insert(
            String::from("aep402"),
            json!({
                "quote_id": "q-ucb-54",
                "human_fallback_url": "https://fa.newlisbon.agency/pay/q-ucb-54"
            }),
        );

        let over_hdr = encode_payment_required_header(&PaymentRequiredEnvelope {
            x402_version: 2,
            error: String::from("payment required"),
            resource: X402V2Resource {
                url: String::from("https://api.fa.newlisbon.agency/v1/cartridge/purchase"),
                description: String::from("Runspaces 54 USDC"),
                mime_type: String::from("application/json"),
                service_name: None,
                tags: vec![],
                icon_url: None,
            },
            accepts: vec![X402V2Accept {
                scheme: String::from("exact"),
                network: String::from("eip155:8453"),
                amount: String::from("54000000"),
                asset: String::from("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
                pay_to: String::from("0x111122223333444455556666777788889999aabb"),
                max_timeout_seconds: 300,
                extra: extra.clone(),
            }],
            extensions: ext.clone(),
        })
        .expect("encode over");

        let ctx_over = UcbX402RequestContext {
            agent_id: String::from("agent-ucb"),
            session_id: String::from("sess-ucb"),
            method: String::from("POST"),
            upstream_url: String::from("https://api.fa.newlisbon.agency/v1/cartridge/purchase"),
            outbound_body: br#"{"sku":"aep-starter-addon-v1"}"#.to_vec(),
            payment_required_b64: over_hdr,
            auth_nonce: String::from("ucb-nonce-54"),
            now_unix: 1_797_700_000,
        };
        let mut panic_retry = |_: &str| -> Result<RetryHttpReply, String> {
            panic!("retry must not run on over-cap human fallback");
        };
        let v_over = handler
            .handle_402(&ctx_over, &mut panic_retry)
            .expect("over verdict");
        assert!(matches!(
            v_over,
            FirewallVerdict::HumanFallbackReturned { .. }
        ));
        assert_eq!(signer.calls.load(Ordering::SeqCst), 0);

        let under_hdr = encode_payment_required_header(&PaymentRequiredEnvelope {
            x402_version: 2,
            error: String::from("payment required"),
            resource: X402V2Resource {
                url: String::from("https://api.fa.newlisbon.agency/v1/probe"),
                description: String::from("Probe 0.01 USDC"),
                mime_type: String::from("application/json"),
                service_name: None,
                tags: vec![],
                icon_url: None,
            },
            accepts: vec![X402V2Accept {
                scheme: String::from("exact"),
                network: String::from("eip155:8453"),
                amount: String::from("10000"),
                asset: String::from("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
                pay_to: String::from("0x111122223333444455556666777788889999aabb"),
                max_timeout_seconds: 300,
                extra,
            }],
            extensions: ext,
        })
        .expect("encode under");

        let resp_hdr = encode_payment_response_header(&PaymentResponseEnvelope {
            success: true,
            transaction: String::from("0xtxucb001"),
            network: String::from("eip155:8453"),
            payer: String::from("0x222233334444555566667777888899990000ccdd"),
            error_reason: None,
            extensions: BTreeMap::new(),
        })
        .expect("encode resp");

        let ctx_under = UcbX402RequestContext {
            agent_id: String::from("agent-ucb"),
            session_id: String::from("sess-ucb"),
            method: String::from("POST"),
            upstream_url: String::from("https://api.fa.newlisbon.agency/v1/probe"),
            outbound_body: br#"{"target":"ok"}"#.to_vec(),
            payment_required_b64: under_hdr,
            auth_nonce: String::from("ucb-nonce-ok"),
            now_unix: 1_797_700_000,
        };
        let mut ok_retry = |sig_b64: &str| -> Result<RetryHttpReply, String> {
            assert!(!sig_b64.is_empty());
            Ok(RetryHttpReply {
                status: 200,
                content_type: Some(String::from("application/json")),
                body: br#"{"paid":true}"#.to_vec(),
                payment_response_header: Some(resp_hdr.clone()),
                extension_responses_header: None,
            })
        };
        let v_under = handler
            .handle_402(&ctx_under, &mut ok_retry)
            .expect("under verdict");
        assert!(matches!(
            v_under,
            FirewallVerdict::Settled { status: 200, .. }
        ));
        assert_eq!(signer.calls.load(Ordering::SeqCst), 1);
    }
}
