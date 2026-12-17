use super::*;

pub const PROXY_KEY_HEADER: &str = "x-aep-gateway-key";
pub const PROXY_MAX_BODY_BYTES: usize = 1_048_576;
pub const PROXY_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

pub fn proxy_key_digest(key: &str) -> [u8; 32] {
    Sha256::digest(key.as_bytes()).into()
}

fn ct_eq_proxy_digest(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn extract_proxy_key(headers: &HeaderMap) -> Option<String> {
    if let Some(v) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        let trimmed = v.trim();
        if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
            let tok = trimmed[7..].trim();
            if !tok.is_empty() {
                return Some(tok.to_string());
            }
        }
    }
    headers
        .get(PROXY_KEY_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

#[derive(Clone)]
pub struct ProxyState {
    pub engine: Arc<Mutex<ModelGatewayEngine>>,
    pub default_provider: ProviderKind,
    pub default_model: String,
    pub api_key_digest: Option<[u8; 32]>,
    pub backend_reply: Option<String>,
    /// Stub backend replies are strictly disabled outside explicit test mode (`DENY on miss`).
    pub allow_stub_backend_for_tests: bool,
}

#[derive(Debug, Serialize)]
pub(super) struct ProxyErrorBody {
    error: String,
    closed_walls: Vec<ClosedWall>,
}

#[derive(Debug, Deserialize)]
pub(super) struct OpenAiProxyRequest {
    model: Option<String>,
    messages: Vec<ModelMessage>,
    #[serde(default)]
    max_tokens: Option<u32>,
    #[serde(default)]
    temperature: Option<f64>,
    #[serde(default)]
    stream: bool,
}

#[derive(Debug, Deserialize)]
pub(super) struct AnthropicProxyRequest {
    model: Option<String>,
    #[serde(default)]
    system: Option<String>,
    messages: Vec<ModelMessage>,
    #[serde(default)]
    max_tokens: Option<u32>,
    #[serde(default)]
    temperature: Option<f64>,
    #[serde(default)]
    stream: bool,
}

async fn require_proxy_auth(State(state): State<ProxyState>, req: Request, next: Next) -> Response {
    let Some(expected) = state.api_key_digest else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "model gateway authentication required (DENY on miss)" })),
        )
            .into_response();
    };
    let ok = match extract_proxy_key(req.headers()) {
        Some(k) => ct_eq_proxy_digest(&proxy_key_digest(&k), &expected),
        None => false,
    };
    if !ok {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "unauthorized" })),
        )
            .into_response();
    }
    match tokio::time::timeout(PROXY_REQUEST_TIMEOUT, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => (
            StatusCode::REQUEST_TIMEOUT,
            Json(serde_json::json!({ "error": "request timed out" })),
        )
            .into_response(),
    }
}

pub fn build_proxy_router(state: ProxyState) -> Router {
    let protected = Router::new()
        .route("/v1/chat/completions", post(proxy_openai_chat))
        .route("/v1/messages", post(proxy_anthropic_messages))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_proxy_auth,
        ));
    Router::new()
        .route("/health", get(proxy_health))
        .merge(protected)
        .layer(DefaultBodyLimit::max(PROXY_MAX_BODY_BYTES))
        .with_state(state)
}

pub(super) async fn proxy_health(State(state): State<ProxyState>) -> impl IntoResponse {
    let guard = match state.engine.lock() {
        Ok(g) => g,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "ok": false, "error": "lock poisoned" })),
            );
        }
    };
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "component": "model-gateway",
            "version": "2.9.0",
            "policy_enabled": guard.policy.enabled,
            "session_active": guard.session_active,
            "spent_usd": guard.budget.spent_usd()
        })),
    )
}

fn dispatch_proxy_request(
    state: &ProxyState,
    provider: ProviderKind,
    model: &str,
    model_req: &ModelRequest,
) -> Result<(String, TokenUsage), (StatusCode, Json<serde_json::Value>)> {
    let mut guard = match state.engine.lock() {
        Ok(g) => g,
        Err(_) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": "lock poisoned" })),
            ));
        }
    };

    let estimated_micro = match guard.estimate_request_cost_micro_usd(provider, model, model_req) {
        Ok(v) => v,
        Err(e) => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e.to_string() })),
            ));
        }
    };
    let estimated_usd = estimated_micro as f64 / 1_000_000.0;

    let verdict = match guard.evaluate_request(
        provider,
        model_req,
        &state.default_model,
        Some(estimated_usd),
    ) {
        Ok(v) => v,
        Err(e) => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e.to_string() })),
            ));
        }
    };

    if !verdict.allow {
        return Err((
            StatusCode::FORBIDDEN,
            Json(
                serde_json::to_value(ProxyErrorBody {
                    error: String::from("model call denied by AEP Model Gateway"),
                    closed_walls: verdict.closed_walls,
                })
                .unwrap_or_else(|_| serde_json::json!({ "error": "denied" })),
            ),
        ));
    }

    if let Err(e) = guard.budget.reserve_micro_usd(estimated_micro) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": e.to_string() })),
        ));
    }

    let reply_text = if state.allow_stub_backend_for_tests {
        match state.backend_reply.clone() {
            Some(r) => r,
            None => {
                guard.budget.release_micro_usd(estimated_micro);
                return Err((
                    StatusCode::NOT_IMPLEMENTED,
                    Json(serde_json::json!({ "error": "no test backend reply configured" })),
                ));
            }
        }
    } else {
        guard.budget.release_micro_usd(estimated_micro);
        return Err((
            StatusCode::NOT_IMPLEMENTED,
            Json(serde_json::json!({
                "error": "no upstream model backend configured (stub replies disabled outside explicit test mode)"
            })),
        ));
    };

    let input_tokens = (model_req.joined_text().len() as u64).div_ceil(4).max(1);
    let output_tokens = (reply_text.len() as u64).div_ceil(4).max(1);
    let usage = TokenUsage {
        input_tokens,
        output_tokens,
        total_tokens: input_tokens.saturating_add(output_tokens),
    };

    let out_eval = evaluate_forbidden_rules(&reply_text, &guard.policy.forbidden);
    if !out_eval.hard.is_empty() {
        guard.settle_governed_block(provider, model, usage, 5, estimated_micro);
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "output blocked by AEP Model Gateway",
                "findings": out_eval.hard,
                "accumulated": "[REDACTED]",
                "accumulated_sha256": sha256_hex(&reply_text)
            })),
        ));
    }

    guard.settle_governed_success(provider, model, usage, 5, estimated_micro);
    Ok((reply_text, usage))
}

pub(super) async fn proxy_openai_chat(
    State(state): State<ProxyState>,
    Json(req): Json<OpenAiProxyRequest>,
) -> impl IntoResponse {
    let model = req
        .model
        .clone()
        .unwrap_or_else(|| state.default_model.clone());
    let model_req = ModelRequest {
        messages: req.messages,
        model: Some(model.clone()),
        max_tokens: req.max_tokens,
        temperature: req.temperature,
        stream: req.stream,
    };

    let (reply_text, usage) =
        match dispatch_proxy_request(&state, ProviderKind::Openai, &model, &model_req) {
            Ok(v) => v,
            Err(resp) => return resp,
        };

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "id": "aep-mg-chat",
            "object": "chat.completion",
            "model": model,
            "choices": [{
                "index": 0,
                "message": { "role": "assistant", "content": reply_text },
                "finish_reason": "stop"
            }],
            "usage": {
                "prompt_tokens": usage.input_tokens,
                "completion_tokens": usage.output_tokens,
                "total_tokens": usage.total_tokens
            }
        })),
    )
}

pub(super) async fn proxy_anthropic_messages(
    State(state): State<ProxyState>,
    Json(req): Json<AnthropicProxyRequest>,
) -> impl IntoResponse {
    let model = req
        .model
        .clone()
        .unwrap_or_else(|| state.default_model.clone());
    let mut messages = Vec::new();
    if let Some(sys) = req.system {
        messages.push(ModelMessage {
            role: String::from("system"),
            content: sys,
        });
    }
    messages.extend(req.messages);
    let model_req = ModelRequest {
        messages,
        model: Some(model.clone()),
        max_tokens: req.max_tokens,
        temperature: req.temperature,
        stream: req.stream,
    };

    let (reply_text, usage) =
        match dispatch_proxy_request(&state, ProviderKind::Anthropic, &model, &model_req) {
            Ok(v) => v,
            Err(resp) => return resp,
        };

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "id": "aep-mg-msg",
            "type": "message",
            "role": "assistant",
            "model": model,
            "content": [{ "type": "text", "text": reply_text }],
            "stop_reason": "end_turn",
            "usage": {
                "input_tokens": usage.input_tokens,
                "output_tokens": usage.output_tokens
            }
        })),
    )
}

// Golden conformance vector runner --------------------------------------------
