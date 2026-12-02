use super::*;

#[derive(Clone)]
pub struct ProxyState {
    pub engine: Arc<Mutex<ModelGatewayEngine>>,
    pub default_provider: ProviderKind,
    pub default_model: String,
    pub backend_reply: Option<String>,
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

pub fn build_proxy_router(state: ProxyState) -> Router {
    Router::new()
        .route("/health", get(proxy_health))
        .route("/v1/chat/completions", post(proxy_openai_chat))
        .route("/v1/messages", post(proxy_anthropic_messages))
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

    let mut guard = match state.engine.lock() {
        Ok(g) => g,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": "lock poisoned" })),
            );
        }
    };

    let verdict = match guard.evaluate_request(
        ProviderKind::Openai,
        &model_req,
        &state.default_model,
        None,
    ) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e.to_string() })),
            );
        }
    };

    if !verdict.allow {
        return (
            StatusCode::FORBIDDEN,
            Json(
                serde_json::to_value(ProxyErrorBody {
                    error: String::from("model call denied by AEP Model Gateway"),
                    closed_walls: verdict.closed_walls,
                })
                .unwrap_or_else(|_| serde_json::json!({ "error": "denied" })),
            ),
        );
    }

    let reply_text = state
        .backend_reply
        .clone()
        .unwrap_or_else(|| String::from("governed-ok"));
    let out_eval = evaluate_forbidden_rules(&reply_text, &guard.policy.forbidden);
    if !out_eval.hard.is_empty() {
        let usage = TokenUsage {
            input_tokens: 100,
            output_tokens: 50,
            total_tokens: 150,
        };
        guard.settle_governed_block(ProviderKind::Openai, &model, usage, 5, 0);
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "output blocked by AEP Model Gateway",
                "findings": out_eval.hard,
                "accumulated": "[REDACTED]",
                "accumulated_sha256": sha256_hex(&reply_text)
            })),
        );
    }

    guard.router.record_success(ProviderKind::Openai, 5);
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
            "usage": { "prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150 }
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

    let mut guard = match state.engine.lock() {
        Ok(g) => g,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": "lock poisoned" })),
            );
        }
    };

    let verdict = match guard.evaluate_request(
        ProviderKind::Anthropic,
        &model_req,
        &state.default_model,
        None,
    ) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e.to_string() })),
            );
        }
    };

    if !verdict.allow {
        return (
            StatusCode::FORBIDDEN,
            Json(
                serde_json::to_value(ProxyErrorBody {
                    error: String::from("model call denied by AEP Model Gateway"),
                    closed_walls: verdict.closed_walls,
                })
                .unwrap_or_else(|_| serde_json::json!({ "error": "denied" })),
            ),
        );
    }

    let reply_text = state
        .backend_reply
        .clone()
        .unwrap_or_else(|| String::from("governed-ok"));
    let out_eval = evaluate_forbidden_rules(&reply_text, &guard.policy.forbidden);
    if !out_eval.hard.is_empty() {
        let usage = TokenUsage {
            input_tokens: 100,
            output_tokens: 50,
            total_tokens: 150,
        };
        guard.settle_governed_block(ProviderKind::Anthropic, &model, usage, 5, 0);
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "output blocked by AEP Model Gateway",
                "findings": out_eval.hard,
                "accumulated": "[REDACTED]",
                "accumulated_sha256": sha256_hex(&reply_text)
            })),
        );
    }

    guard.router.record_success(ProviderKind::Anthropic, 5);
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "id": "aep-mg-msg",
            "type": "message",
            "role": "assistant",
            "model": model,
            "content": [{ "type": "text", "text": reply_text }],
            "stop_reason": "end_turn",
            "usage": { "input_tokens": 100, "output_tokens": 50 }
        })),
    )
}

// Golden conformance vector runner --------------------------------------------
