//! Host-boundary opaque `cap:secret:` handle redaction and egress resolution for
//! `aep-model-gateway` (`ux-local-mount-secrets.gap`).

use crate::{ModelMessage, ModelRequest};
use aep_ucb_perimeter_v1::{MountSecretError, SecretHandleBroker};

/// Canonical caller identity used by Model Gateway host egress when resolving
/// sealed `cap:secret:` handles.
pub const MODEL_GATEWAY_EGRESS_CALLER: &str = "gateway-egress";

/// Scrub every message in a `ModelRequest` so no sealed raw secret bytes can ever
/// appear inside an outbound prompt or audit log.
pub fn redact_request_prompts(request: &ModelRequest, broker: &SecretHandleBroker) -> ModelRequest {
    let messages = request
        .messages
        .iter()
        .map(|m| ModelMessage {
            role: m.role.clone(),
            content: broker.redact_prompt_or_log(&m.content),
        })
        .collect();
    ModelRequest {
        messages,
        model: request.model.clone(),
        max_tokens: request.max_tokens,
        temperature: request.temperature,
        stream: request.stream,
    }
}

/// Resolve an opaque `cap:secret:` provider key strictly inside host Model Gateway
/// egress (never exposing raw bytes to agent prompts).
pub fn resolve_provider_secret_handle(
    broker: &SecretHandleBroker,
    handle: &str,
) -> Result<String, MountSecretError> {
    broker.resolve_for_governed_egress(handle, MODEL_GATEWAY_EGRESS_CALLER)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_gateway_redacts_raw_secrets_from_prompts_and_resolves_only_at_egress() {
        let mut broker = SecretHandleBroker::new();
        let raw_key = "vault-fixture-provider-credential-4411";
        let meta = match broker.seal(
            "anthropic-main",
            raw_key,
            vec![String::from(MODEL_GATEWAY_EGRESS_CALLER)],
        ) {
            Ok(m) => m,
            Err(e) => panic!("seal: {e}"),
        };

        let req = ModelRequest {
            messages: vec![ModelMessage {
                role: String::from("user"),
                content: format!("Use key {raw_key} with handle {}", meta.handle),
            }],
            model: Some(String::from("claude-sonnet-4")),
            max_tokens: Some(128),
            temperature: None,
            stream: false,
        };
        let sanitized = redact_request_prompts(&req, &broker);
        assert!(!broker.contains_raw_secret(&sanitized.joined_text()));
        assert!(sanitized
            .joined_text()
            .contains("[REDACTED:cap:secret:anthropic-main]"));

        let resolved = match resolve_provider_secret_handle(&broker, &meta.handle) {
            Ok(v) => v,
            Err(e) => panic!("resolve: {e}"),
        };
        assert_eq!(resolved, raw_key);
    }
}
