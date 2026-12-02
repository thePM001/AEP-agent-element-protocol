//! Inference engine config resolution (resolves inference engine config).

use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct InferenceConfig {
    pub provider: String,
    pub model: String,
    pub base_url: String,
    pub api_key_env: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SavedInference {
    provider: Option<String>,
    model: Option<String>,
    base_url: Option<String>,
    api_key_env: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BaseNodeFile {
    inference_engine: Option<SavedInference>,
}

pub fn resolve_inference_config(data_dir: &Path) -> Result<InferenceConfig, String> {
    let cfg = if let Some(saved) = load_saved_config(data_dir) {
        let provider = normalize_provider(Some(saved.provider.as_deref().unwrap_or("llama_cpp")));
        let defaults = provider_defaults(&provider);
        InferenceConfig {
            provider,
            model: saved.model.unwrap_or_else(|| defaults.0.to_string()),
            base_url: saved.base_url.unwrap_or_else(|| defaults.1.to_string()),
            api_key_env: saved.api_key_env.or_else(|| defaults.2.map(str::to_string)),
        }
    } else {
        let provider = normalize_provider(
            std::env::var("AEP_SETUP_LLM_PROVIDER")
                .or_else(|_| std::env::var("AEP_INFERENCE_PROVIDER"))
                .ok()
                .as_deref(),
        );
        let defaults = provider_defaults(&provider);
        InferenceConfig {
            provider,
            model: std::env::var("AEP_SETUP_LLM_MODEL")
                .or_else(|_| std::env::var("AEP_INFERENCE_MODEL"))
                .unwrap_or_else(|_| defaults.0.to_string()),
            base_url: std::env::var("AEP_SETUP_LLM_BASE_URL")
                .or_else(|_| std::env::var("AEP_INFERENCE_BASE_URL"))
                .unwrap_or_else(|_| defaults.1.to_string()),
            api_key_env: std::env::var("AEP_SETUP_LLM_API_KEY_ENV")
                .or_else(|_| std::env::var("AEP_INFERENCE_API_KEY_ENV"))
                .ok()
                .or_else(|| defaults.2.map(str::to_string)),
        }
    };
    // SSRF gate of the egress module without a lookup. The delegation request checks the
    // addresses of the host when it resolves it and connects only to those.
    crate::egress::check_upstream_url(&cfg.base_url)
        .map_err(|e| format!("inference base_url rejected by SSRF gate: {e}"))?;
    Ok(cfg)
}

/// Allowlist for inference API key environment variable names (AEP29-UCB-002).
/// Prevents inference config from exfiltrating internal kernel keys such as
/// `AEP_DOCK_SEAL_KEY`, `AEP_ML_DSA_*` or `UCB_API_KEY`.
pub fn inference_api_key_env_allowed(env_key: &str) -> bool {
    let key = env_key.trim();
    if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return false;
    }
    if matches!(
        key,
        "ANTHROPIC_API_KEY"
            | "OPENROUTER_API_KEY"
            | "OPENAI_API_KEY"
            | "AEP_INFERENCE_API_KEY"
            | "AEP_SETUP_LLM_API_KEY"
    ) {
        return true;
    }
    crate::egress::auth_token_env_allowed(key)
}

/// Resolve the configured inference API key after verifying `api_key_env` against
/// [`inference_api_key_env_allowed`]. Refuses disallowed env names loudly (DENY on miss).
pub fn resolve_api_key_checked(
    inference: &InferenceConfig,
    data_dir: &Path,
) -> Result<Option<String>, String> {
    let Some(env_key) = inference
        .api_key_env
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    if !inference_api_key_env_allowed(env_key) {
        return Err(format!("inference api_key_env not allowlisted: {env_key}"));
    }
    if let Ok(v) = std::env::var(env_key) {
        if !v.is_empty() {
            return Ok(Some(v));
        }
    }
    Ok(read_inference_secrets(data_dir).get(env_key).cloned())
}

pub fn resolve_api_key(inference: &InferenceConfig, data_dir: &Path) -> Option<String> {
    resolve_api_key_checked(inference, data_dir).ok().flatten()
}

fn load_saved_config(data_dir: &Path) -> Option<SavedInference> {
    let config_path = data_dir.join("inference-config.json");
    if config_path.is_file() {
        if let Ok(text) = fs::read_to_string(&config_path) {
            if let Ok(parsed) = serde_json::from_str::<SavedInference>(&text) {
                if parsed.provider.is_some() {
                    return Some(parsed);
                }
            }
        }
    }
    let base_node = data_dir.join("base-node.json");
    if base_node.is_file() {
        if let Ok(text) = fs::read_to_string(&base_node) {
            if let Ok(parsed) = serde_json::from_str::<BaseNodeFile>(&text) {
                return parsed.inference_engine;
            }
        }
    }
    None
}

fn read_inference_secrets(data_dir: &Path) -> HashMap<String, String> {
    let path = data_dir.join("inference-secrets.env");
    let Ok(text) = fs::read_to_string(path) else {
        return HashMap::new();
    };
    parse_env_file(&text)
}

fn parse_env_file(content: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, value)) = trimmed.split_once('=') else {
            continue;
        };
        out.insert(key.trim().to_string(), value.trim().to_string());
    }
    out
}

fn normalize_provider(raw: Option<&str>) -> String {
    match raw.unwrap_or("llama_cpp").to_lowercase().as_str() {
        "ollama" => "llama_cpp".into(),
        "openai" => "custom".into(),
        other => other.to_string(),
    }
}

fn provider_defaults(provider: &str) -> (&'static str, &'static str, Option<&'static str>) {
    match provider {
        "anthropic" => (
            "claude-sonnet-4-20250514",
            "https://api.anthropic.com",
            Some("ANTHROPIC_API_KEY"),
        ),
        "openrouter" => (
            "anthropic/claude-sonnet-4",
            "https://openrouter.ai/api/v1",
            Some("OPENROUTER_API_KEY"),
        ),
        "custom" => (
            "default",
            "http://127.0.0.1:8080/v1",
            Some("AEP_INFERENCE_API_KEY"),
        ),
        _ => ("local", "http://127.0.0.1:8080/v1", None),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn inference_api_key_env_allowlist_blocks_internal_kernel_secrets() {
        assert!(inference_api_key_env_allowed("ANTHROPIC_API_KEY"));
        assert!(inference_api_key_env_allowed("OPENROUTER_API_KEY"));
        assert!(inference_api_key_env_allowed("OPENAI_API_KEY"));
        assert!(inference_api_key_env_allowed("AEP_INFERENCE_API_KEY"));
        assert!(inference_api_key_env_allowed("UCB_EGRESS_LLM_TOKEN"));

        for blocked in [
            "AEP_DOCK_SEAL_KEY",
            "AEP_ML_DSA_SECRET_HEX",
            "AEP_LATTICE_TLS_KEY",
            "UCB_API_KEY",
            "PATH",
            "HOME",
            "../etc/passwd",
            "",
        ] {
            assert!(!inference_api_key_env_allowed(blocked), "{blocked}");
        }

        let dir = tempfile::tempdir().unwrap();
        let bad = InferenceConfig {
            provider: "custom".into(),
            model: "m".into(),
            base_url: "https://1.1.1.1/v1".into(),
            api_key_env: Some("AEP_DOCK_SEAL_KEY".into()),
        };
        let err = resolve_api_key_checked(&bad, dir.path()).unwrap_err();
        assert!(err.contains("not allowlisted"), "{err}");
    }
}
