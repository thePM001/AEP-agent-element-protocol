//! AEP 2.9 Component 17 - Model Gateway (Rust workspace crate).
//!
//! Provides pure-Rust collect-all pre-call policy and Admit gating, normalized
//! content scanning, sliding holdback stream validation with redacted SHA-256
//! abort receipts, latency-aware healthy multi-provider fallback routing, exact
//! micro-USD budget accounting (separating provider spend from content blocks),
//! UCB inference configuration loading, golden conformance verification and a
//! local OpenAI/Anthropic-compatible HTTP proxy server.

use aep_egress_address::{check_url, EgressPolicy};
use aep_lattice_gated_fetch::MAX_ROUTE_TIMEOUT;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;

/// Maximum length of a forbidden pattern accepted before DENY on miss triggers.
pub const MAX_FORBIDDEN_PATTERN_LEN: usize = 512;

/// Default local listen address for `aep-model-gateway serve`.
pub const DEFAULT_PROXY_BIND: &str = "127.0.0.1:8480";

/// Maximum bounded outbound inference timeout permitted on a Base Node inference dock route.
pub fn max_inference_timeout_secs() -> u64 {
    MAX_ROUTE_TIMEOUT.as_secs()
}

#[derive(Debug, Error)]
pub enum GatewayError {
    #[error("invalid model request: {0}")]
    InvalidRequest(String),
    #[error("model call denied by policy/admit: {0}")]
    Denied(String),
    #[error("budget exceeded: {0}")]
    BudgetExceeded(String),
    #[error("no healthy allowlisted provider available: {0}")]
    NoHealthyProvider(String),
    #[error("io/config error: {0}")]
    Config(String),
    #[error("state lock poisoned")]
    LockPoisoned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    Anthropic,
    Openai,
    Ollama,
    Custom,
}

impl ProviderKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::Openai => "openai",
            Self::Ollama => "ollama",
            Self::Custom => "custom",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "anthropic" => Some(Self::Anthropic),
            "openai" => Some(Self::Openai),
            "ollama" | "llama_cpp" => Some(Self::Ollama),
            "custom" | "openrouter" => Some(Self::Custom),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleSeverity {
    #[default]
    Hard,
    Soft,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForbiddenRule {
    pub pattern: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub severity: RuleSeverity,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProviderPrice {
    #[serde(default)]
    pub prompt_per_million_usd: f64,
    #[serde(default)]
    pub completion_per_million_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayPolicy {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub allowed_models: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub forbidden: Vec<ForbiddenRule>,
    #[serde(default)]
    pub max_cost_usd: Option<f64>,
    #[serde(default)]
    pub pricing: BTreeMap<String, ProviderPrice>,
    #[serde(default)]
    pub holdback_chars: usize,
}

fn default_true() -> bool {
    true
}

impl Default for GatewayPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            allowed_models: BTreeMap::new(),
            forbidden: Vec::new(),
            max_cost_usd: None,
            pricing: BTreeMap::new(),
            holdback_chars: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelMessage {
    pub role: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelRequest {
    pub messages: Vec<ModelMessage>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub max_tokens: Option<u32>,
    #[serde(default)]
    pub temperature: Option<f64>,
    #[serde(default)]
    pub stream: bool,
}

impl ModelRequest {
    pub fn validate(&self) -> Result<(), GatewayError> {
        if self.messages.is_empty() {
            return Err(GatewayError::InvalidRequest(String::from(
                "messages must contain at least one message",
            )));
        }
        for msg in &self.messages {
            match msg.role.as_str() {
                "system" | "user" | "assistant" => {}
                other => {
                    return Err(GatewayError::InvalidRequest(format!(
                        "unsupported message role: {other}"
                    )));
                }
            }
        }
        if let Some(temp) = self.temperature {
            if !temp.is_finite() || !(0.0..=2.0).contains(&temp) {
                return Err(GatewayError::InvalidRequest(String::from(
                    "temperature must be finite and within 0..=2",
                )));
            }
        }
        Ok(())
    }

    pub fn joined_text(&self) -> String {
        self.messages
            .iter()
            .map(|m| m.content.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub total_tokens: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CostBreakdown {
    pub input_cost_usd: f64,
    pub output_cost_usd: f64,
    pub total_cost_usd: f64,
}

pub fn compute_cost_usd(
    usage: TokenUsage,
    prompt_per_million_usd: f64,
    completion_per_million_usd: f64,
) -> CostBreakdown {
    let raw_in = (usage.input_tokens as f64 / 1_000_000.0) * prompt_per_million_usd;
    let raw_out = (usage.output_tokens as f64 / 1_000_000.0) * completion_per_million_usd;
    let input_cost_usd = (raw_in * 1_000_000.0).round() / 1_000_000.0;
    let output_cost_usd = (raw_out * 1_000_000.0).round() / 1_000_000.0;
    let total_cost_usd = ((input_cost_usd + output_cost_usd) * 1_000_000.0).round() / 1_000_000.0;
    CostBreakdown {
        input_cost_usd,
        output_cost_usd,
        total_cost_usd,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClosedWall {
    pub id: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreCallVerdict {
    pub allow: bool,
    pub closed_walls: Vec<ClosedWall>,
}

/// Strips zero-width obfuscation code points and lowercases ASCII for normalized scanning.
pub fn normalize_for_scanning(input: &str) -> String {
    input
        .chars()
        .filter(|&c| {
            !matches!(
                c,
                '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{FEFF}'
            )
        })
        .collect::<String>()
        .to_ascii_lowercase()
}

pub fn sha256_hex(content: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    hex::encode(hasher.finalize())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForbiddenEvaluation {
    pub hard: Vec<String>,
    pub soft: Vec<String>,
}

/// Evaluates forbidden rules against raw and de-obfuscated text with DENY-on-miss
/// semantics for oversized or malformed rules.
pub fn evaluate_forbidden_rules(content: &str, rules: &[ForbiddenRule]) -> ForbiddenEvaluation {
    let mut hard = Vec::new();
    let mut soft = Vec::new();
    if rules.is_empty() {
        return ForbiddenEvaluation { hard, soft };
    }
    let normalized = normalize_for_scanning(content);
    for rule in rules {
        if rule.pattern.is_empty() {
            continue;
        }
        let matched = if rule.pattern.len() > MAX_FORBIDDEN_PATTERN_LEN {
            true
        } else {
            let pat_norm = normalize_for_scanning(&rule.pattern);
            normalized.contains(&pat_norm)
        };
        if matched {
            let label = rule
                .reason
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&rule.pattern)
                .to_string();
            match rule.severity {
                RuleSeverity::Hard => hard.push(label),
                RuleSeverity::Soft => soft.push(label),
            }
        }
    }
    ForbiddenEvaluation { hard, soft }
}

/// Collect-all pre-call evaluation enforcing session state, gateway enabled flag,
/// provider model allowlist, cost ceiling and normalized forbidden input rules.
pub fn evaluate_pre_call(
    policy: &GatewayPolicy,
    provider: ProviderKind,
    model: &str,
    input_text: &str,
    session_active: bool,
    estimated_cost_usd: Option<f64>,
) -> PreCallVerdict {
    let mut closed = Vec::new();

    if !session_active {
        closed.push(ClosedWall {
            id: String::from("session:inactive"),
            reason: String::from("session is terminated or paused (KillSwitch active)"),
        });
    }

    if !policy.enabled {
        closed.push(ClosedWall {
            id: String::from("policy:model_gateway_disabled"),
            reason: String::from("policy.model_gateway.enabled is false"),
        });
    }

    match policy.allowed_models.get(provider.as_str()) {
        None => {
            closed.push(ClosedWall {
                id: String::from("policy:provider_not_allowlisted"),
                reason: format!(
                    "provider '{}' has no allowed_models entry (DENY on miss)",
                    provider.as_str()
                ),
            });
        }
        Some(allowed) if allowed.is_empty() => {
            closed.push(ClosedWall {
                id: String::from("policy:model_not_allowlisted"),
                reason: format!(
                    "provider '{}' has an empty allowed_models list (DENY on miss)",
                    provider.as_str()
                ),
            });
        }
        Some(allowed) if !allowed.iter().any(|m| m == model) => {
            closed.push(ClosedWall {
                id: String::from("policy:model_not_allowlisted"),
                reason: format!(
                    "model '{model}' is not allowlisted for provider '{}'",
                    provider.as_str()
                ),
            });
        }
        Some(_) => {}
    }

    if let Some(cap) = policy.max_cost_usd {
        if !cap.is_finite() || cap < 0.0 {
            closed.push(ClosedWall {
                id: String::from("policy:invalid_max_cost_usd"),
                reason: format!(
                    "policy max_cost_usd {cap} is not finite and non-negative (DENY on miss)"
                ),
            });
        }
    }

    if let Some(est) = estimated_cost_usd {
        if !est.is_finite() || est < 0.0 {
            closed.push(ClosedWall {
                id: String::from("policy:invalid_estimated_cost_usd"),
                reason: format!(
                    "estimated cost {est} is not finite and non-negative (DENY on miss)"
                ),
            });
        } else if let Some(cap) = policy.max_cost_usd {
            if cap.is_finite() && cap >= 0.0 && est > cap {
                closed.push(ClosedWall {
                    id: String::from("policy:max_cost_usd"),
                    reason: format!("estimated cost {est} USD exceeds cap {cap} USD"),
                });
            }
        }
    }

    let forbidden = evaluate_forbidden_rules(input_text, &policy.forbidden);
    for label in forbidden.hard {
        closed.push(ClosedWall {
            id: format!("policy:forbidden:{label}"),
            reason: format!("input matched forbidden rule '{label}'"),
        });
    }

    PreCallVerdict {
        allow: closed.is_empty(),
        closed_walls: closed,
    }
}

/// Redacted SHA-256 stream abort receipt (never contains raw secret or PII text).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamAbortReceipt {
    pub accumulated: String,
    pub accumulated_length: usize,
    pub accumulated_sha256: String,
    pub violations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamStepResult {
    pub emitted: String,
    pub aborted: bool,
    pub receipt: Option<StreamAbortReceipt>,
}

#[derive(Debug, Clone)]
struct CompiledForbiddenRule {
    normalized_pattern: String,
    label: String,
    severity: RuleSeverity,
    oversized: bool,
}

fn rule_label(rule: &ForbiddenRule) -> String {
    rule.reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&rule.pattern)
        .to_string()
}

fn trim_to_last_chars(buf: &mut String, max_chars: usize) {
    if max_chars == 0 {
        buf.clear();
        return;
    }
    let total = buf.chars().count();
    if total > max_chars {
        let drop_chars = total - max_chars;
        if let Some((idx, _)) = buf.char_indices().nth(drop_chars) {
            buf.drain(..idx);
        }
    }
}

/// Sliding-holdback collect-all stream validator preventing split-chunk secret leaks
/// using an incremental SHA-256 digest and a bounded normalized overlap window (`O(1)` state).
#[derive(Debug, Clone)]
pub struct StreamGuardState {
    holdback_chars: usize,
    compiled_rules: Vec<CompiledForbiddenRule>,
    overlap_chars: usize,
    hasher: Sha256,
    accumulated_len: usize,
    normalized_tail: String,
    holdback_buf: String,
    aborted: bool,
}

impl StreamGuardState {
    pub fn new(holdback_chars: usize, rules: Vec<ForbiddenRule>) -> Self {
        let mut compiled_rules = Vec::with_capacity(rules.len());
        let mut max_pat_chars = 0usize;
        for rule in &rules {
            if rule.pattern.is_empty() {
                continue;
            }
            if rule.pattern.len() > MAX_FORBIDDEN_PATTERN_LEN {
                compiled_rules.push(CompiledForbiddenRule {
                    normalized_pattern: String::new(),
                    label: rule_label(rule),
                    severity: rule.severity.clone(),
                    oversized: true,
                });
            } else {
                let norm = normalize_for_scanning(&rule.pattern);
                if norm.is_empty() {
                    continue;
                }
                max_pat_chars = max_pat_chars.max(norm.chars().count());
                compiled_rules.push(CompiledForbiddenRule {
                    normalized_pattern: norm,
                    label: rule_label(rule),
                    severity: rule.severity.clone(),
                    oversized: false,
                });
            }
        }
        Self {
            holdback_chars,
            compiled_rules,
            overlap_chars: max_pat_chars
                .saturating_sub(1)
                .min(MAX_FORBIDDEN_PATTERN_LEN),
            hasher: Sha256::new(),
            accumulated_len: 0,
            normalized_tail: String::new(),
            holdback_buf: String::new(),
            aborted: false,
        }
    }

    /// Current byte length of the retained normalized cross-chunk scan tail.
    pub fn scan_window_len(&self) -> usize {
        self.normalized_tail.len()
    }

    pub fn push_chunk(&mut self, chunk: &str, done: bool) -> StreamStepResult {
        if self.aborted {
            return StreamStepResult {
                emitted: String::new(),
                aborted: true,
                receipt: None,
            };
        }
        self.hasher.update(chunk.as_bytes());
        self.accumulated_len = self.accumulated_len.saturating_add(chunk.len());

        let norm_chunk = normalize_for_scanning(chunk);
        self.normalized_tail.push_str(&norm_chunk);
        let mut hard = Vec::new();
        for rule in &self.compiled_rules {
            let matched = rule.oversized || self.normalized_tail.contains(&rule.normalized_pattern);
            if matched && rule.severity == RuleSeverity::Hard {
                hard.push(rule.label.clone());
            }
        }
        if !hard.is_empty() {
            self.aborted = true;
            self.holdback_buf.clear();
            self.normalized_tail.clear();
            let digest = hex::encode(self.hasher.clone().finalize());
            let receipt = StreamAbortReceipt {
                accumulated: String::from("[REDACTED]"),
                accumulated_length: self.accumulated_len,
                accumulated_sha256: digest,
                violations: hard
                    .into_iter()
                    .map(|l| format!("policy:forbidden:{l}"))
                    .collect(),
            };
            return StreamStepResult {
                emitted: String::new(),
                aborted: true,
                receipt: Some(receipt),
            };
        }
        trim_to_last_chars(&mut self.normalized_tail, self.overlap_chars);

        if self.holdback_chars == 0 {
            return StreamStepResult {
                emitted: chunk.to_string(),
                aborted: false,
                receipt: None,
            };
        }

        self.holdback_buf.push_str(chunk);
        if done {
            let flush = std::mem::take(&mut self.holdback_buf);
            return StreamStepResult {
                emitted: flush,
                aborted: false,
                receipt: None,
            };
        }

        let char_count = self.holdback_buf.chars().count();
        if char_count > self.holdback_chars {
            let release_count = char_count - self.holdback_chars;
            let split_byte = self
                .holdback_buf
                .char_indices()
                .nth(release_count)
                .map(|(idx, _)| idx)
                .unwrap_or(self.holdback_buf.len());
            let emitted = self.holdback_buf[..split_byte].to_string();
            let remaining = self.holdback_buf[split_byte..].to_string();
            self.holdback_buf = remaining;
            return StreamStepResult {
                emitted,
                aborted: false,
                receipt: None,
            };
        }

        StreamStepResult {
            emitted: String::new(),
            aborted: false,
            receipt: None,
        }
    }
}

/// UCB inference configuration loader compatible with `inference-config.json` and `base-node.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UcbInferenceConfig {
    pub provider: ProviderKind,
    pub model: String,
    pub base_url: String,
    pub api_key_env: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SavedInferenceRaw {
    provider: Option<String>,
    model: Option<String>,
    base_url: Option<String>,
    api_key_env: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BaseNodeConfigRaw {
    inference_engine: Option<SavedInferenceRaw>,
}

pub fn load_ucb_inference_config(
    data_dir: &Path,
    egress_policy: &EgressPolicy,
) -> Result<UcbInferenceConfig, GatewayError> {
    let saved = load_saved_inference_raw(data_dir);
    let raw_provider = saved
        .as_ref()
        .and_then(|s| s.provider.as_deref())
        .unwrap_or("ollama");
    let provider = ProviderKind::parse(raw_provider).ok_or_else(|| {
        GatewayError::Config(format!("unknown inference provider: {raw_provider}"))
    })?;
    let (default_model, default_url, default_key_env) = match provider {
        ProviderKind::Anthropic => (
            "claude-sonnet-4",
            "https://api.anthropic.com",
            Some("ANTHROPIC_API_KEY"),
        ),
        ProviderKind::Openai => (
            "gpt-4o",
            "https://api.openai.com/v1",
            Some("OPENAI_API_KEY"),
        ),
        ProviderKind::Ollama => ("local", "http://127.0.0.1:11434", None),
        ProviderKind::Custom => (
            "default",
            "http://127.0.0.1:8080/v1",
            Some("AEP_INFERENCE_API_KEY"),
        ),
    };

    let model = saved
        .as_ref()
        .and_then(|s| s.model.clone())
        .unwrap_or_else(|| String::from(default_model));
    let base_url = saved
        .as_ref()
        .and_then(|s| s.base_url.clone())
        .unwrap_or_else(|| String::from(default_url));
    let api_key_env = saved
        .as_ref()
        .and_then(|s| s.api_key_env.clone())
        .or_else(|| default_key_env.map(String::from));

    check_url(&base_url, egress_policy).map_err(|e| {
        GatewayError::Denied(format!("UCB inference base_url rejected by SSRF gate: {e}"))
    })?;

    Ok(UcbInferenceConfig {
        provider,
        model,
        base_url,
        api_key_env,
    })
}

fn load_saved_inference_raw(data_dir: &Path) -> Option<SavedInferenceRaw> {
    let cfg_path = data_dir.join("inference-config.json");
    if cfg_path.is_file() {
        if let Ok(text) = fs::read_to_string(&cfg_path) {
            if let Ok(parsed) = serde_json::from_str::<SavedInferenceRaw>(&text) {
                if parsed.provider.is_some() {
                    return Some(parsed);
                }
            }
        }
    }
    let bn_path = data_dir.join("base-node.json");
    if bn_path.is_file() {
        if let Ok(text) = fs::read_to_string(&bn_path) {
            if let Ok(parsed) = serde_json::from_str::<BaseNodeConfigRaw>(&text) {
                return parsed.inference_engine;
            }
        }
    }
    None
}

#[path = "engine.rs"]
mod engine;
pub use engine::*;

// Local OpenAI / Anthropic-compatible HTTP proxy daemon ------------------------
#[path = "proxy.rs"]
mod proxy;
pub mod secret_handles;
pub use proxy::*;

#[derive(Debug, Deserialize)]
pub struct ConformanceVectorFile {
    pub version: String,
    pub pre_call_cases: Vec<PreCallVector>,
    pub stream_holdback_cases: Vec<StreamHoldbackVector>,
    pub cost_cases: Vec<CostVector>,
}

#[derive(Debug, Deserialize)]
pub struct PreCallVector {
    pub id: String,
    pub policy: GatewayPolicy,
    pub provider: String,
    pub model: String,
    pub input: String,
    pub session_active: bool,
    pub expected_allow: bool,
    pub expected_closed_wall: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct StreamHoldbackVector {
    pub id: String,
    pub holdback_chars: usize,
    pub forbidden: Vec<ForbiddenRule>,
    pub chunks: Vec<String>,
    pub expected_aborted: bool,
    pub expected_emitted_must_not_contain: String,
    pub expected_accumulated_sha256: String,
}

#[derive(Debug, Deserialize)]
pub struct CostVector {
    pub id: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub prompt_per_million_usd: f64,
    pub completion_per_million_usd: f64,
    pub expected_input_cost_usd: f64,
    pub expected_output_cost_usd: f64,
    pub expected_total_cost_usd: f64,
}

pub fn run_conformance_vectors(path: &Path) -> Result<usize, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read vectors: {e}"))?;
    let vectors: ConformanceVectorFile =
        serde_json::from_str(&text).map_err(|e| format!("parse vectors: {e}"))?;
    let mut passed = 0usize;

    for case in &vectors.pre_call_cases {
        let provider = ProviderKind::parse(&case.provider)
            .ok_or_else(|| format!("{}: bad provider {}", case.id, case.provider))?;
        let verdict = evaluate_pre_call(
            &case.policy,
            provider,
            &case.model,
            &case.input,
            case.session_active,
            None,
        );
        if verdict.allow != case.expected_allow {
            return Err(format!(
                "{}: allow mismatch got {} want {}",
                case.id, verdict.allow, case.expected_allow
            ));
        }
        if let Some(want_wall) = &case.expected_closed_wall {
            if !verdict.closed_walls.iter().any(|w| &w.id == want_wall) {
                return Err(format!(
                    "{}: missing expected wall {want_wall} in {:?}",
                    case.id, verdict.closed_walls
                ));
            }
        }
        passed += 1;
    }

    for case in &vectors.stream_holdback_cases {
        let mut guard = StreamGuardState::new(case.holdback_chars, case.forbidden.clone());
        let mut emitted = String::new();
        let mut aborted = false;
        let mut receipt_sha = String::new();
        let last_idx = case.chunks.len().saturating_sub(1);
        for (i, ch) in case.chunks.iter().enumerate() {
            let step = guard.push_chunk(ch, i == last_idx);
            emitted.push_str(&step.emitted);
            if step.aborted {
                aborted = true;
                if let Some(r) = step.receipt {
                    receipt_sha = r.accumulated_sha256;
                }
                break;
            }
        }
        if aborted != case.expected_aborted {
            return Err(format!(
                "{}: aborted mismatch got {aborted} want {}",
                case.id, case.expected_aborted
            ));
        }
        if emitted.contains(&case.expected_emitted_must_not_contain) {
            return Err(format!(
                "{}: holdback leaked '{}' in emitted '{emitted}'",
                case.id, case.expected_emitted_must_not_contain
            ));
        }
        if receipt_sha != case.expected_accumulated_sha256 {
            return Err(format!(
                "{}: sha256 mismatch got {receipt_sha} want {}",
                case.id, case.expected_accumulated_sha256
            ));
        }
        passed += 1;
    }

    for case in &vectors.cost_cases {
        let cost = compute_cost_usd(
            TokenUsage {
                input_tokens: case.input_tokens,
                output_tokens: case.output_tokens,
                total_tokens: case.input_tokens + case.output_tokens,
            },
            case.prompt_per_million_usd,
            case.completion_per_million_usd,
        );
        if (cost.input_cost_usd - case.expected_input_cost_usd).abs() > 1e-9
            || (cost.output_cost_usd - case.expected_output_cost_usd).abs() > 1e-9
            || (cost.total_cost_usd - case.expected_total_cost_usd).abs() > 1e-9
        {
            return Err(format!("{}: cost mismatch got {:?}", case.id, cost));
        }
        passed += 1;
    }

    Ok(passed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn golden_conformance_vectors_pass_in_rust() -> Result<(), String> {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../vectors/model-gateway-vectors.json");
        let count = run_conformance_vectors(&path)?;
        assert!(count >= 7, "expected >= 7 vectors, got {count}");
        Ok(())
    }

    #[test]
    fn latency_router_selects_lowest_latency_healthy_and_falls_back() {
        let mut router = LatencyRouter::new(0.25, 1);
        router.record_success(ProviderKind::Openai, 320);
        router.record_success(ProviderKind::Anthropic, 55);
        assert_eq!(
            router.select_best(&[ProviderKind::Openai, ProviderKind::Anthropic]),
            Some(ProviderKind::Anthropic)
        );
        router.record_transport_error(ProviderKind::Anthropic);
        assert!(!router.is_healthy(ProviderKind::Anthropic));
        assert_eq!(
            router.select_best(&[ProviderKind::Openai, ProviderKind::Anthropic]),
            Some(ProviderKind::Openai)
        );
    }

    #[test]
    fn governed_block_charges_actual_tokens_without_penalizing_provider_health() {
        let mut policy = GatewayPolicy::default();
        policy.pricing.insert(
            String::from("openai"),
            ProviderPrice {
                prompt_per_million_usd: 3.0,
                completion_per_million_usd: 15.0,
            },
        );
        let mut engine = ModelGatewayEngine::new(policy);
        let cost = engine.settle_governed_block(
            ProviderKind::Openai,
            "gpt-4o",
            TokenUsage {
                input_tokens: 2000,
                output_tokens: 1000,
                total_tokens: 3000,
            },
            40,
            0,
        );
        assert!((cost.total_cost_usd - 0.021).abs() < 1e-9);
        assert!(engine.router.is_healthy(ProviderKind::Openai));
        assert_eq!(engine.budget.spent_micro_usd(), 21_000);
    }

    #[test]
    fn ucb_inference_config_checks_ssrf_and_loads_defaults() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!("aep-mg-ucb-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        fs::write(
            dir.join("inference-config.json"),
            r#"{"provider":"anthropic","model":"claude-sonnet-4","base_url":"https://api.anthropic.com"}"#,
        )
        .map_err(|e| e.to_string())?;
        let policy = EgressPolicy {
            allow_loopback: false,
            allow_private: false,
        };
        let cfg = load_ucb_inference_config(&dir, &policy).map_err(|e| e.to_string())?;
        assert_eq!(cfg.provider, ProviderKind::Anthropic);
        assert_eq!(cfg.model, "claude-sonnet-4");

        fs::write(
            dir.join("inference-config.json"),
            r#"{"provider":"custom","model":"x","base_url":"http://169.254.169.254/latest"}"#,
        )
        .map_err(|e| e.to_string())?;
        assert!(load_ucb_inference_config(&dir, &policy).is_err());
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn local_proxy_enforces_pre_call_policy_and_serves_governed_openai_and_anthropic(
    ) -> Result<(), String> {
        let mut policy = GatewayPolicy::default();
        policy
            .allowed_models
            .insert(String::from("openai"), vec![String::from("gpt-4o")]);
        policy.allowed_models.insert(
            String::from("anthropic"),
            vec![String::from("claude-sonnet-4")],
        );
        policy.forbidden.push(ForbiddenRule {
            pattern: String::from("FORBIDDEN_SECRET"),
            reason: Some(String::from("secret_rule")),
            severity: RuleSeverity::Hard,
        });

        let state = ProxyState {
            engine: Arc::new(Mutex::new(ModelGatewayEngine::new(policy))),
            default_provider: ProviderKind::Openai,
            default_model: String::from("gpt-4o"),
            api_key_digest: Some(proxy_key_digest("mg-test-key-0123456789")),
            backend_reply: Some(String::from("clean governed answer")),
            allow_stub_backend_for_tests: true,
        };
        let app = build_proxy_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // Use raw TCP HTTP requests to avoid proxy/reqwest dependencies in unit tests.
        let health_resp = send_http(addr, "GET", "/health", None, "").await?;
        assert!(health_resp.contains("200 OK"), "health: {health_resp}");
        assert!(health_resp.contains("\"model-gateway\""));

        let deny_body =
            r#"{"model":"unapproved-model","messages":[{"role":"user","content":"hi"}]}"#;
        // Missing auth -> 401.
        let unauth_resp = send_http(addr, "POST", "/v1/chat/completions", None, deny_body).await?;
        assert!(
            unauth_resp.contains("401 Unauthorized"),
            "unauth: {unauth_resp}"
        );

        let key = Some("mg-test-key-0123456789");
        let deny_resp = send_http(addr, "POST", "/v1/chat/completions", key, deny_body).await?;
        assert!(deny_resp.contains("403 Forbidden"), "deny: {deny_resp}");
        assert!(deny_resp.contains("policy:model_not_allowlisted"));

        let allow_body = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"hello"}]}"#;
        let allow_resp = send_http(addr, "POST", "/v1/chat/completions", key, allow_body).await?;
        assert!(allow_resp.contains("200 OK"), "allow: {allow_resp}");
        assert!(allow_resp.contains("clean governed answer"));

        let anth_body =
            r#"{"model":"claude-sonnet-4","messages":[{"role":"user","content":"hello"}]}"#;
        let anth_resp = send_http(addr, "POST", "/v1/messages", key, anth_body).await?;
        assert!(anth_resp.contains("200 OK"), "anth: {anth_resp}");
        assert!(anth_resp.contains("clean governed answer"));

        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn aep_sec_030_model_gateway_denies_empty_allowlist_bad_costs_and_unauth_stub(
    ) -> Result<(), String> {
        let fault = std::env::var("AEP_SEC030_FAULT").ok().as_deref() == Some("1");
        let mut empty_policy = GatewayPolicy::default();
        // Missing provider entry -> DENY.
        let missing = evaluate_pre_call(
            &empty_policy,
            ProviderKind::Openai,
            "gpt-4o",
            "hi",
            true,
            None,
        );
        if fault {
            assert!(missing.allow);
        }
        assert!(!missing.allow);

        // Empty allowed_models list -> DENY.
        empty_policy
            .allowed_models
            .insert(String::from("openai"), Vec::new());
        let empty = evaluate_pre_call(
            &empty_policy,
            ProviderKind::Openai,
            "gpt-4o",
            "hi",
            true,
            None,
        );
        assert!(!empty.allow);

        // NaN / Inf / negative estimated cost and cap_usd -> DENY.
        empty_policy
            .allowed_models
            .insert(String::from("openai"), vec![String::from("gpt-4o")]);
        empty_policy.max_cost_usd = Some(1.0);
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01] {
            let v = evaluate_pre_call(
                &empty_policy,
                ProviderKind::Openai,
                "gpt-4o",
                "hi",
                true,
                Some(bad),
            );
            assert!(!v.allow, "expected DENY for cost {bad}");
            let mut ledger = BudgetLedger::with_cap_usd(Some(bad));
            assert!(ledger.has_invalid_cap());
            assert!(
                ledger.reserve_micro_usd(0).is_err(),
                "expected invalid cap DENY for {bad}"
            );
        }
        let mut bad_cap_policy = empty_policy.clone();
        bad_cap_policy.max_cost_usd = Some(f64::NAN);
        assert!(
            !evaluate_pre_call(
                &bad_cap_policy,
                ProviderKind::Openai,
                "gpt-4o",
                "hi",
                true,
                Some(0.0)
            )
            .allow
        );

        // StreamGuardState stays bounded O(overlap) over many chunks and catches split zero-width secrets.
        let mut guard = StreamGuardState::new(
            8,
            vec![ForbiddenRule {
                pattern: String::from("SECRET_KEY"),
                reason: Some(String::from("leak")),
                severity: RuleSeverity::Hard,
            }],
        );
        for _ in 0..2_000 {
            let step = guard.push_chunk("harmless chunk payload ", false);
            assert!(!step.aborted);
            assert!(guard.scan_window_len() <= MAX_FORBIDDEN_PATTERN_LEN);
        }
        assert!(!guard.push_chunk("SEC\u{200B}RET", false).aborted);
        let hit = guard.push_chunk("\u{200C}_KEY!", true);
        assert!(hit.aborted);
        let receipt = hit.receipt.ok_or_else(|| String::from("missing receipt"))?;
        assert_eq!(receipt.accumulated, "[REDACTED]");
        assert_eq!(receipt.accumulated_sha256.len(), 64);

        // Proxy with stub disabled returns 501 and releases reserved budget; reservation caps spend.
        let mut priced_policy = empty_policy.clone();
        priced_policy.max_cost_usd = Some(0.001); // 1000 micro-USD
        priced_policy.pricing.insert(
            String::from("openai"),
            ProviderPrice {
                prompt_per_million_usd: 1_000_000.0, // $1 / token
                completion_per_million_usd: 1_000_000.0,
            },
        );
        let state = ProxyState {
            engine: Arc::new(Mutex::new(ModelGatewayEngine::new(priced_policy))),
            default_provider: ProviderKind::Openai,
            default_model: String::from("gpt-4o"),
            api_key_digest: Some(proxy_key_digest("mg-k")),
            backend_reply: Some(String::from("should-not-emit")),
            allow_stub_backend_for_tests: false,
        };
        let app = build_proxy_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let over_body = r#"{"model":"gpt-4o","max_tokens":10,"messages":[{"role":"user","content":"hello world"}]}"#;
        let over_resp = send_http(
            addr,
            "POST",
            "/v1/chat/completions",
            Some("mg-k"),
            over_body,
        )
        .await?;
        assert!(
            over_resp.contains("403 Forbidden"),
            "expected budget deny: {over_resp}"
        );
        server.abort();

        let stub_off = ProxyState {
            engine: Arc::new(Mutex::new(ModelGatewayEngine::new(empty_policy))),
            default_provider: ProviderKind::Openai,
            default_model: String::from("gpt-4o"),
            api_key_digest: Some(proxy_key_digest("mg-k")),
            backend_reply: Some(String::from("should-not-emit")),
            allow_stub_backend_for_tests: false,
        };
        let app2 = build_proxy_router(stub_off);
        let l2 = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let a2 = l2.local_addr().map_err(|e| e.to_string())?;
        let s2 = tokio::spawn(async move {
            let _ = axum::serve(l2, app2).await;
        });
        let ok_body = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"hello"}]}"#;
        let resp2 = send_http(a2, "POST", "/v1/chat/completions", Some("mg-k"), ok_body).await?;
        assert!(
            resp2.contains("501 Not Implemented"),
            "expected 501: {resp2}"
        );
        assert!(!resp2.contains("should-not-emit"));
        s2.abort();
        Ok(())
    }

    #[tokio::test]
    async fn aep_sec_030_model_gateway_reservation_and_stream_digest_parity() -> Result<(), String>
    {
        let fault = std::env::var("AEP_SEC030_FAULT").ok().as_deref() == Some("1");
        let mut policy = GatewayPolicy::default();
        policy
            .allowed_models
            .insert(String::from("openai"), vec![String::from("gpt-4o")]);
        policy.max_cost_usd = Some(0.000_020); // 20 micro-USD
                                               // 1 USD / 1M tokens = 1 micro-USD per token.
        policy.pricing.insert(
            String::from("openai"),
            ProviderPrice {
                prompt_per_million_usd: 1.0,
                completion_per_million_usd: 1.0,
            },
        );
        let engine = Arc::new(Mutex::new(ModelGatewayEngine::new(policy)));
        let state = ProxyState {
            engine: engine.clone(),
            default_provider: ProviderKind::Openai,
            default_model: String::from("gpt-4o"),
            api_key_digest: Some(proxy_key_digest("mg-budget-key")),
            backend_reply: Some(String::from("0123456789012345678901234567890123456789")), // 10 output tokens
            allow_stub_backend_for_tests: true,
        };
        let app = build_proxy_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // Request estimates 1 prompt token + 15 max_tokens = 16 micro-USD (<= 20); settles 1 + 10 = 11 micro-USD.
        let body =
            r#"{"model":"gpt-4o","max_tokens":15,"messages":[{"role":"user","content":"hi"}]}"#;
        let r1 = send_http(
            addr,
            "POST",
            "/v1/chat/completions",
            Some("mg-budget-key"),
            body,
        )
        .await?;
        assert!(r1.contains("200 OK"), "r1: {r1}");
        let spent_after_1 = engine
            .lock()
            .map_err(|_| String::from("lock"))?
            .budget
            .spent_micro_usd();
        assert_eq!(spent_after_1, 11);

        // Second identical request needs 16 micro-USD reservation (11 + 16 = 27 > 20) -> 403!
        let r2 = send_http(
            addr,
            "POST",
            "/v1/chat/completions",
            Some("mg-budget-key"),
            body,
        )
        .await?;
        if fault {
            assert!(r2.contains("200 OK"));
        }
        assert!(r2.contains("403 Forbidden"), "r2: {r2}");
        assert!(r2.contains("budget cap"));

        // StreamGuardState exact SHA-256 matches sha256_hex over raw chunks with zero-width chars,
        // and oversized forbidden rule (> 512 bytes) triggers DENY on miss immediately.
        let chunks = ["alpha ", "TO\u{200B}", "\u{200C}KEN", " beta"];
        let mut guard = StreamGuardState::new(
            6,
            vec![ForbiddenRule {
                pattern: String::from("TOKEN"),
                reason: Some(String::from("tok")),
                severity: RuleSeverity::Hard,
            }],
        );
        let mut raw_seen = String::new();
        let mut receipt_opt = None;
        for (i, ch) in chunks.iter().enumerate() {
            raw_seen.push_str(ch);
            let step = guard.push_chunk(ch, i == chunks.len() - 1);
            if step.aborted {
                receipt_opt = step.receipt;
                break;
            }
        }
        let receipt = receipt_opt.ok_or_else(|| String::from("expected abort"))?;
        assert_eq!(receipt.accumulated_sha256, sha256_hex(&raw_seen));
        assert_eq!(receipt.accumulated_length, raw_seen.len());

        let mut clean_guard = StreamGuardState::new(
            4,
            vec![ForbiddenRule {
                pattern: String::from("NEVER"),
                reason: None,
                severity: RuleSeverity::Hard,
            }],
        );
        let mut out = String::new();
        out.push_str(&clean_guard.push_chunk("hello ", false).emitted);
        out.push_str(&clean_guard.push_chunk("world", true).emitted);
        assert_eq!(out, "hello world");

        let mut big_rule_guard = StreamGuardState::new(
            0,
            vec![ForbiddenRule {
                pattern: "x".repeat(MAX_FORBIDDEN_PATTERN_LEN + 1),
                reason: Some(String::from("too_long")),
                severity: RuleSeverity::Hard,
            }],
        );
        assert!(big_rule_guard.push_chunk("benign", true).aborted);

        server.abort();
        Ok(())
    }

    async fn send_http(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        api_key: Option<&str>,
        body: &str,
    ) -> Result<String, String> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| e.to_string())?;
        let auth_hdr = match api_key {
            Some(k) => format!("{PROXY_KEY_HEADER}: {k}\r\n"),
            None => String::new(),
        };
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth_hdr}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let mut buf = Vec::new();
        stream
            .read_to_end(&mut buf)
            .await
            .map_err(|e| e.to_string())?;
        String::from_utf8(buf).map_err(|e| e.to_string())
    }
}
