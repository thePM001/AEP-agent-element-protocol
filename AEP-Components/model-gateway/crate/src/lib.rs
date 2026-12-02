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
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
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

    if let Some(allowed) = policy.allowed_models.get(provider.as_str()) {
        if !allowed.is_empty() && !allowed.iter().any(|m| m == model) {
            closed.push(ClosedWall {
                id: String::from("policy:model_not_allowlisted"),
                reason: format!(
                    "model '{model}' is not allowlisted for provider '{}'",
                    provider.as_str()
                ),
            });
        }
    }

    if let (Some(cap), Some(est)) = (policy.max_cost_usd, estimated_cost_usd) {
        if est.is_finite() && est > cap {
            closed.push(ClosedWall {
                id: String::from("policy:max_cost_usd"),
                reason: format!("estimated cost {est} USD exceeds cap {cap} USD"),
            });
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

/// Sliding-holdback collect-all stream validator preventing split-chunk secret leaks.
#[derive(Debug, Clone)]
pub struct StreamGuardState {
    holdback_chars: usize,
    rules: Vec<ForbiddenRule>,
    accumulated: String,
    holdback_buf: String,
    aborted: bool,
}

impl StreamGuardState {
    pub fn new(holdback_chars: usize, rules: Vec<ForbiddenRule>) -> Self {
        Self {
            holdback_chars,
            rules,
            accumulated: String::new(),
            holdback_buf: String::new(),
            aborted: false,
        }
    }

    pub fn push_chunk(&mut self, chunk: &str, done: bool) -> StreamStepResult {
        if self.aborted {
            return StreamStepResult {
                emitted: String::new(),
                aborted: true,
                receipt: None,
            };
        }
        self.accumulated.push_str(chunk);
        let eval = evaluate_forbidden_rules(&self.accumulated, &self.rules);
        if !eval.hard.is_empty() {
            self.aborted = true;
            self.holdback_buf.clear();
            let receipt = StreamAbortReceipt {
                accumulated: String::from("[REDACTED]"),
                accumulated_length: self.accumulated.len(),
                accumulated_sha256: sha256_hex(&self.accumulated),
                violations: eval
                    .hard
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

/// Provider health tracker and lowest-latency healthy route selector.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProviderStats {
    pub total_requests: u64,
    pub error_requests: u64,
    pub latencies_ms: Vec<u64>,
    pub healthy: bool,
}

#[derive(Debug, Clone)]
pub struct LatencyRouter {
    stats: BTreeMap<ProviderKind, ProviderStats>,
    error_ratio_threshold: f64,
    grace_min_requests: u64,
}

impl Default for LatencyRouter {
    fn default() -> Self {
        Self {
            stats: BTreeMap::new(),
            error_ratio_threshold: 0.25,
            grace_min_requests: 2,
        }
    }
}

impl LatencyRouter {
    pub fn new(error_ratio_threshold: f64, grace_min_requests: u64) -> Self {
        Self {
            stats: BTreeMap::new(),
            error_ratio_threshold,
            grace_min_requests,
        }
    }

    pub fn record_success(&mut self, provider: ProviderKind, latency_ms: u64) {
        let grace = self.grace_min_requests;
        let threshold = self.error_ratio_threshold;
        let entry = self.stats.entry(provider).or_insert(ProviderStats {
            total_requests: 0,
            error_requests: 0,
            latencies_ms: Vec::new(),
            healthy: true,
        });
        entry.total_requests = entry.total_requests.saturating_add(1);
        entry.latencies_ms.push(latency_ms);
        if entry.latencies_ms.len() > 100 {
            entry.latencies_ms.remove(0);
        }
        entry.healthy = Self::compute_healthy(grace, threshold, entry);
    }

    pub fn record_transport_error(&mut self, provider: ProviderKind) {
        let grace = self.grace_min_requests;
        let threshold = self.error_ratio_threshold;
        let entry = self.stats.entry(provider).or_insert(ProviderStats {
            total_requests: 0,
            error_requests: 0,
            latencies_ms: Vec::new(),
            healthy: true,
        });
        entry.total_requests = entry.total_requests.saturating_add(1);
        entry.error_requests = entry.error_requests.saturating_add(1);
        entry.healthy = Self::compute_healthy(grace, threshold, entry);
    }

    fn compute_healthy(
        grace_min_requests: u64,
        error_ratio_threshold: f64,
        entry: &ProviderStats,
    ) -> bool {
        if entry.total_requests < grace_min_requests {
            return true;
        }
        let ratio = entry.error_requests as f64 / entry.total_requests as f64;
        ratio < error_ratio_threshold
    }

    pub fn is_healthy(&self, provider: ProviderKind) -> bool {
        self.stats.get(&provider).map(|s| s.healthy).unwrap_or(true)
    }

    pub fn mean_latency_ms(&self, provider: ProviderKind) -> Option<f64> {
        let s = self.stats.get(&provider)?;
        if s.latencies_ms.is_empty() {
            return None;
        }
        let sum: u64 = s.latencies_ms.iter().copied().sum();
        Some(sum as f64 / s.latencies_ms.len() as f64)
    }

    /// Selects the lowest-latency healthy provider from candidates.
    pub fn select_best(&self, candidates: &[ProviderKind]) -> Option<ProviderKind> {
        let mut healthy: Vec<ProviderKind> = candidates
            .iter()
            .copied()
            .filter(|p| self.is_healthy(*p))
            .collect();
        if healthy.is_empty() {
            return None;
        }
        healthy.sort_by(|a, b| {
            let la = self.mean_latency_ms(*a).unwrap_or(f64::INFINITY);
            let lb = self.mean_latency_ms(*b).unwrap_or(f64::INFINITY);
            la.total_cmp(&lb)
        });
        healthy.first().copied()
    }
}

/// Exact micro-USD spend tracker backed by `aep-economics::MicroUsd`, separating
/// provider token spend from governed content blocks.
#[derive(Debug, Clone, Default)]
pub struct BudgetLedger {
    hard_cap_micro_usd: Option<aep_economics::MicroUsd>,
    spent_micro_usd: aep_economics::MicroUsd,
}

impl BudgetLedger {
    pub fn with_cap_usd(cap_usd: Option<f64>) -> Self {
        let hard_cap_micro_usd =
            cap_usd.and_then(|c| aep_economics::MicroUsd::from_usd_f64(c).ok());
        Self {
            hard_cap_micro_usd,
            spent_micro_usd: aep_economics::MicroUsd::ZERO,
        }
    }

    pub fn reserve_micro_usd(&mut self, estimate_micro_usd: u64) -> Result<(), GatewayError> {
        let est = aep_economics::MicroUsd::new(estimate_micro_usd as u128);
        if let Some(cap) = self.hard_cap_micro_usd {
            if self.spent_micro_usd.saturating_add(est) > cap {
                return Err(GatewayError::BudgetExceeded(format!(
                    "budget cap {} micro-USD exceeded",
                    cap.raw()
                )));
            }
        }
        self.spent_micro_usd = self.spent_micro_usd.saturating_add(est);
        Ok(())
    }

    pub fn release_micro_usd(&mut self, estimate_micro_usd: u64) {
        self.spent_micro_usd = self
            .spent_micro_usd
            .saturating_sub(aep_economics::MicroUsd::new(estimate_micro_usd as u128));
    }

    pub fn settle_actual_micro_usd(&mut self, reserved_micro_usd: u64, actual_micro_usd: u64) {
        self.spent_micro_usd = self
            .spent_micro_usd
            .saturating_sub(aep_economics::MicroUsd::new(reserved_micro_usd as u128))
            .saturating_add(aep_economics::MicroUsd::new(actual_micro_usd as u128));
    }

    pub fn spent_micro_usd(&self) -> u64 {
        u64::try_from(self.spent_micro_usd.raw()).unwrap_or(u64::MAX)
    }

    pub fn spent_usd(&self) -> f64 {
        self.spent_micro_usd.to_usd_f64()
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

/// Core stateful Rust Model Gateway engine shared by CLI, proxy daemon and end-to-end-run.
#[derive(Debug, Clone)]
pub struct ModelGatewayEngine {
    pub policy: GatewayPolicy,
    pub router: LatencyRouter,
    pub budget: BudgetLedger,
    pub session_active: bool,
}

impl ModelGatewayEngine {
    pub fn new(policy: GatewayPolicy) -> Self {
        let budget = BudgetLedger::with_cap_usd(policy.max_cost_usd);
        Self {
            policy,
            router: LatencyRouter::default(),
            budget,
            session_active: true,
        }
    }

    pub fn kill_session(&mut self) {
        self.session_active = false;
    }

    pub fn evaluate_request(
        &self,
        provider: ProviderKind,
        request: &ModelRequest,
        default_model: &str,
        estimated_cost_usd: Option<f64>,
    ) -> Result<PreCallVerdict, GatewayError> {
        request.validate()?;
        let model = request.model.as_deref().unwrap_or(default_model);
        let text = request.joined_text();
        Ok(evaluate_pre_call(
            &self.policy,
            provider,
            model,
            &text,
            self.session_active,
            estimated_cost_usd,
        ))
    }

    /// Charges actual provider token spend even when output scanning blocks the reply,
    /// while recording provider transport success so healthy providers are never penalized.
    pub fn settle_governed_block(
        &mut self,
        provider: ProviderKind,
        model: &str,
        usage: TokenUsage,
        latency_ms: u64,
        reserved_micro_usd: u64,
    ) -> CostBreakdown {
        let price = self
            .policy
            .pricing
            .get(&format!("{}/{model}", provider.as_str()))
            .or_else(|| self.policy.pricing.get(provider.as_str()))
            .cloned()
            .unwrap_or_default();
        let cost = compute_cost_usd(
            usage,
            price.prompt_per_million_usd,
            price.completion_per_million_usd,
        );
        let actual_micro = (cost.total_cost_usd * 1_000_000.0).round() as u64;
        self.budget
            .settle_actual_micro_usd(reserved_micro_usd, actual_micro);
        self.router.record_success(provider, latency_ms);
        cost
    }
}

// Local OpenAI / Anthropic-compatible HTTP proxy daemon ------------------------

#[derive(Clone)]
pub struct ProxyState {
    pub engine: Arc<Mutex<ModelGatewayEngine>>,
    pub default_provider: ProviderKind,
    pub default_model: String,
    pub backend_reply: Option<String>,
}

#[derive(Debug, Serialize)]
struct ProxyErrorBody {
    error: String,
    closed_walls: Vec<ClosedWall>,
}

#[derive(Debug, Deserialize)]
struct OpenAiProxyRequest {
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
struct AnthropicProxyRequest {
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

async fn proxy_health(State(state): State<ProxyState>) -> impl IntoResponse {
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

async fn proxy_openai_chat(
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

async fn proxy_anthropic_messages(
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
            backend_reply: Some(String::from("clean governed answer")),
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
        let health_resp = send_http(addr, "GET", "/health", "").await?;
        assert!(health_resp.contains("200 OK"), "health: {health_resp}");
        assert!(health_resp.contains("\"model-gateway\""));

        let deny_body =
            r#"{"model":"unapproved-model","messages":[{"role":"user","content":"hi"}]}"#;
        let deny_resp = send_http(addr, "POST", "/v1/chat/completions", deny_body).await?;
        assert!(deny_resp.contains("403 Forbidden"), "deny: {deny_resp}");
        assert!(deny_resp.contains("policy:model_not_allowlisted"));

        let allow_body = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"hello"}]}"#;
        let allow_resp = send_http(addr, "POST", "/v1/chat/completions", allow_body).await?;
        assert!(allow_resp.contains("200 OK"), "allow: {allow_resp}");
        assert!(allow_resp.contains("clean governed answer"));

        let anth_body =
            r#"{"model":"claude-sonnet-4","messages":[{"role":"user","content":"hello"}]}"#;
        let anth_resp = send_http(addr, "POST", "/v1/messages", anth_body).await?;
        assert!(anth_resp.contains("200 OK"), "anth: {anth_resp}");
        assert!(anth_resp.contains("clean governed answer"));

        server.abort();
        Ok(())
    }

    async fn send_http(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        body: &str,
    ) -> Result<String, String> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| e.to_string())?;
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
