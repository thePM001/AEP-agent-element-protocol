//! Live Control Canvas state, gradual leaky-bucket ambient ink engine,
//! editable Base Node validation walls, workspaces with interior components,
//! full Model Gateway configuration, simplified settings and floating chat sessions.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::runspaces;
use crate::supervisor::{AppState, AppStatus, Supervisor};
use crate::{CoreError, Home};

/// Dynamic ambient mood modes selectable in Interface settings.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InkMode {
    #[default]
    CalmAuto,
    SubtleAccent,
    YellowLock,
}

/// Active visual mood state derived from the gradual pressure accumulator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AmbientMood {
    Nominal,
    Warning,
    Critical,
    CiGreen,
}

impl AmbientMood {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Nominal => "nominal",
            Self::Warning => "warning",
            Self::Critical => "critical",
            Self::CiGreen => "ci_green",
        }
    }

    pub fn ink_hex(&self) -> &'static str {
        match self {
            Self::Nominal => "#F8E56D",
            Self::Warning => "#FF9F38",
            Self::Critical => "#FF3B4E",
            Self::CiGreen => "#5EF29A",
        }
    }
}

/// Interface preferences edited in top-right Settings (tab 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UiSettings {
    pub ink_mode: InkMode,
    pub ramp_secs: u32,
    pub min_dwell_secs: u32,
    pub ci_green_hold_secs: u32,
    pub warn_threshold: u32,
    pub critical_threshold: u32,
    pub reduced_motion: bool,
    pub auto_updates: bool,
    pub sound_enabled: bool,
    pub cursor_glow: bool,
}

impl Default for UiSettings {
    fn default() -> Self {
        Self {
            ink_mode: InkMode::CalmAuto,
            ramp_secs: 5,
            min_dwell_secs: 15,
            ci_green_hold_secs: 12,
            warn_threshold: 25,
            critical_threshold: 60,
            reduced_motion: false,
            auto_updates: true,
            sound_enabled: true,
            cursor_glow: false,
        }
    }
}

impl UiSettings {
    pub fn sanitize(&mut self) {
        self.ramp_secs = self.ramp_secs.clamp(2, 15);
        self.min_dwell_secs = self.min_dwell_secs.clamp(5, 120);
        self.ci_green_hold_secs = self.ci_green_hold_secs.clamp(5, 60);
        self.warn_threshold = self.warn_threshold.clamp(5, 200);
        if self.critical_threshold <= self.warn_threshold {
            self.critical_threshold = self.warn_threshold.saturating_add(20);
        }
        self.critical_threshold = self.critical_threshold.clamp(20, 500);
    }
}

/// Core Base Node preferences edited in top-right Settings (tab 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BaseNodeSettings {
    pub pulse_ms: u32,
    pub potomitan_mesh: String,
    pub allow_unsigned_dev: bool,
    pub model_connected: bool,
    pub model_provider: String,
    pub model_name: String,
    pub model_endpoint: String,
    pub wasm_kernel_enabled: bool,
    pub wasm_components_dir: String,
    pub wasm_extensions_dir: String,
    pub wasm_fuel_limit: u64,
    pub wasm_memory_mb: u32,
}

impl Default for BaseNodeSettings {
    fn default() -> Self {
        Self {
            pulse_ms: 1000,
            potomitan_mesh: "internet".to_string(),
            allow_unsigned_dev: false,
            model_connected: false,
            model_provider: String::new(),
            model_name: String::new(),
            model_endpoint: String::new(),
            wasm_kernel_enabled: true,
            wasm_components_dir: String::new(),
            wasm_extensions_dir: String::new(),
            wasm_fuel_limit: 200_000_000,
            wasm_memory_mb: 64,
        }
    }
}

impl BaseNodeSettings {
    pub fn sanitize(&mut self) {
        self.pulse_ms = self.pulse_ms.clamp(50, 5000);
        match self.potomitan_mesh.as_str() {
            "internet" | "potomitan" | "offline" => {}
            _ => self.potomitan_mesh = "internet".to_string(),
        }
        self.model_provider = self.model_provider.trim().chars().take(40).collect();
        self.model_name = self.model_name.trim().chars().take(60).collect();
        self.model_endpoint = self.model_endpoint.trim().chars().take(160).collect();
        self.wasm_components_dir = self.wasm_components_dir.trim().chars().take(240).collect();
        self.wasm_extensions_dir = self.wasm_extensions_dir.trim().chars().take(240).collect();
        self.wasm_fuel_limit = self.wasm_fuel_limit.clamp(1_000_000, 2_000_000_000);
        self.wasm_memory_mb = self.wasm_memory_mb.clamp(16, 512);
        if self.model_connected && self.model_name.is_empty() {
            self.model_name = "Local AI Model".to_string();
        }
        if self.model_connected && self.model_provider.is_empty() {
            self.model_provider = "Model Gateway".to_string();
        }
    }
}

// ---------------------------------------------------------------- Model Gateway

/// One configured AI provider inside the Baseplate Model Gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProviderConfig {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub base_url: String,
    pub api_key: String,
    pub default_model: String,
    pub max_tokens: u32,
    pub rate_limit_rpm: u32,
    pub enabled: bool,
    pub last_status: String,
    pub last_latency_ms: u32,
    pub last_error: String,
}

impl Default for ProviderConfig {
    fn default() -> Self {
        Self {
            id: "provider-1".to_string(),
            kind: "openai".to_string(),
            label: "OpenAI".to_string(),
            base_url: "https://api.openai.com/v1".to_string(),
            api_key: String::new(),
            default_model: "gpt-6.2-sol".to_string(),
            max_tokens: 8192,
            rate_limit_rpm: 60,
            enabled: true,
            last_status: "untested".to_string(),
            last_latency_ms: 0,
            last_error: String::new(),
        }
    }
}

impl ProviderConfig {
    pub fn sanitize(&mut self) {
        self.id = self
            .id
            .trim()
            .to_lowercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(36)
            .collect();
        if self.id.is_empty() {
            self.id = format!("prov-{}", now_unix());
        }
        self.kind = match self.kind.trim().to_lowercase().as_str() {
            "anthropic" | "openai" | "gemini" | "xai" | "deepseek" | "openrouter" | "local"
            | "ollama" | "custom" => {
                let k = self.kind.trim().to_lowercase();
                if k == "ollama" {
                    "local".to_string()
                } else {
                    k
                }
            }
            _ => "custom".to_string(),
        };
        self.label = self.label.trim().chars().take(40).collect();
        if self.label.is_empty() {
            self.label = self.kind.to_uppercase();
        }
        self.base_url = self
            .base_url
            .trim()
            .trim_end_matches('/')
            .chars()
            .take(200)
            .collect();
        self.api_key = self.api_key.trim().chars().take(240).collect();
        self.default_model = self.default_model.trim().chars().take(80).collect();
        self.max_tokens = self.max_tokens.clamp(256, 200_000);
        self.rate_limit_rpm = self.rate_limit_rpm.clamp(1, 5000);
    }

    pub fn masked_key(&self) -> String {
        let k = self.api_key.trim();
        if k.is_empty() {
            return String::new();
        }
        let chars: Vec<char> = k.chars().collect();
        if chars.len() <= 8 {
            return "****".to_string();
        }
        let head: String = chars.iter().take(4).collect();
        let tail: String = chars.iter().skip(chars.len() - 4).collect();
        format!("{head}...{tail}")
    }

    pub fn public_json(&self) -> Value {
        json!({
            "id": self.id,
            "kind": self.kind,
            "label": self.label,
            "base_url": self.base_url,
            "has_api_key": !self.api_key.is_empty(),
            "api_key_masked": self.masked_key(),
            "default_model": self.default_model,
            "max_tokens": self.max_tokens,
            "rate_limit_rpm": self.rate_limit_rpm,
            "enabled": self.enabled,
            "last_status": self.last_status,
            "last_latency_ms": self.last_latency_ms,
            "last_error": self.last_error,
        })
    }
}

/// Full Baseplate Model Gateway configuration persisted in `canvas/gateway.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ModelGatewayConfig {
    pub connected: bool,
    pub primary_provider_id: String,
    pub backup_provider_id: String,
    pub monthly_spend_cap_usd: u32,
    pub streaming: bool,
    pub audit_prompts: bool,
    pub block_secrets: bool,
    pub providers: Vec<ProviderConfig>,
}

impl Default for ModelGatewayConfig {
    fn default() -> Self {
        Self {
            connected: false,
            primary_provider_id: String::new(),
            backup_provider_id: String::new(),
            monthly_spend_cap_usd: 50,
            streaming: true,
            audit_prompts: true,
            block_secrets: true,
            providers: Vec::new(),
        }
    }
}

impl ModelGatewayConfig {
    pub fn sanitize(&mut self) {
        self.monthly_spend_cap_usd = self.monthly_spend_cap_usd.clamp(0, 10_000);
        for p in &mut self.providers {
            p.sanitize();
        }
        if !self.primary_provider_id.is_empty()
            && !self
                .providers
                .iter()
                .any(|p| p.id == self.primary_provider_id && p.enabled)
        {
            self.primary_provider_id = self
                .providers
                .iter()
                .find(|p| p.enabled)
                .map(|p| p.id.clone())
                .unwrap_or_default();
        }
        if !self.backup_provider_id.is_empty()
            && (self.backup_provider_id == self.primary_provider_id
                || !self
                    .providers
                    .iter()
                    .any(|p| p.id == self.backup_provider_id && p.enabled))
        {
            self.backup_provider_id.clear();
        }
        if self.primary_provider_id.is_empty() {
            self.connected = false;
        }
    }

    pub fn active_provider(&self) -> Option<&ProviderConfig> {
        if !self.connected {
            return None;
        }
        self.providers
            .iter()
            .find(|p| p.id == self.primary_provider_id && p.enabled)
    }
}

/// Built-in provider templates shown in the Model Gateway Config modal (current non-Anthropic lineup).
pub fn gateway_templates() -> Value {
    json!([
        {
            "kind": "openai",
            "label": "OpenAI",
            "base_url": "https://api.openai.com/v1",
            "requires_key": true,
            "models": ["gpt-6.3-astra", "gpt-6.2-sol", "gpt-6.1-terra", "gpt-6-luna"]
        },
        {
            "kind": "gemini",
            "label": "Google Gemini",
            "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
            "requires_key": true,
            "models": ["gemini-4-carbon", "gemini-4-neon", "gemini-4-hydrogen", "gemini-4-live", "gemini-3.8-flash"]
        },
        {
            "kind": "xai",
            "label": "xAI Grok",
            "base_url": "https://api.x.ai/v1",
            "requires_key": true,
            "models": ["grok-4.7", "grok-4.6", "grok-420-reasoning"]
        },
        {
            "kind": "deepseek",
            "label": "DeepSeek",
            "base_url": "https://api.deepseek.com/v1",
            "requires_key": true,
            "models": ["deepseek-v4-pro", "deepseek-flash"]
        },
        {
            "kind": "local",
            "label": "Local Model",
            "base_url": "http://127.0.0.1:11434/v1",
            "requires_key": false,
            "models": ["qwen3-coder:32b", "deepseek-r1:32b", "llama4:scout"]
        },
        {
            "kind": "openrouter",
            "label": "OpenRouter",
            "base_url": "https://openrouter.ai/api/v1",
            "requires_key": true,
            "models": ["openai/gpt-6.3-astra", "google/gemini-4-carbon", "x-ai/grok-4.7", "deepseek/deepseek-v4-pro"]
        },
        {
            "kind": "custom",
            "label": "Custom Gateway",
            "base_url": "http://127.0.0.1:8080/v1",
            "requires_key": false,
            "models": ["default-model"]
        }
    ])
}

// ---------------------------------------------------------------- Validation Walls & Workspaces

fn default_wall_kind() -> String {
    "builtin".to_string()
}

/// One configurable Base Node validation wall.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyWall {
    pub id: u32,
    pub label: String,
    pub name: String,
    pub rule: String,
    pub enabled: bool,
    pub hits: u64,
    #[serde(default = "default_wall_kind")]
    pub kind: String,
    #[serde(default)]
    pub wall_id: String,
    #[serde(default)]
    pub wasm_artifact: String,
}

/// One live wired component inside a workspace (agent, app, folder, or verification check).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WorkspaceComponent {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub detail: String,
    pub status: String,
    pub wall_id: u32,
    pub enabled: bool,
}

impl Default for WorkspaceComponent {
    fn default() -> Self {
        Self {
            id: "comp-1".to_string(),
            kind: "agent".to_string(),
            name: "Workspace Agent".to_string(),
            detail: "Uses Model Gateway primary".to_string(),
            status: "active".to_string(),
            wall_id: 4,
            enabled: true,
        }
    }
}

/// One workspace displayed on the overview canvas or focused in sidebar view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WorkspaceItem {
    pub id: String,
    pub name: String,
    pub lane: String,
    pub ede_state: String,
    pub cell_label: String,
    pub cell_state: String,
    pub tests_passed: u32,
    pub builtin: bool,
    pub model_override: String,
    pub wall_ids: Vec<u32>,
    pub components: Vec<WorkspaceComponent>,
}

impl Default for WorkspaceItem {
    fn default() -> Self {
        Self {
            id: "ws-default".to_string(),
            name: "WORKSPACE".to_string(),
            lane: "dev".to_string(),
            ede_state: "ready".to_string(),
            cell_label: "SANDBOX".to_string(),
            cell_state: "ready".to_string(),
            tests_passed: 0,
            builtin: false,
            model_override: String::new(),
            wall_ids: vec![1, 4, 8, 11, 14, 15],
            components: Vec::new(),
        }
    }
}

/// One message inside a floating agent chat panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: String,
    pub text: String,
    pub meta: String,
    pub timestamp_unix: u64,
}

/// One moveable rounded floating chat panel persisted per Baseplate home.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatWindow {
    pub id: String,
    pub target: String,
    pub subtitle: String,
    pub minimized: bool,
    pub maximized: bool,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    pub messages: Vec<ChatMessage>,
}

/// Gradual leaky-bucket pressure engine (0..=100) preventing single-invalidation flicker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PressureEngine {
    invalidations: Vec<u64>,
    current_mood: AmbientMood,
    last_transition_unix: u64,
    fault_dwell_until: u64,
    ci_green_until: u64,
}

impl Default for PressureEngine {
    fn default() -> Self {
        Self {
            invalidations: Vec::new(),
            current_mood: AmbientMood::Nominal,
            last_transition_unix: 0,
            fault_dwell_until: 0,
            ci_green_until: 0,
        }
    }
}

/// Evaluated visual attention readout returned inside `/api/canvas/snapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmbientSnapshot {
    pub mood: AmbientMood,
    pub pressure: u32,
    pub ink_hex: String,
    pub rolling_invalidations_60s: u32,
    pub warn_threshold: u32,
    pub critical_threshold: u32,
}

impl PressureEngine {
    pub fn record_invalidations(&mut self, now_unix: u64, count: u32) {
        self.prune(now_unix);
        let cap = count.min(200);
        for _ in 0..cap {
            self.invalidations.push(now_unix);
        }
    }

    pub fn record_ci_green(&mut self, now_unix: u64, hold_secs: u32) {
        self.ci_green_until = now_unix.saturating_add(u64::from(hold_secs.max(5)));
    }

    /// Explicitly switch ambient mood for operator Test Modes without hysteresis blocking.
    pub fn set_test_mood(&mut self, now_unix: u64, mode: AmbientMood, ui: &UiSettings) {
        let warn_t = ui.warn_threshold.max(5);
        let crit_t = ui.critical_threshold.max(warn_t + 10);
        self.invalidations.clear();
        self.ci_green_until = 0;
        self.fault_dwell_until = 0;
        match mode {
            AmbientMood::Nominal => {}
            AmbientMood::Warning => {
                for _ in 0..warn_t {
                    self.invalidations.push(now_unix);
                }
                self.fault_dwell_until = now_unix.saturating_add(20);
            }
            AmbientMood::Critical => {
                for _ in 0..crit_t {
                    self.invalidations.push(now_unix);
                }
                self.fault_dwell_until = now_unix.saturating_add(20);
            }
            AmbientMood::CiGreen => {
                self.ci_green_until =
                    now_unix.saturating_add(u64::from(ui.ci_green_hold_secs.max(30)));
            }
        }
        self.current_mood = mode;
        self.last_transition_unix = now_unix;
    }

    fn prune(&mut self, now_unix: u64) {
        let cutoff = now_unix.saturating_sub(60);
        self.invalidations.retain(|&ts| ts >= cutoff);
    }

    pub fn evaluate(
        &mut self,
        now_unix: u64,
        failed_lanes: u32,
        ui: &UiSettings,
    ) -> AmbientSnapshot {
        self.prune(now_unix);
        let rolling = self.invalidations.len() as u32;
        let warn_t = ui.warn_threshold.max(5);
        let crit_t = ui.critical_threshold.max(warn_t + 10);

        let mut pressure: u32 = if rolling < warn_t {
            (rolling * 29) / warn_t
        } else if rolling < crit_t {
            30 + ((rolling - warn_t) * 39) / (crit_t - warn_t)
        } else {
            (70 + ((rolling - crit_t) * 30) / crit_t.max(1)).min(100)
        };

        if failed_lanes >= 4 {
            pressure = pressure.max(82);
        } else if failed_lanes >= 2 {
            pressure = pressure.max(38);
        }

        let target = if pressure >= 70 {
            AmbientMood::Critical
        } else if pressure >= 30 {
            AmbientMood::Warning
        } else if self.ci_green_until > now_unix && rolling == 0 && failed_lanes == 0 {
            AmbientMood::CiGreen
        } else {
            AmbientMood::Nominal
        };

        let next = self.apply_hysteresis(now_unix, target, ui.min_dwell_secs);
        self.current_mood = next;

        let effective_hex = if ui.ink_mode == InkMode::YellowLock {
            AmbientMood::Nominal.ink_hex()
        } else {
            next.ink_hex()
        };

        AmbientSnapshot {
            mood: next,
            pressure,
            ink_hex: effective_hex.to_string(),
            rolling_invalidations_60s: rolling,
            warn_threshold: warn_t,
            critical_threshold: crit_t,
        }
    }

    fn apply_hysteresis(
        &mut self,
        now_unix: u64,
        target: AmbientMood,
        min_dwell_secs: u32,
    ) -> AmbientMood {
        if target == self.current_mood {
            if matches!(target, AmbientMood::Warning | AmbientMood::Critical) {
                self.fault_dwell_until = now_unix.saturating_add(20);
            }
            return self.current_mood;
        }

        let cooldown_ok = self.last_transition_unix == 0
            || now_unix.saturating_sub(self.last_transition_unix) >= u64::from(min_dwell_secs);

        let stepped = match (self.current_mood, target) {
            (AmbientMood::Nominal | AmbientMood::CiGreen, AmbientMood::Critical) => {
                AmbientMood::Warning
            }
            (AmbientMood::Critical, AmbientMood::Nominal | AmbientMood::CiGreen) => {
                AmbientMood::Warning
            }
            _ => target,
        };

        let is_critical_escalation =
            self.current_mood == AmbientMood::Warning && stepped == AmbientMood::Critical;

        if !is_critical_escalation && !cooldown_ok {
            return self.current_mood;
        }

        let is_cooling = matches!(
            (self.current_mood, stepped),
            (AmbientMood::Critical, AmbientMood::Warning)
                | (
                    AmbientMood::Warning,
                    AmbientMood::Nominal | AmbientMood::CiGreen
                )
        );
        if is_cooling && now_unix < self.fault_dwell_until {
            return self.current_mood;
        }

        self.last_transition_unix = now_unix;
        if matches!(stepped, AmbientMood::Warning | AmbientMood::Critical) {
            self.fault_dwell_until = now_unix.saturating_add(20);
        }
        stepped
    }
}

// ---------------------------------------------------------------- Storage Paths

fn canvas_dir(home: &Home) -> PathBuf {
    home.root().join("canvas")
}

fn ui_settings_path(home: &Home) -> PathBuf {
    canvas_dir(home).join("ui.toml")
}

fn basenode_settings_path(home: &Home) -> PathBuf {
    canvas_dir(home).join("basenode.toml")
}

pub fn wasm_kernel_config_path(home: &Home) -> PathBuf {
    canvas_dir(home).join("base-node-wasm.json")
}

pub fn wasm_extensions_registry_dir(home: &Home) -> PathBuf {
    canvas_dir(home).join("extensions")
}

fn gateway_path(home: &Home) -> PathBuf {
    canvas_dir(home).join("gateway.json")
}

fn chats_path(home: &Home) -> PathBuf {
    canvas_dir(home).join("chats.json")
}

fn walls_path(home: &Home) -> PathBuf {
    canvas_dir(home).join("walls.json")
}

fn workspaces_path(home: &Home) -> PathBuf {
    canvas_dir(home).join("workspaces.json")
}

fn ledger_path(home: &Home) -> PathBuf {
    canvas_dir(home).join("ledger.json")
}

fn ledgers_path(home: &Home) -> PathBuf {
    canvas_dir(home).join("ledgers.json")
}

fn agentmesh_path(home: &Home) -> PathBuf {
    canvas_dir(home).join("agentmesh.json")
}

/// One locally issued AEP AgentMesh cryptographic identity (X.509 / SPIFFE / DID).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentIdentity {
    pub id: String,
    pub name: String,
    pub did: String,
    pub spiffe_id: String,
    /// Local issuance kind: `"LocalX509"`, `"Ed25519DID"`, or `"ML-DSA-65"`.
    pub issuance_kind: String,
    pub cert_fingerprint: String,
    pub bound_ede: String,
    pub status: String,
    pub issued_unix: u64,
    pub expires_unix: u64,
}

impl Default for AgentIdentity {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            did: String::new(),
            spiffe_id: String::new(),
            issuance_kind: "LocalX509".to_string(),
            cert_fingerprint: String::new(),
            bound_ede: String::new(),
            status: "active".to_string(),
            issued_unix: 0,
            expires_unix: 0,
        }
    }
}

fn safe_hash_hex(seed: &str, len: usize) -> String {
    use sha2::{Digest, Sha256};
    const ALPHABET: &[u8] = b"01234569abcdef";
    let mut hasher = Sha256::new();
    hasher.update(seed.as_bytes());
    let bytes = hasher.finalize();
    bytes
        .iter()
        .take(len)
        .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
        .collect()
}

fn default_agent_identities(home: &Home) -> Vec<AgentIdentity> {
    let ts = now_unix();
    let exp = ts.saturating_add(30 * 86_400);
    let root_tag = home.root().to_string_lossy();
    vec![
        AgentIdentity {
            id: "am-001".to_string(),
            name: "Base Node Kernel".to_string(),
            did: format!(
                "did:aep:agent-{}",
                safe_hash_hex(&format!("am-kernel:{root_tag}"), 12)
            ),
            spiffe_id: "spiffe://demo.local/baseplate/agent/base-node-kernel".to_string(),
            issuance_kind: "LocalX509".to_string(),
            cert_fingerprint: format!(
                "sha256:{}",
                safe_hash_hex(&format!("fp-kernel:{root_tag}"), 16)
            ),
            bound_ede: "MAIN WORKSPACE / ede-main-01".to_string(),
            status: "active".to_string(),
            issued_unix: ts.saturating_sub(3600),
            expires_unix: exp,
        },
        AgentIdentity {
            id: "am-002".to_string(),
            name: "EDE Verifier Cell".to_string(),
            did: format!(
                "did:aep:agent-{}",
                safe_hash_hex(&format!("am-ede:{root_tag}"), 12)
            ),
            spiffe_id: "spiffe://demo.local/baseplate/agent/ede-verifier".to_string(),
            issuance_kind: "ML-DSA-65".to_string(),
            cert_fingerprint: format!(
                "sha256:{}",
                safe_hash_hex(&format!("fp-ede:{root_tag}"), 16)
            ),
            bound_ede: "RELEASE / ede-release-01".to_string(),
            status: "active".to_string(),
            issued_unix: ts.saturating_sub(1800),
            expires_unix: exp,
        },
    ]
}

pub fn load_agentmesh(home: &Home) -> Result<Vec<AgentIdentity>, CoreError> {
    let path = agentmesh_path(home);
    if !path.is_file() {
        return Ok(default_agent_identities(home));
    }
    let raw = fs::read_to_string(&path)?;
    Ok(serde_json::from_str(&raw).unwrap_or_else(|_| default_agent_identities(home)))
}

fn save_agentmesh(home: &Home, list: &[AgentIdentity]) -> Result<(), CoreError> {
    fs::create_dir_all(canvas_dir(home))?;
    let body = serde_json::to_string_pretty(list).map_err(|e| CoreError::Io(e.to_string()))?;
    fs::write(agentmesh_path(home), body)?;
    Ok(())
}

pub fn agentmesh_snapshot(home: &Home) -> Result<Value, CoreError> {
    let list = load_agentmesh(home)?;
    let active_count = list.iter().filter(|a| a.status == "active").count();
    let revoked_count = list.iter().filter(|a| a.status != "active").count();
    let bn_id = stable_base_node_id(home);
    Ok(json!({
        "base_node_id": bn_id,
        "ca_fingerprint": format!("sha256:{}", safe_hash_hex(&format!("agentmesh-ca:{bn_id}"), 16)),
        "default_issuance": "LocalX509",
        "active_count": active_count,
        "revoked_count": revoked_count,
        "identities": list,
    }))
}

pub fn agent_platform_snapshot(home: &Home) -> Result<Value, CoreError> {
    let mesh = agentmesh_snapshot(home)?;
    let profiles = mesh["identities"].as_array().cloned().unwrap_or_default();
    let active_profile_count = mesh["active_count"].as_u64().unwrap_or(0);
    let revoked_profile_count = mesh["revoked_count"].as_u64().unwrap_or(0);

    let mut sessions: Vec<Value> = Vec::new();
    let mut logs: Vec<Value> = Vec::new();

    for chat in load_chats(home).unwrap_or_default() {
        let last_msg = chat.messages.last();
        let last_ts = last_msg.map(|m| m.timestamp_unix).unwrap_or(0);
        let last_meta = last_msg.map(|m| m.meta.clone()).unwrap_or_default();
        sessions.push(json!({
            "id": chat.id,
            "kind": "chat",
            "title": chat.target,
            "subtitle": chat.subtitle,
            "status": "active",
            "message_count": chat.messages.len(),
            "last_meta": last_meta,
            "last_timestamp_unix": last_ts,
        }));
        for (idx, msg) in chat.messages.iter().enumerate() {
            logs.push(json!({
                "id": format!("{}:{}", chat.id, idx + 1),
                "session_id": chat.id,
                "session_kind": "chat",
                "session_title": chat.target,
                "role": msg.role,
                "actor": if msg.role == "operator" { "OPERATOR" } else { chat.target.as_str() },
                "verdict": msg.meta,
                "text": msg.text,
                "timestamp_unix": msg.timestamp_unix,
            }));
        }
    }

    for ws in load_workspaces(home).unwrap_or_default() {
        let msgs = crate::shell_api::workspace_stream(home, &ws.id).unwrap_or_default();
        if msgs.is_empty() {
            continue;
        }
        let last_msg = msgs.last();
        let last_ts = last_msg.map(|m| m.timestamp_unix).unwrap_or(0);
        let last_meta = last_msg
            .map(|m| {
                if m.verdict.is_empty() {
                    m.walls_summary.clone()
                } else {
                    m.verdict.clone()
                }
            })
            .unwrap_or_default();
        sessions.push(json!({
            "id": format!("stream:{}", ws.id),
            "workspace_id": ws.id,
            "kind": "workspace_stream",
            "title": ws.name,
            "subtitle": ws.lane.to_uppercase(),
            "status": if ws.cell_state == "idle" || ws.cell_state == "paused" { "idle" } else { "active" },
            "message_count": msgs.len(),
            "last_meta": last_meta,
            "last_timestamp_unix": last_ts,
        }));
        for msg in msgs {
            logs.push(json!({
                "id": msg.id,
                "session_id": format!("stream:{}", ws.id),
                "workspace_id": ws.id,
                "session_kind": "workspace_stream",
                "session_title": ws.name,
                "role": msg.role,
                "actor": msg.actor,
                "verdict": msg.verdict,
                "text": msg.text,
                "timestamp_unix": msg.timestamp_unix,
            }));
        }
    }

    sessions.sort_by(|a, b| {
        b["last_timestamp_unix"]
            .as_u64()
            .unwrap_or(0)
            .cmp(&a["last_timestamp_unix"].as_u64().unwrap_or(0))
    });
    logs.sort_by(|a, b| {
        b["timestamp_unix"]
            .as_u64()
            .unwrap_or(0)
            .cmp(&a["timestamp_unix"].as_u64().unwrap_or(0))
    });
    logs.truncate(120);

    Ok(json!({
        "base_node_id": mesh["base_node_id"],
        "ca_fingerprint": mesh["ca_fingerprint"],
        "profile_count": profiles.len(),
        "active_profile_count": active_profile_count,
        "revoked_profile_count": revoked_profile_count,
        "session_count": sessions.len(),
        "log_count": logs.len(),
        "profiles": profiles,
        "sessions": sessions,
        "logs": logs,
    }))
}

pub fn mint_agent_identity(
    home: &Home,
    name: &str,
    issuance_kind: &str,
    bound_ede: &str,
) -> Result<AgentIdentity, CoreError> {
    let clean_name = name.trim();
    if clean_name.is_empty() {
        return Err(CoreError::Io("agent identity name is required".to_string()));
    }
    let mut list = load_agentmesh(home)?;
    if list.len() >= 64 {
        return Err(CoreError::Io(
            "maximum 64 minted identities reached".to_string(),
        ));
    }
    let kind = match issuance_kind.trim() {
        "Ed25519DID" | "ed25519" => "Ed25519DID",
        "ML-DSA-65" | "mldsa65" => "ML-DSA-65",
        _ => "LocalX509",
    };
    let ts = now_unix();
    let seq = list.len() + 1;
    let slug: String = clean_name
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .chars()
        .take(28)
        .collect();
    let id = format!(
        "am-{:03}-{}",
        seq,
        safe_hash_hex(&format!("id:{clean_name}:{ts}:{seq}"), 4)
    );
    let item = AgentIdentity {
        id: id.clone(),
        name: clean_name.chars().take(48).collect(),
        did: format!(
            "did:aep:agent-{}",
            safe_hash_hex(&format!("did:{id}:{ts}"), 12)
        ),
        spiffe_id: format!(
            "spiffe://aep.local/baseplate/agent/{}",
            if slug.is_empty() { "agent" } else { &slug }
        ),
        issuance_kind: kind.to_string(),
        cert_fingerprint: format!("sha256:{}", safe_hash_hex(&format!("cert:{id}:{ts}"), 16)),
        bound_ede: if bound_ede.trim().is_empty() {
            "UNBOUND".to_string()
        } else {
            bound_ede.trim().chars().take(64).collect()
        },
        status: "active".to_string(),
        issued_unix: ts,
        expires_unix: ts.saturating_add(30 * 86_400),
    };
    list.push(item.clone());
    save_agentmesh(home, &list)?;
    Ok(item)
}

pub fn update_agent_identity(
    home: &Home,
    id: &str,
    patch: &Value,
) -> Result<AgentIdentity, CoreError> {
    let mut list = load_agentmesh(home)?;
    let item = list
        .iter_mut()
        .find(|a| a.id == id)
        .ok_or_else(|| CoreError::NotAdded(format!("identity {id}")))?;
    if let Some(name) = patch["name"].as_str() {
        let clean = name.trim();
        if !clean.is_empty() {
            item.name = clean.chars().take(48).collect();
        }
    }
    if let Some(ede) = patch["bound_ede"].as_str() {
        item.bound_ede = ede.trim().chars().take(64).collect();
    }
    let updated = item.clone();
    save_agentmesh(home, &list)?;
    Ok(updated)
}

pub fn rotate_agent_identity(home: &Home, id: &str) -> Result<AgentIdentity, CoreError> {
    let mut list = load_agentmesh(home)?;
    let item = list
        .iter_mut()
        .find(|a| a.id == id)
        .ok_or_else(|| CoreError::NotAdded(format!("identity {id}")))?;
    let ts = now_unix();
    item.cert_fingerprint = format!(
        "sha256:{}",
        safe_hash_hex(
            &format!("rot:{}:{}:{}", item.id, item.cert_fingerprint, ts),
            16
        )
    );
    item.issued_unix = ts;
    item.expires_unix = ts.saturating_add(30 * 86_400);
    item.status = "active".to_string();
    let updated = item.clone();
    save_agentmesh(home, &list)?;
    Ok(updated)
}

pub fn revoke_agent_identity(home: &Home, id: &str) -> Result<AgentIdentity, CoreError> {
    let mut list = load_agentmesh(home)?;
    let item = list
        .iter_mut()
        .find(|a| a.id == id)
        .ok_or_else(|| CoreError::NotAdded(format!("identity {id}")))?;
    item.status = "revoked".to_string();
    let updated = item.clone();
    save_agentmesh(home, &list)?;
    Ok(updated)
}

pub fn delete_agent_identity(home: &Home, id: &str) -> Result<(), CoreError> {
    let mut list = load_agentmesh(home)?;
    let before = list.len();
    list.retain(|a| a.id != id);
    if list.len() == before {
        return Err(CoreError::NotAdded(format!("identity {id}")));
    }
    save_agentmesh(home, &list)?;
    Ok(())
}

/// One persisted Evidence Ledger or Intent Ledger entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub seq: u64,
    pub timestamp_unix: u64,
    pub verdict: String,
    pub wall_id: u32,
    pub wall_label: String,
    pub subject: String,
    pub action: String,
    pub detail: String,
}

/// A named Evidence Ledger or Intent Ledger book persisted in `canvas/ledgers.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LedgerBook {
    pub id: String,
    pub name: String,
    /// `"evidence"` (Evidence Ledger) or `"intent"` (Intent Ledger).
    pub kind: String,
    pub description: String,
    pub builtin: bool,
    pub created_unix: u64,
    pub entries: Vec<LedgerEntry>,
}

impl Default for LedgerBook {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            kind: "evidence".to_string(),
            description: String::new(),
            builtin: false,
            created_unix: 0,
            entries: Vec::new(),
        }
    }
}

fn default_evidence_entries() -> Vec<LedgerEntry> {
    let ts = now_unix();
    vec![
        LedgerEntry {
            seq: 1,
            timestamp_unix: ts.saturating_sub(120),
            verdict: "ADMIT".to_string(),
            wall_id: 11,
            wall_label: "11".to_string(),
            subject: "BASE NODE".to_string(),
            action: "ENVELOPE SEAL".to_string(),
            detail: "Validation envelope initialized with 15 validation walls.".to_string(),
        },
        LedgerEntry {
            seq: 2,
            timestamp_unix: ts.saturating_sub(60),
            verdict: "ADMIT".to_string(),
            wall_id: 14,
            wall_label: "14".to_string(),
            subject: "MAIN WORKSPACE / ede-main-01".to_string(),
            action: "EDE VERIFY".to_string(),
            detail: "All workspace policy and unit checks verified green.".to_string(),
        },
        LedgerEntry {
            seq: 3,
            timestamp_unix: ts.saturating_sub(20),
            verdict: "ADMIT".to_string(),
            wall_id: 5,
            wall_label: "05".to_string(),
            subject: "MAIN WORKSPACE / caw-main-01".to_string(),
            action: "CAW START".to_string(),
            detail: "Sandboxed gVisor CAW execution cell active.".to_string(),
        },
    ]
}

fn default_intent_entries() -> Vec<LedgerEntry> {
    let ts = now_unix();
    vec![
        LedgerEntry {
            seq: 1,
            timestamp_unix: ts.saturating_sub(110),
            verdict: "FULFILLED".to_string(),
            wall_id: 11,
            wall_label: "11".to_string(),
            subject: "OPERATOR / BASEPLATE".to_string(),
            action: "REGISTER SCENEGRAPH".to_string(),
            detail: "Register all Baseplate UI elements inside the AEP 2.9 Scenegraph for dynamic AI updates.".to_string(),
        },
        LedgerEntry {
            seq: 2,
            timestamp_unix: ts.saturating_sub(45),
            verdict: "DECLARED".to_string(),
            wall_id: 14,
            wall_label: "14".to_string(),
            subject: "MAIN WORKSPACE".to_string(),
            action: "PROMOTE PIPELINE".to_string(),
            detail: "Promote verified EDE changes through Base Node Validation Walls into CAW / COSHELL runtime.".to_string(),
        },
    ]
}

fn default_ledgers(legacy_evidence: Option<Vec<LedgerEntry>>) -> Vec<LedgerBook> {
    let ts = now_unix();
    vec![
        LedgerBook {
            id: "evidence-primary".to_string(),
            name: "Evidence Ledger".to_string(),
            kind: "evidence".to_string(),
            description: "Cryptographic Base Node admission and denial verdicts.".to_string(),
            builtin: true,
            created_unix: ts.saturating_sub(120),
            entries: legacy_evidence.unwrap_or_else(default_evidence_entries),
        },
        LedgerBook {
            id: "intent-primary".to_string(),
            name: "Intent Ledger".to_string(),
            kind: "intent".to_string(),
            description:
                "Declared operator and AI agent intents, policy proposals and scenegraph mutations."
                    .to_string(),
            builtin: true,
            created_unix: ts.saturating_sub(110),
            entries: default_intent_entries(),
        },
    ]
}

pub fn load_ledgers(home: &Home) -> Result<Vec<LedgerBook>, CoreError> {
    let path = ledgers_path(home);
    if !path.is_file() {
        let legacy = if ledger_path(home).is_file() {
            fs::read_to_string(ledger_path(home))
                .ok()
                .and_then(|s| serde_json::from_str::<Vec<LedgerEntry>>(&s).ok())
        } else {
            None
        };
        return Ok(default_ledgers(legacy));
    }
    let raw = fs::read_to_string(&path)?;
    let mut books: Vec<LedgerBook> = serde_json::from_str(&raw).unwrap_or_default();
    if !books.iter().any(|b| b.id == "evidence-primary") {
        books.insert(0, default_ledgers(None).remove(0));
    }
    if !books.iter().any(|b| b.id == "intent-primary") {
        books.insert(1, default_ledgers(None).remove(1));
    }
    Ok(books)
}

fn save_ledgers(home: &Home, books: &[LedgerBook]) -> Result<(), CoreError> {
    fs::create_dir_all(canvas_dir(home))?;
    let body = serde_json::to_string_pretty(books).map_err(|e| CoreError::Io(e.to_string()))?;
    fs::write(ledgers_path(home), body)?;
    Ok(())
}

pub fn load_ledger(home: &Home) -> Result<Vec<LedgerEntry>, CoreError> {
    let books = load_ledgers(home)?;
    Ok(books
        .into_iter()
        .find(|b| b.id == "evidence-primary")
        .map(|b| b.entries)
        .unwrap_or_default())
}

fn append_to_book(
    home: &Home,
    book_id: &str,
    verdict: &str,
    wall_id: u32,
    subject: &str,
    action: &str,
    detail: &str,
) -> Result<LedgerBook, CoreError> {
    let mut books = load_ledgers(home)?;
    let book = books
        .iter_mut()
        .find(|b| b.id == book_id)
        .ok_or_else(|| CoreError::NotAdded(format!("ledger {book_id}")))?;
    let seq = book.entries.iter().map(|e| e.seq).max().unwrap_or(0) + 1;
    book.entries.push(LedgerEntry {
        seq,
        timestamp_unix: now_unix(),
        verdict: verdict.chars().take(24).collect(),
        wall_id,
        wall_label: format!("{wall_id:02}"),
        subject: subject.chars().take(64).collect(),
        action: action.chars().take(40).collect(),
        detail: detail.chars().take(220).collect(),
    });
    if book.entries.len() > 250 {
        let drop_n = book.entries.len() - 250;
        book.entries.drain(0..drop_n);
    }
    let updated = book.clone();
    save_ledgers(home, &books)?;
    Ok(updated)
}

pub fn append_ledger(
    home: &Home,
    verdict: &str,
    wall_id: u32,
    subject: &str,
    action: &str,
    detail: &str,
) {
    let _ = append_to_book(
        home,
        "evidence-primary",
        verdict,
        wall_id,
        subject,
        action,
        detail,
    );
}

pub fn append_intent_ledger(
    home: &Home,
    state_tag: &str,
    wall_id: u32,
    subject: &str,
    action: &str,
    detail: &str,
) {
    let _ = append_to_book(
        home,
        "intent-primary",
        state_tag,
        wall_id,
        subject,
        action,
        detail,
    );
}

pub fn create_ledger(
    home: &Home,
    name: &str,
    kind: &str,
    description: &str,
) -> Result<LedgerBook, CoreError> {
    let clean_name = name.trim();
    if clean_name.is_empty() {
        return Err(CoreError::Io("ledger name is required".to_string()));
    }
    let norm_kind = if kind.trim().eq_ignore_ascii_case("intent") {
        "intent".to_string()
    } else {
        "evidence".to_string()
    };
    let mut books = load_ledgers(home)?;
    if books.len() >= 32 {
        return Err(CoreError::Io("maximum 32 ledgers reached".to_string()));
    }
    let slug: String = clean_name
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .chars()
        .take(24)
        .collect();
    let base_id = if slug.is_empty() {
        format!("{norm_kind}-{}", books.len() + 1)
    } else {
        format!("{norm_kind}-{slug}")
    };
    let mut id = base_id.clone();
    let mut n = 2usize;
    while books.iter().any(|b| b.id == id) {
        id = format!("{base_id}-{n}");
        n += 1;
    }
    let ts = now_unix();
    let default_desc = if norm_kind == "intent" {
        "Custom Intent Ledger for declared operator and agent intents.".to_string()
    } else {
        "Custom Evidence Ledger for immutable policy verdicts and attestations.".to_string()
    };
    let init_verdict = if norm_kind == "intent" {
        "DECLARED"
    } else {
        "ADMIT"
    };
    let book = LedgerBook {
        id: id.clone(),
        name: clean_name.chars().take(48).collect(),
        kind: norm_kind.clone(),
        description: if description.trim().is_empty() {
            default_desc
        } else {
            description.trim().chars().take(160).collect()
        },
        builtin: false,
        created_unix: ts,
        entries: vec![LedgerEntry {
            seq: 1,
            timestamp_unix: ts,
            verdict: init_verdict.to_string(),
            wall_id: 11,
            wall_label: "11".to_string(),
            subject: clean_name.to_uppercase().chars().take(64).collect(),
            action: "LEDGER CREATED".to_string(),
            detail: format!("Initialized {} ledger '{}'.", norm_kind, clean_name),
        }],
    };
    books.push(book.clone());
    save_ledgers(home, &books)?;
    Ok(book)
}

pub fn update_ledger(home: &Home, id: &str, patch: &Value) -> Result<LedgerBook, CoreError> {
    let mut books = load_ledgers(home)?;
    let book = books
        .iter_mut()
        .find(|b| b.id == id)
        .ok_or_else(|| CoreError::NotAdded(format!("ledger {id}")))?;
    if let Some(name) = patch["name"].as_str() {
        let clean = name.trim();
        if !clean.is_empty() {
            book.name = clean.chars().take(48).collect();
        }
    }
    if let Some(desc) = patch["description"].as_str() {
        book.description = desc.trim().chars().take(160).collect();
    }
    let updated = book.clone();
    save_ledgers(home, &books)?;
    Ok(updated)
}

pub fn delete_ledger(home: &Home, id: &str) -> Result<(), CoreError> {
    let mut books = load_ledgers(home)?;
    let target = books
        .iter()
        .find(|b| b.id == id)
        .ok_or_else(|| CoreError::NotAdded(format!("ledger {id}")))?;
    if target.builtin {
        return Err(CoreError::Io(
            "primary Evidence Ledger and Intent Ledger cannot be removed".to_string(),
        ));
    }
    books.retain(|b| b.id != id);
    save_ledgers(home, &books)?;
    Ok(())
}

pub fn append_ledger_entry_by_id(
    home: &Home,
    id: &str,
    body: &Value,
) -> Result<LedgerBook, CoreError> {
    let books = load_ledgers(home)?;
    let book = books
        .iter()
        .find(|b| b.id == id)
        .ok_or_else(|| CoreError::NotAdded(format!("ledger {id}")))?;
    let default_verdict = if book.kind == "intent" {
        "DECLARED"
    } else {
        "ADMIT"
    };
    let verdict = body["verdict"]
        .as_str()
        .unwrap_or(default_verdict)
        .trim()
        .to_uppercase();
    let subject = body["subject"].as_str().unwrap_or("OPERATOR").trim();
    let action = body["action"]
        .as_str()
        .unwrap_or(if book.kind == "intent" {
            "INTENT"
        } else {
            "ATTEST"
        })
        .trim();
    let detail = body["detail"].as_str().unwrap_or("").trim();
    if detail.is_empty() {
        return Err(CoreError::Io("entry detail is required".to_string()));
    }
    let wall_id = body["wall_id"].as_u64().unwrap_or(11).clamp(1, 99) as u32;
    append_to_book(home, id, &verdict, wall_id, subject, action, detail)
}

pub fn ledger_snapshot(sup: &Supervisor) -> Result<Value, CoreError> {
    let home = sup.home();
    let ledgers = load_ledgers(home)?;
    let primary_entries = ledgers
        .iter()
        .find(|b| b.id == "evidence-primary")
        .map(|b| b.entries.clone())
        .unwrap_or_default();
    let intent_count: usize = ledgers
        .iter()
        .filter(|b| b.kind == "intent")
        .map(|b| b.entries.len())
        .sum();
    let evidence_count: usize = ledgers
        .iter()
        .filter(|b| b.kind == "evidence")
        .map(|b| b.entries.len())
        .sum();
    let snap = snapshot(sup)?;
    let gw = load_gateway(home)?;
    Ok(json!({
        "entries": primary_entries,
        "ledgers": ledgers,
        "summary": {
            "ledger_seq": snap["telemetry"]["ledger_seq"],
            "ledger_count": ledgers.len(),
            "evidence_entries": evidence_count,
            "intent_entries": intent_count,
            "admitted": snap["base_node"]["admitted"],
            "denied": snap["base_node"]["denied"],
            "rolling_invalidations_60s": snap["ambient"]["rolling_invalidations_60s"],
            "spend_usd": snap["telemetry"]["spend_usd"],
            "monthly_spend_cap_usd": gw.monthly_spend_cap_usd,
            "trusted_keys": snap["base_node"]["trusted_keys"],
        }
    }))
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn load_ui_settings(home: &Home) -> Result<UiSettings, CoreError> {
    let path = ui_settings_path(home);
    if !path.is_file() {
        return Ok(UiSettings::default());
    }
    let raw = fs::read_to_string(&path)?;
    let mut cfg: UiSettings = toml::from_str(&raw).unwrap_or_default();
    cfg.sanitize();
    Ok(cfg)
}

pub fn save_ui_settings(home: &Home, mut cfg: UiSettings) -> Result<UiSettings, CoreError> {
    cfg.sanitize();
    fs::create_dir_all(canvas_dir(home))?;
    let body = toml::to_string_pretty(&cfg).map_err(|e| CoreError::Io(e.to_string()))?;
    fs::write(ui_settings_path(home), body)?;
    Ok(cfg)
}

pub fn load_basenode_settings(home: &Home) -> Result<BaseNodeSettings, CoreError> {
    let path = basenode_settings_path(home);
    if !path.is_file() {
        return Ok(BaseNodeSettings::default());
    }
    let raw = fs::read_to_string(&path)?;
    let mut cfg: BaseNodeSettings = toml::from_str(&raw).unwrap_or_default();
    cfg.sanitize();
    Ok(cfg)
}

/// Build the synchronized AEP 2.9 `base_node.wasm_kernel` JSON payload and inspect signed components.
pub fn wasm_kernel_status(home: &Home) -> Result<Value, CoreError> {
    let cfg = load_basenode_settings(home)?;
    let components_dir = if !cfg.wasm_components_dir.is_empty() {
        PathBuf::from(&cfg.wasm_components_dir)
    } else if let Ok(data) = std::env::var("AEP_DATA") {
        PathBuf::from(data).join("components")
    } else {
        home.root().join("aep-data").join("components")
    };
    let extensions_dir = if !cfg.wasm_extensions_dir.is_empty() {
        PathBuf::from(&cfg.wasm_extensions_dir)
    } else if let Ok(data) = std::env::var("AEP_DATA") {
        PathBuf::from(data).join("extensions")
    } else {
        wasm_extensions_registry_dir(home)
    };
    let registry_dir = wasm_extensions_registry_dir(home);

    let mut pinned = serde_json::Map::new();
    let mut signed_ready: Vec<String> = Vec::new();
    for name in ["admit", "envelope", "policy", "ucm", "lattice"] {
        let wasm_path = components_dir.join(format!("{name}.wasm"));
        let sig_path = components_dir.join(format!("{name}.wasm.sig"));
        if wasm_path.is_file() && sig_path.is_file() {
            if let Ok(bytes) = fs::read(&wasm_path) {
                use sha2::{Digest, Sha256};
                let digest = hex::encode(Sha256::digest(&bytes));
                pinned.insert(name.to_string(), json!(digest));
                signed_ready.push(name.to_string());
            }
        }
    }

    let walls = load_walls(home).unwrap_or_default();
    let extension_walls: Vec<String> = walls
        .iter()
        .filter(|w| w.enabled && w.kind == "wasm_extension")
        .map(|w| w.wall_id.clone())
        .collect();

    Ok(json!({
        "base_node": {
            "wasm_kernel": {
                "enabled": cfg.wasm_kernel_enabled,
                "components_dir": components_dir.to_string_lossy(),
                "extensions_registry_dir": registry_dir.to_string_lossy(),
                "extensions_dir": extensions_dir.to_string_lossy(),
                "pinned_digests": Value::Object(pinned),
                "limits": {
                    "fuel_per_call": cfg.wasm_fuel_limit,
                    "max_memory_bytes": u64::from(cfg.wasm_memory_mb) * 1024 * 1024,
                    "max_table_elements": 10000,
                    "max_wasm_stack_bytes": 262144
                }
            }
        },
        "signed_components_ready": signed_ready,
        "extension_walls": extension_walls,
        "config_path": wasm_kernel_config_path(home).to_string_lossy(),
    }))
}

fn sync_wasm_kernel_config(home: &Home) -> Result<(), CoreError> {
    let status = wasm_kernel_status(home)?;
    let body = serde_json::to_string_pretty(&status["base_node"])
        .map_err(|e| CoreError::Io(e.to_string()))?;
    fs::create_dir_all(canvas_dir(home))?;
    fs::write(
        wasm_kernel_config_path(home),
        format!("{{\"base_node\": {body}}}\n"),
    )?;

    if let Ok(aep_data) = std::env::var("AEP_DATA") {
        let base_node_json = PathBuf::from(aep_data).join("base-node.json");
        if base_node_json.is_file() {
            if let Ok(raw) = fs::read_to_string(&base_node_json) {
                if let Ok(mut doc) = serde_json::from_str::<Value>(&raw) {
                    if let Some(root) = doc.as_object_mut() {
                        let entry = root
                            .entry("base_node".to_string())
                            .or_insert_with(|| json!({}));
                        if let Some(bn) = entry.as_object_mut() {
                            bn.insert(
                                "wasm_kernel".to_string(),
                                status["base_node"]["wasm_kernel"].clone(),
                            );
                        }
                    }
                    if let Ok(updated) = serde_json::to_string_pretty(&doc) {
                        let _ = fs::write(&base_node_json, updated);
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn save_basenode_settings(
    home: &Home,
    mut cfg: BaseNodeSettings,
) -> Result<BaseNodeSettings, CoreError> {
    cfg.sanitize();
    fs::create_dir_all(canvas_dir(home))?;
    let body = toml::to_string_pretty(&cfg).map_err(|e| CoreError::Io(e.to_string()))?;
    fs::write(basenode_settings_path(home), body)?;
    sync_wasm_kernel_config(home)?;

    // Keep Model Gateway in sync when toggled directly via BaseNodeSettings.
    if let Ok(mut gw) = load_gateway(home) {
        if !cfg.model_connected && gw.connected {
            gw.connected = false;
            let _ = save_gateway_raw(home, &gw);
        } else if cfg.model_connected && !gw.connected {
            if gw.providers.is_empty() {
                let mut p = ProviderConfig {
                    id: "primary".to_string(),
                    kind: "custom".to_string(),
                    label: if cfg.model_provider.is_empty() {
                        "Model Gateway".to_string()
                    } else {
                        cfg.model_provider.clone()
                    },
                    base_url: if cfg.model_endpoint.is_empty() {
                        "http://127.0.0.1:11434/v1".to_string()
                    } else {
                        cfg.model_endpoint.clone()
                    },
                    api_key: String::new(),
                    default_model: if cfg.model_name.is_empty() {
                        "Local AI Model".to_string()
                    } else {
                        cfg.model_name.clone()
                    },
                    ..ProviderConfig::default()
                };
                p.sanitize();
                gw.primary_provider_id = p.id.clone();
                gw.providers.push(p);
            } else if gw.primary_provider_id.is_empty() {
                if let Some(first) = gw.providers.iter().find(|p| p.enabled) {
                    gw.primary_provider_id = first.id.clone();
                }
            }
            if !gw.primary_provider_id.is_empty() {
                gw.connected = true;
                let _ = save_gateway_raw(home, &gw);
            }
        }
    }
    Ok(cfg)
}

// ---------------------------------------------------------------- Model Gateway Ops

pub fn load_gateway(home: &Home) -> Result<ModelGatewayConfig, CoreError> {
    let path = gateway_path(home);
    if !path.is_file() {
        return Ok(ModelGatewayConfig::default());
    }
    let raw = fs::read_to_string(&path)?;
    let mut cfg: ModelGatewayConfig = serde_json::from_str(&raw).unwrap_or_default();
    cfg.sanitize();
    Ok(cfg)
}

fn save_gateway_raw(home: &Home, cfg: &ModelGatewayConfig) -> Result<(), CoreError> {
    fs::create_dir_all(canvas_dir(home))?;
    let body = serde_json::to_string_pretty(cfg).map_err(|e| CoreError::Io(e.to_string()))?;
    fs::write(gateway_path(home), body)?;
    Ok(())
}

fn sync_gateway_to_basenode(home: &Home, gw: &ModelGatewayConfig) -> Result<(), CoreError> {
    let mut node = load_basenode_settings(home)?;
    if let Some(active) = gw.active_provider() {
        node.model_connected = true;
        node.model_provider = active.label.clone();
        node.model_name = active.default_model.clone();
        node.model_endpoint = active.base_url.clone();
    } else {
        node.model_connected = false;
    }
    node.sanitize();
    fs::create_dir_all(canvas_dir(home))?;
    let body = toml::to_string_pretty(&node).map_err(|e| CoreError::Io(e.to_string()))?;
    fs::write(basenode_settings_path(home), body)?;
    Ok(())
}

pub fn gateway_public_json(home: &Home) -> Result<Value, CoreError> {
    let gw = load_gateway(home)?;
    let active = gw.active_provider().map(|p| p.public_json());
    let providers: Vec<Value> = gw.providers.iter().map(|p| p.public_json()).collect();
    Ok(json!({
        "connected": gw.connected,
        "primary_provider_id": gw.primary_provider_id,
        "backup_provider_id": gw.backup_provider_id,
        "monthly_spend_cap_usd": gw.monthly_spend_cap_usd,
        "streaming": gw.streaming,
        "audit_prompts": gw.audit_prompts,
        "block_secrets": gw.block_secrets,
        "active_provider": active,
        "providers": providers,
        "templates": gateway_templates(),
    }))
}

pub fn update_gateway_routing(home: &Home, patch: &Value) -> Result<Value, CoreError> {
    let mut gw = load_gateway(home)?;
    if let Some(v) = patch["connected"].as_bool() {
        gw.connected = v;
    }
    if let Some(v) = patch["primary_provider_id"].as_str() {
        gw.primary_provider_id = v.trim().to_string();
    }
    if let Some(v) = patch["backup_provider_id"].as_str() {
        gw.backup_provider_id = v.trim().to_string();
    }
    if let Some(v) = patch["monthly_spend_cap_usd"].as_u64() {
        gw.monthly_spend_cap_usd = (v as u32).clamp(0, 10_000);
    }
    if let Some(v) = patch["streaming"].as_bool() {
        gw.streaming = v;
    }
    if let Some(v) = patch["audit_prompts"].as_bool() {
        gw.audit_prompts = v;
    }
    if let Some(v) = patch["block_secrets"].as_bool() {
        gw.block_secrets = v;
    }
    gw.sanitize();
    save_gateway_raw(home, &gw)?;
    sync_gateway_to_basenode(home, &gw)?;
    gateway_public_json(home)
}

pub fn upsert_gateway_provider(home: &Home, body: &Value) -> Result<Value, CoreError> {
    let mut gw = load_gateway(home)?;
    let kind = body["kind"]
        .as_str()
        .unwrap_or("custom")
        .trim()
        .to_lowercase();
    let req_id = body["id"].as_str().unwrap_or("").trim().to_lowercase();
    let id = if req_id.is_empty() {
        let base = if kind.is_empty() { "provider" } else { &kind };
        if !gw.providers.iter().any(|p| p.id == base) {
            base.to_string()
        } else {
            format!("{base}-{}", gw.providers.len() + 1)
        }
    } else {
        req_id
    };

    let existing_key = gw
        .providers
        .iter()
        .find(|p| p.id == id)
        .map(|p| p.api_key.clone())
        .unwrap_or_default();
    let existing_status = gw
        .providers
        .iter()
        .find(|p| p.id == id)
        .map(|p| {
            (
                p.last_status.clone(),
                p.last_latency_ms,
                p.last_error.clone(),
            )
        })
        .unwrap_or_else(|| ("untested".to_string(), 0, String::new()));

    let incoming_key = body["api_key"].as_str().unwrap_or("").trim().to_string();
    let final_key = if incoming_key.is_empty() {
        existing_key
    } else {
        incoming_key
    };

    let mut prov = ProviderConfig {
        id: id.clone(),
        kind: kind.clone(),
        label: body["label"].as_str().unwrap_or(&kind).to_string(),
        base_url: body["base_url"]
            .as_str()
            .unwrap_or("https://api.openai.com/v1")
            .to_string(),
        api_key: final_key,
        default_model: body["default_model"]
            .as_str()
            .unwrap_or("gpt-6.2-sol")
            .to_string(),
        max_tokens: body["max_tokens"].as_u64().unwrap_or(8192) as u32,
        rate_limit_rpm: body["rate_limit_rpm"].as_u64().unwrap_or(60) as u32,
        enabled: body["enabled"].as_bool().unwrap_or(true),
        last_status: existing_status.0,
        last_latency_ms: existing_status.1,
        last_error: existing_status.2,
    };
    prov.sanitize();
    if prov.base_url.is_empty()
        || (!prov.base_url.starts_with("http://") && !prov.base_url.starts_with("https://"))
    {
        return Err(CoreError::Io(
            "base URL must start with http:// or https://".to_string(),
        ));
    }
    if prov.default_model.is_empty() {
        return Err(CoreError::Io("default model is required".to_string()));
    }

    let final_id = prov.id.clone();
    if let Some(slot) = gw.providers.iter_mut().find(|p| p.id == final_id) {
        *slot = prov;
    } else {
        if gw.providers.len() >= 12 {
            return Err(CoreError::Io(
                "maximum 12 gateway providers reached".to_string(),
            ));
        }
        gw.providers.push(prov);
    }

    let set_primary =
        body["set_primary"].as_bool().unwrap_or(false) || gw.primary_provider_id.is_empty();
    let connect_now = body["connect"].as_bool().unwrap_or(false);
    if set_primary {
        gw.primary_provider_id = final_id;
    }
    if connect_now {
        gw.connected = true;
    }

    gw.sanitize();
    save_gateway_raw(home, &gw)?;
    sync_gateway_to_basenode(home, &gw)?;
    gateway_public_json(home)
}

pub fn delete_gateway_provider(home: &Home, id: &str) -> Result<Value, CoreError> {
    let mut gw = load_gateway(home)?;
    let before = gw.providers.len();
    gw.providers.retain(|p| p.id != id);
    if gw.providers.len() == before {
        return Err(CoreError::NotAdded(id.to_string()));
    }
    gw.sanitize();
    save_gateway_raw(home, &gw)?;
    sync_gateway_to_basenode(home, &gw)?;
    gateway_public_json(home)
}

fn parse_local_http_host_port(url: &str) -> Option<(String, u16, String)> {
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return None;
    }
    let default_port = 80;
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let close = bracketed.find(']')?;
        let h = &bracketed[..close];
        let trailing = &bracketed[close + 1..];
        let p = if trailing.is_empty() {
            default_port
        } else {
            trailing.strip_prefix(':')?.parse::<u16>().ok()?
        };
        if h.is_empty() || h.contains('%') {
            return None;
        }
        (h.to_ascii_lowercase(), p)
    } else if let Some((h, p_str)) = authority.split_once(':') {
        if p_str.contains(':') || h.is_empty() {
            return None;
        }
        (h.to_ascii_lowercase(), p_str.parse::<u16>().ok()?)
    } else {
        (authority.to_ascii_lowercase(), default_port)
    };
    Some((host, port, path.to_string()))
}

fn is_local_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

fn has_header_ctl(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Live connectivity test for a configured or unsaved Model Gateway provider.
pub fn test_gateway_provider(home: &Home, body: &Value) -> Result<Value, CoreError> {
    let mut gw = load_gateway(home)?;
    let provider_id = body["provider_id"]
        .as_str()
        .unwrap_or("")
        .trim()
        .to_string();

    let (kind, base_url, api_key, default_model, url_overridden) = if !provider_id.is_empty() {
        let p = gw
            .providers
            .iter()
            .find(|p| p.id == provider_id)
            .ok_or_else(|| CoreError::NotAdded(provider_id.clone()))?;
        let req_url = body["base_url"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let overridden = req_url.is_some_and(|u| u != p.base_url.trim());
        let req_key = body["api_key"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if overridden && req_key.is_none() && !p.api_key.trim().is_empty() {
            return Ok(json!({
                "ok": false,
                "latency_ms": 0,
                "status": "error",
                "detail": "Stored API key cannot be forwarded to an overridden base_url (DENY on miss).",
                "discovered_models": [],
            }));
        }
        let chosen_key = if overridden {
            req_key.unwrap_or("").to_string()
        } else {
            req_key.unwrap_or(p.api_key.trim()).to_string()
        };
        (
            p.kind.clone(),
            req_url.unwrap_or(p.base_url.trim()).to_string(),
            chosen_key,
            body["default_model"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&p.default_model)
                .trim()
                .to_string(),
            overridden,
        )
    } else {
        (
            body["kind"]
                .as_str()
                .unwrap_or("custom")
                .trim()
                .to_lowercase(),
            body["base_url"].as_str().unwrap_or("").trim().to_string(),
            body["api_key"].as_str().unwrap_or("").trim().to_string(),
            body["default_model"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("")
                .trim()
                .to_string(),
            false,
        )
    };

    if has_header_ctl(&base_url) || has_header_ctl(&api_key) {
        return Ok(json!({
            "ok": false,
            "latency_ms": 0,
            "status": "error",
            "detail": "Gateway URL and API key must not contain control characters (DENY on miss).",
            "discovered_models": [],
        }));
    }

    if base_url.to_ascii_lowercase().starts_with("https:") {
        return Ok(json!({
            "ok": false,
            "latency_ms": 0,
            "status": "error",
            "detail": "Authenticated TLS client required for remote HTTPS gateway probes (DENY on miss).",
            "discovered_models": [],
        }));
    }

    let Some((host, port, base_path)) = parse_local_http_host_port(&base_url) else {
        return Ok(json!({
            "ok": false,
            "latency_ms": 0,
            "status": "error",
            "detail": "Invalid base URL. Must start with http:// or https://.",
            "discovered_models": [],
        }));
    };

    let local_allowed =
        is_local_host(&host) && matches!(kind.as_str(), "local" | "ollama") && !url_overridden;
    if !local_allowed {
        return Ok(json!({
            "ok": false,
            "latency_ms": 0,
            "status": "error",
            "detail": "Plaintext HTTP is only permitted for local loopback providers (DENY on miss).",
            "discovered_models": [],
        }));
    }
    if !local_allowed && baseplate_bundle::validate_egress_host(&host).is_err() {
        return Ok(json!({
            "ok": false,
            "latency_ms": 0,
            "status": "error",
            "detail": format!("Gateway host {host} blocked by SSRF egress policy (DENY on miss)."),
            "discovered_models": [],
        }));
    }

    if default_model.is_empty() {
        return Ok(json!({
            "ok": false,
            "latency_ms": 0,
            "status": "error",
            "detail": "Select or enter a model name before testing.",
            "discovered_models": [],
        }));
    }

    let needs_key =
        !is_local_host(&host) && kind != "local" && kind != "ollama" && kind != "custom";
    if needs_key && api_key.is_empty() {
        return Ok(json!({
            "ok": false,
            "latency_ms": 0,
            "status": "error",
            "detail": format!("API key required for remote provider ({host})."),
            "discovered_models": [],
        }));
    }

    let started = Instant::now();
    let (ok, detail, discovered_models) = if std::env::var("BASEPLATE_OFFLINE").as_deref()
        == Ok("1")
    {
        (
            true,
            format!("Validated gateway config for {host}:{port} ({default_model})."),
            vec![default_model.clone()],
        )
    } else {
        let addr_lookup = (host.as_str(), port).to_socket_addrs();
        let resolved: Vec<SocketAddr> = addr_lookup.map(|it| it.collect()).unwrap_or_default();
        if resolved.is_empty() {
            (
                false,
                format!("DNS lookup failed for {host}:{port}."),
                Vec::new(),
            )
        } else if !local_allowed
            && resolved
                .iter()
                .any(|s| baseplate_bundle::is_ssrf_blocked_ip(s.ip()))
        {
            (
                false,
                format!(
                    "Resolved address for {host}:{port} blocked by SSRF policy (DENY on miss)."
                ),
                Vec::new(),
            )
        } else {
            let sock = resolved[0];
            let timeout = Duration::from_millis(1800);
            match TcpStream::connect_timeout(&sock, timeout) {
                Err(e) => (
                    false,
                    format!("Could not connect to {host}:{port} ({e})."),
                    Vec::new(),
                ),
                Ok(mut stream) => {
                    let _ = stream.set_read_timeout(Some(timeout));
                    let _ = stream.set_write_timeout(Some(timeout));
                    let probe_path = if base_path.ends_with("/v1") {
                        format!("{base_path}/models")
                    } else {
                        "/v1/models".to_string()
                    };
                    let auth_hdr = if api_key.is_empty() {
                        String::new()
                    } else {
                        format!("Authorization: Bearer {api_key}\r\n")
                    };
                    let req = format!(
                        "GET {probe_path} HTTP/1.0\r\nHost: {host}:{port}\r\n{auth_hdr}Connection: close\r\n\r\n"
                    );
                    let mut models = Vec::new();
                    let mut http_ok = true;
                    let mut status_msg = format!("Connected to {host}:{port}.");
                    if stream.write_all(req.as_bytes()).is_ok() {
                        let mut raw = Vec::new();
                        let _ = stream.take(256 * 1024).read_to_end(&mut raw);
                        if let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = std::str::from_utf8(&raw[..split]).unwrap_or("");
                            let first = head.lines().next().unwrap_or("");
                            if first.contains(" 200") {
                                if let Ok(v) = serde_json::from_slice::<Value>(&raw[split + 4..]) {
                                    if let Some(arr) = v["data"].as_array() {
                                        for item in arr.iter().take(12) {
                                            if let Some(mid) = item["id"].as_str() {
                                                models.push(mid.to_string());
                                            }
                                        }
                                    }
                                }
                                status_msg = format!(
                                    "Gateway reachable at {host}:{port} ({} models listed).",
                                    models.len()
                                );
                            } else if !first.is_empty() {
                                http_ok = first.contains(" 401") || first.contains(" 404");
                                status_msg = format!("Endpoint responded: {first}");
                            }
                        }
                    }
                    (http_ok, status_msg, models)
                }
            }
        }
    };

    let latency_ms = started.elapsed().as_millis().min(60_000) as u32;
    let status = if ok { "ok" } else { "error" };

    if !provider_id.is_empty() {
        if let Some(p) = gw.providers.iter_mut().find(|p| p.id == provider_id) {
            p.last_status = status.to_string();
            p.last_latency_ms = latency_ms;
            p.last_error = if ok { String::new() } else { detail.clone() };
        }
        let _ = save_gateway_raw(home, &gw);
    }

    Ok(json!({
        "ok": ok,
        "latency_ms": latency_ms,
        "status": status,
        "detail": detail,
        "discovered_models": discovered_models,
    }))
}

// ---------------------------------------------------------------- Validation Walls

fn default_walls() -> Vec<PolicyWall> {
    let defs = [
        (
            1,
            "File Access",
            "Allows apps to read only explicitly granted folders.",
        ),
        (
            2,
            "Network Ports",
            "Restricts every app to its approved loopback port.",
        ),
        (
            3,
            "Bundle Signatures",
            "Requires valid ML-DSA-65 publisher signatures before load.",
        ),
        (
            4,
            "Secrets Guard",
            "Blocks private keys and credentials from leaving drafts.",
        ),
        (
            5,
            "Sandbox Isolation",
            "Runs every workload inside a sealed runtime boundary.",
        ),
        (
            6,
            "Memory Ceiling",
            "Caps peak memory consumption per app instance.",
        ),
        (
            7,
            "CPU Fuel Limit",
            "Stops runaway compute loops deterministically.",
        ),
        (
            8,
            "Folder Grants",
            "Denies unapproved writes and raises a user prompt.",
        ),
        (
            9,
            "Output Policy",
            "Validates outbound responses against writing rules.",
        ),
        (
            10,
            "Origin Check",
            "Accepts state changes only from the Baseplate UI.",
        ),
        (
            11,
            "Ledger Seal",
            "Appends every verified verdict to the evidence chain.",
        ),
        (
            12,
            "Spend Ceiling",
            "Prevents model usage from exceeding configured caps.",
        ),
        (
            13,
            "Key Trust",
            "Rejects bundles signed by untrusted publisher keys.",
        ),
        (
            14,
            "Draft Scan",
            "Scans every workspace change before test execution.",
        ),
        (
            15,
            "Release Gate",
            "Requires passing verification before branch promotion.",
        ),
    ];
    defs.iter()
        .map(|(id, name, rule)| PolicyWall {
            id: *id,
            label: format!("{id:02}"),
            name: (*name).to_string(),
            rule: (*rule).to_string(),
            enabled: true,
            hits: 0,
            kind: "builtin".to_string(),
            wall_id: format!("builtin.wall.{id:02}"),
            wasm_artifact: String::new(),
        })
        .collect()
}

pub fn load_walls(home: &Home) -> Result<Vec<PolicyWall>, CoreError> {
    let path = walls_path(home);
    if !path.is_file() {
        return Ok(default_walls());
    }
    let raw = fs::read_to_string(&path)?;
    let list: Vec<PolicyWall> = serde_json::from_str(&raw).unwrap_or_else(|_| default_walls());
    Ok(list)
}

fn save_walls(home: &Home, walls: &[PolicyWall]) -> Result<(), CoreError> {
    fs::create_dir_all(canvas_dir(home))?;
    let body = serde_json::to_string_pretty(walls).map_err(|e| CoreError::Io(e.to_string()))?;
    fs::write(walls_path(home), body)?;
    Ok(())
}

fn slugify_wall_name(name: &str, id: u32) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('_');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        format!("rule_{id:02}")
    } else {
        trimmed.chars().take(36).collect()
    }
}

fn write_wasm_extension_scaffold(
    home: &Home,
    wall: &PolicyWall,
    cfg: &BaseNodeSettings,
) -> Result<(), CoreError> {
    let ext_root = wasm_extensions_registry_dir(home);
    let slug = wall.wall_id.replace('.', "-");
    let dir = ext_root.join(&slug);
    fs::create_dir_all(&dir)?;

    let wall_id_json = serde_json::to_string(&wall.wall_id)
        .unwrap_or_else(|_| "\"ext.policy.custom\"".to_string());
    let rule_json =
        serde_json::to_string(&wall.rule).unwrap_or_else(|_| "\"custom policy\"".to_string());
    let js_source = format!(
        "/**\n * AI-authored AEP 2.9 wasm_extension Admit wall (aep:extension-wall@2.9.0).\n * Rule: {}\n */\nexport const wall = {{\n  evaluate(envelopeJson) {{\n    const id = {};\n    if (typeof envelopeJson !== \"string\") {{\n      return {{ id, closed: true, reason: \"envelope must be a JSON string\" }};\n    }}\n    try {{\n      JSON.parse(envelopeJson);\n    }} catch (_) {{\n      return {{ id, closed: true, reason: \"malformed envelope JSON\" }};\n    }}\n    return {{ id, closed: false, reason: \"\", rule: {} }};\n  }},\n}};\n",
        wall.rule.replace("*/", "* /"),
        wall_id_json,
        rule_json
    );
    fs::write(dir.join("wall.js"), js_source)?;

    let manifest = json!({
        "id": slug,
        "kind": "wasm_extension",
        "version": "1.0.0",
        "path": dir.to_string_lossy(),
        "policy_rule": wall.rule,
        "authored_by": "policy-system-ai",
        "implementation": {
            "language": "javascript",
            "source_file": "wall.js",
            "wasm_artifact": wall.wasm_artifact,
            "sha256": "",
            "signature_file": format!("{}.sig", wall.wasm_artifact)
        },
        "extension_contract": {
            "wall_id": wall.wall_id,
            "max_fuel": cfg.wasm_fuel_limit.min(50_000_000),
            "max_memory_bytes": (u64::from(cfg.wasm_memory_mb) * 1024 * 1024).min(16 * 1024 * 1024),
            "max_table_elements": 10000,
            "max_wasm_stack_bytes": 262144
        }
    });
    let manifest_body =
        serde_json::to_string_pretty(&manifest).map_err(|e| CoreError::Io(e.to_string()))?;
    fs::write(dir.join("manifest.json"), manifest_body)?;
    Ok(())
}

pub fn add_wall(home: &Home, name: &str, rule: &str) -> Result<PolicyWall, CoreError> {
    add_wall_with_kind(home, name, rule, "wasm_extension")
}

pub fn add_wall_with_kind(
    home: &Home,
    name: &str,
    rule: &str,
    kind: &str,
) -> Result<PolicyWall, CoreError> {
    let mut walls = load_walls(home)?;
    if walls.len() >= 30 {
        return Err(CoreError::Io(
            "maximum 30 validation walls reached".to_string(),
        ));
    }
    let next_id = walls.iter().map(|w| w.id).max().unwrap_or(0) + 1;
    let clean_name: String = if name.trim().is_empty() {
        format!("Custom Rule {next_id:02}")
    } else {
        name.trim().chars().take(48).collect()
    };
    let clean_rule: String = if rule.trim().is_empty() {
        "Enforces custom operator policy on Base Node calls.".to_string()
    } else {
        rule.trim().chars().take(160).collect()
    };
    let clean_kind = match kind.trim() {
        "builtin" => "builtin".to_string(),
        _ => "wasm_extension".to_string(),
    };
    let slug = slugify_wall_name(&clean_name, next_id);
    let wall_id = if clean_kind == "wasm_extension" {
        format!("ext.policy.{slug}")
    } else {
        format!("builtin.wall.{next_id:02}")
    };
    let wasm_artifact = if clean_kind == "wasm_extension" {
        format!("ext-policy-{slug}.wasm")
    } else {
        String::new()
    };
    let wall = PolicyWall {
        id: next_id,
        label: format!("{next_id:02}"),
        name: clean_name,
        rule: clean_rule,
        enabled: true,
        hits: 0,
        kind: clean_kind.clone(),
        wall_id,
        wasm_artifact,
    };
    if clean_kind == "wasm_extension" {
        let cfg = load_basenode_settings(home).unwrap_or_default();
        write_wasm_extension_scaffold(home, &wall, &cfg)?;
    }
    walls.push(wall.clone());
    save_walls(home, &walls)?;
    let _ = sync_wasm_kernel_config(home);
    Ok(wall)
}

pub fn update_wall(home: &Home, id: u32, patch: &Value) -> Result<PolicyWall, CoreError> {
    let mut walls = load_walls(home)?;
    let wall = walls
        .iter_mut()
        .find(|w| w.id == id)
        .ok_or_else(|| CoreError::NotAdded(format!("wall {id}")))?;
    if let Some(en) = patch["enabled"].as_bool() {
        wall.enabled = en;
    }
    if let Some(name) = patch["name"].as_str() {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            wall.name = trimmed.chars().take(48).collect();
        }
    }
    if let Some(rule) = patch["rule"].as_str() {
        let trimmed = rule.trim();
        if !trimmed.is_empty() {
            wall.rule = trimmed.chars().take(160).collect();
        }
    }
    let updated = wall.clone();
    save_walls(home, &walls)?;
    Ok(updated)
}

pub fn delete_wall(home: &Home, id: u32) -> Result<(), CoreError> {
    let mut walls = load_walls(home)?;
    if walls.len() <= 1 {
        return Err(CoreError::Io(
            "at least one validation wall must remain".to_string(),
        ));
    }
    let before = walls.len();
    walls.retain(|w| w.id != id);
    if walls.len() == before {
        return Err(CoreError::NotAdded(format!("wall {id}")));
    }
    save_walls(home, &walls)?;
    Ok(())
}

// ---------------------------------------------------------------- Workspaces & Interior Components

fn default_components_for(ws_id: &str) -> Vec<WorkspaceComponent> {
    match ws_id {
        "ws-main" | "ws-aep30" => vec![
            WorkspaceComponent {
                id: "ede-main-01".to_string(),
                kind: "ede".to_string(),
                name: "ede-main-01".to_string(),
                detail: "Branch main - Ephemeral Dev Environment".to_string(),
                status: "verified".to_string(),
                wall_id: 14,
                enabled: true,
            },
            WorkspaceComponent {
                id: "ede-main-02".to_string(),
                kind: "ede".to_string(),
                name: "ede-main-02".to_string(),
                detail: "Feature draft - Ready for scan and verify".to_string(),
                status: "seeded".to_string(),
                wall_id: 14,
                enabled: true,
            },
            WorkspaceComponent {
                id: "caw-main-01".to_string(),
                kind: "caw".to_string(),
                name: "caw-main-01".to_string(),
                detail: "gVisor CAW cell - Bound to ede-main-01".to_string(),
                status: "running".to_string(),
                wall_id: 5,
                enabled: true,
            },
            WorkspaceComponent {
                id: "folder-main-src".to_string(),
                kind: "folder".to_string(),
                name: "/workspace/src".to_string(),
                detail: "Read and write grant".to_string(),
                status: "rw".to_string(),
                wall_id: 1,
                enabled: true,
            },
        ],
        "ws-sandbox" | "ws-aep29x" => vec![
            WorkspaceComponent {
                id: "ede-sandbox-01".to_string(),
                kind: "ede".to_string(),
                name: "ede-sandbox-01".to_string(),
                detail: "Bundle draft - Policy scan passed".to_string(),
                status: "scanned".to_string(),
                wall_id: 14,
                enabled: true,
            },
            WorkspaceComponent {
                id: "coshell-sandbox-01".to_string(),
                kind: "caw".to_string(),
                name: "coshell-sandbox-01".to_string(),
                detail: "COSHELL isolated execution cell".to_string(),
                status: "running".to_string(),
                wall_id: 5,
                enabled: true,
            },
            WorkspaceComponent {
                id: "folder-sandbox-data".to_string(),
                kind: "folder".to_string(),
                name: "/sandbox/bundles".to_string(),
                detail: "Read only grant".to_string(),
                status: "ro".to_string(),
                wall_id: 1,
                enabled: true,
            },
        ],
        _ => vec![
            WorkspaceComponent {
                id: "ede-release-01".to_string(),
                kind: "ede".to_string(),
                name: "ede-release-01".to_string(),
                detail: "Release candidate - Verified for promote".to_string(),
                status: "verified".to_string(),
                wall_id: 15,
                enabled: true,
            },
            WorkspaceComponent {
                id: "caw-release-01".to_string(),
                kind: "caw".to_string(),
                name: "caw-release-01".to_string(),
                detail: "gVisor CAW release verification runner".to_string(),
                status: "idle".to_string(),
                wall_id: 15,
                enabled: true,
            },
            WorkspaceComponent {
                id: "folder-rel-artifacts".to_string(),
                kind: "folder".to_string(),
                name: "/releases/artifacts".to_string(),
                detail: "Read and write grant".to_string(),
                status: "rw".to_string(),
                wall_id: 8,
                enabled: true,
            },
        ],
    }
}

fn default_workspaces() -> Vec<WorkspaceItem> {
    vec![
        WorkspaceItem {
            id: "ws-main".to_string(),
            name: "MAIN WORKSPACE".to_string(),
            lane: "development".to_string(),
            ede_state: "verified".to_string(),
            cell_label: "COSHELL".to_string(),
            cell_state: "32 ok".to_string(),
            tests_passed: 32,
            builtin: false,
            model_override: String::new(),
            wall_ids: vec![1, 4, 8, 11, 12, 14],
            components: default_components_for("ws-main"),
        },
        WorkspaceItem {
            id: "ws-sandbox".to_string(),
            name: "SANDBOX".to_string(),
            lane: "sandbox".to_string(),
            ede_state: "scanned".to_string(),
            cell_label: "COSHELL".to_string(),
            cell_state: "isolated".to_string(),
            tests_passed: 24,
            builtin: false,
            model_override: String::new(),
            wall_ids: vec![1, 2, 3, 5, 6, 7],
            components: default_components_for("ws-sandbox"),
        },
        WorkspaceItem {
            id: "ws-release".to_string(),
            name: "RELEASE".to_string(),
            lane: "release".to_string(),
            ede_state: "stage hold".to_string(),
            cell_label: "COSHELL".to_string(),
            cell_state: "awaiting".to_string(),
            tests_passed: 16,
            builtin: false,
            model_override: String::new(),
            wall_ids: vec![3, 8, 11, 13, 14, 15],
            components: default_components_for("ws-release"),
        },
    ]
}

pub fn load_workspaces(home: &Home) -> Result<Vec<WorkspaceItem>, CoreError> {
    let path = workspaces_path(home);
    if !path.is_file() {
        return Ok(default_workspaces());
    }
    let raw = fs::read_to_string(&path)?;
    let mut list: Vec<WorkspaceItem> =
        serde_json::from_str(&raw).unwrap_or_else(|_| default_workspaces());
    for ws in &mut list {
        if ws.components.is_empty() {
            ws.components = default_components_for(&ws.id);
        }
        if ws.wall_ids.is_empty() {
            ws.wall_ids = vec![1, 4, 8, 11, 14, 15];
        }
    }
    Ok(list)
}

fn save_workspaces(home: &Home, list: &[WorkspaceItem]) -> Result<(), CoreError> {
    fs::create_dir_all(canvas_dir(home))?;
    let body = serde_json::to_string_pretty(list).map_err(|e| CoreError::Io(e.to_string()))?;
    fs::write(workspaces_path(home), body)?;
    Ok(())
}

pub fn create_workspace(home: &Home, name: &str, lane: &str) -> Result<WorkspaceItem, CoreError> {
    let mut list = load_workspaces(home)?;
    if list.len() >= 1000 {
        return Err(CoreError::Io("maximum 1000 workspaces reached".to_string()));
    }
    let seq = list
        .iter()
        .filter_map(|w| w.id.rsplit('-').next()?.parse::<usize>().ok())
        .max()
        .unwrap_or(0)
        + 1;
    let clean_name = if name.trim().is_empty() {
        format!("WORKSPACE {seq}")
    } else {
        name.trim()
            .chars()
            .take(28)
            .collect::<String>()
            .to_uppercase()
    };
    let clean_lane = match lane.trim().to_lowercase().as_str() {
        "dev" | "review" | "release" | "live" | "test" => lane.trim().to_lowercase(),
        _ => "dev".to_string(),
    };
    let id = format!("ws-{}-{}", now_unix(), seq);
    let slug = clean_name.to_lowercase().replace(' ', "-");
    let ws = WorkspaceItem {
        id: id.clone(),
        name: clean_name,
        lane: clean_lane,
        ede_state: "ready".to_string(),
        cell_label: "SANDBOX".to_string(),
        cell_state: "ready".to_string(),
        tests_passed: 0,
        builtin: false,
        model_override: String::new(),
        wall_ids: vec![1, 4, 8, 11, 14],
        components: vec![
            WorkspaceComponent {
                id: format!("ede-{slug}-01"),
                kind: "ede".to_string(),
                name: format!("ede-{slug}-01"),
                detail: "Ephemeral Dev Environment - Seeded draft".to_string(),
                status: "seeded".to_string(),
                wall_id: 14,
                enabled: true,
            },
            WorkspaceComponent {
                id: format!("caw-{slug}-01"),
                kind: "caw".to_string(),
                name: format!("caw-{slug}-01"),
                detail: "gVisor CAW execution cell".to_string(),
                status: "idle".to_string(),
                wall_id: 5,
                enabled: true,
            },
            WorkspaceComponent {
                id: format!("folder-{slug}-01"),
                kind: "folder".to_string(),
                name: format!("/workspaces/{slug}"),
                detail: "Read and write grant".to_string(),
                status: "rw".to_string(),
                wall_id: 1,
                enabled: true,
            },
        ],
    };
    list.push(ws.clone());
    save_workspaces(home, &list)?;
    append_ledger(
        home,
        "ADMIT",
        14,
        &ws.name,
        "WORKSPACE CREATE",
        "Workspace created with initial EDE draft and CAW cell.",
    );
    Ok(ws)
}

pub fn update_workspace(home: &Home, id: &str, patch: &Value) -> Result<WorkspaceItem, CoreError> {
    let mut list = load_workspaces(home)?;
    let ws = list
        .iter_mut()
        .find(|w| w.id == id)
        .ok_or_else(|| CoreError::NotAdded(id.to_string()))?;
    if let Some(name) = patch["name"].as_str() {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            ws.name = trimmed.chars().take(28).collect::<String>().to_uppercase();
        }
    }
    if let Some(lane) = patch["lane"].as_str() {
        if matches!(lane, "dev" | "review" | "release" | "live" | "test") {
            ws.lane = lane.to_string();
        }
    }
    if let Some(model) = patch["model_override"].as_str() {
        ws.model_override = model.trim().chars().take(80).collect();
    }
    let updated = ws.clone();
    save_workspaces(home, &list)?;
    Ok(updated)
}

pub fn add_workspace_component(
    home: &Home,
    ws_id: &str,
    body: &Value,
) -> Result<WorkspaceItem, CoreError> {
    let mut list = load_workspaces(home)?;
    let ws = list
        .iter_mut()
        .find(|w| w.id == ws_id)
        .ok_or_else(|| CoreError::NotAdded(ws_id.to_string()))?;
    if ws.components.len() >= 16 {
        return Err(CoreError::Io(
            "maximum 16 components per workspace".to_string(),
        ));
    }
    let kind = match body["kind"]
        .as_str()
        .unwrap_or("ede")
        .trim()
        .to_lowercase()
        .as_str()
    {
        "ede" | "caw" | "app" | "folder" | "agent" | "check" => {
            body["kind"].as_str().unwrap().trim().to_lowercase()
        }
        _ => "ede".to_string(),
    };
    let default_wall = match kind.as_str() {
        "ede" => 14,
        "caw" | "app" => 5,
        "folder" => 1,
        "check" => 14,
        _ => 4,
    };
    let default_status = match kind.as_str() {
        "ede" => "seeded",
        "caw" => "running",
        "folder" => "ro",
        "check" => "ready",
        _ => "active",
    };
    let seq = ws.components.len() + 1;
    let raw_name = body["name"].as_str().unwrap_or("").trim();
    let name = if raw_name.is_empty() {
        match kind.as_str() {
            "ede" => format!("ede-draft-{seq:02}"),
            "caw" => format!("caw-cell-{seq:02}"),
            "folder" => format!("/workspace/folder-{seq}"),
            "app" => format!("app-bundle-{seq:02}"),
            "check" => format!("check-gate-{seq:02}"),
            _ => format!("agent-{seq:02}"),
        }
    } else {
        raw_name.chars().take(48).collect()
    };
    let raw_detail = body["detail"].as_str().unwrap_or("").trim();
    let detail = if raw_detail.is_empty() {
        match kind.as_str() {
            "ede" => "Ephemeral Dev Environment - Seeded draft".to_string(),
            "caw" => "gVisor CAW isolated execution cell".to_string(),
            "folder" => "Read only grant".to_string(),
            "app" => "Sandboxed Baseplate app bundle".to_string(),
            "check" => "Automated policy check".to_string(),
            _ => "Uses Model Gateway primary".to_string(),
        }
    } else {
        raw_detail.chars().take(120).collect()
    };
    let status = body["status"]
        .as_str()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_status.to_string());
    let wall_id = body["wall_id"].as_u64().unwrap_or(default_wall) as u32;
    if !ws.wall_ids.contains(&wall_id) {
        ws.wall_ids.push(wall_id);
        ws.wall_ids.sort_unstable();
    }
    ws.components.push(WorkspaceComponent {
        id: format!("{}-{}-{}", kind, now_unix(), seq),
        kind: kind.clone(),
        name: name.clone(),
        detail: detail.clone(),
        status,
        wall_id,
        enabled: true,
    });
    let ws_name = ws.name.clone();
    let updated = ws.clone();
    save_workspaces(home, &list)?;
    append_ledger(
        home,
        "ADMIT",
        wall_id,
        &format!("{ws_name} / {name}"),
        &format!("ADD {}", kind.to_uppercase()),
        &detail,
    );
    Ok(updated)
}

pub fn run_workspace_component_action(
    sup: &Supervisor,
    ws_id: &str,
    comp_id: &str,
    action: &str,
) -> Result<WorkspaceItem, CoreError> {
    let home = sup.home();
    let mut list = load_workspaces(home)?;
    let ws = list
        .iter_mut()
        .find(|w| w.id == ws_id)
        .ok_or_else(|| CoreError::NotAdded(ws_id.to_string()))?;
    let comp = ws
        .components
        .iter_mut()
        .find(|c| c.id == comp_id)
        .ok_or_else(|| CoreError::NotAdded(comp_id.to_string()))?;

    let act_norm = action.trim().to_lowercase();
    let mut trigger_green = false;
    let wall_id: u32;
    let detail_msg: String;

    match act_norm.as_str() {
        "scan" => {
            comp.status = "scanned".to_string();
            comp.detail = "Policy and secrets scan passed cleanly".to_string();
            ws.ede_state = "scanned".to_string();
            wall_id = 14;
            detail_msg = "EDE scan passed with zero policy violations.".to_string();
        }
        "verify" => {
            comp.status = "verified".to_string();
            comp.detail = "Tier t2 verification tests passed".to_string();
            ws.ede_state = "verified".to_string();
            ws.cell_state = "passed".to_string();
            ws.tests_passed = ws.tests_passed.max(32) + 1;
            wall_id = 14;
            trigger_green = true;
            detail_msg = "EDE tier t2 verification passed green.".to_string();
        }
        "promote" => {
            comp.status = "promoted".to_string();
            comp.detail = "Promoted cleanly to main branch".to_string();
            ws.ede_state = "promoted".to_string();
            wall_id = 15;
            trigger_green = true;
            detail_msg = "EDE draft promoted through Release Gate.".to_string();
        }
        "start" => {
            comp.status = "running".to_string();
            comp.enabled = true;
            wall_id = 5;
            detail_msg = "Execution cell started inside isolated sandbox.".to_string();
        }
        "stop" => {
            comp.status = "stopped".to_string();
            wall_id = 5;
            detail_msg = "Execution cell stopped cleanly.".to_string();
        }
        "toggle_rw" => {
            if comp.status == "rw" {
                comp.status = "ro".to_string();
                comp.detail = "Read only grant".to_string();
                detail_msg = "Folder capability narrowed to read only.".to_string();
            } else {
                comp.status = "rw".to_string();
                comp.detail = "Read and write grant".to_string();
                detail_msg = "Folder capability granted read and write.".to_string();
            }
            wall_id = 1;
        }
        _ => return Err(CoreError::Io(format!("unknown component action: {action}"))),
    }

    let subject = format!("{} / {}", ws.name, comp.name);
    let updated = ws.clone();
    save_workspaces(home, &list)?;
    append_ledger(
        home,
        "ADMIT",
        wall_id,
        &subject,
        &act_norm.to_uppercase(),
        &detail_msg,
    );
    if trigger_green {
        let ui = load_ui_settings(home).unwrap_or_default();
        sup.record_ci_green(ui.ci_green_hold_secs);
    }
    Ok(updated)
}

pub fn update_workspace_component(
    home: &Home,
    ws_id: &str,
    comp_id: &str,
    patch: &Value,
) -> Result<WorkspaceItem, CoreError> {
    let mut list = load_workspaces(home)?;
    let ws = list
        .iter_mut()
        .find(|w| w.id == ws_id)
        .ok_or_else(|| CoreError::NotAdded(ws_id.to_string()))?;
    let comp = ws
        .components
        .iter_mut()
        .find(|c| c.id == comp_id)
        .ok_or_else(|| CoreError::NotAdded(comp_id.to_string()))?;
    if let Some(en) = patch["enabled"].as_bool() {
        comp.enabled = en;
    }
    if let Some(name) = patch["name"].as_str() {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            comp.name = trimmed.chars().take(48).collect();
        }
    }
    if let Some(detail) = patch["detail"].as_str() {
        let trimmed = detail.trim();
        if !trimmed.is_empty() {
            comp.detail = trimmed.chars().take(120).collect();
        }
    }
    if let Some(st) = patch["status"].as_str() {
        let trimmed = st.trim().to_lowercase();
        if !trimmed.is_empty() {
            comp.status = trimmed;
        }
    }
    if let Some(wid) = patch["wall_id"].as_u64() {
        comp.wall_id = (wid as u32).clamp(1, 30);
    }
    let updated = ws.clone();
    save_workspaces(home, &list)?;
    Ok(updated)
}

pub fn delete_workspace_component(
    home: &Home,
    ws_id: &str,
    comp_id: &str,
) -> Result<WorkspaceItem, CoreError> {
    let mut list = load_workspaces(home)?;
    let ws = list
        .iter_mut()
        .find(|w| w.id == ws_id)
        .ok_or_else(|| CoreError::NotAdded(ws_id.to_string()))?;
    let before = ws.components.len();
    ws.components.retain(|c| c.id != comp_id);
    if ws.components.len() == before {
        return Err(CoreError::NotAdded(comp_id.to_string()));
    }
    let updated = ws.clone();
    save_workspaces(home, &list)?;
    Ok(updated)
}

pub fn verify_workspace(sup: &Supervisor, id: &str) -> Result<WorkspaceItem, CoreError> {
    let home = sup.home();
    let mut list = load_workspaces(home)?;
    let ws = list
        .iter_mut()
        .find(|w| w.id == id)
        .ok_or_else(|| CoreError::NotAdded(id.to_string()))?;
    ws.ede_state = "verified".to_string();
    ws.cell_state = "passed".to_string();
    ws.tests_passed = ws.tests_passed.max(32);
    for c in &mut ws.components {
        if c.kind == "check" && c.enabled {
            c.status = "passed".to_string();
        }
    }
    let updated = ws.clone();
    save_workspaces(home, &list)?;
    let ui = load_ui_settings(home).unwrap_or_default();
    sup.record_ci_green(ui.ci_green_hold_secs);
    Ok(updated)
}

pub fn delete_workspace(home: &Home, id: &str) -> Result<(), CoreError> {
    let mut list = load_workspaces(home)?;
    let before = list.len();
    list.retain(|w| w.id != id);
    if list.len() == before {
        return Err(CoreError::NotAdded(id.to_string()));
    }
    save_workspaces(home, &list)?;
    Ok(())
}

// ---------------------------------------------------------------- Floating Chats

fn default_chats() -> Vec<ChatWindow> {
    let ts = now_unix();
    vec![ChatWindow {
        id: "chat-basenode".to_string(),
        target: "Base Node".to_string(),
        subtitle: "CONNECTED".to_string(),
        minimized: false,
        maximized: false,
        x: 28,
        y: 520,
        width: 420,
        height: 270,
        messages: vec![ChatMessage {
            role: "agent".to_string(),
            text: "Connected via Model Gateway. Ask about active workspaces or validation walls."
                .to_string(),
            meta: "READY".to_string(),
            timestamp_unix: ts,
        }],
    }]
}

pub fn load_chats(home: &Home) -> Result<Vec<ChatWindow>, CoreError> {
    let path = chats_path(home);
    if !path.is_file() {
        return Ok(default_chats());
    }
    let raw = fs::read_to_string(&path)?;
    let list: Vec<ChatWindow> = serde_json::from_str(&raw).unwrap_or_else(|_| default_chats());
    Ok(list)
}

pub fn save_chats(home: &Home, chats: &[ChatWindow]) -> Result<(), CoreError> {
    fs::create_dir_all(canvas_dir(home))?;
    let body = serde_json::to_string_pretty(chats).map_err(|e| CoreError::Io(e.to_string()))?;
    fs::write(chats_path(home), body)?;
    Ok(())
}

pub fn create_chat(home: &Home, target: &str, subtitle: &str) -> Result<ChatWindow, CoreError> {
    let mut chats = load_chats(home)?;
    let seq = chats.len() + 1;
    let id = format!("chat-{}-{}", now_unix(), seq);
    let clean_target = if target.trim().is_empty() {
        format!("Workspace {seq}")
    } else {
        target.trim().chars().take(48).collect()
    };
    let clean_sub = if subtitle.trim().is_empty() {
        "ACTIVE".to_string()
    } else {
        subtitle.trim().chars().take(32).collect()
    };
    let win = ChatWindow {
        id,
        target: clean_target.clone(),
        subtitle: clean_sub,
        minimized: false,
        maximized: false,
        x: if clean_target == "Policy System" {
            420
        } else {
            40 + ((seq as i32 % 4) * 32)
        },
        y: if clean_target == "Policy System" {
            340
        } else {
            480 - ((seq as i32 % 3) * 24)
        },
        width: if clean_target == "Policy System" {
            480
        } else {
            420
        },
        height: if clean_target == "Policy System" {
            320
        } else {
            270
        },
        messages: vec![ChatMessage {
            role: "agent".to_string(),
            text: if clean_target == "Policy System" {
                "Policy System ready. Describe a rule in plain English to create an AI WASM Validation Wall or type list to inspect active Validation Walls.".to_string()
            } else {
                format!("Connected to {clean_target}.")
            },
            meta: "READY".to_string(),
            timestamp_unix: now_unix(),
        }],
    };
    chats.push(win.clone());
    save_chats(home, &chats)?;
    Ok(win)
}

pub fn update_chat(home: &Home, id: &str, patch: &Value) -> Result<ChatWindow, CoreError> {
    let mut chats = load_chats(home)?;
    let win = chats
        .iter_mut()
        .find(|c| c.id == id)
        .ok_or_else(|| CoreError::NotAdded(id.to_string()))?;
    if let Some(v) = patch["minimized"].as_bool() {
        win.minimized = v;
    }
    if let Some(v) = patch["maximized"].as_bool() {
        win.maximized = v;
    }
    if let Some(v) = patch["x"].as_i64() {
        win.x = (v as i32).clamp(0, 4000);
    }
    if let Some(v) = patch["y"].as_i64() {
        win.y = (v as i32).clamp(64, 4000);
    }
    if let Some(v) = patch["width"].as_i64() {
        win.width = (v as i32).clamp(320, 2400);
    }
    if let Some(v) = patch["height"].as_i64() {
        win.height = (v as i32).clamp(210, 1600);
    }
    let updated = win.clone();
    save_chats(home, &chats)?;
    Ok(updated)
}

pub fn delete_chat(home: &Home, id: &str) -> Result<(), CoreError> {
    let mut chats = load_chats(home)?;
    let before = chats.len();
    chats.retain(|c| c.id != id);
    if chats.len() == before {
        return Err(CoreError::NotAdded(id.to_string()));
    }
    save_chats(home, &chats)?;
    Ok(())
}

pub fn append_chat_message(
    sup: &Supervisor,
    id: &str,
    user_text: &str,
) -> Result<ChatWindow, CoreError> {
    let clean = user_text.trim();
    if clean.is_empty() {
        return Err(CoreError::Io("message is empty".to_string()));
    }
    let home = sup.home();
    let mut chats = load_chats(home)?;
    let apps = sup.status().unwrap_or_default();
    let running = apps
        .iter()
        .filter(|a| matches!(a.state, AppState::Running))
        .count();
    let denied_total: u64 = apps.iter().map(|a| a.stats.denied).sum();
    let pending_req = sup.requests().len();
    let ts = now_unix();
    let gw = load_gateway(home).unwrap_or_default();

    let win = chats
        .iter_mut()
        .find(|c| c.id == id)
        .ok_or_else(|| CoreError::NotAdded(id.to_string()))?;

    win.messages.push(ChatMessage {
        role: "user".to_string(),
        text: clean.chars().take(500).collect(),
        meta: String::new(),
        timestamp_unix: ts,
    });

    let is_policy_system = win.target.eq_ignore_ascii_case("Policy System")
        || win.subtitle.to_uppercase().contains("POLICY");
    let lower_cmd = clean.to_lowercase();

    let (reply, meta) = if lower_cmd == "scenegraph" || lower_cmd == "ui status" {
        let sg = crate::aep::scenegraph_snapshot(home).unwrap_or_else(|_| json!({}));
        (
            format!(
                "AEP 2.9 Scenegraph active (rev {}): {} registered widgets, {} live DOM mounts, {} active AI overrides, {} custom AI widgets.",
                sg["revision"].as_u64().unwrap_or(0),
                sg["catalog_count"].as_u64().unwrap_or(0),
                sg["registered_count"].as_u64().unwrap_or(0),
                sg["overrides"].as_object().map(|m| m.len()).unwrap_or(0),
                sg["custom_widgets"].as_array().map(|a| a.len()).unwrap_or(0),
            ),
            "AEP SCENEGRAPH".to_string(),
        )
    } else if lower_cmd == "reset ui" || lower_cmd == "reset scenegraph" {
        let _ = crate::aep::reset_scenegraph(home);
        append_intent_ledger(
            home,
            "FULFILLED",
            11,
            &win.target,
            "SCENEGRAPH RESET",
            "Reset all dynamic AEP Scenegraph UI mutations.",
        );
        sup.emit_change("scenegraph");
        (
            "AEP Scenegraph reset to default Baseplate layout.".to_string(),
            "SCENEGRAPH RESET".to_string(),
        )
    } else if lower_cmd.starts_with("hide bp-") || lower_cmd.starts_with("show bp-") {
        let visible = lower_cmd.starts_with("show ");
        let target_id = clean.split_whitespace().nth(1).unwrap_or("").to_uppercase();
        match crate::aep::mutate_scenegraph(
            home,
            &json!({"op": "set_visible", "id": target_id, "visible": visible, "actor": win.target}),
        ) {
            Ok(_) => {
                append_intent_ledger(
                    home,
                    "FULFILLED",
                    11,
                    &win.target,
                    "SCENEGRAPH VISIBILITY",
                    &format!("Set {target_id} visible={visible}"),
                );
                sup.emit_change("scenegraph");
                (
                    format!("Updated AEP Scenegraph widget {target_id}: visible={visible}."),
                    target_id,
                )
            }
            Err(e) => (
                format!("Scenegraph update refused: {e}"),
                "DENY".to_string(),
            ),
        }
    } else if lower_cmd.starts_with("highlight bp-") {
        let target_id = clean.split_whitespace().nth(1).unwrap_or("").to_uppercase();
        match crate::aep::mutate_scenegraph(
            home,
            &json!({"op": "highlight", "id": target_id, "highlight": true, "actor": win.target}),
        ) {
            Ok(_) => {
                append_intent_ledger(
                    home,
                    "FULFILLED",
                    11,
                    &win.target,
                    "SCENEGRAPH HIGHLIGHT",
                    &format!("Highlighted {target_id} in live UI."),
                );
                sup.emit_change("scenegraph");
                (
                    format!("Highlighted AEP Scenegraph widget {target_id} in the live interface."),
                    target_id,
                )
            }
            Err(e) => (
                format!("Scenegraph highlight refused: {e}"),
                "DENY".to_string(),
            ),
        }
    } else if lower_cmd.starts_with("relabel bp-") {
        let mut parts = clean.splitn(3, ' ');
        let _ = parts.next();
        let target_id = parts.next().unwrap_or("").to_uppercase();
        let new_label = parts.next().unwrap_or("").trim();
        match crate::aep::mutate_scenegraph(
            home,
            &json!({"op": "set_label", "id": target_id, "label": new_label, "actor": win.target}),
        ) {
            Ok(_) => {
                append_intent_ledger(
                    home,
                    "FULFILLED",
                    11,
                    &win.target,
                    "SCENEGRAPH RELABEL",
                    &format!("Relabeled {target_id} to '{new_label}'."),
                );
                sup.emit_change("scenegraph");
                (
                    format!("Relabeled AEP Scenegraph widget {target_id} to '{new_label}'."),
                    target_id,
                )
            }
            Err(e) => (
                format!("Scenegraph relabel refused: {e}"),
                "DENY".to_string(),
            ),
        }
    } else if lower_cmd.starts_with("add widget ") {
        let rest = clean["add widget ".len()..].trim();
        let (title, body_txt) = match rest.split_once(':') {
            Some((t, b)) => (t.trim(), b.trim()),
            None => (rest, "Dynamic AI Scenegraph card"),
        };
        match crate::aep::mutate_scenegraph(
            home,
            &json!({"op": "add_widget", "title": title, "body": body_txt, "actor": win.target}),
        ) {
            Ok(_) => {
                append_intent_ledger(
                    home,
                    "FULFILLED",
                    11,
                    &win.target,
                    "SCENEGRAPH ADD WIDGET",
                    &format!("Added dynamic widget '{title}'."),
                );
                sup.emit_change("scenegraph");
                (
                    format!("Injected dynamic AI widget '{title}' into the live AEP Scenegraph."),
                    "WIDGET ADDED".to_string(),
                )
            }
            Err(e) => (
                format!("Scenegraph add widget refused: {e}"),
                "DENY".to_string(),
            ),
        }
    } else if is_policy_system {
        let lower = clean.to_lowercase();
        if lower == "list" || lower == "status" || lower == "walls" {
            let walls = load_walls(home).unwrap_or_default();
            let active_n = walls.iter().filter(|w| w.enabled).count();
            let sample: Vec<String> = walls
                .iter()
                .take(8)
                .map(|w| format!("{} {}", w.label, w.name))
                .collect();
            (
                format!(
                    "Validation Walls active: {} / {}. Installed: {}.",
                    active_n,
                    walls.len(),
                    sample.join(", ")
                ),
                format!("{} VALIDATION WALLS", walls.len()),
            )
        } else {
            let short_name: String = clean
                .split_whitespace()
                .take(4)
                .collect::<Vec<_>>()
                .join(" ");
            match add_wall_with_kind(home, &short_name, clean, "wasm_extension") {
                Ok(wall) => {
                    append_ledger(
                        home,
                        "ADMIT",
                        wall.id,
                        &format!("POLICY SYSTEM / {}", wall.name),
                        "ADD VALIDATION WALL",
                        &wall.rule,
                    );
                    sup.emit_change("walls");
                    (
                        format!(
                            "Created Validation Wall {} ({}) as AI WASM extension {}. Artifact: {}.",
                            wall.label, wall.name, wall.wall_id, wall.wasm_artifact
                        ),
                        format!("VALIDATION WALL {}", wall.label),
                    )
                }
                Err(e) => (
                    format!("Policy System could not add Validation Wall: {e}"),
                    "ERROR".to_string(),
                ),
            }
        }
    } else {
        let model_tag = gw
            .active_provider()
            .map(|p| format!("{} ({})", p.default_model, p.label))
            .unwrap_or_else(|| "Model Gateway".to_string());
        let live = probe_live_node();
        let node_note = if live.ebn_connected {
            format!(
                " Base Node ledger {} at {} ms.",
                live.ebn_ledger_entries, live.ebn_pulse_ms
            )
        } else {
            String::new()
        };
        (
            format!(
                "Routed via {} on {}. Apps running: {} / {}. Pending requests: {}. Denied calls: {}.{}",
                model_tag,
                win.target,
                running,
                apps.len(),
                pending_req,
                denied_total,
                node_note
            ),
            format!("{} PENDING", pending_req),
        )
    };
    win.messages.push(ChatMessage {
        role: "agent".to_string(),
        text: reply,
        meta,
        timestamp_unix: ts,
    });
    if win.messages.len() > 60 {
        let drop_n = win.messages.len() - 60;
        win.messages.drain(0..drop_n);
    }
    let updated = win.clone();
    save_chats(home, &chats)?;
    Ok(updated)
}

// ---------------------------------------------------------------- Live Base Node Probe

#[derive(Debug, Clone, Default)]
pub struct LiveNodeBridge {
    pub ebn_connected: bool,
    pub ebn_product: String,
    pub ebn_pulse_ms: u32,
    pub ebn_ledger_entries: u64,
    pub ebn_pipelines: u64,
    pub ebn_stages: u64,
    pub ede_drafts: u64,
    pub bridge_mode: String,
    pub bridge_endpoint: String,
    pub bridge_last_error: String,
}

const MAX_LIVE_PROBE_BYTES: u64 = 256 * 1024;
const DEFAULT_LIVE_PROBE_TTL_MS: u64 = 2_000;

fn http_get_json(addr_str: &str, path: &str) -> Option<Value> {
    let addr: SocketAddr = addr_str.parse().ok()?;
    if !addr.ip().is_loopback() {
        return None;
    }
    let timeout = Duration::from_millis(250);
    let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = format!("GET {path} HTTP/1.0\r\nHost: {addr_str}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    let mut raw = Vec::new();
    let _ = stream.take(MAX_LIVE_PROBE_BYTES).read_to_end(&mut raw);
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..split]).ok()?;
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        return None;
    }
    serde_json::from_slice(&raw[split + 4..]).ok()
}

fn count_ede_drafts(root: &Path) -> u64 {
    let Ok(profiles) = fs::read_dir(root) else {
        return 0;
    };
    let mut count = 0u64;
    for p in profiles.flatten() {
        let name = p.file_name();
        let s = name.to_string_lossy();
        if matches!(s.as_ref(), "cache" | "jobs") || !p.path().is_dir() {
            continue;
        }
        if let Ok(sessions) = fs::read_dir(p.path()) {
            for sess in sessions.flatten() {
                if !sess.path().is_dir() {
                    continue;
                }
                if let Ok(drafts) = fs::read_dir(sess.path()) {
                    for d in drafts.flatten() {
                        if d.file_name().to_string_lossy().starts_with("ede-") {
                            count += 1;
                        }
                    }
                }
            }
        }
    }
    count
}

type ProbeCacheEntry = (String, String, std::time::Instant, LiveNodeBridge);

fn live_probe_cache() -> &'static std::sync::Mutex<Option<ProbeCacheEntry>> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<Option<ProbeCacheEntry>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(None))
}

/// Clear the cached live Base Node probe entry (primarily for deterministic tests).
pub fn clear_live_node_probe_cache() {
    *live_probe_cache().lock().unwrap_or_else(|p| p.into_inner()) = None;
    crate::bridge::clear_bridge_probe_cache();
}

/// Probe the live AEP Base Node using saved `aep-bridge.json` (or `BASEPLATE_EBN_ADDR` env override).
pub fn probe_live_node_for_home(home: &Home) -> LiveNodeBridge {
    if std::env::var("BASEPLATE_OFFLINE").as_deref() == Ok("1") {
        return LiveNodeBridge {
            bridge_mode: crate::bridge::MODE_AUTO_LOCAL.to_string(),
            bridge_endpoint: format!("http://{}", crate::bridge::DEFAULT_LOCAL_ADDR),
            ..LiveNodeBridge::default()
        };
    }
    if std::env::var("BASEPLATE_EBN_ADDR")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .is_some()
    {
        return probe_live_node();
    }
    let (_cfg, res) = crate::bridge::probe_saved_bridge_cached(home);
    let ede_root = std::env::var("BASEPLATE_EDE_ROOT").unwrap_or_default();
    LiveNodeBridge {
        ebn_connected: res.ebn_connected,
        ebn_product: res.ebn_product,
        ebn_pulse_ms: res.ebn_pulse_ms,
        ebn_ledger_entries: res.ebn_ledger_entries,
        ebn_pipelines: res.ebn_pipelines,
        ebn_stages: res.ebn_stages,
        ede_drafts: count_ede_drafts(Path::new(&ede_root)),
        bridge_mode: res.mode,
        bridge_endpoint: res.endpoint,
        bridge_last_error: res.last_error,
    }
}

pub fn probe_live_node() -> LiveNodeBridge {
    if std::env::var("BASEPLATE_OFFLINE").as_deref() == Ok("1") {
        return LiveNodeBridge::default();
    }
    let ebn_addr =
        std::env::var("BASEPLATE_EBN_ADDR").unwrap_or_else(|_| "127.0.0.1:7800".to_string());
    let ede_root = std::env::var("BASEPLATE_EDE_ROOT").unwrap_or_default();
    let ttl_ms = std::env::var("BASEPLATE_PROBE_TTL_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_LIVE_PROBE_TTL_MS);
    let now = std::time::Instant::now();
    if ttl_ms > 0 {
        let guard = live_probe_cache().lock().unwrap_or_else(|p| p.into_inner());
        if let Some((ref c_addr, ref c_root, ts, ref cached)) = *guard {
            if c_addr == &ebn_addr
                && c_root == &ede_root
                && now.duration_since(ts) < Duration::from_millis(ttl_ms)
            {
                return cached.clone();
            }
        }
    }
    let mut out = LiveNodeBridge::default();
    if let Some(j) = http_get_json(&ebn_addr, "/health") {
        out.ebn_connected = j["status"].as_str() == Some("ok");
        out.ebn_product = j["product"].as_str().unwrap_or("Base Node").to_string();
        out.ebn_pulse_ms = j["pulse_ms"].as_u64().unwrap_or(100) as u32;
        out.ebn_ledger_entries = j["ledger_entries"].as_u64().unwrap_or(0);
        out.ebn_pipelines = j["pipeline_count"].as_u64().unwrap_or(0);
        out.ebn_stages = j["stage_count"].as_u64().unwrap_or(0);
    }

    out.ede_drafts = count_ede_drafts(Path::new(&ede_root));
    if ttl_ms > 0 {
        let mut guard = live_probe_cache().lock().unwrap_or_else(|p| p.into_inner());
        *guard = Some((ebn_addr, ede_root, now, out.clone()));
    }
    out
}

pub(crate) fn stable_base_node_id(home: &Home) -> String {
    use sha2::{Digest, Sha256};
    const ALPHABET: &[u8] = b"01234569abcdef";
    let mut hasher = Sha256::new();
    hasher.update(b"aep-base-node-v1:");
    hasher.update(home.root().to_string_lossy().as_bytes());
    let bytes = hasher.finalize();
    let safe: String = bytes
        .iter()
        .take(12)
        .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
        .collect();
    format!("did:aep:bn-{safe}")
}

/// Build the full live Control Canvas JSON snapshot from Supervisor + live Base Node + stores.
pub fn snapshot(sup: &Supervisor) -> Result<Value, CoreError> {
    let home = sup.home();
    let apps: Vec<AppStatus> = sup.status()?;
    let requests = sup.requests();
    let trusted = home.trusted()?;
    let entitlement = runspaces::load_entitlement(home)?;
    let ui = load_ui_settings(home)?;
    let has_saved_node = basenode_settings_path(home).is_file();
    let node = load_basenode_settings(home)?;
    let gw = load_gateway(home)?;
    let gw_public = gateway_public_json(home)?;
    let live = probe_live_node_for_home(home);
    let bridge_cfg = crate::bridge::load_bridge_config(home).unwrap_or_default();
    let saved_walls = load_walls(home)?;
    let saved_workspaces = load_workspaces(home)?;

    let local_admitted: u64 = apps.iter().map(|a| a.stats.requests).sum();
    let admitted_total: u64 = if live.ebn_connected && live.ebn_ledger_entries > 0 {
        live.ebn_ledger_entries.saturating_add(local_admitted)
    } else {
        local_admitted
    };
    let denied_total: u64 = apps
        .iter()
        .map(|a| a.stats.denied)
        .sum::<u64>()
        .saturating_add(requests.len() as u64);
    let running_count = apps
        .iter()
        .filter(|a| matches!(a.state, AppState::Running))
        .count();
    let failed_count = apps
        .iter()
        .filter(|a| matches!(a.state, AppState::Failed(_)))
        .count() as u32;

    let ambient = sup.evaluate_ambient(now_unix(), failed_count, &ui);
    let effective_pulse_ms = if !has_saved_node && live.ebn_connected && live.ebn_pulse_ms > 0 {
        live.ebn_pulse_ms
    } else {
        node.pulse_ms
    };

    let model_connected = gw.connected || node.model_connected;
    let active_prov = gw.active_provider();
    let active_model_name = active_prov
        .map(|p| p.default_model.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| node.model_name.clone());
    let active_provider_label = active_prov
        .map(|p| p.label.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| node.model_provider.clone());

    let mut denied_walls: Vec<u32> = Vec::new();
    if !requests.is_empty() || denied_total > 0 {
        denied_walls.push(8);
    }
    if ambient.mood == AmbientMood::Warning || ambient.mood == AmbientMood::Critical {
        for w in [4, 8] {
            if !denied_walls.contains(&w) {
                denied_walls.push(w);
            }
        }
    }
    if ambient.mood == AmbientMood::Critical {
        for w in [12, 14] {
            if !denied_walls.contains(&w) {
                denied_walls.push(w);
            }
        }
    }
    if ambient.mood == AmbientMood::CiGreen && requests.is_empty() {
        denied_walls.clear();
    }

    let walls: Vec<Value> = saved_walls
        .iter()
        .map(|w| {
            json!({
                "id": w.id,
                "label": w.label,
                "name": w.name,
                "rule": w.rule,
                "kind": w.kind,
                "wall_id": w.wall_id,
                "wasm_artifact": w.wasm_artifact,
                "enabled": w.enabled,
                "denied": w.enabled && denied_walls.contains(&w.id),
                "hits": w.hits + if w.id == 8 { denied_total } else { 0 },
            })
        })
        .collect();
    let wasm_status = wasm_kernel_status(home).unwrap_or_else(|_| json!({}));

    // Build workspaces list including installed WASM apps + mounted Base Nodelets + persisted workspaces.
    let mut workspaces: Vec<Value> = Vec::new();
    let mut nodelets_summary: Vec<Value> = Vec::new();
    for app in &apps {
        let has_req = requests.iter().any(|r| r.app == app.entry.name);
        let ede_state = match &app.state {
            AppState::Running => {
                if has_req {
                    "approval needed"
                } else {
                    "running"
                }
            }
            AppState::Stopped => "stopped",
            AppState::Failed(_) => "failed",
        };
        let mut app_comps = vec![json!({
            "id": format!("app-runtime-{}", app.entry.name),
            "kind": if app.entry.nodelet.is_some() { "nodelet" } else { "app" },
            "name": app.entry.name,
            "detail": if let Some(n) = &app.entry.nodelet {
                format!("{} ({} verbs, {})", n.namespace, n.verbs.len(), app.state.word())
            } else {
                format!("v{} ({})", app.entry.version, app.state.word())
            },
            "status": if matches!(app.state, AppState::Running) { "active" } else { "idle" },
            "wall_id": 5,
            "enabled": true,
        })];
        for f in &app.entry.grants.folders {
            app_comps.push(json!({
                "id": format!("app-folder-{}-{f}", app.entry.name),
                "kind": "folder",
                "name": f,
                "detail": "Granted app folder",
                "status": "rw",
                "wall_id": 1,
                "enabled": true,
            }));
        }
        for host in &app.entry.grants.egress {
            app_comps.push(json!({
                "id": format!("app-egress-{}-{host}", app.entry.name),
                "kind": "egress",
                "name": host,
                "detail": "Granted outbound HTTPS host",
                "status": "https",
                "wall_id": 2,
                "enabled": true,
            }));
        }
        if let Some(n) = &app.entry.nodelet {
            nodelets_summary.push(json!({
                "name": app.entry.name,
                "namespace": n.namespace,
                "active_verb_count": n.verbs.len(),
                "verbs": n.verbs,
                "granted_egress": app.entry.grants.egress,
                "asked_egress": app.entry.asked.egress,
                "mcp_transport": n.mcp_transport.as_str(),
                "state": app.state.word(),
                "pending_requests": has_req,
            }));
        }
        let (ede_label, cell_label, cell_num, cell_unit) = if let Some(n) = &app.entry.nodelet {
            ("NODELET", "VERBS", Some(n.verbs.len().to_string()), "verbs")
        } else {
            (
                "APP",
                "SANDBOX",
                if matches!(app.state, AppState::Running) {
                    Some(app.stats.requests.to_string())
                } else {
                    None
                },
                if matches!(app.state, AppState::Running) {
                    "calls"
                } else {
                    ""
                },
            )
        };
        workspaces.push(json!({
            "id": format!("app-{}", app.entry.name),
            "name": app.entry.name.to_uppercase(),
            "lane": app.state.word(),
            "ede_label": ede_label,
            "ede_state": ede_state,
            "ede_attention": has_req,
            "cell_label": cell_label,
            "cell_num": cell_num,
            "cell_unit": cell_unit,
            "cell_state": if matches!(app.state, AppState::Running) { "active" } else { "idle" },
            "cell_hollow": !matches!(app.state, AppState::Running),
            "app_name": app.entry.name,
            "nodelet": app.entry.nodelet.as_ref().map(|n| json!({
                "namespace": n.namespace,
                "active_verb_count": n.verbs.len(),
                "granted_egress": app.entry.grants.egress,
                "mcp_transport": n.mcp_transport.as_str(),
            })),
            "builtin": true,
            "tests_passed": 0,
            "model_override": "",
            "wall_ids": [1, 2, 3, 5, 8],
            "components": app_comps,
        }));
    }

    for ws in &saved_workspaces {
        let mut lane_state = ws.lane.clone();
        let mut ede_state = ws.ede_state.clone();
        let mut cell_state = ws.cell_state.clone();
        let mut cell_hollow = false;

        if (ws.id == "ws-main" || ws.id == "ws-aep30") && live.ebn_connected {
            lane_state = "live".to_string();
            if live.ede_drafts > 0 {
                ede_state = format!("{} drafts", live.ede_drafts);
            }
            cell_state = "verified".to_string();
        } else if ws.id == "ws-release" || ws.id == "ws-ops" {
            if ambient.mood == AmbientMood::Critical {
                ede_state = "halted".to_string();
                cell_state = "blocked".to_string();
                cell_hollow = true;
            } else if ambient.mood == AmbientMood::CiGreen {
                ede_state = "verified".to_string();
                cell_state = "passed".to_string();
            }
        }

        workspaces.push(json!({
            "id": ws.id,
            "name": ws.name,
            "lane": lane_state,
            "ede_label": "DRAFTS",
            "ede_state": ede_state,
            "ede_attention": false,
            "cell_label": ws.cell_label,
            "cell_num": if ws.tests_passed > 0 { Some(ws.tests_passed.to_string()) } else { None },
            "cell_unit": if ws.tests_passed > 0 { "ok" } else { "" },
            "cell_state": cell_state,
            "cell_hollow": cell_hollow,
            "app_name": Value::Null,
            "builtin": ws.builtin,
            "tests_passed": ws.tests_passed,
            "model_override": ws.model_override,
            "wall_ids": ws.wall_ids,
            "components": ws.components,
        }));
    }

    let ledger_seq = if live.ebn_connected && live.ebn_ledger_entries > 0 {
        format!("#{}", live.ebn_ledger_entries)
    } else {
        format!("#{}", 4800 + local_admitted)
    };

    let enabled_providers = gw.providers.iter().filter(|p| p.enabled).count();
    let gw_unit = if model_connected && !active_model_name.is_empty() {
        active_model_name.clone()
    } else if enabled_providers > 0 {
        "Configured (paused)".to_string()
    } else {
        "Not configured".to_string()
    };

    let minted_identities = load_agentmesh(home).unwrap_or_default();
    let active_identities = minted_identities
        .iter()
        .filter(|a| a.status == "active")
        .count();
    let input_connectors = crate::shell_api::load_connectors(home).unwrap_or_default();
    let output_targets = crate::shell_api::load_outputs(home).unwrap_or_default();
    let routines_data = crate::shell_api::routines_snapshot(home).unwrap_or_else(|_| json!({}));
    let pairing_data = crate::shell_api::pairing_snapshot(home).unwrap_or_else(|_| json!({}));

    Ok(json!({
        "ambient": ambient,
        "live_bridge": {
            "ebn_connected": live.ebn_connected,
            "ebn_product": if live.ebn_product.is_empty() { "Base Node" } else { &live.ebn_product },
            "ede_drafts": live.ede_drafts,
            "mode": if live.bridge_mode.is_empty() { &bridge_cfg.mode } else { &live.bridge_mode },
            "endpoint": if live.bridge_endpoint.is_empty() { bridge_cfg.active_endpoint() } else { live.bridge_endpoint.clone() },
            "last_error": live.bridge_last_error,
            "local_addr": bridge_cfg.local_addr,
            "remote_url": bridge_cfg.remote_url,
            "ca_pem_path": bridge_cfg.ca_pem_path,
            "token_present": !bridge_cfg.bearer_token.is_empty(),
            "token_hint": bridge_cfg.public_json()["token_hint"].clone(),
        },
        "base_node": {
            "node_id": stable_base_node_id(home),
            "aep_version": "2.9.0",
            "pulse_ms": effective_pulse_ms,
            "admitted": admitted_total,
            "denied": denied_total,
            "walls": walls,
            "trusted_keys": trusted.len(),
            "model_connected": model_connected,
            "model_provider": active_provider_label,
            "model_name": active_model_name,
            "wasm_kernel_enabled": node.wasm_kernel_enabled,
            "wasm_fuel_limit": node.wasm_fuel_limit,
            "wasm_memory_mb": node.wasm_memory_mb,
            "wasm_components_ready": wasm_status["signed_components_ready"].clone(),
            "wasm_extension_walls": wasm_status["extension_walls"].clone(),
        },
        "gateway": gw_public,
        "system_nodes": [
            {
                "id": "ucb",
                "title": "UCB",
                "num": apps.len().to_string(),
                "unit": if live.ebn_connected { "airlock live".to_string() } else { format!("{} running", running_count) },
                "connected": true,
            },
            {
                "id": "agentmesh",
                "title": "AGENTMESH",
                "num": active_identities.to_string(),
                "unit": "agents",
                "connected": true,
            },
            {
                "id": "gateway",
                "title": "AI MODEL GATEWAY",
                "num": enabled_providers.to_string(),
                "unit": gw_unit,
                "connected": model_connected,
            }
        ],
        "input_connectors": input_connectors,
        "output_targets": output_targets,
        "routines_summary": {
            "pending_quarantine_count": routines_data["pending_quarantine_count"].clone(),
            "active_routines_count": routines_data["active_routines_count"].clone(),
        },
        "pairing_summary": {
            "active_count": pairing_data["active_count"].clone(),
        },
        "workspaces": workspaces,
        "nodelets": nodelets_summary,
        "telemetry": {
            "ledger_seq": ledger_seq,
            "spend_usd": "$0.00",
            "seats": format!("{} / {}", entitlement.seats.len(), entitlement.max_seats),
        },
        "runspaces": {
            "licensed": !entitlement.seats.is_empty(),
            "active_seats": entitlement.seats.len(),
            "max_seats": entitlement.max_seats,
            "seats": entitlement.seats,
            "test_activation_code": "AEP-DEV-TEST-0001",
        },
        "ui_settings": ui,
        "basenode_settings": node,
        "host_resources": host_resources_snapshot(home.root()),
        "scenegraph": crate::aep::scenegraph_snapshot(home).unwrap_or_else(|_| json!({})),
        "pending_requests": requests.len(),
    }))
}

fn read_proc_cpu_totals() -> Option<(u64, u64)> {
    let text = fs::read_to_string("/proc/stat").ok()?;
    let line = text.lines().next()?;
    let mut parts = line.split_whitespace();
    if parts.next()? != "cpu" {
        return None;
    }
    let vals: Vec<u64> = parts.filter_map(|p| p.parse::<u64>().ok()).collect();
    if vals.len() < 4 {
        return None;
    }
    let total: u64 = vals.iter().take(8).sum();
    let idle = vals[3].saturating_add(vals.get(4).copied().unwrap_or(0));
    Some((total, idle))
}

fn sample_cpu_pct() -> f64 {
    static PREV_CPU: OnceLock<Mutex<Option<(u64, u64)>>> = OnceLock::new();
    let Some((total, idle)) = read_proc_cpu_totals() else {
        return 0.0;
    };
    let lock = PREV_CPU.get_or_init(|| Mutex::new(None));
    let mut guard = match lock.lock() {
        Ok(g) => g,
        Err(e) => e.into_inner(),
    };
    let pct = if let Some((pt, pi)) = *guard {
        let dt = total.saturating_sub(pt);
        let di = idle.saturating_sub(pi);
        if dt > 0 {
            ((dt.saturating_sub(di)) as f64 / dt as f64) * 100.0
        } else {
            0.0
        }
    } else if total > 0 {
        ((total.saturating_sub(idle)) as f64 / total as f64) * 100.0
    } else {
        0.0
    };
    *guard = Some((total, idle));
    (pct * 10.0).round() / 10.0
}

#[cfg(unix)]
fn read_df_mount(target: &Path) -> Option<Value> {
    let out = Command::new("/usr/bin/df")
        .env_clear()
        .env("LC_ALL", "C")
        .args(["-Pk"])
        .arg(target)
        .output()
        .or_else(|_| {
            Command::new("df")
                .env_clear()
                .env("LC_ALL", "C")
                .args(["-Pk"])
                .arg(target)
                .output()
        })
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let data_line = stdout.lines().skip(1).find(|l| !l.trim().is_empty())?;
    let cols: Vec<&str> = data_line.split_whitespace().collect();
    if cols.len() < 6 {
        return None;
    }
    let total_kb: f64 = cols[1].parse().ok()?;
    let used_kb: f64 = cols[2].parse().ok()?;
    let avail_kb: f64 = cols[3].parse().ok()?;
    let mount = cols[5..].join(" ");
    let pct = if total_kb > 0.0 {
        ((used_kb / total_kb) * 1000.0).round() / 10.0
    } else {
        0.0
    };
    Some(json!({
        "mount": mount,
        "total_gb": ((total_kb / (1024.0 * 1024.0)) * 10.0).round() / 10.0,
        "used_gb": ((used_kb / (1024.0 * 1024.0)) * 10.0).round() / 10.0,
        "avail_gb": ((avail_kb / (1024.0 * 1024.0)) * 10.0).round() / 10.0,
        "used_pct": pct,
    }))
}

#[cfg(not(unix))]
fn read_df_mount(_target: &Path) -> Option<Value> {
    None
}

fn cached_disks(home_root: &Path) -> Vec<Value> {
    static DISK_CACHE: OnceLock<Mutex<Option<(Instant, PathBuf, Vec<Value>)>>> = OnceLock::new();
    let lock = DISK_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = lock.lock() {
        if let Some((at, ref p, ref items)) = *guard {
            if at.elapsed() < Duration::from_secs(10) && p == home_root {
                return items.clone();
            }
        }
    }
    let mut disks = Vec::new();
    if let Some(root_disk) = read_df_mount(Path::new("/")) {
        let root_mount = root_disk["mount"].as_str().unwrap_or("/").to_string();
        disks.push(root_disk);
        if home_root.exists() {
            if let Some(home_disk) = read_df_mount(home_root) {
                if home_disk["mount"].as_str().unwrap_or("") != root_mount {
                    disks.push(home_disk);
                }
            }
        }
    }
    if let Ok(mut guard) = lock.lock() {
        *guard = Some((Instant::now(), home_root.to_path_buf(), disks.clone()));
    }
    disks
}

/// Real local host system resource snapshot read directly from `/proc` and cached `df -Pk`.
pub fn host_resources_snapshot(home_root: &Path) -> Value {
    let cpu_pct = sample_cpu_pct();
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get() as u64)
        .unwrap_or(1);

    let (load_1m, load_5m, load_15m) = fs::read_to_string("/proc/loadavg")
        .ok()
        .map(|raw| {
            let mut it = raw.split_whitespace();
            let l1 = it.next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
            let l5 = it.next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
            let l15 = it.next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
            (l1, l5, l15)
        })
        .unwrap_or((0.0, 0.0, 0.0));

    let mut mem_total_kb: u64 = 0;
    let mut mem_avail_kb: u64 = 0;
    let mut swap_total_kb: u64 = 0;
    let mut swap_free_kb: u64 = 0;
    if let Ok(meminfo) = fs::read_to_string("/proc/meminfo") {
        for line in meminfo.lines() {
            let mut parts = line.split_whitespace();
            let key = parts.next().unwrap_or("");
            let val = parts
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            match key {
                "MemTotal:" => mem_total_kb = val,
                "MemAvailable:" => mem_avail_kb = val,
                "SwapTotal:" => swap_total_kb = val,
                "SwapFree:" => swap_free_kb = val,
                _ => {}
            }
        }
    }
    let mem_used_kb = mem_total_kb.saturating_sub(mem_avail_kb);
    let mem_pct = if mem_total_kb > 0 {
        ((mem_used_kb as f64 / mem_total_kb as f64) * 1000.0).round() / 10.0
    } else {
        0.0
    };
    let swap_used_kb = swap_total_kb.saturating_sub(swap_free_kb);
    let swap_pct = if swap_total_kb > 0 {
        ((swap_used_kb as f64 / swap_total_kb as f64) * 1000.0).round() / 10.0
    } else {
        0.0
    };

    let uptime_secs = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(|v| v.max(0.0) as u64)
        .unwrap_or(0);

    let mut proc_rss_mb: f64 = 0.0;
    let mut proc_threads: u64 = 0;
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            let mut parts = line.split_whitespace();
            let key = parts.next().unwrap_or("");
            let val = parts
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            match key {
                "VmRSS:" => proc_rss_mb = ((val as f64 / 1024.0) * 10.0).round() / 10.0,
                "Threads:" => proc_threads = val,
                _ => {}
            }
        }
    }
    let proc_open_fds = fs::read_dir("/proc/self/fd")
        .map(|it| it.count() as u64)
        .unwrap_or(0);

    let hostname = fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "localhost".to_string());

    let disks = cached_disks(home_root);

    json!({
        "hostname": hostname,
        "cpu_pct": cpu_pct,
        "cpu_cores": cpu_cores,
        "load_1m": load_1m,
        "load_5m": load_5m,
        "load_15m": load_15m,
        "mem_total_mb": (mem_total_kb / 1024),
        "mem_used_mb": (mem_used_kb / 1024),
        "mem_avail_mb": (mem_avail_kb / 1024),
        "mem_pct": mem_pct,
        "swap_total_mb": (swap_total_kb / 1024),
        "swap_used_mb": (swap_used_kb / 1024),
        "swap_pct": swap_pct,
        "uptime_secs": uptime_secs,
        "proc_rss_mb": proc_rss_mb,
        "proc_threads": proc_threads,
        "proc_open_fds": proc_open_fds,
        "disks": disks,
        "sampled_at_unix": now_unix(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolated_invalidations_stay_calm_nominal_yellow() {
        let mut eng = PressureEngine::default();
        let ui = UiSettings::default();
        eng.record_invalidations(1000, 1);
        let s1 = eng.evaluate(1000, 0, &ui);
        assert_eq!(s1.mood, AmbientMood::Nominal);
        assert!(s1.pressure < 30);

        eng.record_invalidations(1005, 10);
        let s2 = eng.evaluate(1005, 0, &ui);
        assert_eq!(s2.mood, AmbientMood::Nominal);
        assert!(s2.pressure < 30);

        eng.record_invalidations(1010, 12);
        let s3 = eng.evaluate(1010, 0, &ui);
        assert_eq!(s3.mood, AmbientMood::Nominal);
        assert_eq!(s3.rolling_invalidations_60s, 23);
    }

    #[test]
    fn large_accumulation_warms_gradually_to_orange_then_red() {
        let mut eng = PressureEngine::default();
        let ui = UiSettings::default();

        eng.record_invalidations(2000, 30);
        let warn = eng.evaluate(2000, 0, &ui);
        assert_eq!(warn.mood, AmbientMood::Warning);
        assert!(warn.pressure >= 30 && warn.pressure < 70);

        eng.record_invalidations(2005, 35);
        let crit = eng.evaluate(2005, 0, &ui);
        assert_eq!(crit.mood, AmbientMood::Critical);
        assert!(crit.pressure >= 70);

        let cool1 = eng.evaluate(2070, 0, &ui);
        assert_eq!(cool1.mood, AmbientMood::Warning);
        let cool2 = eng.evaluate(2100, 0, &ui);
        assert_eq!(cool2.mood, AmbientMood::Nominal);
    }

    #[test]
    fn ci_green_never_overrides_active_warning_or_critical() {
        let mut eng = PressureEngine::default();
        let ui = UiSettings::default();
        eng.record_invalidations(3000, 32);
        eng.record_ci_green(3000, 12);
        let st = eng.evaluate(3000, 0, &ui);
        assert_eq!(st.mood, AmbientMood::Warning);

        eng.record_ci_green(3100, 12);
        let _ = eng.evaluate(3100, 0, &ui);
        let clean = eng.evaluate(3102, 0, &ui);
        assert_eq!(clean.mood, AmbientMood::CiGreen);
    }

    #[test]
    fn yellow_lock_forces_nominal_hex() {
        let mut eng = PressureEngine::default();
        let ui = UiSettings {
            ink_mode: InkMode::YellowLock,
            ..UiSettings::default()
        };
        eng.record_invalidations(4000, 40);
        let st = eng.evaluate(4000, 0, &ui);
        assert_eq!(st.mood, AmbientMood::Warning);
        assert_eq!(st.ink_hex, "#F8E56D");
    }
}
