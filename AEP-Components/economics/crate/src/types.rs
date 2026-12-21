//! Core exact-integer types for AEP 2.9 Component 14 (Economics).
//!
//! All currency values use exact `u128` micro-USD (`1 USD = 1_000_000 micro-USD`)
//! to eliminate IEEE-754 floating-point drift across high-frequency inference
//! calls and x402 nanopayments.

use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;

/// One US dollar expressed in exact micro-USD.
pub const MICRO_USD_PER_USD: u128 = 1_000_000;

/// Exact integer micro-USD amount (`1_000_000 = $1.000000`).
/// Serializes as `u64` (up to `u64::MAX`) or decimal string for larger values so
/// serde tagged enums and JavaScript JSON interop never hit `u128` buffering limits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MicroUsd(pub u128);

impl Serialize for MicroUsd {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if let Ok(v) = u64::try_from(self.0) {
            serializer.serialize_u64(v)
        } else {
            serializer.serialize_str(&self.0.to_string())
        }
    }
}

impl<'de> Deserialize<'de> for MicroUsd {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = MicroUsd;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a non-negative integer or decimal string micro-USD amount")
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(MicroUsd(u128::from(v)))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                u128::try_from(v)
                    .map(MicroUsd)
                    .map_err(|_| E::custom("negative micro-USD refused"))
            }
            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Self::Value, E> {
                s.trim()
                    .parse::<u128>()
                    .map(MicroUsd)
                    .map_err(|_| E::custom("invalid micro-USD string"))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

impl MicroUsd {
    pub const ZERO: Self = Self(0);

    pub const fn new(raw: u128) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u128 {
        self.0
    }

    /// Convert a finite non-negative USD float into exact integer micro-USD (rounded half-away-from-zero).
    pub fn from_usd_f64(usd: f64) -> Result<Self, EconomicsError> {
        if !usd.is_finite() || usd < 0.0 {
            return Err(EconomicsError::InvalidAmount(format!(
                "USD amount must be finite and non-negative, got {usd}"
            )));
        }
        let scaled = (usd * (MICRO_USD_PER_USD as f64)).round();
        if !scaled.is_finite() || scaled < 0.0 || scaled > (u128::MAX as f64) {
            return Err(EconomicsError::InvalidAmount(format!(
                "USD amount out of representable micro-USD range: {usd}"
            )));
        }
        Ok(Self(scaled as u128))
    }

    /// Format as exact `$X.YYYYYY` string using pure integer division/remainder.
    pub fn format_usd(self) -> String {
        let dollars = self.0 / MICRO_USD_PER_USD;
        let frac = self.0 % MICRO_USD_PER_USD;
        format!("${dollars}.{frac:06}")
    }

    /// Convert to `f64` USD for interop displays only (never for accounting math).
    pub fn to_usd_f64(self) -> f64 {
        (self.0 as f64) / (MICRO_USD_PER_USD as f64)
    }

    pub const fn saturating_add(self, rhs: Self) -> Self {
        Self(self.0.saturating_add(rhs.0))
    }

    pub const fn saturating_sub(self, rhs: Self) -> Self {
        Self(self.0.saturating_sub(rhs.0))
    }

    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        self.0.checked_add(rhs.0).map(Self)
    }
}

impl fmt::Display for MicroUsd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_usd())
    }
}

#[derive(Debug, Error)]
pub enum EconomicsError {
    #[error("invalid amount: {0}")]
    InvalidAmount(String),
    #[error("unknown model pricing (DENY on miss): {provider}/{model}")]
    UnknownModelPricing { provider: String, model: String },
    #[error("budget denied: {0}")]
    BudgetDenied(String),
    #[error("velocity limit exceeded: {0}")]
    VelocityExceeded(String),
    #[error("governed-block spend circuit breaker open: {0}")]
    GovernedBlockTripped(String),
    #[error("scanner / egress gate denied: {0}")]
    ScannerDenied(String),
    #[error("dynAEP causal or temporal gate denied: {0}")]
    DynAepDenied(String),
    #[error("x402 payment error: {0}")]
    X402(String),
    #[error("audit ledger persistence failed (DENY on miss): {0}")]
    AuditDenied(String),
    #[error("policy validation failed (DENY on miss): {0}")]
    PolicyInvalid(String),
    #[error("concurrency limit or queue cap exceeded: {0}")]
    ConcurrencyDenied(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("{code}: {detail} (sku={sku_id}, skill={fa_skill_url})")]
    EntitlementRequired {
        code: String,
        sku_id: String,
        detail: String,
        fa_skill_url: String,
        human_fallback_url: Option<String>,
    },
}

/// Price per million tokens stored in exact integer micro-USD per million tokens.
/// Note: `$3.00 / 1M tokens` equals `3_000_000 micro-USD / 1M tokens = 3 micro-USD / token`.
/// To preserve sub-micro-USD prices (e.g. `$0.15 / 1M tokens = 0.15 micro-USD / token`),
/// rates are stored in micro-USD per 1M tokens (`prompt_per_million_micro_usd = 150_000` for `$0.15/1M`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelPrice {
    /// Micro-USD per 1,000,000 prompt tokens (`$3.00/1M` -> `3_000_000`).
    pub prompt_per_million_micro_usd: u128,
    /// Micro-USD per 1,000,000 completion tokens (`$15.00/1M` -> `15_000_000`).
    pub completion_per_million_micro_usd: u128,
    /// Micro-USD per 1,000,000 cache-read tokens (optional; defaults to prompt price if omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_read_per_million_micro_usd: Option<u128>,
    /// Micro-USD per 1,000,000 cache-write tokens (optional; defaults to prompt price if omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write_per_million_micro_usd: Option<u128>,
}

impl ModelPrice {
    /// Construct from USD-per-million floats (e.g., `3.0` for `$3.00 / 1M tokens`),
    /// validating finite non-negative values.
    pub fn from_usd_per_million(
        prompt_usd: f64,
        completion_usd: f64,
        cache_read_usd: Option<f64>,
        cache_write_usd: Option<f64>,
    ) -> Result<Self, EconomicsError> {
        let prompt = MicroUsd::from_usd_f64(prompt_usd)?.raw();
        let completion = MicroUsd::from_usd_f64(completion_usd)?.raw();
        let cache_read = match cache_read_usd {
            Some(v) => Some(MicroUsd::from_usd_f64(v)?.raw()),
            None => None,
        };
        let cache_write = match cache_write_usd {
            Some(v) => Some(MicroUsd::from_usd_f64(v)?.raw()),
            None => None,
        };
        Ok(Self {
            prompt_per_million_micro_usd: prompt,
            completion_per_million_micro_usd: completion,
            cache_read_per_million_micro_usd: cache_read,
            cache_write_per_million_micro_usd: cache_write,
        })
    }

    /// Compute exact cost in micro-USD for `tokens` at `rate_per_million_micro_usd`,
    /// rounding ceiling (`ceil(tokens * rate / 1_000_000)`) so budget checks never undercount.
    pub fn cost_for_tokens_ceil(tokens: u64, rate_per_million_micro_usd: u128) -> MicroUsd {
        if tokens == 0 || rate_per_million_micro_usd == 0 {
            return MicroUsd::ZERO;
        }
        let numerator = (tokens as u128).saturating_mul(rate_per_million_micro_usd);
        let ceil_micro = numerator.saturating_add(MICRO_USD_PER_USD - 1) / MICRO_USD_PER_USD;
        MicroUsd(ceil_micro)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriceCatalogEntry {
    pub provider: String,
    pub model: String,
    pub price: ModelPrice,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CostEstimate {
    pub provider: String,
    pub model: String,
    pub estimated_input_tokens: u64,
    pub estimated_output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub prompt_micro_usd: MicroUsd,
    pub completion_micro_usd: MicroUsd,
    pub cache_read_micro_usd: MicroUsd,
    pub cache_write_micro_usd: MicroUsd,
    pub total_micro_usd: MicroUsd,
    pub from_cache: bool,
}

impl CostEstimate {
    pub fn zero_cache_hit(provider: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            provider: provider.into(),
            model: model.into(),
            estimated_input_tokens: 0,
            estimated_output_tokens: 0,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            prompt_micro_usd: MicroUsd::ZERO,
            completion_micro_usd: MicroUsd::ZERO,
            cache_read_micro_usd: MicroUsd::ZERO,
            cache_write_micro_usd: MicroUsd::ZERO,
            total_micro_usd: MicroUsd::ZERO,
            from_cache: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BudgetScope {
    PerRequest,
    PerSession,
    PerAgent,
    PerUser,
    PerWorkspace,
    PerWrap,
}

impl BudgetScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PerRequest => "per-request",
            Self::PerSession => "per-session",
            Self::PerAgent => "per-agent",
            Self::PerUser => "per-user",
            Self::PerWorkspace => "per-workspace",
            Self::PerWrap => "per-wrap",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BudgetPeriod {
    PerRequest,
    Hourly,
    Daily,
    Monthly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BudgetMode {
    Deny,
    Warn,
    Quota,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetTier {
    pub scope: BudgetScope,
    pub period: BudgetPeriod,
    pub mode: BudgetMode,
    pub hard_cap_micro_usd: MicroUsd,
    /// Soft warning threshold in basis points (`8000` = `80.00 %`, `0` disables warning).
    pub soft_warning_bps: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VelocityRule {
    pub window_ms: u64,
    pub max_spend_micro_usd: MicroUsd,
    pub max_calls: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeBudgetStatus {
    pub scope: BudgetScope,
    pub scope_key: String,
    pub allowed: bool,
    pub warning: bool,
    pub spent_micro_usd: MicroUsd,
    pub hard_cap_micro_usd: MicroUsd,
    pub remaining_micro_usd: MicroUsd,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HierarchicalBudgetStatus {
    pub allowed: bool,
    pub warning: bool,
    pub tiers: Vec<ScopeBudgetStatus>,
    pub denied_reasons: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BalanceStrategy {
    ProviderWeighted,
    BalancedLatency,
    ModelWeighted,
    ModelLatency,
    CostOptimized,
    CostLatencyPareto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExactCacheConfig {
    pub enabled: bool,
    pub max_entries: usize,
    pub ttl_ms: u64,
}

impl Default for ExactCacheConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_entries: 1024,
            ttl_ms: 3_600_000,
        }
    }
}
