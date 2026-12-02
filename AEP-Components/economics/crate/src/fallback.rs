//! Bounded sliding-window circuit breaker and provider fallback manager.
//!
//! Replaces lifetime cumulative error ratios (which mask sudden outages after
//! thousands of earlier successes) with a bounded sliding count/time window
//! and explicit `Closed -> Open -> HalfOpen` state transitions with probe caps.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FallbackConfig {
    pub enabled: bool,
    pub max_retries: u32,
    /// Failure ratio threshold in basis points (`1000` = `10.00 %`).
    pub error_ratio_threshold_bps: u32,
    pub window_size: usize,
    pub window_ms: i64,
    pub grace_period_min_requests: usize,
    pub default_retry_after_ms: i64,
    pub restore_buffer_ms: i64,
    pub half_open_max_probes: u32,
}

impl Default for FallbackConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_retries: 2,
            error_ratio_threshold_bps: 1_000,
            window_size: 100,
            window_ms: 60_000,
            grace_period_min_requests: 10,
            default_retry_after_ms: 30_000,
            restore_buffer_ms: 30_000,
            half_open_max_probes: 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderHealth {
    pub provider: String,
    pub state: CircuitState,
    pub window_requests: usize,
    pub window_errors: usize,
    pub error_ratio_bps: u32,
    pub last_checked_ms: i64,
}

#[derive(Debug, Clone)]
struct ProviderRecord {
    state: CircuitState,
    /// Sliding window of `(ts_ms, is_error)`.
    outcomes: VecDeque<(i64, bool)>,
    opened_at_ms: Option<i64>,
    rate_limited_until_ms: Option<i64>,
    half_open_probes_used: u32,
    last_checked_ms: i64,
}

impl ProviderRecord {
    fn new(now_ms: i64) -> Self {
        Self {
            state: CircuitState::Closed,
            outcomes: VecDeque::new(),
            opened_at_ms: None,
            rate_limited_until_ms: None,
            half_open_probes_used: 0,
            last_checked_ms: now_ms,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FallbackManager {
    config: FallbackConfig,
    providers: BTreeMap<String, ProviderRecord>,
}

impl FallbackManager {
    pub fn new(config: FallbackConfig) -> Self {
        Self {
            config,
            providers: BTreeMap::new(),
        }
    }

    pub fn register_provider(&mut self, provider: &str, now_ms: i64) {
        self.providers
            .entry(provider.to_string())
            .or_insert_with(|| ProviderRecord::new(now_ms));
    }

    pub fn record_success(&mut self, provider: &str, now_ms: i64) {
        self.register_provider(provider, now_ms);
        if let Some(rec) = self.providers.get_mut(provider) {
            rec.outcomes.push_back((now_ms, false));
            rec.last_checked_ms = now_ms;
            if rec.state == CircuitState::HalfOpen {
                rec.state = CircuitState::Closed;
                rec.opened_at_ms = None;
                rec.half_open_probes_used = 0;
            }
        }
        self.recompute(provider, now_ms);
    }

    pub fn record_error(&mut self, provider: &str, now_ms: i64) {
        self.register_provider(provider, now_ms);
        if let Some(rec) = self.providers.get_mut(provider) {
            rec.outcomes.push_back((now_ms, true));
            rec.last_checked_ms = now_ms;
            if rec.state == CircuitState::HalfOpen {
                rec.state = CircuitState::Open;
                rec.opened_at_ms = Some(now_ms);
                rec.half_open_probes_used = 0;
                return;
            }
        }
        self.recompute(provider, now_ms);
    }

    pub fn record_rate_limit(&mut self, provider: &str, retry_after_ms: Option<i64>, now_ms: i64) {
        self.register_provider(provider, now_ms);
        let delay = retry_after_ms
            .filter(|&d| d > 0)
            .unwrap_or(self.config.default_retry_after_ms);
        if let Some(rec) = self.providers.get_mut(provider) {
            rec.outcomes.push_back((now_ms, true));
            rec.rate_limited_until_ms = Some(now_ms.saturating_add(delay));
            rec.last_checked_ms = now_ms;
        }
        self.recompute(provider, now_ms);
    }

    fn prune_window(rec: &mut ProviderRecord, cfg: &FallbackConfig, now_ms: i64) {
        let cutoff = now_ms.saturating_sub(cfg.window_ms);
        while let Some(&(ts, _)) = rec.outcomes.front() {
            if ts < cutoff || rec.outcomes.len() > cfg.window_size {
                rec.outcomes.pop_front();
            } else {
                break;
            }
        }
    }

    fn recompute(&mut self, provider: &str, now_ms: i64) {
        let Some(rec) = self.providers.get_mut(provider) else {
            return;
        };
        Self::prune_window(rec, &self.config, now_ms);

        if let Some(until) = rec.rate_limited_until_ms {
            if now_ms < until {
                rec.state = CircuitState::HalfOpen;
                return;
            }
            rec.rate_limited_until_ms = None;
        }

        let total = rec.outcomes.len();
        let errors = rec.outcomes.iter().filter(|&&(_, is_err)| is_err).count();
        if total < self.config.grace_period_min_requests {
            if rec.state != CircuitState::Open {
                rec.state = CircuitState::Closed;
            }
            return;
        }
        let ratio_bps = ((errors as u128).saturating_mul(10_000) / (total as u128)) as u32;
        if ratio_bps >= self.config.error_ratio_threshold_bps {
            if rec.state != CircuitState::Open {
                rec.opened_at_ms = Some(now_ms);
            }
            rec.state = CircuitState::Open;
        } else if ratio_bps >= self.config.error_ratio_threshold_bps / 2 {
            rec.state = CircuitState::HalfOpen;
            rec.opened_at_ms = None;
        } else {
            rec.state = CircuitState::Closed;
            rec.opened_at_ms = None;
            rec.half_open_probes_used = 0;
        }
    }

    /// Check whether `provider` may receive a call at `now_ms`.
    /// Transitions `Open -> HalfOpen` after `restore_buffer_ms` with bounded probes.
    pub fn is_healthy(&mut self, provider: &str, now_ms: i64) -> bool {
        if !self.config.enabled {
            return true;
        }
        let Some(rec) = self.providers.get_mut(provider) else {
            return true;
        };
        if let Some(until) = rec.rate_limited_until_ms {
            if now_ms >= until {
                rec.rate_limited_until_ms = None;
            }
        }
        match rec.state {
            CircuitState::Closed => true,
            CircuitState::HalfOpen => {
                if rec.half_open_probes_used < self.config.half_open_max_probes {
                    rec.half_open_probes_used = rec.half_open_probes_used.saturating_add(1);
                    true
                } else {
                    false
                }
            }
            CircuitState::Open => {
                if let Some(since) = rec.opened_at_ms {
                    if now_ms.saturating_sub(since) > self.config.restore_buffer_ms {
                        rec.state = CircuitState::HalfOpen;
                        rec.opened_at_ms = None;
                        rec.half_open_probes_used = 1;
                        return true;
                    }
                }
                false
            }
        }
    }

    pub fn health(&self, provider: &str, now_ms: i64) -> Option<ProviderHealth> {
        let rec = self.providers.get(provider)?;
        let cutoff = now_ms.saturating_sub(self.config.window_ms);
        let mut total = 0usize;
        let mut errors = 0usize;
        for &(ts, is_err) in &rec.outcomes {
            if ts >= cutoff {
                total += 1;
                if is_err {
                    errors += 1;
                }
            }
        }
        let ratio_bps = if total > 0 {
            ((errors as u128).saturating_mul(10_000) / (total as u128)) as u32
        } else {
            0
        };
        Some(ProviderHealth {
            provider: provider.to_string(),
            state: rec.state,
            window_requests: total,
            window_errors: errors,
            error_ratio_bps: ratio_bps,
            last_checked_ms: rec.last_checked_ms,
        })
    }

    pub fn max_retries(&self) -> u32 {
        self.config.max_retries
    }
}
