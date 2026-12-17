//! Latency-aware provider router, exact micro-USD budget ledger and core stateful
//! `ModelGatewayEngine` for `aep-model-gateway`.

use super::*;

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
    invalid_cap: bool,
}

impl BudgetLedger {
    /// Construct a budget ledger enforcing `DENY on miss`: an invalid (non-finite, negative or
    /// overflowing) `Some(cap_usd)` locks the ledger so every reservation is denied instead of
    /// dropping the cap to unlimited.
    pub fn with_cap_usd(cap_usd: Option<f64>) -> Self {
        let (hard_cap_micro_usd, invalid_cap) = match cap_usd {
            None => (None, false),
            Some(c) => match aep_economics::MicroUsd::from_usd_f64(c) {
                Ok(cap) => (Some(cap), false),
                Err(_) => (Some(aep_economics::MicroUsd::ZERO), true),
            },
        };
        Self {
            hard_cap_micro_usd,
            spent_micro_usd: aep_economics::MicroUsd::ZERO,
            invalid_cap,
        }
    }

    pub fn has_invalid_cap(&self) -> bool {
        self.invalid_cap
    }

    pub fn reserve_micro_usd(&mut self, estimate_micro_usd: u64) -> Result<(), GatewayError> {
        if self.invalid_cap {
            return Err(GatewayError::BudgetExceeded(String::from(
                "invalid non-finite or negative budget cap (DENY on miss)",
            )));
        }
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

    /// Compute a conservative upper-bound micro-USD cost estimate for a request using configured
    /// provider pricing, rejecting non-finite or negative rates with `DENY on miss`.
    pub fn estimate_request_cost_micro_usd(
        &self,
        provider: ProviderKind,
        model: &str,
        request: &ModelRequest,
    ) -> Result<u64, GatewayError> {
        let Some(price) = self
            .policy
            .pricing
            .get(&format!("{}/{model}", provider.as_str()))
            .or_else(|| self.policy.pricing.get(provider.as_str()))
        else {
            return Ok(0);
        };
        if !price.prompt_per_million_usd.is_finite()
            || price.prompt_per_million_usd < 0.0
            || !price.completion_per_million_usd.is_finite()
            || price.completion_per_million_usd < 0.0
        {
            return Err(GatewayError::Config(format!(
                "invalid pricing for '{}/{model}' (DENY on miss)",
                provider.as_str()
            )));
        }
        let input_tokens = (request.joined_text().len() as u64).div_ceil(4).max(1);
        let output_tokens = u64::from(request.max_tokens.unwrap_or(1_024));
        let usage = TokenUsage {
            input_tokens,
            output_tokens,
            total_tokens: input_tokens.saturating_add(output_tokens),
        };
        let cost = compute_cost_usd(
            usage,
            price.prompt_per_million_usd,
            price.completion_per_million_usd,
        );
        let micro = aep_economics::MicroUsd::from_usd_f64(cost.total_cost_usd)
            .map_err(|e| GatewayError::InvalidRequest(e.to_string()))?;
        Ok(u64::try_from(micro.raw()).unwrap_or(u64::MAX))
    }

    pub fn settle_governed_success(
        &mut self,
        provider: ProviderKind,
        model: &str,
        usage: TokenUsage,
        latency_ms: u64,
        reserved_micro_usd: u64,
    ) -> CostBreakdown {
        self.settle_governed_block(provider, model, usage, latency_ms, reserved_micro_usd)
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
        let actual_micro = if cost.total_cost_usd.is_finite() && cost.total_cost_usd >= 0.0 {
            aep_economics::MicroUsd::from_usd_f64(cost.total_cost_usd)
                .ok()
                .and_then(|m| u64::try_from(m.raw()).ok())
                .unwrap_or(u64::MAX)
        } else {
            reserved_micro_usd
        };
        self.budget
            .settle_actual_micro_usd(reserved_micro_usd, actual_micro);
        self.router.record_success(provider, latency_ms);
        cost
    }
}
