//! Deterministic cost and latency provider/model router (`BalanceEngine`).
//!
//! Replaces non-deterministic `Math.random()` with smooth deterministic weighted
//! selection, tracks EWMA + p95 latency per provider/model and supports
//! `cost-optimized` and `cost-latency-pareto` routing backed by `PriceCatalog`.

use crate::pricing::{split_model_id, PriceCatalog};
use crate::types::BalanceStrategy;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeightedTarget {
    pub id: String,
    /// Integer weight (e.g. `50`, `30`, `20`).
    pub weight: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BalanceConfig {
    pub strategy: BalanceStrategy,
    #[serde(default)]
    pub providers: Vec<WeightedTarget>,
    #[serde(default)]
    pub models: Vec<WeightedTarget>,
}

#[derive(Debug, Clone)]
struct LatencyStats {
    samples: VecDeque<u64>,
    ewma_ms_x100: u64,
}

impl LatencyStats {
    fn new(first_ms: u64) -> Self {
        let mut samples = VecDeque::new();
        samples.push_back(first_ms);
        Self {
            samples,
            ewma_ms_x100: first_ms.saturating_mul(100),
        }
    }

    fn record(&mut self, latency_ms: u64) {
        self.samples.push_back(latency_ms);
        if self.samples.len() > 100 {
            self.samples.pop_front();
        }
        // Alpha = 0.25 -> ewma = (3 * prev + 1 * sample*100) / 4
        let sample_scaled = latency_ms.saturating_mul(100);
        self.ewma_ms_x100 = (self
            .ewma_ms_x100
            .saturating_mul(3)
            .saturating_add(sample_scaled))
            / 4;
    }

    fn p95_ms(&self) -> u64 {
        if self.samples.is_empty() {
            return 0;
        }
        let mut sorted: Vec<u64> = self.samples.iter().copied().collect();
        sorted.sort_unstable();
        let idx = ((sorted.len().saturating_mul(95)).saturating_add(99) / 100)
            .saturating_sub(1)
            .min(sorted.len() - 1);
        sorted[idx]
    }
}

#[derive(Debug, Clone, Default)]
pub struct BalanceEngine {
    configs: BTreeMap<String, BalanceConfig>,
    latencies: BTreeMap<String, LatencyStats>,
    /// Deterministic smooth weighted round-robin current weights per endpoint key.
    swrr_state: BTreeMap<String, BTreeMap<String, i64>>,
}

impl BalanceEngine {
    pub fn new(configs: BTreeMap<String, BalanceConfig>) -> Self {
        Self {
            configs,
            latencies: BTreeMap::new(),
            swrr_state: BTreeMap::new(),
        }
    }

    pub fn record_latency(&mut self, key: &str, latency_ms: u64) {
        match self.latencies.get_mut(key) {
            Some(stats) => stats.record(latency_ms),
            None => {
                self.latencies
                    .insert(key.to_string(), LatencyStats::new(latency_ms));
            }
        }
    }

    pub fn ewma_latency_ms(&self, key: &str) -> Option<u64> {
        self.latencies.get(key).map(|s| s.ewma_ms_x100 / 100)
    }

    pub fn p95_latency_ms(&self, key: &str) -> Option<u64> {
        self.latencies.get(key).map(LatencyStats::p95_ms)
    }

    /// Deterministically select the next healthy provider for `endpoint_type`.
    pub fn select_provider<F>(
        &mut self,
        endpoint_type: &str,
        catalog: Option<&PriceCatalog>,
        mut is_healthy: F,
    ) -> Option<String>
    where
        F: FnMut(&str) -> bool,
    {
        let cfg = self.configs.get(endpoint_type)?.clone();
        let healthy: Vec<WeightedTarget> = cfg
            .providers
            .into_iter()
            .filter(|p| is_healthy(&p.id))
            .collect();
        if healthy.is_empty() {
            return None;
        }
        match cfg.strategy {
            BalanceStrategy::BalancedLatency | BalanceStrategy::ModelLatency => {
                let mut best: Option<(&WeightedTarget, u64)> = None;
                for p in &healthy {
                    if let Some(stats) = self.latencies.get(&p.id) {
                        let score = stats.ewma_ms_x100;
                        if best.map(|(_, b)| score < b).unwrap_or(true) {
                            best = Some((p, score));
                        }
                    }
                }
                if let Some((p, _)) = best {
                    return Some(p.id.clone());
                }
                self.pick_swrr(endpoint_type, &healthy)
            }
            BalanceStrategy::CostOptimized => {
                if let Some(cat) = catalog {
                    let mut best: Option<(String, u128)> = None;
                    for p in &healthy {
                        let min_price = cat
                            .list_by_provider(&p.id)
                            .into_iter()
                            .map(|e| {
                                e.price
                                    .prompt_per_million_micro_usd
                                    .saturating_add(e.price.completion_per_million_micro_usd)
                            })
                            .min();
                        if let Some(cost) = min_price {
                            if best.as_ref().map(|(_, b)| cost < *b).unwrap_or(true) {
                                best = Some((p.id.clone(), cost));
                            }
                        }
                    }
                    if let Some((id, _)) = best {
                        return Some(id);
                    }
                }
                self.pick_swrr(endpoint_type, &healthy)
            }
            BalanceStrategy::CostLatencyPareto => {
                // Score = normalized_cost * normalized_latency (pure integer product; lowest wins).
                let mut best: Option<(String, u128)> = None;
                for p in &healthy {
                    let cost = catalog
                        .and_then(|cat| {
                            cat.list_by_provider(&p.id)
                                .into_iter()
                                .map(|e| {
                                    e.price
                                        .prompt_per_million_micro_usd
                                        .saturating_add(e.price.completion_per_million_micro_usd)
                                })
                                .min()
                        })
                        .unwrap_or(1_000_000);
                    let lat = self
                        .latencies
                        .get(&p.id)
                        .map(|s| (s.ewma_ms_x100 as u128).max(1))
                        .unwrap_or(10_000);
                    let score = cost.max(1).saturating_mul(lat);
                    if best.as_ref().map(|(_, b)| score < *b).unwrap_or(true) {
                        best = Some((p.id.clone(), score));
                    }
                }
                best.map(|(id, _)| id)
            }
            BalanceStrategy::ProviderWeighted | BalanceStrategy::ModelWeighted => {
                self.pick_swrr(endpoint_type, &healthy)
            }
        }
    }

    /// Deterministically resolve the best healthy `provider/model` target.
    pub fn resolve_model<F>(
        &mut self,
        endpoint_type: &str,
        catalog: Option<&PriceCatalog>,
        mut is_healthy: F,
    ) -> Option<String>
    where
        F: FnMut(&str) -> bool,
    {
        let cfg = self.configs.get(endpoint_type)?.clone();
        let healthy: Vec<WeightedTarget> = cfg
            .models
            .into_iter()
            .filter(|m| {
                let (prov, _) = split_model_id(&m.id);
                is_healthy(prov)
            })
            .collect();
        if healthy.is_empty() {
            return None;
        }
        match cfg.strategy {
            BalanceStrategy::CostOptimized => {
                if let Some(cat) = catalog {
                    let ids: Vec<String> = healthy.iter().map(|m| m.id.clone()).collect();
                    if let Some(cheapest) = cat.find_cheapest(&ids) {
                        return Some(format!("{}/{}", cheapest.provider, cheapest.model));
                    }
                }
                self.pick_swrr(&format!("model:{endpoint_type}"), &healthy)
            }
            BalanceStrategy::BalancedLatency | BalanceStrategy::ModelLatency => {
                let mut best: Option<(String, u64)> = None;
                for m in &healthy {
                    let (prov, _) = split_model_id(&m.id);
                    let lat = self
                        .latencies
                        .get(&m.id)
                        .or_else(|| self.latencies.get(prov))
                        .map(|s| s.ewma_ms_x100);
                    if let Some(score) = lat {
                        if best.as_ref().map(|(_, b)| score < *b).unwrap_or(true) {
                            best = Some((m.id.clone(), score));
                        }
                    }
                }
                best.map(|(id, _)| id)
                    .or_else(|| self.pick_swrr(&format!("model:{endpoint_type}"), &healthy))
            }
            _ => self.pick_swrr(&format!("model:{endpoint_type}"), &healthy),
        }
    }

    /// Smooth Weighted Round-Robin (100 % deterministic, zero PRNG flakiness).
    fn pick_swrr(&mut self, key: &str, targets: &[WeightedTarget]) -> Option<String> {
        let first = targets.first()?;
        let total: i64 = targets.iter().map(|t| i64::from(t.weight)).sum();
        if total <= 0 {
            return Some(first.id.clone());
        }
        let state = self.swrr_state.entry(key.to_string()).or_default();
        let mut best_id = first.id.clone();
        let mut best_val = i64::MIN;
        for t in targets {
            let cur = state.entry(t.id.clone()).or_insert(0);
            *cur = cur.saturating_add(i64::from(t.weight));
            if *cur > best_val {
                best_val = *cur;
                best_id = t.id.clone();
            }
        }
        if let Some(v) = state.get_mut(&best_id) {
            *v = v.saturating_sub(total);
        }
        Some(best_id)
    }
}
