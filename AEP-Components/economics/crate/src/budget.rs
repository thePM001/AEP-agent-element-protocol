//! Hierarchical multi-scope, sliding-window velocity and governed-block spend
//! circuit breaker budget enforcer backed by optional durable WAL persistence.

use crate::store::{EconomicsWalStore, WalRecord};
use crate::types::{
    BudgetMode, BudgetPeriod, BudgetScope, BudgetTier, EconomicsError, HierarchicalBudgetStatus,
    MicroUsd, ScopeBudgetStatus, VelocityRule,
};
use std::collections::{BTreeMap, VecDeque};

const HOUR_MS: i64 = 3_600_000;
const DAY_MS: i64 = 86_400_000;
const MONTH_MS: i64 = 30 * DAY_MS;

/// Context mapping each hierarchical scope to its active identifier.
#[derive(Debug, Clone, Default)]
pub struct BudgetScopeContext {
    pub request_id: String,
    pub session_id: String,
    pub agent_id: String,
    pub user_id: String,
    pub workspace_id: String,
    pub wrap_id: String,
}

impl BudgetScopeContext {
    pub fn key_for(&self, scope: BudgetScope) -> String {
        let raw = match scope {
            BudgetScope::PerRequest => self.request_id.as_str(),
            BudgetScope::PerSession => self.session_id.as_str(),
            BudgetScope::PerAgent => self.agent_id.as_str(),
            BudgetScope::PerUser => self.user_id.as_str(),
            BudgetScope::PerWorkspace => self.workspace_id.as_str(),
            BudgetScope::PerWrap => self.wrap_id.as_str(),
        };
        if raw.trim().is_empty() {
            String::from("default")
        } else {
            raw.trim().to_string()
        }
    }
}

#[derive(Debug, Clone)]
struct GovernedBlockState {
    consecutive_blocks: u32,
    tripped_until_ms: Option<i64>,
}

/// Exact-integer hierarchical budget enforcer with sliding-window velocity caps,
/// governed-block spend circuit breaker and optional durable WAL persistence.
#[derive(Debug, Clone)]
pub struct BudgetEnforcer {
    enabled: bool,
    tiers: Vec<BudgetTier>,
    velocity: Option<VelocityRule>,
    max_consecutive_governed_blocks: Option<u32>,
    governed_block_cooldown_ms: i64,
    spent: BTreeMap<(BudgetScope, String), MicroUsd>,
    period_starts_ms: BTreeMap<(BudgetScope, String), i64>,
    velocity_events: BTreeMap<String, VecDeque<(i64, MicroUsd)>>,
    rolling_24h_x402: BTreeMap<String, VecDeque<(i64, MicroUsd)>>,
    governed_blocks: BTreeMap<String, GovernedBlockState>,
    wal: Option<EconomicsWalStore>,
}

impl BudgetEnforcer {
    pub fn new(enabled: bool, tiers: Vec<BudgetTier>) -> Self {
        Self {
            enabled,
            tiers,
            velocity: None,
            max_consecutive_governed_blocks: None,
            governed_block_cooldown_ms: 60_000,
            spent: BTreeMap::new(),
            period_starts_ms: BTreeMap::new(),
            velocity_events: BTreeMap::new(),
            rolling_24h_x402: BTreeMap::new(),
            governed_blocks: BTreeMap::new(),
            wal: None,
        }
    }

    pub fn with_velocity(mut self, rule: VelocityRule) -> Self {
        self.velocity = Some(rule);
        self
    }

    pub fn with_governed_block_guard(mut self, max_consecutive: u32, cooldown_ms: i64) -> Self {
        self.max_consecutive_governed_blocks = Some(max_consecutive.max(1));
        self.governed_block_cooldown_ms = cooldown_ms.max(1_000);
        self
    }

    /// Attach a durable WAL store and replay prior state (DENY on corrupt WAL).
    pub fn with_wal(mut self, store: EconomicsWalStore) -> Result<Self, EconomicsError> {
        let records = store.load_all()?;
        for rec in records {
            self.apply_wal_record(&rec);
        }
        self.wal = Some(store);
        Ok(self)
    }

    fn apply_wal_record(&mut self, rec: &WalRecord) {
        match rec {
            WalRecord::BudgetReserve {
                ts_ms,
                scope,
                scope_key,
                amount_micro_usd,
            } => {
                let entry = self
                    .spent
                    .entry((*scope, scope_key.clone()))
                    .or_insert(MicroUsd::ZERO);
                *entry = entry.saturating_add(*amount_micro_usd);
                self.period_starts_ms
                    .entry((*scope, scope_key.clone()))
                    .or_insert(*ts_ms);
                if *scope == BudgetScope::PerAgent || *scope == BudgetScope::PerSession {
                    self.velocity_events
                        .entry(scope_key.clone())
                        .or_default()
                        .push_back((*ts_ms, *amount_micro_usd));
                }
            }
            WalRecord::BudgetRelease {
                scope,
                scope_key,
                amount_micro_usd,
                ..
            } => {
                if let Some(entry) = self.spent.get_mut(&(*scope, scope_key.clone())) {
                    *entry = entry.saturating_sub(*amount_micro_usd);
                }
            }
            WalRecord::BudgetSettle {
                scope,
                scope_key,
                reserved_micro_usd,
                actual_micro_usd,
                ..
            } => {
                let entry = self
                    .spent
                    .entry((*scope, scope_key.clone()))
                    .or_insert(MicroUsd::ZERO);
                *entry = entry
                    .saturating_sub(*reserved_micro_usd)
                    .saturating_add(*actual_micro_usd);
            }
            WalRecord::BudgetReset {
                ts_ms,
                scope,
                scope_key,
            } => match (scope, scope_key) {
                (Some(s), Some(k)) => {
                    self.spent.remove(&(*s, k.clone()));
                    self.period_starts_ms.insert((*s, k.clone()), *ts_ms);
                }
                _ => {
                    self.spent.clear();
                    self.period_starts_ms.clear();
                }
            },
            _ => {}
        }
    }

    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        for tier in &self.tiers {
            if tier.hard_cap_micro_usd.raw() == 0 {
                errors.push(format!(
                    "{} hard_cap_micro_usd must be > 0",
                    tier.scope.as_str()
                ));
            }
            if tier.soft_warning_bps > 10_000 {
                errors.push(format!(
                    "{} soft_warning_bps must be between 0 and 10000",
                    tier.scope.as_str()
                ));
            }
        }
        if let Some(v) = &self.velocity {
            if v.window_ms == 0 {
                errors.push(String::from("velocity.window_ms must be > 0"));
            }
            if v.max_spend_micro_usd.raw() == 0 || v.max_calls == 0 {
                errors.push(String::from("velocity limits must be > 0"));
            }
        }
        errors
    }

    /// Evict expired periods based on explicit bridge/kernel timestamp `now_ms`.
    pub fn maybe_reset_periods(&mut self, ctx: &BudgetScopeContext, now_ms: i64) {
        for tier in &self.tiers {
            if tier.period == BudgetPeriod::PerRequest || tier.scope == BudgetScope::PerRequest {
                continue;
            }
            let key = (tier.scope, ctx.key_for(tier.scope));
            let window_ms = match tier.period {
                BudgetPeriod::Hourly => HOUR_MS,
                BudgetPeriod::Daily => DAY_MS,
                BudgetPeriod::Monthly => MONTH_MS,
                BudgetPeriod::PerRequest => continue,
            };
            if let Some(&start_ms) = self.period_starts_ms.get(&key) {
                if now_ms.saturating_sub(start_ms) >= window_ms {
                    self.spent.insert(key.clone(), MicroUsd::ZERO);
                    self.period_starts_ms.insert(key.clone(), now_ms);
                    if let Some(wal) = &self.wal {
                        let _ = wal.append(&WalRecord::BudgetReset {
                            ts_ms: now_ms,
                            scope: Some(key.0),
                            scope_key: Some(key.1),
                        });
                    }
                }
            }
        }
    }

    /// Evaluate every configured tier, velocity rule and governed-block circuit breaker
    /// in a single collect-all pass (never mutating state).
    pub fn check_all(
        &self,
        proposed: MicroUsd,
        ctx: &BudgetScopeContext,
        now_ms: i64,
    ) -> HierarchicalBudgetStatus {
        if !self.enabled {
            return HierarchicalBudgetStatus {
                allowed: true,
                warning: false,
                tiers: Vec::new(),
                denied_reasons: Vec::new(),
            };
        }

        let mut tier_results = Vec::with_capacity(self.tiers.len());
        let mut denied_reasons = Vec::new();
        let mut any_warning = false;

        // 1. Governed-block spend circuit breaker
        let block_key = format!(
            "{}:{}",
            ctx.key_for(BudgetScope::PerAgent),
            ctx.key_for(BudgetScope::PerSession)
        );
        if let Some(state) = self.governed_blocks.get(&block_key) {
            if let Some(until_ms) = state.tripped_until_ms {
                if now_ms < until_ms {
                    denied_reasons.push(format!(
                        "Governed-block spend circuit breaker open for '{block_key}' until {until_ms} ms"
                    ));
                }
            }
        }

        // 2. Hierarchical tiers
        for tier in &self.tiers {
            let scope_key = ctx.key_for(tier.scope);
            let is_per_req =
                tier.scope == BudgetScope::PerRequest || tier.period == BudgetPeriod::PerRequest;
            let current = if is_per_req {
                MicroUsd::ZERO
            } else {
                self.spent
                    .get(&(tier.scope, scope_key.clone()))
                    .copied()
                    .unwrap_or(MicroUsd::ZERO)
            };
            let new_total = current.saturating_add(proposed);
            let cap = tier.hard_cap_micro_usd;
            let warning = tier.soft_warning_bps > 0
                && cap.raw() > 0
                && new_total.raw().saturating_mul(10_000)
                    >= cap.raw().saturating_mul(tier.soft_warning_bps as u128);
            if warning {
                any_warning = true;
            }
            let exceeded = new_total > cap;
            let (allowed, reason) = if exceeded {
                match tier.mode {
                    BudgetMode::Deny => {
                        let r = format!(
                            "Budget hard cap exceeded for {} '{}': {} > {}",
                            tier.scope.as_str(),
                            scope_key,
                            new_total,
                            cap
                        );
                        denied_reasons.push(r.clone());
                        (false, Some(r))
                    }
                    BudgetMode::Quota => {
                        let r = format!(
                            "Quota exhausted for {} '{}'",
                            tier.scope.as_str(),
                            scope_key
                        );
                        denied_reasons.push(r.clone());
                        (false, Some(r))
                    }
                    BudgetMode::Warn => (true, None),
                }
            } else {
                (true, None)
            };
            let remaining = if allowed {
                cap.saturating_sub(new_total)
            } else {
                cap.saturating_sub(current)
            };
            tier_results.push(ScopeBudgetStatus {
                scope: tier.scope,
                scope_key,
                allowed,
                warning,
                spent_micro_usd: current,
                hard_cap_micro_usd: cap,
                remaining_micro_usd: remaining,
                reason,
            });
        }

        // 3. Sliding-window spend velocity rule
        if let Some(vel) = &self.velocity {
            let agent_key = ctx.key_for(BudgetScope::PerAgent);
            let cutoff = now_ms.saturating_sub(vel.window_ms as i64);
            let mut window_spend = MicroUsd::ZERO;
            let mut window_calls: u64 = 0;
            if let Some(events) = self.velocity_events.get(&agent_key) {
                for (ts, amt) in events {
                    if *ts >= cutoff && *ts <= now_ms {
                        window_spend = window_spend.saturating_add(*amt);
                        window_calls = window_calls.saturating_add(1);
                    }
                }
            }
            let next_spend = window_spend.saturating_add(proposed);
            let next_calls = window_calls.saturating_add(1);
            if next_spend > vel.max_spend_micro_usd {
                denied_reasons.push(format!(
                    "Velocity spend cap exceeded for agent '{agent_key}': {next_spend} > {} in {} ms",
                    vel.max_spend_micro_usd, vel.window_ms
                ));
            }
            if next_calls > vel.max_calls {
                denied_reasons.push(format!(
                    "Velocity call cap exceeded for agent '{agent_key}': {next_calls} > {} calls in {} ms",
                    vel.max_calls, vel.window_ms
                ));
            }
        }

        HierarchicalBudgetStatus {
            allowed: denied_reasons.is_empty(),
            warning: any_warning,
            tiers: tier_results,
            denied_reasons,
        }
    }

    /// Atomic check + reserve across every configured tier and velocity tracker, persisted to WAL.
    pub fn check_and_reserve(
        &mut self,
        proposed: MicroUsd,
        ctx: &BudgetScopeContext,
        now_ms: i64,
    ) -> Result<HierarchicalBudgetStatus, EconomicsError> {
        self.maybe_reset_periods(ctx, now_ms);
        let status = self.check_all(proposed, ctx, now_ms);
        if !status.allowed {
            return Ok(status);
        }
        if !self.enabled {
            return Ok(status);
        }
        for tier in &self.tiers {
            if tier.scope == BudgetScope::PerRequest || tier.period == BudgetPeriod::PerRequest {
                continue;
            }
            let key = (tier.scope, ctx.key_for(tier.scope));
            let entry = self.spent.entry(key.clone()).or_insert(MicroUsd::ZERO);
            *entry = entry.saturating_add(proposed);
            self.period_starts_ms.entry(key.clone()).or_insert(now_ms);
            if let Some(wal) = &self.wal {
                wal.append(&WalRecord::BudgetReserve {
                    ts_ms: now_ms,
                    scope: key.0,
                    scope_key: key.1,
                    amount_micro_usd: proposed,
                })?;
            }
        }
        if let Some(vel) = &self.velocity {
            let agent_key = ctx.key_for(BudgetScope::PerAgent);
            let cutoff = now_ms.saturating_sub(vel.window_ms as i64);
            let q = self.velocity_events.entry(agent_key).or_default();
            while let Some(&(ts, _)) = q.front() {
                if ts < cutoff {
                    q.pop_front();
                } else {
                    break;
                }
            }
            q.push_back((now_ms, proposed));
        }
        Ok(status)
    }

    /// Release a previously reserved estimate (never underflows below zero).
    pub fn release(
        &mut self,
        reserved: MicroUsd,
        ctx: &BudgetScopeContext,
        now_ms: i64,
    ) -> Result<(), EconomicsError> {
        if !self.enabled {
            return Ok(());
        }
        for tier in &self.tiers {
            if tier.scope == BudgetScope::PerRequest || tier.period == BudgetPeriod::PerRequest {
                continue;
            }
            let key = (tier.scope, ctx.key_for(tier.scope));
            if let Some(entry) = self.spent.get_mut(&key) {
                *entry = entry.saturating_sub(reserved);
            }
            if let Some(wal) = &self.wal {
                wal.append(&WalRecord::BudgetRelease {
                    ts_ms: now_ms,
                    scope: key.0,
                    scope_key: key.1,
                    amount_micro_usd: reserved,
                })?;
            }
        }
        Ok(())
    }

    /// Reconcile a pre-dispatch reservation against exact actual usage (supports both allow and governed-block charges).
    pub fn settle_actual(
        &mut self,
        reserved: MicroUsd,
        actual: MicroUsd,
        ctx: &BudgetScopeContext,
        now_ms: i64,
    ) -> Result<(), EconomicsError> {
        if !self.enabled {
            return Ok(());
        }
        for tier in &self.tiers {
            if tier.scope == BudgetScope::PerRequest || tier.period == BudgetPeriod::PerRequest {
                continue;
            }
            let key = (tier.scope, ctx.key_for(tier.scope));
            let entry = self.spent.entry(key.clone()).or_insert(MicroUsd::ZERO);
            *entry = entry.saturating_sub(reserved).saturating_add(actual);
            if let Some(wal) = &self.wal {
                wal.append(&WalRecord::BudgetSettle {
                    ts_ms: now_ms,
                    scope: key.0,
                    scope_key: key.1,
                    reserved_micro_usd: reserved,
                    actual_micro_usd: actual,
                })?;
            }
        }
        Ok(())
    }

    /// Record a scanner/policy governed output block to feed the Governed-Block Spend Circuit Breaker.
    /// Returns `true` when the breaker trips into cooldown.
    pub fn record_governed_block(&mut self, ctx: &BudgetScopeContext, now_ms: i64) -> bool {
        let Some(limit) = self.max_consecutive_governed_blocks else {
            return false;
        };
        let block_key = format!(
            "{}:{}",
            ctx.key_for(BudgetScope::PerAgent),
            ctx.key_for(BudgetScope::PerSession)
        );
        let state = self
            .governed_blocks
            .entry(block_key)
            .or_insert(GovernedBlockState {
                consecutive_blocks: 0,
                tripped_until_ms: None,
            });
        state.consecutive_blocks = state.consecutive_blocks.saturating_add(1);
        if state.consecutive_blocks >= limit {
            state.tripped_until_ms = Some(now_ms.saturating_add(self.governed_block_cooldown_ms));
            return true;
        }
        false
    }

    /// Reset consecutive governed-block counter on a clean governed completion.
    pub fn record_clean_completion(&mut self, ctx: &BudgetScopeContext) {
        let block_key = format!(
            "{}:{}",
            ctx.key_for(BudgetScope::PerAgent),
            ctx.key_for(BudgetScope::PerSession)
        );
        if let Some(state) = self.governed_blocks.get_mut(&block_key) {
            state.consecutive_blocks = 0;
        }
    }

    pub fn spent(&self, scope: BudgetScope, scope_key: &str) -> MicroUsd {
        self.spent
            .get(&(scope, scope_key.to_string()))
            .copied()
            .unwrap_or(MicroUsd::ZERO)
    }

    pub fn tiers(&self) -> &[BudgetTier] {
        &self.tiers
    }

    pub fn velocity_rule(&self) -> Option<&VelocityRule> {
        self.velocity.as_ref()
    }

    /// Exact sum of x402 buyer spend recorded for `agent_id` inside the rolling 86,400 s
    /// (`86_400_000 ms`) window ending at `now_ms`.
    pub fn rolling_24h_spent(&self, agent_id: &str, now_ms: i64) -> MicroUsd {
        let key = if agent_id.trim().is_empty() {
            "default"
        } else {
            agent_id.trim()
        };
        let cutoff = now_ms.saturating_sub(DAY_MS);
        let Some(events) = self.rolling_24h_x402.get(key) else {
            return MicroUsd::ZERO;
        };
        let mut total = MicroUsd::ZERO;
        for &(ts, amt) in events {
            if ts >= cutoff && ts <= now_ms {
                total = total.saturating_add(amt);
            }
        }
        total
    }

    /// Pure read-only check of `proposed` against the rolling 86,400 s buyer spend cap.
    /// Returns the projected rolling total on allow or `EconomicsError::BudgetDenied` on excess.
    pub fn check_rolling_24h_cap(
        &self,
        agent_id: &str,
        proposed: MicroUsd,
        rolling_24h_cap: MicroUsd,
        now_ms: i64,
    ) -> Result<MicroUsd, EconomicsError> {
        let current = self.rolling_24h_spent(agent_id, now_ms);
        let projected = current.saturating_add(proposed);
        if projected > rolling_24h_cap {
            return Err(EconomicsError::BudgetDenied(format!(
                "x402 rolling 86,400 s cap exceeded for agent '{}': {} > {}",
                agent_id.trim(),
                projected,
                rolling_24h_cap
            )));
        }
        Ok(projected)
    }

    /// Record an x402 buyer spend reservation into the rolling 86,400 s bucket, evicting entries
    /// older than `now_ms - 86_400_000`.
    pub fn record_rolling_24h_spend(&mut self, agent_id: &str, amount: MicroUsd, now_ms: i64) {
        let key = if agent_id.trim().is_empty() {
            String::from("default")
        } else {
            agent_id.trim().to_string()
        };
        let cutoff = now_ms.saturating_sub(DAY_MS);
        let q = self.rolling_24h_x402.entry(key).or_default();
        while let Some(&(ts, _)) = q.front() {
            if ts < cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
        q.push_back((now_ms, amount));
    }

    /// Compensating release of a previously reserved rolling 86,400 s x402 buyer spend amount
    /// (for example when isolated signing fails before upstream retry).
    pub fn release_rolling_24h_spend(&mut self, agent_id: &str, amount: MicroUsd) {
        let key = if agent_id.trim().is_empty() {
            "default"
        } else {
            agent_id.trim()
        };
        let Some(q) = self.rolling_24h_x402.get_mut(key) else {
            return;
        };
        let mut remaining = amount.raw();
        for (_ts, entry) in q.iter_mut().rev() {
            if remaining == 0 {
                break;
            }
            let take = entry.raw().min(remaining);
            *entry = MicroUsd::new(entry.raw().saturating_sub(take));
            remaining = remaining.saturating_sub(take);
        }
        q.retain(|(_, amt)| amt.raw() > 0);
    }
}
