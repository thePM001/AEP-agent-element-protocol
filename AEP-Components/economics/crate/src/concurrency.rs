//! Per-agent fair bounded concurrency limiter preventing single-agent starvation
//! and unbounded queue memory growth.

use crate::types::EconomicsError;
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct FairConcurrencyLimiter {
    max_total: usize,
    max_per_agent: usize,
    max_queue_depth: usize,
    in_flight_total: usize,
    in_flight_by_agent: BTreeMap<String, usize>,
    queued: usize,
}

impl FairConcurrencyLimiter {
    pub fn new(max_total: usize, max_per_agent: usize, max_queue_depth: usize) -> Self {
        let total = max_total.max(1);
        let per_agent = max_per_agent.max(1).min(total);
        Self {
            max_total: total,
            max_per_agent: per_agent,
            max_queue_depth,
            in_flight_total: 0,
            in_flight_by_agent: BTreeMap::new(),
            queued: 0,
        }
    }

    /// Try to acquire a permit immediately while enforcing both total and per-agent fairness caps.
    pub fn try_acquire(&mut self, agent_id: &str) -> Result<(), EconomicsError> {
        let agent_key = if agent_id.trim().is_empty() {
            "default"
        } else {
            agent_id.trim()
        };
        let agent_cur = self.in_flight_by_agent.get(agent_key).copied().unwrap_or(0);
        if agent_cur >= self.max_per_agent {
            return Err(EconomicsError::ConcurrencyDenied(format!(
                "agent '{agent_key}' reached per-agent concurrency quota ({}/{})",
                agent_cur, self.max_per_agent
            )));
        }
        if self.in_flight_total >= self.max_total {
            return Err(EconomicsError::ConcurrencyDenied(format!(
                "concurrency pool saturated ({}/{})",
                self.in_flight_total, self.max_total
            )));
        }
        self.in_flight_total += 1;
        *self
            .in_flight_by_agent
            .entry(agent_key.to_string())
            .or_insert(0) += 1;
        Ok(())
    }

    /// Reserve a bounded queue slot (returns DENY if `max_queue_depth` is reached).
    pub fn try_enqueue(&mut self) -> Result<(), EconomicsError> {
        if self.queued >= self.max_queue_depth {
            return Err(EconomicsError::ConcurrencyDenied(format!(
                "wait queue cap reached ({}/{})",
                self.queued, self.max_queue_depth
            )));
        }
        self.queued += 1;
        Ok(())
    }

    pub fn dequeue(&mut self) {
        self.queued = self.queued.saturating_sub(1);
    }

    /// Release a previously held permit (double-release safe; never underflows).
    pub fn release(&mut self, agent_id: &str) {
        let agent_key = if agent_id.trim().is_empty() {
            "default"
        } else {
            agent_id.trim()
        };
        if let Some(cnt) = self.in_flight_by_agent.get_mut(agent_key) {
            if *cnt > 0 {
                *cnt -= 1;
                self.in_flight_total = self.in_flight_total.saturating_sub(1);
            }
            if *cnt == 0 {
                self.in_flight_by_agent.remove(agent_key);
            }
        }
    }

    pub fn active_total(&self) -> usize {
        self.in_flight_total
    }

    pub fn active_for_agent(&self, agent_id: &str) -> usize {
        self.in_flight_by_agent
            .get(agent_id.trim())
            .copied()
            .unwrap_or(0)
    }

    pub fn queued(&self) -> usize {
        self.queued
    }
}
