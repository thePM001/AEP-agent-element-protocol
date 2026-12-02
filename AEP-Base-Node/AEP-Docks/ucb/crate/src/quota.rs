//! Per-agent HTTP rate limiting and fair validator slot quotas (AEP29-UCB-003).
//!
//! Prevents one flooding external agent from starving other tenants on the
//! confined `aep-ucb-validate` subprocess pool or HTTP ingress surface.

use crate::validate_process::ValidateWaitError;
use aep_wall_set_backpressure::{ClosedWall, DenyReport, CLASS_SECURITY};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Default per-agent HTTP request rate limit (requests per minute).
pub const DEFAULT_RATE_LIMIT_PER_MIN: u32 = 120;
/// Default token-bucket burst allowance per agent.
pub const DEFAULT_RATE_BURST: u32 = 30;
/// Default total concurrent confined validator processes.
pub const DEFAULT_TOTAL_VALIDATE_SLOTS: usize = 4;
/// Default maximum concurrent validator processes per single agent.
pub const DEFAULT_MAX_SLOTS_PER_AGENT: usize = 1;

struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

/// Thread-safe per-agent token-bucket rate limiter.
pub struct AgentRateLimiter {
    rate_per_sec: f64,
    burst: f64,
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl AgentRateLimiter {
    pub fn new(requests_per_min: u32, burst: u32) -> Self {
        Self {
            rate_per_sec: f64::from(requests_per_min) / 60.0,
            burst: f64::from(burst.max(1)),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn disabled() -> Self {
        Self::new(0, 1)
    }

    /// Consume one token for `key`. Returns `Err(retry_after_secs)` when the bucket is empty.
    pub fn check(&self, key: &str) -> Result<(), u64> {
        if self.rate_per_sec <= 0.0 {
            return Ok(());
        }
        let now = Instant::now();
        let mut map = match self.buckets.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let entry = map.entry(key.to_string()).or_insert(Bucket {
            tokens: self.burst,
            last_refill: now,
        });
        let elapsed = now
            .saturating_duration_since(entry.last_refill)
            .as_secs_f64();
        entry.tokens = (entry.tokens + elapsed * self.rate_per_sec).min(self.burst);
        entry.last_refill = now;
        if entry.tokens >= 1.0 {
            entry.tokens -= 1.0;
            Ok(())
        } else {
            let missing = (1.0 - entry.tokens).max(0.0);
            let wait = (missing / self.rate_per_sec).ceil().max(1.0) as u64;
            Err(wait)
        }
    }
}

pub fn rate_limit_deny(agent_key: &str, retry_after_secs: u64) -> DenyReport {
    DenyReport::from_error_and_closed(
        &format!("rate limit exceeded for {agent_key}; retry after {retry_after_secs} s"),
        &[ClosedWall::with_class(
            "ucb.rate_limit",
            format!("per-agent request quota exhausted (retry_after={retry_after_secs}s)"),
            CLASS_SECURITY,
        )],
    )
}

/// Held permits for one confined validation run: both the agent's fair-share slot
/// and a slot from the shared validator pool.
pub struct FairSlotPermit {
    _agent_permit: OwnedSemaphorePermit,
    _shared_permit: OwnedSemaphorePermit,
}

/// Fair validator slot allocator combining a bounded per-agent semaphore with the
/// shared process-wide validator semaphore.
pub struct FairValidatorPool {
    shared: Arc<Semaphore>,
    max_per_agent: usize,
    per_agent: Mutex<HashMap<String, Arc<Semaphore>>>,
}

impl FairValidatorPool {
    pub fn new(shared: Arc<Semaphore>, max_per_agent: usize) -> Self {
        Self {
            shared,
            max_per_agent: max_per_agent.max(1),
            per_agent: Mutex::new(HashMap::new()),
        }
    }

    fn agent_semaphore(&self, agent_id: &str) -> Arc<Semaphore> {
        let mut map = match self.per_agent.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        Arc::clone(
            map.entry(agent_id.to_string())
                .or_insert_with(|| Arc::new(Semaphore::new(self.max_per_agent))),
        )
    }

    /// Acquire a per-agent permit first and then a shared pool permit within `timeout_ms`.
    pub async fn acquire_for(
        &self,
        agent_id: &str,
        timeout_ms: u64,
    ) -> Result<FairSlotPermit, ValidateWaitError> {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let agent_sem = self.agent_semaphore(agent_id);
        let rem1 = deadline.saturating_duration_since(Instant::now());
        let agent_permit = match tokio::time::timeout(rem1, agent_sem.acquire_owned()).await {
            Ok(Ok(p)) => p,
            Ok(Err(_)) | Err(_) => return Err(ValidateWaitError::Busy),
        };
        let rem2 = deadline.saturating_duration_since(Instant::now());
        let shared_permit =
            match tokio::time::timeout(rem2, Arc::clone(&self.shared).acquire_owned()).await {
                Ok(Ok(p)) => p,
                Ok(Err(_)) | Err(_) => return Err(ValidateWaitError::Busy),
            };
        Ok(FairSlotPermit {
            _agent_permit: agent_permit,
            _shared_permit: shared_permit,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_isolates_per_agent_buckets() {
        let rl = AgentRateLimiter::new(60, 2);
        assert!(rl.check("agent-a").is_ok());
        assert!(rl.check("agent-a").is_ok());
        let retry = rl.check("agent-a").unwrap_err();
        assert!(retry >= 1);
        // Agent B remains unaffected by Agent A's flood.
        assert!(rl.check("agent-b").is_ok());
    }

    #[tokio::test]
    async fn fair_validator_pool_prevents_single_agent_starvation() {
        let shared = Arc::new(Semaphore::new(2));
        let pool = FairValidatorPool::new(shared, 1);

        // Agent A grabs its 1 permitted slot.
        let _hold_a = pool.acquire_for("agent-a", 500).await.expect("slot a");
        // Second concurrent request from Agent A hits per-agent quota (Busy).
        assert_eq!(
            pool.acquire_for("agent-a", 40).await.err(),
            Some(ValidateWaitError::Busy)
        );
        // Agent B still acquires the second shared slot immediately without starvation.
        let _hold_b = pool.acquire_for("agent-b", 500).await.expect("slot b");
    }
}
