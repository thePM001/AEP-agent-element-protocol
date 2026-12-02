//! Three-Phase Bridge Recovery Protocol (`dynAEP` TA-3.4):
//! 1. `Halt`: stop admitting new events, record recovery epoch
//! 2. `Restore`: load verified checkpoint (`SqliteCausalStore` or `FileCausalStore`)
//!    and reconcile `AgentReregister` sequence counters
//! 3. `Verify`: prove causal DAG acyclicity, digest integrity and clock monotonicity
//!    before transitioning to `Complete` and resuming normal admits.

use crate::store::DurableCheckpoint;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryPhase {
    Idle,
    Halt,
    Restore,
    Verify,
    Complete,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentReregister {
    pub agent_id: String,
    pub last_sequence: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReregisterVerdict {
    pub agent_id: String,
    pub accepted: bool,
    pub expected_sequence: u64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BridgeRecoveryProtocol {
    pub phase: RecoveryPhase,
    pub started_at_ms: i64,
    pub max_recovery_gap_ms: i64,
    pub restored_checkpoint: Option<DurableCheckpoint>,
    pub reregistered_agents: BTreeMap<String, u64>,
    pub last_error: Option<String>,
}

impl Default for BridgeRecoveryProtocol {
    fn default() -> Self {
        Self::new(60_000)
    }
}

impl BridgeRecoveryProtocol {
    pub fn new(max_recovery_gap_ms: i64) -> Self {
        Self {
            phase: RecoveryPhase::Idle,
            started_at_ms: 0,
            max_recovery_gap_ms: max_recovery_gap_ms.max(1),
            restored_checkpoint: None,
            reregistered_agents: BTreeMap::new(),
            last_error: None,
        }
    }

    /// Phase 1: halt admits and prepare for state restore.
    pub fn begin_halt(&mut self, now_ms: i64) -> Result<RecoveryPhase, String> {
        if now_ms <= 0 {
            self.phase = RecoveryPhase::Failed;
            return Err(String::from("recovery requires positive bridge_ts_ms"));
        }
        self.phase = RecoveryPhase::Halt;
        self.started_at_ms = now_ms;
        self.restored_checkpoint = None;
        self.reregistered_agents.clear();
        self.last_error = None;
        Ok(self.phase)
    }

    /// Phase 2: restore verified durable checkpoint and validate recovery gap window.
    pub fn restore_checkpoint(
        &mut self,
        cp: DurableCheckpoint,
        now_ms: i64,
    ) -> Result<RecoveryPhase, String> {
        if self.phase != RecoveryPhase::Halt {
            self.phase = RecoveryPhase::Failed;
            return Err(String::from("restore_checkpoint requires Halt phase"));
        }
        if let Err(e) = cp.verify() {
            self.phase = RecoveryPhase::Failed;
            self.last_error = Some(e.clone());
            return Err(e);
        }
        if cp.saved_at_ms > now_ms {
            let msg = format!(
                "checkpoint saved_at_ms {} lies in future relative to now {}",
                cp.saved_at_ms, now_ms
            );
            self.phase = RecoveryPhase::Failed;
            self.last_error = Some(msg.clone());
            return Err(msg);
        }
        let gap = now_ms.saturating_sub(cp.saved_at_ms);
        if gap > self.max_recovery_gap_ms {
            let msg = format!(
                "recovery gap {} ms exceeds max_recovery_gap_ms {} ms",
                gap, self.max_recovery_gap_ms
            );
            self.phase = RecoveryPhase::Failed;
            self.last_error = Some(msg.clone());
            return Err(msg);
        }
        self.restored_checkpoint = Some(cp);
        self.phase = RecoveryPhase::Restore;
        Ok(self.phase)
    }

    /// Accept an agent sequence re-registration during `Restore`.
    /// Rejects regressions below the durable vector clock entry.
    pub fn reregister_agent(&mut self, req: &AgentReregister) -> ReregisterVerdict {
        if self.phase != RecoveryPhase::Restore {
            return ReregisterVerdict {
                agent_id: req.agent_id.clone(),
                accepted: false,
                expected_sequence: 0,
                reason: String::from("reregister allowed only in Restore phase"),
            };
        }
        let durable_seq = self
            .restored_checkpoint
            .as_ref()
            .map(|cp| cp.causal.local_clock.get(&req.agent_id))
            .unwrap_or(0);
        if req.last_sequence < durable_seq {
            return ReregisterVerdict {
                agent_id: req.agent_id.clone(),
                accepted: false,
                expected_sequence: durable_seq,
                reason: format!(
                    "agent '{}' sequence regression: reported {} < durable {}",
                    req.agent_id, req.last_sequence, durable_seq
                ),
            };
        }
        self.reregistered_agents
            .insert(req.agent_id.clone(), req.last_sequence);
        ReregisterVerdict {
            agent_id: req.agent_id.clone(),
            accepted: true,
            expected_sequence: req.last_sequence,
            reason: String::from("reregistered"),
        }
    }

    /// Phase 3: verify restored causal DAG and transition to `Complete`.
    pub fn verify_and_resume(&mut self) -> Result<DurableCheckpoint, String> {
        if self.phase != RecoveryPhase::Restore {
            self.phase = RecoveryPhase::Failed;
            return Err(String::from("verify_and_resume requires Restore phase"));
        }
        let Some(cp) = self.restored_checkpoint.clone() else {
            self.phase = RecoveryPhase::Failed;
            return Err(String::from("no checkpoint restored"));
        };
        self.phase = RecoveryPhase::Verify;
        if let Err(e) = cp.verify() {
            self.phase = RecoveryPhase::Failed;
            self.last_error = Some(e.clone());
            return Err(e);
        }
        self.phase = RecoveryPhase::Complete;
        Ok(cp)
    }
}
