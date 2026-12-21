//! Collect-all AEP 2.9 Admit walls, 3-role permission checks, Base Node 1000 ms Pulse
//! hold checks, scanner walls and sliding-window budget tracking for `weight-reprogram-mini`.

use crate::policy::{BudgetLimits, WeightMiniPolicy};
use aep_admit::admit_collect_all::admit_collect_all_strict;
use aep_admit::{AdmitResult, AdmitWall, PULSE_MS};
use aep_base_node_pulse::{fate_at, freeze_temporal_snapshot, CapsuleFate};
use aep_permissions::{agent_has_permission, AgentPermission};
use aep_scanners::{ScanPolicy, ScannerPipeline};
use std::collections::VecDeque;

pub const WALL_LAYER_SCOPE: &str = "weight_mini:layer_scope";
pub const WALL_PROBE_REQUIRED: &str = "weight_mini:probe_required";
pub const WALL_ROLE_SEPARATION: &str = "weight_mini:role_separation";
pub const WALL_NORM_BOUNDS: &str = "weight_mini:norm_bounds";
pub const WALL_EVAL_REQUIRED: &str = "weight_mini:eval_required";
pub const WALL_BUDGET_WINDOW: &str = "policy:budget";
pub const WALL_PULSE_HOLD: &str = "weight_mini:pulse_hold";
pub const WALL_METADATA_SCAN: &str = "weight_mini:metadata_scan";

/// Sliding-window quota ledger enforcing `policy.budget` over monotonic timestamps (ms).
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct WeightBudgetWindow {
    probes_ms: VecDeque<i64>,
    proposals_ms: VecDeque<(i64, u64)>,
}

impl WeightBudgetWindow {
    pub fn new() -> Self {
        Self::default()
    }

    fn prune(&mut self, now_ms: i64, window_seconds: u64) {
        let window_ms = i64::try_from(window_seconds.saturating_mul(1000)).unwrap_or(i64::MAX);
        let cutoff = now_ms.saturating_sub(window_ms);
        while let Some(&ts) = self.probes_ms.front() {
            if ts < cutoff {
                self.probes_ms.pop_front();
            } else {
                break;
            }
        }
        while let Some(&(ts, _)) = self.proposals_ms.front() {
            if ts < cutoff {
                self.proposals_ms.pop_front();
            } else {
                break;
            }
        }
    }

    /// Check whether a new probe fits inside `limits` at `now_ms`.
    pub fn check_probe(&mut self, limits: &BudgetLimits, now_ms: i64) -> AdmitWall {
        self.prune(now_ms, limits.window_seconds);
        let used = self.probes_ms.len() as u64;
        if used >= limits.max_probes_per_window {
            AdmitWall::close(
                WALL_BUDGET_WINDOW,
                format!(
                    "probe window cap reached ({used} >= {})",
                    limits.max_probes_per_window
                ),
            )
        } else {
            AdmitWall::open(WALL_BUDGET_WINDOW)
        }
    }

    /// Record an admitted probe event.
    pub fn record_probe(&mut self, limits: &BudgetLimits, now_ms: i64) {
        self.prune(now_ms, limits.window_seconds);
        self.probes_ms.push_back(now_ms);
    }

    /// Check whether a new proposal of `patch_bytes` fits inside `limits` at `now_ms`.
    pub fn check_proposal(
        &mut self,
        limits: &BudgetLimits,
        now_ms: i64,
        patch_bytes: u64,
    ) -> AdmitWall {
        self.prune(now_ms, limits.window_seconds);
        let count = self.proposals_ms.len() as u64;
        if count >= limits.max_proposals_per_window {
            return AdmitWall::close(
                WALL_BUDGET_WINDOW,
                format!(
                    "proposal count cap reached ({count} >= {})",
                    limits.max_proposals_per_window
                ),
            );
        }
        let used_bytes: u64 = self
            .proposals_ms
            .iter()
            .fold(0u64, |acc, &(_, b)| acc.saturating_add(b));
        let projected = used_bytes.saturating_add(patch_bytes);
        if projected > limits.max_patch_bytes_per_window {
            return AdmitWall::close(
                WALL_BUDGET_WINDOW,
                format!(
                    "patch byte volume cap exceeded ({projected} > {})",
                    limits.max_patch_bytes_per_window
                ),
            );
        }
        AdmitWall::open(WALL_BUDGET_WINDOW)
    }

    /// Record an admitted proposal event.
    pub fn record_proposal(&mut self, limits: &BudgetLimits, now_ms: i64, patch_bytes: u64) {
        self.prune(now_ms, limits.window_seconds);
        self.proposals_ms.push_back((now_ms, patch_bytes));
    }

    /// Current active probes count inside the sliding window.
    pub fn active_probes(&self) -> usize {
        self.probes_ms.len()
    }

    /// Current active proposals count inside the sliding window.
    pub fn active_proposals(&self) -> usize {
        self.proposals_ms.len()
    }
}

/// Convert policy permissions into canonical `aep-permissions` grants.
pub fn to_aep_permissions(policy: &WeightMiniPolicy) -> Vec<AgentPermission> {
    policy
        .permissions
        .iter()
        .map(|p| AgentPermission {
            agent_id: p.agent_id.clone(),
            action: p.action.clone(),
        })
        .collect()
}

/// Compile the 3-role permission wall via `aep-permissions`.
pub fn compile_role_wall(policy: &WeightMiniPolicy, actor: &str, action: &str) -> AdmitWall {
    let perms = to_aep_permissions(policy);
    if agent_has_permission(actor, action, &perms) {
        AdmitWall::open(WALL_ROLE_SEPARATION)
    } else {
        AdmitWall::close(
            WALL_ROLE_SEPARATION,
            format!("actor `{actor}` is not permitted to perform `{action}`"),
        )
    }
}

/// Compile the flat layer-scope wall (DENY on miss for frozen or unlisted tensors).
pub fn compile_layer_scope_wall(policy: &WeightMiniPolicy, tensor_name: &str) -> AdmitWall {
    if policy.is_tensor_allowed(tensor_name) {
        AdmitWall::open(WALL_LAYER_SCOPE)
    } else {
        AdmitWall::close(
            WALL_LAYER_SCOPE,
            format!("tensor `{tensor_name}` is frozen or outside GAP allowlist"),
        )
    }
}

/// Compile the Base Node `1000 ms` Pulse release wall using `aep-base-node-pulse`.
pub fn compile_pulse_hold_wall(
    sealed_at_ms: i64,
    evaluated_at_ms: i64,
    epoch_id: u64,
) -> AdmitWall {
    let freeze = freeze_temporal_snapshot(sealed_at_ms, epoch_id);
    let elapsed = evaluated_at_ms.saturating_sub(sealed_at_ms);
    if elapsed < PULSE_MS {
        return AdmitWall::close(
            WALL_PULSE_HOLD,
            format!(
                "Base Node 1000 ms pulse hold incomplete (elapsed {elapsed} ms < {PULSE_MS} ms)"
            ),
        );
    }
    match fate_at(evaluated_at_ms, &freeze) {
        CapsuleFate::Ready => AdmitWall::open(WALL_PULSE_HOLD),
        CapsuleFate::Wait => AdmitWall::close(
            WALL_PULSE_HOLD,
            format!(
                "Base Node 1000 ms pulse hold incomplete (elapsed {elapsed} ms < {PULSE_MS} ms)"
            ),
        ),
        CapsuleFate::Aged => AdmitWall::close(
            WALL_PULSE_HOLD,
            format!("capsule aged past Base Node pulse hold window (elapsed {elapsed} ms)"),
        ),
    }
}

/// Scan untrusted metadata text through `aep-scanners` to block prompt/command injection or secrets.
pub fn compile_metadata_scan_wall(text: Option<&str>) -> AdmitWall {
    let Some(raw) = text else {
        return AdmitWall::open(WALL_METADATA_SCAN);
    };
    if raw.trim().is_empty() {
        return AdmitWall::open(WALL_METADATA_SCAN);
    }
    let pipeline = ScannerPipeline::new(ScanPolicy::default());
    let scan = pipeline.scan(raw);
    if scan.findings.is_empty() {
        AdmitWall::open(WALL_METADATA_SCAN)
    } else {
        let classes: Vec<String> = scan
            .findings
            .iter()
            .map(|f| format!("{}:{}", f.category, f.rule_id))
            .collect();
        AdmitWall::close(
            WALL_METADATA_SCAN,
            format!(
                "untrusted metadata refused by scanners: {}",
                classes.join(", ")
            ),
        )
    }
}

/// Evaluate a slice of compiled walls in strict collect-all AND mode (`DENY on miss` on empty set).
pub fn collect_all_admit(walls: &[AdmitWall]) -> AdmitResult {
    admit_collect_all_strict(walls)
}
