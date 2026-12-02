//! Metric Temporal Logic (MTL) and Allen interval constraints for Action Lattice nodes.
//!
//! Enables declarative temporal relations between actions:
//! - `within_ms_of_parent`: child must occur within `max_ms` of parent satisfaction
//! - `cooldown_ms`: minimum elapsed time between consecutive executions of the same action
//! - `valid_interval`: explicit `[not_before_ms, not_after_ms]` execution window
//! - `not_concurrent_with`: Allen overlap exclusion while another action's active interval holds

use crate::{wall, AdmitWall, LatticeEvent, Snapshot};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Declarative Metric Temporal Logic rule attached to a `LatticeNode`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TemporalRule {
    /// Action must execute within `max_ms` of `parent` being satisfied.
    WithinMsOfParent { parent: String, max_ms: i64 },
    /// Minimum interval between consecutive admissions of this action path.
    CooldownMs { min_ms: i64 },
    /// Action may only execute when `not_before_ms <= bridge_ts_ms <= not_after_ms`.
    ValidInterval {
        #[serde(default)]
        not_before_ms: Option<i64>,
        #[serde(default)]
        not_after_ms: Option<i64>,
    },
    /// Allen interval exclusion: cannot execute while `other_action` was active
    /// within the last `active_window_ms`.
    NotConcurrentWith {
        other_action: String,
        active_window_ms: i64,
    },
}

/// Tracks bridge-authoritative satisfaction timestamps for MTL evaluation.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TemporalHistory {
    /// Partitioned action key -> last admitted `bridge_ts_ms`.
    pub last_admitted_ms: BTreeMap<String, i64>,
}

impl TemporalHistory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(
        &mut self,
        snap: &Snapshot,
        action_path: &str,
        agent_id: &str,
        bridge_ts_ms: i64,
    ) {
        let key = if crate::is_system_path(snap, action_path) {
            crate::system_record_key(&snap.session_id, action_path)
        } else {
            crate::agent_record_key(&snap.session_id, agent_id, action_path)
        };
        self.last_admitted_ms.insert(key, bridge_ts_ms);
    }

    pub fn last_ts(&self, snap: &Snapshot, action_path: &str, agent_id: &str) -> Option<i64> {
        if crate::is_system_path(snap, action_path) {
            let k = crate::system_record_key(&snap.session_id, action_path);
            self.last_admitted_ms
                .get(&k)
                .or_else(|| self.last_admitted_ms.get(action_path))
                .copied()
        } else {
            let k = crate::agent_record_key(&snap.session_id, agent_id, action_path);
            self.last_admitted_ms.get(&k).copied()
        }
    }
}

/// Evaluate all MTL / Allen interval rules on the target node.
pub fn wall_mtl_window(
    event: &LatticeEvent,
    snap: &Snapshot,
    history: &TemporalHistory,
) -> AdmitWall {
    let Some(node) = snap.lattice_nodes.get(&event.action_path) else {
        return wall(
            "time.mtl_window",
            "time",
            true,
            "membership wall covers miss",
        );
    };
    if node.temporal_rules.is_empty() {
        return wall("time.mtl_window", "time", true, "no MTL rules");
    }
    if snap.bridge_ts_ms <= 0 {
        return wall(
            "time.mtl_window",
            "time",
            false,
            "MTL evaluation requires positive bridge_ts_ms",
        );
    }

    let now = snap.bridge_ts_ms;
    let mut violations: Vec<String> = Vec::new();

    for rule in &node.temporal_rules {
        match rule {
            TemporalRule::WithinMsOfParent { parent, max_ms } => {
                if *max_ms <= 0 {
                    violations.push(format!(
                        "within_ms_of_parent invalid max_ms {max_ms} for parent '{parent}'"
                    ));
                    continue;
                }
                match history.last_ts(snap, parent, &event.agent_id) {
                    Some(parent_ts) => {
                        let elapsed = now.saturating_sub(parent_ts);
                        if elapsed < 0 {
                            violations.push(format!(
                                "parent '{parent}' timestamp {parent_ts} lies after bridge time {now}"
                            ));
                        } else if elapsed > *max_ms {
                            violations.push(format!(
                                "parent '{parent}' expired: {elapsed} ms exceeds {max_ms} ms window"
                            ));
                        }
                    }
                    None => {
                        violations.push(format!(
                            "no timestamp recorded for parent '{parent}'; DENY on miss"
                        ));
                    }
                }
            }
            TemporalRule::CooldownMs { min_ms } => {
                if *min_ms <= 0 {
                    violations.push(format!("cooldown_ms invalid min_ms {min_ms}"));
                    continue;
                }
                if let Some(prev_ts) = history.last_ts(snap, &event.action_path, &event.agent_id) {
                    let elapsed = now.saturating_sub(prev_ts);
                    if elapsed < *min_ms {
                        violations.push(format!(
                            "cooldown active for '{}': {} ms elapsed < {} ms required",
                            event.action_path, elapsed, min_ms
                        ));
                    }
                }
            }
            TemporalRule::ValidInterval {
                not_before_ms,
                not_after_ms,
            } => {
                if let (Some(nb), Some(na)) = (not_before_ms, not_after_ms) {
                    if nb > na {
                        violations.push(format!(
                            "valid_interval invalid: not_before_ms {nb} > not_after_ms {na}"
                        ));
                        continue;
                    }
                }
                if let Some(nb) = not_before_ms {
                    if now < *nb {
                        violations.push(format!("bridge time {now} precedes not_before_ms {nb}"));
                    }
                }
                if let Some(na) = not_after_ms {
                    if now > *na {
                        violations.push(format!("bridge time {now} exceeds not_after_ms {na}"));
                    }
                }
            }
            TemporalRule::NotConcurrentWith {
                other_action,
                active_window_ms,
            } => {
                if *active_window_ms <= 0 {
                    violations.push(format!(
                        "not_concurrent_with invalid active_window_ms {active_window_ms}"
                    ));
                    continue;
                }
                if let Some(other_ts) = history.last_ts(snap, other_action, &event.agent_id) {
                    let elapsed = now.saturating_sub(other_ts);
                    if elapsed >= 0 && elapsed < *active_window_ms {
                        violations.push(format!(
                            "Allen overlap violation: '{}' active {} ms ago (< {} ms)",
                            other_action, elapsed, active_window_ms
                        ));
                    }
                }
            }
        }
    }

    if violations.is_empty() {
        wall("time.mtl_window", "time", true, "MTL windows satisfied")
    } else {
        wall("time.mtl_window", "time", false, &violations.join("; "))
    }
}
