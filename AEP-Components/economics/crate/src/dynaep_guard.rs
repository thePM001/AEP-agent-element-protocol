//! First-class Component 07 (dynAEP) causal spend lattice and bridge-clock temporal guard.
//!
//! Enforces per-`(session_id, agent_id)` partitioned causal parent closure across
//! economic lifecycle transitions:
//! - `economics:estimate` -> `economics:reserve` -> `economics:settle` | `economics:release`
//! - `economics:x402:verify` -> `economics:x402:settle` -> `economics:x402:close`
//!
//! Every transition also passes dynAEP temporal authority checks (`max_drift_ms`,
//! `max_age_ms`, `max_future_ms`) against the bridge clock (`bridge_ts_ms`).

use crate::types::EconomicsError;
use aep_dynaep::{
    admit, apply_admit, closed_reasons, load_lattice_yaml, plan_apply, snapshot_from_nodes,
    AdmitResult, LatticeEvent, LatticeNode, Perception, Snapshot,
};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};

pub const PATH_ECONOMICS_ESTIMATE: &str = "economics:estimate";
pub const PATH_ECONOMICS_RESERVE: &str = "economics:reserve";
pub const PATH_ECONOMICS_SETTLE: &str = "economics:settle";
pub const PATH_ECONOMICS_RELEASE: &str = "economics:release";
pub const PATH_ECONOMICS_X402_VERIFY: &str = "economics:x402:verify";
pub const PATH_ECONOMICS_X402_SETTLE: &str = "economics:x402:settle";
pub const PATH_ECONOMICS_X402_CLOSE: &str = "economics:x402:close";
pub const PATH_ECONOMICS_BUDGET_RESET: &str = "economics:budget:reset";

/// Build canonical dynAEP Action Lattice nodes for Component 14 Economics.
pub fn default_economics_lattice_nodes(
    permitted_agents: &[String],
) -> HashMap<String, LatticeNode> {
    let perms = if permitted_agents.is_empty() {
        vec![String::from("*")]
    } else {
        permitted_agents.to_vec()
    };
    let mut nodes = HashMap::new();
    let specs: &[(&str, &str, &[&str])] = &[
        (PATH_ECONOMICS_ESTIMATE, "agent_action", &[]),
        (
            PATH_ECONOMICS_RESERVE,
            "agent_action",
            &[PATH_ECONOMICS_ESTIMATE],
        ),
        (PATH_ECONOMICS_SETTLE, "output", &[PATH_ECONOMICS_RESERVE]),
        (
            PATH_ECONOMICS_RELEASE,
            "agent_action",
            &[PATH_ECONOMICS_RESERVE],
        ),
        (PATH_ECONOMICS_X402_VERIFY, "agent_action", &[]),
        (
            PATH_ECONOMICS_X402_SETTLE,
            "output",
            &[PATH_ECONOMICS_X402_VERIFY],
        ),
        (
            PATH_ECONOMICS_X402_CLOSE,
            "agent_action",
            &[PATH_ECONOMICS_X402_VERIFY],
        ),
        (PATH_ECONOMICS_BUDGET_RESET, "system_event", &[]),
    ];
    for &(path, category, parents) in specs {
        nodes.insert(
            path.to_string(),
            LatticeNode {
                action_path: path.to_string(),
                category: category.to_string(),
                parents: parents.iter().map(|s| (*s).to_string()).collect(),
                children: Vec::new(),
                agent_permission: perms.clone(),
                constraints: Vec::new(),
                temporal_rules: Vec::new(),
                system1_rules: Vec::new(),
                consume_parents: false,
            },
        );
    }
    nodes
}

/// Stateful dynAEP causal and bridge-clock temporal guard for economic transitions.
#[derive(Debug, Clone)]
pub struct EconomicsDynAepGuard {
    snapshot: Snapshot,
}

impl EconomicsDynAepGuard {
    pub fn new(
        session_id: impl Into<String>,
        bridge_ts_ms: i64,
        permitted_agents: &[String],
    ) -> Self {
        let nodes = default_economics_lattice_nodes(permitted_agents);
        let mut snap = snapshot_from_nodes(nodes, BTreeSet::new(), bridge_ts_ms);
        snap.session_id = session_id.into();
        snap.max_drift_ms = 50;
        snap.max_age_ms = 5_000;
        snap.max_future_ms = 500;
        Self { snapshot: snap }
    }

    pub fn from_lattice_yaml(
        yaml_text: &str,
        session_id: impl Into<String>,
        bridge_ts_ms: i64,
    ) -> Result<Self, EconomicsError> {
        let nodes = load_lattice_yaml(yaml_text).map_err(|e| {
            EconomicsError::DynAepDenied(format!("load dynAEP lattice YAML failed: {e}"))
        })?;
        let mut snap = snapshot_from_nodes(nodes, BTreeSet::new(), bridge_ts_ms);
        snap.session_id = session_id.into();
        Ok(Self { snapshot: snap })
    }

    pub fn advance_bridge_clock(&mut self, bridge_ts_ms: i64) {
        if bridge_ts_ms >= self.snapshot.bridge_ts_ms {
            self.snapshot.bridge_ts_ms = bridge_ts_ms;
        }
    }

    pub fn bridge_ts_ms(&self) -> i64 {
        self.snapshot.bridge_ts_ms
    }

    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }

    /// Evaluate and (only when allowed) apply an economic Action Lattice event.
    /// Enforces partitioned causal parents and bridge-clock temporal bounds.
    pub fn evaluate_and_apply(
        &mut self,
        action_path: &str,
        agent_id: &str,
        agent_ts_ms: i64,
        payload: Value,
    ) -> Result<AdmitResult, EconomicsError> {
        let event = LatticeEvent {
            source: String::from("aep-economics"),
            action_path: action_path.to_string(),
            agent_id: agent_id.to_string(),
            payload,
            agent_ts_ms,
            sender_clock_offset_ms: None,
            perception: Perception::default(),
            causal: None,
        };
        let result = admit(&event, &self.snapshot);
        if !result.allow {
            let reasons = closed_reasons(&result).join("; ");
            return Err(EconomicsError::DynAepDenied(format!(
                "dynAEP denied {action_path} for agent '{agent_id}': {reasons}"
            )));
        }
        let plan = plan_apply(&result);
        apply_admit(&mut self.snapshot, &event, &plan);
        Ok(result)
    }
}
