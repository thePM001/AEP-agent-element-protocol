//! Embedded dynAEP 2.0 action lattice, temporal authority and causal ordering for COSHELL Basic.
//!
//! Every cell owns an isolated `DynAepEngine` plus `CausalOrderingEngine` with
//! `VectorClock` tracking so parent closure, temporal bounds and multi-cell order
//! are enforced in process with zero external subprocesses.

use aep_dynaep::{
    CausalMetadata, ConflictResolutionMode, DynAepEngine, EngineVerdict, FixedTimeSource,
    HlcTimestamp, LatticeEvent, LatticeNode, Perception, Snapshot, VectorClock,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{CoshellError, Result};

/// Action path for spawning a COSHELL session cell.
pub const ACT_SPAWN: &str = "coshell:cell:spawn";
/// Action path for executing a bounded command inside a cell's CAW.
pub const ACT_EXEC: &str = "coshell:cell:exec";
/// Action path for delivering a verified artifact out of a cell.
pub const ACT_DELIVER: &str = "coshell:cell:deliver";
/// Action path for tearing down a cell.
pub const ACT_TERMINATE: &str = "coshell:cell:terminate";

/// Serializable snapshot of a cell's dynAEP state for disk persistence between CLI invocations.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PersistedDynAepState {
    /// Action paths already satisfied in this cell (partitioned keys from `DynAepEngine`).
    pub satisfied_actions: BTreeSet<String>,
    /// Per-agent monotonic vector clock entries.
    pub vector_clock: BTreeMap<String, u64>,
    /// Last BridgeClock physical timestamp in milliseconds.
    pub last_ts_ms: i64,
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn make_node(action_path: &str, parents: Vec<&str>, agent_id: &str) -> LatticeNode {
    LatticeNode {
        action_path: action_path.to_string(),
        parents: parents.into_iter().map(ToString::to_string).collect(),
        children: Vec::new(),
        agent_permission: vec![agent_id.to_string()],
        category: "agent_action".to_string(),
        constraints: Vec::new(),
        temporal_rules: Vec::new(),
        system1_rules: Vec::new(),
        consume_parents: false,
    }
}

/// Builds the default COSHELL Basic action lattice for one agent.
///
/// Parent closure order:
/// - `coshell:cell:spawn` (root)
/// - `coshell:cell:exec` (requires `spawn`)
/// - `coshell:cell:deliver` (requires `exec`)
/// - `coshell:cell:terminate` (requires `spawn`)
pub fn default_coshell_lattice(agent_id: &str) -> HashMap<String, LatticeNode> {
    let mut nodes = HashMap::new();
    nodes.insert(
        ACT_SPAWN.to_string(),
        make_node(ACT_SPAWN, vec![], agent_id),
    );
    nodes.insert(
        ACT_EXEC.to_string(),
        make_node(ACT_EXEC, vec![ACT_SPAWN], agent_id),
    );
    nodes.insert(
        ACT_DELIVER.to_string(),
        make_node(ACT_DELIVER, vec![ACT_EXEC], agent_id),
    );
    nodes.insert(
        ACT_TERMINATE.to_string(),
        make_node(ACT_TERMINATE, vec![ACT_SPAWN], agent_id),
    );
    nodes
}

/// Evaluates one COSHELL lifecycle step against embedded `aep-dynaep` 2.0 and
/// updates the persisted state only when both the Action Lattice and the
/// `CausalOrderingEngine` admit the transition.
pub fn evaluate_and_advance(
    session_id: &str,
    agent_id: &str,
    action_path: &str,
    payload: serde_json::Value,
    state: &mut PersistedDynAepState,
) -> Result<EngineVerdict> {
    let ts_ms = now_unix_ms().max(state.last_ts_ms + 1);
    evaluate_and_advance_at(session_id, agent_id, action_path, payload, state, ts_ms)
}

/// Deterministic timestamp variant of [`evaluate_and_advance`] for reproducible tests.
pub fn evaluate_and_advance_at(
    session_id: &str,
    agent_id: &str,
    action_path: &str,
    payload: serde_json::Value,
    state: &mut PersistedDynAepState,
    ts_ms: i64,
) -> Result<EngineVerdict> {
    let mut registered = BTreeSet::new();
    registered.insert(agent_id.to_string());

    let mut engine = DynAepEngine::new(format!("coshell-{session_id}"), ts_ms);
    engine.snap = Snapshot {
        lattice_nodes: default_coshell_lattice(agent_id),
        satisfied_actions: state.satisfied_actions.clone(),
        session_id: session_id.to_string(),
        bridge_ts_ms: ts_ms,
        registered_agents: registered,
        ..Default::default()
    };
    engine.causal.conflict_mode = ConflictResolutionMode::LastWriteWins;
    engine.causal.local_clock = VectorClock::from_entries(state.vector_clock.clone());

    // Advance vector clock for this agent by +1 for the candidate event.
    let mut next_vc_map = state.vector_clock.clone();
    let next_seq = next_vc_map.get(agent_id).copied().unwrap_or(0) + 1;
    next_vc_map.insert(agent_id.to_string(), next_seq);

    let hlc = HlcTimestamp {
        physical_ms: ts_ms,
        logical: 0,
        node_id: agent_id.to_string(),
    };
    let event = LatticeEvent {
        source: "aep-coshell".to_string(),
        action_path: action_path.to_string(),
        agent_id: agent_id.to_string(),
        payload,
        agent_ts_ms: ts_ms,
        sender_clock_offset_ms: None,
        perception: Perception::default(),
        causal: Some(CausalMetadata {
            source_node: agent_id.to_string(),
            vector_clock: VectorClock::from_entries(next_vc_map.clone()),
            parent_event_ids: Vec::new(),
            target_id: session_id.to_string(),
            expected_parent_event_id: None,
            hlc: Some(hlc),
            priority: 0,
        }),
    };

    let time_source = FixedTimeSource::new(ts_ms);
    let verdict = engine.process(&event, &time_source);
    if !verdict.allow || verdict.buffered {
        let closed: Vec<String> = verdict
            .closed_walls
            .iter()
            .map(|(wall, reason)| format!("{wall} ({reason})"))
            .collect();
        return Err(CoshellError::PolicyDenied(format!(
            "dynAEP refused {action_path}: {}",
            closed.join("; ")
        )));
    }

    state.satisfied_actions = engine.snap.satisfied_actions;
    state.vector_clock = engine.causal.local_clock.entries;
    state.last_ts_ms = ts_ms;
    Ok(verdict)
}

/// Reports whether the opt-in `onnx-gliner2` feature is compiled into this binary.
pub const fn onnx_gliner2_enabled() -> bool {
    cfg!(feature = "onnx-gliner2")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_parent_closure_and_vector_clock() -> Result<()> {
        let mut st = PersistedDynAepState::default();
        // Delivering before spawn/exec must be denied by parent closure.
        let denied = evaluate_and_advance_at(
            "cell-test",
            "agent-1",
            ACT_DELIVER,
            serde_json::json!({"artifact": "out.txt"}),
            &mut st,
            1_750_000_000_000,
        );
        assert!(denied.is_err());

        // Spawn -> Exec -> Deliver succeeds monotonically.
        evaluate_and_advance_at(
            "cell-test",
            "agent-1",
            ACT_SPAWN,
            serde_json::json!({}),
            &mut st,
            1_750_000_000_100,
        )?;
        evaluate_and_advance_at(
            "cell-test",
            "agent-1",
            ACT_EXEC,
            serde_json::json!({"cmd": "ls"}),
            &mut st,
            1_750_000_000_200,
        )?;
        evaluate_and_advance_at(
            "cell-test",
            "agent-1",
            ACT_DELIVER,
            serde_json::json!({"artifact": "out.txt"}),
            &mut st,
            1_750_000_000_300,
        )?;
        assert_eq!(st.vector_clock.get("agent-1"), Some(&3));
        Ok(())
    }
}
