//! AEP 2.9 Component 05 Graph Engine.
//!
//! Provides canonical workflow validation, Tarjan SCC plus bounded Johnson cycle
//! enumeration, DENY-on-miss admit gating, bounded parallel frontier scheduling
//! with `all`, `any` and `quorum` join barriers, SHA-256 hash-chained checkpoints
//! backed by `aep-lattice-memory` (domain `graph`) and state-restoring `resume`.

use aep_lattice_memory::{
    CoreConfig, Fingerprint, InMemoryBackend, MemoryBackend, NewRecord, RecordQuery, SimHash,
};
use aep_lattice_memory_core::sha256 as core_sha256;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub mod vgraph_bridge;
pub use vgraph_bridge::{
    execute_visual_gap, load_visual_gap_as_graph_spec, schedule_to_graph_spec,
};

/// Lattice Memory domain storing graph checkpoints.
pub const GRAPH_CHECKPOINT_DOMAIN: &str = "graph";
/// Record kind label for graph checkpoints.
pub const GRAPH_CHECKPOINT_KIND: &str = "graph_checkpoint";
/// Genesis predecessor digest anchored to the first checkpoint of any run.
pub const GENESIS_CHECKPOINT_DIGEST: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

const DEFAULT_MAX_STEPS: usize = 10_000;
const DEFAULT_MAX_CYCLES: usize = 64;

#[derive(Debug, Error)]
pub enum GraphError {
    #[error("validation failed: {0}")]
    Validation(String),
    #[error("admit denied node {node_id}: {reason}")]
    AdmitDenied { node_id: String, reason: String },
    #[error("checkpoint store error: {0}")]
    Checkpoint(String),
    #[error("execution error: {0}")]
    Execution(String),
    #[error("serialization error: {0}")]
    Serde(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Action,
    Decision,
    Wait,
    Parallel,
    Join,
    Loop,
}

impl NodeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            NodeKind::Action => "action",
            NodeKind::Decision => "decision",
            NodeKind::Wait => "wait",
            NodeKind::Parallel => "parallel",
            NodeKind::Join => "join",
            NodeKind::Loop => "loop",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum JoinMode {
    #[default]
    All,
    Any,
    Quorum,
}

impl JoinMode {
    pub fn as_str(self) -> &'static str {
        match self {
            JoinMode::All => "all",
            JoinMode::Any => "any",
            JoinMode::Quorum => "quorum",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BranchFailurePolicy {
    #[default]
    FailFast,
    CollectAll,
}

impl BranchFailurePolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            BranchFailurePolicy::FailFast => "fail_fast",
            BranchFailurePolicy::CollectAll => "collect_all",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BranchMergeStrategy {
    #[default]
    StrictNoConflict,
    LastWriteWins,
}

impl BranchMergeStrategy {
    pub fn as_str(self) -> &'static str {
        match self {
            BranchMergeStrategy::StrictNoConflict => "strict_no_conflict",
            BranchMergeStrategy::LastWriteWins => "last_write_wins",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WaitTimeoutPolicy {
    #[default]
    Wait,
    Fail,
    Escalate,
}

impl WaitTimeoutPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            WaitTimeoutPolicy::Wait => "wait",
            WaitTimeoutPolicy::Fail => "fail",
            WaitTimeoutPolicy::Escalate => "escalate",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LoopBoundPolicy {
    #[default]
    Exit,
    Fail,
}

impl LoopBoundPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            LoopBoundPolicy::Exit => "exit",
            LoopBoundPolicy::Fail => "fail",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoopConfig {
    pub max_iterations: usize,
    #[serde(default)]
    pub exit_target: Option<String>,
    #[serde(default)]
    pub on_bound_exceeded: Option<LoopBoundPolicy>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphNode {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: NodeKind,
    #[serde(default)]
    pub next: Vec<String>,
    #[serde(default)]
    pub branches: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub default_branch: Option<String>,
    #[serde(default)]
    pub join_mode: Option<JoinMode>,
    #[serde(default)]
    pub quorum_count: Option<usize>,
    #[serde(default)]
    pub on_branch_failure: Option<BranchFailurePolicy>,
    #[serde(default)]
    pub merge_strategy: Option<BranchMergeStrategy>,
    #[serde(default)]
    pub wait_timeout_ms: Option<u64>,
    #[serde(default)]
    pub wait_timeout_policy: Option<WaitTimeoutPolicy>,
    #[serde(default)]
    pub escalation_node_id: Option<String>,
    #[serde(rename = "loop", default)]
    pub loop_config: Option<LoopConfig>,
}

impl GraphNode {
    pub fn simple(id: impl Into<String>, kind: NodeKind, next: Vec<String>) -> Self {
        Self {
            id: id.into(),
            kind,
            next,
            branches: None,
            default_branch: None,
            join_mode: None,
            quorum_count: None,
            on_branch_failure: None,
            merge_strategy: None,
            wait_timeout_ms: None,
            wait_timeout_policy: None,
            escalation_node_id: None,
            loop_config: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphSpec {
    #[serde(default)]
    pub entry_node_id: Option<String>,
    pub nodes: Vec<GraphNode>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphExecutionContext {
    pub agent_id: String,
    pub session_id: String,
    #[serde(default)]
    pub variables: BTreeMap<String, Value>,
    #[serde(default)]
    pub trace_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphCheckpoint {
    pub node_id: String,
    pub timestamp: i64,
    pub context: GraphExecutionContext,
    pub vector_clock: BTreeMap<String, u64>,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub step_index: Option<usize>,
    #[serde(default)]
    pub graph_digest: Option<String>,
    #[serde(default)]
    pub prev_checkpoint_digest: Option<String>,
    #[serde(default)]
    pub checkpoint_digest: Option<String>,
    #[serde(default)]
    pub frontier: Vec<String>,
    #[serde(default)]
    pub waiting_nodes: Vec<String>,
    #[serde(default)]
    pub completed_nodes: Vec<String>,
    #[serde(default)]
    pub join_arrivals: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub loop_counters: BTreeMap<String, usize>,
    #[serde(default)]
    pub branch_deltas: BTreeMap<String, BTreeMap<String, Value>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Completed,
    Failed,
    Waiting,
    Aborted,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphExecutionResult {
    pub run_id: String,
    pub status: RunStatus,
    pub completed_nodes: Vec<String>,
    pub failed_nodes: Vec<String>,
    pub waiting_nodes: Vec<String>,
    pub checkpoints: Vec<GraphCheckpoint>,
    pub vector_clock: BTreeMap<String, u64>,
    pub context: GraphExecutionContext,
    pub graph_digest: String,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationResult {
    pub valid: bool,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainVerification {
    Valid,
    Invalid(String),
}

/// Recursively sorts every JSON object key for canonical SHA-256 hashing.
pub fn canonicalize_value(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_value).collect()),
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut ordered = Map::new();
            for key in keys {
                if let Some(entry) = map.get(key) {
                    ordered.insert(key.clone(), canonicalize_value(entry));
                }
            }
            Value::Object(ordered)
        }
        other => other.clone(),
    }
}

/// Deterministic canonical JSON string matching TypeScript `canonicalJson`.
pub fn canonical_json(value: &Value) -> Result<String, GraphError> {
    serde_json::to_string(&canonicalize_value(value)).map_err(|e| GraphError::Serde(e.to_string()))
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// Computes canonical SHA-256 topology digest matching TypeScript `computeGraphDigest`.
pub fn compute_graph_digest(spec: &GraphSpec) -> Result<String, GraphError> {
    let mut nodes = spec.nodes.clone();
    nodes.sort_by(|a, b| a.id.cmp(&b.id));

    let mut canonical_nodes = Vec::with_capacity(nodes.len());
    for n in &nodes {
        let branches_val = match &n.branches {
            Some(map) => {
                let mut obj = Map::new();
                for (k, v) in map {
                    obj.insert(k.clone(), Value::String(v.clone()));
                }
                Value::Object(obj)
            }
            None => Value::Null,
        };
        let loop_val = match &n.loop_config {
            Some(lc) => {
                let mut obj = Map::new();
                obj.insert(
                    "exitTarget".to_string(),
                    lc.exit_target
                        .as_ref()
                        .map(|s| Value::String(s.clone()))
                        .unwrap_or(Value::Null),
                );
                obj.insert(
                    "maxIterations".to_string(),
                    Value::from(lc.max_iterations as u64),
                );
                obj.insert(
                    "onBoundExceeded".to_string(),
                    Value::String(
                        lc.on_bound_exceeded
                            .unwrap_or(LoopBoundPolicy::Exit)
                            .as_str()
                            .to_string(),
                    ),
                );
                Value::Object(obj)
            }
            None => Value::Null,
        };

        let mut node_obj = Map::new();
        node_obj.insert("branches".to_string(), branches_val);
        node_obj.insert(
            "defaultBranch".to_string(),
            n.default_branch
                .as_ref()
                .map(|s| Value::String(s.clone()))
                .unwrap_or(Value::Null),
        );
        node_obj.insert(
            "escalationNodeId".to_string(),
            n.escalation_node_id
                .as_ref()
                .map(|s| Value::String(s.clone()))
                .unwrap_or(Value::Null),
        );
        node_obj.insert("id".to_string(), Value::String(n.id.clone()));
        node_obj.insert(
            "joinMode".to_string(),
            Value::String(n.join_mode.unwrap_or(JoinMode::All).as_str().to_string()),
        );
        node_obj.insert("loop".to_string(), loop_val);
        node_obj.insert(
            "mergeStrategy".to_string(),
            Value::String(
                n.merge_strategy
                    .unwrap_or(BranchMergeStrategy::StrictNoConflict)
                    .as_str()
                    .to_string(),
            ),
        );
        node_obj.insert(
            "next".to_string(),
            Value::Array(n.next.iter().map(|s| Value::String(s.clone())).collect()),
        );
        node_obj.insert(
            "onBranchFailure".to_string(),
            Value::String(
                n.on_branch_failure
                    .unwrap_or(BranchFailurePolicy::FailFast)
                    .as_str()
                    .to_string(),
            ),
        );
        node_obj.insert(
            "quorumCount".to_string(),
            n.quorum_count
                .map(|q| Value::from(q as u64))
                .unwrap_or(Value::Null),
        );
        node_obj.insert(
            "type".to_string(),
            Value::String(n.kind.as_str().to_string()),
        );
        node_obj.insert(
            "waitTimeoutMs".to_string(),
            n.wait_timeout_ms.map(Value::from).unwrap_or(Value::Null),
        );
        node_obj.insert(
            "waitTimeoutPolicy".to_string(),
            Value::String(
                n.wait_timeout_policy
                    .unwrap_or(WaitTimeoutPolicy::Wait)
                    .as_str()
                    .to_string(),
            ),
        );
        canonical_nodes.push(Value::Object(node_obj));
    }

    let mut outer = Map::new();
    outer.insert(
        "entryNodeId".to_string(),
        spec.entry_node_id
            .as_ref()
            .map(|s| Value::String(s.clone()))
            .unwrap_or(Value::Null),
    );
    outer.insert("nodes".to_string(), Value::Array(canonical_nodes));

    let payload = canonical_json(&Value::Object(outer))?;
    Ok(sha256_hex(&format!("aep-graph-topology-v1:{payload}")))
}

/// Computes SHA-256 checkpoint digest matching TypeScript `computeCheckpointDigest`.
pub fn compute_checkpoint_digest(
    prev_digest: &str,
    checkpoint: &GraphCheckpoint,
) -> Result<String, GraphError> {
    let mut frontier = checkpoint.frontier.clone();
    frontier.sort();
    let mut waiting = checkpoint.waiting_nodes.clone();
    waiting.sort();
    let mut completed = checkpoint.completed_nodes.clone();
    completed.sort();

    let mut ctx_obj = Map::new();
    ctx_obj.insert(
        "agentId".to_string(),
        Value::String(checkpoint.context.agent_id.clone()),
    );
    ctx_obj.insert(
        "sessionId".to_string(),
        Value::String(checkpoint.context.session_id.clone()),
    );
    if let Some(ref tid) = checkpoint.context.trace_id {
        ctx_obj.insert("traceId".to_string(), Value::String(tid.clone()));
    }
    let vars_val = serde_json::to_value(&checkpoint.context.variables)
        .map_err(|e| GraphError::Serde(e.to_string()))?;
    ctx_obj.insert("variables".to_string(), vars_val);

    let mut payload_obj = Map::new();
    payload_obj.insert(
        "branchDeltas".to_string(),
        serde_json::to_value(&checkpoint.branch_deltas)
            .map_err(|e| GraphError::Serde(e.to_string()))?,
    );
    payload_obj.insert(
        "completedNodes".to_string(),
        Value::Array(completed.into_iter().map(Value::String).collect()),
    );
    payload_obj.insert("context".to_string(), Value::Object(ctx_obj));
    payload_obj.insert(
        "frontier".to_string(),
        Value::Array(frontier.into_iter().map(Value::String).collect()),
    );
    payload_obj.insert(
        "graphDigest".to_string(),
        checkpoint
            .graph_digest
            .as_ref()
            .map(|s| Value::String(s.clone()))
            .unwrap_or(Value::Null),
    );
    payload_obj.insert(
        "joinArrivals".to_string(),
        serde_json::to_value(&checkpoint.join_arrivals)
            .map_err(|e| GraphError::Serde(e.to_string()))?,
    );
    payload_obj.insert(
        "loopCounters".to_string(),
        serde_json::to_value(&checkpoint.loop_counters)
            .map_err(|e| GraphError::Serde(e.to_string()))?,
    );
    payload_obj.insert(
        "nodeId".to_string(),
        Value::String(checkpoint.node_id.clone()),
    );
    payload_obj.insert(
        "runId".to_string(),
        checkpoint
            .run_id
            .as_ref()
            .map(|s| Value::String(s.clone()))
            .unwrap_or(Value::Null),
    );
    payload_obj.insert(
        "stepIndex".to_string(),
        checkpoint
            .step_index
            .map(|s| Value::from(s as u64))
            .unwrap_or(Value::Null),
    );
    payload_obj.insert("timestamp".to_string(), Value::from(checkpoint.timestamp));
    payload_obj.insert(
        "vectorClock".to_string(),
        serde_json::to_value(&checkpoint.vector_clock)
            .map_err(|e| GraphError::Serde(e.to_string()))?,
    );
    payload_obj.insert(
        "waitingNodes".to_string(),
        Value::Array(waiting.into_iter().map(Value::String).collect()),
    );

    let canonical_payload = canonical_json(&Value::Object(payload_obj))?;
    Ok(sha256_hex(&format!(
        "aep-graph-checkpoint-v1:{prev_digest}:{canonical_payload}"
    )))
}

/// Verifies an ordered checkpoint chain from genesis to tip against expected graph digest.
pub fn verify_checkpoint_chain(
    checkpoints: &[GraphCheckpoint],
    expected_graph_digest: &str,
) -> ChainVerification {
    if checkpoints.is_empty() {
        return ChainVerification::Invalid("checkpoint_chain_empty".to_string());
    }
    let mut expected_prev = GENESIS_CHECKPOINT_DIGEST.to_string();
    let mut last_step = 0usize;

    for (idx, cp) in checkpoints.iter().enumerate() {
        let (Some(ref gd), Some(ref stored), Some(ref prev), Some(step_idx)) = (
            &cp.graph_digest,
            &cp.checkpoint_digest,
            &cp.prev_checkpoint_digest,
            cp.step_index,
        ) else {
            return ChainVerification::Invalid(format!(
                "checkpoint_missing_integrity_fields at index {idx}"
            ));
        };
        if gd != expected_graph_digest {
            return ChainVerification::Invalid(format!(
                "graph_digest_mismatch at step {step_idx}: expected {expected_graph_digest}, got {gd}"
            ));
        }
        if step_idx != last_step + 1 {
            return ChainVerification::Invalid(format!(
                "non_monotonic_step_index at index {idx}: expected {}, got {step_idx}",
                last_step + 1
            ));
        }
        if prev != &expected_prev {
            return ChainVerification::Invalid(format!(
                "checkpoint_chain_broken at step {step_idx}"
            ));
        }
        match compute_checkpoint_digest(&expected_prev, cp) {
            Ok(recomputed) => {
                if recomputed != *stored {
                    return ChainVerification::Invalid(format!(
                        "checkpoint_tampered at step {step_idx}"
                    ));
                }
            }
            Err(e) => {
                return ChainVerification::Invalid(format!(
                    "checkpoint_hash_error at step {step_idx}: {e}"
                ));
            }
        }
        expected_prev = stored.clone();
        last_step = step_idx;
    }

    ChainVerification::Valid
}

fn node_outgoing(node: &GraphNode) -> Vec<String> {
    let mut out = BTreeSet::new();
    for t in &node.next {
        out.insert(t.clone());
    }
    if let Some(ref branches) = node.branches {
        for t in branches.values() {
            out.insert(t.clone());
        }
    }
    if let Some(ref def) = node.default_branch {
        out.insert(def.clone());
    }
    if let Some(ref esc) = node.escalation_node_id {
        out.insert(esc.clone());
    }
    if let Some(ref lc) = node.loop_config {
        if let Some(ref exit_t) = lc.exit_target {
            out.insert(exit_t.clone());
        }
    }
    out.into_iter().collect()
}

/// Computes incoming predecessor lists for every node in the graph.
pub fn compute_incoming(spec: &GraphSpec) -> BTreeMap<String, Vec<String>> {
    let mut incoming: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for node in &spec.nodes {
        incoming.entry(node.id.clone()).or_default();
    }
    for node in &spec.nodes {
        for target in node_outgoing(node) {
            if let Some(set) = incoming.get_mut(&target) {
                set.insert(node.id.clone());
            }
        }
    }
    incoming
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect()
}

/// Tarjan SCC plus bounded Johnson elementary cycle enumeration.
/// Detects disjoint and shared-node secondary cycles deterministically.
pub fn detect_cycles(spec: &GraphSpec) -> Vec<Vec<String>> {
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut ids: Vec<String> = spec.nodes.iter().map(|n| n.id.clone()).collect();
    ids.sort();
    ids.dedup();
    let id_set: BTreeSet<String> = ids.iter().cloned().collect();

    for node in &spec.nodes {
        let targets: Vec<String> = node_outgoing(node)
            .into_iter()
            .filter(|t| id_set.contains(t))
            .collect();
        adj.insert(node.id.clone(), targets);
    }

    let sccs = tarjan_sccs(&ids, &adj);
    let mut cycles: Vec<Vec<String>> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    for mut scc in sccs {
        scc.sort();
        if scc.len() == 1 {
            let only = &scc[0];
            if adj
                .get(only)
                .is_some_and(|targets| targets.iter().any(|t| t == only))
            {
                let key = format!("{only}->{only}");
                if seen.insert(key) {
                    cycles.push(vec![only.clone(), only.clone()]);
                }
            }
            continue;
        }
        let scc_set: BTreeSet<String> = scc.iter().cloned().collect();
        for (start_idx, start_node) in scc.iter().enumerate() {
            if cycles.len() >= DEFAULT_MAX_CYCLES {
                break;
            }
            let allowed: BTreeSet<String> = scc[start_idx..].iter().cloned().collect();
            let mut path = vec![start_node.clone()];
            let mut in_path = BTreeSet::new();
            in_path.insert(start_node.clone());
            enumerate_cycles(
                start_node,
                start_node,
                &allowed,
                &scc_set,
                &adj,
                &mut path,
                &mut in_path,
                &mut seen,
                &mut cycles,
            );
        }
    }
    cycles
}

#[allow(clippy::too_many_arguments)]
fn enumerate_cycles(
    start: &str,
    current: &str,
    allowed: &BTreeSet<String>,
    scc_set: &BTreeSet<String>,
    adj: &BTreeMap<String, Vec<String>>,
    path: &mut Vec<String>,
    in_path: &mut BTreeSet<String>,
    seen: &mut BTreeSet<String>,
    cycles: &mut Vec<Vec<String>>,
) {
    if cycles.len() >= DEFAULT_MAX_CYCLES {
        return;
    }
    let Some(neighbors) = adj.get(current) else {
        return;
    };
    for next in neighbors {
        if !scc_set.contains(next) || !allowed.contains(next) {
            continue;
        }
        if next == start {
            let mut cyc = path.clone();
            cyc.push(start.to_string());
            let key = cyc.join("->");
            if seen.insert(key) {
                cycles.push(cyc);
                if cycles.len() >= DEFAULT_MAX_CYCLES {
                    return;
                }
            }
        } else if !in_path.contains(next) {
            in_path.insert(next.clone());
            path.push(next.clone());
            enumerate_cycles(
                start, next, allowed, scc_set, adj, path, in_path, seen, cycles,
            );
            path.pop();
            in_path.remove(next);
        }
    }
}

fn tarjan_sccs(ids: &[String], adj: &BTreeMap<String, Vec<String>>) -> Vec<Vec<String>> {
    struct State<'a> {
        adj: &'a BTreeMap<String, Vec<String>>,
        index: usize,
        indices: BTreeMap<String, usize>,
        lowlink: BTreeMap<String, usize>,
        stack: Vec<String>,
        on_stack: BTreeSet<String>,
        sccs: Vec<Vec<String>>,
    }

    fn strong_connect(v: &str, st: &mut State<'_>) {
        let cur_idx = st.index;
        st.index += 1;
        st.indices.insert(v.to_string(), cur_idx);
        st.lowlink.insert(v.to_string(), cur_idx);
        st.stack.push(v.to_string());
        st.on_stack.insert(v.to_string());

        let neighbors = st.adj.get(v).cloned().unwrap_or_default();
        for w in neighbors {
            if !st.indices.contains_key(&w) {
                strong_connect(&w, st);
                let low_v = st.lowlink.get(v).copied().unwrap_or(cur_idx);
                let low_w = st.lowlink.get(&w).copied().unwrap_or(cur_idx);
                st.lowlink.insert(v.to_string(), low_v.min(low_w));
            } else if st.on_stack.contains(&w) {
                let low_v = st.lowlink.get(v).copied().unwrap_or(cur_idx);
                let idx_w = st.indices.get(&w).copied().unwrap_or(cur_idx);
                st.lowlink.insert(v.to_string(), low_v.min(idx_w));
            }
        }

        if st.lowlink.get(v) == st.indices.get(v) {
            let mut comp = Vec::new();
            while let Some(w) = st.stack.pop() {
                st.on_stack.remove(&w);
                let done = w == v;
                comp.push(w);
                if done {
                    break;
                }
            }
            st.sccs.push(comp);
        }
    }

    let mut st = State {
        adj,
        index: 0,
        indices: BTreeMap::new(),
        lowlink: BTreeMap::new(),
        stack: Vec::new(),
        on_stack: BTreeSet::new(),
        sccs: Vec::new(),
    };
    for id in ids {
        if !st.indices.contains_key(id) {
            strong_connect(id, &mut st);
        }
    }
    st.sccs
}

#[path = "engine.rs"]
mod engine;
pub use engine::*;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct StaticExecutor;
    impl NodeExecutor for StaticExecutor {
        fn execute(
            &self,
            node: &GraphNode,
            _ctx: &GraphExecutionContext,
        ) -> Result<BTreeMap<String, Value>, String> {
            let mut m = BTreeMap::new();
            m.insert(format!("out_{}", node.id), json!(true));
            Ok(m)
        }
    }

    struct ConflictingExecutor;
    impl NodeExecutor for ConflictingExecutor {
        fn execute(
            &self,
            node: &GraphNode,
            _ctx: &GraphExecutionContext,
        ) -> Result<BTreeMap<String, Value>, String> {
            let mut m = BTreeMap::new();
            m.insert("shared".to_string(), json!(node.id));
            Ok(m)
        }
    }

    struct PauseWaitGate;
    impl WaitGate for PauseWaitGate {
        fn check(
            &self,
            _node: &GraphNode,
            _ctx: &GraphExecutionContext,
        ) -> Result<WaitVerdict, String> {
            Ok(WaitVerdict::Waiting)
        }
    }

    fn base_ctx() -> GraphExecutionContext {
        GraphExecutionContext {
            agent_id: "agent-a".to_string(),
            session_id: "sess-1".to_string(),
            variables: BTreeMap::new(),
            trace_id: Some("trace-1".to_string()),
        }
    }

    #[test]
    fn default_engine_denies_on_miss_and_does_not_tick_clock() {
        let spec = GraphSpec {
            entry_node_id: Some("start".to_string()),
            nodes: vec![GraphNode::simple("start", NodeKind::Action, vec![])],
        };
        let mut engine = GraphEngine::new(spec);
        let mut opts = RunOptions::new("run-deny");
        opts.executor = Some(&StaticExecutor);
        let res = engine.execute(base_ctx(), opts);
        assert!(res.is_ok());
        if let Ok(r) = res {
            assert_eq!(r.status, RunStatus::Failed);
            assert!(r.vector_clock.is_empty());
            assert!(r.checkpoints.is_empty());
        }
    }

    #[test]
    fn missing_executor_denies_cleanly() {
        let spec = GraphSpec {
            entry_node_id: Some("start".to_string()),
            nodes: vec![GraphNode::simple("start", NodeKind::Action, vec![])],
        };
        let mut engine = GraphEngine::with_components(
            spec,
            AllowAllAdmitGate,
            InMemoryCheckpointStore::default(),
        );
        let res = engine.execute(base_ctx(), RunOptions::new("run-no-exec"));
        assert!(res.is_ok());
        if let Ok(r) = res {
            assert_eq!(r.status, RunStatus::Failed);
            assert!(r
                .error
                .as_deref()
                .is_some_and(|e| e.contains("No executor configured")));
        }
    }

    #[test]
    fn secondary_shared_node_cycles_are_all_detected() {
        let spec = GraphSpec {
            entry_node_id: Some("a".to_string()),
            nodes: vec![
                GraphNode::simple(
                    "a",
                    NodeKind::Action,
                    vec!["b".to_string(), "c".to_string()],
                ),
                GraphNode::simple("b", NodeKind::Action, vec!["a".to_string()]),
                GraphNode::simple("c", NodeKind::Action, vec!["a".to_string()]),
            ],
        };
        let cycles = detect_cycles(&spec);
        assert_eq!(cycles.len(), 2);
        let val = validate_graph(&spec);
        assert!(!val.valid);
    }

    #[test]
    fn parallel_fanout_join_and_lattice_memory_resume_verify_chain() {
        let mut join = GraphNode::simple("join", NodeKind::Join, vec!["finish".to_string()]);
        join.join_mode = Some(JoinMode::All);
        let spec = GraphSpec {
            entry_node_id: Some("fan".to_string()),
            nodes: vec![
                GraphNode::simple(
                    "fan",
                    NodeKind::Parallel,
                    vec!["b1".to_string(), "b2".to_string()],
                ),
                GraphNode::simple("b1", NodeKind::Action, vec!["gate".to_string()]),
                GraphNode::simple("gate", NodeKind::Wait, vec!["join".to_string()]),
                GraphNode::simple("b2", NodeKind::Action, vec!["join".to_string()]),
                join,
                GraphNode::simple("finish", NodeKind::Action, vec![]),
            ],
        };
        let store = LatticeMemoryCheckpointStore::in_memory();
        assert!(store.is_ok());
        if let Ok(store) = store {
            let mut engine = GraphEngine::with_components(spec.clone(), AllowAllAdmitGate, store);
            let mut opts = RunOptions::new("run-par-1");
            opts.now_ms = Some(1_700_000_000_000);
            opts.executor = Some(&StaticExecutor);
            opts.wait_gate = Some(&PauseWaitGate);

            let paused = engine.execute(base_ctx(), opts);
            assert!(paused.is_ok());
            if let Ok(p) = paused {
                assert_eq!(p.status, RunStatus::Waiting);
                assert_eq!(p.waiting_nodes, vec!["gate".to_string()]);
                assert_eq!(
                    verify_checkpoint_chain(&p.checkpoints, &p.graph_digest),
                    ChainVerification::Valid
                );
            }

            let mut approved = BTreeSet::new();
            approved.insert("gate".to_string());
            let mut resume_opts = RunOptions::new("run-par-1");
            resume_opts.now_ms = Some(1_700_000_005_000);
            resume_opts.executor = Some(&StaticExecutor);
            resume_opts.wait_gate = Some(&PauseWaitGate);

            let resumed = engine.resume(resume_opts, &approved);
            assert!(resumed.is_ok());
            if let Ok(r) = resumed {
                assert_eq!(r.status, RunStatus::Completed);
                assert!(r.completed_nodes.contains(&"join".to_string()));
                assert!(r.completed_nodes.contains(&"finish".to_string()));
                assert_eq!(
                    verify_checkpoint_chain(&r.checkpoints, &r.graph_digest),
                    ChainVerification::Valid
                );
                let mut tampered = r.checkpoints.clone();
                if let Some(first) = tampered.first_mut() {
                    first.context.agent_id = "mallory".to_string();
                }
                assert!(matches!(
                    verify_checkpoint_chain(&tampered, &r.graph_digest),
                    ChainVerification::Invalid(_)
                ));
            }
        }
    }

    #[test]
    fn strict_no_conflict_join_fails_on_overlapping_branch_writes() {
        let mut join = GraphNode::simple("join", NodeKind::Join, vec![]);
        join.join_mode = Some(JoinMode::All);
        join.merge_strategy = Some(BranchMergeStrategy::StrictNoConflict);
        let spec = GraphSpec {
            entry_node_id: Some("fan".to_string()),
            nodes: vec![
                GraphNode::simple(
                    "fan",
                    NodeKind::Parallel,
                    vec!["b1".to_string(), "b2".to_string()],
                ),
                GraphNode::simple("b1", NodeKind::Action, vec!["join".to_string()]),
                GraphNode::simple("b2", NodeKind::Action, vec!["join".to_string()]),
                join,
            ],
        };
        let mut engine = GraphEngine::with_components(
            spec,
            AllowAllAdmitGate,
            InMemoryCheckpointStore::default(),
        );
        let mut opts = RunOptions::new("run-conflict");
        opts.executor = Some(&ConflictingExecutor);
        let res = engine.execute(base_ctx(), opts);
        assert!(res.is_ok());
        if let Ok(r) = res {
            assert_eq!(r.status, RunStatus::Failed);
            assert!(r
                .error
                .as_deref()
                .is_some_and(|e| e.contains("Branch variable conflict")));
        }
    }

    #[test]
    fn graph_digest_is_independent_of_node_order() {
        let a = GraphNode::simple("a", NodeKind::Action, vec!["b".to_string()]);
        let b = GraphNode::simple("b", NodeKind::Action, vec![]);
        let spec1 = GraphSpec {
            entry_node_id: Some("a".to_string()),
            nodes: vec![a.clone(), b.clone()],
        };
        let spec2 = GraphSpec {
            entry_node_id: Some("a".to_string()),
            nodes: vec![b, a],
        };
        let d1 = compute_graph_digest(&spec1);
        let d2 = compute_graph_digest(&spec2);
        assert!(d1.is_ok());
        assert_eq!(d1.ok(), d2.ok());
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct GoldenFixture {
        spec: GraphSpec,
        expected_graph_digest: String,
        checkpoint: GraphCheckpoint,
        expected_checkpoint_digest: String,
    }

    #[test]
    fn golden_fixture_matches_typescript_digests_byte_for_byte() {
        let raw = include_str!("../../tests/fixtures/golden-parity.json");
        let parsed: Result<GoldenFixture, _> = serde_json::from_str(raw);
        assert!(parsed.is_ok(), "failed to parse golden fixture");
        if let Ok(fixture) = parsed {
            let g_digest = compute_graph_digest(&fixture.spec);
            assert_eq!(
                g_digest.ok().as_deref(),
                Some(fixture.expected_graph_digest.as_str())
            );

            let cp_digest =
                compute_checkpoint_digest(GENESIS_CHECKPOINT_DIGEST, &fixture.checkpoint);
            assert_eq!(
                cp_digest.ok().as_deref(),
                Some(fixture.expected_checkpoint_digest.as_str())
            );

            assert_eq!(
                verify_checkpoint_chain(&[fixture.checkpoint], &fixture.expected_graph_digest),
                ChainVerification::Valid
            );
        }
    }
}
