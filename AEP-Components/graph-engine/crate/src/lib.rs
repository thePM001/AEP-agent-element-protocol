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

/// Validates graph topology, entry node, decision branches, loop bounds, join modes and cycles.
pub fn validate_graph(spec: &GraphSpec) -> ValidationResult {
    let mut errors = Vec::new();
    if spec.nodes.is_empty() {
        errors.push("Graph must contain at least one node".to_string());
        return ValidationResult {
            valid: false,
            errors,
        };
    }

    let mut node_map: BTreeMap<String, &GraphNode> = BTreeMap::new();
    for node in &spec.nodes {
        if node.id.trim().is_empty() {
            errors.push("Node id must be non-empty".to_string());
            continue;
        }
        if node_map.insert(node.id.clone(), node).is_some() {
            errors.push(format!("Duplicate node id: {}", node.id));
        }
    }

    let Some(ref entry) = spec.entry_node_id else {
        errors.push("Entry node id is required".to_string());
        return ValidationResult {
            valid: false,
            errors,
        };
    };
    if !node_map.contains_key(entry) {
        errors.push(format!("Entry node not found: {entry}"));
    }

    let incoming = compute_incoming(spec);

    for node in &spec.nodes {
        for target in &node.next {
            if !node_map.contains_key(target) {
                errors.push(format!(
                    "Node {} references missing target {}",
                    node.id, target
                ));
            }
        }
        if let Some(ref branches) = node.branches {
            for (label, target) in branches {
                if !node_map.contains_key(target) {
                    errors.push(format!(
                        "Decision node {} branch {} references missing target {}",
                        node.id, label, target
                    ));
                }
            }
        }
        if let Some(ref def) = node.default_branch {
            if !node_map.contains_key(def) {
                errors.push(format!(
                    "Node {} defaultBranch references missing target {}",
                    node.id, def
                ));
            }
        }
        if let Some(ref esc) = node.escalation_node_id {
            if !node_map.contains_key(esc) {
                errors.push(format!(
                    "Wait node {} escalationNodeId references missing target {}",
                    node.id, esc
                ));
            }
        }

        if node.kind == NodeKind::Wait
            && node.wait_timeout_policy == Some(WaitTimeoutPolicy::Escalate)
            && node.escalation_node_id.is_none()
        {
            errors.push(format!(
                "Wait node {} with escalate timeout policy requires escalationNodeId",
                node.id
            ));
        }

        if node.kind == NodeKind::Loop {
            match &node.loop_config {
                None => errors.push(format!(
                    "Loop node {} requires loop.maxIterations >= 1",
                    node.id
                )),
                Some(lc) => {
                    if lc.max_iterations < 1 {
                        errors.push(format!(
                            "Loop node {} requires loop.maxIterations >= 1",
                            node.id
                        ));
                    }
                    if let Some(ref exit_t) = lc.exit_target {
                        if !node_map.contains_key(exit_t) {
                            errors.push(format!(
                                "Loop node {} exitTarget references missing node {}",
                                node.id, exit_t
                            ));
                        }
                    }
                }
            }
        }

        if node.kind == NodeKind::Join {
            let preds = incoming.get(&node.id).map(|v| v.len()).unwrap_or(0);
            if preds == 0 {
                errors.push(format!("Join node {} has zero incoming branches", node.id));
            }
            if node.join_mode == Some(JoinMode::Quorum) {
                match node.quorum_count {
                    Some(q) if q >= 1 && q <= preds => {}
                    _ => errors.push(format!(
                        "Join node {} with quorum mode requires 1 <= quorumCount <= {}",
                        node.id, preds
                    )),
                }
            }
        }
    }

    let cycles = detect_cycles(spec);
    for cyc in cycles {
        let has_bounded_loop = cyc.iter().any(|id| {
            node_map
                .get(id)
                .is_some_and(|n| n.kind == NodeKind::Loop && n.loop_config.is_some())
        });
        if !has_bounded_loop {
            errors.push(format!(
                "Unbounded non-loop cycle detected: {}",
                cyc.join(" -> ")
            ));
        }
    }

    ValidationResult {
        valid: errors.is_empty(),
        errors,
    }
}

/// Checks whether a join node barrier is satisfied.
pub fn is_join_satisfied(
    mode: JoinMode,
    quorum_count: Option<usize>,
    expected_predecessors: &[String],
    arrived: &BTreeSet<String>,
) -> bool {
    let valid_arrivals = expected_predecessors
        .iter()
        .filter(|p| arrived.contains(*p))
        .count();
    match mode {
        JoinMode::All => {
            !expected_predecessors.is_empty() && valid_arrivals == expected_predecessors.len()
        }
        JoinMode::Any => valid_arrivals >= 1,
        JoinMode::Quorum => quorum_count.is_some_and(|q| q >= 1 && valid_arrivals >= q),
    }
}

/// Trait for node admit gating. Defaults to DENY on miss (`DenyAllAdmitGate`).
pub trait AdmitGate {
    fn admit(&self, node: &GraphNode, ctx: &GraphExecutionContext) -> Result<bool, String>;
}

/// Default DENY-on-miss admit gate: refuses every node unless a deployment wires Admit.
#[derive(Debug, Default, Clone, Copy)]
pub struct DenyAllAdmitGate;

impl AdmitGate for DenyAllAdmitGate {
    fn admit(&self, _node: &GraphNode, _ctx: &GraphExecutionContext) -> Result<bool, String> {
        Ok(false)
    }
}

/// Explicit allow-all admit gate for controlled tests and local dry runs.
#[derive(Debug, Default, Clone, Copy)]
pub struct AllowAllAdmitGate;

impl AdmitGate for AllowAllAdmitGate {
    fn admit(&self, _node: &GraphNode, _ctx: &GraphExecutionContext) -> Result<bool, String> {
        Ok(true)
    }
}

/// Trait for executing action nodes.
pub trait NodeExecutor {
    fn execute(
        &self,
        node: &GraphNode,
        ctx: &GraphExecutionContext,
    ) -> Result<BTreeMap<String, Value>, String>;
}

/// Trait for evaluating decision nodes into branch labels.
pub trait DecisionEvaluator {
    fn evaluate(&self, node: &GraphNode, ctx: &GraphExecutionContext) -> Result<String, String>;
}

/// Wait gate verdict for human-in-the-loop pause/approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitVerdict {
    Approved,
    Waiting,
    Denied,
    TimedOut,
}

/// Trait for evaluating wait nodes.
pub trait WaitGate {
    fn check(&self, node: &GraphNode, ctx: &GraphExecutionContext) -> Result<WaitVerdict, String>;
}

/// Checkpoint persistence trait.
pub trait CheckpointStore {
    fn save(&mut self, run_id: &str, checkpoint: &GraphCheckpoint) -> Result<(), GraphError>;
    fn list(&self, run_id: &str) -> Result<Vec<GraphCheckpoint>, GraphError>;
}

/// In-process checkpoint store with monotonic step verification.
#[derive(Debug, Default)]
pub struct InMemoryCheckpointStore {
    runs: BTreeMap<String, Vec<GraphCheckpoint>>,
}

impl CheckpointStore for InMemoryCheckpointStore {
    fn save(&mut self, run_id: &str, checkpoint: &GraphCheckpoint) -> Result<(), GraphError> {
        let list = self.runs.entry(run_id.to_string()).or_default();
        if let Some(step) = checkpoint.step_index {
            let expected = list.len() + 1;
            if step != expected {
                return Err(GraphError::Checkpoint(format!(
                    "non-monotonic step_index: expected {expected}, got {step}"
                )));
            }
        }
        list.push(checkpoint.clone());
        Ok(())
    }

    fn list(&self, run_id: &str) -> Result<Vec<GraphCheckpoint>, GraphError> {
        Ok(self.runs.get(run_id).cloned().unwrap_or_default())
    }
}

/// Checkpoint store backed by `aep-lattice-memory` (`domain = "graph"`).
pub struct LatticeMemoryCheckpointStore<B: MemoryBackend> {
    backend: B,
}

impl LatticeMemoryCheckpointStore<InMemoryBackend> {
    pub fn in_memory() -> Result<Self, GraphError> {
        let backend = InMemoryBackend::new(CoreConfig::default())
            .map_err(|e| GraphError::Checkpoint(e.to_string()))?;
        Ok(Self { backend })
    }
}

impl<B: MemoryBackend> LatticeMemoryCheckpointStore<B> {
    pub fn new(backend: B) -> Self {
        Self { backend }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }
}

impl<B: MemoryBackend> CheckpointStore for LatticeMemoryCheckpointStore<B> {
    fn save(&mut self, run_id: &str, checkpoint: &GraphCheckpoint) -> Result<(), GraphError> {
        let existing = self.list(run_id)?;
        let step_idx = checkpoint.step_index.unwrap_or(existing.len() + 1);
        if step_idx != existing.len() + 1 {
            return Err(GraphError::Checkpoint(format!(
                "non-monotonic step_index: expected {}, got {step_idx}",
                existing.len() + 1
            )));
        }

        let body_val =
            serde_json::to_value(checkpoint).map_err(|e| GraphError::Serde(e.to_string()))?;
        let body_str = canonical_json(&body_val)?;
        let shape_digest = core_sha256(body_str.as_bytes());
        let fp = Fingerprint::SimHash(SimHash::of_tokens(&[
            GRAPH_CHECKPOINT_DOMAIN,
            run_id,
            &checkpoint.node_id,
            &step_idx.to_string(),
        ]));

        let mut labels = BTreeMap::new();
        labels.insert("kind".to_string(), GRAPH_CHECKPOINT_KIND.to_string());
        labels.insert("run_id".to_string(), run_id.to_string());
        labels.insert("node_id".to_string(), checkpoint.node_id.clone());
        labels.insert("step_index".to_string(), step_idx.to_string());

        let record = NewRecord {
            entry_id: format!("{run_id}-step-{step_idx}"),
            domain: GRAPH_CHECKPOINT_DOMAIN.to_string(),
            element_id: run_id.to_string(),
            accepted: true,
            recorded_at_unix: (checkpoint.timestamp / 1000).max(1),
            shape_digest,
            fingerprint: fp,
            labels,
            body: Some(body_str),
        };
        self.backend
            .record(&record)
            .map_err(|e| GraphError::Checkpoint(e.to_string()))?;
        Ok(())
    }

    fn list(&self, run_id: &str) -> Result<Vec<GraphCheckpoint>, GraphError> {
        let mut cursor = None;
        let mut out = Vec::new();
        loop {
            let query = RecordQuery {
                domain: Some(GRAPH_CHECKPOINT_DOMAIN),
                element_id: Some(run_id),
                accepted: Some(true),
                after: cursor.as_ref(),
                limit: 500,
                max_bytes: aep_lattice_memory::DEFAULT_PAGE_BYTES,
            };
            let page = self
                .backend
                .records(&query)
                .map_err(|e| GraphError::Checkpoint(e.to_string()))?;
            for rec in page.records {
                if let Some(ref body) = rec.entry.body {
                    let cp: GraphCheckpoint = serde_json::from_str(body)
                        .map_err(|e| GraphError::Checkpoint(e.to_string()))?;
                    out.push(cp);
                }
            }
            match page.next {
                Some(next_cursor) => cursor = Some(next_cursor),
                None => break,
            }
        }
        Ok(out)
    }
}

pub struct RunOptions<'a> {
    pub run_id: String,
    pub max_steps: usize,
    pub now_ms: Option<i64>,
    pub executor: Option<&'a dyn NodeExecutor>,
    pub decision: Option<&'a dyn DecisionEvaluator>,
    pub wait_gate: Option<&'a dyn WaitGate>,
}

impl<'a> RunOptions<'a> {
    pub fn new(run_id: impl Into<String>) -> Self {
        Self {
            run_id: run_id.into(),
            max_steps: DEFAULT_MAX_STEPS,
            now_ms: None,
            executor: None,
            decision: None,
            wait_gate: None,
        }
    }
}

/// Core AEP 2.9 Rust Graph Engine.
pub struct GraphEngine<
    G: AdmitGate = DenyAllAdmitGate,
    S: CheckpointStore = InMemoryCheckpointStore,
> {
    spec: GraphSpec,
    admit_gate: G,
    checkpoint_store: S,
}

impl GraphEngine<DenyAllAdmitGate, InMemoryCheckpointStore> {
    /// Creates an engine with default DENY-on-miss admit gate and in-memory checkpoint store.
    pub fn new(spec: GraphSpec) -> Self {
        Self {
            spec,
            admit_gate: DenyAllAdmitGate,
            checkpoint_store: InMemoryCheckpointStore::default(),
        }
    }
}

impl<G: AdmitGate, S: CheckpointStore> GraphEngine<G, S> {
    pub fn with_components(spec: GraphSpec, admit_gate: G, checkpoint_store: S) -> Self {
        Self {
            spec,
            admit_gate,
            checkpoint_store,
        }
    }

    pub fn validate(&self) -> ValidationResult {
        validate_graph(&self.spec)
    }

    pub fn graph_digest(&self) -> Result<String, GraphError> {
        compute_graph_digest(&self.spec)
    }

    pub fn checkpoint_store(&self) -> &S {
        &self.checkpoint_store
    }

    /// Executes a graph run from its entry node.
    pub fn execute(
        &mut self,
        initial_context: GraphExecutionContext,
        opts: RunOptions<'_>,
    ) -> Result<GraphExecutionResult, GraphError> {
        let validation = self.validate();
        if !validation.valid {
            return Err(GraphError::Validation(validation.errors.join("; ")));
        }
        let graph_digest = self.graph_digest()?;
        let entry = self
            .spec
            .entry_node_id
            .clone()
            .ok_or_else(|| GraphError::Validation("missing entryNodeId".to_string()))?;

        let state = ExecutionState {
            run_id: opts.run_id.clone(),
            graph_digest,
            context: initial_context,
            vector_clock: BTreeMap::new(),
            frontier: VecDeque::from([entry]),
            completed_nodes: Vec::new(),
            failed_nodes: Vec::new(),
            waiting_nodes: Vec::new(),
            join_arrivals: BTreeMap::new(),
            loop_counters: BTreeMap::new(),
            branch_deltas: BTreeMap::new(),
            checkpoints: Vec::new(),
            prev_digest: GENESIS_CHECKPOINT_DIGEST.to_string(),
            step_index: 0,
        };

        self.drive(state, opts, None)
    }

    /// Resumes a run from verified hash-chained checkpoints in the store.
    pub fn resume(
        &mut self,
        opts: RunOptions<'_>,
        approved_waits: &BTreeSet<String>,
    ) -> Result<GraphExecutionResult, GraphError> {
        let validation = self.validate();
        if !validation.valid {
            return Err(GraphError::Validation(validation.errors.join("; ")));
        }
        let graph_digest = self.graph_digest()?;
        let checkpoints = self.checkpoint_store.list(&opts.run_id)?;
        match verify_checkpoint_chain(&checkpoints, &graph_digest) {
            ChainVerification::Valid => {}
            ChainVerification::Invalid(reason) => {
                return Err(GraphError::Checkpoint(reason));
            }
        }
        let tip = checkpoints
            .last()
            .ok_or_else(|| GraphError::Checkpoint("checkpoint_chain_empty".to_string()))?;

        let mut frontier: VecDeque<String> = tip.frontier.iter().cloned().collect();
        let mut waiting = Vec::new();
        for w in &tip.waiting_nodes {
            if approved_waits.contains(w) {
                if !frontier.contains(w) {
                    frontier.push_front(w.clone());
                }
            } else {
                waiting.push(w.clone());
            }
        }

        let state = ExecutionState {
            run_id: opts.run_id.clone(),
            graph_digest,
            context: tip.context.clone(),
            vector_clock: tip.vector_clock.clone(),
            frontier,
            completed_nodes: tip.completed_nodes.clone(),
            failed_nodes: Vec::new(),
            waiting_nodes: waiting,
            join_arrivals: tip.join_arrivals.clone(),
            loop_counters: tip.loop_counters.clone(),
            branch_deltas: tip.branch_deltas.clone(),
            prev_digest: tip
                .checkpoint_digest
                .clone()
                .unwrap_or_else(|| GENESIS_CHECKPOINT_DIGEST.to_string()),
            step_index: tip.step_index.unwrap_or(checkpoints.len()),
            checkpoints,
        };

        self.drive(state, opts, Some(approved_waits))
    }

    fn drive(
        &mut self,
        mut st: ExecutionState,
        opts: RunOptions<'_>,
        approved_waits: Option<&BTreeSet<String>>,
    ) -> Result<GraphExecutionResult, GraphError> {
        let node_map: BTreeMap<String, GraphNode> = self
            .spec
            .nodes
            .iter()
            .map(|n| (n.id.clone(), n.clone()))
            .collect();
        let incoming = compute_incoming(&self.spec);

        let mut steps_this_call = 0usize;

        while let Some(node_id) = st.frontier.pop_front() {
            if steps_this_call >= opts.max_steps {
                return Ok(st.into_result(
                    RunStatus::Failed,
                    Some(format!("maxSteps bound ({}) exceeded", opts.max_steps)),
                ));
            }
            let Some(node) = node_map.get(&node_id).cloned() else {
                st.failed_nodes.push(node_id.clone());
                return Ok(st.into_result(
                    RunStatus::Failed,
                    Some(format!("node not found: {node_id}")),
                ));
            };

            if node.kind == NodeKind::Join {
                let preds = incoming.get(&node.id).cloned().unwrap_or_default();
                let arrived: BTreeSet<String> = st
                    .join_arrivals
                    .get(&node.id)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .collect();
                let mode = node.join_mode.unwrap_or(JoinMode::All);
                if !is_join_satisfied(mode, node.quorum_count, &preds, &arrived) {
                    continue;
                }
            }

            // Admit Gate MUST run before any node execution or clock tick.
            let admitted = match self.admit_gate.admit(&node, &st.context) {
                Ok(allow) => allow,
                Err(reason) => {
                    st.failed_nodes.push(node.id.clone());
                    return Ok(st.into_result(
                        RunStatus::Failed,
                        Some(format!("admit gate error on {}: {reason}", node.id)),
                    ));
                }
            };
            if !admitted {
                st.failed_nodes.push(node.id.clone());
                return Ok(st.into_result(
                    RunStatus::Failed,
                    Some(format!("Admit gate denied node {}", node.id)),
                ));
            }

            // Tick local vector clock strictly AFTER allow.
            let counter = st.vector_clock.entry(node.id.clone()).or_insert(0);
            *counter += 1;
            steps_this_call += 1;

            let next_targets: Vec<String> = match node.kind {
                NodeKind::Action => {
                    let Some(executor) = opts.executor else {
                        st.failed_nodes.push(node.id.clone());
                        return Ok(st.into_result(
                            RunStatus::Failed,
                            Some(format!(
                                "No executor configured for action node {}",
                                node.id
                            )),
                        ));
                    };
                    match executor.execute(&node, &st.context) {
                        Ok(updates) => {
                            let mut delta = BTreeMap::new();
                            for (k, v) in updates {
                                delta.insert(k.clone(), v.clone());
                                st.context.variables.insert(k, v);
                            }
                            if !delta.is_empty() {
                                st.branch_deltas.insert(node.id.clone(), delta);
                            }
                            node.next.clone()
                        }
                        Err(e) => {
                            st.failed_nodes.push(node.id.clone());
                            return Ok(st.into_result(RunStatus::Failed, Some(e)));
                        }
                    }
                }
                NodeKind::Decision => {
                    let Some(evaluator) = opts.decision else {
                        st.failed_nodes.push(node.id.clone());
                        return Ok(st.into_result(
                            RunStatus::Failed,
                            Some(format!(
                                "No decision evaluator configured for node {}",
                                node.id
                            )),
                        ));
                    };
                    let label = match evaluator.evaluate(&node, &st.context) {
                        Ok(l) => l,
                        Err(e) => {
                            st.failed_nodes.push(node.id.clone());
                            return Ok(st.into_result(RunStatus::Failed, Some(e)));
                        }
                    };
                    let target = node
                        .branches
                        .as_ref()
                        .and_then(|b| b.get(&label).cloned())
                        .or_else(|| node.default_branch.clone());
                    match target {
                        Some(t) => vec![t],
                        None => {
                            st.failed_nodes.push(node.id.clone());
                            return Ok(st.into_result(
                                RunStatus::Failed,
                                Some(format!(
                                    "Decision node {} branch '{}' not mapped",
                                    node.id, label
                                )),
                            ));
                        }
                    }
                }
                NodeKind::Wait => {
                    let pre_approved = approved_waits.is_some_and(|set| set.contains(&node.id));
                    let verdict = if pre_approved {
                        WaitVerdict::Approved
                    } else if let Some(wait_gate) = opts.wait_gate {
                        match wait_gate.check(&node, &st.context) {
                            Ok(v) => v,
                            Err(e) => {
                                st.failed_nodes.push(node.id.clone());
                                return Ok(st.into_result(RunStatus::Failed, Some(e)));
                            }
                        }
                    } else {
                        st.failed_nodes.push(node.id.clone());
                        return Ok(st.into_result(
                            RunStatus::Failed,
                            Some(format!("No wait gate configured for wait node {}", node.id)),
                        ));
                    };

                    match verdict {
                        WaitVerdict::Approved => node.next.clone(),
                        WaitVerdict::Denied => {
                            st.failed_nodes.push(node.id.clone());
                            return Ok(st.into_result(
                                RunStatus::Failed,
                                Some(format!("Wait node {} denied", node.id)),
                            ));
                        }
                        WaitVerdict::TimedOut => match node.wait_timeout_policy.unwrap_or_default()
                        {
                            WaitTimeoutPolicy::Escalate => match node.escalation_node_id.clone() {
                                Some(esc) => vec![esc],
                                None => {
                                    st.failed_nodes.push(node.id.clone());
                                    return Ok(st.into_result(
                                        RunStatus::Failed,
                                        Some(format!(
                                            "Wait node {} timed out without escalationNodeId",
                                            node.id
                                        )),
                                    ));
                                }
                            },
                            WaitTimeoutPolicy::Fail => {
                                st.failed_nodes.push(node.id.clone());
                                return Ok(st.into_result(
                                    RunStatus::Failed,
                                    Some(format!("Wait node {} timed out", node.id)),
                                ));
                            }
                            WaitTimeoutPolicy::Wait => {
                                if !st.waiting_nodes.contains(&node.id) {
                                    st.waiting_nodes.push(node.id.clone());
                                }
                                self.persist_checkpoint(&mut st, &node.id, opts.now_ms)?;
                                return Ok(st.into_result(RunStatus::Waiting, None));
                            }
                        },
                        WaitVerdict::Waiting => {
                            if !st.waiting_nodes.contains(&node.id) {
                                st.waiting_nodes.push(node.id.clone());
                            }
                            self.persist_checkpoint(&mut st, &node.id, opts.now_ms)?;
                            return Ok(st.into_result(RunStatus::Waiting, None));
                        }
                    }
                }
                NodeKind::Parallel => node.next.clone(),
                NodeKind::Join => {
                    let strategy = node
                        .merge_strategy
                        .unwrap_or(BranchMergeStrategy::StrictNoConflict);
                    if strategy == BranchMergeStrategy::StrictNoConflict {
                        let arrived = st.join_arrivals.get(&node.id).cloned().unwrap_or_default();
                        let mut key_writers: BTreeMap<String, Vec<String>> = BTreeMap::new();
                        for branch in &arrived {
                            if let Some(delta) = st.branch_deltas.get(branch) {
                                for k in delta.keys() {
                                    key_writers
                                        .entry(k.clone())
                                        .or_default()
                                        .push(branch.clone());
                                }
                            }
                        }
                        for (key, writers) in key_writers {
                            if writers.len() > 1 {
                                st.failed_nodes.push(node.id.clone());
                                return Ok(st.into_result(
                                    RunStatus::Failed,
                                    Some(format!(
                                        "Branch variable conflict at join {} on key '{}' from {:?}",
                                        node.id, key, writers
                                    )),
                                ));
                            }
                        }
                    }
                    node.next.clone()
                }
                NodeKind::Loop => {
                    let Some(ref lc) = node.loop_config else {
                        st.failed_nodes.push(node.id.clone());
                        return Ok(st.into_result(
                            RunStatus::Failed,
                            Some(format!("Loop node {} missing loop config", node.id)),
                        ));
                    };
                    let count = st.loop_counters.entry(node.id.clone()).or_insert(0);
                    *count += 1;
                    let cur = *count;
                    if cur <= lc.max_iterations {
                        node.next.clone()
                    } else {
                        match lc.on_bound_exceeded.unwrap_or(LoopBoundPolicy::Exit) {
                            LoopBoundPolicy::Fail => {
                                st.failed_nodes.push(node.id.clone());
                                return Ok(st.into_result(
                                    RunStatus::Failed,
                                    Some(format!(
                                        "Loop node {} exceeded maxIterations ({})",
                                        node.id, lc.max_iterations
                                    )),
                                ));
                            }
                            LoopBoundPolicy::Exit => match &lc.exit_target {
                                Some(t) => vec![t.clone()],
                                None => Vec::new(),
                            },
                        }
                    }
                }
            };

            st.completed_nodes.push(node.id.clone());
            for target in next_targets {
                if let Some(t_node) = node_map.get(&target) {
                    if t_node.kind == NodeKind::Join {
                        let arrivals = st.join_arrivals.entry(target.clone()).or_default();
                        if !arrivals.contains(&node.id) {
                            arrivals.push(node.id.clone());
                        }
                        let preds = incoming.get(&target).cloned().unwrap_or_default();
                        let arrived_set: BTreeSet<String> = arrivals.iter().cloned().collect();
                        let mode = t_node.join_mode.unwrap_or(JoinMode::All);
                        if is_join_satisfied(mode, t_node.quorum_count, &preds, &arrived_set)
                            && !st.frontier.contains(&target)
                            && !st.completed_nodes.contains(&target)
                        {
                            st.frontier.push_back(target);
                        }
                    } else {
                        st.frontier.push_back(target);
                    }
                }
            }

            self.persist_checkpoint(&mut st, &node.id, opts.now_ms)?;
        }

        let final_status = if !st.waiting_nodes.is_empty() {
            RunStatus::Waiting
        } else {
            RunStatus::Completed
        };
        Ok(st.into_result(final_status, None))
    }

    fn persist_checkpoint(
        &mut self,
        st: &mut ExecutionState,
        node_id: &str,
        now_ms: Option<i64>,
    ) -> Result<(), GraphError> {
        st.step_index += 1;
        let ts = now_ms.unwrap_or_else(current_unix_ms);
        let mut cp = GraphCheckpoint {
            node_id: node_id.to_string(),
            timestamp: ts,
            context: st.context.clone(),
            vector_clock: st.vector_clock.clone(),
            run_id: Some(st.run_id.clone()),
            step_index: Some(st.step_index),
            graph_digest: Some(st.graph_digest.clone()),
            prev_checkpoint_digest: Some(st.prev_digest.clone()),
            checkpoint_digest: None,
            frontier: st.frontier.iter().cloned().collect(),
            waiting_nodes: st.waiting_nodes.clone(),
            completed_nodes: st.completed_nodes.clone(),
            join_arrivals: st.join_arrivals.clone(),
            loop_counters: st.loop_counters.clone(),
            branch_deltas: st.branch_deltas.clone(),
        };
        let digest = compute_checkpoint_digest(&st.prev_digest, &cp)?;
        cp.checkpoint_digest = Some(digest.clone());
        self.checkpoint_store.save(&st.run_id, &cp)?;
        st.prev_digest = digest;
        st.checkpoints.push(cp);
        Ok(())
    }
}

struct ExecutionState {
    run_id: String,
    graph_digest: String,
    context: GraphExecutionContext,
    vector_clock: BTreeMap<String, u64>,
    frontier: VecDeque<String>,
    completed_nodes: Vec<String>,
    failed_nodes: Vec<String>,
    waiting_nodes: Vec<String>,
    join_arrivals: BTreeMap<String, Vec<String>>,
    loop_counters: BTreeMap<String, usize>,
    branch_deltas: BTreeMap<String, BTreeMap<String, Value>>,
    checkpoints: Vec<GraphCheckpoint>,
    prev_digest: String,
    step_index: usize,
}

impl ExecutionState {
    fn into_result(self, status: RunStatus, error: Option<String>) -> GraphExecutionResult {
        GraphExecutionResult {
            run_id: self.run_id,
            status,
            completed_nodes: self.completed_nodes,
            failed_nodes: self.failed_nodes,
            waiting_nodes: self.waiting_nodes,
            checkpoints: self.checkpoints,
            vector_clock: self.vector_clock,
            context: self.context,
            graph_digest: self.graph_digest,
            error,
        }
    }
}

fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(1_700_000_000_000)
}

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
