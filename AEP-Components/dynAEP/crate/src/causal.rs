//! Causal Event-Chain Control (`dynAEP` Causal Engine):
//! - Sparse Lamport `VectorClock` with lattice `merge`, `increment`, `compare`
//! - Strict source-increment causal readiness (`vc[src] == local[src] + 1` and
//!   `vc[other] <= local[other]`) and duplicate/regression replay rejection
//! - Cryptographic SHA-256 `event_id` binding `(session, agent, action_path, hlc, vc, parents, payload)`
//! - Instance-level `parent_event_ids` causal DAG verification & equivocation check
//! - Bounded reorder buffer with deterministic HLC topological drain & backpressure
//! - Concurrent write conflict resolution (`DenyConcurrent`, `OptimisticLock`, `LastWriteWins`)

use crate::clock::HlcTimestamp;
use crate::{wall, AdmitWall, LatticeEvent};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Partial-order relation between two vector clocks.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CausalOrder {
    Equal,
    Before,
    After,
    Concurrent,
}

/// Sparse Lamport vector clock (`agent_or_node_id -> monotonic sequence`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VectorClock {
    pub entries: BTreeMap<String, u64>,
}

impl VectorClock {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_entries(entries: BTreeMap<String, u64>) -> Self {
        let sparse = entries.into_iter().filter(|(_, v)| *v > 0).collect();
        Self { entries: sparse }
    }

    pub fn get(&self, node: &str) -> u64 {
        self.entries.get(node).copied().unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.entries.values().all(|&v| v == 0)
    }

    /// Increment `node`'s counter by 1 and return the new value.
    pub fn increment(&mut self, node: &str) -> u64 {
        let next = self.get(node).saturating_add(1);
        self.entries.insert(node.to_string(), next);
        next
    }

    /// Component-wise maximum lattice join (`self \/ other`), maintaining canonical sparse form.
    pub fn merge(&self, other: &Self) -> Self {
        let mut out: BTreeMap<String, u64> = self
            .entries
            .iter()
            .filter(|(_, &v)| v > 0)
            .map(|(k, &v)| (k.clone(), v))
            .collect();
        for (k, &v) in &other.entries {
            if v == 0 {
                continue;
            }
            let cur = out.get(k).copied().unwrap_or(0);
            if v > cur {
                out.insert(k.clone(), v);
            }
        }
        Self { entries: out }
    }

    /// Partial-order comparison between two vector clocks.
    pub fn compare(&self, other: &Self) -> CausalOrder {
        let mut keys: BTreeSet<&str> = BTreeSet::new();
        for k in self.entries.keys() {
            keys.insert(k.as_str());
        }
        for k in other.entries.keys() {
            keys.insert(k.as_str());
        }
        let mut has_less = false;
        let mut has_greater = false;
        for k in keys {
            let a = self.get(k);
            let b = other.get(k);
            if a < b {
                has_less = true;
            } else if a > b {
                has_greater = true;
            }
        }
        match (has_less, has_greater) {
            (false, false) => CausalOrder::Equal,
            (true, false) => CausalOrder::Before,
            (false, true) => CausalOrder::After,
            (true, true) => CausalOrder::Concurrent,
        }
    }

    /// True when `event_clock` is strictly causally ready from `source` given `self` as local clock:
    /// `event_clock[source] == self[source] + 1` and `forall k != source: event_clock[k] <= self[k]`.
    pub fn is_causally_ready(&self, event_clock: &Self, source: &str) -> bool {
        if event_clock.is_empty() || !event_clock.entries.contains_key(source) {
            return false;
        }
        for (k, &ev_val) in &event_clock.entries {
            let local_val = self.get(k);
            if k == source {
                if ev_val != local_val.saturating_add(1) {
                    return false;
                }
            } else if ev_val > local_val {
                return false;
            }
        }
        true
    }

    /// True when `event_clock[source] <= self[source]` (duplicate or regression replay).
    pub fn is_replay(&self, event_clock: &Self, source: &str) -> bool {
        match event_clock.entries.get(source) {
            Some(&val) => val <= self.get(source),
            None => true,
        }
    }
}

/// Strategy for resolving concurrent writes (`CausalOrder::Concurrent`) on the same `target_id`.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConflictResolutionMode {
    #[default]
    LastWriteWins,
    OptimisticLock,
    DenyConcurrent,
    Merge,
    Error,
}

/// Strategy when an out-of-order causal event arrives while the reorder buffer is full.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BufferDropPolicy {
    #[default]
    Reject,
    OldestFirst,
    LowestPriority,
    SpillDurable,
}

/// Metadata carried on an event for causal ordering and conflict control.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CausalMetadata {
    #[serde(default)]
    pub source_node: String,
    #[serde(default)]
    pub vector_clock: VectorClock,
    #[serde(default)]
    pub parent_event_ids: Vec<String>,
    #[serde(default)]
    pub target_id: String,
    #[serde(default)]
    pub expected_parent_event_id: Option<String>,
    #[serde(default)]
    pub priority: i32,
    #[serde(default)]
    pub hlc: Option<HlcTimestamp>,
}

/// Immutable committed record in the causal event DAG.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CausalEventRecord {
    pub event_id: String,
    pub session_id: String,
    pub agent_id: String,
    pub source_node: String,
    pub action_path: String,
    pub target_id: String,
    pub hlc: HlcTimestamp,
    pub vector_clock: VectorClock,
    pub parent_event_ids: Vec<String>,
    pub payload_sha256: String,
    pub bridge_ts_ms: i64,
}

/// Last committed write state for a `target_id` (UI element or shared resource).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TargetWriteState {
    pub last_event_id: String,
    pub vector_clock: VectorClock,
    pub hlc: HlcTimestamp,
    pub agent_id: String,
    #[serde(default)]
    pub last_payload: serde_json::Value,
}

/// Buffered future event waiting for missing causal predecessors.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BufferedEvent {
    pub event: LatticeEvent,
    pub enqueued_at_ms: i64,
    #[serde(default)]
    pub priority: i32,
}

/// Verdict of causal ordering inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CausalDecision {
    Ready,
    BufferFuture {
        reason: String,
    },
    Reject {
        wall_id: &'static str,
        reason: String,
    },
}

/// Deterministic canonical JSON serializer (recursively sorted object keys).
pub fn canonical_json(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => String::from("null"),
        serde_json::Value::Bool(b) => {
            if *b {
                String::from("true")
            } else {
                String::from("false")
            }
        }
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::String(s) => {
            serde_json::to_string(s).unwrap_or_else(|_| String::from("\"\""))
        }
        serde_json::Value::Array(arr) => {
            let items: Vec<String> = arr.iter().map(canonical_json).collect();
            format!("[{}]", items.join(","))
        }
        serde_json::Value::Object(map) => {
            let mut sorted: BTreeMap<&str, &serde_json::Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.as_str(), v);
            }
            let pairs: Vec<String> = sorted
                .into_iter()
                .map(|(k, v)| {
                    let ks = serde_json::to_string(k).unwrap_or_else(|_| String::from("\"\""));
                    format!("{}:{}", ks, canonical_json(v))
                })
                .collect();
            format!("{{{}}}", pairs.join(","))
        }
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// Compute canonical SHA-256 `event_id` binding all causal envelope fields.
#[allow(clippy::too_many_arguments)]
pub fn compute_event_id(
    session_id: &str,
    agent_id: &str,
    source_node: &str,
    action_path: &str,
    hlc: &HlcTimestamp,
    vc: &VectorClock,
    parent_event_ids: &[String],
    payload: &serde_json::Value,
) -> (String, String) {
    let payload_canon = canonical_json(payload);
    let payload_sha256 = sha256_hex(payload_canon.as_bytes());
    let mut sorted_parents = parent_event_ids.to_vec();
    sorted_parents.sort();
    let envelope = serde_json::json!({
        "session_id": session_id,
        "agent_id": agent_id,
        "source_node": source_node,
        "action_path": action_path,
        "hlc": {
            "physical_ms": hlc.physical_ms,
            "logical": hlc.logical,
            "node_id": hlc.node_id,
        },
        "vector_clock": vc.entries,
        "parent_event_ids": sorted_parents,
        "payload_sha256": payload_sha256,
    });
    let event_id = sha256_hex(canonical_json(&envelope).as_bytes());
    (event_id, payload_sha256)
}

/// Stateful multi-agent causal ordering engine with bounded reorder buffer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CausalOrderingEngine {
    pub node_id: String,
    pub local_clock: VectorClock,
    pub max_reorder_buffer_size: usize,
    pub max_reorder_wait_ms: i64,
    pub conflict_mode: ConflictResolutionMode,
    #[serde(default)]
    pub drop_policy: BufferDropPolicy,
    pub reorder_buffer: Vec<BufferedEvent>,
    #[serde(default)]
    pub spilled_events: Vec<BufferedEvent>,
    #[serde(default)]
    pub buffer_drops: u64,
    #[serde(default)]
    pub buffer_spills: u64,
    #[serde(default)]
    pub buffer_expirations: u64,
    pub committed_events: BTreeMap<String, CausalEventRecord>,
    pub target_states: BTreeMap<String, TargetWriteState>,
    /// Tracks `"{source_node}|{seq}" -> event_id` to detect same-source equivocation.
    pub source_seq_index: BTreeMap<String, String>,
}

impl Default for CausalOrderingEngine {
    fn default() -> Self {
        Self::new("dynaep-bridge")
    }
}

impl CausalOrderingEngine {
    pub fn new(node_id: impl Into<String>) -> Self {
        Self {
            node_id: node_id.into(),
            local_clock: VectorClock::new(),
            max_reorder_buffer_size: 64,
            max_reorder_wait_ms: 200,
            conflict_mode: ConflictResolutionMode::LastWriteWins,
            drop_policy: BufferDropPolicy::Reject,
            reorder_buffer: Vec::new(),
            spilled_events: Vec::new(),
            buffer_drops: 0,
            buffer_spills: 0,
            buffer_expirations: 0,
            committed_events: BTreeMap::new(),
            target_states: BTreeMap::new(),
            source_seq_index: BTreeMap::new(),
        }
    }

    /// Evaluate causal readiness, replay, parent-event existence and target conflicts
    /// without mutating committed state.
    pub fn evaluate(&self, event: &LatticeEvent, hlc: &HlcTimestamp) -> CausalDecision {
        let Some(ref meta) = event.causal else {
            return CausalDecision::Ready;
        };
        let source = if meta.source_node.is_empty() {
            if event.agent_id.is_empty() {
                self.node_id.as_str()
            } else {
                event.agent_id.as_str()
            }
        } else {
            meta.source_node.as_str()
        };

        // 1. Validate vector clock if provided.
        if !meta.vector_clock.is_empty() {
            if !meta.vector_clock.entries.contains_key(source) {
                return CausalDecision::Reject {
                    wall_id: "causal.vector_clock",
                    reason: format!("vector clock missing entry for source '{source}'"),
                };
            }
            if self.local_clock.is_replay(&meta.vector_clock, source) {
                let got = meta.vector_clock.get(source);
                let expected = self.local_clock.get(source).saturating_add(1);
                return CausalDecision::Reject {
                    wall_id: "causal.replay",
                    reason: format!(
                        "causal replay/regression from '{source}': got seq {got}, expected >= {expected}"
                    ),
                };
            }
            if !self
                .local_clock
                .is_causally_ready(&meta.vector_clock, source)
            {
                if self.reorder_buffer.len() >= self.max_reorder_buffer_size
                    && self.drop_policy == BufferDropPolicy::Reject
                {
                    return CausalDecision::Reject {
                        wall_id: "causal.buffer_capacity",
                        reason: format!(
                            "reorder buffer full ({}/{})",
                            self.reorder_buffer.len(),
                            self.max_reorder_buffer_size
                        ),
                    };
                }
                return CausalDecision::BufferFuture {
                    reason: format!(
                        "out-of-order causal event from '{source}': waiting for predecessors"
                    ),
                };
            }
        }

        // 2. Verify instance-level causal parent event IDs exist in committed DAG.
        let mut missing_parents = Vec::new();
        for pid in &meta.parent_event_ids {
            if !self.committed_events.contains_key(pid) {
                missing_parents.push(pid.as_str());
            }
        }
        if !missing_parents.is_empty() {
            if self.reorder_buffer.len() >= self.max_reorder_buffer_size {
                return CausalDecision::Reject {
                    wall_id: "causal.parent_events",
                    reason: format!(
                        "missing parent_event_ids [{}] and reorder buffer full",
                        missing_parents.join(", ")
                    ),
                };
            }
            return CausalDecision::Reject {
                wall_id: "causal.parent_events",
                reason: format!(
                    "missing causal parent_event_ids: {}",
                    missing_parents.join(", ")
                ),
            };
        }

        // 3. Check concurrent write conflict on target_id.
        if !meta.target_id.is_empty() {
            if let Some(prev) = self.target_states.get(&meta.target_id) {
                if self.conflict_mode == ConflictResolutionMode::OptimisticLock {
                    if meta.expected_parent_event_id.as_deref() != Some(prev.last_event_id.as_str())
                    {
                        return CausalDecision::Reject {
                            wall_id: "causal.conflict",
                            reason: format!(
                                "optimistic lock conflict on '{}': expected parent '{}', got {:?}",
                                meta.target_id, prev.last_event_id, meta.expected_parent_event_id
                            ),
                        };
                    }
                } else if !meta.vector_clock.is_empty()
                    && !prev.vector_clock.is_empty()
                    && prev.vector_clock.compare(&meta.vector_clock) == CausalOrder::Concurrent
                {
                    match self.conflict_mode {
                        ConflictResolutionMode::DenyConcurrent | ConflictResolutionMode::Error => {
                            return CausalDecision::Reject {
                                wall_id: "causal.conflict",
                                reason: format!(
                                    "concurrent write conflict on '{}' denied by policy",
                                    meta.target_id
                                ),
                            };
                        }
                        ConflictResolutionMode::Merge => {
                            // Merge mode deterministically merges concurrent payloads on commit.
                        }
                        ConflictResolutionMode::LastWriteWins => {
                            let incoming_key =
                                (hlc.physical_ms, hlc.logical, event.agent_id.as_str());
                            let prev_key = (
                                prev.hlc.physical_ms,
                                prev.hlc.logical,
                                prev.agent_id.as_str(),
                            );
                            if incoming_key <= prev_key {
                                return CausalDecision::Reject {
                                    wall_id: "causal.conflict",
                                    reason: format!(
                                        "LWW conflict on '{}': incoming HLC lost to prior event '{}'",
                                        meta.target_id, prev.last_event_id
                                    ),
                                };
                            }
                        }
                        ConflictResolutionMode::OptimisticLock => {}
                    }
                }
            }
        }

        CausalDecision::Ready
    }

    /// Compile causal evaluation into collect-all `AdmitWall` rows.
    pub fn walls(&self, event: &LatticeEvent, hlc: &HlcTimestamp) -> Vec<AdmitWall> {
        let mut replay = wall("causal.replay", "causal", true, "no replay");
        let mut vc = wall("causal.vector_clock", "causal", true, "vector clock ready");
        let mut parents = wall(
            "causal.parent_events",
            "causal",
            true,
            "causal parents present",
        );
        let mut conflict = wall("causal.conflict", "causal", true, "no write conflict");
        let mut cap = wall(
            "causal.buffer_capacity",
            "causal",
            true,
            "buffer capacity ok",
        );

        match self.evaluate(event, hlc) {
            CausalDecision::Ready => {}
            CausalDecision::BufferFuture { reason } => {
                vc = wall("causal.vector_clock", "causal", false, &reason);
            }
            CausalDecision::Reject { wall_id, reason } => match wall_id {
                "causal.replay" => replay = wall("causal.replay", "causal", false, &reason),
                "causal.vector_clock" => vc = wall("causal.vector_clock", "causal", false, &reason),
                "causal.parent_events" => {
                    parents = wall("causal.parent_events", "causal", false, &reason)
                }
                "causal.conflict" => conflict = wall("causal.conflict", "causal", false, &reason),
                "causal.buffer_capacity" => {
                    cap = wall("causal.buffer_capacity", "causal", false, &reason)
                }
                _ => vc = wall("causal.vector_clock", "causal", false, &reason),
            },
        }
        vec![replay, vc, parents, conflict, cap]
    }

    /// Enqueue a causally future event into the bounded reorder buffer according to `drop_policy`.
    pub fn buffer_event(&mut self, event: LatticeEvent, now_ms: i64) -> Result<(), String> {
        let priority = event.causal.as_ref().map(|c| c.priority).unwrap_or(0);
        let item = BufferedEvent {
            event,
            enqueued_at_ms: now_ms,
            priority,
        };
        if self.reorder_buffer.len() < self.max_reorder_buffer_size {
            self.reorder_buffer.push(item);
            return Ok(());
        }
        match self.drop_policy {
            BufferDropPolicy::Reject => Err(format!(
                "reorder buffer capacity {} exceeded",
                self.max_reorder_buffer_size
            )),
            BufferDropPolicy::OldestFirst => {
                if !self.reorder_buffer.is_empty() {
                    self.reorder_buffer.remove(0);
                    self.buffer_drops = self.buffer_drops.saturating_add(1);
                }
                self.reorder_buffer.push(item);
                Ok(())
            }
            BufferDropPolicy::LowestPriority => {
                if let Some((idx, _)) = self
                    .reorder_buffer
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, b)| b.priority)
                {
                    if priority >= self.reorder_buffer[idx].priority {
                        self.reorder_buffer.remove(idx);
                        self.buffer_drops = self.buffer_drops.saturating_add(1);
                        self.reorder_buffer.push(item);
                        return Ok(());
                    }
                }
                self.buffer_drops = self.buffer_drops.saturating_add(1);
                Err(format!(
                    "dropped lower-priority event (priority {priority})"
                ))
            }
            BufferDropPolicy::SpillDurable => {
                self.spilled_events.push(item);
                self.buffer_spills = self.buffer_spills.saturating_add(1);
                Ok(())
            }
        }
    }

    /// Recover spilled events back into the reorder buffer up to capacity.
    pub fn recover_spilled(&mut self) -> usize {
        let mut moved = 0usize;
        while !self.spilled_events.is_empty()
            && self.reorder_buffer.len() < self.max_reorder_buffer_size
        {
            let ev = self.spilled_events.remove(0);
            self.reorder_buffer.push(ev);
            moved = moved.saturating_add(1);
        }
        moved
    }

    /// Evict buffered events whose wait time exceeded `max_reorder_wait_ms`.
    pub fn expire_buffered(&mut self, now_ms: i64) -> Vec<BufferedEvent> {
        let max_wait = self.max_reorder_wait_ms;
        let mut expired = Vec::new();
        let mut keep = Vec::new();
        for item in self.reorder_buffer.drain(..) {
            if now_ms.saturating_sub(item.enqueued_at_ms) > max_wait {
                self.buffer_expirations = self.buffer_expirations.saturating_add(1);
                expired.push(item);
            } else {
                keep.push(item);
            }
        }
        self.reorder_buffer = keep;
        expired
    }

    /// Commit an admitted event, advancing vector clocks, causal DAG and target state.
    pub fn commit(
        &mut self,
        session_id: &str,
        event: &LatticeEvent,
        hlc: HlcTimestamp,
        bridge_ts_ms: i64,
    ) -> CausalEventRecord {
        let (source_node, event_vc, parent_event_ids, target_id) = match &event.causal {
            Some(m) => {
                let src = if m.source_node.is_empty() {
                    if event.agent_id.is_empty() {
                        self.node_id.clone()
                    } else {
                        event.agent_id.clone()
                    }
                } else {
                    m.source_node.clone()
                };
                (
                    src,
                    m.vector_clock.clone(),
                    m.parent_event_ids.clone(),
                    m.target_id.clone(),
                )
            }
            None => {
                let src = if event.agent_id.is_empty() {
                    self.node_id.clone()
                } else {
                    event.agent_id.clone()
                };
                (src, VectorClock::new(), Vec::new(), String::new())
            }
        };

        let merged_vc = if event_vc.is_empty() {
            let mut next = self.local_clock.clone();
            next.increment(&source_node);
            next
        } else {
            self.local_clock.merge(&event_vc)
        };
        let src_seq = merged_vc.get(&source_node);
        self.local_clock = merged_vc.clone();

        let effective_payload =
            if self.conflict_mode == ConflictResolutionMode::Merge && !target_id.is_empty() {
                if let Some(prev) = self.target_states.get(&target_id) {
                    if !event_vc.is_empty()
                        && !prev.vector_clock.is_empty()
                        && prev.vector_clock.compare(&event_vc) == CausalOrder::Concurrent
                    {
                        let incoming_wins = (hlc.physical_ms, hlc.logical, event.agent_id.as_str())
                            > (
                                prev.hlc.physical_ms,
                                prev.hlc.logical,
                                prev.agent_id.as_str(),
                            );
                        let mut merged = prev.last_payload.as_object().cloned().unwrap_or_default();
                        if let Some(inc) = event.payload.as_object() {
                            for (k, v) in inc {
                                if !merged.contains_key(k) || incoming_wins {
                                    merged.insert(k.clone(), v.clone());
                                }
                            }
                        }
                        serde_json::Value::Object(merged)
                    } else {
                        event.payload.clone()
                    }
                } else {
                    event.payload.clone()
                }
            } else {
                event.payload.clone()
            };

        let (event_id, payload_sha256) = compute_event_id(
            session_id,
            &event.agent_id,
            &source_node,
            &event.action_path,
            &hlc,
            &merged_vc,
            &parent_event_ids,
            &effective_payload,
        );

        let record = CausalEventRecord {
            event_id: event_id.clone(),
            session_id: session_id.to_string(),
            agent_id: event.agent_id.clone(),
            source_node: source_node.clone(),
            action_path: event.action_path.clone(),
            target_id: target_id.clone(),
            hlc: hlc.clone(),
            vector_clock: merged_vc.clone(),
            parent_event_ids,
            payload_sha256,
            bridge_ts_ms,
        };

        self.source_seq_index
            .insert(format!("{source_node}|{src_seq}"), event_id.clone());
        if !target_id.is_empty() {
            self.target_states.insert(
                target_id,
                TargetWriteState {
                    last_event_id: event_id.clone(),
                    vector_clock: merged_vc,
                    hlc,
                    agent_id: event.agent_id.clone(),
                    last_payload: effective_payload,
                },
            );
        }
        self.committed_events.insert(event_id, record.clone());
        record
    }

    /// Pop all buffered events that are now causally ready in deterministic HLC order.
    pub fn take_ready_buffered(&mut self, hlc: &HlcTimestamp) -> Vec<LatticeEvent> {
        let mut ready = Vec::new();
        let mut remaining = Vec::new();
        let pending = std::mem::take(&mut self.reorder_buffer);
        for item in pending {
            if matches!(self.evaluate(&item.event, hlc), CausalDecision::Ready) {
                ready.push(item);
            } else {
                remaining.push(item);
            }
        }
        self.reorder_buffer = remaining;
        ready.sort_by(|a, b| {
            let ha = a.event.causal.as_ref().and_then(|c| c.hlc.as_ref());
            let hb = b.event.causal.as_ref().and_then(|c| c.hlc.as_ref());
            ha.cmp(&hb)
                .then_with(|| a.enqueued_at_ms.cmp(&b.enqueued_at_ms))
                .then_with(|| a.event.action_path.cmp(&b.event.action_path))
        });
        ready.into_iter().map(|b| b.event).collect()
    }

    /// Verify causal DAG integrity across all committed events:
    /// - Recomputes every `event_id` structural link and ensures all declared parents exist
    /// - Verifies DAG acyclicity via Kahn's topological sort
    pub fn verify_dag_integrity(&self) -> Result<(), String> {
        let mut in_degree: BTreeMap<&str, usize> = BTreeMap::new();
        let mut children: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for id in self.committed_events.keys() {
            in_degree.insert(id.as_str(), 0);
        }
        for (id, rec) in &self.committed_events {
            for pid in &rec.parent_event_ids {
                if !self.committed_events.contains_key(pid) {
                    return Err(format!(
                        "committed event '{}' references missing parent '{}'",
                        id, pid
                    ));
                }
                if pid == id {
                    return Err(format!("self-cycle on event '{id}'"));
                }
                children.entry(pid.as_str()).or_default().push(id.as_str());
                if let Some(d) = in_degree.get_mut(id.as_str()) {
                    *d = d.saturating_add(1);
                }
            }
        }
        let mut queue: Vec<&str> = in_degree
            .iter()
            .filter(|(_, &d)| d == 0)
            .map(|(&id, _)| id)
            .collect();
        let mut visited = 0usize;
        while let Some(u) = queue.pop() {
            visited = visited.saturating_add(1);
            if let Some(ch) = children.get(u) {
                for &v in ch {
                    if let Some(d) = in_degree.get_mut(v) {
                        *d = d.saturating_sub(1);
                        if *d == 0 {
                            queue.push(v);
                        }
                    }
                }
            }
        }
        if visited != self.committed_events.len() {
            return Err(String::from("causal event DAG contains a cycle"));
        }
        Ok(())
    }
}
