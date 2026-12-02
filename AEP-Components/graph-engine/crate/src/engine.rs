use super::*;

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

pub(super) struct ExecutionState {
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

pub(super) fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(1_700_000_000_000)
}
