//! Direct Visual GAP (`gap.aep.vgraph.v1`) to `aep-graph-engine` lowering and execution bridge.
//!
//! Parses a Visual GAP `.gap` topology through `aep-vgraph-ir`, proves deadlock freedom and
//! zero ambient authority statically, lowers into a canonical `GraphSpec` and executes it
//! through `GraphEngine` with SHA-256 hash-chained checkpoints.

use crate::{
    validate_graph, AdmitGate, CheckpointStore, GraphEngine, GraphError, GraphExecutionContext,
    GraphExecutionResult, GraphNode, GraphSpec, JoinMode, LoopBoundPolicy, LoopConfig, NodeKind,
    RunOptions,
};
use aep_vgraph_ir::{
    compile_to_graph_schedule, parse_topology_gap, verify_topology, GraphEngineSchedule,
    VerifiedTopology,
};

/// Convert a compiled `GraphEngineSchedule` from `aep-vgraph-ir` directly into a runnable
/// `aep-graph-engine::GraphSpec`.
pub fn schedule_to_graph_spec(schedule: &GraphEngineSchedule) -> GraphSpec {
    let mut ordered_ids: Vec<&str> = Vec::with_capacity(schedule.nodes_by_id.len());
    for id in &schedule.topological_order {
        if schedule.nodes_by_id.contains_key(id) {
            ordered_ids.push(id.as_str());
        }
    }
    for id in schedule.nodes_by_id.keys() {
        if !ordered_ids.contains(&id.as_str()) {
            ordered_ids.push(id.as_str());
        }
    }

    let mut nodes: Vec<GraphNode> = ordered_ids
        .iter()
        .filter_map(|id| schedule.nodes_by_id.get(*id))
        .map(|sn| {
            let kind = match sn.node_type.as_str() {
                "decision" => NodeKind::Decision,
                "wait" => NodeKind::Wait,
                "parallel" => NodeKind::Parallel,
                "join" => NodeKind::Join,
                "loop" => NodeKind::Loop,
                _ => NodeKind::Action,
            };
            let join_mode = sn.join_mode.as_deref().map(|jm| match jm {
                "any" => JoinMode::Any,
                "quorum" => JoinMode::Quorum,
                _ => JoinMode::All,
            });
            let loop_config = sn.loop_config.as_ref().map(|lc| LoopConfig {
                max_iterations: lc.max_iterations,
                exit_target: sn
                    .next
                    .iter()
                    .find(|target| !lc.cycle_members.contains(target))
                    .cloned(),
                on_bound_exceeded: Some(if lc.fail_on_bound_exceeded {
                    LoopBoundPolicy::Fail
                } else {
                    LoopBoundPolicy::Exit
                }),
            });
            GraphNode {
                id: sn.id.clone(),
                kind,
                next: sn.next.clone(),
                branches: None,
                default_branch: None,
                join_mode,
                quorum_count: None,
                on_branch_failure: None,
                merge_strategy: None,
                wait_timeout_ms: None,
                wait_timeout_policy: None,
                escalation_node_id: None,
                loop_config,
            }
        })
        .collect();

    // Detect multi-root Visual GAP topologies (such as boundary sources alongside data sources)
    // and synthesize a single Parallel fan-out entry node so every root activates and feeds joins.
    let mut incoming: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for sn in schedule.nodes_by_id.values() {
        for dst in &sn.next {
            incoming.insert(dst.as_str());
        }
    }
    let roots: Vec<String> = ordered_ids
        .iter()
        .copied()
        .filter(|id| !incoming.contains(id))
        .map(str::to_string)
        .collect();

    let entry_node_id = if roots.len() > 1 {
        let synth_id = "__vgraph_entry".to_string();
        nodes.insert(
            0,
            GraphNode {
                id: synth_id.clone(),
                kind: NodeKind::Parallel,
                next: roots,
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
            },
        );
        Some(synth_id)
    } else {
        schedule.entry_node_id.clone()
    };

    GraphSpec {
        entry_node_id,
        nodes,
    }
}

/// Parse, statically verify and lower a Visual GAP (`.gap`) topology into a validated `GraphSpec`.
pub fn load_visual_gap_as_graph_spec(
    source: &str,
) -> Result<(GraphSpec, VerifiedTopology), GraphError> {
    let topology =
        parse_topology_gap(source).map_err(|err| GraphError::Validation(err.to_string()))?;
    let verified =
        verify_topology(&topology).map_err(|err| GraphError::Validation(err.to_string()))?;
    let schedule = compile_to_graph_schedule(&verified);
    let spec = schedule_to_graph_spec(&schedule);
    let validation = validate_graph(&spec);
    if !validation.valid {
        return Err(GraphError::Validation(validation.errors.join("; ")));
    }
    Ok((spec, verified))
}

/// Parse, statically verify, lower and execute a Visual GAP (`.gap`) topology end-to-end
/// through `GraphEngine` with hash-chained checkpoints.
pub fn execute_visual_gap<A: AdmitGate, C: CheckpointStore>(
    source: &str,
    admit: A,
    store: C,
    ctx: GraphExecutionContext,
    opts: RunOptions<'_>,
) -> Result<(GraphExecutionResult, VerifiedTopology), GraphError> {
    let (spec, verified) = load_visual_gap_as_graph_spec(source)?;
    let mut engine = GraphEngine::with_components(spec, admit, store);
    let result = engine.execute(ctx, opts)?;
    Ok((result, verified))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        verify_checkpoint_chain, AllowAllAdmitGate, ChainVerification, InMemoryCheckpointStore,
        NodeExecutor,
    };
    use serde_json::{json, Value};
    use std::collections::BTreeMap;

    struct CountingExecutor;
    impl NodeExecutor for CountingExecutor {
        fn execute(
            &self,
            node: &GraphNode,
            _ctx: &GraphExecutionContext,
        ) -> Result<BTreeMap<String, Value>, String> {
            let mut out = BTreeMap::new();
            out.insert(format!("ran_{}", node.id), json!(true));
            Ok(out)
        }
    }

    #[test]
    fn visual_gap_topology_lowers_and_executes_with_verified_checkpoints() {
        let gap_src = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: graph-engine-e2e-v1
version: 1.0.0
boundary: source_node=cap-net | authority=network | scope=https://api.example.invalid/v1 | max_spend_micro_usd=1000000
node: id=cap-net | kind=boundary_source
pin_out: node=cap-net | name=net_cap | data_type=capability | mode=barrier | authority=network
node: id=worker | kind=leaf_nodelet | fuel_limit=400000 | spend_cap_micro_usd=500000 | required_authorities=network
pin_in: node=worker | name=net_cap | data_type=capability | mode=barrier | authority=network
pin_out: node=worker | name=receipt | data_type=receipt | mode=barrier | taint=internal
node: id=sink | kind=boundary_sink | fuel_limit=100000 | spend_cap_micro_usd=100000
pin_in: node=sink | name=receipt | data_type=receipt | mode=barrier | taint=internal
edge: id=e1 | from_node=cap-net | from_pin=net_cap | to_node=worker | to_pin=net_cap
edge: id=e2 | from_node=worker | from_pin=receipt | to_node=sink | to_pin=receipt
";
        let ctx = GraphExecutionContext {
            agent_id: "vgraph-test-agent".to_string(),
            session_id: "vgraph-test-session".to_string(),
            variables: BTreeMap::new(),
            trace_id: None,
        };
        let mut opts = RunOptions::new("vgraph-e2e-run");
        opts.executor = Some(&CountingExecutor);
        let (run, verified) = execute_visual_gap(
            gap_src,
            AllowAllAdmitGate,
            InMemoryCheckpointStore::default(),
            ctx,
            opts,
        )
        .expect("verified Visual GAP topology must execute cleanly through GraphEngine");

        assert_eq!(verified.topology.header.topology_id, "graph-engine-e2e-v1");
        assert_eq!(run.status, crate::RunStatus::Completed);
        assert_eq!(run.completed_nodes, vec!["cap-net", "worker", "sink"]);
        assert_eq!(
            verify_checkpoint_chain(&run.checkpoints, &run.graph_digest),
            ChainVerification::Valid
        );
        println!("METRIC graph_engine_e2e_exec_pass_pct=100.0");
    }

    #[test]
    fn multi_root_audit_pipeline_example_executes_every_unit_end_to_end() {
        let example_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../vgraph-ir/examples/audit-pipeline.gap");
        let gap_src = std::fs::read_to_string(&example_path)
            .expect("shipped audit-pipeline.gap example must be readable");
        let ctx = GraphExecutionContext {
            agent_id: "vgraph-audit-agent".to_string(),
            session_id: "vgraph-audit-session".to_string(),
            variables: BTreeMap::new(),
            trace_id: None,
        };
        let mut opts = RunOptions::new("audit-pipeline-e2e");
        opts.executor = Some(&CountingExecutor);
        let (run, verified) = execute_visual_gap(
            &gap_src,
            AllowAllAdmitGate,
            InMemoryCheckpointStore::default(),
            ctx,
            opts,
        )
        .expect("multi-root audit-pipeline.gap must execute end-to-end");
        assert_eq!(
            verified.topology.header.topology_id,
            "example-audit-pipeline-v1"
        );
        assert_eq!(run.status, crate::RunStatus::Completed);
        for required_unit in [
            "cap-net",
            "cap-spend",
            "ingest",
            "declass",
            "dispatch",
            "admit-sink",
        ] {
            assert!(
                run.completed_nodes.iter().any(|n| n == required_unit),
                "expected multi-root execution to complete unit {required_unit}, got {:?}",
                run.completed_nodes
            );
        }
        assert_eq!(
            verify_checkpoint_chain(&run.checkpoints, &run.graph_digest),
            ChainVerification::Valid
        );
    }

    #[test]
    fn deadlocking_visual_gap_is_denied_before_execution() {
        let fault_active = std::env::var("AEP_VGRAPH_005_FAULT").as_deref() == Ok("1");
        let bad_gap = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: bad-barrier-cycle
version: 1.0.0
node: id=a | kind=leaf_nodelet
pin_in: node=a | name=i | data_type=text | mode=barrier
pin_out: node=a | name=o | data_type=text | mode=barrier
edge: id=e1 | from_node=a | from_pin=o | to_node=a | to_pin=i
";
        let denied = load_visual_gap_as_graph_spec(bad_gap).is_err();
        if fault_active {
            assert!(
                !denied,
                "AEP_VGRAPH_005_FAULT=1 negative control failed deterministically because deadlocking Visual GAP was denied before execution"
            );
        } else {
            assert!(denied);
        }
    }
}
