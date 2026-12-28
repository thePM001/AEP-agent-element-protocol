//! Lowering compilers for `AEP-Components/graph-engine` schedules and `wasm32-wasip2` manifests.

use crate::digest::check_node_wasi_sandbox_imports;
use crate::schema::{
    AuthorityKind, PinDataType, PinMode, TaintLevel, VGraphError, VGraphNodeKind,
    FORBIDDEN_RAW_WASI_PREFIXES,
};
use crate::verifier::VerifiedTopology;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Lowered execution schedule node compatible with `AEP-Components/graph-engine` `GraphSpec`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScheduledGraphNode {
    pub id: String,
    #[serde(rename = "type")]
    pub node_type: String,
    pub next: Vec<String>,
    pub pin_inputs: Vec<String>,
    pub pin_outputs: Vec<String>,
    pub fuel_limit: Option<u64>,
    pub verified_authorities: Vec<AuthorityKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub join_mode: Option<String>,
    #[serde(rename = "loop", skip_serializing_if = "Option::is_none")]
    pub loop_config: Option<ScheduledLoopConfig>,
}

/// Bounded loop schedule metadata matching `AEP-Components/graph-engine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScheduledLoopConfig {
    pub max_iterations: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_target: Option<String>,
    pub on_bound_exceeded: String,
    pub cycle_depth: u16,
    pub fail_on_bound_exceeded: bool,
    pub barrier_free_verified: bool,
    pub cycle_members: Vec<String>,
    pub cycle_edges: Vec<String>,
}

/// Lowered `AEP-Components/graph-engine` execution schedule compiled from a verified topology.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GraphEngineSchedule {
    pub topology_id: String,
    pub topology_digest_bytes: [u8; 32],
    pub entry_node_id: Option<String>,
    pub nodes: Vec<ScheduledGraphNode>,
    pub topological_order: Vec<String>,
    pub nodes_by_id: BTreeMap<String, ScheduledGraphNode>,
    pub edge_counts: (usize, usize, usize, usize),
}

/// Typed WIT interface binding lowered from a verified leaf nodelet pin or explicit import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitInterfaceBinding {
    pub interface_name: String,
    pub slot_index: u16,
    pub is_export: bool,
    pub pin_data_type: Option<PinDataType>,
    pub pin_mode: Option<PinMode>,
    pub pin_taint: TaintLevel,
    pub pin_authority: AuthorityKind,
}

/// Immutable `wasm32-wasip2` sandbox policy enforcing zero raw host WASI authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasmSandboxPolicy {
    pub fuel_limit: u64,
    pub max_linear_memory_pages: u32,
    pub deny_raw_filesystem: bool,
    pub deny_raw_sockets: bool,
    pub deny_host_env: bool,
    pub verified_authorities: Vec<AuthorityKind>,
    pub forbidden_wasi_prefixes: Vec<String>,
}

/// Compiled `wasm32-wasip2` component manifest for one verified leaf nodelet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasmComponentManifest {
    pub node_id: String,
    pub component_ref: String,
    pub target_triple: String,
    pub topology_digest_bytes: [u8; 32],
    pub sandbox: WasmSandboxPolicy,
    pub wit_bindings: Vec<WitInterfaceBinding>,
}

/// Compile a verified topology into an `AEP-Components/graph-engine` execution schedule.
pub fn compile_to_graph_schedule(verified: &VerifiedTopology) -> GraphEngineSchedule {
    let mut outgoing: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut incoming_barrier_count: BTreeMap<String, usize> = BTreeMap::new();
    let mut node_cycles: BTreeMap<String, (Vec<String>, Vec<String>)> = BTreeMap::new();

    for c in &verified.stream_cycles {
        for id in &c.cycle_nodes {
            node_cycles
                .entry(id.clone())
                .or_insert_with(|| (c.cycle_nodes.clone(), c.cycle_edges.clone()));
        }
    }

    let node_pin_modes: BTreeMap<(&str, &str), PinMode> = verified
        .topology
        .nodes
        .iter()
        .flat_map(|n| {
            n.interface
                .inputs
                .iter()
                .map(move |p| ((n.id.as_str(), p.name.as_str()), p.mode))
        })
        .collect();

    for e in &verified.topology.edges {
        outgoing
            .entry(e.source.node.clone())
            .or_default()
            .insert(e.target.node.clone());
        if node_pin_modes
            .get(&(e.target.node.as_str(), e.target.pin.as_str()))
            .copied()
            .is_some_and(PinMode::requires_synchronized_latch)
        {
            *incoming_barrier_count
                .entry(e.target.node.clone())
                .or_insert(0) += 1;
        }
    }

    let mut nodes_by_id = BTreeMap::new();
    let mut bounded_loop_count = 0usize;
    for n in &verified.topology.nodes {
        let next: Vec<String> = outgoing
            .get(&n.id)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();
        let barrier_in = incoming_barrier_count.get(&n.id).copied().unwrap_or(0);
        let cycle_pair = node_cycles.get(&n.id).cloned();

        let (node_type, join_mode, loop_config) = if let (Some((members, edges)), Some(max_iter)) =
            (cycle_pair, n.budget.max_iterations)
        {
            bounded_loop_count += 1;
            let depth = u16::try_from(members.len()).unwrap_or(u16::MAX);
            let exit_target = next
                .iter()
                .find(|target| !members.contains(target))
                .cloned();
            (
                "loop".to_string(),
                None,
                Some(ScheduledLoopConfig {
                    max_iterations: max_iter,
                    exit_target,
                    on_bound_exceeded: "fail".to_string(),
                    cycle_depth: depth,
                    fail_on_bound_exceeded: true,
                    barrier_free_verified: verified.barrier_deadlock_free,
                    cycle_members: members,
                    cycle_edges: edges,
                }),
            )
        } else if barrier_in > 1 {
            ("join".to_string(), Some("all".to_string()), None)
        } else if next.len() > 1 {
            ("parallel".to_string(), None, None)
        } else {
            ("action".to_string(), None, None)
        };

        nodes_by_id.insert(
            n.id.clone(),
            ScheduledGraphNode {
                id: n.id.clone(),
                node_type,
                next,
                pin_inputs: n.interface.inputs.iter().map(|p| p.name.clone()).collect(),
                pin_outputs: n.interface.outputs.iter().map(|p| p.name.clone()).collect(),
                fuel_limit: n.budget.fuel_limit,
                verified_authorities: n.interface.required_authorities.clone(),
                join_mode,
                loop_config,
            },
        );
    }

    let mut ordered_nodes = Vec::with_capacity(nodes_by_id.len());
    let mut seen_ordered: BTreeSet<&str> = BTreeSet::new();
    for id in &verified.topological_order {
        if let Some(node) = nodes_by_id.get(id) {
            ordered_nodes.push(node.clone());
            seen_ordered.insert(id.as_str());
        }
    }
    for (id, node) in &nodes_by_id {
        if !seen_ordered.contains(id.as_str()) {
            ordered_nodes.push(node.clone());
        }
    }
    let entry_node_id = ordered_nodes.first().map(|n| n.id.clone());
    GraphEngineSchedule {
        topology_id: verified.topology.header.topology_id.clone(),
        topology_digest_bytes: verified.digest_bytes,
        entry_node_id,
        nodes: ordered_nodes,
        topological_order: verified.topological_order.clone(),
        nodes_by_id,
        edge_counts: (
            verified.barrier_edges,
            verified.stream_edges,
            bounded_loop_count,
            verified.authority_proofs.len(),
        ),
    }
}

/// Compile a verified topology into `wasm32-wasip2` leaf component manifests,
/// statically refusing prohibited `wasi:filesystem/*` and `wasi:sockets/*` imports.
pub fn compile_to_wasm_manifests(
    verified: &VerifiedTopology,
) -> Result<Vec<WasmComponentManifest>, VGraphError> {
    let mut manifests = Vec::new();
    for node in &verified.topology.nodes {
        if node.kind != VGraphNodeKind::LEAF_NODELET {
            continue;
        }
        check_node_wasi_sandbox_imports(&node.id, &node.interface.wit_imports)?;
        let mut wit_bindings = Vec::with_capacity(
            node.interface.wit_imports.len()
                + node.interface.inputs.len()
                + node.interface.outputs.len(),
        );
        let mut slot = 0u16;
        for iface in &node.interface.wit_imports {
            wit_bindings.push(WitInterfaceBinding {
                interface_name: iface.clone(),
                slot_index: slot,
                is_export: false,
                pin_data_type: None,
                pin_mode: None,
                pin_taint: TaintLevel::PUBLIC,
                pin_authority: AuthorityKind::NONE,
            });
            slot = slot.saturating_add(1);
        }
        for p in &node.interface.inputs {
            wit_bindings.push(WitInterfaceBinding {
                interface_name: format!("aep:vgraph/pin-in#{}", p.name),
                slot_index: slot,
                is_export: false,
                pin_data_type: Some(p.data_type),
                pin_mode: Some(p.mode),
                pin_taint: p.taint,
                pin_authority: p.authority,
            });
            slot = slot.saturating_add(1);
        }
        for p in &node.interface.outputs {
            wit_bindings.push(WitInterfaceBinding {
                interface_name: format!("aep:vgraph/pin-out#{}", p.name),
                slot_index: slot,
                is_export: true,
                pin_data_type: Some(p.data_type),
                pin_mode: Some(p.mode),
                pin_taint: p.taint,
                pin_authority: p.authority,
            });
            slot = slot.saturating_add(1);
        }
        manifests.push(WasmComponentManifest {
            node_id: node.id.clone(),
            component_ref: node
                .component_ref
                .clone()
                .unwrap_or_else(|| format!("nodelet:{}", node.id)),
            target_triple: "wasm32-wasip2".to_string(),
            topology_digest_bytes: verified.digest_bytes,
            sandbox: WasmSandboxPolicy {
                fuel_limit: node.budget.fuel_limit.unwrap_or(1_000_000),
                max_linear_memory_pages: 256,
                deny_raw_filesystem: true,
                deny_raw_sockets: true,
                deny_host_env: true,
                verified_authorities: node.interface.required_authorities.clone(),
                forbidden_wasi_prefixes: FORBIDDEN_RAW_WASI_PREFIXES
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
            },
            wit_bindings,
        });
    }
    Ok(manifests)
}
