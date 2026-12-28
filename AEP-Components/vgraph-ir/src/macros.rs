//! Acyclic composite macro-node expansion for Visual GAP (`gap.aep.vgraph.v1`).
//!
//! Flattens every `VGraphNodeKind::MACRO_INSTANCE` node into namespaced leaf/control
//! subgraphs before static Barrier-Pin deadlock and zero-ambient-authority verification.

use crate::schema::{
    PinEndpoint, PinSpec, VGraphEdge, VGraphError, VGraphNode, VGraphNodeKind, VisualTopology,
    MAX_MACRO_EXPANSION_DEPTH,
};
use std::collections::{BTreeMap, BTreeSet};

/// Expand all composite macro instances inside `topology` into a flat verified-ready graph.
///
/// Rejects unknown macro references, recursive macro cycles and expansions exceeding
/// `MAX_MACRO_EXPANSION_DEPTH` (DENY on miss).
pub fn expand_macros(topology: &VisualTopology) -> Result<VisualTopology, VGraphError> {
    let has_macro_nodes = topology
        .nodes
        .iter()
        .any(|n| n.kind == VGraphNodeKind::MACRO_INSTANCE);
    if !has_macro_nodes {
        return Ok(topology.clone());
    }

    let mut flat_nodes = Vec::with_capacity(topology.nodes.len() * 2);
    let mut flat_edges = Vec::with_capacity(topology.edges.len() * 2);
    let mut input_rewires: BTreeMap<(String, String), Vec<PinEndpoint>> = BTreeMap::new();
    let mut output_rewires: BTreeMap<(String, String), PinEndpoint> = BTreeMap::new();

    for node in &topology.nodes {
        if node.kind != VGraphNodeKind::MACRO_INSTANCE {
            flat_nodes.push(node.clone());
            continue;
        }
        let macro_name = node.macro_name.as_deref().ok_or_else(|| {
            VGraphError::MacroExpansion(format!(
                "macro_instance node '{}' is missing macro_name",
                node.id
            ))
        })?;
        let mut active_stack = BTreeSet::new();
        expand_single_instance(
            topology,
            node,
            macro_name,
            &node.id,
            1,
            &mut active_stack,
            &mut flat_nodes,
            &mut flat_edges,
            &mut input_rewires,
            &mut output_rewires,
        )?;
    }

    for edge in &topology.edges {
        let resolved_source = output_rewires
            .get(&(edge.source.node.clone(), edge.source.pin.clone()))
            .cloned()
            .unwrap_or_else(|| edge.source.clone());

        if let Some(targets) =
            input_rewires.get(&(edge.target.node.clone(), edge.target.pin.clone()))
        {
            for (fan_idx, target_ep) in targets.iter().enumerate() {
                let mut cloned = edge.clone();
                if targets.len() > 1 {
                    cloned.id = format!("{}#{}", edge.id, fan_idx);
                }
                cloned.source = resolved_source.clone();
                cloned.target = target_ep.clone();
                flat_edges.push(cloned);
            }
        } else {
            let mut cloned = edge.clone();
            cloned.source = resolved_source;
            flat_edges.push(cloned);
        }
    }

    Ok(VisualTopology {
        header: topology.header.clone(),
        boundaries: topology.boundaries.clone(),
        macros: BTreeMap::new(),
        nodes: flat_nodes,
        edges: flat_edges,
    })
}

#[allow(clippy::too_many_arguments)]
fn expand_single_instance(
    topology: &VisualTopology,
    instance_node: &VGraphNode,
    macro_name: &str,
    prefix: &str,
    depth: usize,
    active_stack: &mut BTreeSet<String>,
    flat_nodes: &mut Vec<VGraphNode>,
    flat_edges: &mut Vec<VGraphEdge>,
    input_rewires: &mut BTreeMap<(String, String), Vec<PinEndpoint>>,
    output_rewires: &mut BTreeMap<(String, String), PinEndpoint>,
) -> Result<(), VGraphError> {
    if depth > MAX_MACRO_EXPANSION_DEPTH {
        return Err(VGraphError::MacroExpansion(format!(
            "macro expansion depth exceeded limit {MAX_MACRO_EXPANSION_DEPTH} at '{macro_name}'"
        )));
    }
    if !active_stack.insert(macro_name.to_string()) {
        return Err(VGraphError::MacroExpansion(format!(
            "recursive macro cycle detected involving '{macro_name}'"
        )));
    }

    let def = topology.macros.get(macro_name).ok_or_else(|| {
        VGraphError::MacroExpansion(format!(
            "unknown macro '{macro_name}' referenced by '{}'",
            instance_node.id
        ))
    })?;

    let per_macro_limit = usize::from(def.max_expansion_depth).max(1);
    if depth > per_macro_limit {
        return Err(VGraphError::MacroExpansion(format!(
            "macro '{macro_name}' depth {depth} exceeds declared max_depth {per_macro_limit}"
        )));
    }

    let mut seen_inner_ids = BTreeSet::new();
    let mut nested_in_rewires: BTreeMap<(String, String), Vec<PinEndpoint>> = BTreeMap::new();
    let mut nested_out_rewires: BTreeMap<(String, String), PinEndpoint> = BTreeMap::new();

    for inner in &def.nodes {
        if !seen_inner_ids.insert(inner.id.as_str()) {
            return Err(VGraphError::DuplicateId {
                kind: "macro_node",
                id: format!("{macro_name}.{}", inner.id),
            });
        }
        let namespaced_id = format!("{prefix}::{}", inner.id);
        if inner.kind == VGraphNodeKind::MACRO_INSTANCE {
            let child_macro = inner.macro_name.as_deref().ok_or_else(|| {
                VGraphError::MacroExpansion(format!(
                    "nested macro_instance '{}' inside '{macro_name}' is missing macro_name",
                    inner.id
                ))
            })?;
            let mut nested_instance = inner.clone();
            nested_instance.id = namespaced_id.clone();
            expand_single_instance(
                topology,
                &nested_instance,
                child_macro,
                &namespaced_id,
                depth + 1,
                active_stack,
                flat_nodes,
                flat_edges,
                &mut nested_in_rewires,
                &mut nested_out_rewires,
            )?;
        } else {
            let mut cloned = inner.clone();
            cloned.id = namespaced_id;
            cloned.position.xy = [
                instance_node.position.xy[0].saturating_add(inner.position.xy[0]),
                instance_node.position.xy[1].saturating_add(inner.position.xy[1]),
            ];
            flat_nodes.push(cloned);
        }
    }

    for edge in &def.edges {
        let is_from_macro_port = edge.source.node == "macro_in";
        let is_to_macro_port = edge.target.node == "macro_out";

        if is_from_macro_port && is_to_macro_port {
            return Err(VGraphError::MacroExpansion(format!(
                "direct pass-through macro_in -> macro_out wire '{}' in '{macro_name}' is unsupported",
                edge.id
            )));
        }

        if is_from_macro_port {
            let target_ns = format!("{prefix}::{}", edge.target.node);
            let resolved_targets = nested_in_rewires
                .get(&(target_ns.clone(), edge.target.pin.clone()))
                .cloned()
                .unwrap_or_else(|| {
                    vec![PinEndpoint {
                        node: target_ns,
                        pin: edge.target.pin.clone(),
                        is_input: true,
                    }]
                });
            input_rewires
                .entry((instance_node.id.clone(), edge.source.pin.clone()))
                .or_default()
                .extend(resolved_targets);
            continue;
        }

        if is_to_macro_port {
            let source_ns = format!("{prefix}::{}", edge.source.node);
            let resolved_source = nested_out_rewires
                .get(&(source_ns.clone(), edge.source.pin.clone()))
                .cloned()
                .unwrap_or(PinEndpoint {
                    node: source_ns,
                    pin: edge.source.pin.clone(),
                    is_input: false,
                });
            if output_rewires
                .insert(
                    (instance_node.id.clone(), edge.target.pin.clone()),
                    resolved_source,
                )
                .is_some()
            {
                return Err(VGraphError::MacroExpansion(format!(
                    "duplicate macro_out binding '{}' in '{macro_name}'",
                    edge.target.pin
                )));
            }
            continue;
        }

        let source_ns = format!("{prefix}::{}", edge.source.node);
        let target_ns = format!("{prefix}::{}", edge.target.node);
        let resolved_source = nested_out_rewires
            .get(&(source_ns.clone(), edge.source.pin.clone()))
            .cloned()
            .unwrap_or(PinEndpoint {
                node: source_ns,
                pin: edge.source.pin.clone(),
                is_input: false,
            });
        let resolved_targets = nested_in_rewires
            .get(&(target_ns.clone(), edge.target.pin.clone()))
            .cloned()
            .unwrap_or_else(|| {
                vec![PinEndpoint {
                    node: target_ns,
                    pin: edge.target.pin.clone(),
                    is_input: true,
                }]
            });

        for (fan_idx, target_ep) in resolved_targets.iter().enumerate() {
            let mut cloned = edge.clone();
            cloned.id = if resolved_targets.len() > 1 {
                format!("{prefix}::{}#{fan_idx}", edge.id)
            } else {
                format!("{prefix}::{}", edge.id)
            };
            cloned.source = resolved_source.clone();
            cloned.target = target_ep.clone();
            flat_edges.push(cloned);
        }
    }

    verify_exposed_macro_bindings(
        instance_node,
        macro_name,
        &def.exposed_inputs,
        &def.exposed_outputs,
        flat_nodes,
        input_rewires,
        output_rewires,
    )?;

    active_stack.remove(macro_name);
    Ok(())
}

fn verify_exposed_macro_bindings(
    instance_node: &VGraphNode,
    macro_name: &str,
    exposed_inputs: &[PinSpec],
    exposed_outputs: &[PinSpec],
    flat_nodes: &[VGraphNode],
    input_rewires: &BTreeMap<(String, String), Vec<PinEndpoint>>,
    output_rewires: &BTreeMap<(String, String), PinEndpoint>,
) -> Result<(), VGraphError> {
    for pin in exposed_inputs {
        let Some(targets) = input_rewires.get(&(instance_node.id.clone(), pin.name.clone())) else {
            return Err(VGraphError::MacroExpansion(format!(
                "macro '{macro_name}' exposed input '{}' has no internal macro_in wire",
                pin.name
            )));
        };
        for ep in targets {
            let Some(node) = flat_nodes.iter().find(|n| n.id == ep.node) else {
                return Err(VGraphError::UnknownReference {
                    kind: "macro_node",
                    id: ep.node.clone(),
                });
            };
            let Some(inner_pin) = node.interface.inputs.iter().find(|p| p.name == ep.pin) else {
                return Err(VGraphError::UnknownReference {
                    kind: "macro_pin_in",
                    id: format!("{}.{}", ep.node, ep.pin),
                });
            };
            if inner_pin.data_type != pin.data_type || inner_pin.authority != pin.authority {
                return Err(VGraphError::MacroExpansion(format!(
                    "macro '{macro_name}' exposed input '{}' ({}/{}) disagrees with inner pin '{}.{}' ({}/{})",
                    pin.name,
                    pin.data_type.wire_label(),
                    pin.authority.wire_label(),
                    ep.node,
                    ep.pin,
                    inner_pin.data_type.wire_label(),
                    inner_pin.authority.wire_label()
                )));
            }
        }
    }
    for pin in exposed_outputs {
        let Some(ep) = output_rewires.get(&(instance_node.id.clone(), pin.name.clone())) else {
            return Err(VGraphError::MacroExpansion(format!(
                "macro '{macro_name}' exposed output '{}' has no internal macro_out wire",
                pin.name
            )));
        };
        let Some(node) = flat_nodes.iter().find(|n| n.id == ep.node) else {
            return Err(VGraphError::UnknownReference {
                kind: "macro_node",
                id: ep.node.clone(),
            });
        };
        let Some(inner_pin) = node.interface.outputs.iter().find(|p| p.name == ep.pin) else {
            return Err(VGraphError::UnknownReference {
                kind: "macro_pin_out",
                id: format!("{}.{}", ep.node, ep.pin),
            });
        };
        if inner_pin.data_type != pin.data_type || inner_pin.authority != pin.authority {
            return Err(VGraphError::MacroExpansion(format!(
                "macro '{macro_name}' exposed output '{}' ({}/{}) disagrees with inner pin '{}.{}' ({}/{})",
                pin.name,
                pin.data_type.wire_label(),
                pin.authority.wire_label(),
                ep.node,
                ep.pin,
                inner_pin.data_type.wire_label(),
                inner_pin.authority.wire_label()
            )));
        }
    }
    Ok(())
}
