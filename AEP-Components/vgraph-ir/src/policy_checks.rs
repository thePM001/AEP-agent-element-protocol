//! Visual GAP linear-capability, mixed-cycle, forged-authority and spend-ceiling verifiers.

use crate::schema::{AuthorityKind, PinDataType, PinSpec, VGraphError, VGraphNode, VisualTopology};
use std::collections::{BTreeMap, BTreeSet};

pub type IdIndex<'a> = BTreeMap<&'a str, usize>;
pub type PinMap<'a> = BTreeMap<(usize, &'a str), &'a PinSpec>;
pub type BoundaryDecl<'a> = (&'a str, Option<u64>, &'a BTreeSet<String>);

/// Inspect every hop along an elementary cycle for Barrier-Pin latches and linear capabilities.
pub fn inspect_cycle_edges(
    cycle_nodes: &[String],
    topology: &VisualTopology,
    id_to_idx: &IdIndex<'_>,
    in_pins: &PinMap<'_>,
) -> (Vec<String>, usize, Option<String>) {
    let mut edge_ids = Vec::new();
    let mut barrier_hits = 0usize;
    let mut linear_cap_edge: Option<String> = None;

    for pair in cycle_nodes.windows(2) {
        let mut hop_edges = topology
            .edges
            .iter()
            .filter(|e| e.source.node == pair[0] && e.target.node == pair[1])
            .peekable();
        if let Some(first) = hop_edges.peek() {
            edge_ids.push(first.id.clone());
        }
        let mut saw_barrier = false;
        let mut saw_edge = false;
        let mut saw_stream = false;
        for edge in hop_edges {
            saw_edge = true;
            if edge.meta.linear_capability && linear_cap_edge.is_none() {
                linear_cap_edge = Some(edge.id.clone());
            }
            let is_barrier = id_to_idx
                .get(edge.target.node.as_str())
                .and_then(|&dst| in_pins.get(&(dst, edge.target.pin.as_str())))
                .map(|p| p.mode.requires_synchronized_latch())
                .unwrap_or(true);
            if is_barrier {
                saw_barrier = true;
            } else {
                saw_stream = true;
            }
        }
        if saw_edge && saw_barrier && !saw_stream {
            barrier_hits += 1;
        }
    }

    (edge_ids, barrier_hits, linear_cap_edge)
}

/// Reject any output pin that splits a single-use linear capability across multiple consumers.
pub fn collect_linear_capability_fanout(topology: &VisualTopology, errors: &mut Vec<VGraphError>) {
    let mut pin_edges: BTreeMap<(&str, &str), (usize, bool)> = BTreeMap::new();
    for edge in &topology.edges {
        let entry = pin_edges
            .entry((edge.source.node.as_str(), edge.source.pin.as_str()))
            .or_insert((0, false));
        entry.0 += 1;
        if edge.meta.linear_capability {
            entry.1 = true;
        }
    }
    for ((src_node, src_pin), (fanout, is_linear)) in pin_edges {
        if is_linear && fanout > 1 {
            errors.push(VGraphError::LinearCapabilityFanout {
                source_node: src_node.to_string(),
                source_pin: src_pin.to_string(),
                fanout,
            });
        }
    }
}

/// Enforce forged-capability refusal, boundary consumer allowlists and cumulative spend ceilings.
#[allow(clippy::too_many_arguments)]
pub fn verify_capability_edges_and_budgets(
    topology: &VisualTopology,
    sorted_ids: &[&str],
    id_to_idx: &IdIndex<'_>,
    node_by_idx: &[&VGraphNode],
    in_pins: &PinMap<'_>,
    out_pins: &PinMap<'_>,
    visited_mask: &[u8],
    pin_provenance: &BTreeMap<(usize, &str, AuthorityKind), (usize, usize)>,
    declared_boundaries: &BTreeMap<(usize, AuthorityKind), BoundaryDecl<'_>>,
    errors: &mut Vec<VGraphError>,
) {
    let mut boundary_consumers: BTreeMap<(usize, AuthorityKind), BTreeSet<usize>> = BTreeMap::new();

    for edge in &topology.edges {
        let (Some(&src), Some(&dst)) = (
            id_to_idx.get(edge.source.node.as_str()),
            id_to_idx.get(edge.target.node.as_str()),
        ) else {
            continue;
        };
        let (Some(fp), Some(tp)) = (
            out_pins.get(&(src, edge.source.pin.as_str())),
            in_pins.get(&(dst, edge.target.pin.as_str())),
        ) else {
            continue;
        };
        if fp.data_type == PinDataType::CAPABILITY
            && tp.data_type == PinDataType::CAPABILITY
            && fp.authority == tp.authority
            && fp.authority.is_privileged()
        {
            if (visited_mask[src] & fp.authority.authority_bit()) == 0 {
                errors.push(VGraphError::ForgedCapabilityEdge {
                    edge_id: edge.id.clone(),
                    node_id: edge.source.node.clone(),
                    authority: fp.authority.wire_label().to_string(),
                });
            }
            if let Some(&(origin_idx, _)) =
                pin_provenance.get(&(dst, edge.target.pin.as_str(), fp.authority))
            {
                boundary_consumers
                    .entry((origin_idx, fp.authority))
                    .or_default()
                    .insert(dst);
                if let Some(&(_, _, allowed)) = declared_boundaries.get(&(origin_idx, fp.authority))
                {
                    if !allowed.is_empty() && !allowed.contains(sorted_ids[dst]) {
                        errors.push(VGraphError::ConsumerNotAllowed {
                            boundary_source: sorted_ids[origin_idx].to_string(),
                            consumer_node: sorted_ids[dst].to_string(),
                        });
                    }
                }
            }
        }
    }

    for ((origin_idx, auth), consumers) in &boundary_consumers {
        if let Some(&(_, Some(ceiling), _)) = declared_boundaries.get(&(*origin_idx, *auth)) {
            let mut sum_micro = 0u64;
            for &dst in consumers {
                if let Some(cap) = node_by_idx[dst].budget.spend_cap_micro_usd {
                    sum_micro = sum_micro.saturating_add(cap);
                }
            }
            if sum_micro > ceiling {
                errors.push(VGraphError::BudgetCeilingExceeded {
                    boundary_source: sorted_ids[*origin_idx].to_string(),
                    requested_micro_usd: sum_micro,
                    ceiling_micro_usd: ceiling,
                });
            }
        }
    }
}
