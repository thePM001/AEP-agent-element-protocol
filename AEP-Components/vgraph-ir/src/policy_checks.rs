//! Visual GAP linear-capability, mixed-cycle, forged-authority and spend-ceiling verifiers.

use crate::schema::{AuthorityKind, PinDataType, PinSpec, VGraphError, VGraphNode, VisualTopology};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub type IdIndex<'a> = BTreeMap<&'a str, usize>;
pub type PinMap<'a> = BTreeMap<(usize, &'a str), &'a PinSpec>;
pub type BoundaryDecl<'a> = (&'a str, Option<u64>, &'a BTreeSet<String>);
type CapOutgoingMap<'a> = BTreeMap<(usize, AuthorityKind), Vec<(usize, &'a str, &'a str)>>;

/// Inspect every step along an elementary cycle for Barrier-Pin latches and linear capabilities.
pub fn inspect_cycle_edges(
    cycle_nodes: &[String],
    topology: &VisualTopology,
    id_to_idx: &IdIndex<'_>,
    in_pins: &PinMap<'_>,
    linear_edges: &BTreeSet<&str>,
) -> (Vec<String>, usize, Option<String>) {
    let mut edge_ids = Vec::new();
    let mut barrier_hits = 0usize;
    let mut linear_cap_edge: Option<String> = None;

    for pair in cycle_nodes.windows(2) {
        let mut step_edges = topology
            .edges
            .iter()
            .filter(|e| e.source.node == pair[0] && e.target.node == pair[1])
            .peekable();
        if let Some(first) = step_edges.peek() {
            edge_ids.push(first.id.clone());
        }
        let mut saw_barrier = false;
        let mut saw_edge = false;
        for edge in step_edges {
            saw_edge = true;
            if (edge.meta.linear_capability || linear_edges.contains(edge.id.as_str()))
                && linear_cap_edge.is_none()
            {
                linear_cap_edge = Some(edge.id.clone());
            }
            let is_barrier = id_to_idx
                .get(edge.target.node.as_str())
                .and_then(|&dst| in_pins.get(&(dst, edge.target.pin.as_str())))
                .map(|p| p.mode.requires_synchronized_latch())
                .unwrap_or(true);
            if is_barrier {
                saw_barrier = true;
            }
        }
        if saw_edge && saw_barrier {
            barrier_hits += 1;
        }
    }

    (edge_ids, barrier_hits, linear_cap_edge)
}

/// Propagate linear-capability affinity transitively and reject any pin or relay node
/// that clones or splits a single-use linear capability across multiple consumers.
pub fn collect_linear_capability_fanout<'a>(
    topology: &'a VisualTopology,
    id_to_idx: &IdIndex<'_>,
    in_pins: &PinMap<'_>,
    out_pins: &PinMap<'_>,
    errors: &mut Vec<VGraphError>,
) -> BTreeSet<&'a str> {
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
    let mut reported_pins: BTreeSet<(&str, &str)> = BTreeSet::new();
    for ((src_node, src_pin), (fanout, is_linear)) in pin_edges {
        if is_linear && fanout > 1 {
            reported_pins.insert((src_node, src_pin));
            errors.push(VGraphError::LinearCapabilityFanout {
                source_node: src_node.to_string(),
                source_pin: src_pin.to_string(),
                fanout,
            });
        }
    }

    let mut cap_outgoing: CapOutgoingMap<'a> = BTreeMap::new();
    let mut linear_nodes: BTreeSet<(usize, AuthorityKind)> = BTreeSet::new();
    let mut linear_edges: BTreeSet<&'a str> = BTreeSet::new();
    let mut queue: VecDeque<(usize, AuthorityKind)> = VecDeque::new();

    for edge in &topology.edges {
        if edge.meta.linear_capability {
            linear_edges.insert(edge.id.as_str());
        }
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
            cap_outgoing.entry((src, fp.authority)).or_default().push((
                dst,
                edge.id.as_str(),
                edge.source.pin.as_str(),
            ));
            if edge.meta.linear_capability && linear_nodes.insert((dst, fp.authority)) {
                queue.push_back((dst, fp.authority));
            }
        }
    }

    let mut reported_relay_nodes: BTreeSet<(usize, AuthorityKind)> = BTreeSet::new();
    while let Some((node_idx, auth)) = queue.pop_front() {
        let Some(outgoing) = cap_outgoing.get(&(node_idx, auth)) else {
            continue;
        };
        if outgoing.len() > 1 && reported_relay_nodes.insert((node_idx, auth)) {
            let src_node = topology
                .nodes
                .iter()
                .find(|n| id_to_idx.get(n.id.as_str()) == Some(&node_idx))
                .map(|n| n.id.as_str())
                .unwrap_or("relay");
            let first_pin = outgoing[0].2;
            if !reported_pins.contains(&(src_node, first_pin)) {
                errors.push(VGraphError::LinearCapabilityFanout {
                    source_node: src_node.to_string(),
                    source_pin: first_pin.to_string(),
                    fanout: outgoing.len(),
                });
            }
        }
        for &(dst_idx, edge_id, _) in outgoing {
            linear_edges.insert(edge_id);
            if linear_nodes.insert((dst_idx, auth)) {
                queue.push_back((dst_idx, auth));
            }
        }
    }

    linear_edges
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
                match node_by_idx[dst].budget.spend_cap_micro_usd {
                    Some(cap) => {
                        sum_micro = sum_micro.saturating_add(cap);
                    }
                    None => {
                        errors.push(VGraphError::UncappedSpendConsumer {
                            boundary_source: sorted_ids[*origin_idx].to_string(),
                            consumer_node: sorted_ids[dst].to_string(),
                            ceiling_micro_usd: ceiling,
                        });
                    }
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

/// Enforce both direct edge taint boundaries and transitive node-level taint propagation
/// across non-declassifier units (blocking untrusted laundering and confidential exfiltration).
pub fn collect_taint_boundary_violations(
    topology: &VisualTopology,
    id_to_idx: &IdIndex<'_>,
    node_by_idx: &[&VGraphNode],
    in_pins: &PinMap<'_>,
    out_pins: &PinMap<'_>,
    errors: &mut Vec<VGraphError>,
) {
    let n = node_by_idx.len();
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut untrusted_node = vec![false; n];
    let mut confidential_node = vec![false; n];
    let mut reported_edges: BTreeSet<&str> = BTreeSet::new();

    for (idx, node) in node_by_idx.iter().enumerate() {
        if node.kind.allows_declassification() {
            continue;
        }
        if node
            .interface
            .inputs
            .iter()
            .any(|p| p.taint.is_untrusted_origin())
        {
            untrusted_node[idx] = true;
        }
        if node
            .interface
            .inputs
            .iter()
            .any(|p| p.taint.is_confidential())
        {
            confidential_node[idx] = true;
        }
    }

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
        adj[src].push(dst);
        if fp.taint.requires_declassifier_before(tp.taint)
            && !node_by_idx[dst].kind.allows_declassification()
        {
            reported_edges.insert(edge.id.as_str());
            errors.push(VGraphError::TaintEscalation {
                edge_id: edge.id.clone(),
                from_taint: fp.taint.wire_label().to_string(),
                to_taint: tp.taint.wire_label().to_string(),
            });
        }
        if !node_by_idx[dst].kind.allows_declassification() {
            if fp.taint.is_untrusted_origin() {
                untrusted_node[dst] = true;
            }
            if fp.taint.is_confidential() {
                confidential_node[dst] = true;
            }
        }
    }

    let mut u_queue: VecDeque<usize> = (0..n).filter(|&i| untrusted_node[i]).collect();
    while let Some(u) = u_queue.pop_front() {
        if node_by_idx[u].kind.allows_declassification() {
            continue;
        }
        for &v in &adj[u] {
            if !node_by_idx[v].kind.allows_declassification() && !untrusted_node[v] {
                untrusted_node[v] = true;
                u_queue.push_back(v);
            }
        }
    }

    let mut c_queue: VecDeque<usize> = (0..n).filter(|&i| confidential_node[i]).collect();
    while let Some(u) = c_queue.pop_front() {
        if node_by_idx[u].kind.allows_declassification() {
            continue;
        }
        for &v in &adj[u] {
            if !node_by_idx[v].kind.allows_declassification() && !confidential_node[v] {
                confidential_node[v] = true;
                c_queue.push_back(v);
            }
        }
    }

    for edge in &topology.edges {
        if reported_edges.contains(edge.id.as_str()) {
            continue;
        }
        let (Some(&src), Some(&dst)) = (
            id_to_idx.get(edge.source.node.as_str()),
            id_to_idx.get(edge.target.node.as_str()),
        ) else {
            continue;
        };
        let Some(tp) = in_pins.get(&(dst, edge.target.pin.as_str())) else {
            continue;
        };
        if node_by_idx[src].kind.allows_declassification()
            || node_by_idx[dst].kind.allows_declassification()
        {
            continue;
        }
        if untrusted_node[src] && !tp.taint.is_untrusted_origin() {
            reported_edges.insert(edge.id.as_str());
            errors.push(VGraphError::TaintEscalation {
                edge_id: edge.id.clone(),
                from_taint: "untrusted_external".to_string(),
                to_taint: tp.taint.wire_label().to_string(),
            });
        } else if confidential_node[src] && tp.taint.is_public() {
            reported_edges.insert(edge.id.as_str());
            errors.push(VGraphError::TaintEscalation {
                edge_id: edge.id.clone(),
                from_taint: "confidential".to_string(),
                to_taint: tp.taint.wire_label().to_string(),
            });
        }
    }
}
