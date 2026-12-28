//! Static Visual GAP MIMO-FSM capability topology verifier (`gap.aep.vgraph.v1`).
//!
//! Executes composite macro flattening, flat-indexed Tarjan Strongly Connected
//! Components decomposition, bounded Johnson elementary cycle enumeration,
//! bipartite Stream versus Barrier deadlock proofs, bitmask zero-ambient-authority
//! capability reachability and taint-declassification checks.

use crate::digest::{
    canonical_topology_digest_bytes, check_node_wasi_sandbox_imports, validate_cleanroom_identifier,
};
use crate::macros::expand_macros;
use crate::policy_checks::{
    collect_linear_capability_fanout, inspect_cycle_edges, verify_capability_edges_and_budgets,
    BoundaryDecl, IdIndex, PinMap,
};
use crate::schema::{
    AuthorityKind, PinDataType, PinMode, VGraphError, VGraphNode, VisualTopology,
    DEFAULT_MAX_CYCLES, VGRAPH_FORMAT, VGRAPH_KIND, VGRAPH_SCHEMA_ID,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Elementary cycle witness discovered by Tarjan SCC plus bounded Johnson enumeration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CycleWitness {
    pub cycle_nodes: Vec<String>,
    pub cycle_edges: Vec<String>,
    pub barrier_pin_hits: usize,
    pub stream_pin_hits: usize,
    pub max_iteration_bound: Option<usize>,
}

/// Verified object-capability chain proving a leaf nodelet's required authority is wired
/// explicitly from a declared `BoundarySource` node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityChainProof {
    pub target_node: String,
    pub target_pin: String,
    pub authority: AuthorityKind,
    pub boundary_source: String,
    pub declared_scope: String,
    pub chain_steps: usize,
    pub max_spend_micro_usd: Option<u64>,
}

/// Verified visual capability topology ready for graph-engine or WASM compilation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedTopology {
    pub topology: VisualTopology,
    pub digest_bytes: [u8; 32],
    pub digest: String,
    pub topological_order: Vec<String>,
    pub stream_cycles: Vec<CycleWitness>,
    pub authority_proofs: Vec<AuthorityChainProof>,
    pub barrier_edges: usize,
    pub stream_edges: usize,
    pub full_scc_count: usize,
    pub barrier_scc_count: usize,
    pub barrier_deadlock_free: bool,
    pub taint_boundary_clean: bool,
    pub wasi_sandbox_clean: bool,
}

/// Verify a `VisualTopology` statically with DENY-on-miss semantics, returning the first error.
pub fn verify_topology(topology: &VisualTopology) -> Result<VerifiedTopology, VGraphError> {
    verify_topology_collect_all(topology).map_err(|mut errs| {
        if errs.is_empty() {
            VGraphError::Schema("verification failed with empty diagnostics".into())
        } else {
            errs.remove(0)
        }
    })
}

/// Collect-all static verification returning every topology violation discovered across
/// headers, WASI imports, edges, Barrier-Pin deadlocks, Stream cycle bounds,
/// zero-ambient-authority proofs and taint boundaries.
pub fn verify_topology_collect_all(
    topology: &VisualTopology,
) -> Result<VerifiedTopology, Vec<VGraphError>> {
    let mut errors = Vec::new();
    if let Err(err) = validate_headers_and_cleanroom(topology) {
        return Err(vec![err]);
    }
    let expanded = match expand_macros(topology) {
        Ok(t) => t,
        Err(err) => return Err(vec![err]),
    };
    if !topology.macros.is_empty() {
        if let Err(err) = validate_headers_and_cleanroom(&expanded) {
            return Err(vec![err]);
        }
    }

    let (sorted_ids, id_to_idx, node_by_idx, in_pins, out_pins) =
        match index_nodes_and_pins(&expanded) {
            Ok(indexed) => indexed,
            Err(err) => return Err(vec![err]),
        };

    collect_edge_and_type_violations(&expanded, &id_to_idx, &in_pins, &out_pins, &mut errors);
    for node in &expanded.nodes {
        if let Err(err) = check_node_wasi_sandbox_imports(&node.id, &node.interface.wit_imports) {
            errors.push(err);
        }
    }

    let (barrier_adj, full_adj, barrier_edges, stream_edges) =
        build_indexed_adjacency(&expanded, &id_to_idx, &in_pins);

    let barrier_sccs = tarjan_scc_indexed(&barrier_adj);
    let barrier_cycles = find_cycles_indexed(&barrier_adj, &barrier_sccs, DEFAULT_MAX_CYCLES);
    for cycle in &barrier_cycles {
        let rendered: Vec<&str> = cycle.iter().map(|&i| sorted_ids[i]).collect();
        errors.push(VGraphError::BarrierDeadlock {
            cycle: rendered.join(" -> "),
        });
    }

    let full_sccs = tarjan_scc_indexed(&full_adj);
    let full_cycles = find_cycles_indexed(&full_adj, &full_sccs, DEFAULT_MAX_CYCLES);
    let mut stream_cycles = Vec::with_capacity(full_cycles.len());
    if barrier_cycles.is_empty() {
        for cycle in full_cycles {
            let cycle_names: Vec<String> =
                cycle.iter().map(|&i| sorted_ids[i].to_string()).collect();
            let (cycle_edges, barrier_hits, linear_cap_edge) =
                inspect_cycle_edges(&cycle_names, &expanded, &id_to_idx, &in_pins);
            if let Some(linear_id) = linear_cap_edge {
                errors.push(VGraphError::LinearCapabilityInCycle {
                    edge_id: linear_id,
                    cycle: cycle_names.join(" -> "),
                });
                continue;
            }
            if barrier_hits > 0 {
                errors.push(VGraphError::BarrierDeadlock {
                    cycle: cycle_names.join(" -> "),
                });
                continue;
            }
            let min_bound = cycle
                .iter()
                .filter_map(|&idx| node_by_idx[idx].budget.max_iterations)
                .filter(|&m| m >= 1)
                .min();
            if min_bound.is_none() {
                errors.push(VGraphError::UnboundedStreamCycle {
                    cycle: cycle_names.join(" -> "),
                });
                continue;
            }
            let stream_hits = cycle_edges.len();
            stream_cycles.push(CycleWitness {
                cycle_nodes: cycle_names,
                cycle_edges,
                barrier_pin_hits: barrier_hits,
                stream_pin_hits: stream_hits,
                max_iteration_bound: min_bound,
            });
        }
    }

    collect_linear_capability_fanout(&expanded, &mut errors);

    let authority_proofs = collect_zero_ambient_authority(
        &expanded,
        &sorted_ids,
        &id_to_idx,
        &node_by_idx,
        &in_pins,
        &out_pins,
        &mut errors,
    );
    collect_taint_boundary_violations(
        &expanded,
        &id_to_idx,
        &node_by_idx,
        &in_pins,
        &out_pins,
        &mut errors,
    );

    if !errors.is_empty() {
        return Err(errors);
    }

    let topological_order = compute_barrier_topological_order(&sorted_ids, &barrier_adj);
    let digest_bytes = canonical_topology_digest_bytes(&expanded);
    let digest = hex::encode(digest_bytes);

    Ok(VerifiedTopology {
        topology: expanded,
        digest_bytes,
        digest,
        topological_order,
        stream_cycles,
        authority_proofs,
        barrier_edges,
        stream_edges,
        full_scc_count: full_sccs.len(),
        barrier_scc_count: barrier_sccs.len(),
        barrier_deadlock_free: true,
        taint_boundary_clean: true,
        wasi_sandbox_clean: true,
    })
}

fn validate_headers_and_cleanroom(topology: &VisualTopology) -> Result<(), VGraphError> {
    if topology.header.schema_id != VGRAPH_SCHEMA_ID {
        return Err(VGraphError::Schema(format!(
            "expected schema_id '{VGRAPH_SCHEMA_ID}', got '{}'",
            topology.header.schema_id
        )));
    }
    if topology.header.kind != VGRAPH_KIND {
        return Err(VGraphError::Schema(format!(
            "expected kind '{VGRAPH_KIND}', got '{}'",
            topology.header.kind
        )));
    }
    if topology.header.format != VGRAPH_FORMAT {
        return Err(VGraphError::Schema(format!(
            "expected format '{VGRAPH_FORMAT}', got '{}'",
            topology.header.format
        )));
    }
    if !topology.header.json_prohibited {
        return Err(VGraphError::JsonProhibited);
    }
    if topology.header.topology_id.trim().is_empty() {
        return Err(VGraphError::Schema("topology_id must not be empty".into()));
    }
    if topology.nodes.is_empty() {
        return Err(VGraphError::Schema(
            "topology must contain at least one node".into(),
        ));
    }

    validate_cleanroom_identifier(&topology.header.topology_id, 1)?;
    for node in &topology.nodes {
        validate_cleanroom_identifier(&node.id, 1)?;
        if let Some(ref c) = node.component_ref {
            validate_cleanroom_identifier(c, 1)?;
        }
        if let Some(ref b) = node.capability_binding {
            validate_cleanroom_identifier(b, 1)?;
        }
    }
    for edge in &topology.edges {
        validate_cleanroom_identifier(&edge.id, 1)?;
        if let Some(ref pol) = edge.meta.policy_label {
            validate_cleanroom_identifier(pol, 1)?;
        }
    }
    Ok(())
}

#[allow(clippy::type_complexity)]
fn index_nodes_and_pins(
    topology: &VisualTopology,
) -> Result<
    (
        Vec<&str>,
        IdIndex<'_>,
        Vec<&VGraphNode>,
        PinMap<'_>,
        PinMap<'_>,
    ),
    VGraphError,
> {
    let mut raw_map: BTreeMap<&str, &VGraphNode> = BTreeMap::new();
    for node in &topology.nodes {
        if node.id.trim().is_empty() {
            return Err(VGraphError::Schema("node id must not be empty".into()));
        }
        if raw_map.insert(node.id.as_str(), node).is_some() {
            return Err(VGraphError::DuplicateId {
                kind: "node",
                id: node.id.clone(),
            });
        }
    }

    let n = raw_map.len();
    let mut sorted_ids = Vec::with_capacity(n);
    let mut id_to_idx = BTreeMap::new();
    let mut node_by_idx = Vec::with_capacity(n);
    let mut in_pins = BTreeMap::new();
    let mut out_pins = BTreeMap::new();

    for (idx, (id, node)) in raw_map.into_iter().enumerate() {
        sorted_ids.push(id);
        id_to_idx.insert(id, idx);
        node_by_idx.push(node);

        for pin in &node.interface.inputs {
            if in_pins.insert((idx, pin.name.as_str()), pin).is_some() {
                return Err(VGraphError::DuplicateId {
                    kind: "input_pin",
                    id: format!("{}.{}", node.id, pin.name),
                });
            }
        }
        for pin in &node.interface.outputs {
            if out_pins.insert((idx, pin.name.as_str()), pin).is_some() {
                return Err(VGraphError::DuplicateId {
                    kind: "output_pin",
                    id: format!("{}.{}", node.id, pin.name),
                });
            }
        }
    }

    Ok((sorted_ids, id_to_idx, node_by_idx, in_pins, out_pins))
}

fn collect_edge_and_type_violations(
    topology: &VisualTopology,
    id_to_idx: &IdIndex<'_>,
    in_pins: &PinMap<'_>,
    out_pins: &PinMap<'_>,
    errors: &mut Vec<VGraphError>,
) {
    let mut seen_edges = BTreeSet::new();
    for edge in &topology.edges {
        if !seen_edges.insert(edge.id.as_str()) {
            errors.push(VGraphError::DuplicateId {
                kind: "edge",
                id: edge.id.clone(),
            });
            continue;
        }
        if edge.meta.raw_http {
            errors.push(VGraphError::RawHttpBypass {
                edge_id: edge.id.clone(),
            });
        }
        let Some(&src_idx) = id_to_idx.get(edge.source.node.as_str()) else {
            errors.push(VGraphError::UnknownReference {
                kind: "from_node",
                id: edge.source.node.clone(),
            });
            continue;
        };
        let Some(&dst_idx) = id_to_idx.get(edge.target.node.as_str()) else {
            errors.push(VGraphError::UnknownReference {
                kind: "to_node",
                id: edge.target.node.clone(),
            });
            continue;
        };
        let Some(from_pin) = out_pins.get(&(src_idx, edge.source.pin.as_str())) else {
            errors.push(VGraphError::UnknownReference {
                kind: "from_pin",
                id: format!("{}.{}", edge.source.node, edge.source.pin),
            });
            continue;
        };
        let Some(to_pin) = in_pins.get(&(dst_idx, edge.target.pin.as_str())) else {
            errors.push(VGraphError::UnknownReference {
                kind: "to_pin",
                id: format!("{}.{}", edge.target.node, edge.target.pin),
            });
            continue;
        };
        if from_pin.data_type != to_pin.data_type {
            errors.push(VGraphError::PinTypeMismatch {
                edge_id: edge.id.clone(),
                from_type: from_pin.data_type.wire_label().to_string(),
                to_type: to_pin.data_type.wire_label().to_string(),
            });
        }
        if from_pin.data_type == PinDataType::CAPABILITY && from_pin.authority != to_pin.authority {
            errors.push(VGraphError::AmbientAuthorityViolation {
                node_id: edge.target.node.clone(),
                authority: to_pin.authority.wire_label().to_string(),
            });
        }
    }
}

fn build_indexed_adjacency(
    topology: &VisualTopology,
    id_to_idx: &IdIndex<'_>,
    in_pins: &PinMap<'_>,
) -> (Vec<Vec<usize>>, Vec<Vec<usize>>, usize, usize) {
    let n = id_to_idx.len();
    let mut barrier_adj = vec![Vec::new(); n];
    let mut full_adj = vec![Vec::new(); n];
    let mut barrier_count = 0usize;
    let mut stream_count = 0usize;

    for edge in &topology.edges {
        let Some(&src) = id_to_idx.get(edge.source.node.as_str()) else {
            continue;
        };
        let Some(&dst) = id_to_idx.get(edge.target.node.as_str()) else {
            continue;
        };
        full_adj[src].push(dst);
        let mode = in_pins
            .get(&(dst, edge.target.pin.as_str()))
            .map(|p| p.mode)
            .unwrap_or(PinMode::BARRIER);
        if mode.requires_synchronized_latch() {
            barrier_count += 1;
            barrier_adj[src].push(dst);
        } else {
            stream_count += 1;
        }
    }

    for nbrs in &mut barrier_adj {
        nbrs.sort_unstable();
        nbrs.dedup();
    }
    for nbrs in &mut full_adj {
        nbrs.sort_unstable();
        nbrs.dedup();
    }
    (barrier_adj, full_adj, barrier_count, stream_count)
}

type AdjMap = BTreeMap<String, BTreeSet<String>>;

/// Flat `usize`-indexed Tarjan Strongly Connected Components decomposition.
pub fn tarjan_scc_indexed(adj: &[Vec<usize>]) -> Vec<Vec<usize>> {
    struct TarjanState<'a> {
        adj: &'a [Vec<usize>],
        next_index: usize,
        indices: Vec<usize>,
        lowlink: Vec<usize>,
        stack: Vec<usize>,
        on_stack: Vec<bool>,
        components: Vec<Vec<usize>>,
    }
    fn strongconnect(v: usize, st: &mut TarjanState<'_>) {
        let v_idx = st.next_index;
        st.next_index += 1;
        st.indices[v] = v_idx;
        st.lowlink[v] = v_idx;
        st.stack.push(v);
        st.on_stack[v] = true;
        for pos in 0..st.adj[v].len() {
            let w = st.adj[v][pos];
            if st.indices[w] == usize::MAX {
                strongconnect(w, st);
                if st.lowlink[w] < st.lowlink[v] {
                    st.lowlink[v] = st.lowlink[w];
                }
            } else if st.on_stack[w] && st.indices[w] < st.lowlink[v] {
                st.lowlink[v] = st.indices[w];
            }
        }
        if st.lowlink[v] == v_idx {
            let mut comp = Vec::new();
            while let Some(w) = st.stack.pop() {
                st.on_stack[w] = false;
                comp.push(w);
                if w == v {
                    break;
                }
            }
            comp.sort_unstable();
            st.components.push(comp);
        }
    }
    let n = adj.len();
    let mut state = TarjanState {
        adj,
        next_index: 0,
        indices: vec![usize::MAX; n],
        lowlink: vec![usize::MAX; n],
        stack: Vec::with_capacity(n),
        on_stack: vec![false; n],
        components: Vec::new(),
    };
    for v in 0..n {
        if state.indices[v] == usize::MAX {
            strongconnect(v, &mut state);
        }
    }
    state.components
}

/// Flat `usize`-indexed bounded Johnson elementary cycle enumerator.
pub fn find_cycles_indexed(
    adj: &[Vec<usize>],
    sccs: &[Vec<usize>],
    max_cycles: usize,
) -> Vec<Vec<usize>> {
    let n = adj.len();
    let mut cycles = Vec::new();
    let mut in_comp = vec![false; n];
    let mut blocked = vec![false; n];
    let mut b_map: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut path: Vec<usize> = Vec::with_capacity(n + 1);
    for comp in sccs {
        if cycles.len() >= max_cycles {
            break;
        }
        if comp.len() == 1 {
            let v = comp[0];
            if adj[v].binary_search(&v).is_ok() {
                cycles.push(vec![v, v]);
            }
            continue;
        }
        for &u in comp {
            in_comp[u] = true;
        }
        for (start_pos, &start) in comp.iter().enumerate() {
            if cycles.len() >= max_cycles {
                break;
            }
            for &u in &comp[start_pos..] {
                blocked[u] = false;
                b_map[u].clear();
            }
            path.clear();
            johnson_circuit_indexed(
                start,
                start,
                adj,
                &in_comp,
                &mut blocked,
                &mut b_map,
                &mut path,
                &mut cycles,
                max_cycles,
            );
            in_comp[start] = false;
        }
        for &u in comp {
            in_comp[u] = false;
        }
    }
    cycles
}

#[allow(clippy::too_many_arguments)]
fn johnson_circuit_indexed(
    v: usize,
    start: usize,
    adj: &[Vec<usize>],
    allowed: &[bool],
    blocked: &mut [bool],
    b_map: &mut [Vec<usize>],
    path: &mut Vec<usize>,
    cycles: &mut Vec<Vec<usize>>,
    max_cycles: usize,
) -> bool {
    if cycles.len() >= max_cycles {
        return false;
    }
    let mut found = false;
    path.push(v);
    blocked[v] = true;
    for &w in &adj[v] {
        if !allowed[w] {
            continue;
        }
        if cycles.len() >= max_cycles {
            break;
        }
        if w == start {
            let mut cyc = Vec::with_capacity(path.len() + 1);
            cyc.extend_from_slice(path);
            cyc.push(start);
            cycles.push(cyc);
            found = true;
        } else if !blocked[w]
            && johnson_circuit_indexed(
                w, start, adj, allowed, blocked, b_map, path, cycles, max_cycles,
            )
        {
            found = true;
        }
    }
    if found {
        let mut stack = vec![v];
        while let Some(curr) = stack.pop() {
            if blocked[curr] {
                blocked[curr] = false;
                for dep in std::mem::take(&mut b_map[curr]) {
                    if blocked[dep] {
                        stack.push(dep);
                    }
                }
            }
        }
    } else {
        for &w in &adj[v] {
            if allowed[w] && !b_map[w].contains(&v) {
                b_map[w].push(v);
            }
        }
    }
    path.pop();
    found
}

/// Name-based Tarjan SCC helper delegating directly to flat-indexed `tarjan_scc_indexed`.
pub fn tarjan_scc(nodes: &[VGraphNode], adj: &AdjMap) -> Vec<Vec<String>> {
    let mut ids: Vec<&str> = nodes.iter().map(|n| n.id.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    let idx_map: BTreeMap<&str, usize> = ids.iter().enumerate().map(|(i, &s)| (s, i)).collect();
    let mut flat = vec![Vec::new(); ids.len()];
    for (u_str, nbrs) in adj {
        if let Some(&u) = idx_map.get(u_str.as_str()) {
            for w_str in nbrs {
                if let Some(&w) = idx_map.get(w_str.as_str()) {
                    flat[u].push(w);
                }
            }
            flat[u].sort_unstable();
            flat[u].dedup();
        }
    }
    tarjan_scc_indexed(&flat)
        .into_iter()
        .map(|comp| comp.into_iter().map(|i| ids[i].to_string()).collect())
        .collect()
}

/// Name-based bounded Johnson cycle enumerator delegating to `find_cycles_indexed`.
pub fn find_cycles_in_graph(
    nodes: &[VGraphNode],
    adj: &AdjMap,
    max_cycles: usize,
) -> Vec<Vec<String>> {
    let mut ids: Vec<&str> = nodes.iter().map(|n| n.id.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    let idx_map: BTreeMap<&str, usize> = ids.iter().enumerate().map(|(i, &s)| (s, i)).collect();
    let mut flat = vec![Vec::new(); ids.len()];
    for (u_str, nbrs) in adj {
        if let Some(&u) = idx_map.get(u_str.as_str()) {
            for w_str in nbrs {
                if let Some(&w) = idx_map.get(w_str.as_str()) {
                    flat[u].push(w);
                }
            }
            flat[u].sort_unstable();
            flat[u].dedup();
        }
    }
    let sccs = tarjan_scc_indexed(&flat);
    find_cycles_indexed(&flat, &sccs, max_cycles)
        .into_iter()
        .map(|cyc| cyc.into_iter().map(|i| ids[i].to_string()).collect())
        .collect()
}

fn collect_zero_ambient_authority(
    topology: &VisualTopology,
    sorted_ids: &[&str],
    id_to_idx: &IdIndex<'_>,
    node_by_idx: &[&VGraphNode],
    in_pins: &PinMap<'_>,
    out_pins: &PinMap<'_>,
    errors: &mut Vec<VGraphError>,
) -> Vec<AuthorityChainProof> {
    let n = sorted_ids.len();
    let mut declared_boundaries: BTreeMap<(usize, AuthorityKind), BoundaryDecl<'_>> =
        BTreeMap::new();
    for b in &topology.boundaries {
        let Some(&src_idx) = id_to_idx.get(b.source_node.as_str()) else {
            errors.push(VGraphError::UnknownReference {
                kind: "boundary_source",
                id: b.source_node.clone(),
            });
            continue;
        };
        if !node_by_idx[src_idx].kind.originates_boundary() {
            errors.push(VGraphError::AmbientAuthorityViolation {
                node_id: b.source_node.clone(),
                authority: b.authority.wire_label().to_string(),
            });
            continue;
        }
        if !b.authority.is_privileged() {
            errors.push(VGraphError::Schema(format!(
                "boundary on '{}' cannot declare authority 'none'",
                b.source_node
            )));
            continue;
        }
        declared_boundaries.insert(
            (src_idx, b.authority),
            (
                b.scope.as_str(),
                b.max_spend_micro_usd,
                &b.allowed_consumers,
            ),
        );
    }

    let mut cap_edges_from: Vec<Vec<(usize, &str, AuthorityKind)>> = vec![Vec::new(); n];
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
            cap_edges_from[src].push((dst, edge.target.pin.as_str(), fp.authority));
        }
    }

    let mut forward_mask = vec![0u8; n];
    for (idx, node) in node_by_idx.iter().enumerate() {
        let mut mask = 0u8;
        for pin in &node.interface.outputs {
            if pin.data_type == PinDataType::CAPABILITY {
                mask |= pin.authority.authority_bit();
            }
        }
        forward_mask[idx] = mask;
    }

    let mut visited_mask = vec![0u8; n];
    let mut pin_provenance: BTreeMap<(usize, &str, AuthorityKind), (usize, usize)> =
        BTreeMap::new();
    let mut queue: VecDeque<(usize, AuthorityKind, usize, usize)> = VecDeque::new();

    for (idx, node) in node_by_idx.iter().enumerate() {
        if node.kind.originates_boundary() {
            for pin in &node.interface.outputs {
                if pin.data_type == PinDataType::CAPABILITY {
                    if !declared_boundaries.contains_key(&(idx, pin.authority)) {
                        errors.push(VGraphError::AmbientAuthorityViolation {
                            node_id: node.id.clone(),
                            authority: pin.authority.wire_label().to_string(),
                        });
                        continue;
                    }
                    queue.push_back((idx, pin.authority, idx, 0));
                }
            }
        }
    }

    while let Some((src_idx, auth, origin_idx, depth)) = queue.pop_front() {
        let bit = auth.authority_bit();
        if (visited_mask[src_idx] & bit) != 0 {
            continue;
        }
        visited_mask[src_idx] |= bit;

        for &(dst_idx, dst_pin, edge_auth) in &cap_edges_from[src_idx] {
            if edge_auth != auth {
                continue;
            }
            let next_depth = depth + 1;
            pin_provenance
                .entry((dst_idx, dst_pin, auth))
                .or_insert((origin_idx, next_depth));
            if (forward_mask[dst_idx] & bit) != 0 && (visited_mask[dst_idx] & bit) == 0 {
                queue.push_back((dst_idx, auth, origin_idx, next_depth));
            }
        }
    }

    verify_capability_edges_and_budgets(
        topology,
        sorted_ids,
        id_to_idx,
        node_by_idx,
        in_pins,
        out_pins,
        &visited_mask,
        &pin_provenance,
        &declared_boundaries,
        errors,
    );

    let mut proofs = Vec::new();

    for (idx, node) in node_by_idx.iter().enumerate() {
        for &req in &node.interface.required_authorities {
            if !req.is_privileged() {
                continue;
            }
            let mut matched: Option<(&str, usize, usize)> = None;
            for pin in &node.interface.inputs {
                if pin.data_type == PinDataType::CAPABILITY && pin.authority == req {
                    if let Some(&(origin_idx, steps)) =
                        pin_provenance.get(&(idx, pin.name.as_str(), req))
                    {
                        matched = Some((pin.name.as_str(), origin_idx, steps));
                        break;
                    }
                }
            }
            let Some((pin_name, origin_idx, chain_steps)) = matched else {
                errors.push(VGraphError::AmbientAuthorityViolation {
                    node_id: node.id.clone(),
                    authority: req.wire_label().to_string(),
                });
                continue;
            };
            let (scope, max_spend, _) = declared_boundaries
                .get(&(origin_idx, req))
                .copied()
                .unwrap_or(("", None, &EMPTY_CONSUMERS));
            proofs.push(AuthorityChainProof {
                target_node: node.id.clone(),
                target_pin: pin_name.to_string(),
                authority: req,
                boundary_source: sorted_ids[origin_idx].to_string(),
                declared_scope: scope.to_string(),
                chain_steps,
                max_spend_micro_usd: max_spend,
            });
        }
    }

    proofs
}

static EMPTY_CONSUMERS: BTreeSet<String> = BTreeSet::new();

fn collect_taint_boundary_violations(
    topology: &VisualTopology,
    id_to_idx: &IdIndex<'_>,
    node_by_idx: &[&VGraphNode],
    in_pins: &PinMap<'_>,
    out_pins: &PinMap<'_>,
    errors: &mut Vec<VGraphError>,
) {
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
        if fp.taint.requires_declassifier_before(tp.taint)
            && !node_by_idx[dst].kind.allows_declassification()
        {
            errors.push(VGraphError::TaintEscalation {
                edge_id: edge.id.clone(),
                from_taint: fp.taint.wire_label().to_string(),
                to_taint: tp.taint.wire_label().to_string(),
            });
        }
    }
}

fn compute_barrier_topological_order(
    sorted_ids: &[&str],
    barrier_adj: &[Vec<usize>],
) -> Vec<String> {
    let n = sorted_ids.len();
    let mut in_deg = vec![0usize; n];
    for nbrs in barrier_adj {
        for &dst in nbrs {
            in_deg[dst] += 1;
        }
    }
    let mut ready: BTreeSet<usize> = in_deg
        .iter()
        .enumerate()
        .filter_map(|(i, &d)| if d == 0 { Some(i) } else { None })
        .collect();
    let mut order = Vec::with_capacity(n);
    while let Some(curr) = ready.pop_first() {
        order.push(sorted_ids[curr].to_string());
        for &dst in &barrier_adj[curr] {
            in_deg[dst] = in_deg[dst].saturating_sub(1);
            if in_deg[dst] == 0 {
                ready.insert(dst);
            }
        }
    }
    order
}
