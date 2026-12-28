//! Visual Capability Topology verification (`graph-check`) and read-only inspector
//! projection (`graph-export`) for AEP 2.9 Workspaces (`AEP-WKSP-001`, Wave 2 of `IMPL-PLAT-081`).
//!
//! Unifies `aep-workspaces.gap`, per-workspace `workspace.gap`, rootless gVisor CAW
//! `SandboxPlan` mount/egress rules, `AEP-Components/vgraph-ir` MIMO pin graphs and
//! `workspace-ledger.jsonl` verified-tree SHA-256 digests strictly inside the immutable
//! `open -> scan -> verify -> promote` lifecycle with zero private dependencies.

use crate::check::open_regular_readonly_nofollow;
use crate::ledger::{
    compute_tree_digest, list_records, load_record, read_and_verify_ledger, WorkRecord, WorkState,
    GENESIS_HASH,
};
use crate::manifest::{load_topology, LoadedTopology};
use crate::{Result, WorkspaceError};
use aep_vgraph_ir::{
    parse_topology_gap, verify_topology, AuthorityKind, BoundaryCapability, CanvasCoordinate,
    EdgeCapabilityMeta, NodeExecutionBudget, NodePinInterface, PinDataType, PinEndpoint, PinMode,
    PinSpec, TaintLevel, TopologyHeader, VGraphEdge, VGraphNode, VGraphNodeKind, VerifiedTopology,
    VisualTopology, VGRAPH_FORMAT, VGRAPH_KIND, VGRAPH_SCHEMA_ID,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;

/// Canonical read-only projection schema consumed by the static 2D visual capability inspector.
pub const WORKSPACE_GRAPH_PROJECTION_SCHEMA: &str = "aep.workspace.vgraph-projection.v1";

/// Diagnostic summary returned by `aep-workspace graph-check`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceGraphCheckReport {
    pub verified: VerifiedTopology,
    pub counts: [usize; 4],
    pub ledger_tip_digest: String,
    pub passed: bool,
    pub findings: Vec<String>,
}

impl WorkspaceGraphCheckReport {
    pub const fn workspace_count(&self) -> usize {
        self.counts[0]
    }
    pub const fn active_sessions(&self) -> usize {
        self.counts[1]
    }
    pub const fn ledger_entries_verified(&self) -> usize {
        self.counts[2]
    }
    pub const fn stale_verified_sessions(&self) -> usize {
        self.counts[3]
    }
}

/// Run unified workspace visual capability topology checks (`aep-workspace graph-check`).
pub fn check_workspace_graph(
    root: &Path,
    topology_file: Option<&Path>,
) -> Result<WorkspaceGraphCheckReport> {
    let loaded = load_topology(root)?;
    let ledger_dir = Path::new(&loaded.topology.ledger_dir);
    let ledger_entries = read_and_verify_ledger(ledger_dir)?;
    let ledger_tip_digest = ledger_entries
        .last()
        .map(|e| e.entry_hash.clone())
        .unwrap_or_else(|| GENESIS_HASH.to_string());

    let records = list_records(ledger_dir)?;
    let active_records: Vec<&WorkRecord> = records.iter().filter(|r| r.state.is_active()).collect();
    let mut findings = Vec::new();
    let mut stale_verified_sessions = 0usize;

    for rec in &active_records {
        if let Some(expected_digest) = rec.last_verify_digest.as_deref() {
            let tree = Path::new(&rec.tree_path);
            if tree.exists() {
                let current = compute_tree_digest(tree)?;
                if current != expected_digest {
                    stale_verified_sessions += 1;
                    findings.push(format!(
                        "work session '{}' tree mutated after verify (stale verified digest)",
                        rec.work_id
                    ));
                }
            }
        }
    }

    let raw_topo = match topology_file {
        Some(path) => load_gap_topology_file(path)?,
        None => synthesize_workspace_topology(&loaded),
    };

    let verified = verify_topology(&raw_topo).map_err(|err| {
        WorkspaceError::PolicyDenied(format!("visual capability topology denied: {err}"))
    })?;

    let passed = findings.is_empty() && verified.barrier_deadlock_free;
    Ok(WorkspaceGraphCheckReport {
        counts: [
            loaded.workspaces.len(),
            active_records.len(),
            ledger_entries.len(),
            stale_verified_sessions,
        ],
        verified,
        ledger_tip_digest,
        passed,
        findings,
    })
}

/// Emit a read-only 2D Visual Capability Inspector JSON projection (`aep-workspace graph-export`).
pub fn export_workspace_graph_projection(
    root: &Path,
    topology_file: Option<&Path>,
) -> Result<Value> {
    let loaded = load_topology(root)?;
    let ledger_dir = Path::new(&loaded.topology.ledger_dir);
    let ledger_entries = read_and_verify_ledger(ledger_dir)?;
    let ledger_tip_digest = ledger_entries
        .last()
        .map(|e| e.entry_hash.clone())
        .unwrap_or_else(|| GENESIS_HASH.to_string());

    let records = list_records(ledger_dir)?;
    let active_records: Vec<&WorkRecord> = records.iter().filter(|r| r.state.is_active()).collect();
    for rec in &active_records {
        if let Some(expected) = rec.last_verify_digest.as_deref() {
            let tree = Path::new(&rec.tree_path);
            if tree.exists() && compute_tree_digest(tree)? != expected {
                return Err(WorkspaceError::VerifyFailed(format!(
                    "stale verified digest on active work session '{}'; re-run verify",
                    rec.work_id
                )));
            }
        }
    }

    let raw_topo = match topology_file {
        Some(path) => load_gap_topology_file(path)?,
        None => synthesize_workspace_topology(&loaded),
    };
    let verified = verify_topology(&raw_topo).map_err(|err| {
        WorkspaceError::PolicyDenied(format!("visual capability topology denied: {err}"))
    })?;

    Ok(build_inspector_projection_value(
        &loaded,
        &verified,
        &active_records,
        &ledger_tip_digest,
    ))
}

/// Enforce immutable `open -> scan -> verify -> promote` gating for visual topology edits.
pub fn verify_topology_promote_gate(
    root: &Path,
    work_id: &str,
    topology_rel_path: &str,
) -> Result<String> {
    let loaded = load_topology(root)?;
    let ledger_dir = Path::new(&loaded.topology.ledger_dir);
    let _entries = read_and_verify_ledger(ledger_dir)?;
    let rec = load_record(ledger_dir, work_id)?;

    if !rec.state.is_active() {
        return Err(WorkspaceError::PolicyDenied(format!(
            "work session '{work_id}' is not active"
        )));
    }
    if rec.last_scan_id.is_none() {
        return Err(WorkspaceError::PolicyDenied(format!(
            "work session '{work_id}' bypassed scan; run aep-workspace scan before promote"
        )));
    }
    let Some(verified_digest) = rec.last_verify_digest.as_deref() else {
        return Err(WorkspaceError::VerifyFailed(format!(
            "work session '{work_id}' bypassed verify; run aep-workspace verify before promote"
        )));
    };
    if rec.state != WorkState::Verified {
        return Err(WorkspaceError::VerifyFailed(format!(
            "work session '{work_id}' state {:?} is not Verified",
            rec.state
        )));
    }

    let tree_dir = Path::new(&rec.tree_path);
    let live_digest = compute_tree_digest(tree_dir)?;
    if live_digest != verified_digest {
        return Err(WorkspaceError::VerifyFailed(format!(
            "stale verified digest on '{work_id}': draft tree mutated after verify"
        )));
    }

    let topo_path = tree_dir.join(topology_rel_path);
    let parsed = load_gap_topology_file(&topo_path)?;
    let verified = verify_topology(&parsed).map_err(|err| {
        WorkspaceError::PolicyDenied(format!(
            "visual topology '{}' failed static verification: {err}",
            topology_rel_path
        ))
    })?;
    Ok(verified.digest)
}

/// Scan a draft working tree for any Visual GAP (`gap.aep.vgraph.v1`) `.gap` files and
/// verify every discovered topology before `aep-workspace promote` lands changes.
pub fn verify_draft_visual_topologies(tree_dir: &Path) -> Result<usize> {
    if !tree_dir.exists() {
        return Ok(0);
    }
    let mut stack = vec![tree_dir.to_path_buf()];
    let mut verified_count = 0usize;
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir).map_err(|source| WorkspaceError::Io {
            path: dir.display().to_string(),
            source,
        })?;
        for entry in entries {
            let entry = entry.map_err(|source| WorkspaceError::Io {
                path: dir.display().to_string(),
                source,
            })?;
            let path = entry.path();
            let ftype = entry.file_type().map_err(|source| WorkspaceError::Io {
                path: path.display().to_string(),
                source,
            })?;
            if ftype.is_symlink() {
                continue;
            }
            if ftype.is_dir() {
                if path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n == ".git" || n == "target" || n == "node_modules")
                {
                    continue;
                }
                stack.push(path);
                continue;
            }
            if ftype.is_file() && path.extension().and_then(|s| s.to_str()) == Some("gap") {
                let mut file = open_regular_readonly_nofollow(&path)?;
                let mut raw = String::new();
                file.read_to_string(&mut raw)
                    .map_err(|source| WorkspaceError::Io {
                        path: path.display().to_string(),
                        source,
                    })?;
                let is_vgraph = raw
                    .lines()
                    .take(12)
                    .any(|line| line.trim() == format!("schema_id: {VGRAPH_SCHEMA_ID}"));
                if !is_vgraph {
                    continue;
                }
                let parsed = parse_topology_gap(&raw).map_err(|err| {
                    WorkspaceError::PolicyDenied(format!(
                        "visual topology '{}' failed parse gate before promote: {err}",
                        path.display()
                    ))
                })?;
                let _ = verify_topology(&parsed).map_err(|err| {
                    WorkspaceError::PolicyDenied(format!(
                        "visual topology '{}' failed static verification before promote: {err}",
                        path.display()
                    ))
                })?;
                verified_count += 1;
            }
        }
    }
    Ok(verified_count)
}

fn load_gap_topology_file(path: &Path) -> Result<VisualTopology> {
    let mut file = open_regular_readonly_nofollow(path)?;
    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .map_err(|source| WorkspaceError::Io {
            path: path.display().to_string(),
            source,
        })?;
    parse_topology_gap(&raw).map_err(|err| WorkspaceError::Manifest {
        path: path.display().to_string(),
        detail: err.to_string(),
    })
}

fn synthesize_workspace_topology(loaded: &LoadedTopology) -> VisualTopology {
    let mut workspace_spends: Vec<(&String, u64)> = Vec::with_capacity(loaded.workspaces.len());
    let mut total_ws_spend = 0u64;
    for (ws_id, (_, ws)) in &loaded.workspaces {
        let spend_micro = ws
            .lanes
            .values()
            .next()
            .map(|l| l.time_limit_secs.saturating_mul(1_000).max(200_000))
            .unwrap_or(500_000);
        total_ws_spend = total_ws_spend.saturating_add(spend_micro);
        workspace_spends.push((ws_id, spend_micro));
    }
    let boundary_ceiling = total_ws_spend.saturating_add(500_000).max(2_500_000);

    let boundaries = vec![BoundaryCapability {
        source_node: "caw-boundary".to_string(),
        authority: AuthorityKind::FILESYSTEM,
        scope: loaded.root.display().to_string(),
        allowed_scopes: vec![loaded.root.display().to_string()],
        allowed_consumers: BTreeSet::new(),
        max_spend_micro_usd: Some(boundary_ceiling),
        lease_window_bounds: None,
    }];

    let mut nodes = vec![VGraphNode {
        id: "caw-boundary".to_string(),
        kind: VGraphNodeKind::BOUNDARY_SOURCE,
        component_ref: Some("aep:caw/sandbox-plan".to_string()),
        macro_name: None,
        capability_binding: None,
        budget: NodeExecutionBudget {
            fuel_limit: None,
            max_iterations: None,
            spend_cap_micro_usd: Some(boundary_ceiling),
            enforce_strict_fuel: false,
            max_memory_pages: 0,
        },
        interface: NodePinInterface {
            inputs: Vec::new(),
            outputs: vec![PinSpec {
                name: "fs_cap".to_string(),
                data_type: PinDataType::CAPABILITY,
                mode: PinMode::BARRIER,
                taint: TaintLevel::INTERNAL,
                authority: AuthorityKind::FILESYSTEM,
                multiplicity_bounds: (0, 64),
            }],
            required_authorities: Vec::new(),
            wit_imports: Vec::new(),
            required_authority_mask: 0,
            barrier_input_slots: 0,
        },
        position: CanvasCoordinate {
            xy: [70, 120],
            layer_band: 2,
            tier2_visible: true,
        },
        governance_tags: BTreeSet::new(),
    }];

    let mut edges = Vec::new();
    let mut y_offset = 100i32;

    for (ws_id, spend_micro) in workspace_spends {
        let node_id = format!("ws-{ws_id}");

        nodes.push(VGraphNode {
            id: node_id.clone(),
            kind: VGraphNodeKind::LEAF_NODELET,
            component_ref: Some(format!("workspace:{ws_id}")),
            macro_name: None,
            capability_binding: None,
            budget: NodeExecutionBudget {
                fuel_limit: Some(500_000),
                max_iterations: None,
                spend_cap_micro_usd: Some(spend_micro),
                enforce_strict_fuel: true,
                max_memory_pages: 256,
            },
            interface: NodePinInterface {
                inputs: vec![PinSpec {
                    name: "fs_cap".to_string(),
                    data_type: PinDataType::CAPABILITY,
                    mode: PinMode::BARRIER,
                    taint: TaintLevel::INTERNAL,
                    authority: AuthorityKind::FILESYSTEM,
                    multiplicity_bounds: (0, 64),
                }],
                outputs: vec![PinSpec {
                    name: "verified_tree".to_string(),
                    data_type: PinDataType::RECEIPT,
                    mode: PinMode::BARRIER,
                    taint: TaintLevel::INTERNAL,
                    authority: AuthorityKind::NONE,
                    multiplicity_bounds: (0, 64),
                }],
                required_authorities: vec![AuthorityKind::FILESYSTEM],
                wit_imports: vec!["aep:vgraph/clock@1.0.0".to_string()],
                required_authority_mask: AuthorityKind::FILESYSTEM.authority_bit(),
                barrier_input_slots: 1,
            },
            position: CanvasCoordinate {
                xy: [360, y_offset],
                layer_band: 1,
                tier2_visible: true,
            },
            governance_tags: BTreeSet::new(),
        });

        edges.push(VGraphEdge {
            id: format!("e-cap-{ws_id}"),
            source: PinEndpoint {
                node: "caw-boundary".to_string(),
                pin: "fs_cap".to_string(),
                is_input: false,
            },
            target: PinEndpoint {
                node: node_id.clone(),
                pin: "fs_cap".to_string(),
                is_input: true,
            },
            meta: EdgeCapabilityMeta {
                linear_capability: false,
                raw_http: false,
                requires_declassification: false,
                capability_lease_id: None,
                policy_label: Some(format!("workspace:{ws_id}=isolated")),
                weight_priority: 0,
            },
        });
        y_offset = y_offset.saturating_add(130);
    }

    let sink_inputs: Vec<PinSpec> = loaded
        .workspaces
        .keys()
        .map(|ws_id| PinSpec {
            name: format!("in_{ws_id}"),
            data_type: PinDataType::RECEIPT,
            mode: PinMode::BARRIER,
            taint: TaintLevel::INTERNAL,
            authority: AuthorityKind::NONE,
            multiplicity_bounds: (0, 64),
        })
        .collect();

    nodes.push(VGraphNode {
        id: "ledger-sink".to_string(),
        kind: VGraphNodeKind::BOUNDARY_SINK,
        component_ref: Some("aep:workspaces/ledger".to_string()),
        macro_name: None,
        capability_binding: None,
        budget: NodeExecutionBudget {
            fuel_limit: Some(150_000),
            max_iterations: None,
            spend_cap_micro_usd: Some(100_000),
            enforce_strict_fuel: true,
            max_memory_pages: 128,
        },
        interface: NodePinInterface {
            inputs: sink_inputs,
            outputs: Vec::new(),
            required_authorities: Vec::new(),
            wit_imports: Vec::new(),
            required_authority_mask: 0,
            barrier_input_slots: u16::try_from(loaded.workspaces.len()).unwrap_or(1),
        },
        position: CanvasCoordinate {
            xy: [780, 180],
            layer_band: 2,
            tier2_visible: true,
        },
        governance_tags: BTreeSet::new(),
    });

    for ws_id in loaded.workspaces.keys() {
        edges.push(VGraphEdge {
            id: format!("e-ledger-{ws_id}"),
            source: PinEndpoint {
                node: format!("ws-{ws_id}"),
                pin: "verified_tree".to_string(),
                is_input: false,
            },
            target: PinEndpoint {
                node: "ledger-sink".to_string(),
                pin: format!("in_{ws_id}"),
                is_input: true,
            },
            meta: EdgeCapabilityMeta {
                linear_capability: false,
                raw_http: false,
                requires_declassification: false,
                capability_lease_id: None,
                policy_label: None,
                weight_priority: 0,
            },
        });
    }

    VisualTopology {
        header: TopologyHeader {
            schema_id: VGRAPH_SCHEMA_ID.to_string(),
            kind: VGRAPH_KIND.to_string(),
            format: VGRAPH_FORMAT.to_string(),
            topology_id: "aep-workspaces-unified".to_string(),
            version: "2.9.0".to_string(),
            schema_semver: [2, 9, 0],
            spec_anchor_prefix: [0xa8, 0xab, 0x81, 0x2b, 0x52, 0x00, 0x8c, 0x8e],
            json_prohibited: true,
            cleanroom_firewall_active: true,
            header_annotations: BTreeMap::new(),
        },
        boundaries,
        macros: BTreeMap::new(),
        nodes,
        edges,
    }
}

fn build_inspector_projection_value(
    loaded: &LoadedTopology,
    verified: &VerifiedTopology,
    active_records: &[&WorkRecord],
    ledger_tip_digest: &str,
) -> Value {
    let first_ws = loaded
        .workspaces
        .keys()
        .next()
        .cloned()
        .unwrap_or_else(|| "default".to_string());
    let first_lane = loaded
        .workspaces
        .values()
        .next()
        .and_then(|(_, ws)| ws.lanes.keys().next().cloned())
        .unwrap_or_else(|| "dev".to_string());

    let any_verified = active_records
        .iter()
        .any(|r| r.state == WorkState::Verified);
    let any_scanned = active_records
        .iter()
        .any(|r| r.last_scan_id.is_some() || r.state == WorkState::Verified);
    let any_open = !active_records.is_empty();

    let mut total_spend_micro = 0u64;
    let nodes: Vec<Value> = verified
        .topology
        .nodes
        .iter()
        .enumerate()
        .map(|(idx, n)| {
            let spend_micro = n.budget.spend_cap_micro_usd.unwrap_or(0);
            total_spend_micro = total_spend_micro.saturating_add(spend_micro);
            let x = if n.position.xy[0] == 0 {
                70 + i32::try_from(idx).unwrap_or(0) * 240
            } else {
                n.position.xy[0]
            };
            let y = if n.position.xy[1] == 0 {
                140
            } else {
                n.position.xy[1]
            };
            let zone = if n.kind == VGraphNodeKind::BOUNDARY_SOURCE {
                "boundary"
            } else if n.kind == VGraphNodeKind::BOUNDARY_SINK {
                "sink"
            } else {
                "caw"
            };
            let inputs: Vec<Value> = n
                .interface
                .inputs
                .iter()
                .map(|p| {
                    json!({
                        "name": p.name,
                        "dataType": p.data_type.wire_label(),
                        "mode": p.mode.wire_label(),
                        "taint": p.taint.wire_label(),
                    })
                })
                .collect();
            let outputs: Vec<Value> = n
                .interface
                .outputs
                .iter()
                .map(|p| {
                    json!({
                        "name": p.name,
                        "dataType": p.data_type.wire_label(),
                        "mode": p.mode.wire_label(),
                        "taint": p.taint.wire_label(),
                    })
                })
                .collect();
            json!({
                "id": n.id,
                "title": n.component_ref.as_deref().unwrap_or(&n.id),
                "kind": n.kind.wire_label(),
                "zone": zone,
                "x": x,
                "y": y,
                "fuelUnits": n.budget.fuel_limit.unwrap_or(0) / 1_000,
                "spendCapUsd": (spend_micro as f64) / 1_000_000.0,
                "sandboxNote": format!(
                    "Verified {} inside rootless gVisor workspace boundary",
                    n.kind.wire_label()
                ),
                "inputs": inputs,
                "outputs": outputs,
            })
        })
        .collect();

    let edges: Vec<Value> = verified
        .topology
        .edges
        .iter()
        .map(|e| {
            let wire_kind = match lookup_input_pin_mode(
                &verified.topology.nodes,
                &e.target.node,
                &e.target.pin,
            ) {
                Some((dt, _)) if dt == PinDataType::CAPABILITY => "capability",
                Some((_, mode)) if mode == PinMode::STREAM => "stream",
                _ => "barrier",
            };
            json!({
                "id": e.id,
                "fromNode": e.source.node,
                "fromPin": e.source.pin,
                "toNode": e.target.node,
                "toPin": e.target.pin,
                "wireKind": wire_kind,
            })
        })
        .collect();

    let sandbox_rules = collect_sandbox_plan_rules(loaded);

    json!({
        "schemaId": WORKSPACE_GRAPH_PROJECTION_SCHEMA,
        "topologyId": verified.topology.header.topology_id,
        "workspaceId": first_ws,
        "lane": first_lane,
        "gateStatus": if verified.barrier_deadlock_free { "Verified and sealed" } else { "Denied" },
        "barrierDeadlockFree": verified.barrier_deadlock_free,
        "ambientAuthorityClean": true,
        "spendCeilingUsd": (total_spend_micro as f64) / 1_000_000.0,
        "verifiedVgraphDigest": verified.digest,
        "ledgerTipDigest": ledger_tip_digest,
        "lifecycleStages": [
            { "stage": "open", "state": if any_open { "Complete" } else { "Ready" } },
            { "stage": "scan", "state": if any_scanned { "Complete" } else { "Pending" } },
            { "stage": "verify", "state": if any_verified { "Complete" } else { "Pending" } },
            { "stage": "promote", "state": if any_verified { "Ready for promotion" } else { "Blocked until verified" } },
        ],
        "sandboxRules": sandbox_rules,
        "nodes": nodes,
        "edges": edges,
    })
}

fn lookup_input_pin_mode(
    nodes: &[VGraphNode],
    node_id: &str,
    pin_name: &str,
) -> Option<(PinDataType, PinMode)> {
    let node = nodes.iter().find(|n| n.id == node_id)?;
    node.interface
        .inputs
        .iter()
        .find(|p| p.name == pin_name)
        .map(|p| (p.data_type, p.mode))
}

fn collect_sandbox_plan_rules(loaded: &LoadedTopology) -> Vec<Value> {
    let mut rules = vec![
        json!({ "label": "CAW policy configuration", "scope": loaded.topology.caw_config }),
        json!({ "label": "Base Node dock", "scope": loaded.topology.dock_socket }),
        json!({ "label": "WASI host filesystem", "scope": "Denied at compile time" }),
        json!({ "label": "WASI raw sockets", "scope": "Denied at compile time" }),
    ];

    for (ws_id, (_, ws)) in &loaded.workspaces {
        for (lane_name, lane) in &ws.lanes {
            rules.push(json!({
                "label": format!("CAW profile {ws_id} {lane_name}"),
                "scope": lane.caw_profile,
            }));
        }
    }

    let caw_path = Path::new(&loaded.topology.caw_config);
    if caw_path.is_file() {
        if let Ok(file) = open_regular_readonly_nofollow(caw_path) {
            let mut buf = String::new();
            let mut bounded = file.take(65_536);
            if bounded.read_to_string(&mut buf).is_ok() {
                for line in buf.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    if let Some((key, val)) = trimmed.split_once('=') {
                        let k = key.trim();
                        if k == "egress" || k == "mount" || k == "readonly_mount" || k == "network"
                        {
                            rules.push(json!({
                                "label": format!("SandboxPlan {k}"),
                                "scope": val.trim().trim_matches('"'),
                            }));
                        }
                    }
                }
            }
        }
    }

    rules
}
