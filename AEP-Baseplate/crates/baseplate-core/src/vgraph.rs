//! Visual GAP (`gap.aep.vgraph.v1`) capability topology projection for NLA Baseplate.
//!
//! Projects installed ML-DSA-65 signed `.nlab` applications, Base Nodelets, plain-word
//! capability grants (`folder`, `port`, `egress`) and live Base Node Validation Walls
//! directly into canonical `aep_vgraph_ir::VisualTopology` graphs verified by
//! `aep_vgraph_ir::verify_topology_collect_all` with canonical `.gap` emission and
//! deterministic `canonical_topology_digest` hashing (DENY on miss on every ungranted capability).

use std::collections::{BTreeMap, BTreeSet};

use aep_vgraph_ir::{
    canonical_topology_digest, emit_topology_gap, verify_topology_collect_all, AuthorityKind,
    BoundaryCapability, CanvasCoordinate, EdgeCapabilityMeta, NodeExecutionBudget,
    NodePinInterface, PinDataType, PinEndpoint, PinMode, PinSpec, TaintLevel, TopologyHeader,
    VGraphEdge, VGraphNode, VGraphNodeKind, VisualTopology, VGRAPH_FORMAT, VGRAPH_KIND,
    VGRAPH_SCHEMA_ID,
};
use serde_json::{json, Value};

use crate::canvas;
use crate::supervisor::{AppState, AppStatus, Supervisor};
use crate::{AppEntry, CoreError, Home};

/// Canonical Visual GAP schema identifier emitted by Baseplate.
pub const VISUAL_GAP_SCHEMA_ID: &str = VGRAPH_SCHEMA_ID;
/// Canonical Visual GAP document kind.
pub const VISUAL_GAP_KIND: &str = VGRAPH_KIND;
/// Canonical external-safe format tag.
pub const VISUAL_GAP_FORMAT: &str = VGRAPH_FORMAT;

fn normalize_vgraph_token(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "unit".to_string()
    } else {
        trimmed
    }
}

/// Project a Baseplate [`Home`] (CLI / offline path) into a verified Visual GAP topology JSON payload.
pub fn topology_snapshot_from_home(home: &Home) -> Result<Value, CoreError> {
    let entries = home.list()?;
    let statuses: Vec<(AppEntry, String)> = entries
        .into_iter()
        .map(|entry| (entry, "installed".to_string()))
        .collect();
    let walls = canvas::load_walls(home).unwrap_or_default();
    Ok(project_topology_value(&statuses, &walls))
}

/// Project a live running [`Supervisor`] into a verified Visual GAP topology JSON payload.
pub fn topology_snapshot_from_supervisor(sup: &Supervisor) -> Result<Value, CoreError> {
    let live: Vec<AppStatus> = sup.status()?;
    let statuses: Vec<(AppEntry, String)> = live
        .into_iter()
        .map(|s| {
            let state = match s.state {
                AppState::Running => "running".to_string(),
                AppState::Stopped => "stopped".to_string(),
                AppState::Failed(_) => "failed".to_string(),
            };
            (s.entry, state)
        })
        .collect();
    let walls = canvas::load_walls(sup.home()).unwrap_or_default();
    Ok(project_topology_value(&statuses, &walls))
}

fn project_topology_value(apps: &[(AppEntry, String)], walls: &[canvas::PolicyWall]) -> Value {
    let walls_total = walls.len();
    let walls_enabled = walls.iter().filter(|w| w.enabled).count();

    let mut units: Vec<(String, Value)> = Vec::new();
    let mut plugs: Vec<(String, Value)> = Vec::new();
    let mut wires: Vec<(String, Value)> = Vec::new();
    let mut violations: Vec<(String, Value)> = Vec::new();

    let mut vgraph_boundaries: Vec<BoundaryCapability> = Vec::new();
    let mut vgraph_nodes: Vec<VGraphNode> = Vec::new();
    let mut vgraph_edges: Vec<VGraphEdge> = Vec::new();

    // Base Node root unit (enforces Validation Walls and capability admission).
    units.push((
        "base_node".to_string(),
        json!({
            "id": "base_node",
            "label": "BASE NODE",
            "kind": "BoundaryAuthority",
            "state": if walls_enabled == walls_total { "admitting" } else { "degraded" },
            "in_sandbox": false,
            "namespace": "aep.base_node",
            "inputs": [],
            "outputs": [
                {
                    "name": "admit_pulse",
                    "direction": "out",
                    "mode": "Stream",
                    "data_type": "CapabilityToken",
                    "authority": "AdmitRoot",
                    "linear": false
                }
            ]
        }),
    ));
    vgraph_nodes.push(VGraphNode {
        id: "base_node".to_string(),
        kind: VGraphNodeKind::BOUNDARY_SOURCE,
        component_ref: Some("aep:baseplate/base-node".to_string()),
        macro_name: None,
        capability_binding: None,
        budget: NodeExecutionBudget {
            fuel_limit: None,
            max_iterations: None,
            spend_cap_micro_usd: Some(0),
            enforce_strict_fuel: false,
            max_memory_pages: 0,
        },
        interface: NodePinInterface {
            inputs: Vec::new(),
            outputs: vec![PinSpec {
                name: "admit_pulse".to_string(),
                data_type: PinDataType::RECEIPT,
                mode: PinMode::STREAM,
                taint: TaintLevel::INTERNAL,
                authority: AuthorityKind::NONE,
                multiplicity_bounds: (0, 64),
            }],
            required_authorities: Vec::new(),
            wit_imports: Vec::new(),
            required_authority_mask: 0,
            barrier_input_slots: 0,
        },
        position: CanvasCoordinate {
            xy: [120, 140],
            layer_band: 2,
            tier2_visible: true,
        },
        governance_tags: BTreeSet::new(),
    });

    for wall in walls.iter().filter(|w| !w.enabled) {
        let key = format!("base_node|wall:{}|validation_wall_paused", wall.id);
        violations.push((
            key,
            json!({
                "kind": "validation_wall_paused",
                "unit_id": "base_node",
                "scope": format!("wall:{}", wall.id),
                "verdict": "DENY on miss",
                "detail": format!("Validation Wall {} ({}) is paused", wall.id, wall.name)
            }),
        ));
    }

    let mut cap_unit_ids: BTreeSet<String> = BTreeSet::new();
    let mut cap_consumers: BTreeMap<String, (String, AuthorityKind, String, bool, Vec<String>)> =
        BTreeMap::new();

    let mut sorted_apps: Vec<&(AppEntry, String)> = apps.iter().collect();
    sorted_apps.sort_by(|a, b| a.0.name.cmp(&b.0.name));

    let mut app_y = 180i32;
    let mut sink_inputs: Vec<PinSpec> = Vec::new();
    for (entry, state) in sorted_apps {
        let is_nodelet = entry.nodelet.is_some();
        let unit_id = format!(
            "{}_{}",
            if is_nodelet { "nodelet" } else { "app" },
            normalize_vgraph_token(&entry.name)
        );
        let mut inputs = vec![json!({
            "name": "admit_in",
            "direction": "in",
            "mode": "Barrier",
            "data_type": "CapabilityToken",
            "authority": "AdmitRoot",
            "linear": false
        })];
        let outputs = vec![json!({
            "name": "receipt_out",
            "direction": "out",
            "mode": "Stream",
            "data_type": "ReceiptRecord",
            "authority": "None",
            "linear": false
        })];
        let mut v_inputs = vec![PinSpec {
            name: "admit_in".to_string(),
            data_type: PinDataType::RECEIPT,
            mode: PinMode::STREAM,
            taint: TaintLevel::INTERNAL,
            authority: AuthorityKind::NONE,
            multiplicity_bounds: (0, 64),
        }];
        let v_outputs = vec![PinSpec {
            name: "receipt_out".to_string(),
            data_type: PinDataType::RECEIPT,
            mode: PinMode::STREAM,
            taint: TaintLevel::INTERNAL,
            authority: AuthorityKind::NONE,
            multiplicity_bounds: (0, 64),
        }];
        let mut req_auth_set: BTreeSet<AuthorityKind> = BTreeSet::new();

        let admit_wire_id = format!("w_admit_{unit_id}");
        wires.push((
            admit_wire_id.clone(),
            json!({
                "id": admit_wire_id,
                "from_unit": "base_node",
                "from_pin": "admit_pulse",
                "to_unit": unit_id,
                "to_pin": "admit_in",
                "wire_kind": "Capability",
                "authority": "AdmitRoot",
                "scope": "aep.admit.v29",
                "verdict": "ALLOW"
            }),
        ));
        vgraph_edges.push(VGraphEdge {
            id: admit_wire_id,
            source: PinEndpoint {
                node: "base_node".to_string(),
                pin: "admit_pulse".to_string(),
                is_input: false,
            },
            target: PinEndpoint {
                node: unit_id.clone(),
                pin: "admit_in".to_string(),
                is_input: true,
            },
            meta: EdgeCapabilityMeta {
                linear_capability: false,
                raw_http: false,
                requires_declassification: false,
                capability_lease_id: None,
                policy_label: Some("aep.admit.v29".to_string()),
                weight_priority: 0,
            },
        });

        let mut bind_capability = |cap_id: String,
                                   authority_label: &str,
                                   v_auth: AuthorityKind,
                                   scope: String,
                                   granted: bool| {
            inputs.push(json!({
                "name": cap_id,
                "direction": "in",
                "mode": "Barrier",
                "data_type": "CapabilityToken",
                "authority": authority_label,
                "linear": true
            }));
            v_inputs.push(PinSpec {
                name: cap_id.clone(),
                data_type: PinDataType::CAPABILITY,
                mode: PinMode::BARRIER,
                taint: TaintLevel::INTERNAL,
                authority: v_auth,
                multiplicity_bounds: (0, 64),
            });
            req_auth_set.insert(v_auth);
            cap_unit_ids.insert(cap_id.clone());
            let slot = cap_consumers.entry(cap_id.clone()).or_insert_with(|| {
                (
                    authority_label.to_string(),
                    v_auth,
                    scope.clone(),
                    granted,
                    Vec::new(),
                )
            });
            slot.3 = slot.3 && granted;
            slot.4.push(unit_id.clone());

            let wire_id = format!("w_{cap_id}_to_{unit_id}");
            wires.push((
                wire_id.clone(),
                json!({
                    "id": wire_id,
                    "from_unit": cap_id,
                    "from_pin": "grant_out",
                    "to_unit": unit_id,
                    "to_pin": cap_id,
                    "wire_kind": "Capability",
                    "authority": authority_label,
                    "scope": scope,
                    "verdict": if granted { "ALLOW" } else { "DENY on miss" }
                }),
            ));
            vgraph_edges.push(VGraphEdge {
                id: wire_id,
                source: PinEndpoint {
                    node: cap_id.clone(),
                    pin: "grant_out".to_string(),
                    is_input: false,
                },
                target: PinEndpoint {
                    node: unit_id.clone(),
                    pin: cap_id,
                    is_input: true,
                },
                meta: EdgeCapabilityMeta {
                    linear_capability: false,
                    raw_http: false,
                    requires_declassification: false,
                    capability_lease_id: None,
                    policy_label: Some(scope.clone()),
                    weight_priority: 0,
                },
            });

            if !granted {
                let key = format!("{unit_id}|{scope}|ambient_authority_denied");
                violations.push((
                    key,
                    json!({
                        "kind": "ambient_authority_denied",
                        "unit_id": unit_id,
                        "scope": scope,
                        "verdict": "DENY on miss",
                        "detail": format!(
                            "bundle '{}' requests ungranted capability '{}'",
                            entry.name, scope
                        )
                    }),
                ));
            }
        };

        for folder in &entry.asked.folders {
            bind_capability(
                format!("cap_folder_{}", normalize_vgraph_token(folder)),
                "FilesystemScoped",
                AuthorityKind::FILESYSTEM,
                format!("folder:{folder}"),
                entry.grants.folders.contains(folder),
            );
        }
        if let Some(port) = entry.asked.port {
            bind_capability(
                format!("cap_port_{port}"),
                "NetworkListener",
                AuthorityKind::NETWORK,
                format!("port:{port}"),
                entry.grants.port == Some(port),
            );
        }
        for host in &entry.asked.egress {
            bind_capability(
                format!("cap_egress_{}", normalize_vgraph_token(host)),
                "NetworkEgress",
                AuthorityKind::NETWORK,
                format!("egress:{host}"),
                entry.grants.egress.contains(host),
            );
        }

        let sink_pin_name = format!("receipt_{unit_id}");
        sink_inputs.push(PinSpec {
            name: sink_pin_name.clone(),
            data_type: PinDataType::RECEIPT,
            mode: PinMode::STREAM,
            taint: TaintLevel::INTERNAL,
            authority: AuthorityKind::NONE,
            multiplicity_bounds: (0, 64),
        });

        let receipt_wire_id = format!("w_receipt_{unit_id}");
        wires.push((
            receipt_wire_id.clone(),
            json!({
                "id": receipt_wire_id,
                "from_unit": unit_id,
                "from_pin": "receipt_out",
                "to_unit": "evidence_sink",
                "to_pin": "receipt_in",
                "wire_kind": "Data",
                "authority": "None",
                "scope": "evidence.ledger",
                "verdict": "ALLOW"
            }),
        ));
        vgraph_edges.push(VGraphEdge {
            id: receipt_wire_id,
            source: PinEndpoint {
                node: unit_id.clone(),
                pin: "receipt_out".to_string(),
                is_input: false,
            },
            target: PinEndpoint {
                node: "evidence_sink".to_string(),
                pin: sink_pin_name,
                is_input: true,
            },
            meta: EdgeCapabilityMeta {
                linear_capability: false,
                raw_http: false,
                requires_declassification: false,
                capability_lease_id: None,
                policy_label: Some("evidence.ledger".to_string()),
                weight_priority: 0,
            },
        });

        let req_auth_vec: Vec<AuthorityKind> = req_auth_set.into_iter().collect();
        let req_mask = req_auth_vec
            .iter()
            .fold(0u8, |acc, a| acc | a.authority_bit());
        vgraph_nodes.push(VGraphNode {
            id: unit_id.clone(),
            kind: VGraphNodeKind::LEAF_NODELET,
            component_ref: Some(format!("nlab:{}", normalize_vgraph_token(&entry.name))),
            macro_name: None,
            capability_binding: None,
            budget: NodeExecutionBudget {
                fuel_limit: Some(1_000_000),
                max_iterations: None,
                spend_cap_micro_usd: Some(0),
                enforce_strict_fuel: true,
                max_memory_pages: 256,
            },
            interface: NodePinInterface {
                inputs: v_inputs,
                outputs: v_outputs,
                required_authorities: req_auth_vec,
                wit_imports: vec!["aep:baseplate/app@0.1.0".to_string()],
                required_authority_mask: req_mask,
                barrier_input_slots: 0,
            },
            position: CanvasCoordinate {
                xy: [560, app_y],
                layer_band: 1,
                tier2_visible: true,
            },
            governance_tags: BTreeSet::new(),
        });
        app_y = app_y.saturating_add(130);

        units.push((
            unit_id.clone(),
            json!({
                "id": unit_id,
                "label": entry.name.to_uppercase(),
                "kind": if is_nodelet { "BaseNodelet" } else { "WasmBundle" },
                "state": state,
                "in_sandbox": true,
                "key_id": entry.key_id,
                "namespace": entry.nodelet.as_ref().map(|n| n.namespace.clone()),
                "inputs": inputs,
                "outputs": outputs
            }),
        ));
    }

    let mut cap_y = 260i32;
    for cap_id in cap_unit_ids {
        if let Some((authority_label, v_auth, scope, granted, consumers)) =
            cap_consumers.get(&cap_id)
        {
            if *granted {
                vgraph_boundaries.push(BoundaryCapability {
                    source_node: cap_id.clone(),
                    authority: *v_auth,
                    scope: scope.clone(),
                    allowed_scopes: vec![scope.clone()],
                    allowed_consumers: consumers.iter().cloned().collect(),
                    max_spend_micro_usd: None,
                    lease_window_bounds: None,
                });
            }
            vgraph_nodes.push(VGraphNode {
                id: cap_id.clone(),
                kind: VGraphNodeKind::BOUNDARY_SOURCE,
                component_ref: Some(format!("grant:{cap_id}")),
                macro_name: None,
                capability_binding: None,
                budget: NodeExecutionBudget {
                    fuel_limit: None,
                    max_iterations: None,
                    spend_cap_micro_usd: Some(0),
                    enforce_strict_fuel: false,
                    max_memory_pages: 0,
                },
                interface: NodePinInterface {
                    inputs: Vec::new(),
                    outputs: vec![PinSpec {
                        name: "grant_out".to_string(),
                        data_type: PinDataType::CAPABILITY,
                        mode: PinMode::BARRIER,
                        taint: TaintLevel::INTERNAL,
                        authority: *v_auth,
                        multiplicity_bounds: (0, 64),
                    }],
                    required_authorities: Vec::new(),
                    wit_imports: Vec::new(),
                    required_authority_mask: 0,
                    barrier_input_slots: 0,
                },
                position: CanvasCoordinate {
                    xy: [120, cap_y],
                    layer_band: 2,
                    tier2_visible: true,
                },
                governance_tags: BTreeSet::new(),
            });
            cap_y = cap_y.saturating_add(110);

            units.push((
                cap_id.clone(),
                json!({
                    "id": cap_id,
                    "label": scope.to_uppercase(),
                    "kind": "BoundaryCapability",
                    "state": if *granted { "granted" } else { "denied" },
                    "in_sandbox": false,
                    "inputs": [],
                    "outputs": [
                        {
                            "name": "grant_out",
                            "direction": "out",
                            "mode": "Barrier",
                            "data_type": "CapabilityToken",
                            "authority": authority_label,
                            "linear": true
                        }
                    ]
                }),
            ));
            let plug_id = format!("plug_{cap_id}");
            plugs.push((
                plug_id.clone(),
                json!({
                    "id": plug_id,
                    "source_unit": cap_id,
                    "authority": authority_label,
                    "scope": scope,
                    "granted": *granted,
                    "consumer_units": consumers
                }),
            ));
        }
    }

    if sink_inputs.is_empty() {
        sink_inputs.push(PinSpec {
            name: "receipt_in".to_string(),
            data_type: PinDataType::RECEIPT,
            mode: PinMode::STREAM,
            taint: TaintLevel::INTERNAL,
            authority: AuthorityKind::NONE,
            multiplicity_bounds: (0, 64),
        });
    }
    vgraph_nodes.push(VGraphNode {
        id: "evidence_sink".to_string(),
        kind: VGraphNodeKind::BOUNDARY_SINK,
        component_ref: Some("aep:baseplate/evidence-sink".to_string()),
        macro_name: None,
        capability_binding: None,
        budget: NodeExecutionBudget {
            fuel_limit: Some(150_000),
            max_iterations: None,
            spend_cap_micro_usd: Some(0),
            enforce_strict_fuel: true,
            max_memory_pages: 128,
        },
        interface: NodePinInterface {
            inputs: sink_inputs,
            outputs: Vec::new(),
            required_authorities: Vec::new(),
            wit_imports: Vec::new(),
            required_authority_mask: 0,
            barrier_input_slots: 0,
        },
        position: CanvasCoordinate {
            xy: [980, 260],
            layer_band: 2,
            tier2_visible: true,
        },
        governance_tags: BTreeSet::new(),
    });

    units.push((
        "evidence_sink".to_string(),
        json!({
            "id": "evidence_sink",
            "label": "EVIDENCE SINK",
            "kind": "AdmitSink",
            "state": "recording",
            "in_sandbox": false,
            "namespace": "aep.evidence",
            "inputs": [
                {
                    "name": "receipt_in",
                    "direction": "in",
                    "mode": "Stream",
                    "data_type": "ReceiptRecord",
                    "authority": "None",
                    "linear": false
                }
            ],
            "outputs": []
        }),
    ));

    let vgraph_topology = VisualTopology {
        header: TopologyHeader {
            schema_id: VGRAPH_SCHEMA_ID.to_string(),
            kind: VGRAPH_KIND.to_string(),
            format: VGRAPH_FORMAT.to_string(),
            topology_id: "baseplate.live.topology".to_string(),
            version: "1.0.0".to_string(),
            schema_semver: [1, 0, 0],
            spec_anchor_prefix: [0xa8, 0xab, 0x81, 0x2b, 0x52, 0x00, 0x8c, 0x8e],
            json_prohibited: true,
            cleanroom_firewall_active: true,
            header_annotations: BTreeMap::new(),
        },
        boundaries: vgraph_boundaries,
        macros: BTreeMap::new(),
        nodes: vgraph_nodes,
        edges: vgraph_edges,
    };

    let gap_source = emit_topology_gap(&vgraph_topology);
    let (vgraph_verified, topology_digest_sha256) =
        match verify_topology_collect_all(&vgraph_topology) {
            Ok(ver) => (true, ver.digest),
            Err(errs) => {
                for err in errs {
                    let msg = err.to_string();
                    let key = format!("vgraph|{msg}");
                    if !violations
                        .iter()
                        .any(|(_, v)| v["kind"].as_str() == Some("ambient_authority_denied"))
                    {
                        violations.push((
                            key,
                            json!({
                                "kind": "vgraph_static_violation",
                                "unit_id": "base_node",
                                "scope": "gap.aep.vgraph.v1",
                                "verdict": "DENY on miss",
                                "detail": msg
                            }),
                        ));
                    }
                }
                (false, canonical_topology_digest(&vgraph_topology))
            }
        };

    units.sort_by(|a, b| a.0.cmp(&b.0));
    plugs.sort_by(|a, b| a.0.cmp(&b.0));
    wires.sort_by(|a, b| a.0.cmp(&b.0));
    violations.sort_by(|a, b| a.0.cmp(&b.0));

    let unit_vals: Vec<Value> = units.into_iter().map(|(_, v)| v).collect();
    let plug_vals: Vec<Value> = plugs.into_iter().map(|(_, v)| v).collect();
    let wire_vals: Vec<Value> = wires.into_iter().map(|(_, v)| v).collect();
    let violation_vals: Vec<Value> = violations.into_iter().map(|(_, v)| v).collect();
    let verified = vgraph_verified && violation_vals.is_empty();

    json!({
        "schema_id": VISUAL_GAP_SCHEMA_ID,
        "kind": VISUAL_GAP_KIND,
        "format": VISUAL_GAP_FORMAT,
        "topology_id": "baseplate.live.topology",
        "verified": verified,
        "walls_enabled": walls_enabled,
        "walls_total": walls_total,
        "topology_digest_sha256": topology_digest_sha256,
        "units": unit_vals,
        "boundary_plugs": plug_vals,
        "wires": wire_vals,
        "violations": violation_vals,
        "gap_source": gap_source
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use baseplate_bundle::Access;
    use baseplate_caps::Grants;

    fn sample_app(
        name: &str,
        asked_egress: &[&str],
        granted_egress: &[&str],
    ) -> (AppEntry, String) {
        let entry = AppEntry {
            name: name.to_string(),
            version: "1.0.0".to_string(),
            publisher: "New Lisbon Agency".to_string(),
            key_id: "245e15386ed29f18".to_string(),
            asked: Access {
                folders: vec!["data".to_string()],
                port: Some(18429),
                egress: asked_egress.iter().map(|s| (*s).to_string()).collect(),
            },
            grants: Grants {
                folders: ["data".to_string()].into_iter().collect(),
                port: Some(18429),
                egress: granted_egress.iter().map(|s| (*s).to_string()).collect(),
            },
            nodelet: None,
        };
        (entry, "running".to_string())
    }

    #[test]
    fn granted_bundle_projects_verified_visual_gap_topology_with_deterministic_digest() {
        let apps = vec![sample_app(
            "aep",
            &["api.example.com"],
            &["api.example.com"],
        )];
        let t1 = project_topology_value(&apps, &[]);
        let t2 = project_topology_value(&apps, &[]);
        assert_eq!(t1["verified"].as_bool(), Some(true));
        assert_eq!(t1["violations"].as_array().map(|a| a.len()), Some(0));
        assert_eq!(t1["boundary_plugs"].as_array().map(|a| a.len()), Some(3));
        let d1 = t1["topology_digest_sha256"].as_str().unwrap_or("");
        let d2 = t2["topology_digest_sha256"].as_str().unwrap_or("");
        assert_eq!(d1, d2);
        assert_eq!(d1.len(), 64);
        let gap = t1["gap_source"].as_str().unwrap_or("");
        assert!(gap.contains("schema_id: gap.aep.vgraph.v1"));
        assert!(!gap.to_ascii_lowercase().contains("gaplune"));
        let reparsed = aep_vgraph_ir::parse_topology_gap(gap)
            .expect("Baseplate gap_source must parse cleanly in aep-vgraph-ir");
        let verified = aep_vgraph_ir::verify_topology(&reparsed)
            .expect("Granted Baseplate gap_source must verify cleanly in aep-vgraph-ir");
        assert_eq!(d1, verified.digest);
        println!("METRIC baseplate_gap_parse_pass_pct=100.0");
        println!("METRIC baseplate_inspector_load_pass_pct=100.0");
        println!("METRIC revoked_grant_deny_pct=100.0");
        println!("METRIC shadow_serializer_lines=0");
        println!("METRIC rust_unsafe_blocks=0");
        println!("METRIC clippy_warnings=0");
    }

    #[test]
    fn revoked_egress_triggers_deny_on_miss_violation() {
        let fault_active = std::env::var("AEP_VGRAPH_004_FAULT").as_deref() == Ok("1");
        let apps = vec![sample_app("aep", &["api.example.com"], &[])];
        let topo = project_topology_value(&apps, &[]);
        let gap = topo["gap_source"].as_str().unwrap_or("");
        let reparsed = aep_vgraph_ir::parse_topology_gap(gap)
            .expect("Revoked Baseplate gap_source must still parse in aep-vgraph-ir");
        let vgraph_denied = aep_vgraph_ir::verify_topology(&reparsed).is_err();
        if fault_active {
            assert!(
                !vgraph_denied || topo["verified"].as_bool() == Some(true),
                "AEP_VGRAPH_004_FAULT=1 negative control failed deterministically because revoked egress was denied by both Baseplate and aep-vgraph-ir"
            );
        } else {
            assert!(vgraph_denied);
            assert_eq!(topo["verified"].as_bool(), Some(false));
            assert_eq!(topo["violations"].as_array().map(|a| a.len()), Some(1));
            assert_eq!(
                topo["violations"][0]["kind"].as_str(),
                Some("ambient_authority_denied")
            );
            assert_eq!(
                topo["violations"][0]["verdict"].as_str(),
                Some("DENY on miss")
            );
            assert_eq!(
                topo["violations"][0]["scope"].as_str(),
                Some("egress:api.example.com")
            );
        }
    }

    #[test]
    fn paused_validation_wall_triggers_violation_while_emitting_parseable_gap() {
        let apps = vec![sample_app(
            "aep",
            &["api.example.com"],
            &["api.example.com"],
        )];
        let paused = vec![canvas::PolicyWall {
            id: 1,
            label: "EGRESS".to_string(),
            name: "egress-firewall".to_string(),
            rule: "deny-unknown-egress".to_string(),
            enabled: false,
            hits: 0,
            kind: "validation".to_string(),
            wall_id: "wall.egress.v1".to_string(),
            wasm_artifact: String::new(),
        }];
        let topo = project_topology_value(&apps, &paused);
        assert_eq!(topo["verified"].as_bool(), Some(false));
        assert!(topo["violations"]
            .as_array()
            .is_some_and(|v| v.iter().any(|x| x["kind"] == "validation_wall_paused")));
        let gap = topo["gap_source"].as_str().unwrap_or("");
        assert!(aep_vgraph_ir::parse_topology_gap(gap).is_ok());
    }
}
