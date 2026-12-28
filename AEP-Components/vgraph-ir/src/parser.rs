//! Strict Visual GAP (`gap.aep.vgraph.v1`) parser and canonical serializer.

use crate::digest::{scan_cleanroom_source, validate_cleanroom_identifier};
use crate::schema::{
    AuthorityKind, BoundaryCapability, CanvasCoordinate, EdgeCapabilityMeta, MacroDefinition,
    NodeExecutionBudget, NodePinInterface, PinDataType, PinEndpoint, PinMode, PinSpec, TaintLevel,
    TopologyHeader, VGraphEdge, VGraphError, VGraphNode, VGraphNodeKind, VisualTopology,
    MAX_MACRO_EXPANSION_DEPTH, VGRAPH_JSON_PROHIBITED,
};
use std::collections::{BTreeMap, BTreeSet};

/// Strictly parse a Visual GAP (`gap.aep.vgraph.v1`) topology document.
///
/// Rejects raw JSON inputs, duplicate header keys, prohibited upstream tokens and
/// unknown keys (`deny_unknown_fields`).
pub fn parse_topology_gap(input: &str) -> Result<VisualTopology, VGraphError> {
    scan_cleanroom_source(input)?;

    let trimmed = input.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return Err(VGraphError::JsonProhibited);
    }

    let mut schema_id: Option<String> = None;
    let mut kind: Option<String> = None;
    let mut format: Option<String> = None;
    let mut json_flag: Option<String> = None;
    let mut topology_id: Option<String> = None;
    let mut version: Option<String> = None;
    let mut boundaries: Vec<BoundaryCapability> = Vec::new();
    let mut macros: BTreeMap<String, MacroDefinition> = BTreeMap::new();
    let mut nodes: Vec<VGraphNode> = Vec::new();
    let mut edges: Vec<VGraphEdge> = Vec::new();
    let mut node_index: BTreeMap<String, usize> = BTreeMap::new();

    for (idx, raw_line) in input.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once(':') else {
            return Err(VGraphError::Parse {
                line: line_no,
                detail: "expected 'key: value' pair".to_string(),
            });
        };
        let key = raw_key.trim();
        let val = raw_val.trim();

        match key {
            "schema_id" => set_header_once(&mut schema_id, "schema_id", val)?,
            "kind" => set_header_once(&mut kind, "kind", val)?,
            "format" => set_header_once(&mut format, "format", val)?,
            "json" | "json_prohibited" => {
                if key == "json_prohibited" {
                    if val == "true" {
                        set_header_once(&mut json_flag, "json", VGRAPH_JSON_PROHIBITED)?;
                    } else {
                        return Err(VGraphError::JsonProhibited);
                    }
                } else {
                    set_header_once(&mut json_flag, "json", val)?;
                }
            }
            "topology_id" => set_header_once(&mut topology_id, "topology_id", val)?,
            "version" => set_header_once(&mut version, "version", val)?,
            "boundary" => boundaries.push(parse_boundary_record(val, line_no)?),
            "node" => {
                let node = parse_node_record(val, line_no)?;
                if node_index.contains_key(&node.id) {
                    return Err(VGraphError::DuplicateId {
                        kind: "node",
                        id: node.id,
                    });
                }
                let pos = nodes.len();
                node_index.insert(node.id.clone(), pos);
                nodes.push(node);
            }
            "pin_in" => {
                let (node_id, pin) = parse_pin_record(val, line_no)?;
                let Some(&pos) = node_index.get(&node_id) else {
                    return Err(VGraphError::UnknownReference {
                        kind: "node",
                        id: node_id,
                    });
                };
                nodes[pos].interface.inputs.push(pin);
            }
            "pin_out" => {
                let (node_id, pin) = parse_pin_record(val, line_no)?;
                let Some(&pos) = node_index.get(&node_id) else {
                    return Err(VGraphError::UnknownReference {
                        kind: "node",
                        id: node_id,
                    });
                };
                nodes[pos].interface.outputs.push(pin);
            }
            "edge" => edges.push(parse_edge_record(val, line_no)?),
            "macro_def" => {
                let def = parse_macro_def_record(val, line_no)?;
                if macros.contains_key(&def.name) {
                    return Err(VGraphError::DuplicateId {
                        kind: "macro",
                        id: def.name,
                    });
                }
                macros.insert(def.name.clone(), def);
            }
            "macro_pin_in" => {
                let (m_name, pin) = parse_macro_exposed_pin(val, line_no)?;
                let Some(def) = macros.get_mut(&m_name) else {
                    return Err(VGraphError::UnknownReference {
                        kind: "macro",
                        id: m_name,
                    });
                };
                def.exposed_inputs.push(pin);
            }
            "macro_pin_out" => {
                let (m_name, pin) = parse_macro_exposed_pin(val, line_no)?;
                let Some(def) = macros.get_mut(&m_name) else {
                    return Err(VGraphError::UnknownReference {
                        kind: "macro",
                        id: m_name,
                    });
                };
                def.exposed_outputs.push(pin);
            }
            "macro_node" => {
                let (m_name, node) = parse_macro_node_record(val, line_no)?;
                let Some(def) = macros.get_mut(&m_name) else {
                    return Err(VGraphError::UnknownReference {
                        kind: "macro",
                        id: m_name,
                    });
                };
                if def.nodes.iter().any(|existing| existing.id == node.id) {
                    return Err(VGraphError::DuplicateId {
                        kind: "macro_node",
                        id: format!("{m_name}.{}", node.id),
                    });
                }
                def.nodes.push(node);
            }
            "macro_node_pin_in" => {
                let (m_name, n_id, pin) = parse_macro_inner_pin(val, line_no)?;
                let Some(def) = macros.get_mut(&m_name) else {
                    return Err(VGraphError::UnknownReference {
                        kind: "macro",
                        id: m_name,
                    });
                };
                let Some(inner) = def.nodes.iter_mut().find(|n| n.id == n_id) else {
                    return Err(VGraphError::UnknownReference {
                        kind: "macro_node",
                        id: format!("{m_name}.{n_id}"),
                    });
                };
                inner.interface.inputs.push(pin);
            }
            "macro_node_pin_out" => {
                let (m_name, n_id, pin) = parse_macro_inner_pin(val, line_no)?;
                let Some(def) = macros.get_mut(&m_name) else {
                    return Err(VGraphError::UnknownReference {
                        kind: "macro",
                        id: m_name,
                    });
                };
                let Some(inner) = def.nodes.iter_mut().find(|n| n.id == n_id) else {
                    return Err(VGraphError::UnknownReference {
                        kind: "macro_node",
                        id: format!("{m_name}.{n_id}"),
                    });
                };
                inner.interface.outputs.push(pin);
            }
            "macro_edge" => {
                let (m_name, edge) = parse_macro_edge_record(val, line_no)?;
                let Some(def) = macros.get_mut(&m_name) else {
                    return Err(VGraphError::UnknownReference {
                        kind: "macro",
                        id: m_name,
                    });
                };
                def.edges.push(edge);
            }
            other => {
                return Err(VGraphError::UnknownKey {
                    line: line_no,
                    key: other.to_string(),
                });
            }
        }
    }

    let schema_id = schema_id.ok_or_else(|| VGraphError::Schema("missing schema_id".into()))?;
    let kind = kind.ok_or_else(|| VGraphError::Schema("missing kind".into()))?;
    let format = format.ok_or_else(|| VGraphError::Schema("missing format".into()))?;
    let json = json_flag.ok_or(VGraphError::JsonProhibited)?;
    if json != VGRAPH_JSON_PROHIBITED {
        return Err(VGraphError::JsonProhibited);
    }
    let topology_id =
        topology_id.ok_or_else(|| VGraphError::Schema("missing topology_id".into()))?;
    let version = version.ok_or_else(|| VGraphError::Schema("missing version".into()))?;

    Ok(VisualTopology {
        header: TopologyHeader {
            schema_id,
            kind,
            format,
            topology_id,
            version,
            schema_semver: [1, 0, 0],
            spec_anchor_prefix: [0xa8, 0xab, 0x81, 0x2b, 0x52, 0x00, 0x8c, 0x8e],
            json_prohibited: true,
            cleanroom_firewall_active: true,
            header_annotations: BTreeMap::new(),
        },
        boundaries,
        macros,
        nodes,
        edges,
    })
}

fn set_header_once(
    slot: &mut Option<String>,
    field: &'static str,
    val: &str,
) -> Result<(), VGraphError> {
    if slot.is_some() {
        return Err(VGraphError::DuplicateId {
            kind: "header_key",
            id: field.to_string(),
        });
    }
    *slot = Some(val.to_string());
    Ok(())
}

fn parse_kv_fields(raw: &str, line_no: usize) -> Result<BTreeMap<String, String>, VGraphError> {
    let mut map = BTreeMap::new();
    for segment in raw.split('|') {
        let part = segment.trim();
        if part.is_empty() {
            continue;
        }
        let Some((k, v)) = part.split_once('=') else {
            return Err(VGraphError::Parse {
                line: line_no,
                detail: format!("expected 'field=value' segment, found '{part}'"),
            });
        };
        let key = k.trim().to_string();
        if map.contains_key(&key) {
            return Err(VGraphError::Parse {
                line: line_no,
                detail: format!("duplicate inline field '{key}'"),
            });
        }
        map.insert(key, v.trim().to_string());
    }
    Ok(map)
}

fn parse_boundary_record(raw: &str, line_no: usize) -> Result<BoundaryCapability, VGraphError> {
    let mut fields = parse_kv_fields(raw, line_no)?;
    let source_node = fields
        .remove("source_node")
        .ok_or_else(|| VGraphError::Parse {
            line: line_no,
            detail: "boundary missing source_node".into(),
        })?;
    let auth_raw = fields
        .remove("authority")
        .ok_or_else(|| VGraphError::Parse {
            line: line_no,
            detail: "boundary missing authority".into(),
        })?;
    let authority = AuthorityKind::from_gap_token(&auth_raw).ok_or_else(|| VGraphError::Parse {
        line: line_no,
        detail: format!("invalid authority '{auth_raw}'"),
    })?;
    let scope = fields.remove("scope").ok_or_else(|| VGraphError::Parse {
        line: line_no,
        detail: "boundary missing scope".into(),
    })?;
    let max_spend_micro_usd = match fields.remove("max_spend_micro_usd") {
        Some(v) => Some(v.parse::<u64>().map_err(|_| VGraphError::Parse {
            line: line_no,
            detail: format!("invalid max_spend_micro_usd '{v}'"),
        })?),
        None => None,
    };
    let mut allowed_consumers = BTreeSet::new();
    if let Some(consumers_raw) = fields.remove("allowed_consumers") {
        for item in consumers_raw.split(',') {
            let trimmed = item.trim();
            if !trimmed.is_empty() {
                allowed_consumers.insert(trimmed.to_string());
            }
        }
    }
    if let Some((unknown, _)) = fields.into_iter().next() {
        return Err(VGraphError::UnknownKey {
            line: line_no,
            key: format!("boundary.{unknown}"),
        });
    }
    Ok(BoundaryCapability {
        source_node,
        authority,
        scope,
        allowed_scopes: Vec::new(),
        allowed_consumers,
        max_spend_micro_usd,
        lease_window_bounds: None,
    })
}

fn parse_node_record(raw: &str, line_no: usize) -> Result<VGraphNode, VGraphError> {
    let mut fields = parse_kv_fields(raw, line_no)?;
    let id = fields.remove("id").ok_or_else(|| VGraphError::Parse {
        line: line_no,
        detail: "node missing id".into(),
    })?;
    validate_cleanroom_identifier(&id, line_no)?;
    let kind_raw = fields.remove("kind").ok_or_else(|| VGraphError::Parse {
        line: line_no,
        detail: "node missing kind".into(),
    })?;
    let kind = VGraphNodeKind::from_gap_token(&kind_raw).ok_or_else(|| VGraphError::Parse {
        line: line_no,
        detail: format!("invalid node kind '{kind_raw}'"),
    })?;
    let component_ref = fields.remove("component_ref");
    if let Some(ref c) = component_ref {
        validate_cleanroom_identifier(c, line_no)?;
    }
    let macro_name = fields.remove("macro_name");
    let capability_binding = fields.remove("capability_binding");
    if let Some(ref b) = capability_binding {
        validate_cleanroom_identifier(b, line_no)?;
    }
    let fuel_limit = match fields.remove("fuel_limit") {
        Some(v) => Some(v.parse::<u64>().map_err(|_| VGraphError::Parse {
            line: line_no,
            detail: format!("invalid fuel_limit '{v}'"),
        })?),
        None => None,
    };
    let max_iterations = match fields.remove("max_iterations") {
        Some(v) => Some(v.parse::<usize>().map_err(|_| VGraphError::Parse {
            line: line_no,
            detail: format!("invalid max_iterations '{v}'"),
        })?),
        None => None,
    };
    let spend_cap_micro_usd = match fields.remove("spend_cap_micro_usd") {
        Some(v) => Some(v.parse::<u64>().map_err(|_| VGraphError::Parse {
            line: line_no,
            detail: format!("invalid spend_cap_micro_usd '{v}'"),
        })?),
        None => None,
    };
    let mut required_authorities = Vec::new();
    if let Some(req_raw) = fields.remove("required_authorities") {
        for item in req_raw.split(',') {
            let trimmed = item.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
                continue;
            }
            let auth =
                AuthorityKind::from_gap_token(trimmed).ok_or_else(|| VGraphError::Parse {
                    line: line_no,
                    detail: format!("invalid required authority '{trimmed}'"),
                })?;
            required_authorities.push(auth);
        }
    }
    let mut wit_imports = Vec::new();
    if let Some(wit_raw) = fields.remove("wit_imports") {
        for item in wit_raw.split(',') {
            let trimmed = item.trim();
            if !trimmed.is_empty() {
                wit_imports.push(trimmed.to_string());
            }
        }
    }
    let x = match fields.remove("x") {
        Some(v) => v.parse::<i32>().map_err(|_| VGraphError::Parse {
            line: line_no,
            detail: format!("invalid x coordinate '{v}'"),
        })?,
        None => 0,
    };
    let y = match fields.remove("y") {
        Some(v) => v.parse::<i32>().map_err(|_| VGraphError::Parse {
            line: line_no,
            detail: format!("invalid y coordinate '{v}'"),
        })?,
        None => 0,
    };
    if let Some((unknown, _)) = fields.into_iter().next() {
        return Err(VGraphError::UnknownKey {
            line: line_no,
            key: format!("node.{unknown}"),
        });
    }
    Ok(VGraphNode {
        id,
        kind,
        component_ref,
        macro_name,
        capability_binding,
        budget: NodeExecutionBudget {
            fuel_limit,
            max_iterations,
            spend_cap_micro_usd,
            enforce_strict_fuel: true,
            max_memory_pages: 256,
        },
        interface: NodePinInterface {
            inputs: Vec::new(),
            outputs: Vec::new(),
            required_authority_mask: required_authorities
                .iter()
                .fold(0u8, |acc, a| acc | a.authority_bit()),
            required_authorities,
            wit_imports,
            barrier_input_slots: 0,
        },
        position: CanvasCoordinate {
            xy: [x, y],
            layer_band: kind.architecture_tier(),
            tier2_visible: true,
        },
        governance_tags: BTreeSet::new(),
    })
}

fn parse_pin_record(raw: &str, line_no: usize) -> Result<(String, PinSpec), VGraphError> {
    let mut fields = parse_kv_fields(raw, line_no)?;
    let node_id = fields.remove("node").ok_or_else(|| VGraphError::Parse {
        line: line_no,
        detail: "pin missing node".into(),
    })?;
    let name = fields.remove("name").ok_or_else(|| VGraphError::Parse {
        line: line_no,
        detail: "pin missing name".into(),
    })?;
    let ty_raw = fields
        .remove("data_type")
        .ok_or_else(|| VGraphError::Parse {
            line: line_no,
            detail: "pin missing data_type".into(),
        })?;
    let data_type = PinDataType::from_gap_token(&ty_raw).ok_or_else(|| VGraphError::Parse {
        line: line_no,
        detail: format!("invalid pin data_type '{ty_raw}'"),
    })?;
    let mode_raw = fields.remove("mode").ok_or_else(|| VGraphError::Parse {
        line: line_no,
        detail: "pin missing mode".into(),
    })?;
    let mode = PinMode::from_gap_token(&mode_raw).ok_or_else(|| VGraphError::Parse {
        line: line_no,
        detail: format!("invalid pin mode '{mode_raw}'"),
    })?;
    let taint = match fields.remove("taint") {
        Some(v) => TaintLevel::from_gap_token(&v).ok_or_else(|| VGraphError::Parse {
            line: line_no,
            detail: format!("invalid pin taint '{v}'"),
        })?,
        None => TaintLevel::PUBLIC,
    };
    let authority = match fields.remove("authority") {
        Some(v) => AuthorityKind::from_gap_token(&v).ok_or_else(|| VGraphError::Parse {
            line: line_no,
            detail: format!("invalid pin authority '{v}'"),
        })?,
        None => AuthorityKind::NONE,
    };
    if let Some((unknown, _)) = fields.into_iter().next() {
        return Err(VGraphError::UnknownKey {
            line: line_no,
            key: format!("pin.{unknown}"),
        });
    }
    Ok((
        node_id,
        PinSpec {
            name,
            data_type,
            mode,
            taint,
            authority,
            multiplicity_bounds: (0, 64),
        },
    ))
}

fn parse_edge_record(raw: &str, line_no: usize) -> Result<VGraphEdge, VGraphError> {
    let mut fields = parse_kv_fields(raw, line_no)?;
    let id = fields.remove("id").ok_or_else(|| VGraphError::Parse {
        line: line_no,
        detail: "edge missing id".into(),
    })?;
    let from_node = fields
        .remove("from_node")
        .ok_or_else(|| VGraphError::Parse {
            line: line_no,
            detail: "edge missing from_node".into(),
        })?;
    let from_pin = fields
        .remove("from_pin")
        .ok_or_else(|| VGraphError::Parse {
            line: line_no,
            detail: "edge missing from_pin".into(),
        })?;
    let to_node = fields.remove("to_node").ok_or_else(|| VGraphError::Parse {
        line: line_no,
        detail: "edge missing to_node".into(),
    })?;
    let to_pin = fields.remove("to_pin").ok_or_else(|| VGraphError::Parse {
        line: line_no,
        detail: "edge missing to_pin".into(),
    })?;
    let linear_capability = match fields.remove("linear_capability") {
        Some(v) => parse_bool_strict(&v, line_no, "linear_capability")?,
        None => false,
    };
    let capability_lease_id = fields.remove("capability_lease_id");
    let policy_label = fields.remove("policy_label");
    let raw_http = match fields.remove("raw_http") {
        Some(v) => parse_bool_strict(&v, line_no, "raw_http")?,
        None => false,
    };
    if let Some((unknown, _)) = fields.into_iter().next() {
        return Err(VGraphError::UnknownKey {
            line: line_no,
            key: format!("edge.{unknown}"),
        });
    }
    Ok(VGraphEdge {
        id,
        source: PinEndpoint {
            node: from_node,
            pin: from_pin,
            is_input: false,
        },
        target: PinEndpoint {
            node: to_node,
            pin: to_pin,
            is_input: true,
        },
        meta: EdgeCapabilityMeta {
            linear_capability,
            raw_http,
            requires_declassification: false,
            capability_lease_id,
            policy_label,
            weight_priority: 0,
        },
    })
}

fn parse_macro_def_record(raw: &str, line_no: usize) -> Result<MacroDefinition, VGraphError> {
    let mut fields = parse_kv_fields(raw, line_no)?;
    let name = fields.remove("name").ok_or_else(|| VGraphError::Parse {
        line: line_no,
        detail: "macro_def missing name".into(),
    })?;
    validate_cleanroom_identifier(&name, line_no)?;
    let max_expansion_depth = match fields.remove("max_depth") {
        Some(v) => v.parse::<u8>().map_err(|_| VGraphError::Parse {
            line: line_no,
            detail: format!("invalid macro max_depth '{v}'"),
        })?,
        None => u8::try_from(MAX_MACRO_EXPANSION_DEPTH).unwrap_or(8),
    };
    if let Some((unknown, _)) = fields.into_iter().next() {
        return Err(VGraphError::UnknownKey {
            line: line_no,
            key: format!("macro_def.{unknown}"),
        });
    }
    Ok(MacroDefinition {
        name,
        exposed_inputs: Vec::new(),
        exposed_outputs: Vec::new(),
        nodes: Vec::new(),
        edges: Vec::new(),
        max_expansion_depth,
    })
}

fn parse_macro_exposed_pin(raw: &str, line_no: usize) -> Result<(String, PinSpec), VGraphError> {
    let mut fields = parse_kv_fields(raw, line_no)?;
    let m_name = fields.remove("macro").ok_or_else(|| VGraphError::Parse {
        line: line_no,
        detail: "macro_pin missing macro".into(),
    })?;
    let mut rebuilt = String::new();
    rebuilt.push_str("node=");
    rebuilt.push_str(&m_name);
    for (k, v) in fields {
        rebuilt.push_str(" | ");
        rebuilt.push_str(&k);
        rebuilt.push('=');
        rebuilt.push_str(&v);
    }
    let (_, pin) = parse_pin_record(&rebuilt, line_no)?;
    Ok((m_name, pin))
}

fn parse_macro_node_record(raw: &str, line_no: usize) -> Result<(String, VGraphNode), VGraphError> {
    let mut fields = parse_kv_fields(raw, line_no)?;
    let m_name = fields.remove("macro").ok_or_else(|| VGraphError::Parse {
        line: line_no,
        detail: "macro_node missing macro".into(),
    })?;
    let mut rebuilt = String::new();
    for (idx, (k, v)) in fields.into_iter().enumerate() {
        if idx > 0 {
            rebuilt.push_str(" | ");
        }
        rebuilt.push_str(&k);
        rebuilt.push('=');
        rebuilt.push_str(&v);
    }
    let node = parse_node_record(&rebuilt, line_no)?;
    Ok((m_name, node))
}

fn parse_macro_inner_pin(
    raw: &str,
    line_no: usize,
) -> Result<(String, String, PinSpec), VGraphError> {
    let mut fields = parse_kv_fields(raw, line_no)?;
    let m_name = fields.remove("macro").ok_or_else(|| VGraphError::Parse {
        line: line_no,
        detail: "macro_node_pin missing macro".into(),
    })?;
    let mut rebuilt = String::new();
    for (idx, (k, v)) in fields.into_iter().enumerate() {
        if idx > 0 {
            rebuilt.push_str(" | ");
        }
        rebuilt.push_str(&k);
        rebuilt.push('=');
        rebuilt.push_str(&v);
    }
    let (node_id, pin) = parse_pin_record(&rebuilt, line_no)?;
    Ok((m_name, node_id, pin))
}

fn parse_macro_edge_record(raw: &str, line_no: usize) -> Result<(String, VGraphEdge), VGraphError> {
    let mut fields = parse_kv_fields(raw, line_no)?;
    let m_name = fields.remove("macro").ok_or_else(|| VGraphError::Parse {
        line: line_no,
        detail: "macro_edge missing macro".into(),
    })?;
    let mut rebuilt = String::new();
    for (idx, (k, v)) in fields.into_iter().enumerate() {
        if idx > 0 {
            rebuilt.push_str(" | ");
        }
        rebuilt.push_str(&k);
        rebuilt.push('=');
        rebuilt.push_str(&v);
    }
    let edge = parse_edge_record(&rebuilt, line_no)?;
    Ok((m_name, edge))
}

fn parse_bool_strict(raw: &str, line_no: usize, field: &str) -> Result<bool, VGraphError> {
    match raw.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(VGraphError::Parse {
            line: line_no,
            detail: format!("invalid boolean '{other}' for '{field}'"),
        }),
    }
}

/// Emit canonical Visual GAP (`gap.aep.vgraph.v1`) text from a `VisualTopology`.
pub fn emit_topology_gap(topology: &VisualTopology) -> String {
    let mut out = String::with_capacity(512);
    out.push_str(&format!("schema_id: {}\n", topology.header.schema_id));
    out.push_str(&format!("kind: {}\n", topology.header.kind));
    out.push_str(&format!("format: {}\n", topology.header.format));
    out.push_str("json: prohibited\n");
    out.push_str(&format!("topology_id: {}\n", topology.header.topology_id));
    out.push_str(&format!("version: {}\n", topology.header.version));

    for b in &topology.boundaries {
        out.push_str(&format!(
            "boundary: source_node={} | authority={} | scope={}",
            b.source_node,
            b.authority.wire_label(),
            b.scope
        ));
        if let Some(cap) = b.max_spend_micro_usd {
            out.push_str(&format!(" | max_spend_micro_usd={cap}"));
        }
        if !b.allowed_consumers.is_empty() {
            let joined: Vec<&str> = b.allowed_consumers.iter().map(String::as_str).collect();
            out.push_str(&format!(" | allowed_consumers={}", joined.join(",")));
        }
        out.push('\n');
    }

    for def in topology.macros.values() {
        out.push_str(&format!(
            "macro_def: name={} | max_depth={}\n",
            def.name, def.max_expansion_depth
        ));
        for p in &def.exposed_inputs {
            out.push_str(&format!(
                "macro_pin_in: macro={} | name={} | data_type={} | mode={} | taint={} | authority={}\n",
                def.name,
                p.name,
                p.data_type.wire_label(),
                p.mode.wire_label(),
                p.taint.wire_label(),
                p.authority.wire_label()
            ));
        }
        for p in &def.exposed_outputs {
            out.push_str(&format!(
                "macro_pin_out: macro={} | name={} | data_type={} | mode={} | taint={} | authority={}\n",
                def.name,
                p.name,
                p.data_type.wire_label(),
                p.mode.wire_label(),
                p.taint.wire_label(),
                p.authority.wire_label()
            ));
        }
        for n in &def.nodes {
            out.push_str(&format!(
                "macro_node: macro={} | id={} | kind={}",
                def.name,
                n.id,
                n.kind.wire_label()
            ));
            if let Some(ref c) = n.component_ref {
                out.push_str(&format!(" | component_ref={c}"));
            }
            if let Some(ref m) = n.macro_name {
                out.push_str(&format!(" | macro_name={m}"));
            }
            if let Some(fuel) = n.budget.fuel_limit {
                out.push_str(&format!(" | fuel_limit={fuel}"));
            }
            if let Some(iter) = n.budget.max_iterations {
                out.push_str(&format!(" | max_iterations={iter}"));
            }
            if let Some(spend) = n.budget.spend_cap_micro_usd {
                out.push_str(&format!(" | spend_cap_micro_usd={spend}"));
            }
            if !n.interface.required_authorities.is_empty() {
                let joined: Vec<&str> = n
                    .interface
                    .required_authorities
                    .iter()
                    .map(|a| a.wire_label())
                    .collect();
                out.push_str(&format!(" | required_authorities={}", joined.join(",")));
            }
            if !n.interface.wit_imports.is_empty() {
                out.push_str(&format!(
                    " | wit_imports={}",
                    n.interface.wit_imports.join(",")
                ));
            }
            if let Some(ref bind) = n.capability_binding {
                out.push_str(&format!(" | capability_binding={bind}"));
            }
            if n.position.xy[0] != 0 || n.position.xy[1] != 0 {
                out.push_str(&format!(
                    " | x={} | y={}",
                    n.position.xy[0], n.position.xy[1]
                ));
            }
            out.push('\n');
            for p in &n.interface.inputs {
                out.push_str(&format!(
                    "macro_node_pin_in: macro={} | node={} | name={} | data_type={} | mode={} | taint={} | authority={}\n",
                    def.name,
                    n.id,
                    p.name,
                    p.data_type.wire_label(),
                    p.mode.wire_label(),
                    p.taint.wire_label(),
                    p.authority.wire_label()
                ));
            }
            for p in &n.interface.outputs {
                out.push_str(&format!(
                    "macro_node_pin_out: macro={} | node={} | name={} | data_type={} | mode={} | taint={} | authority={}\n",
                    def.name,
                    n.id,
                    p.name,
                    p.data_type.wire_label(),
                    p.mode.wire_label(),
                    p.taint.wire_label(),
                    p.authority.wire_label()
                ));
            }
        }
        for e in &def.edges {
            out.push_str(&format!(
                "macro_edge: macro={} | id={} | from_node={} | from_pin={} | to_node={} | to_pin={}",
                def.name, e.id, e.source.node, e.source.pin, e.target.node, e.target.pin
            ));
            if e.meta.linear_capability {
                out.push_str(" | linear_capability=true");
            }
            if let Some(ref lease) = e.meta.capability_lease_id {
                out.push_str(&format!(" | capability_lease_id={lease}"));
            }
            if let Some(ref pol) = e.meta.policy_label {
                out.push_str(&format!(" | policy_label={pol}"));
            }
            if e.meta.raw_http {
                out.push_str(" | raw_http=true");
            }
            out.push('\n');
        }
    }

    for n in &topology.nodes {
        out.push_str(&format!("node: id={} | kind={}", n.id, n.kind.wire_label()));
        if let Some(ref c) = n.component_ref {
            out.push_str(&format!(" | component_ref={c}"));
        }
        if let Some(ref m) = n.macro_name {
            out.push_str(&format!(" | macro_name={m}"));
        }
        if let Some(fuel) = n.budget.fuel_limit {
            out.push_str(&format!(" | fuel_limit={fuel}"));
        }
        if let Some(iter) = n.budget.max_iterations {
            out.push_str(&format!(" | max_iterations={iter}"));
        }
        if let Some(spend) = n.budget.spend_cap_micro_usd {
            out.push_str(&format!(" | spend_cap_micro_usd={spend}"));
        }
        if !n.interface.required_authorities.is_empty() {
            let joined: Vec<&str> = n
                .interface
                .required_authorities
                .iter()
                .map(|a| a.wire_label())
                .collect();
            out.push_str(&format!(" | required_authorities={}", joined.join(",")));
        }
        if !n.interface.wit_imports.is_empty() {
            out.push_str(&format!(
                " | wit_imports={}",
                n.interface.wit_imports.join(",")
            ));
        }
        if let Some(ref bind) = n.capability_binding {
            out.push_str(&format!(" | capability_binding={bind}"));
        }
        if n.position.xy[0] != 0 || n.position.xy[1] != 0 {
            out.push_str(&format!(
                " | x={} | y={}",
                n.position.xy[0], n.position.xy[1]
            ));
        }
        out.push('\n');

        for p in &n.interface.inputs {
            out.push_str(&format!(
                "pin_in: node={} | name={} | data_type={} | mode={} | taint={} | authority={}\n",
                n.id,
                p.name,
                p.data_type.wire_label(),
                p.mode.wire_label(),
                p.taint.wire_label(),
                p.authority.wire_label()
            ));
        }
        for p in &n.interface.outputs {
            out.push_str(&format!(
                "pin_out: node={} | name={} | data_type={} | mode={} | taint={} | authority={}\n",
                n.id,
                p.name,
                p.data_type.wire_label(),
                p.mode.wire_label(),
                p.taint.wire_label(),
                p.authority.wire_label()
            ));
        }
    }

    for e in &topology.edges {
        out.push_str(&format!(
            "edge: id={} | from_node={} | from_pin={} | to_node={} | to_pin={}",
            e.id, e.source.node, e.source.pin, e.target.node, e.target.pin
        ));
        if e.meta.linear_capability {
            out.push_str(" | linear_capability=true");
        }
        if let Some(ref lease) = e.meta.capability_lease_id {
            out.push_str(&format!(" | capability_lease_id={lease}"));
        }
        if let Some(ref pol) = e.meta.policy_label {
            out.push_str(&format!(" | policy_label={pol}"));
        }
        if e.meta.raw_http {
            out.push_str(" | raw_http=true");
        }
        out.push('\n');
    }

    out
}
