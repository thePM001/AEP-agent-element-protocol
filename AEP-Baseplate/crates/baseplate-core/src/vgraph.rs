//! Visual GAP (`gap.aep.vgraph.v1`) capability topology projection for NLA Baseplate.
//!
//! Projects installed ML-DSA-65 signed `.nlab` applications, Base Nodelets, plain-word
//! capability grants (`folder`, `port`, `egress`) and live Base Node Validation Walls
//! into a verified circular MIMO-FSM capability topology with deterministic SHA-256
//! digesting and canonical `.gap` emission (DENY on miss on every ungranted capability).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::canvas;
use crate::supervisor::{AppState, AppStatus, Supervisor};
use crate::{AppEntry, CoreError, Home};

/// Canonical Visual GAP schema identifier emitted by Baseplate.
pub const VISUAL_GAP_SCHEMA_ID: &str = "gap.aep.vgraph.v1";
/// Canonical Visual GAP document kind.
pub const VISUAL_GAP_KIND: &str = "aep.visual.topology";
/// Canonical external-safe format tag.
pub const VISUAL_GAP_FORMAT: &str = "gap";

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
    let mut cap_consumers: BTreeMap<String, (String, String, bool, Vec<String>)> = BTreeMap::new();

    let mut sorted_apps: Vec<&(AppEntry, String)> = apps.iter().collect();
    sorted_apps.sort_by(|a, b| a.0.name.cmp(&b.0.name));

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

        let mut bind_capability =
            |cap_id: String, authority: &str, scope: String, granted: bool| {
                inputs.push(json!({
                    "name": cap_id,
                    "direction": "in",
                    "mode": "Barrier",
                    "data_type": "CapabilityToken",
                    "authority": authority,
                    "linear": true
                }));
                cap_unit_ids.insert(cap_id.clone());
                let slot = cap_consumers
                    .entry(cap_id.clone())
                    .or_insert_with(|| (authority.to_string(), scope.clone(), granted, Vec::new()));
                slot.2 = slot.2 && granted;
                slot.3.push(unit_id.clone());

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
                        "authority": authority,
                        "scope": scope,
                        "verdict": if granted { "ALLOW" } else { "DENY on miss" }
                    }),
                ));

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
                format!("folder:{folder}"),
                entry.grants.folders.contains(folder),
            );
        }
        if let Some(port) = entry.asked.port {
            bind_capability(
                format!("cap_port_{port}"),
                "NetworkListener",
                format!("port:{port}"),
                entry.grants.port == Some(port),
            );
        }
        for host in &entry.asked.egress {
            bind_capability(
                format!("cap_egress_{}", normalize_vgraph_token(host)),
                "NetworkEgress",
                format!("egress:{host}"),
                entry.grants.egress.contains(host),
            );
        }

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

    for cap_id in cap_unit_ids {
        if let Some((authority, scope, granted, consumers)) = cap_consumers.get(&cap_id) {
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
                            "authority": authority,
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
                    "authority": authority,
                    "scope": scope,
                    "granted": *granted,
                    "consumer_units": consumers
                }),
            ));
        }
    }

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

    units.sort_by(|a, b| a.0.cmp(&b.0));
    plugs.sort_by(|a, b| a.0.cmp(&b.0));
    wires.sort_by(|a, b| a.0.cmp(&b.0));
    violations.sort_by(|a, b| a.0.cmp(&b.0));

    let unit_vals: Vec<Value> = units.into_iter().map(|(_, v)| v).collect();
    let plug_vals: Vec<Value> = plugs.into_iter().map(|(_, v)| v).collect();
    let wire_vals: Vec<Value> = wires.into_iter().map(|(_, v)| v).collect();
    let violation_vals: Vec<Value> = violations.into_iter().map(|(_, v)| v).collect();

    let gap_source = emit_gap_source(&unit_vals, &plug_vals, &wire_vals, &violation_vals);
    let mut hasher = Sha256::new();
    hasher.update(gap_source.as_bytes());
    let topology_digest_sha256 = hex::encode(hasher.finalize());
    let verified = violation_vals.is_empty();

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

fn emit_gap_source(
    units: &[Value],
    plugs: &[Value],
    wires: &[Value],
    violations: &[Value],
) -> String {
    let mut out = String::new();
    out.push_str("schema_id: gap.aep.vgraph.v1\n");
    out.push_str("kind: aep.visual.topology\n");
    out.push_str("format: gap\n");
    out.push_str("json: prohibited\n");
    out.push_str("topology_id: baseplate.live.topology\n");
    out.push_str("version: 1.0.0\n");
    out.push_str("boundaries:\n");
    for plug in plugs {
        let consumers: Vec<&str> = plug["consumer_units"]
            .as_array()
            .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();
        out.push_str(&format!(
            "  - source_node: {}\n    authority: {}\n    scope: {}\n    granted: {}\n    allowed_consumers: [{}]\n",
            plug["source_unit"].as_str().unwrap_or(""),
            plug["authority"].as_str().unwrap_or(""),
            plug["scope"].as_str().unwrap_or(""),
            plug["granted"].as_bool().unwrap_or(false),
            consumers.join(", ")
        ));
    }
    out.push_str("nodes:\n");
    for unit in units {
        out.push_str(&format!(
            "  - id: {}\n    kind: {}\n    in_sandbox: {}\n    state: {}\n",
            unit["id"].as_str().unwrap_or(""),
            unit["kind"].as_str().unwrap_or(""),
            unit["in_sandbox"].as_bool().unwrap_or(false),
            unit["state"].as_str().unwrap_or("")
        ));
        if let Some(key_id) = unit["key_id"].as_str() {
            out.push_str(&format!("    key_id: {key_id}\n"));
        }
        if let Some(inputs) = unit["inputs"].as_array().filter(|a| !a.is_empty()) {
            out.push_str("    inputs:\n");
            for pin in inputs {
                out.push_str(&format!(
                    "      - name: {} mode: {} type: {} authority: {} linear: {}\n",
                    pin["name"].as_str().unwrap_or(""),
                    pin["mode"].as_str().unwrap_or("Stream"),
                    pin["data_type"].as_str().unwrap_or("Json"),
                    pin["authority"].as_str().unwrap_or("None"),
                    pin["linear"].as_bool().unwrap_or(false)
                ));
            }
        }
        if let Some(outputs) = unit["outputs"].as_array().filter(|a| !a.is_empty()) {
            out.push_str("    outputs:\n");
            for pin in outputs {
                out.push_str(&format!(
                    "      - name: {} mode: {} type: {} authority: {} linear: {}\n",
                    pin["name"].as_str().unwrap_or(""),
                    pin["mode"].as_str().unwrap_or("Stream"),
                    pin["data_type"].as_str().unwrap_or("Json"),
                    pin["authority"].as_str().unwrap_or("None"),
                    pin["linear"].as_bool().unwrap_or(false)
                ));
            }
        }
    }
    out.push_str("edges:\n");
    for wire in wires {
        out.push_str(&format!(
            "  - id: {}\n    from: {}.{}\n    to: {}.{}\n    kind: {}\n    authority: {}\n    scope: {}\n    verdict: {}\n",
            wire["id"].as_str().unwrap_or(""),
            wire["from_unit"].as_str().unwrap_or(""),
            wire["from_pin"].as_str().unwrap_or(""),
            wire["to_unit"].as_str().unwrap_or(""),
            wire["to_pin"].as_str().unwrap_or(""),
            wire["wire_kind"].as_str().unwrap_or("Data"),
            wire["authority"].as_str().unwrap_or("None"),
            wire["scope"].as_str().unwrap_or(""),
            wire["verdict"].as_str().unwrap_or("ALLOW")
        ));
    }
    if !violations.is_empty() {
        out.push_str("violations:\n");
        for v in violations {
            out.push_str(&format!(
                "  - kind: {} unit: {} scope: {} verdict: {}\n",
                v["kind"].as_str().unwrap_or(""),
                v["unit_id"].as_str().unwrap_or(""),
                v["scope"].as_str().unwrap_or(""),
                v["verdict"].as_str().unwrap_or("DENY on miss")
            ));
        }
    }
    out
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
    }

    #[test]
    fn revoked_egress_triggers_deny_on_miss_violation() {
        let apps = vec![sample_app("aep", &["api.example.com"], &[])];
        let topo = project_topology_value(&apps, &[]);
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
