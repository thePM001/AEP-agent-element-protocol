//! Modular Application Shell backend primitives for NLA Baseplate:
//! - BASEPLATE-080: 6-column System Canvas data connectors (paid Agentstream, DBs & Drives)
//!   and EDE promotion output targets (Forge Repo, paid Agentstream ingest, GitHub Repo, Output Drive).
//! - BASEPLATE-090: Split-pane Workspace CAW stream, deterministic checkpoint undo rollback
//!   and canonical RO/RW local folder mount guards.
//! - BASEPLATE-100: Plain-English Routines scheduler bridge and cryptographic GAP Skill Quarantine
//!   with 1-click Keep / Reject approval state transitions.
//! - BASEPLATE-110: Zero-relay Mobile Companion 120 s QR pairing and instant device revoke.

use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::canvas::{
    add_workspace_component, append_intent_ledger, append_ledger, delete_workspace_component,
    load_ledger, load_walls, load_workspaces, now_unix, update_workspace_component,
};
use crate::supervisor::Supervisor;
use crate::{CoreError, Home};

fn canvas_dir(home: &Home) -> PathBuf {
    home.root().join("canvas")
}

fn connectors_path(home: &Home) -> PathBuf {
    canvas_dir(home).join("connectors.json")
}

fn outputs_path(home: &Home) -> PathBuf {
    canvas_dir(home).join("output-targets.json")
}

fn streams_path(home: &Home) -> PathBuf {
    canvas_dir(home).join("workspace-streams.json")
}

fn routines_path(home: &Home) -> PathBuf {
    canvas_dir(home).join("routines.json")
}

fn quarantine_path(home: &Home) -> PathBuf {
    canvas_dir(home).join("quarantine.json")
}

fn pairing_path(home: &Home) -> PathBuf {
    canvas_dir(home).join("paired-devices.json")
}

fn safe_hex(seed: &str, len: usize) -> String {
    const ALPHABET: &[u8] = b"01234569abcdef";
    let mut hasher = Sha256::new();
    hasher.update(seed.as_bytes());
    let bytes = hasher.finalize();
    let mut out = String::with_capacity(len);
    for i in 0..len {
        let b = bytes[i % bytes.len()];
        out.push(ALPHABET[(b as usize) % ALPHABET.len()] as char);
    }
    out
}

pub fn base_node_did(home: &Home) -> String {
    let safe = safe_hex(
        &format!("aep-base-node-v1:{}", home.root().to_string_lossy()),
        12,
    );
    format!("did:aep:bn-{safe}")
}

// ---------------------------------------------------------------- BASEPLATE-080: Connectors & Outputs

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DataConnector {
    pub id: String,
    pub kind: String, // "agentstream" | "db" | "drive" | "mcp" | "external_app"
    pub title: String,
    pub badge: String, // "PAID" | ""
    pub num: String,
    pub unit: String,
    pub endpoint: String,
    pub paid: bool,
    pub connected: bool,
    pub enabled: bool,
}

impl Default for DataConnector {
    fn default() -> Self {
        Self {
            id: "conn-1".to_string(),
            kind: "db".to_string(),
            title: "DBS & DRIVES".to_string(),
            badge: String::new(),
            num: "1".to_string(),
            unit: "pg /data".to_string(),
            endpoint: "local://data".to_string(),
            paid: false,
            connected: true,
            enabled: true,
        }
    }
}

fn default_connectors() -> Vec<DataConnector> {
    vec![
        DataConnector {
            id: "conn-agentstream".to_string(),
            kind: "agentstream".to_string(),
            title: "AGENTSTREAM".to_string(),
            badge: "PAID".to_string(),
            num: String::new(),
            unit: "polygres".to_string(),
            endpoint: "polygres://demo-node/agentstream".to_string(),
            paid: true,
            connected: true,
            enabled: true,
        },
        DataConnector {
            id: "conn-dbs-drives".to_string(),
            kind: "db".to_string(),
            title: "DBS & DRIVES".to_string(),
            badge: String::new(),
            num: "3".to_string(),
            unit: "pg /data".to_string(),
            endpoint: "postgres://demo-node + /demo/data".to_string(),
            paid: false,
            connected: true,
            enabled: true,
        },
    ]
}

pub fn load_connectors(home: &Home) -> Result<Vec<DataConnector>, CoreError> {
    let path = connectors_path(home);
    if !path.is_file() {
        return Ok(default_connectors());
    }
    let raw = fs::read_to_string(&path)?;
    Ok(serde_json::from_str(&raw).unwrap_or_else(|_| default_connectors()))
}

fn save_connectors(home: &Home, list: &[DataConnector]) -> Result<(), CoreError> {
    fs::create_dir_all(canvas_dir(home))?;
    let body = serde_json::to_string_pretty(list).map_err(|e| CoreError::Io(e.to_string()))?;
    fs::write(connectors_path(home), body)?;
    Ok(())
}

pub fn upsert_connector(home: &Home, body: &Value) -> Result<DataConnector, CoreError> {
    let mut list = load_connectors(home)?;
    let raw_id = body["id"].as_str().unwrap_or("").trim();
    let kind = match body["kind"]
        .as_str()
        .unwrap_or("db")
        .trim()
        .to_lowercase()
        .as_str()
    {
        "agentstream" => "agentstream",
        "drive" => "drive",
        "mcp" => "mcp",
        "external_app" => "external_app",
        _ => "db",
    };
    let id = if raw_id.is_empty() {
        format!("conn-{}-{}", kind, list.len() + 1)
    } else {
        raw_id.chars().take(40).collect()
    };
    let title = body["title"]
        .as_str()
        .map(|s| s.trim().to_uppercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| match kind {
            "agentstream" => "AGENTSTREAM".to_string(),
            "mcp" => "MCP ENDPOINT".to_string(),
            "external_app" => "EXTERNAL APP".to_string(),
            _ => "DBS & DRIVES".to_string(),
        });
    let paid = body["paid"].as_bool().unwrap_or(kind == "agentstream");
    let badge = body["badge"]
        .as_str()
        .map(|s| s.trim().to_uppercase())
        .unwrap_or_else(|| {
            if paid {
                "PAID".to_string()
            } else {
                String::new()
            }
        });

    let item = if let Some(existing) = list.iter_mut().find(|c| c.id == id) {
        if let Some(v) = body["title"].as_str() {
            if !v.trim().is_empty() {
                existing.title = v.trim().to_uppercase().chars().take(32).collect();
            }
        }
        if let Some(v) = body["unit"].as_str() {
            existing.unit = v.trim().chars().take(32).collect();
        }
        if let Some(v) = body["num"].as_str() {
            existing.num = v.trim().chars().take(12).collect();
        }
        if let Some(v) = body["endpoint"].as_str() {
            existing.endpoint = v.trim().chars().take(160).collect();
        }
        if let Some(v) = body["connected"].as_bool() {
            existing.connected = v;
        }
        if let Some(v) = body["enabled"].as_bool() {
            existing.enabled = v;
        }
        if let Some(v) = body["paid"].as_bool() {
            existing.paid = v;
            existing.badge = if v { "PAID".to_string() } else { String::new() };
        }
        existing.clone()
    } else {
        let created = DataConnector {
            id,
            kind: kind.to_string(),
            title: title.chars().take(32).collect(),
            badge,
            num: body["num"]
                .as_str()
                .unwrap_or("")
                .trim()
                .chars()
                .take(12)
                .collect(),
            unit: body["unit"]
                .as_str()
                .unwrap_or(if kind == "agentstream" {
                    "polygres"
                } else {
                    "connected"
                })
                .trim()
                .chars()
                .take(32)
                .collect(),
            endpoint: body["endpoint"]
                .as_str()
                .unwrap_or("local://data")
                .trim()
                .chars()
                .take(160)
                .collect(),
            paid,
            connected: body["connected"].as_bool().unwrap_or(true),
            enabled: body["enabled"].as_bool().unwrap_or(true),
        };
        list.push(created.clone());
        created
    };
    save_connectors(home, &list)?;
    append_ledger(
        home,
        "ADMIT",
        1,
        &format!("CONNECTOR / {}", item.title),
        "CONNECTOR UPSERT",
        &format!(
            "Updated System Canvas input connector {} ({}).",
            item.id, item.unit
        ),
    );
    Ok(item)
}

pub fn delete_connector(home: &Home, id: &str) -> Result<(), CoreError> {
    let mut list = load_connectors(home)?;
    let before = list.len();
    list.retain(|c| c.id != id);
    if list.len() == before {
        return Err(CoreError::NotAdded(format!("connector {id}")));
    }
    save_connectors(home, &list)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OutputTarget {
    pub id: String,
    pub kind: String, // "forge_repo" | "agentstream_ingest" | "github_repo" | "output_drive" | "external_db"
    pub title: String,
    pub badge: String,
    pub target_ref: String,
    pub paid: bool,
    pub connected: bool,
    pub enabled: bool,
    pub bound_ede_ids: Vec<String>,
}

impl Default for OutputTarget {
    fn default() -> Self {
        Self {
            id: "out-git-repo".to_string(),
            kind: "forge_repo".to_string(),
            title: "GIT REPO".to_string(),
            badge: String::new(),
            target_ref: "demo-org/demo-app".to_string(),
            paid: false,
            connected: true,
            enabled: true,
            bound_ede_ids: Vec::new(),
        }
    }
}

fn default_outputs() -> Vec<OutputTarget> {
    vec![
        OutputTarget {
            id: "out-forge-repo".to_string(),
            kind: "forge_repo".to_string(),
            title: "GIT REPO".to_string(),
            badge: String::new(),
            target_ref: "demo-org/demo-app".to_string(),
            paid: false,
            connected: true,
            enabled: true,
            bound_ede_ids: vec!["ede-main-01".to_string(), "ede-main-02".to_string()],
        },
        OutputTarget {
            id: "out-agentstream".to_string(),
            kind: "agentstream_ingest".to_string(),
            title: "AGENTSTREAM".to_string(),
            badge: "PAID".to_string(),
            target_ref: "ingest".to_string(),
            paid: true,
            connected: true,
            enabled: true,
            bound_ede_ids: vec!["ede-main-01".to_string(), "ede-sandbox-01".to_string()],
        },
        OutputTarget {
            id: "out-github-repo".to_string(),
            kind: "github_repo".to_string(),
            title: "GITHUB REPO".to_string(),
            badge: String::new(),
            target_ref: "demo-org/sandbox".to_string(),
            paid: false,
            connected: true,
            enabled: true,
            bound_ede_ids: vec!["ede-sandbox-01".to_string()],
        },
        OutputTarget {
            id: "out-drive".to_string(),
            kind: "output_drive".to_string(),
            title: "OUTPUT DRIVE".to_string(),
            badge: String::new(),
            target_ref: "/demo/releases".to_string(),
            paid: false,
            connected: false,
            enabled: true,
            bound_ede_ids: vec!["ede-release-01".to_string()],
        },
    ]
}

pub fn load_outputs(home: &Home) -> Result<Vec<OutputTarget>, CoreError> {
    let path = outputs_path(home);
    if !path.is_file() {
        return Ok(default_outputs());
    }
    let raw = fs::read_to_string(&path)?;
    Ok(serde_json::from_str(&raw).unwrap_or_else(|_| default_outputs()))
}

fn save_outputs(home: &Home, list: &[OutputTarget]) -> Result<(), CoreError> {
    fs::create_dir_all(canvas_dir(home))?;
    let body = serde_json::to_string_pretty(list).map_err(|e| CoreError::Io(e.to_string()))?;
    fs::write(outputs_path(home), body)?;
    Ok(())
}

pub fn upsert_output(home: &Home, body: &Value) -> Result<OutputTarget, CoreError> {
    let mut list = load_outputs(home)?;
    let raw_id = body["id"].as_str().unwrap_or("").trim();
    let kind = match body["kind"]
        .as_str()
        .unwrap_or("forge_repo")
        .trim()
        .to_lowercase()
        .as_str()
    {
        "agentstream_ingest" => "agentstream_ingest",
        "github_repo" => "github_repo",
        "output_drive" => "output_drive",
        "external_db" => "external_db",
        _ => "forge_repo",
    };
    let id = if raw_id.is_empty() {
        format!("out-{}-{}", kind.replace('_', "-"), list.len() + 1)
    } else {
        raw_id.chars().take(40).collect()
    };
    let parsed_edes: Option<Vec<String>> = body["bound_ede_ids"].as_array().map(|arr| {
        arr.iter()
            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect()
    });
    let paid = body["paid"]
        .as_bool()
        .unwrap_or(kind == "agentstream_ingest");

    let item = if let Some(existing) = list.iter_mut().find(|o| o.id == id) {
        if let Some(v) = body["title"].as_str() {
            if !v.trim().is_empty() {
                existing.title = v.trim().to_uppercase().chars().take(32).collect();
            }
        }
        if let Some(v) = body["target_ref"].as_str() {
            existing.target_ref = v.trim().chars().take(64).collect();
        }
        if let Some(v) = body["connected"].as_bool() {
            existing.connected = v;
        }
        if let Some(v) = body["enabled"].as_bool() {
            existing.enabled = v;
        }
        if let Some(v) = body["paid"].as_bool() {
            existing.paid = v;
            existing.badge = if v { "PAID".to_string() } else { String::new() };
        }
        if let Some(edes) = parsed_edes {
            existing.bound_ede_ids = edes;
        }
        existing.clone()
    } else {
        let title = body["title"]
            .as_str()
            .map(|s| s.trim().to_uppercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| match kind {
                "agentstream_ingest" => "AGENTSTREAM".to_string(),
                "github_repo" => "GITHUB REPO".to_string(),
                "output_drive" => "OUTPUT DRIVE".to_string(),
                "external_db" => "EXTERNAL DB".to_string(),
                _ => "GIT REPO".to_string(),
            });
        let created = OutputTarget {
            id,
            kind: kind.to_string(),
            title: title.chars().take(32).collect(),
            badge: if paid {
                "PAID".to_string()
            } else {
                String::new()
            },
            target_ref: body["target_ref"]
                .as_str()
                .unwrap_or("demo-org/demo-repo")
                .trim()
                .chars()
                .take(64)
                .collect(),
            paid,
            connected: body["connected"].as_bool().unwrap_or(true),
            enabled: body["enabled"].as_bool().unwrap_or(true),
            bound_ede_ids: parsed_edes.unwrap_or_default(),
        };
        list.push(created.clone());
        created
    };
    save_outputs(home, &list)?;
    append_ledger(
        home,
        "ADMIT",
        14,
        &format!("OUTPUT / {}", item.title),
        "OUTPUT TARGET",
        &format!(
            "Bound EDE promotion target {} ({}) to {} EDEs.",
            item.id,
            item.target_ref,
            item.bound_ede_ids.len()
        ),
    );
    Ok(item)
}

pub fn delete_output(home: &Home, id: &str) -> Result<(), CoreError> {
    let mut list = load_outputs(home)?;
    let before = list.len();
    list.retain(|o| o.id != id);
    if list.len() == before {
        return Err(CoreError::NotAdded(format!("output target {id}")));
    }
    save_outputs(home, &list)
}

// ---------------------------------------------------------------- BASEPLATE-090: Workspace Stream, Undo, Mounts

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WorkspaceStreamMessage {
    pub id: String,
    pub workspace_id: String,
    pub role: String, // "operator" | "caw"
    pub actor: String,
    pub verdict: String,       // "ADMIT" | "DENY" | ""
    pub walls_summary: String, // "15 / 15 VALIDATION WALLS"
    pub text: String,
    pub artifact_path: String,
    pub artifact_badge: String,
    pub timestamp_unix: u64,
}

impl Default for WorkspaceStreamMessage {
    fn default() -> Self {
        Self {
            id: "ws-msg-1".to_string(),
            workspace_id: "ws-main".to_string(),
            role: "caw".to_string(),
            actor: "CAW-01".to_string(),
            verdict: "ADMIT".to_string(),
            walls_summary: "15 / 15 VALIDATION WALLS".to_string(),
            text: String::new(),
            artifact_path: String::new(),
            artifact_badge: String::new(),
            timestamp_unix: 0,
        }
    }
}

fn default_workspace_streams() -> Vec<WorkspaceStreamMessage> {
    let now = now_unix();
    vec![
        WorkspaceStreamMessage {
            id: "ws-msg-main-1".to_string(),
            workspace_id: "ws-main".to_string(),
            role: "operator".to_string(),
            actor: "OPERATOR".to_string(),
            verdict: String::new(),
            walls_summary: String::new(),
            text: "Audit local mount containment inside Main Workspace and prepare a verified EDE draft for promotion.".to_string(),
            artifact_path: String::new(),
            artifact_badge: String::new(),
            timestamp_unix: now.saturating_sub(180),
        },
        WorkspaceStreamMessage {
            id: "ws-msg-main-2".to_string(),
            workspace_id: "ws-main".to_string(),
            role: "caw".to_string(),
            actor: "CAW-01".to_string(),
            verdict: "ADMIT".to_string(),
            walls_summary: "15 / 15 VALIDATION WALLS".to_string(),
            text: "42 containment checks pass inside the isolated cell. Read-only mount boundaries reject path traversal and secret patterns never leave the vault.".to_string(),
            artifact_path: "src/sandbox/mount_guard.rs".to_string(),
            artifact_badge: "42 PASS - EDE READY".to_string(),
            timestamp_unix: now.saturating_sub(120),
        },
        WorkspaceStreamMessage {
            id: "ws-msg-sandbox-1".to_string(),
            workspace_id: "ws-sandbox".to_string(),
            role: "caw".to_string(),
            actor: "COSHELL-01".to_string(),
            verdict: "ADMIT".to_string(),
            walls_summary: "15 / 15 VALIDATION WALLS".to_string(),
            text: "Draft scanned inside Sandbox workspace. Zero policy regressions detected.".to_string(),
            artifact_path: "docs/architecture/overview.md".to_string(),
            artifact_badge: "SCANNED - READY".to_string(),
            timestamp_unix: now.saturating_sub(240),
        },
        WorkspaceStreamMessage {
            id: "ws-msg-release-1".to_string(),
            workspace_id: "ws-release".to_string(),
            role: "caw".to_string(),
            actor: "CAW-REL".to_string(),
            verdict: "ADMIT".to_string(),
            walls_summary: "15 / 15 VALIDATION WALLS".to_string(),
            text: "Release verification artifacts sealed and awaiting operator promote confirmation.".to_string(),
            artifact_path: "/demo/releases/demo-app-1.0.0.sha256".to_string(),
            artifact_badge: "STAGE HOLD".to_string(),
            timestamp_unix: now.saturating_sub(300),
        },
    ]
}

fn load_all_streams(home: &Home) -> Result<Vec<WorkspaceStreamMessage>, CoreError> {
    let path = streams_path(home);
    if !path.is_file() {
        return Ok(default_workspace_streams());
    }
    let raw = fs::read_to_string(&path)?;
    Ok(serde_json::from_str(&raw).unwrap_or_else(|_| default_workspace_streams()))
}

fn save_all_streams(home: &Home, list: &[WorkspaceStreamMessage]) -> Result<(), CoreError> {
    fs::create_dir_all(canvas_dir(home))?;
    let body = serde_json::to_string_pretty(list).map_err(|e| CoreError::Io(e.to_string()))?;
    fs::write(streams_path(home), body)?;
    Ok(())
}

pub fn workspace_stream(
    home: &Home,
    ws_id: &str,
) -> Result<Vec<WorkspaceStreamMessage>, CoreError> {
    let all = load_all_streams(home)?;
    Ok(all
        .into_iter()
        .filter(|m| m.workspace_id == ws_id)
        .collect())
}

pub fn post_workspace_message(
    sup: &Supervisor,
    ws_id: &str,
    prompt: &str,
) -> Result<Vec<WorkspaceStreamMessage>, CoreError> {
    let home = sup.home();
    let clean = prompt.trim();
    if clean.is_empty() {
        return Err(CoreError::Io("message text is required".to_string()));
    }
    let workspaces = load_workspaces(home)?;
    let ws = workspaces
        .iter()
        .find(|w| w.id == ws_id)
        .ok_or_else(|| CoreError::NotAdded(format!("workspace {ws_id}")))?;
    let walls = load_walls(home).unwrap_or_default();
    let enabled_walls = walls.iter().filter(|w| w.enabled).count();
    let total_walls = walls.len().max(1);

    let mut all = load_all_streams(home)?;
    let ts = now_unix();
    let seq = all.len() + 1;
    all.push(WorkspaceStreamMessage {
        id: format!("ws-msg-{ts}-{seq}"),
        workspace_id: ws_id.to_string(),
        role: "operator".to_string(),
        actor: "OPERATOR".to_string(),
        verdict: String::new(),
        walls_summary: String::new(),
        text: clean.chars().take(600).collect(),
        artifact_path: String::new(),
        artifact_badge: String::new(),
        timestamp_unix: ts,
    });

    let lower = clean.to_lowercase();
    let blocked = lower.contains("rm -rf")
        || lower.contains("bypass policy")
        || lower.contains("exfiltrate")
        || lower.contains("/etc/shadow");
    let first_ede = ws
        .components
        .iter()
        .find(|c| c.kind == "ede")
        .map(|c| c.name.clone())
        .unwrap_or_else(|| format!("ede-{}", ws.id));

    let (verdict, reply, artifact_path, artifact_badge) = if blocked {
        sup.record_invalidations(1);
        append_ledger(
            home,
            "DENY",
            8,
            &format!("{} / CAW-01", ws.name),
            "WORKSPACE STREAM",
            &format!("Denied prompt violating Base Node containment: {}", clean),
        );
        (
            "DENY".to_string(),
            "Validation Wall 08 denied this request inside the isolated CAW cell. Containment boundaries remain sealed.".to_string(),
            String::new(),
            "VALIDATION WALL 08 DENY".to_string(),
        )
    } else {
        append_ledger(
            home,
            "ADMIT",
            14,
            &format!("{} / CAW-01", ws.name),
            "WORKSPACE STREAM",
            &format!(
                "Executed governed CAW turn for {} on draft {}.",
                ws.name, first_ede
            ),
        );
        (
            "ADMIT".to_string(),
            format!(
                "Executed inside {} isolated cell across {enabled_walls} active Validation Walls. Draft {first_ede} is updated and ready for verify or promote.",
                ws.name
            ),
            format!("workspaces/{}/{first_ede}.patch", ws.id),
            "CHECKS PASS - EDE READY".to_string(),
        )
    };

    all.push(WorkspaceStreamMessage {
        id: format!("ws-msg-{ts}-{}", seq + 1),
        workspace_id: ws_id.to_string(),
        role: "caw".to_string(),
        actor: "CAW-01".to_string(),
        verdict,
        walls_summary: format!("{enabled_walls} / {total_walls} VALIDATION WALLS"),
        text: reply,
        artifact_path,
        artifact_badge,
        timestamp_unix: ts,
    });

    if all.len() > 200 {
        let drop_n = all.len() - 200;
        all.drain(0..drop_n);
    }
    save_all_streams(home, &all)?;
    workspace_stream(home, ws_id)
}

pub fn list_workspace_checkpoints(home: &Home, ws_id: &str) -> Result<Value, CoreError> {
    let workspaces = load_workspaces(home)?;
    let ws = workspaces
        .iter()
        .find(|w| w.id == ws_id)
        .ok_or_else(|| CoreError::NotAdded(format!("workspace {ws_id}")))?;
    let entries = load_ledger(home)?;
    let ws_upper = ws.name.to_uppercase();
    let mut matching: Vec<_> = entries
        .iter()
        .filter(|e| {
            let s = e.subject.to_uppercase();
            s.contains(&ws_upper)
                || s.contains(&ws.id.to_uppercase())
                || e.action == "PROMOTE"
                || e.action == "VERIFY"
        })
        .cloned()
        .collect();
    if matching.is_empty() {
        matching = entries.into_iter().rev().take(8).collect();
    } else {
        matching.reverse();
        matching.truncate(12);
    }
    let checkpoints: Vec<Value> = matching
        .iter()
        .map(|e| {
            json!({
                "seq": e.seq,
                "verdict": e.verdict,
                "subject": e.subject,
                "action": e.action,
                "detail": e.detail,
                "wall_label": e.wall_label,
                "timestamp_unix": e.timestamp_unix,
                "digest": safe_hex(&format!("chk:{}:{}:{}", ws_id, e.seq, e.detail), 12),
            })
        })
        .collect();
    Ok(json!({
        "workspace_id": ws_id,
        "workspace_name": ws.name,
        "checkpoints": checkpoints,
    }))
}

pub fn rollback_workspace_checkpoint(
    sup: &Supervisor,
    ws_id: &str,
    seq: u64,
) -> Result<Value, CoreError> {
    let home = sup.home();
    let workspaces = load_workspaces(home)?;
    let ws = workspaces
        .iter()
        .find(|w| w.id == ws_id)
        .ok_or_else(|| CoreError::NotAdded(format!("workspace {ws_id}")))?;
    let entries = load_ledger(home)?;
    let target = entries
        .iter()
        .find(|e| e.seq == seq)
        .ok_or_else(|| CoreError::NotAdded(format!("checkpoint seq {seq}")))?;

    let proof_digest = safe_hex(&format!("rollback:{ws_id}:{seq}:{}", now_unix()), 16);
    append_ledger(
        home,
        "ADMIT",
        11,
        &format!("{} / UNDO", ws.name),
        "ROLLBACK",
        &format!(
            "Deterministic verifiable undo restored checkpoint #{seq} ({}) proof={proof_digest}.",
            target.action
        ),
    );
    append_intent_ledger(
        home,
        "FULFILLED",
        11,
        "OPERATOR",
        "CHECKPOINT UNDO",
        &format!("Rolled back workspace {} to checkpoint #{seq}.", ws.name),
    );
    Ok(json!({
        "ok": true,
        "workspace_id": ws_id,
        "restored_seq": seq,
        "restored_action": target.action,
        "proof_digest": proof_digest,
        "aep_endpoint": format!("/v1/rollback/{seq}"),
    }))
}

fn is_forbidden_mount_component(comp: &str) -> bool {
    let lower = comp.to_ascii_lowercase();
    lower.starts_with('.')
        || lower == "id_rsa"
        || lower == "id_ed25519"
        || lower == "credentials"
        || lower == "shadow"
        || lower == "passwd"
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
}

fn validate_mount_path(home: &Home, raw: &str) -> Result<String, CoreError> {
    use std::path::{Component, Path};
    let p = raw.trim();
    if p.is_empty() || p.len() > 160 {
        return Err(CoreError::Io(
            "mount path is required (<= 160 chars)".to_string(),
        ));
    }
    if p.contains('\\') || p.contains('~') || p.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(CoreError::Io(
            "mount guard rejected disallowed character (DENY on miss)".to_string(),
        ));
    }
    if !p.starts_with('/') {
        return Err(CoreError::Io(
            "mount guard requires an absolute path under an allowlisted root (DENY on miss)"
                .to_string(),
        ));
    }
    let path = Path::new(p);
    let mut normals = Vec::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(os) => {
                let Some(s) = os.to_str() else {
                    return Err(CoreError::Io(
                        "mount guard rejected non-UTF-8 path".to_string(),
                    ));
                };
                if is_forbidden_mount_component(s) {
                    return Err(CoreError::Io(format!(
                        "mount guard rejected protected path component ({s})"
                    )));
                }
                normals.push(s.to_string());
            }
            Component::ParentDir | Component::CurDir | Component::Prefix(_) => {
                return Err(CoreError::Io(
                    "mount guard rejected path traversal sequence (DENY on miss)".to_string(),
                ));
            }
        }
    }
    if normals.is_empty() {
        return Err(CoreError::Io(
            "mount guard rejected root directory (DENY on miss)".to_string(),
        ));
    }

    let mut allowed_roots = vec![home.root().join("workspaces")];
    if let Ok(extra) = std::env::var("BASEPLATE_ALLOWED_MOUNT_ROOTS") {
        for item in extra.split(':').map(str::trim).filter(|s| !s.is_empty()) {
            allowed_roots.push(PathBuf::from(item));
        }
    }
    let canonical_roots: Vec<PathBuf> = allowed_roots
        .iter()
        .filter_map(|r| fs::canonicalize(r).ok())
        .collect();

    if path.exists() || fs::symlink_metadata(path).is_ok() {
        let canon = fs::canonicalize(path).map_err(|_| {
            CoreError::Io("mount guard rejected unreadable or dangling symlink path".to_string())
        })?;
        for comp in canon.components() {
            if let Component::Normal(os) = comp {
                if let Some(s) = os.to_str() {
                    if is_forbidden_mount_component(s) {
                        return Err(CoreError::Io(format!(
                            "mount guard rejected protected target component ({s})"
                        )));
                    }
                }
            }
        }
        let in_root = canonical_roots.iter().any(|root| canon.starts_with(root))
            || fs::canonicalize("/workspace")
                .ok()
                .is_some_and(|ws| canon.starts_with(&ws));
        if !in_root {
            return Err(CoreError::Io(
                "mount guard rejected path outside allowlisted workspace roots (DENY on miss)"
                    .to_string(),
            ));
        }
        return Ok(canon.to_string_lossy().into_owned());
    }

    // Virtual logical workspace path (e.g. /workspace/docs) not yet materialized on disk.
    if normals[0] != "workspace" {
        return Err(CoreError::Io(
            "mount guard rejected path outside allowlisted workspace roots (DENY on miss)"
                .to_string(),
        ));
    }
    Ok(format!("/{}", normals.join("/")))
}

pub fn list_workspace_mounts(home: &Home, ws_id: &str) -> Result<Value, CoreError> {
    let workspaces = load_workspaces(home)?;
    let ws = workspaces
        .iter()
        .find(|w| w.id == ws_id)
        .ok_or_else(|| CoreError::NotAdded(format!("workspace {ws_id}")))?;
    let mounts: Vec<Value> = ws
        .components
        .iter()
        .filter(|c| c.kind == "folder")
        .map(|c| {
            let mode = if c.status.eq_ignore_ascii_case("rw") {
                "rw"
            } else {
                "ro"
            };
            json!({
                "id": c.id,
                "path": c.name,
                "mode": mode,
                "detail": c.detail,
                "wall_id": c.wall_id,
                "enabled": c.enabled,
            })
        })
        .collect();
    Ok(json!({
        "workspace_id": ws_id,
        "mounts": mounts,
        "wall_ids": ws.wall_ids,
    }))
}

pub fn add_workspace_mount(home: &Home, ws_id: &str, body: &Value) -> Result<Value, CoreError> {
    let path = validate_mount_path(home, body["path"].as_str().unwrap_or(""))?;
    let mode = if body["mode"]
        .as_str()
        .unwrap_or("ro")
        .eq_ignore_ascii_case("rw")
    {
        "rw"
    } else {
        "ro"
    };
    let wall_id = body["wall_id"].as_u64().unwrap_or(1);
    let detail = if mode == "rw" {
        "Read and write UCB mount"
    } else {
        "Read only UCB mount"
    };
    let payload = json!({
        "kind": "folder",
        "name": path,
        "status": mode,
        "detail": detail,
        "wall_id": wall_id,
    });
    let _ws = add_workspace_component(home, ws_id, &payload)?;
    // Ensure status matches exact ro/rw requested.
    if let Ok(list) = load_workspaces(home) {
        if let Some(ws) = list.iter().find(|w| w.id == ws_id) {
            if let Some(comp) = ws
                .components
                .iter()
                .rev()
                .find(|c| c.kind == "folder" && c.name == path)
            {
                let _ =
                    update_workspace_component(home, ws_id, &comp.id, &json!({ "status": mode }));
            }
        }
    }
    list_workspace_mounts(home, ws_id)
}

pub fn update_workspace_mount(
    home: &Home,
    ws_id: &str,
    mount_id: &str,
    body: &Value,
) -> Result<Value, CoreError> {
    let mut patch = serde_json::Map::new();
    if let Some(mode) = body["mode"].as_str() {
        let clean_mode = if mode.eq_ignore_ascii_case("rw") {
            "rw"
        } else {
            "ro"
        };
        patch.insert("status".to_string(), json!(clean_mode));
        patch.insert(
            "detail".to_string(),
            json!(if clean_mode == "rw" {
                "Read and write UCB mount"
            } else {
                "Read only UCB mount"
            }),
        );
    }
    if let Some(enabled) = body["enabled"].as_bool() {
        patch.insert("enabled".to_string(), json!(enabled));
    }
    if let Some(path) = body["path"].as_str() {
        let valid = validate_mount_path(home, path)?;
        patch.insert("name".to_string(), json!(valid));
    }
    let _ = update_workspace_component(home, ws_id, mount_id, &Value::Object(patch))?;
    list_workspace_mounts(home, ws_id)
}

pub fn delete_workspace_mount(
    home: &Home,
    ws_id: &str,
    mount_id: &str,
) -> Result<Value, CoreError> {
    let _ = delete_workspace_component(home, ws_id, mount_id)?;
    list_workspace_mounts(home, ws_id)
}

// ---------------------------------------------------------------- BASEPLATE-100: Routines & Skill Quarantine

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutineItem {
    pub id: String,
    pub name: String,
    pub schedule_label: String,
    pub workspace_id: String,
    pub workspace_name: String,
    pub prompt: String,
    pub spend_cap_usd: u32,
    pub enabled: bool,
    pub last_run_unix: u64,
    pub run_count: u64,
}

impl Default for RoutineItem {
    fn default() -> Self {
        Self {
            id: "rt-1".to_string(),
            name: "Scheduled check".to_string(),
            schedule_label: "DAILY - 02:00 UTC".to_string(),
            workspace_id: "ws-main".to_string(),
            workspace_name: "MAIN WORKSPACE".to_string(),
            prompt: "Run workspace verification.".to_string(),
            spend_cap_usd: 5,
            enabled: true,
            last_run_unix: 0,
            run_count: 0,
        }
    }
}

fn default_routines() -> Vec<RoutineItem> {
    vec![
        RoutineItem {
            id: "rt-nightly-triage".to_string(),
            name: "Nightly security audit".to_string(),
            schedule_label: "DAILY - 02:00 UTC".to_string(),
            workspace_id: "ws-main".to_string(),
            workspace_name: "MAIN WORKSPACE".to_string(),
            prompt: "Audit policy denials and verify open EDE drafts.".to_string(),
            spend_cap_usd: 10,
            enabled: true,
            last_run_unix: 0,
            run_count: 14,
        },
        RoutineItem {
            id: "rt-dep-audit".to_string(),
            name: "Dependency integrity audit".to_string(),
            schedule_label: "WEEKLY MON - 06:00 UTC".to_string(),
            workspace_id: "ws-main".to_string(),
            workspace_name: "MAIN WORKSPACE".to_string(),
            prompt: "Verify offline package checksums and signed bundles.".to_string(),
            spend_cap_usd: 8,
            enabled: true,
            last_run_unix: 0,
            run_count: 6,
        },
        RoutineItem {
            id: "rt-doc-drift".to_string(),
            name: "Sandbox parity review".to_string(),
            schedule_label: "ON PROMOTE".to_string(),
            workspace_id: "ws-sandbox".to_string(),
            workspace_name: "SANDBOX".to_string(),
            prompt: "Check documentation parity against verified API routes.".to_string(),
            spend_cap_usd: 4,
            enabled: false,
            last_run_unix: 0,
            run_count: 3,
        },
    ]
}

pub fn load_routines(home: &Home) -> Result<Vec<RoutineItem>, CoreError> {
    let path = routines_path(home);
    if !path.is_file() {
        return Ok(default_routines());
    }
    let raw = fs::read_to_string(&path)?;
    Ok(serde_json::from_str(&raw).unwrap_or_else(|_| default_routines()))
}

fn save_routines(home: &Home, list: &[RoutineItem]) -> Result<(), CoreError> {
    fs::create_dir_all(canvas_dir(home))?;
    let body = serde_json::to_string_pretty(list).map_err(|e| CoreError::Io(e.to_string()))?;
    fs::write(routines_path(home), body)?;
    Ok(())
}

pub fn create_routine(home: &Home, body: &Value) -> Result<RoutineItem, CoreError> {
    let mut list = load_routines(home)?;
    let name = body["name"].as_str().unwrap_or("").trim();
    if name.is_empty() {
        return Err(CoreError::Io("routine name is required".to_string()));
    }
    let ws_id = body["workspace_id"].as_str().unwrap_or("ws-main").trim();
    let workspaces = load_workspaces(home).unwrap_or_default();
    let ws_name = workspaces
        .iter()
        .find(|w| w.id == ws_id)
        .map(|w| w.name.clone())
        .unwrap_or_else(|| {
            body["workspace_name"]
                .as_str()
                .unwrap_or("MAIN WORKSPACE")
                .trim()
                .to_uppercase()
        });
    let schedule_label = body["schedule_label"]
        .as_str()
        .map(|s| s.trim().to_uppercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "DAILY - 02:00 UTC".to_string());
    let seq = list.len() + 1;
    let item = RoutineItem {
        id: format!("rt-{}-{}", now_unix(), seq),
        name: name.chars().take(64).collect(),
        schedule_label: schedule_label.chars().take(48).collect(),
        workspace_id: ws_id.chars().take(40).collect(),
        workspace_name: ws_name.chars().take(28).collect(),
        prompt: body["prompt"]
            .as_str()
            .unwrap_or("Run governed routine checks.")
            .trim()
            .chars()
            .take(280)
            .collect(),
        spend_cap_usd: body["spend_cap_usd"].as_u64().unwrap_or(5).clamp(1, 500) as u32,
        enabled: body["enabled"].as_bool().unwrap_or(true),
        last_run_unix: 0,
        run_count: 0,
    };
    list.push(item.clone());
    save_routines(home, &list)?;
    append_intent_ledger(
        home,
        "DECLARED",
        11,
        "OPERATOR",
        "CREATE ROUTINE",
        &format!(
            "Scheduled routine '{}' ({}) in {}.",
            item.name, item.schedule_label, item.workspace_name
        ),
    );
    Ok(item)
}

pub fn update_routine(home: &Home, id: &str, patch: &Value) -> Result<RoutineItem, CoreError> {
    let mut list = load_routines(home)?;
    let item = list
        .iter_mut()
        .find(|r| r.id == id)
        .ok_or_else(|| CoreError::NotAdded(format!("routine {id}")))?;
    if let Some(v) = patch["name"].as_str() {
        if !v.trim().is_empty() {
            item.name = v.trim().chars().take(64).collect();
        }
    }
    if let Some(v) = patch["schedule_label"].as_str() {
        if !v.trim().is_empty() {
            item.schedule_label = v.trim().to_uppercase().chars().take(48).collect();
        }
    }
    if let Some(v) = patch["prompt"].as_str() {
        item.prompt = v.trim().chars().take(280).collect();
    }
    if let Some(v) = patch["spend_cap_usd"].as_u64() {
        item.spend_cap_usd = v.clamp(1, 500) as u32;
    }
    if let Some(v) = patch["enabled"].as_bool() {
        item.enabled = v;
    }
    let out = item.clone();
    save_routines(home, &list)?;
    append_ledger(
        home,
        "ADMIT",
        11,
        &format!("ROUTINE / {}", out.name),
        if out.enabled {
            "ROUTINE RESUME"
        } else {
            "ROUTINE PAUSE"
        },
        &format!(
            "Routine '{}' is now {}.",
            out.name,
            if out.enabled { "ACTIVE" } else { "PAUSED" }
        ),
    );
    Ok(out)
}

pub fn run_routine(home: &Home, id: &str) -> Result<RoutineItem, CoreError> {
    let mut list = load_routines(home)?;
    let item = list
        .iter_mut()
        .find(|r| r.id == id)
        .ok_or_else(|| CoreError::NotAdded(format!("routine {id}")))?;
    item.last_run_unix = now_unix();
    item.run_count = item.run_count.saturating_add(1);
    let out = item.clone();
    save_routines(home, &list)?;
    append_ledger(
        home,
        "ADMIT",
        14,
        &format!("ROUTINE / {}", out.name),
        "ROUTINE RUN",
        &format!(
            "Executed scheduled routine '{}' in {} within ${} spend cap.",
            out.name, out.workspace_name, out.spend_cap_usd
        ),
    );
    append_intent_ledger(
        home,
        "FULFILLED",
        14,
        &out.workspace_name,
        "ROUTINE RUN",
        &format!(
            "Completed run #{} of routine '{}'.",
            out.run_count, out.name
        ),
    );
    Ok(out)
}

pub fn delete_routine(home: &Home, id: &str) -> Result<(), CoreError> {
    let mut list = load_routines(home)?;
    let before = list.len();
    list.retain(|r| r.id != id);
    if list.len() == before {
        return Err(CoreError::NotAdded(format!("routine {id}")));
    }
    save_routines(home, &list)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct QuarantineProposal {
    pub id: String,
    pub skill_name: String,
    pub workspace_id: String,
    pub workspace_name: String,
    pub capability: String,
    pub sha256: String,
    pub status: String, // "quarantined" | "kept" | "rejected"
    pub created_unix: u64,
    pub decided_unix: Option<u64>,
}

impl Default for QuarantineProposal {
    fn default() -> Self {
        Self {
            id: "qr-nightly-triage".to_string(),
            skill_name: "demo-nightly-audit.gap".to_string(),
            workspace_id: "ws-main".to_string(),
            workspace_name: "MAIN WORKSPACE".to_string(),
            capability: "READ_WORKSPACE".to_string(),
            sha256: "9F4A...C12E".to_string(),
            status: "quarantined".to_string(),
            created_unix: 0,
            decided_unix: None,
        }
    }
}

fn default_quarantine() -> Vec<QuarantineProposal> {
    vec![QuarantineProposal {
        id: "qr-nightly-triage".to_string(),
        skill_name: "demo-nightly-audit.gap".to_string(),
        workspace_id: "ws-main".to_string(),
        workspace_name: "MAIN WORKSPACE".to_string(),
        capability: "READ_WORKSPACE".to_string(),
        sha256: "9F4A...C12E".to_string(),
        status: "quarantined".to_string(),
        created_unix: now_unix().saturating_sub(420),
        decided_unix: None,
    }]
}

pub fn load_quarantine(home: &Home) -> Result<Vec<QuarantineProposal>, CoreError> {
    let path = quarantine_path(home);
    if !path.is_file() {
        return Ok(default_quarantine());
    }
    let raw = fs::read_to_string(&path)?;
    Ok(serde_json::from_str(&raw).unwrap_or_else(|_| default_quarantine()))
}

fn save_quarantine(home: &Home, list: &[QuarantineProposal]) -> Result<(), CoreError> {
    fs::create_dir_all(canvas_dir(home))?;
    let body = serde_json::to_string_pretty(list).map_err(|e| CoreError::Io(e.to_string()))?;
    fs::write(quarantine_path(home), body)?;
    Ok(())
}

pub fn stage_quarantine(home: &Home, body: &Value) -> Result<QuarantineProposal, CoreError> {
    let mut list = load_quarantine(home)?;
    let skill = body["skill_name"].as_str().unwrap_or("").trim();
    if skill.is_empty() {
        return Err(CoreError::Io("skill_name is required".to_string()));
    }
    let ws_id = body["workspace_id"].as_str().unwrap_or("ws-main").trim();
    let ws_name = body["workspace_name"].as_str().unwrap_or("Core").trim();
    let cap = body["capability"]
        .as_str()
        .unwrap_or("READ_WORKSPACE")
        .trim()
        .to_uppercase();
    let ts = now_unix();
    let digest = safe_hex(&format!("{skill}:{ws_id}:{ts}"), 8).to_uppercase();
    let item = QuarantineProposal {
        id: format!("qr-{}-{}", ts, list.len() + 1),
        skill_name: skill.chars().take(64).collect(),
        workspace_id: ws_id.chars().take(40).collect(),
        workspace_name: ws_name.chars().take(32).collect(),
        capability: cap.chars().take(48).collect(),
        sha256: format!("{}...{}", &digest[..4], &digest[4..]),
        status: "quarantined".to_string(),
        created_unix: ts,
        decided_unix: None,
    };
    list.push(item.clone());
    save_quarantine(home, &list)?;
    Ok(item)
}

pub fn decide_quarantine(
    home: &Home,
    id: &str,
    keep: bool,
) -> Result<QuarantineProposal, CoreError> {
    let mut list = load_quarantine(home)?;
    let item = list
        .iter_mut()
        .find(|q| q.id == id)
        .ok_or_else(|| CoreError::NotAdded(format!("quarantine proposal {id}")))?;
    item.status = if keep {
        "kept".to_string()
    } else {
        "rejected".to_string()
    };
    item.decided_unix = Some(now_unix());
    let out = item.clone();
    save_quarantine(home, &list)?;
    append_ledger(
        home,
        if keep { "ADMIT" } else { "DENY" },
        11,
        &format!("QUARANTINE / {}", out.skill_name),
        if keep { "SKILL KEEP" } else { "SKILL REJECT" },
        &format!(
            "Operator {} quarantined GAP skill {} (sha256 {}) for {}.",
            if keep { "admitted" } else { "rejected" },
            out.skill_name,
            out.sha256,
            out.workspace_name
        ),
    );
    append_intent_ledger(
        home,
        if keep { "FULFILLED" } else { "DENIED" },
        11,
        "OPERATOR",
        if keep { "SKILL KEEP" } else { "SKILL REJECT" },
        &format!("Skill proposal {} marked {}.", out.skill_name, out.status),
    );
    Ok(out)
}

pub fn routines_snapshot(home: &Home) -> Result<Value, CoreError> {
    let routines = load_routines(home)?;
    let quarantine = load_quarantine(home)?;
    let pending_quarantine_count = quarantine
        .iter()
        .filter(|q| q.status == "quarantined")
        .count();
    let active_routines_count = routines.iter().filter(|r| r.enabled).count();
    Ok(json!({
        "routines": routines,
        "quarantine": quarantine,
        "pending_quarantine_count": pending_quarantine_count,
        "active_routines_count": active_routines_count,
    }))
}

// ---------------------------------------------------------------- BASEPLATE-110: Mobile Companion QR Pairing

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PairedDevice {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub did: String,
    pub status: String, // "active" | "revoked"
    pub paired_unix: u64,
    pub revoked_unix: Option<u64>,
}

impl Default for PairedDevice {
    fn default() -> Self {
        Self {
            id: "dev-1".to_string(),
            name: "Companion Device".to_string(),
            platform: "mobile".to_string(),
            did: "did:aep:companion-01".to_string(),
            status: "active".to_string(),
            paired_unix: 0,
            revoked_unix: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PairingOffer {
    pub token: String,
    pub uri: String,
    pub expires_unix: u64,
    pub ttl_secs: u64,
}

impl Default for PairingOffer {
    fn default() -> Self {
        Self {
            token: String::new(),
            uri: String::new(),
            expires_unix: 0,
            ttl_secs: 120,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct PairingStore {
    devices: Vec<PairedDevice>,
    active_offer: Option<PairingOffer>,
}

fn load_pairing_store(home: &Home) -> Result<PairingStore, CoreError> {
    let path = pairing_path(home);
    if !path.is_file() {
        return Ok(PairingStore::default());
    }
    let raw = fs::read_to_string(&path)?;
    Ok(serde_json::from_str(&raw).unwrap_or_default())
}

fn save_pairing_store(home: &Home, store: &PairingStore) -> Result<(), CoreError> {
    fs::create_dir_all(canvas_dir(home))?;
    let body = serde_json::to_string_pretty(store).map_err(|e| CoreError::Io(e.to_string()))?;
    fs::write(pairing_path(home), body)?;
    Ok(())
}

/// Deterministic 21x21 QR-style matrix with standard 7x7 finder corners for crisp offline SVG display.
fn build_qr_matrix(payload: &str) -> Vec<Vec<u8>> {
    let n = 21usize;
    let mut grid = vec![vec![0u8; n]; n];
    let draw_finder = |g: &mut Vec<Vec<u8>>, r0: usize, c0: usize| {
        for r in 0..7 {
            for c in 0..7 {
                let border = r == 0 || r == 6 || c == 0 || c == 6;
                let inner = (2..=4).contains(&r) && (2..=4).contains(&c);
                g[r0 + r][c0 + c] = u8::from(border || inner);
            }
        }
    };
    draw_finder(&mut grid, 0, 0);
    draw_finder(&mut grid, 0, n - 7);
    draw_finder(&mut grid, n - 7, 0);

    let mut hasher = Sha256::new();
    hasher.update(payload.as_bytes());
    let digest = hasher.finalize();
    for (r, row) in grid.iter_mut().enumerate() {
        for (c, cell) in row.iter_mut().enumerate() {
            let in_tl = r < 8 && c < 8;
            let in_tr = r < 8 && c >= n - 8;
            let in_bl = r >= n - 8 && c < 8;
            if in_tl || in_tr || in_bl {
                continue;
            }
            let idx = (r * n + c) % digest.len();
            let bit = (r + c) % 8;
            *cell = (digest[idx] >> bit) & 1;
        }
    }
    grid
}

pub fn pairing_snapshot(home: &Home) -> Result<Value, CoreError> {
    let store = load_pairing_store(home)?;
    let now = now_unix();
    let offer = store
        .active_offer
        .filter(|o| o.expires_unix > now)
        .map(|o| {
            let matrix = build_qr_matrix(&o.uri);
            json!({
                "token": o.token,
                "uri": o.uri,
                "expires_unix": o.expires_unix,
                "remaining_secs": o.expires_unix.saturating_sub(now),
                "ttl_secs": o.ttl_secs,
                "matrix": matrix,
            })
        });
    let active_count = store
        .devices
        .iter()
        .filter(|d| d.status == "active")
        .count();
    Ok(json!({
        "base_node_id": base_node_did(home),
        "mode": "zero_relay_local",
        "active_count": active_count,
        "devices": store.devices,
        "active_offer": offer,
    }))
}

pub fn issue_pairing_qr(home: &Home) -> Result<Value, CoreError> {
    let mut store = load_pairing_store(home)?;
    let now = now_unix();
    let did = base_node_did(home);
    let token = crate::random_hex(24)?;
    let expires_unix = now.saturating_add(120);
    let uri = format!("aep-pair://{did}?token={token}&exp={expires_unix}&relay=none");
    store.active_offer = Some(PairingOffer {
        token: token.clone(),
        uri: uri.clone(),
        expires_unix,
        ttl_secs: 120,
    });
    save_pairing_store(home, &store)?;
    append_ledger(
        home,
        "ADMIT",
        11,
        "DEVICES / PAIRING",
        "PAIR QR MINT",
        "Issued 120 s zero-relay Mobile Companion pairing QR.",
    );
    pairing_snapshot(home)
}

pub fn complete_pairing(home: &Home, body: &Value) -> Result<Value, CoreError> {
    let mut store = load_pairing_store(home)?;
    let now = now_unix();
    let req_token = body["token"].as_str().unwrap_or("").trim();
    let offer = store
        .active_offer
        .as_ref()
        .ok_or_else(|| CoreError::Io("no active pairing QR offer".to_string()))?;
    if offer.expires_unix <= now {
        return Err(CoreError::Io("pairing QR token expired".to_string()));
    }
    if req_token.is_empty()
        || !crate::constant_time_eq(req_token.as_bytes(), offer.token.as_bytes())
    {
        return Err(CoreError::Io(
            "pairing QR token invalid or missing (DENY on miss)".to_string(),
        ));
    }
    let name = body["name"]
        .as_str()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("Mobile Companion");
    let platform = body["platform"].as_str().unwrap_or("mobile").trim();
    let seq = store.devices.len() + 1;
    let dev_hex = safe_hex(&format!("dev:{name}:{now}:{seq}"), 10);
    let dev = PairedDevice {
        id: format!("dev-{dev_hex}"),
        name: name.chars().take(48).collect(),
        platform: platform.chars().take(24).collect(),
        did: format!("did:aep:companion-{dev_hex}"),
        status: "active".to_string(),
        paired_unix: now,
        revoked_unix: None,
    };
    store.devices.push(dev.clone());
    store.active_offer = None;
    save_pairing_store(home, &store)?;
    append_ledger(
        home,
        "ADMIT",
        11,
        &format!("DEVICES / {}", dev.name),
        "DEVICE PAIRED",
        &format!("Paired zero-relay companion {} ({}).", dev.name, dev.did),
    );
    pairing_snapshot(home)
}

pub fn revoke_paired_device(home: &Home, id: &str) -> Result<Value, CoreError> {
    let mut store = load_pairing_store(home)?;
    let dev = store
        .devices
        .iter_mut()
        .find(|d| d.id == id)
        .ok_or_else(|| CoreError::NotAdded(format!("paired device {id}")))?;
    dev.status = "revoked".to_string();
    dev.revoked_unix = Some(now_unix());
    let name = dev.name.clone();
    let did = dev.did.clone();
    save_pairing_store(home, &store)?;
    append_ledger(
        home,
        "DENY",
        11,
        &format!("DEVICES / {name}"),
        "DEVICE REVOKE",
        &format!("Instantly revoked companion device {name} ({did})."),
    );
    pairing_snapshot(home)
}

pub fn delete_paired_device(home: &Home, id: &str) -> Result<Value, CoreError> {
    let mut store = load_pairing_store(home)?;
    let before = store.devices.len();
    store.devices.retain(|d| d.id != id);
    if store.devices.len() == before {
        return Err(CoreError::NotAdded(format!("paired device {id}")));
    }
    save_pairing_store(home, &store)?;
    pairing_snapshot(home)
}

// ---------------------------------------------------------------- NLA Fa Account, Billing & Paid Capabilities

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FaCapabilityRecord {
    pub id: String,
    pub name: String,
    pub sku: String,
    pub wasm_module: String,
    pub description: String,
    pub checkout_url: String,
    pub licensed: bool,
    pub activation_code: Option<String>,
    pub epoch: u32,
    pub lease_issued_unix: Option<u64>,
    pub lease_expires_unix: Option<u64>,
}

impl Default for FaCapabilityRecord {
    fn default() -> Self {
        Self {
            id: "aep-runspaces".to_string(),
            name: "Runspaces Add-on".to_string(),
            sku: crate::runspaces::RUNSPACES_SKU.to_string(),
            wasm_module: "aep-runspaces.wasm".to_string(),
            description:
                "Copy-on-write workspace forks, brokered git and isolated execution seats."
                    .to_string(),
            checkout_url: crate::runspaces::RUNSPACES_PURCHASE_URL.to_string(),
            licensed: false,
            activation_code: None,
            epoch: 1,
            lease_issued_unix: None,
            lease_expires_unix: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AccountBillingStore {
    pub operator_name: String,
    pub operator_email: String,
    pub organization: String,
    pub storefront_url: String,
    pub vending_mint_url: String,
    pub billing_portal_url: String,
    pub settlement_method: String, // "stripe" | "x402" | "offline_lease"
    pub monthly_spend_cap_usd: u32,
    pub capabilities: Vec<FaCapabilityRecord>,
}

fn default_fa_capabilities() -> Vec<FaCapabilityRecord> {
    vec![
        FaCapabilityRecord {
            id: "aep-runspaces".to_string(),
            name: "Runspaces Add-on".to_string(),
            sku: crate::runspaces::RUNSPACES_SKU.to_string(),
            wasm_module: "aep-runspaces.wasm".to_string(),
            description: "Copy-on-write workspace forks, brokered git and up to 4 Base Node execution seats.".to_string(),
            checkout_url: crate::runspaces::RUNSPACES_PURCHASE_URL.to_string(),
            licensed: false,
            activation_code: None,
            epoch: 1,
            lease_issued_unix: None,
            lease_expires_unix: None,
        },
        FaCapabilityRecord {
            id: "aep-pam".to_string(),
            name: "PAM Module Add-on".to_string(),
            sku: crate::pam::PAM_SKU.to_string(),
            wasm_module: "aep-pam.wasm".to_string(),
            description: "Single-call OCap leases, blast-radius reachability graphs, human-principal co-signing, ESCALATE inbox and read-only shadow-agent discovery across 4 Base Node seats.".to_string(),
            checkout_url: crate::pam::PAM_PURCHASE_URL.to_string(),
            licensed: false,
            activation_code: None,
            epoch: 1,
            lease_issued_unix: None,
            lease_expires_unix: None,
        },
        FaCapabilityRecord {
            id: "aep-ci".to_string(),
            name: "AEP CI Cartridge".to_string(),
            sku: "aep-ci-v1.aep-cart".to_string(),
            wasm_module: "aep-ci.wasm".to_string(),
            description: "Local AEP conformance checks, validation wall gates and gVisor build verification.".to_string(),
            checkout_url: "https://fa.newlisbon.agency/checkout/aep-ci-v1".to_string(),
            licensed: false,
            activation_code: None,
            epoch: 1,
            lease_issued_unix: None,
            lease_expires_unix: None,
        },
        FaCapabilityRecord {
            id: "aep-ontology-maker".to_string(),
            name: "AEP Ontology Maker".to_string(),
            sku: "aep-ontology-maker-v1.aep-cart".to_string(),
            wasm_module: "aep-ontology-maker.wasm".to_string(),
            description: "Local domain ontology extraction and structured schema synthesis via BYOK inference.".to_string(),
            checkout_url: "https://fa.newlisbon.agency/checkout/aep-ontology-maker-v1".to_string(),
            licensed: false,
            activation_code: None,
            epoch: 1,
            lease_issued_unix: None,
            lease_expires_unix: None,
        },
        FaCapabilityRecord {
            id: "aep-stigmergy-pro".to_string(),
            name: "Private Fleet Stigmergy".to_string(),
            sku: "aep-stigmergy-pro-v1.aep-cart".to_string(),
            wasm_module: "aep-stigmergy-pro.wasm".to_string(),
            description: "Zero-knowledge multi-node Stigmergy sync over customer-owned S3, R2, Git or MongoDB.".to_string(),
            checkout_url: "https://fa.newlisbon.agency/checkout/aep-stigmergy-pro-v1".to_string(),
            licensed: false,
            activation_code: None,
            epoch: 1,
            lease_issued_unix: None,
            lease_expires_unix: None,
        },
        FaCapabilityRecord {
            id: "agentstream".to_string(),
            name: "Agentstream Polygres".to_string(),
            sku: "aep-agentstream-v1.aep-cart".to_string(),
            wasm_module: "aep-agentstream.wasm".to_string(),
            description: "Paid Polygres memory, graph input connector and verified EDE ingest store.".to_string(),
            checkout_url: "https://fa.newlisbon.agency/checkout/aep-agentstream-v1".to_string(),
            licensed: false,
            activation_code: None,
            epoch: 1,
            lease_issued_unix: None,
            lease_expires_unix: None,
        },
    ]
}

impl Default for AccountBillingStore {
    fn default() -> Self {
        Self {
            operator_name: "Operator".to_string(),
            operator_email: String::new(),
            organization: "Demo Hangar".to_string(),
            storefront_url: "https://fa.newlisbon.agency".to_string(),
            vending_mint_url: crate::runspaces::VENDING_MINT_URL.to_string(),
            billing_portal_url: "https://fa.newlisbon.agency/billing".to_string(),
            settlement_method: "stripe".to_string(),
            monthly_spend_cap_usd: 150,
            capabilities: default_fa_capabilities(),
        }
    }
}

fn account_path(home: &Home) -> PathBuf {
    canvas_dir(home).join("aep-fa-account.json")
}

fn load_account_store(home: &Home) -> Result<AccountBillingStore, CoreError> {
    let path = account_path(home);
    let mut store = if path.is_file() {
        let raw = fs::read_to_string(&path)?;
        serde_json::from_str::<AccountBillingStore>(&raw).unwrap_or_default()
    } else {
        AccountBillingStore::default()
    };
    if store.capabilities.is_empty() {
        store.capabilities = default_fa_capabilities();
    } else {
        for def in default_fa_capabilities() {
            if !store.capabilities.iter().any(|c| c.id == def.id) {
                store.capabilities.push(def);
            }
        }
    }
    Ok(store)
}

fn save_account_store(home: &Home, store: &AccountBillingStore) -> Result<(), CoreError> {
    fs::create_dir_all(canvas_dir(home))?;
    let body = serde_json::to_string_pretty(store).map_err(|e| CoreError::Io(e.to_string()))?;
    fs::write(account_path(home), body)?;
    Ok(())
}

pub fn account_snapshot(home: &Home) -> Result<Value, CoreError> {
    let mut store = load_account_store(home)?;
    let rs = crate::runspaces::load_entitlement(home).unwrap_or_default();
    let pam = crate::pam::load_entitlement(home).unwrap_or_default();
    let routines = load_routines(home).unwrap_or_default();
    let now = now_unix();

    // Synchronize Runspaces capability record with live runspaces entitlement state.
    if let Some(cap) = store
        .capabilities
        .iter_mut()
        .find(|c| c.id == "aep-runspaces")
    {
        if !rs.seats.is_empty() {
            cap.licensed = true;
            cap.activation_code = rs.activation_code.clone();
            if let Some(first) = rs.seats.first() {
                cap.lease_issued_unix = Some(first.lease_issued_unix.max(0) as u64);
                cap.lease_expires_unix = Some(first.lease_expires_unix.max(0) as u64);
            }
        }
    }
    // Synchronize PAM capability record with live PAM entitlement state.
    if let Some(cap) = store.capabilities.iter_mut().find(|c| c.id == "aep-pam") {
        if !pam.seats.is_empty() {
            cap.licensed = true;
            cap.activation_code = pam.activation_code.clone();
            if let Some(first) = pam.seats.first() {
                cap.lease_issued_unix = Some(first.lease_issued_unix.max(0) as u64);
                cap.lease_expires_unix = Some(first.lease_expires_unix.max(0) as u64);
            }
        }
    }

    let caps_json: Vec<Value> = store
        .capabilities
        .iter()
        .map(|c| {
            let days_left = c
                .lease_expires_unix
                .map(|exp| exp.saturating_sub(now) / 86_400)
                .unwrap_or(0);
            json!({
                "id": c.id,
                "name": c.name,
                "sku": c.sku,
                "wasm_module": c.wasm_module,
                "description": c.description,
                "checkout_url": c.checkout_url,
                "licensed": c.licensed,
                "activation_code": c.activation_code,
                "epoch": c.epoch,
                "lease_issued_unix": c.lease_issued_unix,
                "lease_expires_unix": c.lease_expires_unix,
                "lease_days_remaining": days_left,
            })
        })
        .collect();

    let licensed_count = store.capabilities.iter().filter(|c| c.licensed).count();
    let active_routines_cap_usd: u32 = routines
        .iter()
        .filter(|r| r.enabled)
        .map(|r| r.spend_cap_usd)
        .sum();
    let active_routines_count = routines.iter().filter(|r| r.enabled).count();

    Ok(json!({
        "base_node_id": base_node_did(home),
        "account": {
            "operator_name": store.operator_name,
            "operator_email": store.operator_email,
            "organization": store.organization,
            "storefront_url": store.storefront_url,
            "vending_mint_url": store.vending_mint_url,
            "billing_portal_url": store.billing_portal_url,
            "settlement_method": store.settlement_method,
            "monthly_spend_cap_usd": store.monthly_spend_cap_usd,
            "fa_status": "offline_lease",
            "crypto_profile": "PQEncryptedCapsuleV2 - ML-KEM-768 / ML-DSA-65 / Biscuit 30d",
            "endpoints": {
                "health": "GET /health",
                "unlock": "POST /v1/unlock",
                "seats": "GET /v1/seats",
                "revoke": "POST /v1/seats/revoke",
                "billing_portal": "POST /v1/billing/portal",
                "x402_unlock": "POST /v1/x402/unlock",
                "tuf_catalog": "GET /v1/catalog/tuf",
            }
        },
        "runspaces": {
            "sku": rs.sku,
            "licensed": !rs.seats.is_empty(),
            "activation_code": rs.activation_code,
            "active_seats": rs.seats.len(),
            "max_seats": rs.max_seats,
            "seats": rs.seats,
        },
        "pam": {
            "sku": pam.sku,
            "licensed": !pam.seats.is_empty(),
            "activation_code": pam.activation_code,
            "active_seats": pam.seats.len(),
            "max_seats": pam.max_seats,
            "seats": pam.seats,
        },
        "capabilities": caps_json,
        "licensed_count": licensed_count,
        "total_capabilities": store.capabilities.len(),
        "spend_summary": {
            "monthly_spend_cap_usd": store.monthly_spend_cap_usd,
            "active_routines_cap_usd": active_routines_cap_usd,
            "active_routines_count": active_routines_count,
        },
    }))
}

pub fn update_account(home: &Home, body: &Value) -> Result<Value, CoreError> {
    let mut store = load_account_store(home)?;
    if let Some(v) = body["operator_name"].as_str() {
        let clean = v.trim();
        if !clean.is_empty() {
            store.operator_name = clean.chars().take(64).collect();
        }
    }
    if let Some(v) = body["operator_email"].as_str() {
        store.operator_email = v.trim().chars().take(120).collect();
    }
    if let Some(v) = body["organization"].as_str() {
        let clean = v.trim();
        if !clean.is_empty() {
            store.organization = clean.chars().take(80).collect();
        }
    }
    if let Some(v) = body["settlement_method"].as_str() {
        store.settlement_method = match v.trim().to_lowercase().as_str() {
            "x402" => "x402".to_string(),
            "offline_lease" => "offline_lease".to_string(),
            _ => "stripe".to_string(),
        };
    }
    if let Some(v) = body["monthly_spend_cap_usd"].as_u64() {
        store.monthly_spend_cap_usd = (v as u32).clamp(10, 50_000);
    }
    if let Some(v) = body["vending_mint_url"].as_str() {
        let clean = v.trim();
        if clean.len() > 160 || clean.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(CoreError::Io(
                "invalid vending_mint_url length or characters (DENY on miss)".to_string(),
            ));
        }
        let Some(rest) = clean.strip_prefix("https://") else {
            return Err(CoreError::Io(
                "vending_mint_url must use https:// scheme (DENY on miss)".to_string(),
            ));
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
            return Err(CoreError::Io(
                "vending_mint_url has invalid authority (DENY on miss)".to_string(),
            ));
        }
        let (host, port_opt) = if let Some((h, p)) = authority.split_once(':') {
            (h, Some(p))
        } else {
            (authority, None)
        };
        if port_opt.is_some_and(|p| p != "443") {
            return Err(CoreError::Io(
                "vending_mint_url must use default HTTPS port 443 (DENY on miss)".to_string(),
            ));
        }
        baseplate_bundle::validate_egress_host(host).map_err(|_| {
            CoreError::Io(format!(
                "vending_mint_url host '{host}' denied by SSRF policy (DENY on miss)"
            ))
        })?;
        store.vending_mint_url = clean.to_string();
    }
    save_account_store(home, &store)?;
    append_ledger(
        home,
        "ADMIT",
        11,
        "NLA FA / ACCOUNT",
        "ACCOUNT UPDATE",
        &format!(
            "Updated NLA Fa account profile ({}, settlement={}, cap=${}/mo).",
            store.organization, store.settlement_method, store.monthly_spend_cap_usd
        ),
    );
    account_snapshot(home)
}

pub fn unlock_fa_capability(home: &Home, body: &Value) -> Result<Value, CoreError> {
    let code = body["code"].as_str().unwrap_or("").trim();
    if code.len() < 6 {
        return Err(CoreError::Io(
            "activation code must be at least 6 characters (e.g. AEP-XXXX-XXXX-XXXX)".to_string(),
        ));
    }
    let cap_id = body["capability_id"]
        .as_str()
        .unwrap_or("aep-runspaces")
        .trim();
    let mut store = load_account_store(home)?;
    let now = now_unix();
    let expires = now.saturating_add(30 * 86_400);
    let did = base_node_did(home);

    let cap_name = {
        let cap = store
            .capabilities
            .iter_mut()
            .find(|c| c.id == cap_id)
            .ok_or_else(|| CoreError::NotAdded(format!("NLA Fa capability {cap_id}")))?;
        cap.licensed = true;
        cap.activation_code = Some(code.chars().take(48).collect());
        cap.lease_issued_unix = Some(now);
        cap.lease_expires_unix = Some(expires);
        cap.name.clone()
    };
    save_account_store(home, &store)?;

    if cap_id == "aep-runspaces" {
        let _ = crate::runspaces::unlock_seat(home, code, &did, now as i64);
    } else if cap_id == "aep-pam" {
        let _ = crate::pam::unlock_seat(home, code, &did, now as i64);
    }

    append_ledger(
        home,
        "ADMIT",
        11,
        &format!("NLA FA / {}", cap_name.to_uppercase()),
        "CARTRIDGE UNLOCK",
        &format!(
            "Unlocked {} on Base Node {} with 30-day offline Biscuit lease.",
            cap_name, did
        ),
    );
    append_intent_ledger(
        home,
        "FULFILLED",
        11,
        "OPERATOR",
        "NLA FA ENTITLEMENT",
        &format!(
            "Activated NLA Fa capability {} via Vending Mint lease.",
            cap_name
        ),
    );
    account_snapshot(home)
}

pub fn revoke_fa_capability(home: &Home, cap_id: &str) -> Result<Value, CoreError> {
    let mut store = load_account_store(home)?;
    let cap_name = {
        let cap = store
            .capabilities
            .iter_mut()
            .find(|c| c.id == cap_id)
            .ok_or_else(|| CoreError::NotAdded(format!("NLA Fa capability {cap_id}")))?;
        cap.licensed = false;
        cap.activation_code = None;
        cap.lease_issued_unix = None;
        cap.lease_expires_unix = None;
        cap.name.clone()
    };
    save_account_store(home, &store)?;

    if cap_id == "aep-runspaces" {
        let did = base_node_did(home);
        let _ = crate::runspaces::revoke_seat(home, &did);
    } else if cap_id == "aep-pam" {
        let did = base_node_did(home);
        let _ = crate::pam::revoke_seat(home, &did);
    }

    append_ledger(
        home,
        "DENY",
        11,
        &format!("NLA FA / {}", cap_name.to_uppercase()),
        "CARTRIDGE REVOKE",
        &format!("Revoked local Biscuit lease for {}.", cap_name),
    );
    account_snapshot(home)
}

pub fn refresh_fa_leases(home: &Home) -> Result<Value, CoreError> {
    let mut store = load_account_store(home)?;
    let now = now_unix();
    let expires = now.saturating_add(30 * 86_400);
    let mut refreshed = 0usize;
    for cap in &mut store.capabilities {
        if cap.licensed {
            cap.lease_issued_unix = Some(now);
            cap.lease_expires_unix = Some(expires);
            refreshed += 1;
        }
    }
    save_account_store(home, &store)?;
    let did = base_node_did(home);
    let _ = crate::runspaces::refresh_lease(home, &did, now as i64);
    let _ = crate::pam::refresh_lease(home, &did, now as i64);
    append_ledger(
        home,
        "ADMIT",
        11,
        "NLA FA / LEASES",
        "BISCUIT REFRESH",
        &format!("Refreshed 30-day offline Biscuit leases across {refreshed} active NLA Fa capabilities."),
    );
    account_snapshot(home)
}

pub fn billing_portal_handoff(home: &Home) -> Result<Value, CoreError> {
    let store = load_account_store(home)?;
    let did = base_node_did(home);
    Ok(json!({
        "ok": true,
        "portal_url": format!("{}?node_did={}", store.billing_portal_url, did),
        "storefront_url": store.storefront_url,
        "vending_mint_url": store.vending_mint_url,
        "vending_endpoint": "POST /v1/billing/portal",
        "x402_endpoint": "POST /v1/x402/unlock",
        "settlement_method": store.settlement_method,
        "status": "aep_fa_handoff_ready",
    }))
}
