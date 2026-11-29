//! Strict GAP manifest parser for AEP Workspaces topology and workspace definitions.

use crate::ident::{
    is_safe_rel_path, is_valid_ede_verb, is_valid_lane, is_valid_repo, is_valid_var_name,
    is_valid_workspace_id,
};
use crate::{Result, WorkspaceError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Expected schema identifier for a topology manifest.
pub const TOPOLOGY_SCHEMA_ID: &str = "aep.workspace.topology.v1";
/// Expected runtime kind for a topology manifest.
pub const TOPOLOGY_KIND: &str = "aep.workspace.topology";
/// Expected schema identifier for a workspace definition manifest.
pub const WORKSPACE_SCHEMA_ID: &str = "aep.workspace.v1";
/// Expected runtime kind for a workspace definition manifest.
pub const WORKSPACE_KIND: &str = "aep.workspace.definition";
/// Default topology filename at the root of an AEP Workspaces directory.
pub const TOPOLOGY_FILE: &str = "aep-workspaces.gap";

fn default_true() -> bool {
    true
}

fn default_time_limit_secs() -> u64 {
    600
}

/// Top-level fleet topology manifest (`aep-workspaces.gap`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TopologyManifest {
    pub kind: String,
    pub schema_id: String,
    pub base_node_data: String,
    pub dock_socket: String,
    pub ede_operator_conf: String,
    pub caw_config: String,
    pub ledger_dir: String,
    pub workspaces: Vec<String>,
}

/// Per-lane execution, EDE and verification policy inside a workspace.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LaneConfig {
    pub caw_profile: String,
    pub allowed_ede_verbs: Vec<String>,
    #[serde(default = "default_true")]
    pub require_clean_scan: bool,
    #[serde(default = "default_true")]
    pub require_green_verify: bool,
    #[serde(default)]
    pub verify_commands: Vec<String>,
    #[serde(default)]
    pub toolset_vars: BTreeMap<String, String>,
    #[serde(default = "default_time_limit_secs")]
    pub time_limit_secs: u64,
}

/// Per-workspace resource and concurrency quotas.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceQuotas {
    pub max_active_drafts: usize,
    pub draft_quota_bytes: u64,
}

/// Single workspace definition (`workspaces/<name>/workspace.gap`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceManifest {
    pub kind: String,
    pub schema_id: String,
    pub workspace_id: String,
    pub role: String,
    pub repositories: Vec<String>,
    pub lanes: BTreeMap<String, LaneConfig>,
    #[serde(default)]
    pub policies: Vec<String>,
    pub wrap_coverage: String,
    pub quotas: WorkspaceQuotas,
    #[serde(default)]
    pub does_not: Vec<String>,
}

/// Fully loaded and validated topology plus all referenced workspaces.
#[derive(Clone, Debug)]
pub struct LoadedTopology {
    pub root: PathBuf,
    pub topology: TopologyManifest,
    pub workspaces: BTreeMap<String, (PathBuf, WorkspaceManifest)>,
}

fn read_text(path: &Path) -> Result<String> {
    fs::read_to_string(path).map_err(|source| WorkspaceError::Io {
        path: path.display().to_string(),
        source,
    })
}

/// Extract the runtime YAML document matching `expected_kind` from a single or multi-document `.gap` file.
fn parse_runtime_doc<T: for<'de> Deserialize<'de>>(
    path: &Path,
    raw: &str,
    expected_kind: &str,
) -> Result<T> {
    let mut matched: Option<serde_yaml::Value> = None;
    for doc in serde_yaml::Deserializer::from_str(raw) {
        let val = serde_yaml::Value::deserialize(doc).map_err(|e| WorkspaceError::Manifest {
            path: path.display().to_string(),
            detail: format!("yaml parse error: {e}"),
        })?;
        if val.is_null() {
            continue;
        }
        let kind = val
            .as_mapping()
            .and_then(|m| m.get(serde_yaml::Value::String("kind".to_string())))
            .and_then(serde_yaml::Value::as_str);
        if kind == Some(expected_kind) {
            if matched.is_some() {
                return Err(WorkspaceError::Manifest {
                    path: path.display().to_string(),
                    detail: format!("duplicate runtime document with kind {expected_kind}"),
                });
            }
            matched = Some(val);
        }
    }
    let val = matched.ok_or_else(|| WorkspaceError::Manifest {
        path: path.display().to_string(),
        detail: format!("missing runtime document with kind {expected_kind}"),
    })?;
    serde_yaml::from_value(val).map_err(|e| WorkspaceError::Manifest {
        path: path.display().to_string(),
        detail: format!("schema validation failed: {e}"),
    })
}

/// Validate a parsed `TopologyManifest` (DENY on miss).
pub fn validate_topology(path: &Path, topo: &TopologyManifest) -> Result<()> {
    let err = |detail: String| WorkspaceError::Manifest {
        path: path.display().to_string(),
        detail,
    };
    if topo.kind != TOPOLOGY_KIND {
        return Err(err(format!("kind must be {TOPOLOGY_KIND}")));
    }
    if topo.schema_id != TOPOLOGY_SCHEMA_ID {
        return Err(err(format!("schema_id must be {TOPOLOGY_SCHEMA_ID}")));
    }
    for (name, val) in [
        ("base_node_data", &topo.base_node_data),
        ("dock_socket", &topo.dock_socket),
        ("ede_operator_conf", &topo.ede_operator_conf),
        ("caw_config", &topo.caw_config),
        ("ledger_dir", &topo.ledger_dir),
    ] {
        if val.trim().is_empty() || val.bytes().any(|b| b.is_ascii_control()) {
            return Err(err(format!("{name} must be a non-empty clean path")));
        }
    }
    if topo.workspaces.is_empty() {
        return Err(err("workspaces list must not be empty".to_string()));
    }
    for w in &topo.workspaces {
        if !is_safe_rel_path(w) {
            return Err(err(format!("unsafe workspace manifest path: {w}")));
        }
    }
    Ok(())
}

/// Validate a parsed `WorkspaceManifest` (DENY on miss).
pub fn validate_workspace(path: &Path, ws: &WorkspaceManifest) -> Result<()> {
    let err = |detail: String| WorkspaceError::Manifest {
        path: path.display().to_string(),
        detail,
    };
    if ws.kind != WORKSPACE_KIND {
        return Err(err(format!("kind must be {WORKSPACE_KIND}")));
    }
    if ws.schema_id != WORKSPACE_SCHEMA_ID {
        return Err(err(format!("schema_id must be {WORKSPACE_SCHEMA_ID}")));
    }
    if !is_valid_workspace_id(&ws.workspace_id) {
        return Err(err(format!("invalid workspace_id: {}", ws.workspace_id)));
    }
    if ws.role.trim().is_empty() {
        return Err(err("role must be non-empty".to_string()));
    }
    if ws.repositories.is_empty() {
        return Err(err("repositories must not be empty".to_string()));
    }
    for repo in &ws.repositories {
        if !is_valid_repo(repo) {
            return Err(err(format!("invalid repository: {repo}")));
        }
    }
    if ws.lanes.is_empty() {
        return Err(err("lanes map must not be empty".to_string()));
    }
    for (lane_name, lane) in &ws.lanes {
        if !is_valid_lane(lane_name) {
            return Err(err(format!("invalid lane name: {lane_name}")));
        }
        if lane.caw_profile.trim().is_empty() || !is_valid_workspace_id(&lane.caw_profile) {
            return Err(err(format!(
                "lane {lane_name} has invalid caw_profile: {}",
                lane.caw_profile
            )));
        }
        if lane.allowed_ede_verbs.is_empty() {
            return Err(err(format!(
                "lane {lane_name} allowed_ede_verbs must not be empty"
            )));
        }
        for verb in &lane.allowed_ede_verbs {
            if !is_valid_ede_verb(verb) {
                return Err(err(format!(
                    "lane {lane_name} has invalid EDE verb: {verb}"
                )));
            }
        }
        if lane_name == "release" && !lane.require_clean_scan {
            return Err(err(
                "release lane cannot disable require_clean_scan".to_string()
            ));
        }
        if lane.time_limit_secs == 0 {
            return Err(err(format!(
                "lane {lane_name} time_limit_secs must be positive"
            )));
        }
        for cmd in &lane.verify_commands {
            if cmd.trim().is_empty() || cmd.bytes().any(|b| b.is_ascii_control()) {
                return Err(err(format!(
                    "lane {lane_name} contains an empty or control-char verify command"
                )));
            }
        }
        for (k, v) in &lane.toolset_vars {
            if !is_valid_var_name(k) {
                return Err(err(format!(
                    "lane {lane_name} has invalid toolset_vars key: {k}"
                )));
            }
            if v.bytes().any(|b| b.is_ascii_control()) {
                return Err(err(format!(
                    "lane {lane_name} toolset_vars.{k} contains control characters"
                )));
            }
        }
    }
    if !is_safe_rel_path(&ws.wrap_coverage) {
        return Err(err(format!(
            "unsafe wrap_coverage path: {}",
            ws.wrap_coverage
        )));
    }
    for pol in &ws.policies {
        if !is_safe_rel_path(pol) {
            return Err(err(format!("unsafe policy path: {pol}")));
        }
    }
    if ws.quotas.max_active_drafts == 0 {
        return Err(err(
            "quotas.max_active_drafts must be at least 1".to_string()
        ));
    }
    if ws.quotas.draft_quota_bytes == 0 {
        return Err(err("quotas.draft_quota_bytes must be positive".to_string()));
    }
    Ok(())
}

/// Load a topology manifest from `<root>/aep-workspaces.gap` and every referenced workspace manifest.
pub fn load_topology(root: &Path) -> Result<LoadedTopology> {
    let topo_path = root.join(TOPOLOGY_FILE);
    let raw = read_text(&topo_path)?;
    let topology: TopologyManifest = parse_runtime_doc(&topo_path, &raw, TOPOLOGY_KIND)?;
    validate_topology(&topo_path, &topology)?;

    let mut workspaces = BTreeMap::new();
    for rel in &topology.workspaces {
        let ws_path = root.join(rel);
        let ws_raw = read_text(&ws_path)?;
        let ws: WorkspaceManifest = parse_runtime_doc(&ws_path, &ws_raw, WORKSPACE_KIND)?;
        validate_workspace(&ws_path, &ws)?;
        if workspaces.contains_key(&ws.workspace_id) {
            return Err(WorkspaceError::Manifest {
                path: ws_path.display().to_string(),
                detail: format!("duplicate workspace_id: {}", ws.workspace_id),
            });
        }
        workspaces.insert(ws.workspace_id.clone(), (ws_path, ws));
    }

    Ok(LoadedTopology {
        root: root.to_path_buf(),
        topology,
        workspaces,
    })
}

/// Parse a `caw.toml` file to extract its `allowed_profiles = [...]` list.
pub fn parse_caw_allowed_profiles(path: &Path) -> Result<Vec<String>> {
    let raw = read_text(path)?;
    for line in raw.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        let Some(rest) = trimmed.strip_prefix("allowed_profiles") else {
            continue;
        };
        let rest = rest.trim_start();
        let Some(rhs) = rest.strip_prefix('=') else {
            continue;
        };
        let rhs = rhs.trim();
        let inner = rhs
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .ok_or_else(|| WorkspaceError::Manifest {
                path: path.display().to_string(),
                detail: "allowed_profiles must be a bracketed list".to_string(),
            })?;
        let mut out = Vec::new();
        for part in inner.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            let unquoted = p
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| p.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                .ok_or_else(|| WorkspaceError::Manifest {
                    path: path.display().to_string(),
                    detail: format!("unquoted profile entry in allowed_profiles: {p}"),
                })?;
            out.push(unquoted.to_string());
        }
        return Ok(out);
    }
    Err(WorkspaceError::Manifest {
        path: path.display().to_string(),
        detail: "missing allowed_profiles in caw.toml".to_string(),
    })
}
