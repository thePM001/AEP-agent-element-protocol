//! Strict GAP manifest parser for AEP Workspaces topology and workspace definitions.

use crate::ident::{
    is_safe_rel_path, is_valid_ede_verb, is_valid_lane, is_valid_repo, is_valid_var_name,
    is_valid_workspace_id,
};
use crate::{Result, WorkspaceError};
use serde::de::{DeserializeSeed, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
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

fn deserialize_some<'de, D, T>(deserializer: D) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Optional declarative local machine pre-open capacity thresholds.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MachineRequirements {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_some"
    )]
    pub min_free_disk_gb: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_some"
    )]
    pub min_ram_gb: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_some"
    )]
    pub min_cpu_cores: Option<u64>,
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
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_some"
    )]
    pub machine_requirements: Option<MachineRequirements>,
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

fn format_yaml_key(key: &serde_yaml::Value) -> String {
    match key {
        serde_yaml::Value::String(s) => s.clone(),
        serde_yaml::Value::Number(n) => n.to_string(),
        serde_yaml::Value::Bool(b) => b.to_string(),
        serde_yaml::Value::Null => "null".to_string(),
        other => format!("{other:?}"),
    }
}

/// Strict YAML `DeserializeSeed` rejecting duplicate mapping keys anywhere in a document
/// and reporting the exact dotted key path of the collision.
struct UniqueYamlValue {
    path: String,
}

impl UniqueYamlValue {
    fn root() -> Self {
        Self {
            path: String::new(),
        }
    }
}

impl<'de> DeserializeSeed<'de> for UniqueYamlValue {
    type Value = serde_yaml::Value;

    fn deserialize<D>(self, deserializer: D) -> std::result::Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for UniqueYamlValue {
    type Value = serde_yaml::Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid YAML value without duplicate mapping keys")
    }

    fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
        Ok(serde_yaml::Value::Null)
    }

    fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
        Ok(serde_yaml::Value::Null)
    }

    fn visit_some<D>(self, deserializer: D) -> std::result::Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        self.deserialize(deserializer)
    }

    fn visit_bool<E>(self, v: bool) -> std::result::Result<Self::Value, E> {
        Ok(serde_yaml::Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E> {
        Ok(serde_yaml::Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E> {
        Ok(serde_yaml::Value::Number(v.into()))
    }

    fn visit_f64<E>(self, v: f64) -> std::result::Result<Self::Value, E> {
        Ok(serde_yaml::Value::Number(v.into()))
    }

    fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E> {
        Ok(serde_yaml::Value::String(v.to_string()))
    }

    fn visit_string<E>(self, v: String) -> std::result::Result<Self::Value, E> {
        Ok(serde_yaml::Value::String(v))
    }

    fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut out = Vec::new();
        let mut idx = 0usize;
        while let Some(elem) = seq.next_element_seed(UniqueYamlValue {
            path: if self.path.is_empty() {
                format!("[{idx}]")
            } else {
                format!("{}[{idx}]", self.path)
            },
        })? {
            out.push(elem);
            idx += 1;
        }
        Ok(serde_yaml::Value::Sequence(out))
    }

    fn visit_map<M>(self, mut access: M) -> std::result::Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        let mut map = serde_yaml::Mapping::new();
        while let Some(key) = access.next_key_seed(UniqueYamlValue {
            path: if self.path.is_empty() {
                "<key>".to_string()
            } else {
                format!("{}.<key>", self.path)
            },
        })? {
            let seg = format_yaml_key(&key);
            let child_path = if self.path.is_empty() {
                seg
            } else {
                format!("{}.{seg}", self.path)
            };
            if map.contains_key(&key) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate YAML key at '{child_path}'"
                )));
            }
            let val = access.next_value_seed(UniqueYamlValue { path: child_path })?;
            map.insert(key, val);
        }
        Ok(serde_yaml::Value::Mapping(map))
    }

    fn visit_enum<A>(self, data: A) -> std::result::Result<Self::Value, A::Error>
    where
        A: EnumAccess<'de>,
    {
        let (tag, variant) = data.variant::<String>()?;
        let value = variant.newtype_variant_seed(UniqueYamlValue { path: self.path })?;
        Ok(serde_yaml::Value::Tagged(Box::new(
            serde_yaml::value::TaggedValue {
                tag: serde_yaml::value::Tag::new(tag),
                value,
            },
        )))
    }
}

/// Parse all YAML documents in `raw` while strictly refusing duplicate mapping keys.
pub fn parse_yaml_documents_strict(path: &Path, raw: &str) -> Result<Vec<serde_yaml::Value>> {
    let mut docs = Vec::new();
    for doc in serde_yaml::Deserializer::from_str(raw) {
        let val =
            UniqueYamlValue::root()
                .deserialize(doc)
                .map_err(|e| WorkspaceError::Manifest {
                    path: path.display().to_string(),
                    detail: format!("yaml parse error: {e}"),
                })?;
        docs.push(val);
    }
    Ok(docs)
}

/// Extract the runtime YAML document matching `expected_kind` from a single or multi-document `.gap` file.
fn parse_runtime_doc<T: for<'de> Deserialize<'de>>(
    path: &Path,
    raw: &str,
    expected_kind: &str,
) -> Result<T> {
    let mut matched: Option<serde_yaml::Value> = None;
    for val in parse_yaml_documents_strict(path, raw)? {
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
    if let Some(reqs) = &ws.machine_requirements {
        if reqs.min_free_disk_gb.is_none()
            && reqs.min_ram_gb.is_none()
            && reqs.min_cpu_cores.is_none()
        {
            return Err(err(
                "machine_requirements must declare at least one threshold (min_free_disk_gb, min_ram_gb or min_cpu_cores)"
                    .to_string(),
            ));
        }
        if reqs.min_free_disk_gb == Some(0) {
            return Err(err(
                "machine_requirements.min_free_disk_gb must be positive".to_string(),
            ));
        }
        if reqs.min_ram_gb == Some(0) {
            return Err(err(
                "machine_requirements.min_ram_gb must be positive".to_string()
            ));
        }
        if reqs.min_cpu_cores == Some(0) {
            return Err(err(
                "machine_requirements.min_cpu_cores must be positive".to_string()
            ));
        }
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
