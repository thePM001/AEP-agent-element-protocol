//! Dynamic capability projection, stale cached verb refusal (`-32004`
//! `aep.nodelet.verb_not_projected`) and constant two-tool meta-router fallback
//! (`aep_list_active_verbs` plus `aep_invoke_verb`) for caching MCP clients
//! (`aep:nodelet-ext/capability-projection`).

use crate::host::HostCrypto;
use crate::json::JsonValue;
use std::collections::{BTreeMap, BTreeSet};

/// Structured JSON-RPC error code returned when a client invokes a non-projected verb.
pub const VERB_NOT_PROJECTED_CODE: i32 = -32004;

/// Structured error tag returned on stale or non-projected verb invocation.
pub const VERB_NOT_PROJECTED_TAG: &str = "aep.nodelet.verb_not_projected";

/// Constant meta-router tool listing currently projected verbs for caching clients.
pub const META_ROUTER_LIST_VERB: &str = "aep_list_active_verbs";

/// Constant meta-router tool invoking a currently projected verb for caching clients.
pub const META_ROUTER_INVOKE_VERB: &str = "aep_invoke_verb";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClientCacheMode {
    ListChangedAware,
    CachingMetaRouter,
}

impl ClientCacheMode {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ListChangedAware => "list_changed_aware",
            Self::CachingMetaRouter => "caching_meta_router",
        }
    }
}

/// Registered tool descriptor in the Base Nodelet catalog.
#[derive(Clone, Debug, PartialEq)]
pub struct ToolDefinition {
    pub canonical_verb: String,
    pub summary: String,
    pub input_schema: JsonValue,
    pub input_schema_digest_hex: String,
    pub allowed_states: BTreeSet<String>,
    pub allowed_tenants: BTreeSet<String>,
    pub allowed_callers: BTreeSet<String>,
    pub requires_declassification_when_tainted: bool,
    pub action_path: String,
}

impl ToolDefinition {
    #[must_use]
    pub fn new(
        canonical_verb: impl Into<String>,
        summary: impl Into<String>,
        input_schema: JsonValue,
        action_path: impl Into<String>,
        crypto: &dyn HostCrypto,
    ) -> Self {
        let digest = crypto.sha256_hex(input_schema.to_canonical_string().as_bytes());
        Self {
            canonical_verb: canonical_verb.into(),
            summary: summary.into(),
            input_schema,
            input_schema_digest_hex: digest,
            allowed_states: BTreeSet::new(),
            allowed_tenants: BTreeSet::new(),
            allowed_callers: BTreeSet::new(),
            requires_declassification_when_tainted: false,
            action_path: action_path.into(),
        }
    }

    #[must_use]
    pub fn in_states<I, S>(mut self, states: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_states = states.into_iter().map(Into::into).collect();
        self
    }

    #[must_use]
    pub fn for_tenants<I, S>(mut self, tenants: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_tenants = tenants.into_iter().map(Into::into).collect();
        self
    }

    #[must_use]
    pub fn for_callers<I, S>(mut self, callers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_callers = callers.into_iter().map(Into::into).collect();
        self
    }

    #[must_use]
    pub fn with_taint_gate(mut self, required: bool) -> Self {
        self.requires_declassification_when_tainted = required;
        self
    }

    #[must_use]
    pub fn to_mcp_tool_json(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert(
            "name".to_string(),
            JsonValue::Str(self.canonical_verb.clone()),
        );
        obj.insert(
            "description".to_string(),
            JsonValue::Str(self.summary.clone()),
        );
        obj.insert("inputSchema".to_string(), self.input_schema.clone());
        JsonValue::Object(obj)
    }
}

/// Compact projected tool entry emitted by `capability-projection::project-verbs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectedTool {
    pub canonical_verb: String,
    pub summary: String,
    pub input_schema_digest_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectionView {
    pub active_state_id: String,
    pub cache_mode: ClientCacheMode,
    pub admissible_tools: Vec<ProjectedTool>,
    pub full_catalog_bytes: usize,
    pub projected_catalog_bytes: usize,
}

impl ProjectionView {
    /// Percentage reduction in MCP `tools/list` schema bytes relative to the full catalog.
    #[must_use]
    pub fn token_reduction_pct(&self) -> f64 {
        if self.full_catalog_bytes == 0 || self.projected_catalog_bytes >= self.full_catalog_bytes {
            return 0.0;
        }
        let saved = self.full_catalog_bytes - self.projected_catalog_bytes;
        (saved as f64 / self.full_catalog_bytes as f64) * 100.0
    }
}

/// Structured JSON-RPC `-32004` refusal payload returned on stale/non-projected verb calls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectionRefusal {
    pub code: i32,
    pub tag: &'static str,
    pub requested_verb: String,
    pub active_state_id: String,
    pub admissible_verbs: Vec<String>,
}

impl ProjectionRefusal {
    #[must_use]
    pub fn new(
        requested_verb: impl Into<String>,
        active_state_id: impl Into<String>,
        admissible_verbs: Vec<String>,
    ) -> Self {
        Self {
            code: VERB_NOT_PROJECTED_CODE,
            tag: VERB_NOT_PROJECTED_TAG,
            requested_verb: requested_verb.into(),
            active_state_id: active_state_id.into(),
            admissible_verbs,
        }
    }

    #[must_use]
    pub fn to_jsonrpc_error_object(&self) -> JsonValue {
        let mut data = BTreeMap::new();
        data.insert("tag".to_string(), JsonValue::Str(self.tag.to_string()));
        data.insert(
            "requested_verb".to_string(),
            JsonValue::Str(self.requested_verb.clone()),
        );
        data.insert(
            "active_state_id".to_string(),
            JsonValue::Str(self.active_state_id.clone()),
        );
        data.insert(
            "admissible_verbs".to_string(),
            JsonValue::Array(
                self.admissible_verbs
                    .iter()
                    .map(|v| JsonValue::Str(v.clone()))
                    .collect(),
            ),
        );

        let mut err = BTreeMap::new();
        err.insert("code".to_string(), JsonValue::Int(i64::from(self.code)));
        err.insert(
            "message".to_string(),
            JsonValue::Str(format!(
                "{}: verb '{}' is not projected in state '{}' (DENY on miss)",
                self.tag, self.requested_verb, self.active_state_id
            )),
        );
        err.insert("data".to_string(), JsonValue::Object(data));
        JsonValue::Object(err)
    }
}

/// Constant two-tool meta-router surface returned to caching MCP clients lacking `listChanged`.
#[must_use]
pub fn meta_router_tools_json() -> JsonValue {
    let mut list_props = BTreeMap::new();
    let mut state_prop = BTreeMap::new();
    state_prop.insert("type".to_string(), JsonValue::Str("string".to_string()));
    list_props.insert("state_id".to_string(), JsonValue::Object(state_prop));

    let mut list_schema = BTreeMap::new();
    list_schema.insert("type".to_string(), JsonValue::Str("object".to_string()));
    list_schema.insert("additionalProperties".to_string(), JsonValue::Bool(false));
    list_schema.insert("properties".to_string(), JsonValue::Object(list_props));

    let mut list_tool = BTreeMap::new();
    list_tool.insert(
        "name".to_string(),
        JsonValue::Str(META_ROUTER_LIST_VERB.to_string()),
    );
    list_tool.insert(
        "description".to_string(),
        JsonValue::Str("List currently projected admissible verbs".to_string()),
    );
    list_tool.insert("inputSchema".to_string(), JsonValue::Object(list_schema));

    let mut inv_props = BTreeMap::new();
    let mut verb_prop = BTreeMap::new();
    verb_prop.insert("type".to_string(), JsonValue::Str("string".to_string()));
    inv_props.insert("verb".to_string(), JsonValue::Object(verb_prop));
    let mut args_prop = BTreeMap::new();
    args_prop.insert("type".to_string(), JsonValue::Str("object".to_string()));
    inv_props.insert("arguments".to_string(), JsonValue::Object(args_prop));

    let mut inv_schema = BTreeMap::new();
    inv_schema.insert("type".to_string(), JsonValue::Str("object".to_string()));
    inv_schema.insert("additionalProperties".to_string(), JsonValue::Bool(false));
    inv_schema.insert(
        "required".to_string(),
        JsonValue::Array(vec![JsonValue::Str("verb".to_string())]),
    );
    inv_schema.insert("properties".to_string(), JsonValue::Object(inv_props));

    let mut inv_tool = BTreeMap::new();
    inv_tool.insert(
        "name".to_string(),
        JsonValue::Str(META_ROUTER_INVOKE_VERB.to_string()),
    );
    inv_tool.insert(
        "description".to_string(),
        JsonValue::Str("Invoke one currently projected verb".to_string()),
    );
    inv_tool.insert("inputSchema".to_string(), JsonValue::Object(inv_schema));

    JsonValue::Array(vec![
        JsonValue::Object(list_tool),
        JsonValue::Object(inv_tool),
    ])
}

/// Dynamic capability projector intersecting caller DID, tenant, workflow state and optional lease.
#[derive(Clone, Debug, Default)]
pub struct CapabilityProjector {
    tools: BTreeMap<String, ToolDefinition>,
    tool_byte_lens: BTreeMap<String, usize>,
    entry_bytes_sum: usize,
}

impl CapabilityProjector {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_tool(&mut self, def: ToolDefinition) {
        let entry_len = def.to_mcp_tool_json().to_canonical_string().len();
        if let Some(prev_len) = self
            .tool_byte_lens
            .insert(def.canonical_verb.clone(), entry_len)
        {
            self.entry_bytes_sum = self.entry_bytes_sum.saturating_sub(prev_len);
        }
        self.entry_bytes_sum = self.entry_bytes_sum.saturating_add(entry_len);
        self.tools.insert(def.canonical_verb.clone(), def);
    }

    #[must_use]
    pub fn full_catalog_bytes(&self) -> usize {
        if self.tools.is_empty() {
            2
        } else {
            2 + self.entry_bytes_sum + self.tools.len() - 1
        }
    }

    #[must_use]
    pub fn get_tool(&self, verb: &str) -> Option<&ToolDefinition> {
        self.tools.get(verb)
    }

    #[must_use]
    pub fn full_catalog_json(&self) -> JsonValue {
        JsonValue::Array(
            self.tools
                .values()
                .map(ToolDefinition::to_mcp_tool_json)
                .collect(),
        )
    }

    /// Compute the admissible tools for `(caller_did, tenant_id, active_state_id, lease_verbs)`.
    #[must_use]
    pub fn admissible_definitions(
        &self,
        caller_did: &str,
        tenant_id: &str,
        active_state_id: &str,
        lease_admitted_verbs: Option<&[String]>,
    ) -> Vec<&ToolDefinition> {
        self.tools
            .values()
            .filter(|def| {
                let state_ok =
                    def.allowed_states.is_empty() || def.allowed_states.contains(active_state_id);
                let tenant_ok =
                    def.allowed_tenants.is_empty() || def.allowed_tenants.contains(tenant_id);
                let caller_ok =
                    def.allowed_callers.is_empty() || def.allowed_callers.contains(caller_did);
                let lease_ok = match lease_admitted_verbs {
                    Some(admitted) => admitted.iter().any(|v| v == &def.canonical_verb),
                    None => true,
                };
                state_ok && tenant_ok && caller_ok && lease_ok
            })
            .collect()
    }

    /// Project the dynamic `tools/list` payload and measure exact schema byte reduction.
    #[must_use]
    pub fn project(
        &self,
        caller_did: &str,
        tenant_id: &str,
        active_state_id: &str,
        cache_mode: ClientCacheMode,
        lease_admitted_verbs: Option<&[String]>,
    ) -> (ProjectionView, JsonValue) {
        let full_bytes = self.full_catalog_bytes();
        let admissible = self.admissible_definitions(
            caller_did,
            tenant_id,
            active_state_id,
            lease_admitted_verbs,
        );
        let projected_tools: Vec<ProjectedTool> = admissible
            .iter()
            .map(|d| ProjectedTool {
                canonical_verb: d.canonical_verb.clone(),
                summary: d.summary.clone(),
                input_schema_digest_hex: d.input_schema_digest_hex.clone(),
            })
            .collect();

        let tools_json = match cache_mode {
            ClientCacheMode::ListChangedAware => {
                JsonValue::Array(admissible.iter().map(|d| d.to_mcp_tool_json()).collect())
            }
            ClientCacheMode::CachingMetaRouter => meta_router_tools_json(),
        };
        let projected_bytes = tools_json.to_canonical_string().len();

        let view = ProjectionView {
            active_state_id: active_state_id.to_string(),
            cache_mode,
            admissible_tools: projected_tools,
            full_catalog_bytes: full_bytes,
            projected_catalog_bytes: projected_bytes,
        };
        (view, tools_json)
    }

    /// Enforce hard DENY (`-32004 aep.nodelet.verb_not_projected`) on stale or unprojected verbs.
    pub fn check_verb_projected(
        &self,
        caller_did: &str,
        tenant_id: &str,
        active_state_id: &str,
        requested_verb: &str,
        lease_admitted_verbs: Option<&[String]>,
    ) -> Result<&ToolDefinition, ProjectionRefusal> {
        let admissible = self.admissible_definitions(
            caller_did,
            tenant_id,
            active_state_id,
            lease_admitted_verbs,
        );
        if let Some(def) = admissible
            .iter()
            .copied()
            .find(|d| d.canonical_verb == requested_verb)
        {
            return Ok(def);
        }
        let admissible_verbs = admissible
            .into_iter()
            .map(|d| d.canonical_verb.clone())
            .collect();
        Err(ProjectionRefusal::new(
            requested_verb,
            active_state_id,
            admissible_verbs,
        ))
    }
}
