//! Composable FastMCP-style Transforms for `aep-nodelet-ext`:
//! - `NamespaceTransform`: validates and prefixes verbs under `ext:<reverse-domain>:<verb>`
//! - `VisibilityTransform`: allowlist/denylist visibility filtering by verb or tag
//! - `CapabilityProjectionTransform`: binds workflow states, tenants, callers and taint gates
//! - `ToolTransform`: safe renaming, argument reshaping, default injection and summary override
//! - `ResourcesAsToolsTransform`: projects URI-template resources as read-only governed tools

use crate::json::JsonValue;
use crate::namespace::{
    format_external_verb, parse_external_verb, validate_third_party_namespace, validate_verb,
    NamespaceError,
};
use crate::providers::{ProviderPromptSpec, ProviderResourceSpec, ProviderToolSpec, UriTemplate};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransformError {
    Namespace(NamespaceError),
    Collision(String),
    InvalidRule(String),
}

impl fmt::Display for TransformError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Namespace(e) => write!(f, "{e}"),
            Self::Collision(msg) => write!(f, "transform.collision: {msg}"),
            Self::InvalidRule(msg) => write!(f, "transform.invalid_rule: {msg}"),
        }
    }
}

impl std::error::Error for TransformError {}

impl From<NamespaceError> for TransformError {
    fn from(value: NamespaceError) -> Self {
        Self::Namespace(value)
    }
}

/// Argument reshaping rule applied at call time by `ToolTransform`.
#[derive(Clone, Debug, PartialEq)]
pub struct ArgumentReshape {
    pub rename_fields: BTreeMap<String, String>,
    pub default_values: BTreeMap<String, JsonValue>,
    pub strip_fields: BTreeSet<String>,
}

impl ArgumentReshape {
    #[must_use]
    pub fn apply(&self, args: &JsonValue) -> JsonValue {
        let Some(map) = args.as_object() else {
            return args.clone();
        };
        let mut out = BTreeMap::new();
        for (k, v) in map {
            if self.strip_fields.contains(k) {
                continue;
            }
            let target_key = self
                .rename_fields
                .get(k)
                .cloned()
                .unwrap_or_else(|| k.clone());
            out.insert(target_key, v.clone());
        }
        for (k, v) in &self.default_values {
            out.entry(k.clone()).or_insert_with(|| v.clone());
        }
        JsonValue::Object(out)
    }
}

/// Mutable catalog snapshot transformed sequentially by the Transform pipeline.
#[derive(Clone, Debug, Default)]
pub struct TransformCatalog {
    pub tools: Vec<ProviderToolSpec>,
    pub resources: Vec<ProviderResourceSpec>,
    pub prompts: Vec<ProviderPromptSpec>,
    /// Maps exposed canonical verb -> original provider verb.
    pub verb_aliases: BTreeMap<String, String>,
    /// Maps exposed canonical verb -> argument reshape rule.
    pub arg_reshapes: BTreeMap<String, ArgumentReshape>,
    /// Maps synthetic resource-tool verb -> resource URI template.
    pub resource_tool_bindings: BTreeMap<String, String>,
}

/// Composable catalog transform trait.
pub trait Transform: Send + Sync {
    fn name(&self) -> &'static str;
    fn apply(&self, catalog: &mut TransformCatalog) -> Result<(), TransformError>;
}

/// `NamespaceTransform`: validates reverse-domain namespace and canonicalizes verbs to
/// `ext:<namespace>:<verb>`, denying reserved prefixes (`aep.core.*`, `agency.newlisbon.*`).
#[derive(Clone, Debug)]
pub struct NamespaceTransform {
    namespace: String,
}

impl NamespaceTransform {
    pub fn new(namespace: impl Into<String>) -> Result<Self, TransformError> {
        let ns = namespace.into();
        validate_third_party_namespace(&ns)?;
        Ok(Self { namespace: ns })
    }
}

impl Transform for NamespaceTransform {
    fn name(&self) -> &'static str {
        "NamespaceTransform"
    }

    fn apply(&self, catalog: &mut TransformCatalog) -> Result<(), TransformError> {
        validate_third_party_namespace(&self.namespace)?;
        let mut seen = BTreeSet::new();
        for tool in &mut catalog.tools {
            let original = catalog
                .verb_aliases
                .remove(&tool.verb)
                .unwrap_or_else(|| tool.verb.clone());
            let new_verb = if let Ok(parsed) = parse_external_verb(&tool.verb) {
                parsed.as_str().to_string()
            } else {
                format_external_verb(&self.namespace, &tool.verb)?
                    .as_str()
                    .to_string()
            };
            if !seen.insert(new_verb.clone()) {
                return Err(TransformError::Collision(format!(
                    "duplicate canonical verb after NamespaceTransform: {new_verb}"
                )));
            }
            catalog.verb_aliases.insert(new_verb.clone(), original);
            tool.verb = new_verb;
        }
        Ok(())
    }
}

/// 2. `VisibilityTransform`: filters tools, resources and prompts by explicit allow/deny rules.
#[derive(Clone, Debug, Default)]
pub struct VisibilityTransform {
    allow_verbs: BTreeSet<String>,
    deny_verbs: BTreeSet<String>,
    allow_tags: BTreeSet<String>,
    deny_tags: BTreeSet<String>,
}

impl VisibilityTransform {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn allow_verb(mut self, verb: impl Into<String>) -> Self {
        self.allow_verbs.insert(verb.into());
        self
    }

    #[must_use]
    pub fn deny_verb(mut self, verb: impl Into<String>) -> Self {
        self.deny_verbs.insert(verb.into());
        self
    }

    #[must_use]
    pub fn allow_tag(mut self, tag: impl Into<String>) -> Self {
        self.allow_tags.insert(tag.into());
        self
    }

    #[must_use]
    pub fn deny_tag(mut self, tag: impl Into<String>) -> Self {
        self.deny_tags.insert(tag.into());
        self
    }

    fn is_visible(&self, name: &str, tags: &BTreeSet<String>) -> bool {
        if self.deny_verbs.contains(name) {
            return false;
        }
        if !self.deny_tags.is_empty() && tags.iter().any(|t| self.deny_tags.contains(t)) {
            return false;
        }
        if !self.allow_verbs.is_empty() && !self.allow_verbs.contains(name) {
            return false;
        }
        if !self.allow_tags.is_empty() && !tags.iter().any(|t| self.allow_tags.contains(t)) {
            return false;
        }
        true
    }
}

impl Transform for VisibilityTransform {
    fn name(&self) -> &'static str {
        "VisibilityTransform"
    }

    fn apply(&self, catalog: &mut TransformCatalog) -> Result<(), TransformError> {
        catalog.tools.retain(|t| self.is_visible(&t.verb, &t.tags));
        catalog
            .resources
            .retain(|r| self.is_visible(&r.name, &r.tags));
        catalog
            .prompts
            .retain(|p| self.is_visible(&p.name, &p.tags));
        Ok(())
    }
}

/// 3. `CapabilityProjectionTransform`: binds workflow states, tenants, callers and taint gates.
#[derive(Clone, Debug, Default)]
pub struct CapabilityProjectionTransform {
    target_verb: Option<String>,
    target_tag: Option<String>,
    states: BTreeSet<String>,
    tenants: BTreeSet<String>,
    callers: BTreeSet<String>,
    taint_gate: Option<bool>,
}

impl CapabilityProjectionTransform {
    #[must_use]
    pub fn for_verb(verb: impl Into<String>) -> Self {
        Self {
            target_verb: Some(verb.into()),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn for_tag(tag: impl Into<String>) -> Self {
        Self {
            target_tag: Some(tag.into()),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn in_states<I, S>(mut self, states: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.states = states.into_iter().map(Into::into).collect();
        self
    }

    #[must_use]
    pub fn for_tenants<I, S>(mut self, tenants: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.tenants = tenants.into_iter().map(Into::into).collect();
        self
    }

    #[must_use]
    pub fn for_callers<I, S>(mut self, callers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.callers = callers.into_iter().map(Into::into).collect();
        self
    }

    #[must_use]
    pub fn with_taint_gate(mut self, required: bool) -> Self {
        self.taint_gate = Some(required);
        self
    }
}

impl Transform for CapabilityProjectionTransform {
    fn name(&self) -> &'static str {
        "CapabilityProjectionTransform"
    }

    fn apply(&self, catalog: &mut TransformCatalog) -> Result<(), TransformError> {
        for tool in &mut catalog.tools {
            let verb_matches = self.target_verb.as_deref().is_none_or(|v| v == tool.verb);
            let tag_matches = self
                .target_tag
                .as_deref()
                .is_none_or(|t| tool.tags.contains(t));
            if verb_matches && tag_matches {
                if !self.states.is_empty() {
                    tool.allowed_states = self.states.clone();
                }
                if !self.tenants.is_empty() {
                    tool.allowed_tenants = self.tenants.clone();
                }
                if !self.callers.is_empty() {
                    tool.allowed_callers = self.callers.clone();
                }
                if let Some(gate) = self.taint_gate {
                    tool.requires_declassification_when_tainted = gate;
                }
            }
        }
        Ok(())
    }
}

/// `ToolTransform`: renames verbs safely within reverse-domain namespace, reshapes arguments
/// and overrides summaries.
#[derive(Clone, Debug)]
pub struct ToolTransform {
    source_verb: String,
    rename_to: Option<String>,
    new_summary: Option<String>,
    reshape: ArgumentReshape,
}

impl ToolTransform {
    #[must_use]
    pub fn new(source_verb: impl Into<String>) -> Self {
        Self {
            source_verb: source_verb.into(),
            rename_to: None,
            new_summary: None,
            reshape: ArgumentReshape {
                rename_fields: BTreeMap::new(),
                default_values: BTreeMap::new(),
                strip_fields: BTreeSet::new(),
            },
        }
    }

    #[must_use]
    pub fn rename_to(mut self, new_verb: impl Into<String>) -> Self {
        self.rename_to = Some(new_verb.into());
        self
    }

    #[must_use]
    pub fn with_summary(mut self, summary: impl Into<String>) -> Self {
        self.new_summary = Some(summary.into());
        self
    }

    #[must_use]
    pub fn rename_arg(mut self, from: impl Into<String>, to: impl Into<String>) -> Self {
        self.reshape.rename_fields.insert(from.into(), to.into());
        self
    }

    #[must_use]
    pub fn default_arg(mut self, name: impl Into<String>, value: JsonValue) -> Self {
        self.reshape.default_values.insert(name.into(), value);
        self
    }

    #[must_use]
    pub fn strip_arg(mut self, name: impl Into<String>) -> Self {
        self.reshape.strip_fields.insert(name.into());
        self
    }
}

impl Transform for ToolTransform {
    fn name(&self) -> &'static str {
        "ToolTransform"
    }

    fn apply(&self, catalog: &mut TransformCatalog) -> Result<(), TransformError> {
        let mut target_idx = None;
        for (idx, tool) in catalog.tools.iter().enumerate() {
            if tool.verb == self.source_verb {
                target_idx = Some(idx);
                break;
            }
        }
        let Some(idx) = target_idx else {
            return Ok(());
        };

        let new_verb = if let Some(ref target) = self.rename_to {
            // Ensure renamed canonical verbs stay valid and collision-free.
            if target.starts_with("ext:") {
                parse_external_verb(target)?;
            } else {
                validate_verb(target)?;
            }
            if catalog
                .tools
                .iter()
                .enumerate()
                .any(|(i, t)| i != idx && t.verb == *target)
            {
                return Err(TransformError::Collision(format!(
                    "ToolTransform rename collides with existing verb {target}"
                )));
            }
            target.clone()
        } else {
            catalog.tools[idx].verb.clone()
        };

        let old_verb = catalog.tools[idx].verb.clone();
        let original = catalog
            .verb_aliases
            .remove(&old_verb)
            .unwrap_or_else(|| old_verb.clone());

        catalog.tools[idx].verb = new_verb.clone();
        if let Some(ref summary) = self.new_summary {
            catalog.tools[idx].summary = summary.clone();
        }
        catalog.verb_aliases.insert(new_verb.clone(), original);
        catalog.arg_reshapes.insert(new_verb, self.reshape.clone());
        Ok(())
    }
}

/// `ResourcesAsToolsTransform`: projects registered resources and URI templates as read-only
/// governed tools under a validated reverse-domain namespace.
#[derive(Clone, Debug)]
pub struct ResourcesAsToolsTransform {
    namespace: String,
    verb_prefix: String,
}

impl ResourcesAsToolsTransform {
    pub fn new(
        namespace: impl Into<String>,
        verb_prefix: impl Into<String>,
    ) -> Result<Self, TransformError> {
        let ns = namespace.into();
        validate_third_party_namespace(&ns)?;
        let prefix = verb_prefix.into();
        validate_verb(&prefix)?;
        Ok(Self {
            namespace: ns,
            verb_prefix: prefix,
        })
    }
}

impl Transform for ResourcesAsToolsTransform {
    fn name(&self) -> &'static str {
        "ResourcesAsToolsTransform"
    }

    fn apply(&self, catalog: &mut TransformCatalog) -> Result<(), TransformError> {
        let existing: BTreeSet<String> = catalog.tools.iter().map(|t| t.verb.clone()).collect();
        let mut added = Vec::new();
        for res in &catalog.resources {
            let safe_name: String = res
                .name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                        c.to_ascii_lowercase()
                    } else {
                        '_'
                    }
                })
                .collect();
            let short_verb = format!("{}_{}", self.verb_prefix, safe_name);
            let canonical = format_external_verb(&self.namespace, &short_verb)?;
            let canonical_str = canonical.as_str().to_string();
            if existing.contains(&canonical_str)
                || catalog.resource_tool_bindings.contains_key(&canonical_str)
            {
                return Err(TransformError::Collision(format!(
                    "ResourcesAsToolsTransform collided on {canonical_str}"
                )));
            }

            let tpl = UriTemplate::parse(res.uri_template.clone())
                .map_err(|e| TransformError::InvalidRule(e.to_string()))?;
            let mut props = BTreeMap::new();
            let mut required = Vec::new();
            for p in tpl.param_names() {
                let mut field = BTreeMap::new();
                field.insert("type".to_string(), JsonValue::Str("string".to_string()));
                props.insert(p.clone(), JsonValue::Object(field));
                required.push(JsonValue::Str(p.clone()));
            }
            let mut schema = BTreeMap::new();
            schema.insert("type".to_string(), JsonValue::Str("object".to_string()));
            schema.insert("additionalProperties".to_string(), JsonValue::Bool(false));
            schema.insert("properties".to_string(), JsonValue::Object(props));
            if !required.is_empty() {
                schema.insert("required".to_string(), JsonValue::Array(required));
            }

            let mut tags = res.tags.clone();
            tags.insert("resource_as_tool".to_string());
            catalog
                .resource_tool_bindings
                .insert(canonical_str.clone(), res.uri_template.clone());
            added.push(ProviderToolSpec {
                verb: canonical_str,
                summary: format!("Read governed resource {}", res.uri_template),
                input_schema: JsonValue::Object(schema),
                action_path: format!("resource.read.{safe_name}"),
                allowed_states: BTreeSet::new(),
                allowed_tenants: BTreeSet::new(),
                allowed_callers: BTreeSet::new(),
                requires_declassification_when_tainted: false,
                tags,
            });
        }
        catalog.tools.extend(added);
        Ok(())
    }
}
