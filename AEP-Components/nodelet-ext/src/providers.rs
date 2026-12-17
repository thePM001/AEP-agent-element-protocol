//! Modular Providers (`LocalProvider`, `ExtensionProvider`, `ConnectorProvider`)
//! and deterministic URI template routing (`config://{key}`) for `aep-nodelet-ext`.

use crate::airlock::{PromptDescriptor, ResourceDescriptor, VerbDispatchOutcome};
use crate::host::{HostCrypto, HostPqc, NodeletHost};
use crate::json::JsonValue;
use crate::namespace::{
    format_external_verb, validate_third_party_namespace, validate_verb, NamespaceError,
};
use crate::projection::ToolDefinition;
use crate::sanitizer::{
    sanitize_json_value, verify_connector_schema_pin, ConnectorSchemaPin, TaintLabel,
};
use crate::sha256::decode_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Strict in-process WASM extension ceiling bounds shared with `aep-extension-loader`.
pub const EXT_MAX_MEMORY_PAGES: u32 = 64;
pub const EXT_MAX_FUEL: u64 = 1_000_000;
pub const EXT_MAX_TIMEOUT_MS: u64 = 2_000;
pub const EXT_REQUIRED_SIGNATURE_ALG: &str = "ML-DSA-65";

/// Deterministic errors raised while composing providers or invoking resources/tools.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProviderError {
    Namespace(NamespaceError),
    NotFound(String),
    InvalidTemplate(String),
    InvalidExtension(String),
    UnsignedExtension(String),
    BudgetExceeded(String),
    ConnectorPin(String),
    Execution(String),
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Namespace(e) => write!(f, "{e}"),
            Self::NotFound(msg) => write!(f, "provider.not_found: {msg}"),
            Self::InvalidTemplate(msg) => write!(f, "provider.invalid_template: {msg}"),
            Self::InvalidExtension(msg) => write!(f, "provider.invalid_extension: {msg}"),
            Self::UnsignedExtension(msg) => write!(f, "provider.unsigned_extension: {msg}"),
            Self::BudgetExceeded(msg) => write!(f, "provider.budget_exceeded: {msg}"),
            Self::ConnectorPin(msg) => write!(f, "provider.connector_pin: {msg}"),
            Self::Execution(msg) => write!(f, "provider.execution: {msg}"),
        }
    }
}

impl std::error::Error for ProviderError {}

impl From<NamespaceError> for ProviderError {
    fn from(value: NamespaceError) -> Self {
        Self::Namespace(value)
    }
}

/// Segment inside a parsed URI template such as `config://{key}` or `docs://{tenant}/{slug}`.
#[derive(Clone, Debug, PartialEq, Eq)]
enum TemplateSegment {
    Literal(String),
    Param(String),
}

/// Deterministic zero-regex URI template parser and parameter extractor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UriTemplate {
    raw: String,
    segments: Vec<TemplateSegment>,
    param_names: Vec<String>,
}

impl UriTemplate {
    pub fn parse(template: impl Into<String>) -> Result<Self, ProviderError> {
        let raw = template.into();
        if raw.is_empty() {
            return Err(ProviderError::InvalidTemplate(
                "URI template must not be empty".to_string(),
            ));
        }
        let mut segments = Vec::new();
        let mut param_names = Vec::new();
        let mut seen = BTreeSet::new();
        let mut cursor = 0usize;
        let bytes = raw.as_bytes();

        while cursor < bytes.len() {
            if let Some(rel_open) = raw[cursor..].find('{') {
                let open = cursor + rel_open;
                if open > cursor {
                    segments.push(TemplateSegment::Literal(raw[cursor..open].to_string()));
                }
                let Some(rel_close) = raw[open + 1..].find('}') else {
                    return Err(ProviderError::InvalidTemplate(format!(
                        "unclosed placeholder in URI template '{raw}'"
                    )));
                };
                let close = open + 1 + rel_close;
                let name = &raw[open + 1..close];
                if name.is_empty()
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                {
                    return Err(ProviderError::InvalidTemplate(format!(
                        "invalid placeholder name '{name}' in URI template '{raw}'"
                    )));
                }
                if !seen.insert(name.to_string()) {
                    return Err(ProviderError::InvalidTemplate(format!(
                        "duplicate placeholder '{name}' in URI template '{raw}'"
                    )));
                }
                param_names.push(name.to_string());
                segments.push(TemplateSegment::Param(name.to_string()));
                cursor = close + 1;
            } else {
                segments.push(TemplateSegment::Literal(raw[cursor..].to_string()));
                break;
            }
        }

        Ok(Self {
            raw,
            segments,
            param_names,
        })
    }

    #[must_use]
    pub fn raw(&self) -> &str {
        &self.raw
    }

    #[must_use]
    pub fn param_names(&self) -> &[String] {
        &self.param_names
    }

    /// Render a concrete URI in a single pass over template segments, rejecting parameter
    /// values that could inject delimiters, placeholders or traversal segments.
    pub fn render(&self, params: &BTreeMap<String, String>) -> Result<String, ProviderError> {
        let mut out = String::with_capacity(self.raw.len());
        for seg in &self.segments {
            match seg {
                TemplateSegment::Literal(lit) => out.push_str(lit),
                TemplateSegment::Param(name) => {
                    let Some(val) = params.get(name) else {
                        return Err(ProviderError::InvalidTemplate(format!(
                            "missing required URI template parameter '{name}' (DENY on miss)"
                        )));
                    };
                    if val.is_empty()
                        || val.contains('/')
                        || val.contains('\\')
                        || val.contains('{')
                        || val.contains('}')
                        || val.contains("..")
                        || val.contains('?')
                        || val.contains('#')
                        || val.bytes().any(|b| b <= 0x20 || b == 0x7f)
                    {
                        return Err(ProviderError::InvalidTemplate(format!(
                            "invalid URI template parameter '{name}' (DENY on miss)"
                        )));
                    }
                    out.push_str(val);
                }
            }
        }
        let Some(extracted) = self.match_uri(&out) else {
            return Err(ProviderError::InvalidTemplate(format!(
                "rendered URI '{out}' failed template match for '{}' (DENY on miss)",
                self.raw
            )));
        };
        if self
            .param_names
            .iter()
            .any(|name| extracted.get(name) != params.get(name))
        {
            return Err(ProviderError::InvalidTemplate(format!(
                "rendered URI '{out}' altered parameter boundaries for '{}' (DENY on miss)",
                self.raw
            )));
        }
        Ok(out)
    }

    /// Match an incoming URI against this template and extract all named parameters.
    #[must_use]
    pub fn match_uri(&self, uri: &str) -> Option<BTreeMap<String, String>> {
        let mut out = BTreeMap::new();
        let mut pos = 0usize;
        for (idx, seg) in self.segments.iter().enumerate() {
            match seg {
                TemplateSegment::Literal(lit) => {
                    if !uri[pos..].starts_with(lit.as_str()) {
                        return None;
                    }
                    pos += lit.len();
                }
                TemplateSegment::Param(name) => {
                    let next_lit = self.segments.get(idx + 1).and_then(|s| match s {
                        TemplateSegment::Literal(l) => Some(l.as_str()),
                        TemplateSegment::Param(_) => None,
                    });
                    let end = match next_lit {
                        Some(lit) => {
                            let found = uri[pos..].find(lit)?;
                            pos + found
                        }
                        None => uri.len(),
                    };
                    let val = &uri[pos..end];
                    if val.is_empty() || val.contains('/') || val.contains("..") {
                        return None;
                    }
                    out.insert(name.clone(), val.to_string());
                    pos = end;
                }
            }
        }
        if pos == uri.len() {
            Some(out)
        } else {
            None
        }
    }
}

/// Tool handler callback signature used by `LocalProvider` and macro registrations.
pub type ToolCallback = Box<
    dyn Fn(&JsonValue, &str, &dyn NodeletHost) -> Result<VerbDispatchOutcome, String> + Send + Sync,
>;

/// Resource reader callback signature accepting extracted URI template parameters.
pub type ResourceCallback =
    Box<dyn Fn(&BTreeMap<String, String>) -> Result<String, String> + Send + Sync>;

/// Prompt renderer callback signature accepting named prompt arguments.
pub type PromptCallback =
    Box<dyn Fn(&BTreeMap<String, String>) -> Result<String, String> + Send + Sync>;

/// Tool registration record emitted by `#[aep_tool]` or fluent builder calls.
pub struct RegisteredTool {
    pub verb: String,
    pub summary: String,
    pub input_schema: JsonValue,
    pub action_path: String,
    pub allowed_states: BTreeSet<String>,
    pub allowed_tenants: BTreeSet<String>,
    pub allowed_callers: BTreeSet<String>,
    pub requires_declassification_when_tainted: bool,
    pub tags: BTreeSet<String>,
    pub handler: ToolCallback,
}

impl RegisteredTool {
    pub fn new<F>(
        verb: impl Into<String>,
        summary: impl Into<String>,
        input_schema: JsonValue,
        handler: F,
    ) -> Self
    where
        F: Fn(&JsonValue, &str, &dyn NodeletHost) -> Result<VerbDispatchOutcome, String>
            + Send
            + Sync
            + 'static,
    {
        let verb_s = verb.into();
        let action_path = format!("nodelet.{verb_s}");
        Self {
            verb: verb_s,
            summary: summary.into(),
            input_schema,
            action_path,
            allowed_states: BTreeSet::new(),
            allowed_tenants: BTreeSet::new(),
            allowed_callers: BTreeSet::new(),
            requires_declassification_when_tainted: false,
            tags: BTreeSet::new(),
            handler: Box::new(handler),
        }
    }

    #[must_use]
    pub fn with_action_path(mut self, path: impl Into<String>) -> Self {
        self.action_path = path.into();
        self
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
    pub fn with_taint_gate(mut self, required: bool) -> Self {
        self.requires_declassification_when_tainted = required;
        self
    }

    #[must_use]
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tags.insert(tag.into());
        self
    }

    #[must_use]
    pub fn to_definition(&self, canonical_verb: &str, crypto: &dyn HostCrypto) -> ToolDefinition {
        let mut def = ToolDefinition::new(
            canonical_verb,
            self.summary.clone(),
            self.input_schema.clone(),
            self.action_path.clone(),
            crypto,
        )
        .with_taint_gate(self.requires_declassification_when_tainted);
        def.allowed_states = self.allowed_states.clone();
        def.allowed_tenants = self.allowed_tenants.clone();
        def.allowed_callers = self.allowed_callers.clone();
        def
    }
}

/// Resource registration record emitted by `#[aep_resource]` or fluent builder calls.
pub struct RegisteredResource {
    pub uri_template: String,
    pub name: String,
    pub mime_type: String,
    pub tainted_external: bool,
    pub tags: BTreeSet<String>,
    pub reader: ResourceCallback,
}

impl RegisteredResource {
    pub fn new<F>(
        uri_template: impl Into<String>,
        name: impl Into<String>,
        mime_type: impl Into<String>,
        tainted_external: bool,
        reader: F,
    ) -> Self
    where
        F: Fn(&BTreeMap<String, String>) -> Result<String, String> + Send + Sync + 'static,
    {
        Self {
            uri_template: uri_template.into(),
            name: name.into(),
            mime_type: mime_type.into(),
            tainted_external,
            tags: BTreeSet::new(),
            reader: Box::new(reader),
        }
    }

    #[must_use]
    pub fn to_descriptor(&self) -> ResourceDescriptor {
        ResourceDescriptor {
            uri: self.uri_template.clone(),
            name: self.name.clone(),
            mime_type: self.mime_type.clone(),
            body: String::new(),
            tainted_external: self.tainted_external,
        }
    }
}

/// Prompt registration record emitted by `#[aep_prompt]` or fluent builder calls.
pub struct RegisteredPrompt {
    pub name: String,
    pub description: String,
    pub argument_names: Vec<String>,
    pub tags: BTreeSet<String>,
    pub renderer: PromptCallback,
}

impl RegisteredPrompt {
    pub fn new<F>(
        name: impl Into<String>,
        description: impl Into<String>,
        argument_names: Vec<String>,
        renderer: F,
    ) -> Self
    where
        F: Fn(&BTreeMap<String, String>) -> Result<String, String> + Send + Sync + 'static,
    {
        Self {
            name: name.into(),
            description: description.into(),
            argument_names,
            tags: BTreeSet::new(),
            renderer: Box::new(renderer),
        }
    }

    #[must_use]
    pub fn to_descriptor(&self) -> PromptDescriptor {
        PromptDescriptor {
            name: self.name.clone(),
            description: self.description.clone(),
            template: String::new(),
        }
    }
}

/// Metadata summary of a tool exposed by a `Provider`.
#[derive(Clone, Debug, PartialEq)]
pub struct ProviderToolSpec {
    pub verb: String,
    pub summary: String,
    pub input_schema: JsonValue,
    pub action_path: String,
    pub allowed_states: BTreeSet<String>,
    pub allowed_tenants: BTreeSet<String>,
    pub allowed_callers: BTreeSet<String>,
    pub requires_declassification_when_tainted: bool,
    pub tags: BTreeSet<String>,
}

/// Metadata summary of a resource exposed by a `Provider`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderResourceSpec {
    pub uri_template: String,
    pub name: String,
    pub mime_type: String,
    pub tainted_external: bool,
    pub tags: BTreeSet<String>,
}

/// Metadata summary of a prompt exposed by a `Provider`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderPromptSpec {
    pub name: String,
    pub description: String,
    pub argument_names: Vec<String>,
    pub tags: BTreeSet<String>,
}

/// Unified modular Provider contract implemented by local, extension and connector sources.
pub trait Provider: Send + Sync {
    fn provider_kind(&self) -> &'static str;
    fn tool_specs(&self) -> Vec<ProviderToolSpec>;
    fn resource_specs(&self) -> Vec<ProviderResourceSpec>;
    fn prompt_specs(&self) -> Vec<ProviderPromptSpec>;

    fn invoke_tool(
        &self,
        verb: &str,
        args: &JsonValue,
        element_id: &str,
        host: &dyn NodeletHost,
    ) -> Result<VerbDispatchOutcome, ProviderError>;

    fn read_resource(&self, uri: &str) -> Result<(String, String, bool), ProviderError>;

    fn render_prompt(
        &self,
        name: &str,
        arguments: &BTreeMap<String, String>,
    ) -> Result<String, ProviderError>;
}

/// In-process provider hosting macro-authored and fluent-registered Rust components.
#[derive(Default)]
pub struct LocalProvider {
    tools: BTreeMap<String, RegisteredTool>,
    resources: Vec<(UriTemplate, RegisteredResource)>,
    prompts: BTreeMap<String, RegisteredPrompt>,
}

impl LocalProvider {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_tool(&mut self, tool: RegisteredTool) {
        self.tools.insert(tool.verb.clone(), tool);
    }

    pub fn add_resource(&mut self, resource: RegisteredResource) -> Result<(), ProviderError> {
        let parsed = UriTemplate::parse(resource.uri_template.clone())?;
        self.resources.push((parsed, resource));
        Ok(())
    }

    pub fn add_prompt(&mut self, prompt: RegisteredPrompt) {
        self.prompts.insert(prompt.name.clone(), prompt);
    }
}

impl Provider for LocalProvider {
    fn provider_kind(&self) -> &'static str {
        "local"
    }

    fn tool_specs(&self) -> Vec<ProviderToolSpec> {
        self.tools
            .values()
            .map(|t| ProviderToolSpec {
                verb: t.verb.clone(),
                summary: t.summary.clone(),
                input_schema: t.input_schema.clone(),
                action_path: t.action_path.clone(),
                allowed_states: t.allowed_states.clone(),
                allowed_tenants: t.allowed_tenants.clone(),
                allowed_callers: t.allowed_callers.clone(),
                requires_declassification_when_tainted: t.requires_declassification_when_tainted,
                tags: t.tags.clone(),
            })
            .collect()
    }

    fn resource_specs(&self) -> Vec<ProviderResourceSpec> {
        self.resources
            .iter()
            .map(|(_, r)| ProviderResourceSpec {
                uri_template: r.uri_template.clone(),
                name: r.name.clone(),
                mime_type: r.mime_type.clone(),
                tainted_external: r.tainted_external,
                tags: r.tags.clone(),
            })
            .collect()
    }

    fn prompt_specs(&self) -> Vec<ProviderPromptSpec> {
        self.prompts
            .values()
            .map(|p| ProviderPromptSpec {
                name: p.name.clone(),
                description: p.description.clone(),
                argument_names: p.argument_names.clone(),
                tags: p.tags.clone(),
            })
            .collect()
    }

    fn invoke_tool(
        &self,
        verb: &str,
        args: &JsonValue,
        element_id: &str,
        host: &dyn NodeletHost,
    ) -> Result<VerbDispatchOutcome, ProviderError> {
        let Some(tool) = self.tools.get(verb) else {
            return Err(ProviderError::NotFound(format!(
                "unknown local tool {verb}"
            )));
        };
        (tool.handler)(args, element_id, host).map_err(ProviderError::Execution)
    }

    fn read_resource(&self, uri: &str) -> Result<(String, String, bool), ProviderError> {
        for (tpl, res) in &self.resources {
            if let Some(params) = tpl.match_uri(uri) {
                let body = (res.reader)(&params).map_err(ProviderError::Execution)?;
                return Ok((body, res.mime_type.clone(), res.tainted_external));
            }
        }
        Err(ProviderError::NotFound(format!(
            "no local resource matched URI {uri}"
        )))
    }

    fn render_prompt(
        &self,
        name: &str,
        arguments: &BTreeMap<String, String>,
    ) -> Result<String, ProviderError> {
        let Some(prompt) = self.prompts.get(name) else {
            return Err(ProviderError::NotFound(format!(
                "unknown local prompt {name}"
            )));
        };
        (prompt.renderer)(arguments).map_err(ProviderError::Execution)
    }
}

/// Verified metadata for a signed 3rd-party reverse-domain WASM extension mounted via `ExtensionProvider`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedExtensionDescriptor {
    pub extension_id: String,
    pub namespace: String,
    pub wasm_sha256: String,
    pub signature_algorithm: String,
    pub signer_id: String,
    pub signature_hex: String,
    pub max_memory_pages: u32,
    pub max_fuel: u64,
    pub timeout_ms: u64,
    pub verbs: Vec<String>,
}

impl SignedExtensionDescriptor {
    /// Enforce strict reverse-domain namespace, ML-DSA-65 signature presence and 4 MiB / 1M fuel bounds.
    pub fn validate(&self) -> Result<(), ProviderError> {
        validate_third_party_namespace(&self.namespace)?;
        if self.extension_id.trim().is_empty() {
            return Err(ProviderError::InvalidExtension(
                "extension_id is empty".to_string(),
            ));
        }
        if self.wasm_sha256.len() != 64
            || !self
                .wasm_sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(ProviderError::InvalidExtension(
                "wasm_sha256 must be 64 lowercase hex characters".to_string(),
            ));
        }
        if self.signature_algorithm != EXT_REQUIRED_SIGNATURE_ALG {
            return Err(ProviderError::UnsignedExtension(format!(
                "signature_algorithm must be {EXT_REQUIRED_SIGNATURE_ALG}"
            )));
        }
        if self.signer_id.trim().is_empty() || self.signature_hex.trim().is_empty() {
            return Err(ProviderError::UnsignedExtension(format!(
                "extension {} carries no ML-DSA-65 signature (DENY on miss)",
                self.extension_id
            )));
        }
        if decode_hex(&self.signature_hex).is_err() {
            return Err(ProviderError::UnsignedExtension(format!(
                "extension {} signature_hex is not valid hex (DENY on miss)",
                self.extension_id
            )));
        }
        if self.max_memory_pages == 0 || self.max_memory_pages > EXT_MAX_MEMORY_PAGES {
            return Err(ProviderError::BudgetExceeded(format!(
                "max_memory_pages {} exceeds {} (4 MiB ceiling)",
                self.max_memory_pages, EXT_MAX_MEMORY_PAGES
            )));
        }
        if self.max_fuel == 0 || self.max_fuel > EXT_MAX_FUEL {
            return Err(ProviderError::BudgetExceeded(format!(
                "max_fuel {} exceeds {} ceiling",
                self.max_fuel, EXT_MAX_FUEL
            )));
        }
        if self.timeout_ms == 0 || self.timeout_ms > EXT_MAX_TIMEOUT_MS {
            return Err(ProviderError::BudgetExceeded(format!(
                "timeout_ms {} exceeds {} ms ceiling",
                self.timeout_ms, EXT_MAX_TIMEOUT_MS
            )));
        }
        if self.verbs.is_empty() {
            return Err(ProviderError::InvalidExtension(
                "extension declares zero verbs".to_string(),
            ));
        }
        for verb in &self.verbs {
            validate_verb(verb)?;
        }
        Ok(())
    }

    /// Canonical ML-DSA-65 signing payload binding all security-relevant descriptor fields.
    #[must_use]
    pub fn signing_message(&self) -> String {
        format!(
            "extension-descriptor.v1|{}|{}|{}|{}|{}|{}|{}|{}",
            self.extension_id,
            self.namespace,
            self.wasm_sha256,
            self.signer_id,
            self.max_memory_pages,
            self.max_fuel,
            self.timeout_ms,
            self.verbs.join(",")
        )
    }
}

/// Callback executing a verified 3rd-party WASM extension verb inside `aep-wasm-sandbox`.
pub type ExtensionExecutor = Box<
    dyn Fn(&str, &JsonValue, &SignedExtensionDescriptor) -> Result<JsonValue, String> + Send + Sync,
>;

/// Provider bridging signed reverse-domain `AEP-NAMESPACE-EXTENSIONS` WASM plugins into a `Nodelet`.
pub struct ExtensionProvider {
    descriptor: SignedExtensionDescriptor,
    executor: ExtensionExecutor,
}

impl ExtensionProvider {
    pub fn new<F>(
        descriptor: SignedExtensionDescriptor,
        signer_public_key: &[u8],
        pqc: &dyn HostPqc,
        executor: F,
    ) -> Result<Self, ProviderError>
    where
        F: Fn(&str, &JsonValue, &SignedExtensionDescriptor) -> Result<JsonValue, String>
            + Send
            + Sync
            + 'static,
    {
        descriptor.validate()?;
        if signer_public_key.is_empty() {
            return Err(ProviderError::UnsignedExtension(format!(
                "extension {} missing signer public key (DENY on miss)",
                descriptor.extension_id
            )));
        }
        let signature = decode_hex(&descriptor.signature_hex).map_err(|e| {
            ProviderError::UnsignedExtension(format!(
                "extension {} invalid signature_hex: {e} (DENY on miss)",
                descriptor.extension_id
            ))
        })?;
        let message = descriptor.signing_message();
        let verified = pqc
            .ml_dsa_65_verify(signer_public_key, message.as_bytes(), &signature)
            .map_err(|e| {
                ProviderError::UnsignedExtension(format!(
                    "extension {} ML-DSA-65 verification failed: {e} (DENY on miss)",
                    descriptor.extension_id
                ))
            })?;
        if !verified {
            return Err(ProviderError::UnsignedExtension(format!(
                "extension {} ML-DSA-65 signature rejected (DENY on miss)",
                descriptor.extension_id
            )));
        }
        Ok(Self {
            descriptor,
            executor: Box::new(executor),
        })
    }

    #[must_use]
    pub fn descriptor(&self) -> &SignedExtensionDescriptor {
        &self.descriptor
    }
}

impl Provider for ExtensionProvider {
    fn provider_kind(&self) -> &'static str {
        "extension"
    }

    fn tool_specs(&self) -> Vec<ProviderToolSpec> {
        let mut schema = BTreeMap::new();
        schema.insert("type".to_string(), JsonValue::Str("object".to_string()));
        schema.insert("additionalProperties".to_string(), JsonValue::Bool(true));
        let schema_val = JsonValue::Object(schema);

        self.descriptor
            .verbs
            .iter()
            .filter_map(|v| {
                let canonical = format_external_verb(&self.descriptor.namespace, v).ok()?;
                let mut tags = BTreeSet::new();
                tags.insert("extension".to_string());
                tags.insert(self.descriptor.namespace.clone());
                Some(ProviderToolSpec {
                    verb: canonical.as_str().to_string(),
                    summary: format!(
                        "Signed 3rd-party WASM extension verb {} (sha256: {})",
                        canonical.as_str(),
                        &self.descriptor.wasm_sha256[..12]
                    ),
                    input_schema: schema_val.clone(),
                    action_path: format!("ext.{}.{}", self.descriptor.namespace, v),
                    allowed_states: BTreeSet::new(),
                    allowed_tenants: BTreeSet::new(),
                    allowed_callers: BTreeSet::new(),
                    requires_declassification_when_tainted: false,
                    tags,
                })
            })
            .collect()
    }

    fn resource_specs(&self) -> Vec<ProviderResourceSpec> {
        Vec::new()
    }

    fn prompt_specs(&self) -> Vec<ProviderPromptSpec> {
        Vec::new()
    }

    fn invoke_tool(
        &self,
        verb: &str,
        args: &JsonValue,
        _element_id: &str,
        _host: &dyn NodeletHost,
    ) -> Result<VerbDispatchOutcome, ProviderError> {
        let matched = self.descriptor.verbs.iter().find(|v| {
            format_external_verb(&self.descriptor.namespace, v).is_ok_and(|c| c.as_str() == verb)
        });
        let Some(short_verb) = matched else {
            return Err(ProviderError::NotFound(format!(
                "extension {} does not export verb {verb}",
                self.descriptor.extension_id
            )));
        };
        let payload = (self.executor)(short_verb, args, &self.descriptor)
            .map_err(ProviderError::Execution)?;
        Ok(VerbDispatchOutcome {
            payload,
            marks_session_tainted: None,
            wrap_output_as_inert: false,
        })
    }

    fn read_resource(&self, uri: &str) -> Result<(String, String, bool), ProviderError> {
        Err(ProviderError::NotFound(format!(
            "extension provider has no resource {uri}"
        )))
    }

    fn render_prompt(
        &self,
        name: &str,
        _arguments: &BTreeMap<String, String>,
    ) -> Result<String, ProviderError> {
        Err(ProviderError::NotFound(format!(
            "extension provider has no prompt {name}"
        )))
    }
}

/// Callback executing an external signed connector call.
pub type ConnectorCallback =
    Box<dyn Fn(&str, &JsonValue) -> Result<JsonValue, String> + Send + Sync>;

/// Provider wrapping an external signed connector with schema-pinning and automatic inert taint wrapping.
pub struct ConnectorProvider {
    namespace: String,
    pin: ConnectorSchemaPin,
    observed_desc_sha: String,
    observed_schema_sha: String,
    verbs: Vec<(String, String, JsonValue)>,
    callback: ConnectorCallback,
}

impl ConnectorProvider {
    pub fn new<F>(
        namespace: impl Into<String>,
        pin: ConnectorSchemaPin,
        observed_desc_sha: impl Into<String>,
        observed_schema_sha: impl Into<String>,
        host: &dyn NodeletHost,
        callback: F,
    ) -> Result<Self, ProviderError>
    where
        F: Fn(&str, &JsonValue) -> Result<JsonValue, String> + Send + Sync + 'static,
    {
        let ns = namespace.into();
        validate_third_party_namespace(&ns)?;
        let obs_desc = observed_desc_sha.into();
        let obs_schema = observed_schema_sha.into();
        verify_connector_schema_pin(&pin, &obs_desc, &obs_schema, host, host)
            .map_err(|e| ProviderError::ConnectorPin(e.to_string()))?;
        Ok(Self {
            namespace: ns,
            pin,
            observed_desc_sha: obs_desc,
            observed_schema_sha: obs_schema,
            verbs: Vec::new(),
            callback: Box::new(callback),
        })
    }

    pub fn register_verb(
        &mut self,
        verb: impl Into<String>,
        summary: impl Into<String>,
        input_schema: JsonValue,
    ) -> Result<(), ProviderError> {
        let v = verb.into();
        validate_verb(&v)?;
        self.verbs.push((v, summary.into(), input_schema));
        Ok(())
    }
}

impl Provider for ConnectorProvider {
    fn provider_kind(&self) -> &'static str {
        "connector"
    }

    fn tool_specs(&self) -> Vec<ProviderToolSpec> {
        self.verbs
            .iter()
            .filter_map(|(v, summary, schema)| {
                let canonical = format_external_verb(&self.namespace, v).ok()?;
                let mut tags = BTreeSet::new();
                tags.insert("connector".to_string());
                tags.insert(self.pin.connector_id.clone());
                Some(ProviderToolSpec {
                    verb: canonical.as_str().to_string(),
                    summary: summary.clone(),
                    input_schema: schema.clone(),
                    action_path: format!("connector.{}.{}", self.pin.connector_id, v),
                    allowed_states: BTreeSet::new(),
                    allowed_tenants: BTreeSet::new(),
                    allowed_callers: BTreeSet::new(),
                    requires_declassification_when_tainted: false,
                    tags,
                })
            })
            .collect()
    }

    fn resource_specs(&self) -> Vec<ProviderResourceSpec> {
        Vec::new()
    }

    fn prompt_specs(&self) -> Vec<ProviderPromptSpec> {
        Vec::new()
    }

    fn invoke_tool(
        &self,
        verb: &str,
        args: &JsonValue,
        _element_id: &str,
        host: &dyn NodeletHost,
    ) -> Result<VerbDispatchOutcome, ProviderError> {
        verify_connector_schema_pin(
            &self.pin,
            &self.observed_desc_sha,
            &self.observed_schema_sha,
            host,
            host,
        )
        .map_err(|e| ProviderError::ConnectorPin(e.to_string()))?;

        let Some((short, _, _)) = self.verbs.iter().find(|(v, _, _)| {
            format_external_verb(&self.namespace, v).is_ok_and(|c| c.as_str() == verb)
        }) else {
            return Err(ProviderError::NotFound(format!(
                "connector {} has no verb {verb}",
                self.pin.connector_id
            )));
        };

        let raw = (self.callback)(short, args).map_err(ProviderError::Execution)?;
        let (clean, _) = sanitize_json_value(&raw, true, host);
        Ok(VerbDispatchOutcome {
            payload: clean,
            marks_session_tainted: Some(TaintLabel::UntrustedExternal),
            wrap_output_as_inert: true,
        })
    }

    fn read_resource(&self, uri: &str) -> Result<(String, String, bool), ProviderError> {
        Err(ProviderError::NotFound(format!(
            "connector provider has no resource {uri}"
        )))
    }

    fn render_prompt(
        &self,
        name: &str,
        _arguments: &BTreeMap<String, String>,
    ) -> Result<String, ProviderError> {
        Err(ProviderError::NotFound(format!(
            "connector provider has no prompt {name}"
        )))
    }
}
