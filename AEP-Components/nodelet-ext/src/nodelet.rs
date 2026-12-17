//! Fluent FastMCP-style `Nodelet` composition engine with `mount(namespace, sub_nodelet)`,
//! Providers, Transforms and ordered bidirectional Middleware wired over `SidewaysAirlock`.

use crate::airlock::{
    AirlockRequest, AirlockResponse, SidewaysAirlock, VerbDispatchOutcome, VerbHandler,
};
use crate::host::{NodeletHost, ReferenceHost};
use crate::json::{read_bounded_line, JsonValue, MAX_JSON_BYTES};
use crate::middleware::{Middleware, MiddlewareContext, MiddlewareDecision, MiddlewarePipeline};
use crate::namespace::{
    format_external_verb, parse_external_verb, validate_third_party_namespace, ExternalVerbCatalog,
    NamespaceError,
};
use crate::projection::ToolDefinition;
use crate::providers::{
    LocalProvider, Provider, ProviderError, RegisteredPrompt, RegisteredResource, RegisteredTool,
    UriTemplate,
};
use crate::sha256::sha256_hex;
use crate::transforms::{Transform, TransformCatalog, TransformError};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, Write};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Deterministic composition errors raised while building or mounting a `Nodelet`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ComposeError {
    Namespace(NamespaceError),
    Provider(ProviderError),
    Transform(TransformError),
    VerbCollision(String),
}

impl fmt::Display for ComposeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Namespace(e) => write!(f, "{e}"),
            Self::Provider(e) => write!(f, "{e}"),
            Self::Transform(e) => write!(f, "{e}"),
            Self::VerbCollision(v) => write!(f, "compose.verb_collision: duplicate verb '{v}'"),
        }
    }
}

impl std::error::Error for ComposeError {}

impl From<NamespaceError> for ComposeError {
    fn from(value: NamespaceError) -> Self {
        Self::Namespace(value)
    }
}

impl From<ProviderError> for ComposeError {
    fn from(value: ProviderError) -> Self {
        Self::Provider(value)
    }
}

impl From<TransformError> for ComposeError {
    fn from(value: TransformError) -> Self {
        Self::Transform(value)
    }
}

struct MountedSource {
    mount_namespace: String,
    provider: Arc<dyn Provider>,
}

/// FastMCP-style declarative `Nodelet` builder supporting modular `mount()`,
/// Providers, Transforms and ordered bidirectional Middleware.
pub struct Nodelet {
    namespace: String,
    local: LocalProvider,
    extra_providers: Vec<MountedSource>,
    transforms: Vec<Box<dyn Transform>>,
    middleware: MiddlewarePipeline,
    active_state: String,
    require_biscuit_lease: bool,
    last_error: Option<ComposeError>,
}

impl Nodelet {
    /// Create a new `Nodelet` bound to a canonical reverse-domain namespace (e.g. `com.acme.hello`).
    #[must_use]
    pub fn new(namespace: impl Into<String>) -> Self {
        let ns = namespace.into();
        let last_error = validate_third_party_namespace(&ns)
            .err()
            .map(ComposeError::Namespace);
        Self {
            namespace: ns,
            local: LocalProvider::new(),
            extra_providers: Vec::new(),
            transforms: Vec::new(),
            middleware: MiddlewarePipeline::new(),
            active_state: "ready".to_string(),
            require_biscuit_lease: false,
            last_error,
        }
    }

    /// Require subordinate Biscuit v2 parent-Base-Node leases on every `tools/call`.
    #[must_use]
    pub fn require_biscuit_lease(mut self, required: bool) -> Self {
        self.require_biscuit_lease = required;
        self
    }

    /// Fallible constructor validating reverse-domain namespace immediately.
    pub fn try_new(namespace: impl Into<String>) -> Result<Self, ComposeError> {
        let ns = namespace.into();
        validate_third_party_namespace(&ns)?;
        Ok(Self {
            namespace: ns,
            local: LocalProvider::new(),
            extra_providers: Vec::new(),
            transforms: Vec::new(),
            middleware: MiddlewarePipeline::new(),
            active_state: "ready".to_string(),
            require_biscuit_lease: false,
            last_error: None,
        })
    }

    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    #[must_use]
    pub fn active_state(mut self, state: impl Into<String>) -> Self {
        self.active_state = state.into();
        self
    }

    #[must_use]
    pub fn tool(mut self, tool: RegisteredTool) -> Self {
        self.local.add_tool(tool);
        self
    }

    #[must_use]
    pub fn resource(mut self, resource: RegisteredResource) -> Self {
        if let Err(err) = self.local.add_resource(resource) {
            self.last_error = Some(ComposeError::Provider(err));
        }
        self
    }

    #[must_use]
    pub fn prompt(mut self, prompt: RegisteredPrompt) -> Self {
        self.local.add_prompt(prompt);
        self
    }

    pub fn add_provider<P: Provider + 'static>(
        mut self,
        namespace: impl Into<String>,
        provider: P,
    ) -> Result<Self, ComposeError> {
        let ns = namespace.into();
        validate_third_party_namespace(&ns)?;
        self.extra_providers.push(MountedSource {
            mount_namespace: ns,
            provider: Arc::new(provider),
        });
        Ok(self)
    }

    /// Modular sub-nodelet composition: mounts `sub_nodelet` under a validated reverse-domain
    /// `namespace`, enforcing 100.0 pct reserved-prefix squat refusal and verb collision denial.
    pub fn mount(
        mut self,
        namespace: impl Into<String>,
        sub_nodelet: Nodelet,
    ) -> Result<Self, ComposeError> {
        if let Some(err) = self.last_error.clone() {
            return Err(err);
        }
        if let Some(err) = sub_nodelet.last_error {
            return Err(err);
        }
        let mount_ns = namespace.into();
        validate_third_party_namespace(&mount_ns)?;

        self.extra_providers.push(MountedSource {
            mount_namespace: mount_ns.clone(),
            provider: Arc::new(sub_nodelet.local),
        });
        for nested in sub_nodelet.extra_providers {
            self.extra_providers.push(nested);
        }
        Ok(self)
    }

    #[must_use]
    pub fn transform<T: Transform + 'static>(mut self, transform: T) -> Self {
        self.transforms.push(Box::new(transform));
        self
    }

    #[must_use]
    pub fn middleware<M: Middleware + 'static>(mut self, layer: M) -> Self {
        self.middleware.push(Box::new(layer));
        self
    }

    /// Compile providers, mounts, transforms and middleware into a governed `ComposedNodelet`.
    pub fn build(self, host: &dyn NodeletHost) -> Result<ComposedNodelet, ComposeError> {
        if let Some(err) = self.last_error {
            return Err(err);
        }
        validate_third_party_namespace(&self.namespace)?;

        let mut sources: Vec<MountedSource> = Vec::with_capacity(1 + self.extra_providers.len());
        sources.push(MountedSource {
            mount_namespace: self.namespace.clone(),
            provider: Arc::new(self.local),
        });
        sources.extend(self.extra_providers);

        let mut verb_catalog = ExternalVerbCatalog::default();
        let mut catalog = TransformCatalog::default();
        let mut tool_routes: BTreeMap<String, (usize, String)> = BTreeMap::new();
        let mut resource_routes: Vec<(UriTemplate, usize, String)> = Vec::new();
        let mut prompt_routes: BTreeMap<String, (usize, String)> = BTreeMap::new();

        for (src_idx, src) in sources.iter().enumerate() {
            validate_third_party_namespace(&src.mount_namespace)?;
            for mut spec in src.provider.tool_specs() {
                let raw_verb = spec.verb.clone();
                let canonical = if let Ok(parsed) = parse_external_verb(&raw_verb) {
                    verb_catalog
                        .mount_verb(parsed.namespace.as_str(), &parsed.verb)?
                        .as_str()
                        .to_string()
                } else {
                    verb_catalog
                        .mount_verb(&src.mount_namespace, &raw_verb)?
                        .as_str()
                        .to_string()
                };
                spec.verb = canonical.clone();
                tool_routes.insert(canonical, (src_idx, raw_verb));
                catalog.tools.push(spec);
            }

            for res in src.provider.resource_specs() {
                let tpl = UriTemplate::parse(res.uri_template.clone())?;
                resource_routes.push((tpl, src_idx, res.uri_template.clone()));
                catalog.resources.push(res);
            }

            for prompt in src.provider.prompt_specs() {
                let exposed_name = if src_idx == 0 {
                    prompt.name.clone()
                } else {
                    format!("{}:{}", src.mount_namespace, prompt.name)
                };
                prompt_routes.insert(exposed_name.clone(), (src_idx, prompt.name.clone()));
                let mut cloned = prompt;
                cloned.name = exposed_name;
                catalog.prompts.push(cloned);
            }
        }

        for tf in &self.transforms {
            tf.apply(&mut catalog)?;
        }

        // Verify post-transform uniqueness across all exposed canonical verbs.
        let mut unique_exposed = BTreeSet::new();
        for tool in &catalog.tools {
            if !unique_exposed.insert(tool.verb.clone()) {
                return Err(ComposeError::VerbCollision(tool.verb.clone()));
            }
        }

        let providers: Vec<Arc<dyn Provider>> = sources.into_iter().map(|s| s.provider).collect();

        let dispatch = ComposedDispatch {
            providers: providers.clone(),
            tool_routes,
            verb_aliases: catalog.verb_aliases.clone(),
            arg_reshapes: catalog.arg_reshapes.clone(),
            resource_tool_bindings: catalog.resource_tool_bindings.clone(),
            resource_routes: resource_routes.clone(),
            middleware: self.middleware,
            last_trace: Vec::new(),
            active_session: "composed-session".to_string(),
            active_caller: "did:aep:nodelet-caller".to_string(),
            active_tenant: "default".to_string(),
            active_state: self.active_state.clone(),
            active_timestamp_ms: 1_000,
        };

        let mut airlock = if self.require_biscuit_lease {
            SidewaysAirlock::new(dispatch)
        } else {
            SidewaysAirlock::new_without_lease_for_local_demo(dispatch)
        };
        for spec in &catalog.tools {
            let mut def = ToolDefinition::new(
                spec.verb.clone(),
                spec.summary.clone(),
                spec.input_schema.clone(),
                spec.action_path.clone(),
                host,
            )
            .with_taint_gate(spec.requires_declassification_when_tainted);
            def.allowed_states = spec.allowed_states.clone();
            def.allowed_tenants = spec.allowed_tenants.clone();
            def.allowed_callers = spec.allowed_callers.clone();
            airlock.register_tool(def);
        }
        for res in &catalog.resources {
            airlock.register_resource(crate::airlock::ResourceDescriptor {
                uri: res.uri_template.clone(),
                name: res.name.clone(),
                mime_type: res.mime_type.clone(),
                body: String::new(),
                tainted_external: res.tainted_external,
            });
        }
        for prompt in &catalog.prompts {
            airlock.register_prompt(crate::airlock::PromptDescriptor {
                name: prompt.name.clone(),
                description: prompt.description.clone(),
                template: String::new(),
            });
        }

        Ok(ComposedNodelet {
            namespace: self.namespace,
            active_state: self.active_state,
            airlock,
            providers,
            resource_routes,
            prompt_routes,
            exposed_verbs: catalog.tools.into_iter().map(|t| t.verb).collect(),
        })
    }

    /// Run a zero-boilerplate governed stdio MCP loop directly (compiles cleanly to `wasm32-wasip2`).
    pub fn run_stdio(self) {
        let host = ReferenceHost::default();
        let Ok(mut composed) = self.build(&host) else {
            eprintln!("failed to compose nodelet (DENY on miss)");
            std::process::exit(2);
        };
        composed.serve_stdio(&host);
    }
}

/// Internal `VerbHandler` bridging `SidewaysAirlock` to composed Providers, Transforms and Middleware.
pub struct ComposedDispatch {
    providers: Vec<Arc<dyn Provider>>,
    tool_routes: BTreeMap<String, (usize, String)>,
    verb_aliases: BTreeMap<String, String>,
    arg_reshapes: BTreeMap<String, crate::transforms::ArgumentReshape>,
    resource_tool_bindings: BTreeMap<String, String>,
    resource_routes: Vec<(UriTemplate, usize, String)>,
    middleware: MiddlewarePipeline,
    last_trace: Vec<String>,
    active_session: String,
    active_caller: String,
    active_tenant: String,
    active_state: String,
    active_timestamp_ms: u64,
}

impl ComposedDispatch {
    #[must_use]
    pub fn last_trace(&self) -> &[String] {
        &self.last_trace
    }

    pub fn set_active_request(&mut self, req: &AirlockRequest) {
        self.active_session = req.session_id.clone();
        self.active_caller = req.caller_did.clone();
        self.active_tenant = req.tenant_id.clone();
        self.active_state = req.active_state_id.clone();
        self.active_timestamp_ms = req.timestamp_ms;
    }
}

impl VerbHandler for ComposedDispatch {
    fn invoke(
        &mut self,
        canonical_verb: &str,
        args: &JsonValue,
        element_id: &str,
        host: &dyn NodeletHost,
    ) -> Result<VerbDispatchOutcome, String> {
        let effective_args = match self.arg_reshapes.get(canonical_verb) {
            Some(reshape) => reshape.apply(args),
            None => args.clone(),
        };

        let mut ctx = MiddlewareContext::new(
            self.active_session.clone(),
            self.active_caller.clone(),
            self.active_tenant.clone(),
            self.active_state.clone(),
            canonical_verb,
            element_id,
            self.active_timestamp_ms,
            effective_args,
        );

        let result = self.middleware.execute(&mut ctx, host, |mctx| {
            // Check if verb is a synthetic resource-as-tool binding.
            if let Some(tpl_raw) = self.resource_tool_bindings.get(canonical_verb) {
                let Some((bound_tpl, bound_src_idx, _)) =
                    self.resource_routes.iter().find(|(_, _, raw)| raw == tpl_raw)
                else {
                    return Err(format!(
                        "bound resource template '{tpl_raw}' missing for {canonical_verb} (DENY on miss)"
                    ));
                };
                let mut params = BTreeMap::new();
                if let Some(obj) = mctx.arguments.as_object() {
                    let allowed_names: BTreeSet<&str> =
                        bound_tpl.param_names().iter().map(String::as_str).collect();
                    for (k, v) in obj {
                        if !allowed_names.contains(k.as_str()) {
                            return Err(format!(
                                "unexpected URI template parameter '{k}' for {canonical_verb} (DENY on miss)"
                            ));
                        }
                        let Some(s) = v.as_str() else {
                            return Err(format!(
                                "URI template parameter '{k}' must be a string (DENY on miss)"
                            ));
                        };
                        params.insert(k.clone(), s.to_string());
                    }
                } else if !bound_tpl.param_names().is_empty() {
                    return Err(format!(
                        "URI template arguments for {canonical_verb} must be a JSON object (DENY on miss)"
                    ));
                }
                let uri = bound_tpl.render(&params).map_err(|e| e.to_string())?;
                let (body, mime, tainted) = self.providers[*bound_src_idx]
                    .read_resource(&uri)
                    .map_err(|e| e.to_string())?;
                let mut out = BTreeMap::new();
                out.insert("uri".to_string(), JsonValue::Str(uri));
                out.insert("mimeType".to_string(), JsonValue::Str(mime));
                out.insert("text".to_string(), JsonValue::Str(body));
                return Ok(VerbDispatchOutcome {
                    payload: JsonValue::Object(out),
                    marks_session_tainted: if tainted {
                        Some(crate::sanitizer::TaintLabel::UntrustedExternal)
                    } else {
                        None
                    },
                    wrap_output_as_inert: tainted,
                });
            }

            let lookup_verb = self
                .verb_aliases
                .get(canonical_verb)
                .map(String::as_str)
                .unwrap_or(canonical_verb);
            let Some((src_idx, provider_verb)) = self.tool_routes.get(lookup_verb) else {
                return Err(format!("unrouted canonical verb {canonical_verb}"));
            };
            self.providers[*src_idx]
                .invoke_tool(provider_verb, &mctx.arguments, element_id, host)
                .map_err(|e| e.to_string())
        });

        self.last_trace = ctx.trace_stages;
        match result {
            Ok(outcome) => Ok(outcome),
            Err(MiddlewareDecision::Deny { tag, reason, .. }) => Err(format!("{tag}: {reason}")),
            Err(MiddlewareDecision::Continue) => Err("unexpected middleware state".to_string()),
        }
    }
}

/// Runtime-ready composed `Nodelet` wrapping `SidewaysAirlock` plus dynamic URI-template resources
/// and argument-aware prompts.
pub struct ComposedNodelet {
    namespace: String,
    active_state: String,
    airlock: SidewaysAirlock<ComposedDispatch>,
    providers: Vec<Arc<dyn Provider>>,
    resource_routes: Vec<(UriTemplate, usize, String)>,
    prompt_routes: BTreeMap<String, (usize, String)>,
    exposed_verbs: Vec<String>,
}

impl ComposedNodelet {
    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    #[must_use]
    pub fn exposed_verbs(&self) -> &[String] {
        &self.exposed_verbs
    }

    #[must_use]
    pub fn airlock(&self) -> &SidewaysAirlock<ComposedDispatch> {
        &self.airlock
    }

    pub fn airlock_mut(&mut self) -> &mut SidewaysAirlock<ComposedDispatch> {
        &mut self.airlock
    }

    #[must_use]
    pub fn last_middleware_trace(&self) -> &[String] {
        self.airlock.handler().last_trace()
    }

    /// Resolve a URI against registered URI templates (e.g. `config://theme` -> `config://{key}`).
    pub fn read_resource_uri(&self, uri: &str) -> Result<(String, String, bool), ProviderError> {
        for (tpl, src_idx, _) in &self.resource_routes {
            if tpl.match_uri(uri).is_some() {
                return self.providers[*src_idx].read_resource(uri);
            }
        }
        Err(ProviderError::NotFound(format!(
            "resource URI {uri} did not match any template"
        )))
    }

    /// Render a registered prompt with named arguments.
    pub fn render_prompt(
        &self,
        name: &str,
        arguments: &BTreeMap<String, String>,
    ) -> Result<String, ProviderError> {
        let Some((src_idx, inner_name)) = self.prompt_routes.get(name) else {
            return Err(ProviderError::NotFound(format!("unknown prompt {name}")));
        };
        self.providers[*src_idx].render_prompt(inner_name, arguments)
    }

    /// Process one framed MCP JSON-RPC request, supporting dynamic URI templates and prompts.
    pub fn handle_frame(
        &mut self,
        req: &AirlockRequest,
        host: &dyn NodeletHost,
    ) -> AirlockResponse {
        if let Ok(parsed) = crate::json::parse_strict_json(&req.raw_frame) {
            let id = parsed.get("id").cloned().unwrap_or(JsonValue::Null);
            if let Some(method) = parsed.get("method").and_then(JsonValue::as_str) {
                if method == "resources/read" {
                    if let Some(uri) = parsed
                        .get("params")
                        .and_then(|p| p.get("uri"))
                        .and_then(JsonValue::as_str)
                    {
                        if let Ok((body, mime, tainted)) = self.read_resource_uri(uri) {
                            let text = if tainted {
                                self.airlock.taint_tracker_mut().record_taint(
                                    &req.session_id,
                                    crate::sanitizer::TaintLabel::UntrustedExternal,
                                );
                                let (inert, _, _) =
                                    crate::sanitizer::wrap_inert_free_text("resource", &body, host);
                                inert.to_canonical_string()
                            } else {
                                body
                            };
                            let mut item = BTreeMap::new();
                            item.insert("uri".to_string(), JsonValue::Str(uri.to_string()));
                            item.insert("mimeType".to_string(), JsonValue::Str(mime));
                            item.insert("text".to_string(), JsonValue::Str(text));
                            let mut result = BTreeMap::new();
                            result.insert(
                                "contents".to_string(),
                                JsonValue::Array(vec![JsonValue::Object(item)]),
                            );
                            let mut env = BTreeMap::new();
                            env.insert("jsonrpc".to_string(), JsonValue::Str("2.0".to_string()));
                            env.insert("id".to_string(), id);
                            env.insert("result".to_string(), JsonValue::Object(result));
                            return AirlockResponse {
                                status_code: 200,
                                element_id: None,
                                receipt_root_hex: None,
                                body_frame: JsonValue::Object(env).to_canonical_string(),
                            };
                        }
                    }
                } else if method == "prompts/get" {
                    if let Some(name) = parsed
                        .get("params")
                        .and_then(|p| p.get("name"))
                        .and_then(JsonValue::as_str)
                    {
                        let mut arg_map = BTreeMap::new();
                        if let Some(obj) = parsed
                            .get("params")
                            .and_then(|p| p.get("arguments"))
                            .and_then(JsonValue::as_object)
                        {
                            for (k, v) in obj {
                                if let Some(s) = v.as_str() {
                                    arg_map.insert(k.clone(), s.to_string());
                                }
                            }
                        }
                        if let Ok(rendered) = self.render_prompt(name, &arg_map) {
                            let mut content = BTreeMap::new();
                            content.insert("type".to_string(), JsonValue::Str("text".to_string()));
                            content.insert("text".to_string(), JsonValue::Str(rendered));
                            let mut msg = BTreeMap::new();
                            msg.insert("role".to_string(), JsonValue::Str("user".to_string()));
                            msg.insert("content".to_string(), JsonValue::Object(content));
                            let mut result = BTreeMap::new();
                            result.insert(
                                "messages".to_string(),
                                JsonValue::Array(vec![JsonValue::Object(msg)]),
                            );
                            let mut env = BTreeMap::new();
                            env.insert("jsonrpc".to_string(), JsonValue::Str("2.0".to_string()));
                            env.insert("id".to_string(), id);
                            env.insert("result".to_string(), JsonValue::Object(result));
                            return AirlockResponse {
                                status_code: 200,
                                element_id: None,
                                receipt_root_hex: None,
                                body_frame: JsonValue::Object(env).to_canonical_string(),
                            };
                        }
                    }
                }
            }
            self.airlock.handler_mut().set_active_request(req);
            return self.airlock.handle_airlock_frame_parsed(req, &parsed, host);
        }
        self.airlock.handler_mut().set_active_request(req);
        self.airlock.handle_airlock_frame(req, host)
    }

    /// Run bounded newline-delimited MCP JSON-RPC over stdio (`<= MAX_JSON_BYTES` per line).
    pub fn serve_stdio(&mut self, host: &dyn NodeletHost) {
        let stdin = io::stdin();
        let mut lock = stdin.lock();
        let mut stdout = io::stdout();
        loop {
            let line = match read_bounded_line(&mut lock, MAX_JSON_BYTES) {
                Ok(Some(l)) => l,
                Ok(None) => break,
                Err(err) => {
                    let msg = JsonValue::Str(err.message).to_canonical_string();
                    let _ = writeln!(
                        stdout,
                        "{{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{{\"code\":-32700,\"message\":{msg}}}}}"
                    );
                    let _ = stdout.flush();
                    continue;
                }
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let state_hash =
                sha256_hex(format!("nodelet-stdio-state:{}", self.active_state).as_bytes());
            let now_ms = current_epoch_ms();
            let req = AirlockRequest::new(
                "stdio",
                "nodelet-stdio-session",
                "did:aep:stdio-caller",
                "default",
                self.active_state.clone(),
                state_hash,
                now_ms,
                trimmed,
            );
            let resp = self.handle_frame(&req, host);
            let _ = writeln!(stdout, "{}", resp.body_frame);
            let _ = stdout.flush();
        }
    }
}

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Helper formatting a local verb under this nodelet's namespace.
pub fn canonical_verb_for(namespace: &str, verb: &str) -> Result<String, ComposeError> {
    Ok(format_external_verb(namespace, verb)?.as_str().to_string())
}

/// Zero-boilerplate entrypoint macro for governed `wasm32-wasip2` Base Nodelets.
#[macro_export]
macro_rules! nodelet_main {
    ($ns:expr, tools: [$($tool:expr),* $(,)?]) => {
        fn main() {
            let mut n = $crate::Nodelet::new($ns);
            $(n = n.tool($tool);)*
            n.run_stdio();
        }
    };
    ($ns:expr, tools: [$($tool:expr),* $(,)?], resources: [$($res:expr),* $(,)?], prompts: [$($prompt:expr),* $(,)?]) => {
        fn main() {
            let mut n = $crate::Nodelet::new($ns);
            $(n = n.tool($tool);)*
            $(n = n.resource($res);)*
            $(n = n.prompt($prompt);)*
            n.run_stdio();
        }
    };
}
