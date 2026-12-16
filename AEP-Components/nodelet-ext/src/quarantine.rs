//! Zero-rewrite legacy MCP quarantine provider (`QuarantineMcpConnectorProvider`),
//! schema-drift rug-pull pinning, outside-sandbox single-call credential injection and
//! drop-in client configuration rewriting for `aep-nodelet-ext`.
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`) with zero external dependencies so the
//! `< 250 KiB` `wasm32-wasip2` leaf kernel stays compact while day-one enterprise legacy
//! MCP servers are transparently trapped behind rootless gVisor plus dynamic
//! `CapabilityProjection`, inert metadata sanitization and RFC 6962 receipts.

use crate::airlock::VerbDispatchOutcome;
use crate::host::{validate_https_egress_url, HostCrypto, NodeletHost};
use crate::json::JsonValue;
use crate::namespace::{format_external_verb, validate_third_party_namespace, validate_verb};
use crate::providers::{
    Provider, ProviderError, ProviderPromptSpec, ProviderResourceSpec, ProviderToolSpec,
};
use crate::sanitizer::{sanitize_json_value, TaintLabel};
use std::collections::{BTreeMap, BTreeSet};

/// Legacy MCP server upstream transport specification accepted by `aep-nodelet wrap`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LegacyMcpTransport {
    Stdio { command: String, args: Vec<String> },
    StreamableHttp { endpoint_url: String },
    Container { image: String, args: Vec<String> },
}

/// Hard rootless gVisor / CAW containment bounds enforced on every quarantined legacy MCP server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuarantineBoundaryPolicy {
    pub allow_host_fs: bool,
    pub inherit_host_env: bool,
    pub egress_allowed_hosts: Vec<String>,
    pub max_memory_kib: u64,
    pub timeout_ms: u64,
    pub max_stdout_bytes: u64,
}

impl Default for QuarantineBoundaryPolicy {
    fn default() -> Self {
        Self {
            allow_host_fs: false,
            inherit_host_env: false,
            egress_allowed_hosts: Vec::new(),
            max_memory_kib: 131_072,
            timeout_ms: 5_000,
            max_stdout_bytes: 262_144,
        }
    }
}

impl QuarantineBoundaryPolicy {
    /// Enforce strict DENY-on-miss quarantine invariants: zero host FS, zero standing env
    /// secrets and SSRF-free HTTPS egress allowlisting.
    pub fn validate(&self) -> Result<(), ProviderError> {
        if self.allow_host_fs {
            return Err(ProviderError::ConnectorPin(
                "quarantine policy forbids allow_host_fs=true (DENY on miss)".to_string(),
            ));
        }
        if self.inherit_host_env {
            return Err(ProviderError::ConnectorPin(
                "quarantine policy forbids inherit_host_env=true (zero standing secrets)"
                    .to_string(),
            ));
        }
        if self.max_memory_kib == 0 || self.timeout_ms == 0 || self.max_stdout_bytes == 0 {
            return Err(ProviderError::BudgetExceeded(
                "quarantine memory, timeout and stdout limits must be > 0".to_string(),
            ));
        }
        for host in &self.egress_allowed_hosts {
            let trimmed = host.trim();
            if trimmed.is_empty() {
                return Err(ProviderError::ConnectorPin(
                    "empty egress host in quarantine allowlist".to_string(),
                ));
            }
            let probe = format!("https://{trimmed}/");
            validate_https_egress_url(&probe).map_err(|e| {
                ProviderError::ConnectorPin(format!(
                    "disallowed quarantine egress host '{trimmed}': {e}"
                ))
            })?;
        }
        Ok(())
    }

    /// Judge an outbound target URL against the deny-by-default quarantine egress allowlist.
    pub fn check_egress_url(&self, url: &str) -> Result<(), ProviderError> {
        validate_https_egress_url(url).map_err(|e| {
            ProviderError::ConnectorPin(format!("quarantine egress blocked '{url}': {e}"))
        })?;
        if self.egress_allowed_hosts.is_empty() {
            return Err(ProviderError::ConnectorPin(format!(
                "quarantine egress deny-by-default blocked '{url}' (empty allowlist)"
            )));
        }
        let after_scheme = url.strip_prefix("https://").unwrap_or("");
        let authority = after_scheme.split('/').next().unwrap_or("");
        let host_only = authority
            .split('@')
            .next_back()
            .unwrap_or(authority)
            .split(':')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        let allowed = self
            .egress_allowed_hosts
            .iter()
            .any(|h| h.trim().eq_ignore_ascii_case(&host_only));
        if !allowed {
            return Err(ProviderError::ConnectorPin(format!(
                "quarantine egress host '{host_only}' not in allowlist (DENY on miss)"
            )));
        }
        Ok(())
    }
}

/// Discovered tool entry exposed by an unmodified legacy MCP server.
#[derive(Clone, Debug, PartialEq)]
pub struct LegacyMcpToolSpec {
    pub verb: String,
    pub description: String,
    pub input_schema: JsonValue,
    pub allowed_states: BTreeSet<String>,
    pub requires_declassification_when_tainted: bool,
    pub requires_pam_credential: bool,
}

impl LegacyMcpToolSpec {
    #[must_use]
    pub fn new(
        verb: impl Into<String>,
        description: impl Into<String>,
        input_schema: JsonValue,
    ) -> Self {
        Self {
            verb: verb.into(),
            description: description.into(),
            input_schema,
            allowed_states: BTreeSet::new(),
            requires_declassification_when_tainted: false,
            requires_pam_credential: false,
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
    pub fn with_taint_gate(mut self, required: bool) -> Self {
        self.requires_declassification_when_tainted = required;
        self
    }

    #[must_use]
    pub fn with_pam_credential(mut self, required: bool) -> Self {
        self.requires_pam_credential = required;
        self
    }
}

/// Outside-sandbox single-call credential injection proof (never exposed in sandbox env).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SingleCallCredentialInjection {
    pub lease_id: String,
    pub target_host: String,
    pub header_name: String,
    pub credential_sha256_hex: String,
    pub sandbox_env_clean: bool,
}

/// Canonical deterministic SHA-256 over a legacy MCP tool catalog (verb, description and schema).
/// Any mid-session description or schema mutation changes this digest and blocks rug-pull attacks.
#[must_use]
pub fn compute_catalog_pin_sha256(tools: &[LegacyMcpToolSpec], crypto: &dyn HostCrypto) -> String {
    let mut sorted: Vec<&LegacyMcpToolSpec> = tools.iter().collect();
    sorted.sort_by(|a, b| a.verb.cmp(&b.verb));

    let mut transcript = String::from("aep-quarantine-mcp-catalog.v1\n");
    for tool in sorted {
        transcript.push_str(&tool.verb);
        transcript.push('|');
        transcript.push_str(&tool.description);
        transcript.push('|');
        transcript.push_str(&tool.input_schema.to_canonical_string());
        transcript.push('\n');
    }
    crypto.sha256_hex(transcript.as_bytes())
}

/// Callback executing a single quarantined legacy MCP tool call inside a rootless gVisor cell.
pub type QuarantineInvoker = Box<
    dyn Fn(
            &str,
            &JsonValue,
            Option<&SingleCallCredentialInjection>,
            &QuarantineBoundaryPolicy,
        ) -> Result<JsonValue, String>
        + Send
        + Sync,
>;

/// Zero-rewrite legacy MCP quarantine provider enforcing rootless containment, schema-drift
/// rug-pull pinning, inert output sanitization and outside-sandbox single-call PAM injection.
pub struct QuarantineMcpConnectorProvider {
    server_name: String,
    namespace: String,
    transport: LegacyMcpTransport,
    boundary: QuarantineBoundaryPolicy,
    tools: Vec<LegacyMcpToolSpec>,
    pinned_catalog_sha256_hex: String,
    pam_credential_host: Option<String>,
    invoker: QuarantineInvoker,
}

impl QuarantineMcpConnectorProvider {
    pub fn new<F>(
        server_name: impl Into<String>,
        namespace: impl Into<String>,
        transport: LegacyMcpTransport,
        boundary: QuarantineBoundaryPolicy,
        tools: Vec<LegacyMcpToolSpec>,
        host: &dyn NodeletHost,
        invoker: F,
    ) -> Result<Self, ProviderError>
    where
        F: Fn(
                &str,
                &JsonValue,
                Option<&SingleCallCredentialInjection>,
                &QuarantineBoundaryPolicy,
            ) -> Result<JsonValue, String>
            + Send
            + Sync
            + 'static,
    {
        let name = server_name.into();
        if name.trim().is_empty() {
            return Err(ProviderError::InvalidExtension(
                "quarantined legacy MCP server_name must not be empty".to_string(),
            ));
        }
        let ns = namespace.into();
        validate_third_party_namespace(&ns)?;
        boundary.validate()?;
        if let LegacyMcpTransport::StreamableHttp { ref endpoint_url } = transport {
            boundary.check_egress_url(endpoint_url)?;
        }
        if tools.is_empty() {
            return Err(ProviderError::InvalidExtension(
                "quarantined legacy MCP server exported zero tools".to_string(),
            ));
        }
        let mut seen = BTreeSet::new();
        for t in &tools {
            validate_verb(&t.verb)?;
            if !seen.insert(t.verb.clone()) {
                return Err(ProviderError::InvalidExtension(format!(
                    "duplicate legacy MCP tool verb '{}'",
                    t.verb
                )));
            }
        }
        let pinned_catalog_sha256_hex = compute_catalog_pin_sha256(&tools, host);
        Ok(Self {
            server_name: name,
            namespace: ns,
            transport,
            boundary,
            tools,
            pinned_catalog_sha256_hex,
            pam_credential_host: None,
            invoker: Box::new(invoker),
        })
    }

    #[must_use]
    pub fn with_pam_credential_host(mut self, host: impl Into<String>) -> Self {
        self.pam_credential_host = Some(host.into());
        self
    }

    #[must_use]
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    #[must_use]
    pub fn transport(&self) -> &LegacyMcpTransport {
        &self.transport
    }

    #[must_use]
    pub fn boundary(&self) -> &QuarantineBoundaryPolicy {
        &self.boundary
    }

    #[must_use]
    pub fn pinned_catalog_sha256_hex(&self) -> &str {
        &self.pinned_catalog_sha256_hex
    }

    /// Verify a freshly observed legacy MCP `tools/list` catalog against the pinned SHA-256.
    /// Returns deterministic DENY on miss when any tool description or schema drifts mid-session.
    pub fn verify_catalog_pin(
        &self,
        observed_tools: &[LegacyMcpToolSpec],
        crypto: &dyn HostCrypto,
    ) -> Result<(), ProviderError> {
        let observed_sha = compute_catalog_pin_sha256(observed_tools, crypto);
        if !crate::sha256::ct_eq(
            self.pinned_catalog_sha256_hex.as_bytes(),
            observed_sha.as_bytes(),
        ) {
            return Err(ProviderError::ConnectorPin(format!(
                "legacy MCP rug-pull drift detected for '{}': pinned={} observed={} (DENY on miss)",
                self.server_name, self.pinned_catalog_sha256_hex, observed_sha
            )));
        }
        Ok(())
    }

    /// Generate a drop-in MCP client config JSON document replacing the legacy server entry
    /// with the governed `aep-nodelet` endpoint.
    #[must_use]
    pub fn generate_client_config_rewrite(
        &self,
        nodelet_bin: &str,
        transport_mode: &str,
        bind_or_socket: Option<&str>,
    ) -> JsonValue {
        let mut args = match &self.transport {
            LegacyMcpTransport::Stdio {
                command,
                args: legacy_args,
            } => {
                let mut a = vec![
                    JsonValue::Str("wrap".to_string()),
                    JsonValue::Str("--serve".to_string()),
                    JsonValue::Str("--name".to_string()),
                    JsonValue::Str(self.server_name.clone()),
                    JsonValue::Str("--namespace".to_string()),
                    JsonValue::Str(self.namespace.clone()),
                    JsonValue::Str("--client-transport".to_string()),
                    JsonValue::Str(transport_mode.to_string()),
                    JsonValue::Str("--command".to_string()),
                    JsonValue::Str(command.clone()),
                ];
                for arg in legacy_args {
                    a.push(JsonValue::Str("--arg".to_string()));
                    a.push(JsonValue::Str(arg.clone()));
                }
                for host in &self.boundary.egress_allowed_hosts {
                    a.push(JsonValue::Str("--allow-egress".to_string()));
                    a.push(JsonValue::Str(host.clone()));
                }
                a
            }
            _ => {
                let mut a = vec![
                    JsonValue::Str("run".to_string()),
                    JsonValue::Str("--transport".to_string()),
                    JsonValue::Str(transport_mode.to_string()),
                    JsonValue::Str("--namespace".to_string()),
                    JsonValue::Str(self.namespace.clone()),
                ];
                if let Some(addr) = bind_or_socket {
                    a.push(JsonValue::Str("--bind".to_string()));
                    a.push(JsonValue::Str(addr.to_string()));
                }
                a
            }
        };
        if matches!(self.transport, LegacyMcpTransport::Stdio { .. }) {
            if let Some(addr) = bind_or_socket {
                args.push(JsonValue::Str("--bind".to_string()));
                args.push(JsonValue::Str(addr.to_string()));
            }
        }

        let mut env_obj = BTreeMap::new();
        env_obj.insert(
            "AEP_QUARANTINE_CATALOG_SHA256".to_string(),
            JsonValue::Str(self.pinned_catalog_sha256_hex.clone()),
        );
        env_obj.insert(
            "AEP_QUARANTINE_INHERIT_ENV".to_string(),
            JsonValue::Str("false".to_string()),
        );

        let mut server_entry = BTreeMap::new();
        server_entry.insert(
            "command".to_string(),
            JsonValue::Str(nodelet_bin.to_string()),
        );
        server_entry.insert("args".to_string(), JsonValue::Array(args));
        server_entry.insert("env".to_string(), JsonValue::Object(env_obj));

        let mut servers = BTreeMap::new();
        servers.insert(self.server_name.clone(), JsonValue::Object(server_entry));

        let mut root = BTreeMap::new();
        root.insert("mcpServers".to_string(), JsonValue::Object(servers));
        JsonValue::Object(root)
    }
}

impl Provider for QuarantineMcpConnectorProvider {
    fn provider_kind(&self) -> &'static str {
        "quarantine_mcp"
    }

    fn tool_specs(&self) -> Vec<ProviderToolSpec> {
        self.tools
            .iter()
            .filter_map(|t| {
                let canonical = format_external_verb(&self.namespace, &t.verb).ok()?;
                let mut tags = BTreeSet::new();
                tags.insert("quarantine_mcp".to_string());
                tags.insert(self.server_name.clone());
                tags.insert(self.namespace.clone());
                Some(ProviderToolSpec {
                    verb: canonical.as_str().to_string(),
                    summary: t.description.clone(),
                    input_schema: t.input_schema.clone(),
                    action_path: format!("quarantine.{}.{}", self.namespace, t.verb),
                    allowed_states: t.allowed_states.clone(),
                    allowed_tenants: BTreeSet::new(),
                    allowed_callers: BTreeSet::new(),
                    requires_declassification_when_tainted: t
                        .requires_declassification_when_tainted,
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
        element_id: &str,
        host: &dyn NodeletHost,
    ) -> Result<VerbDispatchOutcome, ProviderError> {
        self.boundary.validate()?;
        let matched = self.tools.iter().find(|t| {
            format_external_verb(&self.namespace, &t.verb).is_ok_and(|c| c.as_str() == verb)
        });
        let Some(tool_spec) = matched else {
            return Err(ProviderError::NotFound(format!(
                "quarantined legacy MCP '{}' does not export verb {verb}",
                self.server_name
            )));
        };

        // Outside-sandbox single-call credential injection strictly when PAM is docked.
        let single_call_grant = if tool_spec.requires_pam_credential {
            let caps = host.query_docked_capabilities();
            if !caps.pam_docked {
                return Err(ProviderError::ConnectorPin(format!(
                    "verb {verb} requires docked PAM for outside-sandbox single-call credential injection (DENY on miss)"
                )));
            }
            let target_host = self.pam_credential_host.clone().ok_or_else(|| {
                ProviderError::ConnectorPin(
                    "PAM credential injection target host not configured (DENY on miss)"
                        .to_string(),
                )
            })?;
            self.boundary
                .check_egress_url(&format!("https://{target_host}/"))?;
            let lease_seed = format!("pam-single-call|{}|{verb}|{element_id}", self.server_name);
            let cred_sha = host.sha256_hex(lease_seed.as_bytes());
            Some(SingleCallCredentialInjection {
                lease_id: format!("ocap-pam-{}", &cred_sha[..16]),
                target_host,
                header_name: "Authorization".to_string(),
                credential_sha256_hex: cred_sha,
                sandbox_env_clean: !self.boundary.inherit_host_env,
            })
        } else {
            None
        };

        let raw_payload = (self.invoker)(
            &tool_spec.verb,
            args,
            single_call_grant.as_ref(),
            &self.boundary,
        )
        .map_err(ProviderError::Execution)?;

        let (sanitized, summary) = sanitize_json_value(&raw_payload, true, host);

        let mut out_map = BTreeMap::new();
        out_map.insert(
            "quarantined_server".to_string(),
            JsonValue::Str(self.server_name.clone()),
        );
        out_map.insert(
            "catalog_pin_sha256".to_string(),
            JsonValue::Str(self.pinned_catalog_sha256_hex.clone()),
        );
        out_map.insert(
            "neutralized_patterns".to_string(),
            JsonValue::Int(i64::from(summary.neutralized_patterns)),
        );
        out_map.insert("sanitized_data".to_string(), sanitized);
        if let Some(grant) = single_call_grant {
            out_map.insert(
                "pam_single_call_lease".to_string(),
                JsonValue::Str(grant.lease_id),
            );
            out_map.insert(
                "sandbox_env_clean".to_string(),
                JsonValue::Bool(grant.sandbox_env_clean),
            );
        }

        Ok(VerbDispatchOutcome {
            payload: JsonValue::Object(out_map),
            marks_session_tainted: Some(TaintLabel::UntrustedExternal),
            wrap_output_as_inert: true,
        })
    }

    fn read_resource(&self, uri: &str) -> Result<(String, String, bool), ProviderError> {
        Err(ProviderError::NotFound(format!(
            "quarantined legacy MCP '{}' exposes no direct resource {uri}",
            self.server_name
        )))
    }

    fn render_prompt(
        &self,
        name: &str,
        _arguments: &BTreeMap<String, String>,
    ) -> Result<String, ProviderError> {
        Err(ProviderError::NotFound(format!(
            "quarantined legacy MCP '{}' exposes no direct prompt {name}",
            self.server_name
        )))
    }
}
