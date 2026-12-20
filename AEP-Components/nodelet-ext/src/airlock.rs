//! Sideways Streamable-HTTP and stdio MCP JSON-RPC Airlock (`aep:nodelet-ext/sideways-airlock`).
//!
//! Connects external MCP clients sideways with zero client rewrite while enforcing:
//! - Dynamic capability-projected `tools/list` and constant 2-tool meta-router fallback
//! - Hard DENY (`-32004 aep.nodelet.verb_not_projected`) on stale cached verbs
//! - Subordinate Biscuit v2 parent-Base-Node leases
//! - 1000 ms pulse admission, Element ID minting, state-hash progression lock and turn TTL
//! - Deterministic structural taint isolation and inert free-text metadata sanitization
//! - Automatic open-trait composition with already-docked customer Runspaces or PAM cartridges
//! - Hash-chained RFC 6962 Evidence Ledger receipts backed by host-delegated SHA-256

use crate::attestation::verify_handshake;
use crate::host::NodeletHost;
use crate::json::{parse_strict_json, JsonValue};
use crate::ledger::{EvidenceLedger, LedgerReceipt};
use crate::projection::{
    CapabilityProjector, ClientCacheMode, ToolDefinition, META_ROUTER_INVOKE_VERB,
    META_ROUTER_LIST_VERB,
};
use crate::pulse::{PulseAdmitter, PulseProposal, DEFAULT_MAX_TURN_TTL};
use crate::sanitizer::{
    assert_clean_control_field, sanitize_json_value, DeclDeclassification, StructuralTaintTracker,
    TaintLabel,
};
use std::collections::{BTreeMap, VecDeque};

pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// Maximum tracked session cache-mode entries retained concurrently by `SidewaysAirlock`.
pub const MAX_TRACKED_SESSIONS: usize = 4_096;

/// Inbound framed request for Streamable-HTTP or stdio transport.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AirlockRequest {
    pub transport: String,
    pub session_id: String,
    pub caller_did: String,
    pub tenant_id: String,
    pub active_state_id: String,
    pub state_hash_hex: String,
    pub turn_ttl: u32,
    pub timestamp_ms: u64,
    pub biscuit_token: Option<Vec<u8>>,
    pub parent_root_pubkey: Option<Vec<u8>>,
    pub decl_token: Option<DeclDeclassification>,
    pub raw_frame: String,
}

impl AirlockRequest {
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        transport: impl Into<String>,
        session_id: impl Into<String>,
        caller_did: impl Into<String>,
        tenant_id: impl Into<String>,
        active_state_id: impl Into<String>,
        state_hash_hex: impl Into<String>,
        timestamp_ms: u64,
        raw_frame: impl Into<String>,
    ) -> Self {
        Self {
            transport: transport.into(),
            session_id: session_id.into(),
            caller_did: caller_did.into(),
            tenant_id: tenant_id.into(),
            active_state_id: active_state_id.into(),
            state_hash_hex: state_hash_hex.into(),
            turn_ttl: DEFAULT_MAX_TURN_TTL,
            timestamp_ms,
            biscuit_token: None,
            parent_root_pubkey: None,
            decl_token: None,
            raw_frame: raw_frame.into(),
        }
    }
}

/// Outbound framed response carrying HTTP status, Element ID and RFC 6962 receipt root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AirlockResponse {
    pub status_code: u16,
    pub element_id: Option<String>,
    pub receipt_root_hex: Option<String>,
    pub body_frame: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceDescriptor {
    pub uri: String,
    pub name: String,
    pub mime_type: String,
    pub body: String,
    pub tainted_external: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptDescriptor {
    pub name: String,
    pub description: String,
    pub template: String,
}

/// Result returned by a domain verb handler invoked inside `SidewaysAirlock`.
#[derive(Clone, Debug, PartialEq)]
pub struct VerbDispatchOutcome {
    pub payload: JsonValue,
    pub marks_session_tainted: Option<TaintLabel>,
    pub wrap_output_as_inert: bool,
}

/// Trait implemented by domain consumers (such as `filters-nodelet` or connector packs).
pub trait VerbHandler {
    fn invoke(
        &mut self,
        canonical_verb: &str,
        args: &JsonValue,
        element_id: &str,
        host: &dyn NodeletHost,
    ) -> Result<VerbDispatchOutcome, String>;
}

/// Default no-op handler returning echoed structured JSON for standalone CLI/smoke runs.
#[derive(Clone, Debug, Default)]
pub struct EchoVerbHandler;

impl VerbHandler for EchoVerbHandler {
    fn invoke(
        &mut self,
        canonical_verb: &str,
        args: &JsonValue,
        element_id: &str,
        _host: &dyn NodeletHost,
    ) -> Result<VerbDispatchOutcome, String> {
        let mut out = BTreeMap::new();
        out.insert(
            "verb".to_string(),
            JsonValue::Str(canonical_verb.to_string()),
        );
        out.insert(
            "element_id".to_string(),
            JsonValue::Str(element_id.to_string()),
        );
        out.insert("arguments".to_string(), args.clone());
        Ok(VerbDispatchOutcome {
            payload: JsonValue::Object(out),
            marks_session_tainted: None,
            wrap_output_as_inert: false,
        })
    }
}

/// Sideways Streamable-HTTP and stdio MCP Airlock backed by `NodeletHost`.
pub struct SidewaysAirlock<H: VerbHandler> {
    projector: CapabilityProjector,
    pulse: PulseAdmitter,
    taint: StructuralTaintTracker,
    ledger: EvidenceLedger,
    resources: BTreeMap<String, ResourceDescriptor>,
    prompts: BTreeMap<String, PromptDescriptor>,
    session_cache_modes: BTreeMap<String, ClientCacheMode>,
    session_cache_order: VecDeque<String>,
    require_biscuit_lease: bool,
    handler: H,
}

impl<H: VerbHandler> SidewaysAirlock<H> {
    /// Construct a `SidewaysAirlock` enforcing subordinate Biscuit v2 leases by default (DENY on miss).
    #[must_use]
    pub fn new(handler: H) -> Self {
        Self::with_lease_requirement(handler, true)
    }

    /// Construct a `SidewaysAirlock` without mandatory Biscuit v2 leases for local/offline demos.
    #[must_use]
    pub fn new_without_lease_for_local_demo(handler: H) -> Self {
        Self::with_lease_requirement(handler, false)
    }

    fn with_lease_requirement(handler: H, require_biscuit_lease: bool) -> Self {
        Self {
            projector: CapabilityProjector::new(),
            pulse: PulseAdmitter::default(),
            taint: StructuralTaintTracker::new(),
            ledger: EvidenceLedger::new(),
            resources: BTreeMap::new(),
            prompts: BTreeMap::new(),
            session_cache_modes: BTreeMap::new(),
            session_cache_order: VecDeque::new(),
            require_biscuit_lease,
            handler,
        }
    }

    #[must_use]
    pub fn tracked_session_count(&self) -> usize {
        self.session_cache_modes.len()
    }

    pub fn set_require_biscuit_lease(&mut self, required: bool) {
        self.require_biscuit_lease = required;
    }

    pub fn bind_parent_base_node(
        &mut self,
        parent_base_node_id: impl Into<String>,
        gap_policy_merkle_root_hex: impl Into<String>,
    ) {
        self.pulse
            .bind_parent_base_node(parent_base_node_id, gap_policy_merkle_root_hex);
    }

    pub fn register_tool(&mut self, def: ToolDefinition) {
        if !def.requires_declassification_when_tainted {
            self.taint
                .allow_read_only_action_path(def.action_path.clone());
        }
        self.projector.register_tool(def);
    }

    pub fn register_resource(&mut self, res: ResourceDescriptor) {
        self.resources.insert(res.uri.clone(), res);
    }

    pub fn register_prompt(&mut self, prompt: PromptDescriptor) {
        self.prompts.insert(prompt.name.clone(), prompt);
    }

    pub fn projector(&self) -> &CapabilityProjector {
        &self.projector
    }

    pub fn taint_tracker(&self) -> &StructuralTaintTracker {
        &self.taint
    }

    pub fn taint_tracker_mut(&mut self) -> &mut StructuralTaintTracker {
        &mut self.taint
    }

    pub fn ledger(&self) -> &EvidenceLedger {
        &self.ledger
    }

    pub fn handler(&self) -> &H {
        &self.handler
    }

    pub fn handler_mut(&mut self) -> &mut H {
        &mut self.handler
    }

    #[must_use]
    pub fn session_cache_mode(&self, session_id: &str) -> ClientCacheMode {
        self.session_cache_modes
            .get(session_id)
            .copied()
            .unwrap_or(ClientCacheMode::CachingMetaRouter)
    }

    pub fn set_session_cache_mode(&mut self, session_id: impl Into<String>, mode: ClientCacheMode) {
        let sid = session_id.into();
        if !self.session_cache_modes.contains_key(&sid) {
            while self.session_cache_modes.len() >= MAX_TRACKED_SESSIONS {
                if let Some(oldest) = self.session_cache_order.pop_front() {
                    self.session_cache_modes.remove(&oldest);
                } else {
                    break;
                }
            }
            self.session_cache_order.push_back(sid.clone());
        }
        self.session_cache_modes.insert(sid, mode);
    }

    /// Process one newline-delimited stdio MCP JSON-RPC line.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_stdio_line(
        &mut self,
        session_id: &str,
        caller_did: &str,
        tenant_id: &str,
        active_state_id: &str,
        state_hash_hex: &str,
        timestamp_ms: u64,
        line: &str,
        host: &dyn NodeletHost,
    ) -> AirlockResponse {
        let req = AirlockRequest::new(
            "stdio",
            session_id,
            caller_did,
            tenant_id,
            active_state_id,
            state_hash_hex,
            timestamp_ms,
            line,
        );
        self.handle_airlock_frame(&req, host)
    }

    /// Process one framed Streamable-HTTP or stdio MCP JSON-RPC request.
    pub fn handle_airlock_frame(
        &mut self,
        req: &AirlockRequest,
        host: &dyn NodeletHost,
    ) -> AirlockResponse {
        if let Some(err_resp) = check_airlock_transport(&req.transport) {
            return err_resp;
        }

        let parsed = match parse_strict_json(&req.raw_frame) {
            Ok(v) => v,
            Err(err) => {
                return error_response(
                    400,
                    JsonValue::Null,
                    -32700,
                    &format!("parse error: {err}"),
                    None,
                );
            }
        };

        self.handle_airlock_frame_parsed(req, &parsed, host)
    }

    /// Process a pre-parsed MCP JSON-RPC frame without re-parsing `req.raw_frame`.
    pub fn handle_airlock_frame_parsed(
        &mut self,
        req: &AirlockRequest,
        parsed: &JsonValue,
        host: &dyn NodeletHost,
    ) -> AirlockResponse {
        if let Some(err_resp) = check_airlock_transport(&req.transport) {
            return err_resp;
        }

        let id = parsed.get("id").cloned().unwrap_or(JsonValue::Null);
        let version_ok = parsed
            .get("jsonrpc")
            .and_then(JsonValue::as_str)
            .is_some_and(|v| v == "2.0");
        if !version_ok {
            return error_response(400, id, -32600, "jsonrpc must be '2.0'", None);
        }
        let Some(method) = parsed.get("method").and_then(JsonValue::as_str) else {
            return error_response(400, id, -32600, "missing JSON-RPC method", None);
        };
        let params = parsed
            .get("params")
            .cloned()
            .unwrap_or_else(|| JsonValue::Object(BTreeMap::new()));

        match method {
            "initialize" => self.handle_initialize(req, id, &params, host),
            "notifications/initialized" => {
                ok_response(202, id, JsonValue::Object(BTreeMap::new()), None, None)
            }
            "ping" => ok_response(200, id, JsonValue::Object(BTreeMap::new()), None, None),
            "tools/list" => self.handle_tools_list(req, id),
            "tools/call" => self.handle_tools_call(req, id, &params, host),
            "resources/list" => self.handle_resources_list(id),
            "resources/read" => self.handle_resources_read(req, id, &params, host),
            "prompts/list" => self.handle_prompts_list(id),
            "prompts/get" => self.handle_prompts_get(id, &params),
            other => error_response(
                404,
                id,
                -32601,
                &format!("method '{other}' not supported (DENY on miss)"),
                None,
            ),
        }
    }

    fn handle_initialize(
        &mut self,
        req: &AirlockRequest,
        id: JsonValue,
        params: &JsonValue,
        host: &dyn NodeletHost,
    ) -> AirlockResponse {
        // Detect whether client supports notifications/tools/list_changed.
        // Clients lacking listChanged receive the flat 2-tool meta-router surface.
        let list_changed_supported = params
            .get("capabilities")
            .and_then(|c| c.get("tools"))
            .and_then(|t| t.get("listChanged"))
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let cache_mode = if list_changed_supported {
            ClientCacheMode::ListChangedAware
        } else {
            ClientCacheMode::CachingMetaRouter
        };
        self.set_session_cache_mode(req.session_id.clone(), cache_mode);

        let docked = host.query_docked_capabilities();
        let challenge = params
            .get("challenge_nonce")
            .and_then(JsonValue::as_str)
            .unwrap_or("mcp-init");
        let attest_json =
            match verify_handshake(None, None, &docked.gap_sync_digest_hex, challenge, host) {
                Ok(report) => report.to_json(),
                Err(err) => {
                    return error_response(500, id, -32000, &err.to_string(), None);
                }
            };

        let mut tools_cap = BTreeMap::new();
        tools_cap.insert(
            "listChanged".to_string(),
            JsonValue::Bool(list_changed_supported),
        );
        let mut caps = BTreeMap::new();
        caps.insert("tools".to_string(), JsonValue::Object(tools_cap));
        caps.insert("resources".to_string(), JsonValue::Object(BTreeMap::new()));
        caps.insert("prompts".to_string(), JsonValue::Object(BTreeMap::new()));

        let mut docked_json = BTreeMap::new();
        docked_json.insert(
            "parent_base_node_id".to_string(),
            JsonValue::Str(docked.parent_base_node_id),
        );
        docked_json.insert(
            "runspaces_docked".to_string(),
            JsonValue::Bool(docked.runspaces_docked),
        );
        docked_json.insert("pam_docked".to_string(), JsonValue::Bool(docked.pam_docked));
        docked_json.insert(
            "gap_sync_digest_hex".to_string(),
            JsonValue::Str(docked.gap_sync_digest_hex),
        );
        docked_json.insert("paid_nodelet_sku".to_string(), JsonValue::Bool(false));

        let mut server_info = BTreeMap::new();
        server_info.insert(
            "name".to_string(),
            JsonValue::Str("aep-nodelet-ext".to_string()),
        );
        server_info.insert("version".to_string(), JsonValue::Str("0.1.0".to_string()));
        server_info.insert(
            "license".to_string(),
            JsonValue::Str("Apache-2.0".to_string()),
        );

        let mut result = BTreeMap::new();
        result.insert(
            "protocolVersion".to_string(),
            JsonValue::Str(MCP_PROTOCOL_VERSION.to_string()),
        );
        result.insert("capabilities".to_string(), JsonValue::Object(caps));
        result.insert("serverInfo".to_string(), JsonValue::Object(server_info));
        result.insert(
            "cacheMode".to_string(),
            JsonValue::Str(cache_mode.as_str().to_string()),
        );
        result.insert("attestation".to_string(), attest_json);
        result.insert("dockedBaseNode".to_string(), JsonValue::Object(docked_json));

        ok_response(200, id, JsonValue::Object(result), None, None)
    }

    fn handle_tools_list(&self, req: &AirlockRequest, id: JsonValue) -> AirlockResponse {
        let mode = self.session_cache_mode(&req.session_id);
        let (view, tools_json) = self.projector.project(
            &req.caller_did,
            &req.tenant_id,
            &req.active_state_id,
            mode,
            None,
        );
        let mut result = BTreeMap::new();
        result.insert("tools".to_string(), tools_json);
        result.insert(
            "active_state_id".to_string(),
            JsonValue::Str(view.active_state_id),
        );
        result.insert(
            "cache_mode".to_string(),
            JsonValue::Str(view.cache_mode.as_str().to_string()),
        );
        ok_response(200, id, JsonValue::Object(result), None, None)
    }

    fn handle_tools_call(
        &mut self,
        req: &AirlockRequest,
        id: JsonValue,
        params: &JsonValue,
        host: &dyn NodeletHost,
    ) -> AirlockResponse {
        let Some(raw_name) = params.get("name").and_then(JsonValue::as_str) else {
            return error_response(400, id, -32602, "missing params.name", None);
        };
        let raw_args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| JsonValue::Object(BTreeMap::new()));

        // Meta-router 1: list active projected verbs without mutating state.
        if raw_name == META_ROUTER_LIST_VERB {
            let state_id = raw_args
                .get("state_id")
                .and_then(JsonValue::as_str)
                .unwrap_or(&req.active_state_id);
            let (view, _) = self.projector.project(
                &req.caller_did,
                &req.tenant_id,
                state_id,
                ClientCacheMode::ListChangedAware,
                None,
            );
            let verbs_json = JsonValue::Array(
                view.admissible_tools
                    .iter()
                    .map(|t| {
                        let mut item = BTreeMap::new();
                        item.insert(
                            "canonical_verb".to_string(),
                            JsonValue::Str(t.canonical_verb.clone()),
                        );
                        item.insert("summary".to_string(), JsonValue::Str(t.summary.clone()));
                        item.insert(
                            "input_schema_digest_hex".to_string(),
                            JsonValue::Str(t.input_schema_digest_hex.clone()),
                        );
                        JsonValue::Object(item)
                    })
                    .collect(),
            );
            let mut result = BTreeMap::new();
            result.insert(
                "active_state_id".to_string(),
                JsonValue::Str(state_id.to_string()),
            );
            result.insert("admissible_verbs".to_string(), verbs_json);
            return ok_response(200, id, JsonValue::Object(result), None, None);
        }

        // Meta-router 2: unwrap target verb and arguments for caching MCP clients.
        let (target_verb, target_args) = if raw_name == META_ROUTER_INVOKE_VERB {
            let Some(inner_verb) = raw_args.get("verb").and_then(JsonValue::as_str) else {
                return error_response(
                    400,
                    id,
                    -32602,
                    "aep_invoke_verb requires arguments.verb string",
                    None,
                );
            };
            let inner_args = raw_args
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| JsonValue::Object(BTreeMap::new()));
            (inner_verb.to_string(), inner_args)
        } else {
            (raw_name.to_string(), raw_args)
        };

        if let Err(err) = assert_clean_control_field("verb", &target_verb) {
            return error_response(403, id, -32005, &err.to_string(), None);
        }

        // 1. Verify subordinate Biscuit v2 parent-Base-Node lease when required or supplied.
        let lease_claims = if self.require_biscuit_lease || req.biscuit_token.is_some() {
            let token = req.biscuit_token.as_deref().unwrap_or(&[]);
            let pubkey = req.parent_root_pubkey.as_deref().unwrap_or(&[]);
            let now_secs = req.timestamp_ms / 1000;
            match self
                .pulse
                .verify_parent_lease(token, pubkey, &target_verb, now_secs, host, host)
            {
                Ok(claims) => Some(claims),
                Err(err) => {
                    return error_response(403, id, -32001, &err.to_string(), None);
                }
            }
        } else {
            None
        };
        let lease_verbs = lease_claims.as_ref().map(|c| c.admitted_verbs.as_slice());

        // 2. Enforce dynamic capability projection: hard DENY -32004 on stale cached verbs.
        let tool_def = match self.projector.check_verb_projected(
            &req.caller_did,
            &req.tenant_id,
            &req.active_state_id,
            &target_verb,
            lease_verbs,
        ) {
            Ok(def) => def.clone(),
            Err(refusal) => {
                return raw_error_response(403, id, refusal.to_jsonrpc_error_object());
            }
        };

        // 3. Sanitize inbound arguments and compute canonical digest via HostCrypto.
        let (clean_args, in_summary) = sanitize_json_value(&target_args, false, host);
        let args_canonical = clean_args.to_canonical_string();
        let args_sha256 = host.sha256_hex(args_canonical.as_bytes());

        // 4. Enforce deterministic structural taint boundary (zero untrusted bytes into
        // unpermitted action paths without explicit DECL + Admit) and record a tamper-evident
        // RFC 6962 Evidence Ledger DENY receipt on refusal.
        if let Err(err) = self.taint.check_action_boundary(
            &req.session_id,
            &tool_def.action_path,
            tool_def.requires_declassification_when_tainted,
            &args_sha256,
            req.decl_token.as_ref(),
            host,
        ) {
            let err_msg = err.to_string();
            let pulse_slot = req.timestamp_ms / 1000;
            let deny_event = format!(
                "DENY|structural_taint|{}|{}|{}|{}|{}",
                req.session_id, tool_def.action_path, target_verb, args_sha256, err_msg
            );
            let digest = host.sha256_hex(deny_event.as_bytes());
            let deny_element_id = format!("deny-taint-{}", &digest[..16]);
            let deny_receipt: LedgerReceipt =
                self.ledger
                    .append(&deny_element_id, pulse_slot, deny_event.as_bytes(), host);
            let mut data = BTreeMap::new();
            data.insert("decision".to_string(), JsonValue::Str("DENY".to_string()));
            data.insert(
                "element_id".to_string(),
                JsonValue::Str(deny_element_id.clone()),
            );
            data.insert(
                "merkle_root_hex".to_string(),
                JsonValue::Str(deny_receipt.merkle_root_hex.clone()),
            );
            data.insert(
                "leaf_index".to_string(),
                JsonValue::Int(deny_receipt.leaf_index as i64),
            );
            let mut resp = error_response(403, id, -32006, &err_msg, Some(JsonValue::Object(data)));
            resp.element_id = Some(deny_element_id);
            resp.receipt_root_hex = Some(deny_receipt.merkle_root_hex);
            return resp;
        }

        // 5. Optional automatic composition with already-docked customer Runspaces/PAM traits.
        let docked = host.query_docked_capabilities();
        let escalation_checkpoint = if docked.runspaces_docked || docked.pam_docked {
            match host.request_ocap_dispatch(&tool_def.action_path, &req.caller_did, &args_sha256) {
                Ok(decision) if decision.admitted => decision.checkpoint_id,
                Ok(decision) => {
                    return error_response(
                        403,
                        id,
                        -32007,
                        &format!(
                            "docked Base Node checkpoint required or denied: {} (checkpoint {:?})",
                            decision.reason, decision.checkpoint_id
                        ),
                        None,
                    );
                }
                Err(err) => {
                    return error_response(403, id, -32007, &err, None);
                }
            }
        } else {
            None
        };

        // 6. Enforce 1000 ms pulse, Element ID binding, state-hash anti-loop lock & turn TTL.
        let idempotency_key = target_args
            .get("idempotency_key")
            .and_then(JsonValue::as_str)
            .unwrap_or("default-idem");
        let proposal = PulseProposal {
            caller_did: &req.caller_did,
            canonical_verb: &target_verb,
            canonical_args_sha256_hex: &args_sha256,
            state_hash_hex: &req.state_hash_hex,
            turn_ttl: req.turn_ttl,
            idempotency_key,
            timestamp_ms: req.timestamp_ms,
        };
        let pulse_limit = lease_claims.as_ref().map(|c| c.max_calls_per_pulse);
        let admission = match self.pulse.admit_proposal(&proposal, pulse_limit, host) {
            Ok(adm) => adm,
            Err(err) => {
                return error_response(429, id, -32008, &err.to_string(), None);
            }
        };

        // 7. Execute verb handler and inert-sanitize external outputs.
        let outcome =
            match self
                .handler
                .invoke(&target_verb, &clean_args, &admission.element_id, host)
            {
                Ok(o) => o,
                Err(err) => {
                    return error_response(500, id, -32009, &err, None);
                }
            };

        if let Some(taint_label) = outcome.marks_session_tainted {
            self.taint.record_taint(&req.session_id, taint_label);
        } else if outcome.wrap_output_as_inert || payload_carries_inert_data(&outcome.payload, 0) {
            self.taint
                .record_taint(&req.session_id, TaintLabel::UntrustedExternal);
        }

        let final_payload = if outcome.wrap_output_as_inert {
            let (inert_val, _) = sanitize_json_value(&outcome.payload, true, host);
            inert_val
        } else {
            outcome.payload
        };

        // 8. Append canonical event to RFC 6962 Merkle Evidence Ledger via HostCrypto.
        let event_str = format!(
            "{}|{}|{}|{}|{}",
            admission.element_id,
            admission.pulse_slot,
            target_verb,
            args_sha256,
            final_payload.to_canonical_string()
        );
        let receipt: LedgerReceipt = self.ledger.append(
            &admission.element_id,
            admission.pulse_slot,
            event_str.as_bytes(),
            host,
        );

        let mut meta = BTreeMap::new();
        meta.insert(
            "element_id".to_string(),
            JsonValue::Str(admission.element_id.clone()),
        );
        meta.insert(
            "pulse_slot".to_string(),
            JsonValue::Int(admission.pulse_slot as i64),
        );
        meta.insert(
            "turn_remaining".to_string(),
            JsonValue::Int(i64::from(admission.turn_remaining)),
        );
        meta.insert(
            "stripped_input_keys".to_string(),
            JsonValue::Int(in_summary.stripped_keys.len() as i64),
        );
        meta.insert("receipt".to_string(), receipt.to_json());
        if let Some(chk) = escalation_checkpoint {
            meta.insert("docked_checkpoint_id".to_string(), JsonValue::Str(chk));
        }

        let mut content_item = BTreeMap::new();
        content_item.insert("type".to_string(), JsonValue::Str("text".to_string()));
        content_item.insert(
            "text".to_string(),
            JsonValue::Str(final_payload.to_canonical_string()),
        );

        let mut result = BTreeMap::new();
        result.insert(
            "content".to_string(),
            JsonValue::Array(vec![JsonValue::Object(content_item)]),
        );
        result.insert("structuredContent".to_string(), final_payload);
        result.insert("_aep".to_string(), JsonValue::Object(meta));

        ok_response(
            200,
            id,
            JsonValue::Object(result),
            Some(admission.element_id),
            Some(receipt.merkle_root_hex),
        )
    }

    fn handle_resources_list(&self, id: JsonValue) -> AirlockResponse {
        let items = self
            .resources
            .values()
            .map(|r| {
                let mut o = BTreeMap::new();
                o.insert("uri".to_string(), JsonValue::Str(r.uri.clone()));
                o.insert("name".to_string(), JsonValue::Str(r.name.clone()));
                o.insert("mimeType".to_string(), JsonValue::Str(r.mime_type.clone()));
                JsonValue::Object(o)
            })
            .collect();
        let mut res = BTreeMap::new();
        res.insert("resources".to_string(), JsonValue::Array(items));
        ok_response(200, id, JsonValue::Object(res), None, None)
    }

    fn handle_resources_read(
        &mut self,
        req: &AirlockRequest,
        id: JsonValue,
        params: &JsonValue,
        host: &dyn NodeletHost,
    ) -> AirlockResponse {
        let Some(uri) = params.get("uri").and_then(JsonValue::as_str) else {
            return error_response(400, id, -32602, "missing params.uri", None);
        };
        let Some(desc) = self.resources.get(uri).cloned() else {
            return error_response(404, id, -32002, "resource not found (DENY on miss)", None);
        };
        let text = if desc.tainted_external {
            self.taint
                .record_taint(&req.session_id, TaintLabel::UntrustedExternal);
            let (inert, _, _) =
                crate::sanitizer::wrap_inert_free_text("resource", &desc.body, host);
            inert.to_canonical_string()
        } else {
            desc.body
        };
        let mut item = BTreeMap::new();
        item.insert("uri".to_string(), JsonValue::Str(desc.uri));
        item.insert("mimeType".to_string(), JsonValue::Str(desc.mime_type));
        item.insert("text".to_string(), JsonValue::Str(text));

        let mut res = BTreeMap::new();
        res.insert(
            "contents".to_string(),
            JsonValue::Array(vec![JsonValue::Object(item)]),
        );
        ok_response(200, id, JsonValue::Object(res), None, None)
    }

    fn handle_prompts_list(&self, id: JsonValue) -> AirlockResponse {
        let items = self
            .prompts
            .values()
            .map(|p| {
                let mut o = BTreeMap::new();
                o.insert("name".to_string(), JsonValue::Str(p.name.clone()));
                o.insert(
                    "description".to_string(),
                    JsonValue::Str(p.description.clone()),
                );
                JsonValue::Object(o)
            })
            .collect();
        let mut res = BTreeMap::new();
        res.insert("prompts".to_string(), JsonValue::Array(items));
        ok_response(200, id, JsonValue::Object(res), None, None)
    }

    fn handle_prompts_get(&self, id: JsonValue, params: &JsonValue) -> AirlockResponse {
        let Some(name) = params.get("name").and_then(JsonValue::as_str) else {
            return error_response(400, id, -32602, "missing params.name", None);
        };
        let Some(desc) = self.prompts.get(name) else {
            return error_response(404, id, -32002, "prompt not found (DENY on miss)", None);
        };
        let mut content = BTreeMap::new();
        content.insert("type".to_string(), JsonValue::Str("text".to_string()));
        content.insert("text".to_string(), JsonValue::Str(desc.template.clone()));
        let mut msg = BTreeMap::new();
        msg.insert("role".to_string(), JsonValue::Str("user".to_string()));
        msg.insert("content".to_string(), JsonValue::Object(content));
        let mut res = BTreeMap::new();
        res.insert(
            "description".to_string(),
            JsonValue::Str(desc.description.clone()),
        );
        res.insert(
            "messages".to_string(),
            JsonValue::Array(vec![JsonValue::Object(msg)]),
        );
        ok_response(200, id, JsonValue::Object(res), None, None)
    }
}

fn payload_carries_inert_data(val: &JsonValue, depth: usize) -> bool {
    if depth > 32 {
        return false;
    }
    match val {
        JsonValue::Object(map) => {
            if matches!(map.get("__aep_inert_data"), Some(JsonValue::Bool(true))) {
                return true;
            }
            map.values()
                .any(|v| payload_carries_inert_data(v, depth + 1))
        }
        JsonValue::Array(items) => items
            .iter()
            .any(|v| payload_carries_inert_data(v, depth + 1)),
        _ => false,
    }
}

fn check_airlock_transport(transport: &str) -> Option<AirlockResponse> {
    if transport != "http" && transport != "stdio" && transport != "streamable-http" {
        Some(error_response(
            400,
            JsonValue::Null,
            -32600,
            "unsupported airlock transport (expected http, streamable-http or stdio)",
            None,
        ))
    } else {
        None
    }
}

fn ok_response(
    status_code: u16,
    id: JsonValue,
    result: JsonValue,
    element_id: Option<String>,
    receipt_root_hex: Option<String>,
) -> AirlockResponse {
    let mut env = BTreeMap::new();
    env.insert("jsonrpc".to_string(), JsonValue::Str("2.0".to_string()));
    env.insert("id".to_string(), id);
    env.insert("result".to_string(), result);
    AirlockResponse {
        status_code,
        element_id,
        receipt_root_hex,
        body_frame: JsonValue::Object(env).to_canonical_string(),
    }
}

fn error_response(
    status_code: u16,
    id: JsonValue,
    code: i32,
    message: &str,
    data: Option<JsonValue>,
) -> AirlockResponse {
    let mut err = BTreeMap::new();
    err.insert("code".to_string(), JsonValue::Int(i64::from(code)));
    err.insert("message".to_string(), JsonValue::Str(message.to_string()));
    if let Some(d) = data {
        err.insert("data".to_string(), d);
    }
    raw_error_response(status_code, id, JsonValue::Object(err))
}

fn raw_error_response(status_code: u16, id: JsonValue, error_obj: JsonValue) -> AirlockResponse {
    let mut env = BTreeMap::new();
    env.insert("jsonrpc".to_string(), JsonValue::Str("2.0".to_string()));
    env.insert("id".to_string(), id);
    env.insert("error".to_string(), error_obj);
    AirlockResponse {
        status_code,
        element_id: None,
        receipt_root_hex: None,
        body_frame: JsonValue::Object(env).to_canonical_string(),
    }
}
