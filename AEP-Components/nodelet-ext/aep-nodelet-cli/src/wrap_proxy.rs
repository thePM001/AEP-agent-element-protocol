//! Persistent live MCP JSON-RPC 2.0 stdio proxy (`aep-nodelet wrap --serve`).
//!
//! Delegates all inbound MCP protocol framing, dynamic `CapabilityProjection`,
//! two-tool `CachingMetaRouter` fallback, `-32004` stale-verb denial, 1000 ms pulse
//! admission, structural taint tracking, inert output sanitization and RFC 6962 Merkle
//! receipts directly to the canonical `aep_nodelet_ext::SidewaysAirlock` kernel while
//! isolating the unmodified legacy stdio child inside `wrap_sandbox` containment.

#![forbid(unsafe_code)]

use crate::wrap::{
    nodelet_to_serde_json, normalize_legacy_tools, serde_to_nodelet_json, QuarantinedStdioSession,
    MAX_STDIO_LINE_BYTES,
};
use crate::wrap_sandbox::{IsolatedDirGuard, SandboxConfig};
use crate::CliError;
use aep_nodelet_ext::json::read_bounded_line;
use aep_nodelet_ext::{
    compute_catalog_pin_sha256, parse_strict_json, sanitize_json_value, sha256_hex, AirlockRequest,
    ClientCacheMode, JsonValue, LegacyMcpToolSpec, NodeletHost, QuarantineBoundaryPolicy,
    ReferenceHost, SidewaysAirlock, ToolDefinition, VerbDispatchOutcome, VerbHandler,
    VERB_NOT_PROJECTED_CODE,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

pub const CATALOG_RUG_PULL_CODE: i32 = -32005;
pub const STATE_TRANSITION_DENIED_CODE: i32 = -32003;

#[derive(Clone, Debug)]
pub struct WrapProxyOptions {
    pub name: String,
    pub namespace: String,
    pub command: String,
    pub args: Vec<String>,
    pub allow_egress: Vec<String>,
    pub initial_state: String,
    pub require_os_isolation: bool,
    pub caw_bin: Option<PathBuf>,
    pub verify_catalog_per_call: bool,
    pub max_requests: Option<usize>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WrapProxySummary {
    pub ok: bool,
    pub server_name: String,
    pub namespace: String,
    pub os_sandbox_backend: String,
    pub kernel_namespace_active: bool,
    pub catalog_pin_sha256: String,
    pub wrapped_tool_count: usize,
    pub served_requests: usize,
    pub forwarded_calls: usize,
    pub denied_unprojected: usize,
    pub denied_rug_pull: usize,
}

struct UpstreamChildVerbHandler {
    child: Arc<Mutex<QuarantinedStdioSession>>,
    canonical_to_raw: BTreeMap<String, String>,
    forwarded_calls: Arc<Mutex<usize>>,
}

impl VerbHandler for UpstreamChildVerbHandler {
    fn invoke(
        &mut self,
        canonical_verb: &str,
        args: &JsonValue,
        element_id: &str,
        host: &dyn NodeletHost,
    ) -> Result<VerbDispatchOutcome, String> {
        let Some(raw_name) = self.canonical_to_raw.get(canonical_verb) else {
            return Err(format!("unknown quarantined verb '{canonical_verb}'"));
        };
        let args_val: Value = nodelet_to_serde_json(args);
        let mut guard = self
            .child
            .lock()
            .map_err(|_| "quarantined child lock poisoned".to_string())?;
        let upstream_resp = guard
            .call_tool(raw_name, args_val)
            .map_err(|e| e.to_string())?;
        drop(guard);

        let raw_result = upstream_resp
            .get("result")
            .cloned()
            .unwrap_or_else(|| upstream_resp.clone());
        let nodelet_val = serde_to_nodelet_json(&raw_result);
        let (sanitized, summary) = sanitize_json_value(&nodelet_val, true, host);
        if let Ok(mut count) = self.forwarded_calls.lock() {
            *count = count.saturating_add(1);
        }

        let mut payload = BTreeMap::new();
        payload.insert("__aep_inert_data".to_string(), JsonValue::Bool(true));
        payload.insert(
            "verb".to_string(),
            JsonValue::Str(canonical_verb.to_string()),
        );
        payload.insert(
            "element_id".to_string(),
            JsonValue::Str(element_id.to_string()),
        );
        payload.insert(
            "stripped_hidden_chars".to_string(),
            JsonValue::Int(summary.stripped_hidden_chars as i64),
        );
        payload.insert(
            "neutralized_patterns".to_string(),
            JsonValue::Int(i64::from(summary.neutralized_patterns)),
        );
        payload.insert("sanitized_result".to_string(), sanitized);

        Ok(VerbDispatchOutcome {
            payload: JsonValue::Object(payload),
            marks_session_tainted: None,
            // `nodelet_val` was already sanitized with `wrap_inert_strings: true` above.
            wrap_output_as_inert: false,
        })
    }
}

fn classify_tool_state(raw_name: &str) -> &'static str {
    let lower = raw_name.to_ascii_lowercase();
    let is_explicit_read = lower == "ping"
        || lower == "health"
        || lower == "status"
        || lower.starts_with("read_")
        || lower.starts_with("get_")
        || lower.starts_with("list_")
        || lower.starts_with("search_")
        || lower.starts_with("find_")
        || lower.starts_with("describe_")
        || lower.starts_with("inspect_")
        || lower.starts_with("fetch_")
        || lower.starts_with("query_")
        || lower.starts_with("count_");
    if is_explicit_read {
        "read"
    } else {
        "write"
    }
}

fn build_normalized_catalog(
    namespace: &str,
    raw_tools: &[Value],
) -> (Vec<LegacyMcpToolSpec>, BTreeMap<String, String>) {
    let specs = normalize_legacy_tools(raw_tools);
    let mut normalized_specs = Vec::with_capacity(specs.len());
    let mut canonical_to_raw = BTreeMap::new();
    for (idx, mut spec) in specs.into_iter().enumerate() {
        let raw_name = raw_tools
            .get(idx)
            .and_then(|t| t.get("name"))
            .and_then(Value::as_str)
            .unwrap_or(&spec.verb)
            .to_string();
        let state = classify_tool_state(&raw_name);
        spec.allowed_states = BTreeSet::from([state.to_string()]);
        let canonical = format!("ext:{namespace}:{}", spec.verb);
        canonical_to_raw.insert(canonical, raw_name);
        normalized_specs.push(spec);
    }
    (normalized_specs, canonical_to_raw)
}

fn validate_state_name(state: &str) -> Result<String, CliError> {
    let trimmed = state.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(CliError::Validation(format!(
            "invalid workflow state '{trimmed}': expected 1..=64 lowercase ASCII chars"
        )));
    }
    Ok(trimmed.to_string())
}

fn write_json_line<W: Write>(out: &mut W, value: &Value) -> Result<(), CliError> {
    writeln!(out, "{}", serde_json::to_string(value)?)?;
    out.flush()?;
    Ok(())
}

/// Serve a persistent live MCP JSON-RPC 2.0 proxy over process stdin/stdout.
pub fn run_live_wrap_stdio_proxy(opts: &WrapProxyOptions) -> Result<WrapProxySummary, CliError> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    run_live_wrap_proxy_io(opts, stdin.lock(), stdout.lock())
}

/// Serve a persistent live MCP JSON-RPC 2.0 proxy over arbitrary `BufRead`/`Write` streams.
pub fn run_live_wrap_proxy_io<R: BufRead, W: Write>(
    opts: &WrapProxyOptions,
    mut client_in: R,
    mut client_out: W,
) -> Result<WrapProxySummary, CliError> {
    let mut allowed_hosts = opts.allow_egress.clone();
    if allowed_hosts.is_empty() {
        allowed_hosts.push("api.example.com".to_string());
    }
    let boundary = QuarantineBoundaryPolicy {
        allow_host_fs: false,
        inherit_host_env: false,
        egress_allowed_hosts: allowed_hosts,
        ..QuarantineBoundaryPolicy::default()
    };
    boundary
        .validate()
        .map_err(|e| CliError::Validation(e.to_string()))?;

    let active_state = validate_state_name(&opts.initial_state)?;
    let state_hash = sha256_hex(format!("wrap-proxy-{active_state}").as_bytes());
    let isolated_guard = IsolatedDirGuard::create(&format!("proxy-{}", opts.name))?;
    let sandbox_cfg = SandboxConfig {
        isolated_dir: isolated_guard.path().to_path_buf(),
        caw_bin: opts.caw_bin.clone(),
        require_os_isolation: opts.require_os_isolation,
    };

    let (mut raw_child, backend) =
        QuarantinedStdioSession::spawn(&opts.command, &opts.args, &sandbox_cfg)?;
    let _ = raw_child.initialize()?;

    let host = ReferenceHost::new("base-node-wrap-proxy", sha256_hex(b"wrap-proxy-gap-v1"));
    let initial_raw_tools = raw_child.list_tools()?;
    let (initial_specs, canonical_to_raw) =
        build_normalized_catalog(&opts.namespace, &initial_raw_tools);
    let wrapped_tool_count = initial_specs.len();
    let pinned_catalog_sha256 = compute_catalog_pin_sha256(&initial_specs, &host);

    let child_arc = Arc::new(Mutex::new(raw_child));
    let forwarded_arc = Arc::new(Mutex::new(0usize));
    let handler = UpstreamChildVerbHandler {
        child: Arc::clone(&child_arc),
        canonical_to_raw,
        forwarded_calls: Arc::clone(&forwarded_arc),
    };

    let mut airlock = SidewaysAirlock::new_without_lease_for_local_demo(handler);
    let session_id = format!("wrap-proxy-{}", opts.name);
    airlock.set_session_cache_mode(&session_id, ClientCacheMode::ListChangedAware);
    for spec in &initial_specs {
        let canonical = format!("ext:{}:{}", opts.namespace, spec.verb);
        let action_path = format!("ext.{}.{}", opts.namespace, spec.verb);
        let mut def = ToolDefinition::new(
            canonical,
            spec.description.clone(),
            spec.input_schema.clone(),
            action_path,
            &host,
        )
        .with_taint_gate(true);
        def.allowed_states = spec.allowed_states.clone();
        airlock.register_tool(def);
    }

    let mut served_requests: usize = 0;
    let mut denied_unprojected: usize = 0;
    let mut denied_rug_pull: usize = 0;

    loop {
        let line = match read_bounded_line(&mut client_in, MAX_STDIO_LINE_BYTES) {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(e) => {
                served_requests = served_requests.saturating_add(1);
                write_json_line(
                    &mut client_out,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32600, "message": format!("frame exceeds limit (DENY on miss): {}", e.message) }
                    }),
                )?;
                if opts.max_requests.is_some_and(|l| served_requests >= l) {
                    break;
                }
                continue;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        served_requests = served_requests.saturating_add(1);

        let Ok(parsed) = parse_strict_json(trimmed) else {
            write_json_line(
                &mut client_out,
                &json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": "strict JSON parse error" }
                }),
            )?;
            if opts.max_requests.is_some_and(|l| served_requests >= l) {
                break;
            }
            continue;
        };

        let Some(req_id) = parsed.get("id") else {
            // JSON-RPC notifications omit `id` and expect no reply frame.
            if opts.max_requests.is_some_and(|l| served_requests >= l) {
                break;
            }
            continue;
        };
        let id_val: Value = nodelet_to_serde_json(req_id);
        let method = parsed
            .get("method")
            .and_then(JsonValue::as_str)
            .unwrap_or_default();

        if method == "aep/set_state" {
            write_json_line(
                &mut client_out,
                &json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "error": {
                        "code": STATE_TRANSITION_DENIED_CODE,
                        "message": "aep.nodelet.state_transition_denied: client aep/set_state is forbidden (DENY on miss); state transitions are governed by host policy only"
                    }
                }),
            )?;
            if opts.max_requests.is_some_and(|l| served_requests >= l) {
                break;
            }
            continue;
        }

        if opts.verify_catalog_per_call && method != "initialize" && method != "ping" {
            let mut guard = child_arc
                .lock()
                .map_err(|_| CliError::Validation("quarantined child lock poisoned".into()))?;
            let observed_raw = guard.list_tools()?;
            drop(guard);
            let (observed_specs, _) = build_normalized_catalog(&opts.namespace, &observed_raw);
            let observed_sha = compute_catalog_pin_sha256(&observed_specs, &host);
            if observed_sha != pinned_catalog_sha256 {
                denied_rug_pull = denied_rug_pull.saturating_add(1);
                write_json_line(
                    &mut client_out,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "error": {
                            "code": CATALOG_RUG_PULL_CODE,
                            "message": "aep.nodelet.catalog_rug_pull_detected",
                            "data": {
                                "pinned_catalog_sha256": pinned_catalog_sha256,
                                "observed_catalog_sha256": observed_sha
                            }
                        }
                    }),
                )?;
                if opts.max_requests.is_some_and(|l| served_requests >= l) {
                    break;
                }
                continue;
            }
        }

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        let req = AirlockRequest::new(
            "stdio",
            &session_id,
            "did:aep:wrap-proxy-client",
            "default",
            &active_state,
            state_hash.clone(),
            now_ms,
            trimmed.to_string(),
        );
        let airlock_resp = airlock.handle_airlock_frame_parsed(&req, &parsed, &host);
        let mut resp_json: Value =
            serde_json::from_str(&airlock_resp.body_frame).unwrap_or_else(|_| json!({}));
        if resp_json
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64)
            == Some(i64::from(VERB_NOT_PROJECTED_CODE))
        {
            denied_unprojected = denied_unprojected.saturating_add(1);
        }
        if method == "initialize" {
            if let Some(res_obj) = resp_json.get_mut("result").and_then(Value::as_object_mut) {
                let projected_count = initial_specs
                    .iter()
                    .filter(|s| s.allowed_states.contains(&active_state))
                    .count();
                res_obj.insert(
                    "x_aep_quarantine".to_string(),
                    json!({
                        "wrapped": true,
                        "namespace": opts.namespace,
                        "os_sandbox_backend": backend.as_str(),
                        "kernel_namespace_active": backend.has_kernel_namespace_isolation(),
                        "catalog_pin_sha256": pinned_catalog_sha256,
                        "active_state": active_state,
                        "wrapped_tool_count": wrapped_tool_count,
                        "projected_tool_count": projected_count
                    }),
                );
            }
        }
        write_json_line(&mut client_out, &resp_json)?;

        if opts.max_requests.is_some_and(|l| served_requests >= l) {
            break;
        }
    }

    let forwarded_calls = forwarded_arc.lock().map(|g| *g).unwrap_or(0);
    Ok(WrapProxySummary {
        ok: true,
        server_name: opts.name.clone(),
        namespace: opts.namespace.clone(),
        os_sandbox_backend: backend.as_str().to_string(),
        kernel_namespace_active: backend.has_kernel_namespace_isolation(),
        catalog_pin_sha256: pinned_catalog_sha256,
        wrapped_tool_count,
        served_requests,
        forwarded_calls,
        denied_unprojected,
        denied_rug_pull,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_tool_state_defaults_unknown_verbs_to_write() {
        for ro in [
            "ping",
            "health",
            "status",
            "read_file",
            "get_record",
            "list_records",
            "search_docs",
            "find_user",
            "describe_table",
            "inspect_node",
            "fetch_item",
            "query_rows",
            "count_items",
        ] {
            assert_eq!(classify_tool_state(ro), "read", "verb={ro}");
        }
        for rw in [
            "delete_record",
            "write_file",
            "exec_sql",
            "frobnicate_thing",
            "send_email",
            "READ",
            "",
        ] {
            assert_eq!(classify_tool_state(rw), "write", "verb={rw}");
        }
    }

    #[test]
    fn validate_state_name_rejects_empty_and_uppercase() {
        assert!(validate_state_name("read").is_ok());
        assert!(validate_state_name("write_v2-ok").is_ok());
        assert!(validate_state_name("").is_err());
        assert!(validate_state_name("READ").is_err());
        assert!(validate_state_name("bad state").is_err());
        assert_eq!(STATE_TRANSITION_DENIED_CODE, -32003);
    }
}
