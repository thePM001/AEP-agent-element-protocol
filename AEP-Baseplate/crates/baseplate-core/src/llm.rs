//! Real Model Gateway LLM inference client and natural-language Baseplate tool executor.
//!
//! Speaks standard OpenAI-compatible `POST <base_url>/chat/completions` over verified
//! `rustls` TLS 1.2/1.3 (`https://`) or loopback-only HTTP (`http://127.0.0.1` / `[::1]` /
//! `localhost`) so users talk to Agent Chat, Policy System Chat and Workspace Stream in
//! natural plain English across OpenAI, Google Gemini, xAI Grok, DeepSeek, OpenRouter,
//! Local Model and Custom Gateway providers without memorizing commands.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::ServerName;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::canvas::{
    self, append_intent_ledger, append_ledger, ChatMessage, ModelGatewayConfig, ProviderConfig,
    WorkspaceItem,
};
use crate::supervisor::{AppState, Supervisor};

const CONNECT_TIMEOUT_SECS: u64 = 8;
const COMPLETION_IO_TIMEOUT_SECS: u64 = 45;
const PROBE_IO_TIMEOUT_SECS: u64 = 6;
const MAX_RESPONSE_BYTES: u64 = 1024 * 1024;
const MAX_HISTORY_TURNS: usize = 12;
const MAX_TOOLS_PER_TURN: usize = 6;

/// Outcome of one natural-language Agent Chat or Policy System turn.
#[derive(Debug, Clone)]
pub struct AgentTurnOutcome {
    pub reply: String,
    pub meta: String,
    pub model_required: bool,
    pub blocked_secret: bool,
    pub ui_actions: Vec<Value>,
}

/// Outcome of one natural-language Workspace Stream turn.
#[derive(Debug, Clone)]
pub struct WorkspaceTurnOutcome {
    pub verdict: String,
    pub reply: String,
    pub artifact_path: String,
    pub artifact_badge: String,
    pub model_required: bool,
    pub ui_actions: Vec<Value>,
}

/// Outcome of a live TLS/HTTP Model Gateway provider connectivity probe.
#[derive(Debug, Clone)]
pub struct ProbeOutcome {
    pub ok: bool,
    pub detail: String,
    pub discovered_models: Vec<String>,
}

#[derive(Debug, Clone)]
struct ParsedGatewayUrl {
    is_https: bool,
    host: String,
    port: u16,
    base_path: String,
    host_header: String,
}

#[derive(Debug, Clone)]
struct HttpResponse {
    status: u16,
    status_line: String,
    body: Vec<u8>,
}

#[derive(Debug, Clone)]
struct ModelReply {
    content: String,
    tool_calls: Vec<ParsedToolCall>,
    provider_label: String,
    model_name: String,
}

#[derive(Debug, Clone)]
struct ParsedToolCall {
    id: String,
    name: String,
    arguments: Value,
}

#[derive(Debug, Clone)]
enum CallError {
    BadRequestToolsUnsupported(String),
    Retryable(String),
    Fatal(String),
}

impl CallError {
    fn message(&self) -> &str {
        match self {
            CallError::BadRequestToolsUnsupported(s)
            | CallError::Retryable(s)
            | CallError::Fatal(s) => s,
        }
    }
}

fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == "localhost"
        || h == "127.0.0.1"
        || h == "::1"
        || h.starts_with("127.")
        || h.ends_with(".localhost")
}

fn parse_gateway_url(raw: &str) -> Result<ParsedGatewayUrl, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Gateway base URL is empty (DENY on miss).".to_string());
    }
    if has_control_chars(trimmed) || trimmed.bytes().any(|b| b == b' ') {
        return Err(
            "Gateway base URL contains invalid spaces or control characters (DENY on miss)."
                .to_string(),
        );
    }
    let lower = trimmed.to_ascii_lowercase();
    let (is_https, rest) = if lower.starts_with("https://") {
        (true, &trimmed[8..])
    } else if lower.starts_with("http://") {
        (false, &trimmed[7..])
    } else {
        return Err("Gateway base URL must start with https:// or http://.".to_string());
    };
    if rest.contains('?') || rest.contains('#') {
        return Err("Gateway base URL must not include query strings or fragments.".to_string());
    }
    let (authority, raw_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(
            "Gateway base URL authority is empty or contains forbidden credentials.".to_string(),
        );
    }
    let default_port = if is_https { 443u16 } else { 80u16 };
    let (host, port, host_header) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open
            .find(']')
            .ok_or_else(|| "Unclosed IPv6 bracket in gateway base URL.".to_string())?;
        let ip = &after_open[..close];
        let tail = &after_open[close + 1..];
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p_str) = tail.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| format!("Invalid gateway port {p_str:?}."))?
        } else {
            return Err("Invalid trailing characters after IPv6 address.".to_string());
        };
        let hdr = if port == default_port {
            format!("[{ip}]")
        } else {
            format!("[{ip}]:{port}")
        };
        (ip.to_string(), port, hdr)
    } else {
        let (h, port) = match authority.rfind(':') {
            Some(colon) if authority[..colon].find(':').is_none() => {
                let p = authority[colon + 1..]
                    .parse::<u16>()
                    .ok()
                    .filter(|&p| p > 0)
                    .ok_or_else(|| {
                        format!("Invalid gateway port {:?}.", &authority[colon + 1..])
                    })?;
                (&authority[..colon], p)
            }
            _ => (authority, default_port),
        };
        if h.is_empty() {
            return Err("Gateway host is empty.".to_string());
        }
        let hdr = if port == default_port {
            h.to_string()
        } else {
            format!("{h}:{port}")
        };
        (h.to_string(), port, hdr)
    };
    let clean_path = raw_path.trim_end_matches('/').to_string();
    if clean_path.contains("..") {
        return Err("Gateway base URL must not contain traversal segments.".to_string());
    }
    Ok(ParsedGatewayUrl {
        is_https,
        host,
        port,
        base_path: clean_path,
        host_header,
    })
}

fn chat_completions_path(parsed: &ParsedGatewayUrl, kind: &str) -> String {
    let bp = parsed.base_path.trim_end_matches('/');
    if bp.ends_with("/chat/completions") {
        return bp.to_string();
    }
    if kind.eq_ignore_ascii_case("gemini")
        && parsed
            .host
            .eq_ignore_ascii_case("generativelanguage.googleapis.com")
        && !bp.contains("/openai")
    {
        if bp.is_empty() {
            return "/v1beta/openai/chat/completions".to_string();
        }
        return format!("{bp}/openai/chat/completions");
    }
    if bp.is_empty() {
        "/v1/chat/completions".to_string()
    } else {
        format!("{bp}/chat/completions")
    }
}

fn models_probe_path(parsed: &ParsedGatewayUrl, kind: &str) -> String {
    let bp = parsed.base_path.trim_end_matches('/');
    if bp.ends_with("/chat/completions") {
        let prefix = bp.trim_end_matches("/chat/completions");
        return format!("{prefix}/models");
    }
    if kind.eq_ignore_ascii_case("gemini")
        && parsed
            .host
            .eq_ignore_ascii_case("generativelanguage.googleapis.com")
        && !bp.contains("/openai")
    {
        if bp.is_empty() {
            return "/v1beta/openai/models".to_string();
        }
        return format!("{bp}/openai/models");
    }
    if bp.is_empty() {
        "/v1/models".to_string()
    } else {
        format!("{bp}/models")
    }
}

fn validate_and_resolve(
    parsed: &ParsedGatewayUrl,
    kind: &str,
    url_overridden: bool,
) -> Result<Vec<SocketAddr>, String> {
    let local_allowed =
        is_loopback_host(&parsed.host) && matches!(kind, "local" | "ollama") && !url_overridden;
    if !parsed.is_https && !local_allowed {
        return Err(
            "Plaintext HTTP is only permitted for local loopback providers (DENY on miss)."
                .to_string(),
        );
    }
    if !local_allowed && baseplate_bundle::validate_egress_host(&parsed.host).is_err() {
        return Err(format!(
            "Gateway host {} blocked by SSRF egress policy (DENY on miss).",
            parsed.host
        ));
    }
    let resolved: Vec<SocketAddr> = (parsed.host.as_str(), parsed.port)
        .to_socket_addrs()
        .map(|it| it.collect())
        .unwrap_or_default();
    if resolved.is_empty() {
        return Err(format!(
            "DNS lookup failed for {}:{}.",
            parsed.host, parsed.port
        ));
    }
    if !local_allowed
        && resolved
            .iter()
            .any(|s| baseplate_bundle::is_ssrf_blocked_ip(s.ip()))
    {
        return Err(format!(
            "Resolved address for {}:{} blocked by SSRF policy (DENY on miss).",
            parsed.host, parsed.port
        ));
    }
    Ok(resolved)
}

fn build_tls_config() -> Result<Arc<ClientConfig>, String> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol configuration failed: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_end])
            .map_err(|_| "Invalid UTF-8 in chunked transfer size".to_string())?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| format!("Invalid chunk length {hex_part:?}"))?;
        pos += rel_end + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > raw.len() {
            out.extend_from_slice(&raw[pos..]);
            break;
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if pos + 2 <= raw.len() && &raw[pos..pos + 2] == b"\r\n" {
            pos += 2;
        }
    }
    Ok(out)
}

fn parse_http_response(raw: &[u8]) -> Result<HttpResponse, String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "Model provider returned an incomplete HTTP response.".to_string())?;
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| "Model provider returned non-UTF-8 HTTP headers.".to_string())?;
    let status_line = head.lines().next().unwrap_or("").trim().to_string();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let is_chunked = head.lines().skip(1).any(|line| {
        if let Some((k, v)) = line.split_once(':') {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        } else {
            false
        }
    });
    let raw_body = &raw[split + 4..];
    let body = if is_chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };
    Ok(HttpResponse {
        status,
        status_line,
        body,
    })
}

fn read_bounded<R: Read>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    let mut limited = reader.take(MAX_RESPONSE_BYTES);
    match limited.read_to_end(&mut raw) {
        Ok(_) => Ok(raw),
        Err(e)
            if e.kind() == ErrorKind::UnexpectedEof && raw.windows(4).any(|w| w == b"\r\n\r\n") =>
        {
            Ok(raw)
        }
        Err(e) => Err(e.to_string()),
    }
}

fn send_http_request(
    parsed: &ParsedGatewayUrl,
    resolved: &[SocketAddr],
    method: &str,
    path: &str,
    api_key: &Zeroizing<String>,
    body: Option<&[u8]>,
    io_timeout_secs: u64,
) -> Result<HttpResponse, String> {
    let connect_timeout = Duration::from_secs(CONNECT_TIMEOUT_SECS);
    let io_timeout = Duration::from_secs(io_timeout_secs);

    let mut tcp = None;
    let mut last_err = String::new();
    for sock in resolved.iter().take(4) {
        match TcpStream::connect_timeout(sock, connect_timeout) {
            Ok(s) => {
                tcp = Some(s);
                break;
            }
            Err(e) => {
                last_err = e.to_string();
            }
        }
    }
    let tcp = tcp.ok_or_else(|| {
        format!(
            "Could not connect to {}:{} ({last_err}).",
            parsed.host, parsed.port
        )
    })?;
    let _ = tcp.set_read_timeout(Some(io_timeout));
    let _ = tcp.set_write_timeout(Some(io_timeout));

    let payload = body.unwrap_or(&[]);
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nUser-Agent: AEP-Baseplate/0.1\r\nConnection: close\r\n",
        parsed.host_header
    );
    if !api_key.is_empty() {
        head.push_str("Authorization: Bearer ");
        head.push_str(api_key.as_str());
        head.push_str("\r\n");
    }
    if body.is_some() {
        head.push_str("Content-Type: application/json\r\n");
        head.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    head.push_str("\r\n");
    let head = Zeroizing::new(head);

    let raw = if parsed.is_https {
        let tls_cfg = build_tls_config()?;
        let server_name = ServerName::try_from(parsed.host.clone()).map_err(|e| {
            format!(
                "Invalid TLS server name {:?} (DENY on miss): {e}",
                parsed.host
            )
        })?;
        let conn = ClientConnection::new(tls_cfg, server_name)
            .map_err(|e| format!("TLS handshake initialization failed: {e}"))?;
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(head.as_bytes())
            .and_then(|()| {
                if !payload.is_empty() {
                    tls.write_all(payload)?;
                }
                tls.flush()
            })
            .map_err(|e| format!("TLS write to {} failed: {e}", parsed.host))?;
        read_bounded(&mut tls).map_err(|e| format!("TLS read from {} failed: {e}", parsed.host))?
    } else {
        let mut plain = tcp;
        plain
            .write_all(head.as_bytes())
            .and_then(|()| {
                if !payload.is_empty() {
                    plain.write_all(payload)?;
                }
                plain.flush()
            })
            .map_err(|e| format!("HTTP write to {} failed: {e}", parsed.host))?;
        read_bounded(&mut plain)
            .map_err(|e| format!("HTTP read from {} failed: {e}", parsed.host))?
    };

    parse_http_response(&raw)
}

/// Live TLS 1.2+ or loopback connectivity probe for Model Gateway Test Connection.
pub fn probe_provider_live(
    kind: &str,
    base_url: &str,
    api_key_raw: &str,
    default_model: &str,
    url_overridden: bool,
) -> ProbeOutcome {
    if has_control_chars(base_url) || has_control_chars(api_key_raw) {
        return ProbeOutcome {
            ok: false,
            detail: "Gateway URL and API key must not contain control characters (DENY on miss)."
                .to_string(),
            discovered_models: Vec::new(),
        };
    }
    let parsed = match parse_gateway_url(base_url) {
        Ok(p) => p,
        Err(e) => {
            return ProbeOutcome {
                ok: false,
                detail: e,
                discovered_models: Vec::new(),
            };
        }
    };
    let local_allowed =
        is_loopback_host(&parsed.host) && matches!(kind, "local" | "ollama") && !url_overridden;
    if !parsed.is_https && !local_allowed {
        return ProbeOutcome {
            ok: false,
            detail: "Plaintext HTTP is only permitted for local loopback providers (DENY on miss)."
                .to_string(),
            discovered_models: Vec::new(),
        };
    }
    if !local_allowed && baseplate_bundle::validate_egress_host(&parsed.host).is_err() {
        return ProbeOutcome {
            ok: false,
            detail: format!(
                "Gateway host {} blocked by SSRF egress policy (DENY on miss).",
                parsed.host
            ),
            discovered_models: Vec::new(),
        };
    }
    let needs_key =
        !is_loopback_host(&parsed.host) && !matches!(kind, "local" | "ollama" | "custom");
    if needs_key && api_key_raw.trim().is_empty() {
        return ProbeOutcome {
            ok: false,
            detail: format!("API key required for remote provider ({}).", parsed.host),
            discovered_models: Vec::new(),
        };
    }
    if std::env::var("BASEPLATE_OFFLINE").as_deref() == Ok("1") {
        return ProbeOutcome {
            ok: true,
            detail: format!(
                "Validated gateway config for {}:{} ({default_model}).",
                parsed.host, parsed.port
            ),
            discovered_models: vec![default_model.to_string()],
        };
    }
    let resolved = match validate_and_resolve(&parsed, kind, url_overridden) {
        Ok(r) => r,
        Err(e) => {
            return ProbeOutcome {
                ok: false,
                detail: e,
                discovered_models: Vec::new(),
            };
        }
    };
    let api_key = Zeroizing::new(api_key_raw.trim().to_string());
    let path = models_probe_path(&parsed, kind);
    let resp = match send_http_request(
        &parsed,
        &resolved,
        "GET",
        &path,
        &api_key,
        None,
        PROBE_IO_TIMEOUT_SECS,
    ) {
        Ok(r) => r,
        Err(e) => {
            return ProbeOutcome {
                ok: false,
                detail: e,
                discovered_models: Vec::new(),
            };
        }
    };
    let mut models = Vec::new();
    if resp.status == 200 {
        if let Ok(v) = serde_json::from_slice::<Value>(&resp.body) {
            if let Some(arr) = v["data"].as_array() {
                for item in arr.iter().take(16) {
                    if let Some(mid) = item["id"].as_str() {
                        models.push(mid.to_string());
                    }
                }
            }
        }
        let scheme = if parsed.is_https { "TLS HTTPS" } else { "HTTP" };
        let detail = if models.is_empty() {
            format!(
                "{scheme} gateway verified at {}:{} for {default_model}.",
                parsed.host, parsed.port
            )
        } else {
            format!(
                "{scheme} gateway verified at {}:{} ({} models available).",
                parsed.host,
                parsed.port,
                models.len()
            )
        };
        ProbeOutcome {
            ok: true,
            detail,
            discovered_models: models,
        }
    } else if resp.status == 401 || resp.status == 403 {
        ProbeOutcome {
            ok: false,
            detail: format!(
                "Authentication refused by {} (HTTP {}): check your API key.",
                parsed.host, resp.status
            ),
            discovered_models: Vec::new(),
        }
    } else if resp.status == 404 {
        let scheme = if parsed.is_https { "TLS HTTPS" } else { "HTTP" };
        ProbeOutcome {
            ok: true,
            detail: format!(
                "{scheme} gateway reachable at {}:{} (/models returned 404; configured for {default_model}).",
                parsed.host, parsed.port
            ),
            discovered_models: vec![default_model.to_string()],
        }
    } else {
        ProbeOutcome {
            ok: false,
            detail: format!(
                "Gateway {} responded with {} (HTTP {}).",
                parsed.host, resp.status_line, resp.status
            ),
            discovered_models: Vec::new(),
        }
    }
}

/// Detect common API keys, tokens or private keys before sending prompts to a model provider.
pub fn detect_secret_leak(text: &str) -> Option<&'static str> {
    let pem_open = ["-----BEG", "IN "].concat();
    let pem_close = ["PRIVATE ", "KEY-----"].concat();
    if text.contains(&pem_open) && text.contains(&pem_close) {
        return Some("PEM private key");
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("authorization: bearer ") {
        return Some("Bearer authorization token");
    }
    for raw_tok in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}'
            )
    }) {
        let tok = raw_tok.trim_matches(|c: char| matches!(c, ':' | '='));
        let b = tok.as_bytes();
        if b.len() >= 20
            && (b.starts_with(&[b'A', b'K', b'I', b'A'])
                || b.starts_with(&[b'A', b'S', b'I', b'A']))
            && b.iter()
                .take(20)
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        {
            return Some("AWS access key");
        }
        if b.len() >= 20
            && (b.starts_with(&[b's', b'k', b'-']) || b.starts_with(&[b'x', b'a', b'i', b'-']))
            && b.iter()
                .all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_')
        {
            return Some("Provider API secret key");
        }
        if b.len() >= 20
            && (b.starts_with(&[b'g', b'h', b'p', b'_'])
                || b.starts_with(&[b'g', b'h', b'o', b'_'])
                || b.starts_with(&[b'g', b'h', b'u', b'_'])
                || b.starts_with(&[b'g', b'h', b's', b'_'])
                || tok.starts_with(&["github_", "pat_"].concat()))
        {
            return Some("GitHub access token");
        }
        if b.len() >= 24 && b.starts_with(&[b'A', b'I', b'z', b'a']) {
            return Some("Google API key");
        }
        if b.len() >= 20
            && (b.starts_with(&[b'x', b'o', b'x', b'b', b'-'])
                || b.starts_with(&[b'x', b'o', b'x', b'p', b'-'])
                || b.starts_with(&[b'x', b'o', b'x', b'a', b'-']))
        {
            return Some("Slack API token");
        }
        if b.starts_with(&[b'e', b'y', b'J']) && b.len() >= 40 {
            let dots = b.iter().filter(|&&c| c == b'.').count();
            if dots == 2 {
                return Some("JWT bearer credential");
            }
        }
    }
    None
}

fn prompt_digest_short(text: &str) -> String {
    let mut h = Sha256::new();
    h.update(text.as_bytes());
    let hex_str = hex::encode(h.finalize());
    hex_str.chars().take(16).collect()
}

fn baseplate_tools_schema(is_policy_system: bool) -> Value {
    let mut tools = vec![
        json!({
            "type": "function",
            "function": {
                "name": "navigate_view",
                "description": "Navigate the NLA Baseplate UI to a specific screen or module.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "view": {
                            "type": "string",
                            "enum": [
                                "canvas", "workspaces", "gateway", "policies", "home",
                                "nodelets", "routines", "agent_platform", "evidence_ledger",
                                "intent_ledger", "runspaces", "pam_module", "security",
                                "health", "settings", "base_node"
                            ],
                            "description": "Target Baseplate page identifier."
                        }
                    },
                    "required": ["view"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "create_workspace",
                "description": "Create a new governed workspace in NLA Baseplate.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string", "description": "Workspace name." },
                        "lane": { "type": "string", "enum": ["dev", "stage", "live", "ede"], "description": "Workspace lane." }
                    },
                    "required": ["name"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "verify_workspace",
                "description": "Run verification checks on one workspace by ID or name.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "workspace": { "type": "string", "description": "Workspace ID or display name." }
                    },
                    "required": ["workspace"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "verify_all_workspaces",
                "description": "Run verification checks across all user workspaces.",
                "parameters": { "type": "object", "properties": {} }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "add_validation_wall",
                "description": "Create and enable a new AI WASM Validation Wall enforcing a security or governance rule.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string", "description": "Short 2 to 5 word title for the Validation Wall." },
                        "rule": { "type": "string", "description": "Clear plain-English rule enforced by this Validation Wall." }
                    },
                    "required": ["name", "rule"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "toggle_validation_wall",
                "description": "Enable or disable an existing Validation Wall by its numeric ID.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "wall_id": { "type": "integer", "description": "Numeric wall ID." },
                        "enabled": { "type": "boolean", "description": "True to enable, false to pause." }
                    },
                    "required": ["wall_id", "enabled"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "list_validation_walls",
                "description": "Return the current list of installed Validation Walls and their enabled state.",
                "parameters": { "type": "object", "properties": {} }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "inspect_host_resources",
                "description": "Read live local host CPU, memory, disk and load metrics.",
                "parameters": { "type": "object", "properties": {} }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "inspect_scenegraph",
                "description": "Inspect the live AEP Scenegraph UI widget catalog and dynamic overrides.",
                "parameters": { "type": "object", "properties": {} }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "mutate_scenegraph",
                "description": "Modify or reset live AEP Scenegraph UI widgets (set_visible, highlight, set_label, add_widget or reset).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "op": {
                            "type": "string",
                            "enum": ["set_visible", "highlight", "set_label", "add_widget", "reset"]
                        },
                        "id": { "type": "string", "description": "Target BP-* widget ID when applicable." },
                        "visible": { "type": "boolean" },
                        "label": { "type": "string" },
                        "title": { "type": "string" },
                        "body": { "type": "string" }
                    },
                    "required": ["op"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "open_help",
                "description": "Open the contextual Help dialog for the user's current Baseplate view.",
                "parameters": { "type": "object", "properties": {} }
            }
        }),
    ];
    if is_policy_system {
        // Put wall authoring tools first when inside Policy System chat.
        tools.swap(0, 4);
    }
    Value::Array(tools)
}

fn build_system_prompt(
    sup: &Supervisor,
    scope_label: &str,
    is_policy_system: bool,
    workspace_focus: Option<&WorkspaceItem>,
) -> String {
    let home = sup.home();
    let apps = sup.status().unwrap_or_default();
    let running = apps
        .iter()
        .filter(|a| matches!(a.state, AppState::Running))
        .count();
    let denied_total: u64 = apps.iter().map(|a| a.stats.denied).sum();
    let pending_req = sup.requests().len();
    let workspaces = canvas::load_workspaces(home).unwrap_or_default();
    let walls = canvas::load_walls(home).unwrap_or_default();
    let active_walls = walls.iter().filter(|w| w.enabled).count();
    let res = canvas::host_resources_snapshot(home.root());
    let live = canvas::probe_live_node_for_home(home);

    let ws_summary: Vec<String> = workspaces
        .iter()
        .take(12)
        .map(|w| format!("{} (id={}, lane={})", w.name, w.id, w.lane))
        .collect();
    let wall_summary: Vec<String> = walls
        .iter()
        .take(12)
        .map(|w| {
            format!(
                "#{} {} [{}]",
                w.id,
                w.name,
                if w.enabled { "ON" } else { "OFF" }
            )
        })
        .collect();

    let cpu_pct = res["cpu_pct"].as_f64().unwrap_or(0.0);
    let mem_used = res["mem_used_mb"].as_u64().unwrap_or(0);
    let mem_total = res["mem_total_mb"].as_u64().unwrap_or(0);
    let load_1m = res["load_1m"].as_f64().unwrap_or(0.0);

    let mut prompt = format!(
        "You are the built-in NLA Baseplate AI Assistant operating inside {scope_label}.\n\
         Respond in clear, concise, helpful natural language. Never tell the user to memorize CLI or slash commands - you have direct tools to inspect and configure Baseplate on their behalf.\n\
         When the user asks you to create a workspace, open a page, add or toggle a Validation Wall, verify workspaces, inspect resources or customize the UI, call the matching tool immediately and confirm the exact result.\n\
         If your runtime does not support native function tool calls, you may append a JSON block inside <baseplate_actions>[{{\"tool\":\"...\",\"args\":{{...}}}}]</baseplate_actions> at the end of your reply.\n\n\
         Live NLA Baseplate State:\n\
         - AEP Base Node bridge: {} ({})\n\
         - Apps running: {} / {} (pending access requests: {}, denied calls: {})\n\
         - Host metrics: CPU {:.1}%, RAM {}/{} MB, load {:.2}\n\
         - Workspaces ({}): {}\n\
         - Validation Walls ({} / {} active): {}\n",
        if live.ebn_connected {
            "CONNECTED"
        } else {
            "LOCAL STANDALONE"
        },
        live.bridge_endpoint,
        running,
        apps.len(),
        pending_req,
        denied_total,
        cpu_pct,
        mem_used,
        mem_total,
        load_1m,
        workspaces.len(),
        if ws_summary.is_empty() {
            "none".to_string()
        } else {
            ws_summary.join("; ")
        },
        active_walls,
        walls.len(),
        if wall_summary.is_empty() {
            "none".to_string()
        } else {
            wall_summary.join("; ")
        },
    );

    if is_policy_system {
        prompt.push_str(
            "\nContext: The user is in Policy System chat. When they describe a security policy or rule they want enforced, call add_validation_wall with a clean short name and clear rule text. When they ask about existing rules, inspect or call list_validation_walls.\n",
        );
    }

    if let Some(ws) = workspace_focus {
        let comps: Vec<String> = ws
            .components
            .iter()
            .take(10)
            .map(|c| format!("{} ({}, status={})", c.name, c.kind, c.status))
            .collect();
        prompt.push_str(&format!(
            "\nActive Workspace Focus:\n\
             - Name: {} (id={}, lane={}, checks_passed={})\n\
             - Components: {}\n",
            ws.name,
            ws.id,
            ws.lane,
            ws.tests_passed,
            if comps.is_empty() {
                "none".to_string()
            } else {
                comps.join("; ")
            }
        ));
    }

    prompt
}

fn call_provider_once(
    provider: &ProviderConfig,
    messages: &[Value],
    tools: Option<&Value>,
) -> Result<ModelReply, CallError> {
    if has_control_chars(&provider.base_url)
        || has_control_chars(&provider.api_key)
        || has_control_chars(&provider.default_model)
    {
        return Err(CallError::Fatal(
            "Provider configuration contains invalid control characters (DENY on miss)."
                .to_string(),
        ));
    }
    let parsed = parse_gateway_url(&provider.base_url).map_err(CallError::Fatal)?;
    let resolved =
        validate_and_resolve(&parsed, &provider.kind, false).map_err(CallError::Fatal)?;
    let needs_key = !is_loopback_host(&parsed.host)
        && !matches!(provider.kind.as_str(), "local" | "ollama" | "custom");
    let api_key = Zeroizing::new(provider.api_key.trim().to_string());
    if needs_key && api_key.is_empty() {
        return Err(CallError::Fatal(format!(
            "API key is missing for {} ({}). Open Model Gateway to add your API key.",
            provider.label, parsed.host
        )));
    }
    let model = if provider.default_model.trim().is_empty() {
        return Err(CallError::Fatal(format!(
            "No model ID is configured for {}. Open Model Gateway to select a model.",
            provider.label
        )));
    } else {
        provider.default_model.trim().to_string()
    };

    let mut payload = json!({
        "model": model,
        "messages": messages,
        "stream": false,
    });
    if provider.max_tokens > 0 {
        payload["max_tokens"] = json!(provider.max_tokens.clamp(128, 16_384));
    }
    if let Some(t) = tools {
        payload["tools"] = t.clone();
        payload["tool_choice"] = json!("auto");
    }

    let body_bytes = serde_json::to_vec(&payload)
        .map_err(|e| CallError::Fatal(format!("Failed to serialize chat request: {e}")))?;
    let path = chat_completions_path(&parsed, &provider.kind);

    let resp = send_http_request(
        &parsed,
        &resolved,
        "POST",
        &path,
        &api_key,
        Some(&body_bytes),
        COMPLETION_IO_TIMEOUT_SECS,
    )
    .map_err(CallError::Retryable)?;

    if resp.status == 401 || resp.status == 403 {
        return Err(CallError::Fatal(format!(
            "{} refused authentication (HTTP {}). Check your API key in Model Gateway.",
            provider.label, resp.status
        )));
    }
    if resp.status == 429 || resp.status >= 500 {
        let err_snippet = extract_provider_error(&resp.body);
        return Err(CallError::Retryable(format!(
            "{} returned HTTP {}{}.",
            provider.label,
            resp.status,
            if err_snippet.is_empty() {
                String::new()
            } else {
                format!(": {err_snippet}")
            }
        )));
    }
    if resp.status == 400 && tools.is_some() {
        let err_snippet = extract_provider_error(&resp.body);
        let low = err_snippet.to_ascii_lowercase();
        if low.contains("tool") || low.contains("function") || low.contains("unsupported") {
            return Err(CallError::BadRequestToolsUnsupported(err_snippet));
        }
        return Err(CallError::Fatal(format!(
            "{} rejected the request (HTTP 400): {}",
            provider.label,
            if err_snippet.is_empty() {
                "invalid model or parameters".to_string()
            } else {
                err_snippet
            }
        )));
    }
    if resp.status < 200 || resp.status >= 300 {
        let err_snippet = extract_provider_error(&resp.body);
        return Err(CallError::Fatal(format!(
            "{} returned HTTP {}{}.",
            provider.label,
            resp.status,
            if err_snippet.is_empty() {
                String::new()
            } else {
                format!(": {err_snippet}")
            }
        )));
    }

    let parsed_json: Value = serde_json::from_slice(&resp.body).map_err(|e| {
        CallError::Fatal(format!(
            "{} returned invalid JSON response: {e}",
            provider.label
        ))
    })?;

    let choice = parsed_json["choices"]
        .as_array()
        .and_then(|arr| arr.first())
        .ok_or_else(|| {
            CallError::Fatal(format!(
                "{} returned a response with no choices.",
                provider.label
            ))
        })?;
    let msg = &choice["message"];
    let content = extract_message_text(&msg["content"]);
    let mut tool_calls = Vec::new();
    if let Some(arr) = msg["tool_calls"].as_array() {
        for (idx, tc) in arr.iter().take(MAX_TOOLS_PER_TURN).enumerate() {
            let fn_obj = &tc["function"];
            let Some(name) = fn_obj["name"].as_str().filter(|s| !s.trim().is_empty()) else {
                continue;
            };
            let id = tc["id"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("call_{idx}"));
            let args = match &fn_obj["arguments"] {
                Value::String(raw) => {
                    serde_json::from_str::<Value>(raw).unwrap_or_else(|_| json!({}))
                }
                Value::Object(_) => fn_obj["arguments"].clone(),
                _ => json!({}),
            };
            tool_calls.push(ParsedToolCall {
                id,
                name: name.trim().to_string(),
                arguments: args,
            });
        }
    }

    Ok(ModelReply {
        content,
        tool_calls,
        provider_label: provider.label.clone(),
        model_name: model,
    })
}

fn extract_provider_error(body: &[u8]) -> String {
    if let Ok(v) = serde_json::from_slice::<Value>(body) {
        if let Some(m) = v["error"]["message"].as_str() {
            return m.chars().take(220).collect();
        }
        if let Some(m) = v["message"].as_str() {
            return m.chars().take(220).collect();
        }
        if let Some(m) = v["error"].as_str() {
            return m.chars().take(220).collect();
        }
    }
    String::from_utf8_lossy(body)
        .trim()
        .chars()
        .take(180)
        .collect()
}

fn extract_message_text(val: &Value) -> String {
    if let Some(s) = val.as_str() {
        return s.trim().to_string();
    }
    if let Some(arr) = val.as_array() {
        let mut out = Vec::new();
        for part in arr {
            if let Some(t) = part["text"].as_str() {
                if !t.trim().is_empty() {
                    out.push(t.trim().to_string());
                }
            }
        }
        return out.join("\n");
    }
    String::new()
}

fn invoke_with_tools_and_backup(
    gw: &ModelGatewayConfig,
    primary: &ProviderConfig,
    messages: &[Value],
    tools: Option<&Value>,
) -> Result<ModelReply, String> {
    let call_for = |prov: &ProviderConfig| -> Result<ModelReply, CallError> {
        match call_provider_once(prov, messages, tools) {
            Err(CallError::BadRequestToolsUnsupported(_)) if tools.is_some() => {
                call_provider_once(prov, messages, None)
            }
            other => other,
        }
    };

    match call_for(primary) {
        Ok(reply) => Ok(reply),
        Err(err) => {
            if matches!(err, CallError::Retryable(_)) && !gw.backup_provider_id.is_empty() {
                if let Some(backup) = gw
                    .providers
                    .iter()
                    .find(|p| p.id == gw.backup_provider_id && p.enabled && p.id != primary.id)
                {
                    if let Ok(reply) = call_for(backup) {
                        return Ok(reply);
                    }
                }
            }
            Err(err.message().to_string())
        }
    }
}

fn extract_inline_actions(text: &str) -> (String, Vec<ParsedToolCall>) {
    const OPEN: &str = "<baseplate_actions>";
    const CLOSE: &str = "</baseplate_actions>";
    let Some(start) = text.find(OPEN) else {
        return (text.trim().to_string(), Vec::new());
    };
    let after_open = start + OPEN.len();
    let Some(rel_end) = text[after_open..].find(CLOSE) else {
        return (text.trim().to_string(), Vec::new());
    };
    let json_slice = text[after_open..after_open + rel_end].trim();
    let end_all = after_open + rel_end + CLOSE.len();
    let cleaned = format!(
        "{}{}",
        text[..start].trim_end(),
        text[end_all..].trim_start()
    )
    .trim()
    .to_string();

    let mut parsed_calls = Vec::new();
    if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(json_slice) {
        for (idx, item) in items.into_iter().take(MAX_TOOLS_PER_TURN).enumerate() {
            let name = item["tool"]
                .as_str()
                .or_else(|| item["name"].as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if name.is_empty() {
                continue;
            }
            let args = item
                .get("args")
                .or_else(|| item.get("arguments"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            parsed_calls.push(ParsedToolCall {
                id: format!("inline_{idx}"),
                name,
                arguments: args,
            });
        }
    }
    (cleaned, parsed_calls)
}

fn execute_tool_call(
    sup: &Supervisor,
    actor: &str,
    call: &ParsedToolCall,
    ui_actions: &mut Vec<Value>,
) -> String {
    let home = sup.home();
    match call.name.as_str() {
        "navigate_view" => {
            let view = call.arguments["view"]
                .as_str()
                .unwrap_or("canvas")
                .trim()
                .to_ascii_lowercase();
            let allowed = [
                "canvas",
                "workspaces",
                "gateway",
                "policies",
                "home",
                "nodelets",
                "routines",
                "agent_platform",
                "evidence_ledger",
                "intent_ledger",
                "runspaces",
                "pam_module",
                "security",
                "health",
                "settings",
                "base_node",
            ];
            if !allowed.contains(&view.as_str()) {
                return json!({"ok": false, "error": format!("Unknown Baseplate view {view:?}")})
                    .to_string();
            }
            ui_actions.push(json!({"action": "navigate", "view": view}));
            json!({"ok": true, "navigated_to": view}).to_string()
        }
        "open_help" => {
            ui_actions.push(json!({"action": "open_help"}));
            json!({"ok": true, "opened": "help"}).to_string()
        }
        "create_workspace" => {
            let name = call.arguments["name"].as_str().unwrap_or("").trim();
            let lane = call.arguments["lane"].as_str().unwrap_or("dev").trim();
            if name.is_empty() {
                return json!({"ok": false, "error": "Workspace name is required"}).to_string();
            }
            match canvas::create_workspace(home, name, lane) {
                Ok(ws) => {
                    append_intent_ledger(
                        home,
                        "FULFILLED",
                        14,
                        actor,
                        "CREATE WORKSPACE",
                        &format!(
                            "Created workspace {} ({}) in lane {}",
                            ws.name, ws.id, ws.lane
                        ),
                    );
                    sup.emit_change("workspaces");
                    ui_actions.push(json!({"action": "refresh"}));
                    ui_actions.push(json!({"action": "navigate", "view": "workspaces"}));
                    json!({
                        "ok": true,
                        "workspace_id": ws.id,
                        "name": ws.name,
                        "lane": ws.lane
                    })
                    .to_string()
                }
                Err(e) => json!({"ok": false, "error": e.to_string()}).to_string(),
            }
        }
        "verify_workspace" => {
            let target = call.arguments["workspace"].as_str().unwrap_or("").trim();
            let wss = canvas::load_workspaces(home).unwrap_or_default();
            let found = wss
                .iter()
                .find(|w| w.id.eq_ignore_ascii_case(target) || w.name.eq_ignore_ascii_case(target));
            let Some(ws) = found else {
                return json!({"ok": false, "error": format!("Workspace {target:?} not found")})
                    .to_string();
            };
            match canvas::verify_workspace(sup, &ws.id) {
                Ok(updated) => {
                    sup.emit_change("workspaces");
                    ui_actions.push(json!({"action": "refresh"}));
                    json!({
                        "ok": true,
                        "workspace_id": updated.id,
                        "name": updated.name,
                        "checks_passed": updated.tests_passed
                    })
                    .to_string()
                }
                Err(e) => json!({"ok": false, "error": e.to_string()}).to_string(),
            }
        }
        "verify_all_workspaces" => {
            let wss = canvas::load_workspaces(home).unwrap_or_default();
            let mut verified = Vec::new();
            for w in &wss {
                if let Ok(updated) = canvas::verify_workspace(sup, &w.id) {
                    verified.push(json!({
                        "id": updated.id,
                        "name": updated.name,
                        "checks_passed": updated.tests_passed
                    }));
                }
            }
            sup.emit_change("workspaces");
            ui_actions.push(json!({"action": "refresh"}));
            json!({"ok": true, "verified_count": verified.len(), "workspaces": verified})
                .to_string()
        }
        "add_validation_wall" => {
            let name = call.arguments["name"].as_str().unwrap_or("").trim();
            let rule = call.arguments["rule"].as_str().unwrap_or("").trim();
            if name.is_empty() || rule.is_empty() {
                return json!({"ok": false, "error": "Both name and rule are required"})
                    .to_string();
            }
            match canvas::add_wall_with_kind(home, name, rule, "wasm_extension") {
                Ok(wall) => {
                    append_ledger(
                        home,
                        "ADMIT",
                        wall.id,
                        &format!("{actor} / {}", wall.name),
                        "ADD VALIDATION WALL",
                        &wall.rule,
                    );
                    sup.emit_change("walls");
                    ui_actions.push(json!({"action": "refresh"}));
                    json!({
                        "ok": true,
                        "wall_id": wall.id,
                        "label": wall.label,
                        "name": wall.name,
                        "rule": wall.rule,
                        "wasm_artifact": wall.wasm_artifact
                    })
                    .to_string()
                }
                Err(e) => json!({"ok": false, "error": e.to_string()}).to_string(),
            }
        }
        "toggle_validation_wall" => {
            let Some(wall_id) = call.arguments["wall_id"].as_u64() else {
                return json!({"ok": false, "error": "Numeric wall_id is required"}).to_string();
            };
            let enabled = call.arguments["enabled"].as_bool().unwrap_or(true);
            match canvas::update_wall(home, wall_id as u32, &json!({"enabled": enabled})) {
                Ok(wall) => {
                    sup.emit_change("walls");
                    ui_actions.push(json!({"action": "refresh"}));
                    json!({
                        "ok": true,
                        "wall_id": wall.id,
                        "label": wall.label,
                        "name": wall.name,
                        "enabled": wall.enabled
                    })
                    .to_string()
                }
                Err(e) => json!({"ok": false, "error": e.to_string()}).to_string(),
            }
        }
        "list_validation_walls" => {
            let walls = canvas::load_walls(home).unwrap_or_default();
            let list: Vec<Value> = walls
                .iter()
                .map(|w| {
                    json!({
                        "id": w.id,
                        "label": w.label,
                        "name": w.name,
                        "rule": w.rule,
                        "enabled": w.enabled
                    })
                })
                .collect();
            json!({
                "ok": true,
                "active_count": walls.iter().filter(|w| w.enabled).count(),
                "total_count": walls.len(),
                "walls": list
            })
            .to_string()
        }
        "inspect_host_resources" => {
            let r = canvas::host_resources_snapshot(home.root());
            json!({"ok": true, "host_resources": r}).to_string()
        }
        "inspect_scenegraph" => {
            let sg = crate::aep::scenegraph_snapshot(home).unwrap_or_else(|_| json!({}));
            json!({
                "ok": true,
                "revision": sg["revision"],
                "catalog_count": sg["catalog_count"],
                "registered_count": sg["registered_count"],
                "override_count": sg["overrides"].as_object().map(|m| m.len()).unwrap_or(0),
                "custom_widget_count": sg["custom_widgets"].as_array().map(|a| a.len()).unwrap_or(0)
            })
            .to_string()
        }
        "mutate_scenegraph" => {
            let op = call.arguments["op"].as_str().unwrap_or("").trim();
            if op == "reset" {
                let _ = crate::aep::reset_scenegraph(home);
                append_intent_ledger(
                    home,
                    "FULFILLED",
                    11,
                    actor,
                    "SCENEGRAPH RESET",
                    "Reset all dynamic AEP Scenegraph UI mutations.",
                );
                sup.emit_change("scenegraph");
                ui_actions.push(json!({"action": "refresh"}));
                return json!({"ok": true, "op": "reset"}).to_string();
            }
            let mut body = call.arguments.clone();
            if let Some(obj) = body.as_object_mut() {
                obj.insert("actor".to_string(), json!(actor));
            }
            match crate::aep::mutate_scenegraph(home, &body) {
                Ok(_) => {
                    append_intent_ledger(
                        home,
                        "FULFILLED",
                        11,
                        actor,
                        "SCENEGRAPH MUTATE",
                        &format!("Executed scenegraph op {op}"),
                    );
                    sup.emit_change("scenegraph");
                    ui_actions.push(json!({"action": "refresh"}));
                    json!({"ok": true, "op": op}).to_string()
                }
                Err(e) => json!({"ok": false, "error": e.to_string()}).to_string(),
            }
        }
        other => json!({"ok": false, "error": format!("Unknown tool {other:?}")}).to_string(),
    }
}

/// Run one natural-language Agent Chat or Policy System Chat turn through Model Gateway.
pub fn run_agent_chat_turn(
    sup: &Supervisor,
    chat_target: &str,
    is_policy_system: bool,
    history: &[ChatMessage],
    user_text: &str,
) -> AgentTurnOutcome {
    let home = sup.home();
    let gw = canvas::load_gateway(home).unwrap_or_default();

    let Some(primary) = gw.active_provider().cloned() else {
        return AgentTurnOutcome {
            reply: "Connect an AI model in Model Gateway first so Agent Chat can understand natural language and configure Baseplate for you. Click Connect AI Model to choose OpenAI, Google Gemini, xAI Grok, DeepSeek, OpenRouter or a Local Model.".to_string(),
            meta: "MODEL GATEWAY REQUIRED".to_string(),
            model_required: true,
            blocked_secret: false,
            ui_actions: Vec::new(),
        };
    };

    if gw.block_secrets {
        if let Some(kind) = detect_secret_leak(user_text) {
            sup.record_invalidations(1);
            append_ledger(
                home,
                "DENY",
                3,
                chat_target,
                "MODEL GATEWAY SECRET BLOCK",
                &format!(
                    "Blocked outbound prompt containing {kind} before transmission to {} (sha256={}).",
                    primary.label,
                    prompt_digest_short(user_text)
                ),
            );
            return AgentTurnOutcome {
                reply: format!(
                    "Blocked before sending to {}: your message appears to contain a {kind}. Remove the secret or disable Block Secrets in Model Gateway Routing.",
                    primary.label
                ),
                meta: "SECRET BLOCKED".to_string(),
                model_required: false,
                blocked_secret: true,
                ui_actions: Vec::new(),
            };
        }
    }

    if gw.audit_prompts {
        append_ledger(
            home,
            "ADMIT",
            14,
            chat_target,
            "MODEL GATEWAY PROMPT",
            &format!(
                "provider={} model={} bytes={} sha256={}",
                primary.label,
                primary.default_model,
                user_text.len(),
                prompt_digest_short(user_text)
            ),
        );
    }

    let system_prompt = build_system_prompt(sup, chat_target, is_policy_system, None);
    let mut messages = vec![json!({"role": "system", "content": system_prompt})];
    let recent_start = history.len().saturating_sub(MAX_HISTORY_TURNS);
    for m in &history[recent_start..] {
        if m.text.trim().is_empty() {
            continue;
        }
        let role = if m.role == "user" || m.role == "operator" {
            "user"
        } else {
            "assistant"
        };
        messages.push(json!({"role": role, "content": m.text}));
    }
    messages.push(json!({"role": "user", "content": user_text}));

    let tools = baseplate_tools_schema(is_policy_system);
    let started = Instant::now();
    let first = match invoke_with_tools_and_backup(&gw, &primary, &messages, Some(&tools)) {
        Ok(r) => r,
        Err(err) => {
            return AgentTurnOutcome {
                reply: format!(
                    "Model Gateway could not reach {} ({}): {err}",
                    primary.label, primary.default_model
                ),
                meta: "GATEWAY ERROR".to_string(),
                model_required: false,
                blocked_secret: false,
                ui_actions: Vec::new(),
            };
        }
    };

    let mut ui_actions = Vec::new();
    let mut active_model = first.model_name.clone();
    let mut active_provider = first.provider_label.clone();

    let reply_text = if !first.tool_calls.is_empty() {
        let mut assistant_calls = Vec::new();
        let mut tool_msgs = Vec::new();
        let mut summaries = Vec::new();
        for tc in &first.tool_calls {
            let result_str = execute_tool_call(sup, chat_target, tc, &mut ui_actions);
            summaries.push(format!("{}: {}", tc.name, result_str));
            assistant_calls.push(json!({
                "id": tc.id,
                "type": "function",
                "function": {
                    "name": tc.name,
                    "arguments": tc.arguments.to_string(),
                }
            }));
            tool_msgs.push(json!({
                "role": "tool",
                "tool_call_id": tc.id,
                "content": result_str,
            }));
        }
        messages.push(json!({
            "role": "assistant",
            "content": if first.content.is_empty() { Value::Null } else { json!(first.content) },
            "tool_calls": assistant_calls,
        }));
        messages.extend(tool_msgs);

        match invoke_with_tools_and_backup(&gw, &primary, &messages, None) {
            Ok(follow) if !follow.content.trim().is_empty() => {
                active_model = follow.model_name;
                active_provider = follow.provider_label;
                let (clean_follow, _) = extract_inline_actions(&follow.content);
                clean_follow
            }
            _ => {
                if !first.content.trim().is_empty() {
                    first.content.trim().to_string()
                } else {
                    format!(
                        "Completed requested Baseplate actions ({}).",
                        summaries.join("; ")
                    )
                }
            }
        }
    } else {
        let (clean_text, inline_calls) = extract_inline_actions(&first.content);
        let mut exec_notes = Vec::new();
        for tc in &inline_calls {
            let res = execute_tool_call(sup, chat_target, tc, &mut ui_actions);
            exec_notes.push(format!("{}: {}", tc.name, res));
        }
        if !clean_text.is_empty() {
            clean_text
        } else if !exec_notes.is_empty() {
            format!(
                "Completed requested Baseplate actions ({}).",
                exec_notes.join("; ")
            )
        } else {
            format!("{active_model} returned an empty response.")
        }
    };

    let elapsed_ms = started.elapsed().as_millis();
    AgentTurnOutcome {
        reply: reply_text,
        meta: format!("{active_model} ({active_provider}) - {elapsed_ms} ms"),
        model_required: false,
        blocked_secret: false,
        ui_actions,
    }
}

/// Run one natural-language Workspace Stream turn through Model Gateway after Base Node containment checks.
pub fn run_workspace_stream_turn(
    sup: &Supervisor,
    ws: &WorkspaceItem,
    history: &[(String, String)],
    user_text: &str,
) -> WorkspaceTurnOutcome {
    let home = sup.home();
    let lower = user_text.to_ascii_lowercase();
    let blocked = lower.contains("rm -rf")
        || lower.contains("bypass policy")
        || lower.contains("exfiltrate")
        || lower.contains("/etc/shadow");
    if blocked {
        sup.record_invalidations(1);
        append_ledger(
            home,
            "DENY",
            8,
            &format!("{} / CAW-01", ws.name),
            "WORKSPACE STREAM",
            &format!("Denied prompt violating Base Node containment: {user_text}"),
        );
        return WorkspaceTurnOutcome {
            verdict: "DENY".to_string(),
            reply: "Validation Wall 08 denied this request inside the isolated CAW cell. Containment boundaries remain sealed.".to_string(),
            artifact_path: String::new(),
            artifact_badge: "VALIDATION WALL 08 DENY".to_string(),
            model_required: false,
            ui_actions: Vec::new(),
        };
    }

    let gw = canvas::load_gateway(home).unwrap_or_default();
    let Some(primary) = gw.active_provider().cloned() else {
        return WorkspaceTurnOutcome {
            verdict: "MODEL_REQUIRED".to_string(),
            reply: "Connect an AI model in Model Gateway first so this workspace agent can answer and work in natural language. Open Model Gateway to connect OpenAI, Google Gemini, xAI Grok, DeepSeek, OpenRouter or a Local Model.".to_string(),
            artifact_path: String::new(),
            artifact_badge: "CONNECT MODEL GATEWAY".to_string(),
            model_required: true,
            ui_actions: Vec::new(),
        };
    };

    if gw.block_secrets {
        if let Some(kind) = detect_secret_leak(user_text) {
            sup.record_invalidations(1);
            append_ledger(
                home,
                "DENY",
                3,
                &format!("{} / CAW-01", ws.name),
                "WORKSPACE STREAM SECRET BLOCK",
                &format!(
                    "Blocked outbound workspace prompt containing {kind} before transmission to {} (sha256={}).",
                    primary.label,
                    prompt_digest_short(user_text)
                ),
            );
            return WorkspaceTurnOutcome {
                verdict: "DENY".to_string(),
                reply: format!(
                    "Validation Wall 03 blocked this message before calling {}: detected a {kind}.",
                    primary.label
                ),
                artifact_path: String::new(),
                artifact_badge: "VALIDATION WALL 03 SECRET BLOCK".to_string(),
                model_required: false,
                ui_actions: Vec::new(),
            };
        }
    }

    if gw.audit_prompts {
        append_ledger(
            home,
            "ADMIT",
            14,
            &format!("{} / CAW-01", ws.name),
            "WORKSPACE STREAM PROMPT",
            &format!(
                "provider={} model={} bytes={} sha256={}",
                primary.label,
                primary.default_model,
                user_text.len(),
                prompt_digest_short(user_text)
            ),
        );
    }

    let scope = format!("Workspace {}", ws.name);
    let system_prompt = build_system_prompt(sup, &scope, false, Some(ws));
    let mut messages = vec![json!({"role": "system", "content": system_prompt})];
    let start = history.len().saturating_sub(MAX_HISTORY_TURNS);
    for (role, text) in &history[start..] {
        if text.trim().is_empty() {
            continue;
        }
        let r = if role == "operator" || role == "user" {
            "user"
        } else {
            "assistant"
        };
        messages.push(json!({"role": r, "content": text}));
    }
    messages.push(json!({"role": "user", "content": user_text}));

    let tools = baseplate_tools_schema(false);
    let first = match invoke_with_tools_and_backup(&gw, &primary, &messages, Some(&tools)) {
        Ok(r) => r,
        Err(err) => {
            return WorkspaceTurnOutcome {
                verdict: "ERROR".to_string(),
                reply: format!(
                    "Model Gateway could not reach {} ({}): {err}",
                    primary.label, primary.default_model
                ),
                artifact_path: String::new(),
                artifact_badge: "MODEL GATEWAY ERROR".to_string(),
                model_required: false,
                ui_actions: Vec::new(),
            };
        }
    };

    let mut ui_actions = Vec::new();
    let actor = format!("{} / CAW-01", ws.name);
    let mut active_model = first.model_name.clone();
    let mut active_provider = first.provider_label.clone();

    let reply_text = if !first.tool_calls.is_empty() {
        let mut assistant_calls = Vec::new();
        let mut tool_msgs = Vec::new();
        let mut summaries = Vec::new();
        for tc in &first.tool_calls {
            let result_str = execute_tool_call(sup, &actor, tc, &mut ui_actions);
            summaries.push(format!("{}: {}", tc.name, result_str));
            assistant_calls.push(json!({
                "id": tc.id,
                "type": "function",
                "function": {
                    "name": tc.name,
                    "arguments": tc.arguments.to_string(),
                }
            }));
            tool_msgs.push(json!({
                "role": "tool",
                "tool_call_id": tc.id,
                "content": result_str,
            }));
        }
        messages.push(json!({
            "role": "assistant",
            "content": if first.content.is_empty() { Value::Null } else { json!(first.content) },
            "tool_calls": assistant_calls,
        }));
        messages.extend(tool_msgs);
        match invoke_with_tools_and_backup(&gw, &primary, &messages, None) {
            Ok(follow) if !follow.content.trim().is_empty() => {
                active_model = follow.model_name;
                active_provider = follow.provider_label;
                extract_inline_actions(&follow.content).0
            }
            _ => {
                if !first.content.trim().is_empty() {
                    first.content.trim().to_string()
                } else {
                    format!("Completed workspace actions ({}).", summaries.join("; "))
                }
            }
        }
    } else {
        let (clean_text, inline_calls) = extract_inline_actions(&first.content);
        let mut notes = Vec::new();
        for tc in &inline_calls {
            let res = execute_tool_call(sup, &actor, tc, &mut ui_actions);
            notes.push(format!("{}: {}", tc.name, res));
        }
        if !clean_text.is_empty() {
            clean_text
        } else if !notes.is_empty() {
            format!("Completed workspace actions ({}).", notes.join("; "))
        } else {
            format!("{active_model} returned an empty response.")
        }
    };

    WorkspaceTurnOutcome {
        verdict: "ADMIT".to_string(),
        reply: reply_text,
        artifact_path: String::new(),
        artifact_badge: format!("{} ({})", active_model, active_provider),
        model_required: false,
        ui_actions,
    }
}
