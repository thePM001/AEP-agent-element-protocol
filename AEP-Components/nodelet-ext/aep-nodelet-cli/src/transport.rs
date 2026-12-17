//! Runtime transport adapters for `aep-nodelet run --transport stdio|http`.
//!
//! Streamable-HTTP supports automatic local AgentMesh TLS via `--tls-dir <dir>` with
//! strict DENY on miss for missing, unreadable, world-readable, mismatched or expired
//! certificate material. Non-loopback binds refuse startup unless `--tls-dir` is supplied.

#![forbid(unsafe_code)]

use crate::agentmesh_tls::{extract_peer_identity, write_atomic_bytes};
use crate::service::{self, LoadedServerTls};
use crate::wasm_runtime::{
    build_wasm_backed_nodelet, load_verified_wasm_artifact, WasmArtifactSpec,
};
use crate::CliError;
use aep_nodelet_ext::prelude::*;
use aep_nodelet_ext::sha256_hex;
use rustls::{ServerConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_HTTP_HEAD_BYTES: usize = 64 * 1024;
const MAX_HTTP_HEADERS: usize = 64;
const MAX_HTTP_BODY_BYTES: usize = 1_048_576;
const MAX_HTTP_WORKERS: usize = 16;
const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(15);

/// Construct the canonical `AdmitWallMiddleware` enforcing non-empty caller/session identity
/// and rejecting control bytes or the retired anonymous placeholder caller.
pub(crate) fn default_admit_wall() -> AdmitWallMiddleware {
    AdmitWallMiddleware::new(|ctx| {
        if ctx.caller_did.trim().is_empty()
            || ctx.session_id.trim().is_empty()
            || ctx.caller_did == "did:aep:http-caller"
            || ctx.session_id == "http-cli-session"
        {
            return Err("caller and session identity must be authenticated".to_string());
        }
        if ctx.canonical_verb.is_empty()
            || ctx.canonical_verb.bytes().any(|b| b.is_ascii_control())
            || ctx.caller_did.bytes().any(|b| b.is_ascii_control())
            || ctx.session_id.bytes().any(|b| b.is_ascii_control())
        {
            return Err("request identity or verb contains control characters".to_string());
        }
        Ok(())
    })
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Configuration for Streamable-HTTP transport execution.
#[derive(Debug, Clone)]
pub struct HttpTransportConfig {
    pub namespace: String,
    pub bind_addr: String,
    pub max_requests: Option<usize>,
    pub tls_dir: Option<PathBuf>,
    pub ready_file: Option<PathBuf>,
    pub artifact: Option<WasmArtifactSpec>,
}

/// Summary returned once Streamable-HTTP serving stops.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpRunSummary {
    pub bound: String,
    pub tls_enabled: bool,
    pub tls_spiffe_uri: Option<String>,
    pub tls_cert_fingerprint_sha256: Option<String>,
    pub served_requests: usize,
}

/// Build a governed default `ComposedNodelet` wired with standard middleware.
pub fn build_runtime_nodelet(
    namespace: &str,
    host: &ReferenceHost,
) -> Result<ComposedNodelet, CliError> {
    let mut schema = BTreeMap::new();
    schema.insert("type".to_string(), JsonValue::Str("object".to_string()));
    schema.insert("additionalProperties".to_string(), JsonValue::Bool(true));

    let greet_tool = RegisteredTool::new(
        "greet",
        "Governed greeting tool",
        JsonValue::Object(schema),
        |args, element_id, _| {
            let name = args
                .get("name")
                .and_then(JsonValue::as_str)
                .unwrap_or("world");
            let mut out = BTreeMap::new();
            out.insert(
                "message".to_string(),
                JsonValue::Str(format!("Hello, {name}!")),
            );
            out.insert(
                "element_id".to_string(),
                JsonValue::Str(element_id.to_string()),
            );
            Ok(VerbDispatchOutcome {
                payload: JsonValue::Object(out),
                marks_session_tainted: None,
                wrap_output_as_inert: false,
            })
        },
    )
    .in_states(["ready"]);

    let cfg_res = RegisteredResource::new(
        "config://{key}",
        "config",
        "application/json",
        false,
        |params| {
            let key = params.get("key").map(String::as_str).unwrap_or("default");
            Ok(serde_json::json!({ "key": key, "governed": true }).to_string())
        },
    );

    Nodelet::try_new(namespace)
        .map_err(|e| CliError::Validation(e.to_string()))?
        .tool(greet_tool)
        .resource(cfg_res)
        .middleware(RateLimitMiddleware::new(32, 1_000))
        .middleware(SanitizeMiddleware::new(true))
        .middleware(default_admit_wall())
        .middleware(EgressFilterMiddleware::new(false))
        .build(host)
        .map_err(|e| CliError::Validation(e.to_string()))
}

/// Build either a verified WebAssembly-backed `ComposedNodelet` or the default demo nodelet.
pub fn build_nodelet_for_transport(
    namespace: &str,
    artifact: Option<&WasmArtifactSpec>,
    host: &ReferenceHost,
) -> Result<ComposedNodelet, CliError> {
    if let Some(spec) = artifact {
        let verified = load_verified_wasm_artifact(spec)?;
        return build_wasm_backed_nodelet(verified, host);
    }
    build_runtime_nodelet(namespace, host)
}

/// Serve newline-delimited MCP JSON-RPC over stdio (default demo nodelet).
pub fn run_stdio_transport(namespace: &str) -> Result<(), CliError> {
    run_stdio_transport_with_artifact(namespace, None)
}

/// Serve newline-delimited MCP JSON-RPC over stdio with an optional verified `.wasm` or `.nlab` artifact.
pub fn run_stdio_transport_with_artifact(
    namespace: &str,
    artifact: Option<&WasmArtifactSpec>,
) -> Result<(), CliError> {
    let host = ReferenceHost::default();
    let mut nodelet = build_nodelet_for_transport(namespace, artifact, &host)?;
    nodelet.serve_stdio(&host);
    Ok(())
}

/// Serve bounded Streamable-HTTP MCP JSON-RPC over a local loopback TCP listener.
pub fn run_http_transport(
    namespace: &str,
    bind_addr: &str,
    max_requests: Option<usize>,
) -> Result<String, CliError> {
    let summary = run_http_transport_with_config(&HttpTransportConfig {
        namespace: namespace.to_string(),
        bind_addr: bind_addr.to_string(),
        max_requests,
        tls_dir: None,
        ready_file: None,
        artifact: None,
    })?;
    Ok(summary.bound)
}

/// Serve bounded Streamable-HTTP MCP JSON-RPC with optional local AgentMesh TLS.
///
/// Enforces DENY on miss:
/// - If `tls_dir` is provided, all AgentMesh CA, leaf certificate and private key checks
///   must pass BEFORE binding the socket; missing or expired material aborts immediately.
/// - Non-loopback bind addresses require `tls_dir` and refuse plaintext exposure.
pub fn run_http_transport_with_config(
    cfg: &HttpTransportConfig,
) -> Result<HttpRunSummary, CliError> {
    service::validate_bind_addr(&cfg.bind_addr)?;
    let loaded_tls: Option<LoadedServerTls> = match cfg.tls_dir.as_deref() {
        Some(dir) => Some(service::load_validated_server_tls(
            dir,
            service::now_unix_secs(),
        )?),
        None => {
            if !service::is_loopback_bind_addr(&cfg.bind_addr) {
                return Err(CliError::Validation(format!(
                    "non-loopback Streamable-HTTP bind '{}' requires AgentMesh --tls-dir (DENY on miss)",
                    cfg.bind_addr
                )));
            }
            None
        }
    };

    let host = ReferenceHost::default();
    let mut nodelet = build_nodelet_for_transport(&cfg.namespace, cfg.artifact.as_ref(), &host)?;
    let listener = TcpListener::bind(&cfg.bind_addr)?;
    let local_addr = listener.local_addr()?;
    let bound = local_addr.to_string();

    if let Some(ref ready_path) = cfg.ready_file {
        write_atomic_bytes(ready_path, format!("{bound}\n").as_bytes(), 0o644)?;
    }

    let expected_token: Option<Arc<String>> = std::env::var("AEP_NODELET_HTTP_TOKEN")
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .map(Arc::new);
    let tls_enabled = loaded_tls.is_some();
    let tls_spiffe_uri = loaded_tls.as_ref().map(|t| t.spiffe_uri.clone());
    let tls_cert_fingerprint_sha256 = loaded_tls
        .as_ref()
        .map(|t| t.cert_fingerprint_sha256.clone());
    let tls_cfg = loaded_tls.map(|t| t.config);
    let state_hash = Arc::new(sha256_hex(
        format!("http-state-{}-ready", cfg.namespace).as_bytes(),
    ));

    let stop = Arc::new(AtomicBool::new(false));
    let (dispatch_tx, dispatch_rx) = mpsc::sync_channel::<(
        AirlockRequest,
        mpsc::SyncSender<AirlockResponse>,
    )>(MAX_HTTP_WORKERS * 2);

    struct PoolQueue {
        items: VecDeque<TcpStream>,
        active: usize,
        closed: bool,
    }
    let pool_state = Arc::new((
        Mutex::new(PoolQueue {
            items: VecDeque::with_capacity(MAX_HTTP_WORKERS),
            active: 0,
            closed: false,
        }),
        Condvar::new(),
    ));

    let mut workers = Vec::with_capacity(MAX_HTTP_WORKERS);
    for idx in 0..MAX_HTTP_WORKERS {
        let q = Arc::clone(&pool_state);
        let tx = dispatch_tx.clone();
        let tls_c = tls_cfg.clone();
        let tok_c = expected_token.clone();
        let sh_c = Arc::clone(&state_hash);
        let handle = std::thread::Builder::new()
            .name(format!("nodelet-http-w{idx}"))
            .spawn(move || loop {
                let tcp = {
                    let (lock, cv) = &*q;
                    let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
                    while guard.items.is_empty() && !guard.closed {
                        guard = cv.wait(guard).unwrap_or_else(|p| p.into_inner());
                    }
                    match guard.items.pop_front() {
                        Some(s) => {
                            guard.active += 1;
                            s
                        }
                        None => return,
                    }
                };
                handle_client_tcp(tcp, tls_c.as_ref(), tok_c.as_deref(), &sh_c, &tx);
                let (lock, cv) = &*q;
                let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
                guard.active = guard.active.saturating_sub(1);
                if guard.closed && guard.active == 0 {
                    cv.notify_all();
                }
            })?;
        workers.push(handle);
    }
    drop(dispatch_tx);

    let accept_stop = Arc::clone(&stop);
    let accept_pool = Arc::clone(&pool_state);
    let accept_thread = std::thread::Builder::new()
        .name("nodelet-http-accept".into())
        .spawn(move || {
            while !accept_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((tcp, _)) => {
                        if accept_stop.load(Ordering::SeqCst) {
                            drop(tcp);
                            break;
                        }
                        let (lock, cv) = &*accept_pool;
                        let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
                        if guard.closed
                            || guard.active.saturating_add(guard.items.len()) >= MAX_HTTP_WORKERS
                        {
                            drop(guard);
                            write_simple_http_error(
                                &mut { tcp },
                                503,
                                "Service Unavailable",
                                "server busy",
                            );
                        } else {
                            guard.items.push_back(tcp);
                            cv.notify_one();
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        if accept_stop.load(Ordering::SeqCst) {
                            break;
                        }
                        std::thread::yield_now();
                    }
                }
            }
        })?;

    let mut served: usize = 0;
    while let Ok((req, reply_tx)) = dispatch_rx.recv() {
        let resp = nodelet.handle_frame(&req, &host);
        let _ = reply_tx.send(resp);
        served = served.saturating_add(1);
        if cfg.max_requests.is_some_and(|limit| served >= limit) {
            break;
        }
    }

    stop.store(true, Ordering::SeqCst);
    let _ = TcpStream::connect_timeout(&local_addr, Duration::from_millis(200));
    let _ = accept_thread.join();
    {
        let (lock, cv) = &*pool_state;
        let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        guard.closed = true;
        guard.items.clear();
        cv.notify_all();
    }
    drop(dispatch_rx);
    for w in workers {
        let _ = w.join();
    }

    Ok(HttpRunSummary {
        bound,
        tls_enabled,
        tls_spiffe_uri,
        tls_cert_fingerprint_sha256,
        served_requests: served,
    })
}

fn handle_client_tcp(
    mut tcp: TcpStream,
    tls_cfg: Option<&Arc<rustls::ServerConfig>>,
    expected_token: Option<&String>,
    state_hash: &str,
    dispatch_tx: &mpsc::SyncSender<(AirlockRequest, mpsc::SyncSender<AirlockResponse>)>,
) {
    let _ = tcp.set_read_timeout(Some(SOCKET_IO_TIMEOUT));
    let _ = tcp.set_write_timeout(Some(SOCKET_IO_TIMEOUT));
    let peer: Option<SocketAddr> = tcp.peer_addr().ok();
    if let Some(cfg) = tls_cfg {
        let Ok(conn) = ServerConnection::new(Arc::clone(cfg)) else {
            return;
        };
        let mut tls_stream = StreamOwned::new(conn, tcp);
        if tls_stream.conn.complete_io(&mut tls_stream.sock).is_err() {
            return;
        }
        let Some((caller, session)) = extract_peer_identity(tls_stream.conn.peer_certificates())
        else {
            return;
        };
        let _ = serve_single_http_stream(
            &mut tls_stream,
            dispatch_tx,
            &caller,
            &session,
            state_hash,
            true,
            expected_token,
        );
        tls_stream.conn.send_close_notify();
        let _ = tls_stream.flush();
    } else {
        let caller = "did:aep:loopback-local".to_string();
        let session = match peer {
            Some(p) => format!("loopback-{}", p.port()),
            None => "loopback-0".to_string(),
        };
        let _ = serve_single_http_stream(
            &mut tcp,
            dispatch_tx,
            &caller,
            &session,
            state_hash,
            false,
            expected_token,
        );
    }
}

fn write_simple_http_error<S: Write>(stream: &mut S, code: u16, reason: &str, msg: &str) {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": serde_json::Value::Null,
        "error": { "code": -32600, "message": msg }
    })
    .to_string();
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}

fn serve_single_http_stream<S: Read + Write>(
    stream: &mut S,
    dispatch_tx: &mpsc::SyncSender<(AirlockRequest, mpsc::SyncSender<AirlockResponse>)>,
    caller_did: &str,
    session_id: &str,
    state_hash: &str,
    tls_enabled: bool,
    expected_token: Option<&String>,
) -> Result<(), CliError> {
    let (body, auth_header) = match read_http_body(stream) {
        Ok(v) => v,
        Err((code, reason, msg)) => {
            write_simple_http_error(stream, code, reason, msg);
            return Ok(());
        }
    };
    if let Some(expected) = expected_token {
        let supplied = auth_header
            .as_deref()
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or("");
        if !constant_time_eq(supplied.as_bytes(), expected.as_bytes()) {
            write_simple_http_error(
                stream,
                401,
                "Unauthorized",
                "missing or invalid bearer token (DENY on miss)",
            );
            return Ok(());
        }
    }
    let req = AirlockRequest::new(
        if tls_enabled {
            "streamable-http"
        } else {
            "http"
        },
        session_id,
        caller_did,
        "default",
        "ready",
        state_hash.to_string(),
        now_epoch_ms(),
        body,
    );
    let (reply_tx, reply_rx) = mpsc::sync_channel(1);
    if dispatch_tx.send((req, reply_tx)).is_err() {
        write_simple_http_error(stream, 503, "Service Unavailable", "server stopping");
        return Ok(());
    }
    let Ok(resp) = reply_rx.recv() else {
        write_simple_http_error(stream, 500, "Internal Server Error", "dispatch dropped");
        return Ok(());
    };
    let status_text = match resp.status_code {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        _ => "Internal Server Error",
    };
    let mut headers = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp.status_code,
        status_text,
        resp.body_frame.len()
    );
    if tls_enabled {
        headers.push_str("X-AEP-AgentMesh-TLS: enforced\r\n");
    }
    if let Some(ref eid) = resp.element_id {
        headers.push_str(&format!("X-AEP-Element-ID: {eid}\r\n"));
    }
    if let Some(ref root) = resp.receipt_root_hex {
        headers.push_str(&format!("X-AEP-Receipt-Root: {root}\r\n"));
    }
    headers.push_str("\r\n");
    stream.write_all(headers.as_bytes())?;
    stream.write_all(resp.body_frame.as_bytes())?;
    stream.flush()?;
    Ok(())
}

fn read_bounded_line_raw<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    raw: &mut Vec<u8>,
) -> Result<usize, (u16, &'static str, &'static str)> {
    raw.clear();
    let mut total = 0usize;
    loop {
        let avail = reader
            .fill_buf()
            .map_err(|_| (400, "Bad Request", "failed reading HTTP header"))?;
        if avail.is_empty() {
            break;
        }
        let (chunk, found_nl, consume) = match avail.iter().position(|&b| b == b'\n') {
            Some(nl) => (&avail[..=nl], true, nl + 1),
            None => (avail, false, avail.len()),
        };
        total = total.saturating_add(chunk.len());
        if total > max_bytes {
            return Err((
                431,
                "Request Header Fields Too Large",
                "HTTP headers exceed 64 KiB cap",
            ));
        }
        raw.extend_from_slice(chunk);
        reader.consume(consume);
        if found_nl {
            break;
        }
    }
    Ok(total)
}

fn read_http_body<R: Read>(
    stream: &mut R,
) -> Result<(String, Option<String>), (u16, &'static str, &'static str)> {
    let mut reader = BufReader::new(stream);
    let mut head_bytes = 0usize;
    let mut header_count = 0usize;
    let mut content_length: Option<usize> = None;
    let mut auth_header: Option<String> = None;
    let mut raw = Vec::new();
    let req_n = read_bounded_line_raw(&mut reader, MAX_HTTP_HEAD_BYTES, &mut raw)?;
    if req_n == 0 {
        return Err((400, "Bad Request", "empty HTTP request"));
    }
    head_bytes = head_bytes.saturating_add(req_n);
    loop {
        let remaining = MAX_HTTP_HEAD_BYTES.saturating_sub(head_bytes);
        if remaining == 0 {
            return Err((
                431,
                "Request Header Fields Too Large",
                "HTTP headers exceed 64 KiB cap",
            ));
        }
        let n = read_bounded_line_raw(&mut reader, remaining, &mut raw)?;
        if n == 0 || raw == b"\r\n" || raw == b"\n" {
            break;
        }
        head_bytes = head_bytes.saturating_add(n);
        header_count = header_count.saturating_add(1);
        if header_count > MAX_HTTP_HEADERS {
            return Err((
                431,
                "Request Header Fields Too Large",
                "too many HTTP headers",
            ));
        }
        let line =
            std::str::from_utf8(&raw).map_err(|_| (400, "Bad Request", "non-UTF-8 HTTP header"))?;
        let Some((k, v)) = line.trim_end_matches(['\r', '\n']).split_once(':') else {
            return Err((400, "Bad Request", "malformed HTTP header"));
        };
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("transfer-encoding") {
            return Err((400, "Bad Request", "Transfer-Encoding is not supported"));
        }
        if key.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err((400, "Bad Request", "duplicate Content-Length header"));
            }
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err((400, "Bad Request", "invalid Content-Length header"));
            }
            let parsed = val
                .parse::<usize>()
                .map_err(|_| (400, "Bad Request", "Content-Length overflow"))?;
            content_length = Some(parsed);
        }
        if key.eq_ignore_ascii_case("authorization") {
            auth_header = Some(val.to_string());
        }
    }
    let length = content_length.unwrap_or(0);
    if length > MAX_HTTP_BODY_BYTES {
        return Err((413, "Payload Too Large", "HTTP body exceeds 1 MiB limit"));
    }
    let mut buf = Vec::with_capacity(length.min(64 * 1024));
    reader
        .take(length as u64)
        .read_to_end(&mut buf)
        .map_err(|_| (400, "Bad Request", "truncated HTTP body"))?;
    if buf.len() != length {
        return Err((400, "Bad Request", "HTTP body shorter than Content-Length"));
    }
    let text =
        String::from_utf8(buf).map_err(|_| (400, "Bad Request", "HTTP body must be UTF-8"))?;
    Ok((text, auth_header))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq_checks_length_and_bytes() {
        assert!(constant_time_eq(b"secret-tok", b"secret-tok"));
        assert!(!constant_time_eq(b"secret-tok", b"secret-toX"));
        assert!(!constant_time_eq(b"short", b"longer"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn config_resource_escapes_special_characters_and_admit_wall_rejects_placeholders() {
        let host = ReferenceHost::default();
        let Ok(mut nodelet) = build_runtime_nodelet("com.acme.esc", &host) else {
            panic!("build nodelet");
        };
        let state_hash = sha256_hex(b"http-state-com.acme.esc-ready");
        let placeholder = AirlockRequest::new(
            "http",
            "http-cli-session",
            "did:aep:http-caller",
            "default",
            "ready",
            state_hash.clone(),
            now_epoch_ms(),
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ext:com.acme.esc:greet","arguments":{"name":"x"}}}"#.to_string(),
        );
        let denied = nodelet.handle_frame(&placeholder, &host);
        assert!(
            denied.status_code != 200 || denied.body_frame.contains("\"error\""),
            "placeholder identity must be denied: {:?}",
            denied.body_frame
        );

        let read_req = AirlockRequest::new(
            "http",
            "loopback-4242",
            "did:aep:loopback-local",
            "default",
            "ready",
            state_hash,
            now_epoch_ms(),
            r#"{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"config://k\"v"}}"#
                .to_string(),
        );
        let resp = nodelet.handle_frame(&read_req, &host);
        assert!(
            serde_json::from_str::<serde_json::Value>(&resp.body_frame).is_ok(),
            "response must be valid JSON: {}",
            resp.body_frame
        );
    }
}
