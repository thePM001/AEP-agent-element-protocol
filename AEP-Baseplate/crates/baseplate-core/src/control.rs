//! The control API and the interface of NLA Baseplate on `127.0.0.1`.
//!
//! The interface files are compiled into the program. Every request that changes something must
//! carry the header `x-baseplate: 1` and no foreign `origin`, so another web page in the same
//! browser can never act on Baseplate.

use std::io::Write;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use baseplate_caps::{asked_items, AccessItem};
use serde_json::{json, Value};

use crate::http::{
    read_request_with_limit, reply_busy, write_response, WorkerPool, DEFAULT_CONTROL_WORKERS,
    DEFAULT_MAX_BODY,
};
use crate::runtime::{Header, Request, Response};
use crate::supervisor::{AppStatus, Supervisor};
use crate::CoreError;

/// Default address of the interface.
pub const DEFAULT_ADDR: &str = "127.0.0.1:8400";
const MAX_UPLOAD: usize = 256 * 1024 * 1024;
const MAX_NODELET_INVOKE_BYTES: usize = 1024 * 1024;

macro_rules! asset {
    ($path:literal) => {
        include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../", $path))
    };
}

/// The interface files: published path, bytes and content type.
const ASSETS: &[(&str, &[u8], &str)] = &[
    ("/", asset!("ui/index.html"), "text/html; charset=utf-8"),
    (
        "/ui/app.js",
        asset!("ui/app.js"),
        "text/javascript; charset=utf-8",
    ),
    (
        "/ui/ops-views.js",
        asset!("ui/ops-views.js"),
        "text/javascript; charset=utf-8",
    ),
    (
        "/ui/app.css",
        asset!("ui/app.css"),
        "text/css; charset=utf-8",
    ),
    ("/ui/text.json", asset!("ui/text.json"), "application/json"),
    ("/ui/favicon.svg", asset!("ui/favicon.svg"), "image/svg+xml"),
    ("/favicon.ico", asset!("ui/favicon.svg"), "image/svg+xml"),
    (
        "/ui/baseplate.css",
        asset!("design/drafts/baseplate.css"),
        "text/css; charset=utf-8",
    ),
    (
        "/fonts/space-grotesk.woff2",
        asset!("design/fonts/space-grotesk.woff2"),
        "font/woff2",
    ),
    (
        "/fonts/jetbrains-mono.woff2",
        asset!("design/fonts/jetbrains-mono.woff2"),
        "font/woff2",
    ),
    (
        "/fonts/material-symbols.woff2",
        asset!("design/fonts/material-symbols.woff2"),
        "font/woff2",
    ),
];

/// Default maximum body size for non-upload control routes (1 MiB).
pub const DEFAULT_CONTROL_BODY_BYTES: usize = DEFAULT_MAX_BODY;

/// Return the maximum permitted request body size for a control API route.
pub fn control_route_body_limit(method: &str, raw_path: &str) -> usize {
    let path = raw_path.split('?').next().unwrap_or(raw_path);
    match (method, path) {
        ("POST", "/api/apps")
        | ("POST", "/api/pending-bundle")
        | ("POST", "/api/updates/verify") => MAX_UPLOAD,
        _ => DEFAULT_CONTROL_BODY_BYTES,
    }
}

/// A running control front.
pub struct ControlHandle {
    addr: SocketAddr,
    sup: Arc<Supervisor>,
    csrf_token: Arc<String>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ControlHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Per-boot random CSRF/bearer token required on all mutating control API requests.
    pub fn csrf_token(&self) -> &str {
        &self.csrf_token
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.sup.emit_change("stop");
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }

    pub fn wait(mut self) {
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Serve the interface and the control API. Only loopback addresses are accepted.
pub fn serve_control(sup: Arc<Supervisor>, addr: &str) -> Result<ControlHandle, CoreError> {
    serve_control_with_max_workers(sup, addr, DEFAULT_CONTROL_WORKERS)
}

/// Serve the interface and control API on loopback with an explicit bounded worker pool size.
pub fn serve_control_with_max_workers(
    sup: Arc<Supervisor>,
    addr: &str,
    max_workers: usize,
) -> Result<ControlHandle, CoreError> {
    let parsed: SocketAddr = addr
        .parse()
        .map_err(|_| CoreError::Io(format!("{addr} is no address")))?;
    if !parsed.ip().is_loopback() {
        return Err(CoreError::Io(format!(
            "{addr} is not a loopback address; remote access is a later setting"
        )));
    }
    let listener = TcpListener::bind(parsed)?;
    let addr = listener.local_addr()?;
    let csrf_token = Arc::new(crate::random_hex(32)?);
    let _ = crate::write_atomic_mode(
        &sup.home().root().join(".control-token"),
        csrf_token.as_bytes(),
        0o600,
    );
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let worker_sup = sup.clone();
    let worker_flag = stop.clone();
    let worker_token = csrf_token.clone();
    let pool = WorkerPool::new(
        "bp-ctrl",
        max_workers,
        Arc::new(move |stream| {
            connection(&worker_sup, stream, addr, &worker_token, &worker_flag);
        }),
    )?;
    let thread = std::thread::Builder::new()
        .name("baseplate-control".into())
        .spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if flag.load(Ordering::SeqCst) {
                            drop(stream);
                            break;
                        }
                        if let Err(busy) = pool.try_submit(stream) {
                            reply_busy(busy);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        if flag.load(Ordering::SeqCst) {
                            break;
                        }
                        std::thread::yield_now();
                    }
                }
            }
            pool.shutdown();
        })?;
    Ok(ControlHandle {
        addr,
        sup,
        csrf_token,
        stop,
        thread: Some(thread),
    })
}

pub fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Stage a `.nlab` bundle file into an already-running loopback Baseplate control server
/// (`POST /api/pending-bundle`) authenticated with the per-boot token in `home_root/.control-token`.
/// Returns the Allow-screen URL (`http://<addr>/#/allow`) on HTTP 200.
pub fn stage_pending_bundle_over_loopback(
    home_root: &std::path::Path,
    addr: &str,
    bundle_path: &std::path::Path,
) -> Result<String, CoreError> {
    use std::io::Read;
    if addr.is_empty() || addr.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(CoreError::Io(
            "invalid control address (DENY on miss)".into(),
        ));
    }
    let parsed: SocketAddr = addr
        .parse()
        .map_err(|_| CoreError::Io(format!("{addr} is no socket address (DENY on miss)")))?;
    if !parsed.ip().is_loopback() {
        return Err(CoreError::Io(format!(
            "{addr} is not a loopback address (DENY on miss)"
        )));
    }
    let bytes = std::fs::read(bundle_path)?;
    let source_raw = bundle_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "bundle.nlab".to_string());
    let source = percent_encode_query(&source_raw);
    let mut stream = TcpStream::connect_timeout(&parsed, Duration::from_secs(5))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let token_hdr = crate::read_to_string_nofollow(&home_root.join(".control-token"), 4096)
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty() && !t.bytes().any(|b| b <= 0x20 || b == 0x7f))
        .map(|t| format!("x-baseplate-token: {t}\r\n"))
        .unwrap_or_default();
    let path = format!("/api/pending-bundle?source={source}");
    let head = format!(
        "POST {path} HTTP/1.1\r\nhost: {addr}\r\nx-baseplate: 1\r\n{token_hdr}content-length: {}\r\nconnection: close\r\n\r\n",
        bytes.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(&bytes)?;
    let mut raw = Vec::new();
    stream.take(256 * 1024).read_to_end(&mut raw)?;
    let text = String::from_utf8_lossy(&raw);
    let status_line = text.lines().next().unwrap_or("");
    if !status_line.contains(" 200 ") {
        let body = text.split("\r\n\r\n").nth(1).unwrap_or(status_line);
        return Err(CoreError::Io(format!("pending bundle refused: {body}")));
    }
    Ok(format!("http://{addr}/#/allow"))
}

fn connection(
    sup: &Arc<Supervisor>,
    stream: TcpStream,
    addr: SocketAddr,
    csrf_token: &str,
    stop: &AtomicBool,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let request = match read_request_with_limit(&stream, control_route_body_limit) {
        Ok(r) => r,
        Err((status, reason)) => {
            let _ = write_response(stream, &error(status, reason));
            return;
        }
    };
    if !is_allowed_loopback_host(&request, addr) {
        let _ = write_response(stream, &error(403, "invalid host header (DENY on miss)"));
        return;
    }
    if request.method == "GET" && request.path == "/api/events" {
        events(sup, stream, stop);
        return;
    }
    let response = route(sup, &request, addr, csrf_token);
    let _ = write_response(stream, &response);
}

fn header<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request
        .headers
        .iter()
        .find(|h| h.name == name)
        .map(|h| h.value.as_str())
}

fn is_allowed_loopback_host(request: &Request, addr: SocketAddr) -> bool {
    let Some(raw_host) = header(request, "host") else {
        return false;
    };
    let host = raw_host.trim().to_ascii_lowercase();
    let port = addr.port();
    host == addr.to_string().to_ascii_lowercase()
        || host == format!("127.0.0.1:{port}")
        || host == format!("localhost:{port}")
        || host == format!("[::1]:{port}")
}

/// A change must target loopback Host, carry `x-baseplate: 1`, present the per-boot CSRF
/// token (via `x-baseplate-token` or `authorization: Bearer`) and have no foreign `origin`.
fn trusted_change(request: &Request, addr: SocketAddr, csrf_token: &str) -> bool {
    if !is_allowed_loopback_host(request, addr) {
        return false;
    }
    if header(request, "x-baseplate") != Some("1") {
        return false;
    }
    let provided = header(request, "x-baseplate-token")
        .or_else(|| {
            header(request, "authorization").and_then(|v| {
                v.strip_prefix("Bearer ")
                    .or_else(|| v.strip_prefix("bearer "))
            })
        })
        .unwrap_or("")
        .trim();
    if provided.is_empty() || !crate::constant_time_eq(provided.as_bytes(), csrf_token.as_bytes()) {
        return false;
    }
    match header(request, "origin") {
        None => true,
        Some(origin) => {
            let port = addr.port();
            origin == format!("http://{addr}")
                || origin == format!("http://127.0.0.1:{port}")
                || origin == format!("http://localhost:{port}")
                || origin == format!("http://[::1]:{port}")
        }
    }
}

fn split_query(path: &str) -> (&str, Vec<(String, String)>) {
    match path.split_once('?') {
        None => (path, Vec::new()),
        Some((p, q)) => (
            p,
            q.split('&')
                .filter_map(|kv| kv.split_once('=').map(|(k, v)| (k.to_string(), decode(v))))
                .collect(),
        ),
    }
}

fn decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                match u8::from_str_radix(
                    std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("zz"),
                    16,
                ) {
                    Ok(b) => {
                        out.push(b);
                        i += 3;
                        continue;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            b'+' => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn route(sup: &Arc<Supervisor>, request: &Request, addr: SocketAddr, csrf_token: &str) -> Response {
    let (path, query) = split_query(&request.path);
    let method = request.method.as_str();
    if method == "GET" {
        if let Some((_, bytes, kind)) = ASSETS.iter().find(|(p, _, _)| *p == path) {
            let body = if path == "/" {
                let html = String::from_utf8_lossy(bytes);
                let meta =
                    format!("<meta name=\"baseplate-csrf\" content=\"{csrf_token}\">\n</head>");
                html.replacen("</head>", &meta, 1).into_bytes()
            } else {
                bytes.to_vec()
            };
            return Response {
                status: 200,
                headers: vec![
                    Header { name: "content-type".into(), value: kind.to_string() },
                    Header { name: "cache-control".into(), value: "no-store, no-cache, must-revalidate, max-age=0".into() },
                    Header { name: "pragma".into(), value: "no-cache".into() },
                    Header { name: "expires".into(), value: "0".into() },
                    Header { name: "x-content-type-options".into(), value: "nosniff".into() },
                    Header {
                        name: "content-security-policy".into(),
                        value: "default-src 'self'; frame-src http://127.0.0.1:*; img-src 'self' data:; style-src 'self'; script-src 'self'".into(),
                    },
                ],
                body,
            };
        }
    }
    if !path.starts_with("/api/") {
        return error(404, "not found");
    }
    if method != "GET" && !trusted_change(request, addr, csrf_token) {
        return error(
            403,
            "changes are accepted only from the Baseplate interface",
        );
    }
    let parts: Vec<&str> = path.trim_start_matches("/api/").split('/').collect();
    let result = match (method, parts.as_slice()) {
        ("GET", ["apps"]) => sup.status().map(|apps| json!(apps.iter().map(app_json).collect::<Vec<_>>())),
        ("GET", ["nodelets"]) => sup.status().map(|apps| {
            let list: Vec<Value> = apps
                .iter()
                .filter(|a| a.entry.nodelet.is_some())
                .map(app_json)
                .collect();
            json!(list)
        }),
        ("GET", ["nodelets", name]) => {
            let decoded = decode(name);
            match sup.nodelet_status(&decoded) {
                Ok(status) => Ok(app_json(&status)),
                Err(CoreError::NotAdded(n)) => {
                    return error(404, &format!("no app named {n} is added"))
                }
                Err(e) => return error(404, &e.to_string()),
            }
        }
        ("GET", ["nodelets", name, "health"]) => {
            let decoded = decode(name);
            let status = match sup.nodelet_status(&decoded) {
                Ok(s) => s,
                Err(CoreError::NotAdded(n)) => {
                    return error(404, &format!("no app named {n} is added"))
                }
                Err(e) => return error(404, &e.to_string()),
            };
            let n = status.entry.nodelet.as_ref().unwrap();
            let probe = if matches!(status.state, crate::supervisor::AppState::Running) {
                sup.dispatch_nodelet(&decoded, "GET", "/health", Vec::new())
                    .ok()
            } else {
                None
            };
            let probe_json = probe
                .as_ref()
                .and_then(|r| serde_json::from_slice::<Value>(&r.body).ok());
            Ok(json!({
                "name": status.entry.name,
                "version": status.entry.version,
                "state": status.state.word(),
                "reason": match &status.state {
                    crate::supervisor::AppState::Failed(r) => Some(r.clone()),
                    _ => None,
                },
                "runtime": "aep:nodelet-ext@0.1.0",
                "namespace": n.namespace,
                "active_verb_count": n.verbs.len(),
                "verbs": n.verbs,
                "mcp_transport": n.mcp_transport.as_str(),
                "port": status.entry.grants.port,
                "granted_egress": status.entry.grants.egress,
                "asked_egress": status.entry.asked.egress,
                "runtime_probed": probe_json.is_some(),
                "runtime_probe_status": probe.as_ref().map(|r| r.status),
                "runtime_probe": probe_json,
                "uptime_secs": status.uptime_secs,
                "stats": {
                    "requests": status.stats.requests,
                    "denied": status.stats.denied,
                    "peak_memory": status.stats.peak_memory,
                },
            }))
        }
        ("GET", ["nodelets", name, "verbs"]) => {
            let decoded = decode(name);
            let status = match sup.nodelet_status(&decoded) {
                Ok(s) => s,
                Err(CoreError::NotAdded(n)) => {
                    return error(404, &format!("no app named {n} is added"))
                }
                Err(e) => return error(404, &e.to_string()),
            };
            let n = status.entry.nodelet.as_ref().unwrap();
            let projected_verbs: Vec<Value> = n
                .verbs
                .iter()
                .map(|v| {
                    json!({
                        "canonical_id": format!("{}.{v}", n.namespace),
                        "verb": v,
                        "namespace": n.namespace,
                    })
                })
                .collect();
            Ok(json!({
                "name": status.entry.name,
                "namespace": n.namespace,
                "state": status.state.word(),
                "verbs": n.verbs,
                "projected_verbs": projected_verbs,
                "active_verb_count": n.verbs.len(),
                "mcp_transport": n.mcp_transport.as_str(),
                "granted_egress": status.entry.grants.egress,
                "asked_egress": status.entry.asked.egress,
            }))
        }
        ("POST", ["nodelets", name, "invoke"]) => {
            if request.body.len() > MAX_NODELET_INVOKE_BYTES {
                return error(413, "invoke payload exceeds 1 MiB limit");
            }
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let verb = body["verb"].as_str().unwrap_or("").trim();
            if verb.is_empty() {
                return error(400, "verb is required");
            }
            let decoded = decode(name);
            match sup.dispatch_nodelet(&decoded, "POST", "/invoke", request.body.clone()) {
                Ok(resp) => {
                    let parsed = serde_json::from_slice::<Value>(&resp.body)
                        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&resp.body)}));
                    let mut out = json_response(resp.status, &parsed);
                    out.headers.push(Header {
                        name: "x-content-type-options".into(),
                        value: "nosniff".into(),
                    });
                    return out;
                }
                Err(CoreError::NotAdded(n)) => {
                    return error(404, &format!("no app named {n} is added"))
                }
                Err(e) if e.to_string().contains("not a mounted Base Nodelet") => {
                    return error(404, &e.to_string())
                }
                Err(e) => return error(status_of(&e), &e.to_string()),
            }
        }
        ("POST", ["nodelets", name, "egress-check"]) => {
            let decoded = decode(name);
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let target = body["url"]
                .as_str()
                .or_else(|| body["host"].as_str())
                .unwrap_or("");
            if target.trim().is_empty() {
                return error(400, "host or url is required");
            }
            match sup.check_nodelet_egress(&decoded, target) {
                Ok(host) => Ok(json!({"admitted": true, "host": host})),
                Err(CoreError::NotAdded(n)) => return error(404, &format!("no app named {n} is added")),
                Err(e) => return error(403, &e.to_string()),
            }
        }
        ("GET", ["requests"]) => Ok(json!(sup
            .requests()
            .iter()
            .map(|r| json!({"id": r.id, "app": r.app, "item": item_code(&r.item), "label": r.item.to_string()}))
            .collect::<Vec<_>>())),
        ("POST", ["requests", id, verdict]) => match (id.parse::<u64>(), *verdict) {
            (Ok(id), "allow") => sup.answer(id, true).map(|_| json!({"ok": true})),
            (Ok(id), "deny") => sup.answer(id, false).map(|_| json!({"ok": true})),
            _ => return error(404, "not found"),
        },
        ("POST", ["inspect"]) => sup.home().inspect(&request.body).map(|m| {
            json!({
                "name": m.name, "version": m.version, "publisher": m.publisher, "key_id": m.key_id,
                "size": request.body.len(),
                "asked": asked_items(&m.access).iter().map(|i| json!({"item": item_code(i), "label": i.to_string()})).collect::<Vec<_>>(),
                "nodelet": nodelet_json(m.nodelet.as_ref()),
            })
        }),
        ("POST", ["pending-bundle"]) => {
            let source = query
                .iter()
                .find(|(k, _)| k == "source")
                .map(|(_, v)| v.clone())
                .unwrap_or_else(|| "bundle.nlab".to_string());
            sup.stage_pending_bundle(request.body.clone(), source.clone())
                .map(|m| {
                    json!({
                        "name": m.name, "version": m.version, "publisher": m.publisher, "key_id": m.key_id,
                        "size": request.body.len(),
                        "source": source,
                        "asked": asked_items(&m.access).iter().map(|i| json!({"item": item_code(i), "label": i.to_string()})).collect::<Vec<_>>(),
                        "nodelet": nodelet_json(m.nodelet.as_ref()),
                    })
                })
        }
        ("GET", ["pending-bundle"]) => Ok(match sup.pending_bundle() {
            Some((m, size, source)) => json!({
                "pending": {
                    "name": m.name, "version": m.version, "publisher": m.publisher, "key_id": m.key_id,
                    "size": size,
                    "source": source,
                    "asked": asked_items(&m.access).iter().map(|i| json!({"item": item_code(i), "label": i.to_string()})).collect::<Vec<_>>(),
                    "nodelet": nodelet_json(m.nodelet.as_ref()),
                }
            }),
            None => json!({"pending": null}),
        }),
        ("DELETE", ["pending-bundle"]) => {
            sup.clear_pending_bundle();
            Ok(json!({"ok": true}))
        }
        ("POST", ["pending-bundle", "confirm"]) => {
            let items: Result<Vec<AccessItem>, String> = query
                .iter()
                .filter(|(k, _)| k == "allow")
                .map(|(_, v)| v.parse::<AccessItem>())
                .collect();
            match items {
                Ok(items) => sup
                    .confirm_pending_bundle(&items)
                    .map(|e| json!({"name": e.name, "version": e.version})),
                Err(reason) => return error(400, &reason),
            }
        }
        ("POST", ["updates", "verify"]) => {
            let current_version = query
                .iter()
                .find(|(k, _)| k == "current_version")
                .map(|(_, v)| v.as_str())
                .unwrap_or(env!("CARGO_PKG_VERSION"));
            let target = query
                .iter()
                .find(|(k, _)| k == "target")
                .map(|(_, v)| v.as_str())
                .unwrap_or(baseplate_service::update::current_target_triple());
            let trusted = match sup.home().trusted() {
                Ok(t) => t,
                Err(e) => return error(500, &e.to_string()),
            };
            let parsed = match baseplate_service::update::SignedUpdate::read(&request.body) {
                Ok(u) => u,
                Err(e) => return error(400, &e.to_string()),
            };
            match parsed.verify(&trusted, current_version, target) {
                Ok(()) => Ok(json!({
                    "verified": true,
                    "version": parsed.manifest.version,
                    "target": parsed.manifest.target,
                    "publisher": parsed.manifest.publisher,
                    "key_id": parsed.manifest.key_id,
                    "payload_sha256": parsed.manifest.payload_sha256,
                })),
                Err(e) => return error(403, &e.to_string()),
            }
        }
        ("POST", ["apps"]) => {
            let items: Result<Vec<AccessItem>, String> =
                query.iter().filter(|(k, _)| k == "allow").map(|(_, v)| v.parse::<AccessItem>()).collect();
            match items {
                Ok(items) => sup.add(&request.body, &items).map(|e| json!({"name": e.name, "version": e.version})),
                Err(reason) => return error(400, &reason),
            }
        }
        ("POST", ["apps", name, "start"]) => sup.start(name).map(|_| json!({"ok": true})),
        ("POST", ["apps", name, "stop"]) => {
            sup.stop(name);
            Ok(json!({"ok": true}))
        }
        ("PUT", ["apps", name, "grants"]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let items: Result<Vec<AccessItem>, String> = body["allow"]
                .as_array()
                .map(|a| a.iter().filter_map(|v| v.as_str()).map(|s| s.parse::<AccessItem>()).collect())
                .unwrap_or_else(|| Ok(Vec::new()));
            match items {
                Ok(items) => sup.set_grants(name, &items).map(|_| json!({"ok": true})),
                Err(reason) => return error(400, &reason),
            }
        }
        ("DELETE", ["apps", name]) => {
            let keep = query.iter().any(|(k, v)| k == "keep_data" && v == "true");
            sup.remove(name, keep).map(|_| json!({"ok": true}))
        }
        ("GET", ["apps", name, "log"]) => {
            let lines = query.iter().find(|(k, _)| k == "lines").and_then(|(_, v)| v.parse().ok()).unwrap_or(100usize);
            Ok(json!({"lines": sup.home().log_tail(name, lines.min(2000))}))
        }
        ("GET", ["settings"]) => sup.home().trusted_details().map(|details| {
            let ids: Vec<String> = details.iter().map(|d| d.key_id.clone()).collect();
            json!({
                "version": env!("CARGO_PKG_VERSION"),
                "aep_version": "2.9.0",
                "trusted": ids,
                "trusted_details": details,
                "official_publisher_key_id": crate::OFFICIAL_PUBLISHER_KEY_ID,
            })
        }),
        ("POST", ["trust"]) => sup.home().trust(&request.body).map(|id| {
            sup.emit_change("settings");
            json!({"key_id": id})
        }),
        // ---- BASEPLATE-202: Verified Official App Catalog (zero manual .pub upload)
        ("GET", ["catalog", "official"]) => Ok(crate::catalog::official_catalog_json(sup.home())),
        ("POST", ["catalog", "official", "stage"]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let app_id = body["id"].as_str().unwrap_or("").trim();
            if app_id.is_empty() {
                return error(400, "missing official catalog app id");
            }
            let (app, bytes) = match crate::catalog::fetch_verified_official_bundle(app_id) {
                Ok(pair) => pair,
                Err(e) => {
                    let msg = e.to_string();
                    let status = if msg.contains("unknown official catalog app id") {
                        404
                    } else {
                        403
                    };
                    return error(status, &msg);
                }
            };
            let source = app.filename.to_string();
            let size = bytes.len();
            sup.stage_pending_bundle(bytes, source.clone()).map(|m| {
                json!({
                    "id": app.id,
                    "name": m.name,
                    "version": m.version,
                    "publisher": m.publisher,
                    "key_id": m.key_id,
                    "size": size,
                    "source": source,
                    "verified_official": true,
                    "asked": asked_items(&m.access).iter().map(|i| json!({"item": item_code(i), "label": i.to_string()})).collect::<Vec<_>>(),
                    "nodelet": nodelet_json(m.nodelet.as_ref()),
                })
            })
        }
        ("GET", ["runspaces", "entitlement"]) => {
            crate::runspaces::load_entitlement(sup.home()).map(|st| json!(st))
        }
        ("POST", ["runspaces", "unlock"]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let code = body["activation_code"].as_str().unwrap_or("");
            let did = body["node_did"].as_str().unwrap_or("");
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            crate::runspaces::unlock_seat(sup.home(), code, did, now).map(|st| json!(st))
        }
        ("POST", ["runspaces", "refresh"]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let did = body["node_did"].as_str().unwrap_or("");
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            crate::runspaces::refresh_lease(sup.home(), did, now).map(|st| json!(st))
        }
        ("POST", ["runspaces", "seats", "revoke"]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let did = body["node_did"].as_str().unwrap_or("");
            crate::runspaces::revoke_seat(sup.home(), did).map(|st| json!(st))
        }
        ("GET", ["pam", "workspace"]) => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            crate::pam::load_workspace(sup.home(), now).map(|ws| json!(ws))
        }
        ("GET", ["pam", "entitlement"]) => {
            crate::pam::load_entitlement(sup.home()).map(|st| json!(st))
        }
        ("POST", ["pam", "unlock"]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let code = body["activation_code"].as_str().unwrap_or("");
            let did = body["node_did"].as_str().unwrap_or("");
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let res = crate::pam::unlock_seat(sup.home(), code, did, now)
                .and_then(|_| crate::pam::load_workspace(sup.home(), now))
                .map(|ws| json!(ws));
            if res.is_ok() {
                sup.emit_change("settings");
                sup.emit_change("ledgers");
            }
            res
        }
        ("POST", ["pam", "refresh"]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let did = body["node_did"].as_str().unwrap_or("");
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            crate::pam::refresh_lease(sup.home(), did, now)
                .and_then(|_| crate::pam::load_workspace(sup.home(), now))
                .map(|ws| json!(ws))
        }
        ("POST", ["pam", "seats", "revoke"]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let did = body["node_did"].as_str().unwrap_or("");
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            crate::pam::revoke_seat(sup.home(), did)
                .and_then(|_| crate::pam::load_workspace(sup.home(), now))
                .map(|ws| json!(ws))
        }
        ("POST", ["pam", "graph", "evaluate"]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let nodes: Vec<crate::pam::PamGraphNode> =
                serde_json::from_value(body["nodes"].clone()).unwrap_or_default();
            let edges: Vec<crate::pam::PamGraphEdge> =
                serde_json::from_value(body["edges"].clone()).unwrap_or_default();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            crate::pam::evaluate_blast_radius(sup.home(), nodes, edges, now)
                .and_then(|_| crate::pam::load_workspace(sup.home(), now))
                .map(|ws| json!(ws))
        }
        ("POST", ["pam", "principals", "cosign"]) => {
            let req: crate::pam::PamPrincipalCosignRequest =
                match serde_json::from_slice(&request.body) {
                    Ok(v) => v,
                    Err(e) => return error(400, &format!("invalid principal cosign JSON: {e}")),
                };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            crate::pam::cosign_principal(sup.home(), req, now)
                .and_then(|_| crate::pam::load_workspace(sup.home(), now))
                .map(|ws| json!(ws))
        }
        ("POST", ["pam", "principals", "revoke"]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let binding_id = body["binding_id"].as_str().unwrap_or("");
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            crate::pam::revoke_principal(sup.home(), binding_id, now)
                .and_then(|_| crate::pam::load_workspace(sup.home(), now))
                .map(|ws| json!(ws))
        }
        ("POST", ["pam", "escalate", "create"]) => {
            let req: crate::pam::PamEscalateCreateRequest =
                match serde_json::from_slice(&request.body) {
                    Ok(v) => v,
                    Err(e) => return error(400, &format!("invalid escalate create JSON: {e}")),
                };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            crate::pam::create_escalate_checkpoint(sup.home(), req, now)
                .and_then(|_| crate::pam::load_workspace(sup.home(), now))
                .map(|ws| json!(ws))
        }
        ("POST", ["pam", "escalate", "decide"]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let checkpoint_id = body["checkpoint_id"].as_str().unwrap_or("");
            let approver_id = body["approver_id"].as_str().unwrap_or("");
            let approve = body["approve"].as_bool().unwrap_or(false);
            let pinned_diff = body["dry_run_diff_sha256"].as_str().unwrap_or("");
            let note = body["note"].as_str();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            crate::pam::decide_escalate_checkpoint(
                sup.home(),
                checkpoint_id,
                approver_id,
                approve,
                pinned_diff,
                note,
                now,
            )
            .and_then(|_| crate::pam::load_workspace(sup.home(), now))
            .map(|ws| json!(ws))
        }
        ("POST", ["pam", "discover", "scan"]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let raw_path = body["target_path"].as_str().unwrap_or("").trim();
            let target_path = if raw_path.is_empty() {
                sup.home().root().to_path_buf()
            } else {
                std::path::PathBuf::from(raw_path)
            };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            crate::pam::run_local_discovery_scan(sup.home(), &target_path, now)
                .and_then(|_| crate::pam::load_workspace(sup.home(), now))
                .map(|ws| json!(ws))
        }
        ("GET", ["canvas", "snapshot"]) => crate::canvas::snapshot(sup),
        ("GET", ["topology"]) => {
            let want_gap = query
                .iter()
                .any(|(k, v)| k == "format" && v.eq_ignore_ascii_case("gap"));
            match crate::vgraph::topology_snapshot_from_supervisor(sup) {
                Ok(val) if want_gap => {
                    let body = val["gap_source"].as_str().unwrap_or("").as_bytes().to_vec();
                    return Response {
                        status: 200,
                        headers: vec![
                            Header {
                                name: "content-type".into(),
                                value: "text/plain; charset=utf-8".into(),
                            },
                            Header {
                                name: "cache-control".into(),
                                value: "no-store".into(),
                            },
                            Header {
                                name: "x-content-type-options".into(),
                                value: "nosniff".into(),
                            },
                        ],
                        body,
                    };
                }
                other => other,
            }
        }
        ("POST", ["canvas", "mood"]) => {
            let body: Value = serde_json::from_slice(&request.body).unwrap_or_else(|_| json!({}));
            let raw = body["mode"].as_str().unwrap_or("nominal").trim().to_lowercase();
            let mode = match raw.as_str() {
                "warning" | "warn" => crate::canvas::AmbientMood::Warning,
                "critical" | "crit" => crate::canvas::AmbientMood::Critical,
                "ci_green" | "verified" | "green" => crate::canvas::AmbientMood::CiGreen,
                _ => crate::canvas::AmbientMood::Nominal,
            };
            let ui = crate::canvas::load_ui_settings(sup.home()).unwrap_or_default();
            sup.set_test_mood(mode, &ui);
            crate::canvas::append_ledger(
                sup.home(),
                if matches!(mode, crate::canvas::AmbientMood::Warning | crate::canvas::AmbientMood::Critical) {
                    "DENY"
                } else {
                    "ADMIT"
                },
                11,
                "BASE NODE",
                "TEST MODE",
                &format!("Operator set ambient test mode to {}.", raw.to_uppercase()),
            );
            crate::canvas::snapshot(sup)
        }
        ("POST", ["canvas", "ci-green"]) => {
            let ui = crate::canvas::load_ui_settings(sup.home()).unwrap_or_default();
            sup.record_ci_green(ui.ci_green_hold_secs);
            crate::canvas::snapshot(sup)
        }
        ("POST", ["canvas", "invalidations"]) => {
            let body: Value = serde_json::from_slice(&request.body).unwrap_or_else(|_| json!({}));
            let count = body["count"].as_u64().unwrap_or(1).clamp(1, 200) as u32;
            sup.record_invalidations(count);
            crate::canvas::append_ledger(
                sup.home(),
                "DENY",
                8,
                "BASE NODE",
                "POLICY DENY",
                &format!("{count} validation invalidations recorded in rolling 60 s window."),
            );
            crate::canvas::snapshot(sup)
        }
        ("GET", ["ledger"]) | ("GET", ["ledgers"]) => crate::canvas::ledger_snapshot(sup),
        ("POST", ["ledgers"]) => {
            let body: Value = serde_json::from_slice(&request.body).unwrap_or_else(|_| json!({}));
            let name = body["name"].as_str().unwrap_or("");
            let kind = body["kind"].as_str().unwrap_or("evidence");
            let desc = body["description"].as_str().unwrap_or("");
            let res = crate::canvas::create_ledger(sup.home(), name, kind, desc);
            if res.is_ok() {
                crate::canvas::append_intent_ledger(
                    sup.home(),
                    "FULFILLED",
                    11,
                    "OPERATOR",
                    "CREATE LEDGER",
                    &format!("Created {} ledger '{}'.", kind, name),
                );
                sup.emit_change("ledgers");
            }
            res.map(|b| json!(b))
        }
        ("PUT", ["ledgers", id]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let res = crate::canvas::update_ledger(sup.home(), id, &body);
            if res.is_ok() {
                sup.emit_change("ledgers");
            }
            res.map(|b| json!(b))
        }
        ("DELETE", ["ledgers", id]) => {
            let res = crate::canvas::delete_ledger(sup.home(), id);
            if res.is_ok() {
                sup.emit_change("ledgers");
            }
            res.map(|_| json!({"ok": true}))
        }
        ("POST", ["ledgers", id, "entries"]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let res = crate::canvas::append_ledger_entry_by_id(sup.home(), id, &body);
            if res.is_ok() {
                sup.emit_change("ledgers");
            }
            res.map(|b| json!(b))
        }
        ("GET", ["agentmesh"]) => crate::canvas::agentmesh_snapshot(sup.home()),
        ("POST", ["agentmesh", "mint"]) => {
            let body: Value = serde_json::from_slice(&request.body).unwrap_or_else(|_| json!({}));
            let name = body["name"].as_str().unwrap_or("");
            let kind = body["issuance_kind"].as_str().unwrap_or("LocalX509");
            let bound = body["bound_ede"].as_str().unwrap_or("");
            let res = crate::canvas::mint_agent_identity(sup.home(), name, kind, bound);
            if let Ok(ref minted) = res {
                crate::canvas::append_intent_ledger(
                    sup.home(),
                    "FULFILLED",
                    11,
                    "AGENTMESH",
                    "MINT IDENTITY",
                    &format!("Minted {} identity {} ({}).", minted.issuance_kind, minted.name, minted.did),
                );
                crate::canvas::append_ledger(
                    sup.home(),
                    "ADMIT",
                    11,
                    &format!("AGENTMESH / {}", minted.name),
                    "IDENTITY MINT",
                    &format!("Issued {} cert {}", minted.issuance_kind, minted.cert_fingerprint),
                );
                sup.emit_change("agentmesh");
            }
            res.map(|a| json!(a))
        }
        ("PUT", ["agentmesh", id]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let res = crate::canvas::update_agent_identity(sup.home(), id, &body);
            if res.is_ok() {
                sup.emit_change("agentmesh");
            }
            res.map(|a| json!(a))
        }
        ("POST", ["agentmesh", id, "rotate"]) => {
            let res = crate::canvas::rotate_agent_identity(sup.home(), id);
            if let Ok(ref rotated) = res {
                crate::canvas::append_ledger(
                    sup.home(),
                    "ADMIT",
                    11,
                    &format!("AGENTMESH / {}", rotated.name),
                    "CERT ROTATE",
                    &format!("Rotated cert fingerprint to {}", rotated.cert_fingerprint),
                );
                sup.emit_change("agentmesh");
            }
            res.map(|a| json!(a))
        }
        ("POST", ["agentmesh", id, "revoke"]) => {
            let res = crate::canvas::revoke_agent_identity(sup.home(), id);
            if let Ok(ref rev) = res {
                crate::canvas::append_ledger(
                    sup.home(),
                    "DENY",
                    11,
                    &format!("AGENTMESH / {}", rev.name),
                    "CERT REVOKE",
                    &format!("Revoked AgentMesh identity {}", rev.did),
                );
                sup.emit_change("agentmesh");
            }
            res.map(|a| json!(a))
        }
        ("DELETE", ["agentmesh", id]) => {
            let res = crate::canvas::delete_agent_identity(sup.home(), id);
            if res.is_ok() {
                sup.emit_change("agentmesh");
            }
            res.map(|_| json!({"ok": true}))
        }
        ("GET", ["agent-platform"]) => crate::canvas::agent_platform_snapshot(sup.home()),
        ("GET", ["aep", "scenegraph"]) => crate::aep::scenegraph_snapshot(sup.home()),
        ("POST", ["aep", "register"]) => {
            let body: Value = serde_json::from_slice(&request.body).unwrap_or_else(|_| json!({}));
            let mut ids: Vec<String> = Vec::new();
            if let Some(one) = body["id"].as_str() {
                ids.push(one.to_string());
            }
            if let Some(arr) = body["ids"].as_array() {
                for v in arr {
                    if let Some(s) = v.as_str() {
                        ids.push(s.to_string());
                    }
                }
            }
            crate::aep::register_live_ids(sup.home(), &ids)
        }
        ("POST", ["aep", "scenegraph", "mutate"]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let op = body["op"].as_str().unwrap_or("mutate");
            let actor = body["actor"].as_str().unwrap_or("ai-agent");
            let res = crate::aep::mutate_scenegraph(sup.home(), &body);
            if res.is_ok() {
                crate::canvas::append_intent_ledger(
                    sup.home(),
                    "FULFILLED",
                    11,
                    actor,
                    "SCENEGRAPH MUTATE",
                    &format!("Applied AEP Scenegraph op '{op}'."),
                );
                crate::canvas::append_ledger(
                    sup.home(),
                    "ADMIT",
                    11,
                    actor,
                    "SCENEGRAPH MUTATE",
                    &format!("Admitted live AEP Scenegraph mutation '{op}'."),
                );
                sup.emit_change("scenegraph");
            }
            res
        }
        ("POST", ["aep", "scenegraph", "reset"]) => {
            let res = crate::aep::reset_scenegraph(sup.home());
            if res.is_ok() {
                crate::canvas::append_intent_ledger(
                    sup.home(),
                    "FULFILLED",
                    11,
                    "OPERATOR",
                    "SCENEGRAPH RESET",
                    "Restored AEP Scenegraph overrides to default layout.",
                );
                sup.emit_change("scenegraph");
            }
            res
        }
        ("GET", ["settings", "ui"]) => {
            crate::canvas::load_ui_settings(sup.home()).map(|cfg| json!(cfg))
        }
        ("PUT", ["settings", "ui"]) => {
            let cfg: crate::canvas::UiSettings = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let saved = crate::canvas::save_ui_settings(sup.home(), cfg);
            if saved.is_ok() {
                sup.emit_change("settings");
            }
            saved.map(|c| json!(c))
        }
        ("GET", ["settings", "basenode"]) => {
            crate::canvas::load_basenode_settings(sup.home()).map(|cfg| json!(cfg))
        }
        ("GET", ["wasm-kernel"]) => crate::canvas::wasm_kernel_status(sup.home()),
        ("PUT", ["settings", "basenode"]) => {
            let cfg: crate::canvas::BaseNodeSettings = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let saved = crate::canvas::save_basenode_settings(sup.home(), cfg);
            if saved.is_ok() {
                sup.emit_change("settings");
            }
            saved.map(|c| json!(c))
        }
        ("GET", ["chats"]) => crate::canvas::load_chats(sup.home()).map(|list| json!(list)),
        ("POST", ["chats"]) => {
            let body: Value = serde_json::from_slice(&request.body).unwrap_or_else(|_| json!({}));
            let target = body["target"].as_str().unwrap_or("");
            let subtitle = body["subtitle"].as_str().unwrap_or("");
            let res = crate::canvas::create_chat(sup.home(), target, subtitle);
            if res.is_ok() {
                sup.emit_change("chats");
            }
            res.map(|w| json!(w))
        }
        ("PUT", ["chats", id]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let res = crate::canvas::update_chat(sup.home(), id, &body);
            if res.is_ok() {
                sup.emit_change("chats");
            }
            res.map(|w| json!(w))
        }
        ("DELETE", ["chats", id]) => {
            let res = crate::canvas::delete_chat(sup.home(), id);
            if res.is_ok() {
                sup.emit_change("chats");
            }
            res.map(|_| json!({"ok": true}))
        }
        ("POST", ["chats", id, "messages"]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let text = body["text"].as_str().unwrap_or("");
            let res = crate::canvas::append_chat_message(sup, id, text);
            if res.is_ok() {
                sup.emit_change("chats");
            }
            res.map(|w| json!(w))
        }
        ("GET", ["walls"]) => crate::canvas::load_walls(sup.home()).map(|list| json!(list)),
        ("POST", ["walls"]) => {
            let body: Value = serde_json::from_slice(&request.body).unwrap_or_else(|_| json!({}));
            let name = body["name"].as_str().unwrap_or("");
            let rule = body["rule"].as_str().unwrap_or("");
            let kind = body["kind"].as_str().unwrap_or("wasm_extension");
            let res = crate::canvas::add_wall_with_kind(sup.home(), name, rule, kind);
            if res.is_ok() {
                sup.emit_change("walls");
            }
            res.map(|w| json!(w))
        }
        ("PUT", ["walls", id]) => match id.parse::<u32>() {
            Ok(num) => {
                let body: Value = match serde_json::from_slice(&request.body) {
                    Ok(v) => v,
                    Err(_) => return error(400, "the body is no JSON"),
                };
                let res = crate::canvas::update_wall(sup.home(), num, &body);
                if res.is_ok() {
                    sup.emit_change("walls");
                }
                res.map(|w| json!(w))
            }
            Err(_) => return error(404, "not found"),
        },
        ("DELETE", ["walls", id]) => match id.parse::<u32>() {
            Ok(num) => {
                let res = crate::canvas::delete_wall(sup.home(), num);
                if res.is_ok() {
                    sup.emit_change("walls");
                }
                res.map(|_| json!({"ok": true}))
            }
            Err(_) => return error(404, "not found"),
        },
        ("GET", ["gateway"]) => crate::canvas::gateway_public_json(sup.home()),
        ("PUT", ["gateway"]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let res = crate::canvas::update_gateway_routing(sup.home(), &body);
            if res.is_ok() {
                sup.emit_change("gateway");
            }
            res
        }
        ("POST", ["gateway", "providers"]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let res = crate::canvas::upsert_gateway_provider(sup.home(), &body);
            if res.is_ok() {
                sup.emit_change("gateway");
            }
            res
        }
        ("DELETE", ["gateway", "providers", id]) => {
            let res = crate::canvas::delete_gateway_provider(sup.home(), id);
            if res.is_ok() {
                sup.emit_change("gateway");
            }
            res
        }
        ("POST", ["gateway", "test"]) => {
            let body: Value = serde_json::from_slice(&request.body).unwrap_or_else(|_| json!({}));
            crate::canvas::test_gateway_provider(sup.home(), &body)
        }
        ("GET", ["workspaces"]) => {
            crate::canvas::load_workspaces(sup.home()).map(|list| json!(list))
        }
        ("POST", ["workspaces"]) => {
            let body: Value = serde_json::from_slice(&request.body).unwrap_or_else(|_| json!({}));
            let name = body["name"].as_str().unwrap_or("");
            let lane = body["lane"].as_str().unwrap_or("dev");
            let res = crate::canvas::create_workspace(sup.home(), name, lane);
            if res.is_ok() {
                sup.emit_change("workspaces");
            }
            res.map(|w| json!(w))
        }
        ("PUT", ["workspaces", id]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let res = crate::canvas::update_workspace(sup.home(), id, &body);
            if res.is_ok() {
                sup.emit_change("workspaces");
            }
            res.map(|w| json!(w))
        }
        ("POST", ["workspaces", id, "components"]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let res = crate::canvas::add_workspace_component(sup.home(), id, &body);
            if res.is_ok() {
                sup.emit_change("workspaces");
            }
            res.map(|w| json!(w))
        }
        ("PUT", ["workspaces", id, "components", cid]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let res = crate::canvas::update_workspace_component(sup.home(), id, cid, &body);
            if res.is_ok() {
                sup.emit_change("workspaces");
            }
            res.map(|w| json!(w))
        }
        ("POST", ["workspaces", id, "components", cid, "action"]) => {
            let body: Value = serde_json::from_slice(&request.body).unwrap_or_else(|_| json!({}));
            let action = body["action"].as_str().unwrap_or("");
            let res = crate::canvas::run_workspace_component_action(sup, id, cid, action);
            if res.is_ok() {
                sup.emit_change("workspaces");
            }
            res.map(|w| json!(w))
        }
        ("DELETE", ["workspaces", id, "components", cid]) => {
            let res = crate::canvas::delete_workspace_component(sup.home(), id, cid);
            if res.is_ok() {
                sup.emit_change("workspaces");
            }
            res.map(|w| json!(w))
        }
        ("POST", ["workspaces", id, "verify"]) => {
            let res = crate::canvas::verify_workspace(sup, id);
            if res.is_ok() {
                sup.emit_change("workspaces");
            }
            res.map(|w| json!(w))
        }
        ("DELETE", ["workspaces", id]) => {
            let res = crate::canvas::delete_workspace(sup.home(), id);
            if res.is_ok() {
                sup.emit_change("workspaces");
            }
            res.map(|_| json!({"ok": true}))
        }
        // ---- BASEPLATE-200: Connect AEP System bridge (local loopback + verified TLS remote)
        ("GET", ["aep-bridge"]) => crate::bridge::bridge_status_json(sup.home()),
        ("POST", ["aep-bridge"]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let res = crate::bridge::save_bridge_json(sup.home(), &body);
            if res.is_ok() {
                sup.emit_change("canvas");
            }
            res
        }
        ("POST", ["aep-bridge", "test"]) => {
            let body: Value = serde_json::from_slice(&request.body).unwrap_or_else(|_| json!({}));
            crate::bridge::test_bridge_json(sup.home(), &body)
        }
        ("POST", ["aep-bridge", "disconnect"]) => {
            let res = crate::bridge::disconnect_bridge_json(sup.home());
            if res.is_ok() {
                sup.emit_change("canvas");
            }
            res
        }
        // ---- BASEPLATE-080: 6-column System Canvas connectors and EDE output targets
        ("GET", ["canvas", "connectors"]) => {
            crate::shell_api::load_connectors(sup.home()).map(|list| json!(list))
        }
        ("POST", ["canvas", "connectors"]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let res = crate::shell_api::upsert_connector(sup.home(), &body);
            if res.is_ok() {
                sup.emit_change("canvas");
            }
            res.map(|c| json!(c))
        }
        ("PUT", ["canvas", "connectors", id]) => {
            let mut body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            if let Some(obj) = body.as_object_mut() {
                obj.insert("id".to_string(), json!(id));
            }
            let res = crate::shell_api::upsert_connector(sup.home(), &body);
            if res.is_ok() {
                sup.emit_change("canvas");
            }
            res.map(|c| json!(c))
        }
        ("DELETE", ["canvas", "connectors", id]) => {
            let res = crate::shell_api::delete_connector(sup.home(), id);
            if res.is_ok() {
                sup.emit_change("canvas");
            }
            res.map(|_| json!({"ok": true}))
        }
        ("GET", ["canvas", "outputs"]) => {
            crate::shell_api::load_outputs(sup.home()).map(|list| json!(list))
        }
        ("POST", ["canvas", "outputs"]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let res = crate::shell_api::upsert_output(sup.home(), &body);
            if res.is_ok() {
                sup.emit_change("canvas");
            }
            res.map(|o| json!(o))
        }
        ("PUT", ["canvas", "outputs", id]) => {
            let mut body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            if let Some(obj) = body.as_object_mut() {
                obj.insert("id".to_string(), json!(id));
            }
            let res = crate::shell_api::upsert_output(sup.home(), &body);
            if res.is_ok() {
                sup.emit_change("canvas");
            }
            res.map(|o| json!(o))
        }
        ("DELETE", ["canvas", "outputs", id]) => {
            let res = crate::shell_api::delete_output(sup.home(), id);
            if res.is_ok() {
                sup.emit_change("canvas");
            }
            res.map(|_| json!({"ok": true}))
        }
        // ---- BASEPLATE-090: Split-pane Workspace stream, Undo rollback and RO/RW mounts
        ("GET", ["workspaces", id, "stream"]) => {
            crate::shell_api::workspace_stream(sup.home(), id).map(|list| json!(list))
        }
        ("POST", ["workspaces", id, "stream"]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let text = body["text"].as_str().unwrap_or("");
            let res = crate::shell_api::post_workspace_message(sup, id, text);
            if res.is_ok() {
                sup.emit_change("workspaces");
            }
            res.map(|list| json!(list))
        }
        ("GET", ["workspaces", id, "checkpoints"]) => {
            crate::shell_api::list_workspace_checkpoints(sup.home(), id)
        }
        ("POST", ["workspaces", id, "rollback", seq_str]) => match seq_str.parse::<u64>() {
            Ok(seq) => {
                let res = crate::shell_api::rollback_workspace_checkpoint(sup, id, seq);
                if res.is_ok() {
                    sup.emit_change("workspaces");
                    sup.emit_change("ledgers");
                }
                res
            }
            Err(_) => return error(400, "invalid checkpoint sequence"),
        },
        ("GET", ["workspaces", id, "mounts"]) => {
            crate::shell_api::list_workspace_mounts(sup.home(), id)
        }
        ("POST", ["workspaces", id, "mounts"]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let res = crate::shell_api::add_workspace_mount(sup.home(), id, &body);
            if res.is_ok() {
                sup.emit_change("workspaces");
            }
            res
        }
        ("PUT", ["workspaces", id, "mounts", mid]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let res = crate::shell_api::update_workspace_mount(sup.home(), id, mid, &body);
            if res.is_ok() {
                sup.emit_change("workspaces");
            }
            res
        }
        ("DELETE", ["workspaces", id, "mounts", mid]) => {
            let res = crate::shell_api::delete_workspace_mount(sup.home(), id, mid);
            if res.is_ok() {
                sup.emit_change("workspaces");
            }
            res
        }
        // ---- BASEPLATE-100: Routines & Skill Quarantine loopback bridge
        ("GET", ["routines"]) => crate::shell_api::routines_snapshot(sup.home()),
        ("POST", ["routines"]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let res = crate::shell_api::create_routine(sup.home(), &body);
            if res.is_ok() {
                sup.emit_change("routines");
            }
            res.map(|r| json!(r))
        }
        ("PUT", ["routines", id]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let res = crate::shell_api::update_routine(sup.home(), id, &body);
            if res.is_ok() {
                sup.emit_change("routines");
            }
            res.map(|r| json!(r))
        }
        ("POST", ["routines", id, "run"]) => {
            let res = crate::shell_api::run_routine(sup.home(), id);
            if res.is_ok() {
                sup.emit_change("routines");
                sup.emit_change("ledgers");
            }
            res.map(|r| json!(r))
        }
        ("DELETE", ["routines", id]) => {
            let res = crate::shell_api::delete_routine(sup.home(), id);
            if res.is_ok() {
                sup.emit_change("routines");
            }
            res.map(|_| json!({"ok": true}))
        }
        ("GET", ["quarantine"]) => {
            crate::shell_api::load_quarantine(sup.home()).map(|list| json!(list))
        }
        ("POST", ["quarantine"]) => {
            let body: Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => return error(400, "the body is no JSON"),
            };
            let res = crate::shell_api::stage_quarantine(sup.home(), &body);
            if res.is_ok() {
                sup.emit_change("routines");
            }
            res.map(|q| json!(q))
        }
        ("POST", ["quarantine", id, "keep"]) => {
            let res = crate::shell_api::decide_quarantine(sup.home(), id, true);
            if res.is_ok() {
                sup.emit_change("routines");
                sup.emit_change("ledgers");
            }
            res.map(|q| json!(q))
        }
        ("POST", ["quarantine", id, "reject"]) => {
            let res = crate::shell_api::decide_quarantine(sup.home(), id, false);
            if res.is_ok() {
                sup.emit_change("routines");
                sup.emit_change("ledgers");
            }
            res.map(|q| json!(q))
        }
        // ---- BASEPLATE-110: Zero-relay Mobile Companion QR pairing & instant revoke
        ("GET", ["pairing", "devices"]) => crate::shell_api::pairing_snapshot(sup.home()),
        ("POST", ["pairing", "qr"]) => {
            let res = crate::shell_api::issue_pairing_qr(sup.home());
            if res.is_ok() {
                sup.emit_change("settings");
            }
            res
        }
        ("POST", ["pairing", "devices"]) => {
            let body: Value = serde_json::from_slice(&request.body).unwrap_or_else(|_| json!({}));
            let res = crate::shell_api::complete_pairing(sup.home(), &body);
            if res.is_ok() {
                sup.emit_change("settings");
            }
            res
        }
        ("POST", ["pairing", "devices", id, "revoke"]) => {
            let res = crate::shell_api::revoke_paired_device(sup.home(), id);
            if res.is_ok() {
                sup.emit_change("settings");
                sup.emit_change("ledgers");
            }
            res
        }
        ("DELETE", ["pairing", "devices", id]) => {
            let res = crate::shell_api::delete_paired_device(sup.home(), id);
            if res.is_ok() {
                sup.emit_change("settings");
            }
            res
        }
        // ---- NLA Fa Account, Billing & Paid Capabilities
        ("GET", ["account"]) => crate::shell_api::account_snapshot(sup.home()),
        ("PUT", ["account"]) => {
            let body: Value = serde_json::from_slice(&request.body).unwrap_or_else(|_| json!({}));
            let res = crate::shell_api::update_account(sup.home(), &body);
            if res.is_ok() {
                sup.emit_change("settings");
                sup.emit_change("ledgers");
            }
            res
        }
        ("POST", ["account", "unlock"]) => {
            let body: Value = serde_json::from_slice(&request.body).unwrap_or_else(|_| json!({}));
            let res = crate::shell_api::unlock_fa_capability(sup.home(), &body);
            if res.is_ok() {
                sup.emit_change("settings");
                sup.emit_change("canvas");
                sup.emit_change("ledgers");
            }
            res
        }
        ("POST", ["account", "capabilities", id, "revoke"]) => {
            let res = crate::shell_api::revoke_fa_capability(sup.home(), id);
            if res.is_ok() {
                sup.emit_change("settings");
                sup.emit_change("canvas");
                sup.emit_change("ledgers");
            }
            res
        }
        ("POST", ["account", "refresh-leases"]) => {
            let res = crate::shell_api::refresh_fa_leases(sup.home());
            if res.is_ok() {
                sup.emit_change("settings");
                sup.emit_change("canvas");
                sup.emit_change("ledgers");
            }
            res
        }
        ("POST", ["account", "billing-portal"]) => {
            crate::shell_api::billing_portal_handoff(sup.home())
        }
        _ => return error(404, "not found"),
    };
    match result {
        Ok(value) => json_response(200, &value),
        Err(e) => error(status_of(&e), &e.to_string()),
    }
}

fn status_of(e: &CoreError) -> u16 {
    match e {
        CoreError::NotAdded(_) => 404,
        CoreError::AlreadyAdded(_) => 409,
        CoreError::Bundle(_) | CoreError::AccessNotGranted(_) => 422,
        CoreError::Component(_) | CoreError::Io(_) => 500,
    }
}

fn item_code(item: &AccessItem) -> String {
    match item {
        AccessItem::Folder(f) => format!("folder:{f}"),
        AccessItem::Port(p) => format!("port:{p}"),
        AccessItem::Egress(h) => format!("egress:{h}"),
    }
}

fn nodelet_json(nodelet: Option<&baseplate_bundle::NodeletMetadata>) -> Value {
    match nodelet {
        Some(n) => json!({
            "namespace": n.namespace,
            "verbs": n.verbs,
            "active_verb_count": n.verbs.len(),
            "egress_hosts": n.egress_hosts,
            "mcp_transport": n.mcp_transport.as_str(),
        }),
        None => Value::Null,
    }
}

fn app_json(status: &AppStatus) -> Value {
    let e = &status.entry;
    let asked = asked_items(&e.asked);
    json!({
        "name": e.name,
        "version": e.version,
        "publisher": e.publisher,
        "key_id": e.key_id,
        "state": status.state.word(),
        "reason": match &status.state { crate::supervisor::AppState::Failed(r) => Some(r.clone()), _ => None },
        "port": e.grants.port,
        "nodelet": nodelet_json(e.nodelet.as_ref()),
        "access": asked.iter().map(|i| {
            let granted = match i {
                AccessItem::Folder(f) => e.grants.folders.contains(f),
                AccessItem::Port(p) => e.grants.port == Some(*p),
                AccessItem::Egress(h) => e.grants.egress.contains(h),
            };
            json!({"item": item_code(i), "label": i.to_string(), "granted": granted})
        }).collect::<Vec<_>>(),
        "stats": {
            "requests": status.stats.requests,
            "denied": status.stats.denied,
            "busy_nanos": status.stats.busy_nanos,
            "peak_memory": status.stats.peak_memory,
            "uptime_secs": status.uptime_secs,
        },
    })
}

fn json_response(status: u16, value: &Value) -> Response {
    Response {
        status,
        headers: vec![
            Header {
                name: "content-type".into(),
                value: "application/json".into(),
            },
            Header {
                name: "cache-control".into(),
                value: "no-store".into(),
            },
        ],
        body: serde_json::to_vec(value).unwrap_or_default(),
    }
}

fn error(status: u16, message: &str) -> Response {
    json_response(status, &json!({"error": message}))
}

/// Server sent events: one `change` event per change, a comment every 15 seconds.
fn events(sup: &Arc<Supervisor>, mut stream: TcpStream, stop: &AtomicBool) {
    let rx = sup.subscribe();
    let head = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncache-control: no-store\r\nconnection: keep-alive\r\n\r\n";
    if stream
        .write_all(head.as_bytes())
        .and_then(|_| stream.write_all(b": open\n\n"))
        .is_err()
    {
        return;
    }
    while !stop.load(Ordering::SeqCst) {
        let received = rx.recv_timeout(Duration::from_secs(15));
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let chunk = match received {
            Ok(what) => format!("event: change\ndata: {what}\n\n"),
            Err(RecvTimeoutError::Timeout) => ": keep\n\n".to_string(),
            Err(RecvTimeoutError::Disconnected) => return,
        };
        if stream
            .write_all(chunk.as_bytes())
            .and_then(|_| stream.flush())
            .is_err()
        {
            return;
        }
    }
}
