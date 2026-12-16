//! Runtime transport adapters for `aep-nodelet run --transport stdio|http`.
//!
//! Streamable-HTTP supports automatic local AgentMesh TLS via `--tls-dir <dir>` with
//! strict DENY on miss for missing, unreadable, world-readable, mismatched or expired
//! certificate material. Non-loopback binds refuse startup unless `--tls-dir` is supplied.

#![forbid(unsafe_code)]

use crate::service::{self, LoadedServerTls};
use crate::wasm_runtime::{
    build_wasm_backed_nodelet, load_verified_wasm_artifact, WasmArtifactSpec,
};
use crate::CliError;
use aep_nodelet_ext::prelude::*;
use aep_nodelet_ext::sha256_hex;
use rustls::{ServerConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;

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
            Ok(format!("{{\"key\":\"{key}\",\"governed\":true}}"))
        },
    );

    Nodelet::try_new(namespace)
        .map_err(|e| CliError::Validation(e.to_string()))?
        .tool(greet_tool)
        .resource(cfg_res)
        .middleware(RateLimitMiddleware::new(32, 1_000))
        .middleware(SanitizeMiddleware::new(true))
        .middleware(AdmitWallMiddleware::new(|_| Ok(())))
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
    let bound = listener.local_addr()?.to_string();

    if let Some(ref ready_path) = cfg.ready_file {
        if let Some(parent) = ready_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(ready_path, format!("{bound}\n"))?;
    }

    let mut served: usize = 0;

    for stream_res in listener.incoming() {
        let mut tcp = stream_res?;
        served = served.saturating_add(1);
        if let Some(ref tls) = loaded_tls {
            let conn = ServerConnection::new(tls.config.clone()).map_err(|e| {
                CliError::Validation(format!("AgentMesh TLS server connection setup failed: {e}"))
            })?;
            let mut tls_stream = StreamOwned::new(conn, tcp);
            serve_single_http_stream(&mut tls_stream, &mut nodelet, &host, served, true)?;
            tls_stream.conn.send_close_notify();
            let _ = tls_stream.flush();
        } else {
            serve_single_http_stream(&mut tcp, &mut nodelet, &host, served, false)?;
        }

        if cfg.max_requests.is_some_and(|limit| served >= limit) {
            break;
        }
    }

    Ok(HttpRunSummary {
        bound,
        tls_enabled: loaded_tls.is_some(),
        tls_spiffe_uri: loaded_tls.as_ref().map(|t| t.spiffe_uri.clone()),
        tls_cert_fingerprint_sha256: loaded_tls
            .as_ref()
            .map(|t| t.cert_fingerprint_sha256.clone()),
        served_requests: served,
    })
}

fn serve_single_http_stream<S: Read + Write>(
    stream: &mut S,
    nodelet: &mut ComposedNodelet,
    host: &ReferenceHost,
    served: usize,
    tls_enabled: bool,
) -> Result<(), CliError> {
    let body = read_http_body(stream)?;
    let state_hash = sha256_hex(format!("http-state-{served}").as_bytes());
    let req = AirlockRequest::new(
        if tls_enabled {
            "streamable-http"
        } else {
            "http"
        },
        "http-cli-session",
        "did:aep:http-caller",
        "default",
        "ready",
        state_hash,
        (served as u64).saturating_mul(1_000),
        body,
    );
    let resp = nodelet.handle_frame(&req, host);
    let status_text = match resp.status_code {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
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

fn read_http_body<R: Read>(stream: &mut R) -> Result<String, CliError> {
    let mut reader = BufReader::new(stream);
    let mut content_length: usize = 0;
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().unwrap_or(0);
            }
        }
    }
    let bounded = content_length.min(1_048_576);
    let mut buf = vec![0u8; bounded];
    reader.read_exact(&mut buf)?;
    String::from_utf8(buf).map_err(|_| CliError::Validation("HTTP body must be UTF-8".to_string()))
}
