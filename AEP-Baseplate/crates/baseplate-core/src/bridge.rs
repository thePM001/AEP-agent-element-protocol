//! Persistent AEP Base Node connection bridge (BASEPLATE-200).
//!
//! Supports:
//! 1. Automatic or custom local loopback AEP Base Node (`127.0.0.1:<port>` or `[::1]:<port>`),
//!    including SSH port-forwarded connections.
//! 2. Remote Linux or Tailscale AEP Base Node over verified TLS 1.2/1.3 (`https://...`) using
//!    `rustls` (`ring`) + Mozilla WebPKI root CAs plus optional custom CA PEM file (`O_NOFOLLOW`),
//!    optional bearer token (zeroized on drop, masked in every API response) and strict SSRF
//!    blocking (cloud metadata `169.254.0.0/16`, link-local `fe80::/10`, unspecified addresses
//!    and plain non-loopback `http://` all return `DENY on miss`).

use std::io::{Cursor, ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::{read_to_string_nofollow, write_atomic_mode, CoreError, Home};

pub const DEFAULT_LOCAL_ADDR: &str = "127.0.0.1:7800";
pub const MODE_AUTO_LOCAL: &str = "auto_local";
pub const MODE_LOCAL_PORT: &str = "local_port";
pub const MODE_REMOTE_HTTPS: &str = "remote_https";

const MAX_BRIDGE_RESPONSE_BYTES: u64 = 256 * 1024;
const MAX_CA_PEM_BYTES: u64 = 1024 * 1024;
const LOCAL_TIMEOUT_MS: u64 = 300;
const REMOTE_TIMEOUT_MS: u64 = 2500;
const DEFAULT_CACHE_TTL_MS: u64 = 2000;

/// Persistent AEP Base Node bridge settings stored at `<home>/aep-bridge.json`.
#[derive(Debug, Clone)]
pub struct AepBridgeConfig {
    pub mode: String,
    pub local_addr: String,
    pub remote_url: String,
    pub bearer_token: Zeroizing<String>,
    pub ca_pem_path: String,
}

impl Default for AepBridgeConfig {
    fn default() -> Self {
        Self {
            mode: MODE_AUTO_LOCAL.to_string(),
            local_addr: DEFAULT_LOCAL_ADDR.to_string(),
            remote_url: String::new(),
            bearer_token: Zeroizing::new(String::new()),
            ca_pem_path: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DiskBridgeConfig {
    #[serde(default = "default_mode")]
    mode: String,
    #[serde(default = "default_local_addr")]
    local_addr: String,
    #[serde(default)]
    remote_url: String,
    #[serde(default)]
    bearer_token: String,
    #[serde(default)]
    ca_pem_path: String,
}

fn default_mode() -> String {
    MODE_AUTO_LOCAL.to_string()
}

fn default_local_addr() -> String {
    DEFAULT_LOCAL_ADDR.to_string()
}

/// Result of probing the configured AEP Base Node `/health` endpoint.
#[derive(Debug, Clone, Default)]
pub struct BridgeProbeResult {
    pub ebn_connected: bool,
    pub mode: String,
    pub endpoint: String,
    pub ebn_product: String,
    pub ebn_pulse_ms: u32,
    pub ebn_ledger_entries: u64,
    pub ebn_pipelines: u64,
    pub ebn_stages: u64,
    pub last_error: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRemoteUrl {
    pub host: String,
    pub port: u16,
    pub base_path: String,
    pub host_header: String,
    pub normalized_url: String,
}

impl AepBridgeConfig {
    /// Return a safe public JSON view with zero plaintext bearer token disclosure.
    pub fn public_json(&self) -> Value {
        let token_present = !self.bearer_token.is_empty();
        let token_hint = mask_token(&self.bearer_token);
        json!({
            "mode": self.mode,
            "local_addr": self.local_addr,
            "remote_url": self.remote_url,
            "ca_pem_path": self.ca_pem_path,
            "token_present": token_present,
            "token_hint": token_hint,
            "active_endpoint": self.active_endpoint(),
        })
    }

    pub fn active_endpoint(&self) -> String {
        if self.mode == MODE_REMOTE_HTTPS && !self.remote_url.is_empty() {
            self.remote_url.clone()
        } else if !self.local_addr.is_empty() {
            format!("http://{}", self.local_addr)
        } else {
            format!("http://{DEFAULT_LOCAL_ADDR}")
        }
    }

    fn cache_key(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}",
            self.mode,
            self.local_addr,
            self.remote_url,
            self.ca_pem_path,
            !self.bearer_token.is_empty()
        )
    }

    /// Validate all fields strictly (`DENY on miss` on insecure remote HTTP, SSRF metadata hosts
    /// or control-character injection).
    pub fn validate(&self) -> Result<(), CoreError> {
        match self.mode.as_str() {
            MODE_AUTO_LOCAL | MODE_LOCAL_PORT => {
                validate_local_addr(&self.local_addr).map_err(CoreError::Io)?;
            }
            MODE_REMOTE_HTTPS => {
                if self.remote_url.trim().is_empty() {
                    return Err(CoreError::Io(
                        "Remote AEP Base Node HTTPS URL is required (DENY on miss)".into(),
                    ));
                }
                parse_remote_https_url(&self.remote_url).map_err(CoreError::Io)?;
                if !self.ca_pem_path.trim().is_empty() {
                    validate_ca_pem_path(&self.ca_pem_path).map_err(CoreError::Io)?;
                }
            }
            other => {
                return Err(CoreError::Io(format!(
                    "Unsupported AEP bridge mode {other:?} (DENY on miss)"
                )));
            }
        }
        validate_bearer_token(&self.bearer_token).map_err(CoreError::Io)?;
        Ok(())
    }
}

fn mask_token(tok: &str) -> String {
    if tok.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = tok.chars().collect();
    if chars.len() >= 8 {
        let tail: String = chars[chars.len() - 4..].iter().collect();
        format!("...{tail}")
    } else {
        "saved".to_string()
    }
}

fn bridge_config_path(home: &Home) -> PathBuf {
    home.root().join("aep-bridge.json")
}

/// Load saved AEP Base Node bridge configuration, falling back to `auto_local` on miss.
pub fn load_bridge_config(home: &Home) -> Result<AepBridgeConfig, CoreError> {
    let path = bridge_config_path(home);
    if !path.is_file() {
        return Ok(AepBridgeConfig::default());
    }
    let raw = read_to_string_nofollow(&path, 64 * 1024)
        .map_err(|e| CoreError::Io(format!("reading aep-bridge.json: {e}")))?;
    let mut disk: DiskBridgeConfig = serde_json::from_str(&raw)
        .map_err(|e| CoreError::Io(format!("parsing aep-bridge.json: {e}")))?;
    let tok = std::mem::take(&mut disk.bearer_token);
    let cfg = AepBridgeConfig {
        mode: if disk.mode.is_empty() {
            MODE_AUTO_LOCAL.to_string()
        } else {
            disk.mode
        },
        local_addr: if disk.local_addr.is_empty() {
            DEFAULT_LOCAL_ADDR.to_string()
        } else {
            disk.local_addr
        },
        remote_url: disk.remote_url,
        bearer_token: Zeroizing::new(tok),
        ca_pem_path: disk.ca_pem_path,
    };
    Ok(cfg)
}

/// Atomically persist validated AEP Base Node bridge configuration with mode `0600` on Unix.
pub fn save_bridge_config(home: &Home, cfg: &AepBridgeConfig) -> Result<(), CoreError> {
    cfg.validate()?;
    let disk = DiskBridgeConfig {
        mode: cfg.mode.clone(),
        local_addr: cfg.local_addr.clone(),
        remote_url: cfg.remote_url.clone(),
        bearer_token: cfg.bearer_token.as_str().to_string(),
        ca_pem_path: cfg.ca_pem_path.clone(),
    };
    let encoded = serde_json::to_vec_pretty(&disk)
        .map_err(|e| CoreError::Io(format!("encoding aep-bridge.json: {e}")))?;
    write_atomic_mode(&bridge_config_path(home), &encoded, 0o600)?;
    clear_bridge_probe_cache();
    Ok(())
}

/// Validate a local loopback `host:port` string (`127.0.0.1:<port>` or `[::1]:<port>`).
pub fn validate_local_addr(raw: &str) -> Result<SocketAddr, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Local AEP Base Node address is empty (DENY on miss)".into());
    }
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("Local address contains invalid control or whitespace characters".into());
    }
    let normalized = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("HTTP://"))
        .unwrap_or(trimmed)
        .trim_end_matches('/');
    let addr: SocketAddr = normalized.parse().map_err(|_| {
        format!("Invalid loopback address {trimmed:?}: expected host:port such as 127.0.0.1:7800")
    })?;
    if !addr.ip().is_loopback() {
        return Err(
            "Local AEP Base Node address must use loopback (127.0.0.1 or [::1]); use Remote HTTPS mode for remote servers (DENY on miss)"
                .into(),
        );
    }
    if addr.port() == 0 {
        return Err("Local AEP Base Node port must be between 1 and 65535".into());
    }
    Ok(addr)
}

/// Strictly parse and validate a remote `https://` AEP Base Node URL (`DENY on miss` for plain
/// `http://`, userinfo, control characters and link-local / cloud metadata IPs).
pub fn parse_remote_https_url(raw: &str) -> Result<ParsedRemoteUrl, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Remote AEP Base Node URL is empty (DENY on miss)".into());
    }
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("Remote URL contains invalid whitespace or control characters".into());
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://") {
        return Err(
            "Plain http:// remote AEP Base Node URLs are refused; use https:// with TLS verification (DENY on miss)"
                .into(),
        );
    }
    if !lower.starts_with("https://") {
        return Err("Remote AEP Base Node URL must start with https:// (DENY on miss)".into());
    }
    let rest = &trimmed[8..];
    if rest.contains('?') || rest.contains('#') {
        return Err("Remote AEP Base Node URL must not include query strings or fragments".into());
    }
    let (authority, raw_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("Remote URL authority is empty or contains forbidden credentials".into());
    }
    let (host, port, host_header) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open
            .find(']')
            .ok_or_else(|| "Unclosed IPv6 bracket in remote URL".to_string())?;
        let ip_str = &after_open[..close];
        let tail = &after_open[close + 1..];
        let port = if tail.is_empty() {
            443u16
        } else if let Some(port_str) = tail.strip_prefix(':') {
            parse_port(port_str)?
        } else {
            return Err("Invalid trailing characters after IPv6 address".into());
        };
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| format!("Invalid IPv6 host literal {ip_str:?}"))?;
        validate_remote_ip(ip)?;
        let hdr = if port == 443 {
            format!("[{ip}]")
        } else {
            format!("[{ip}]:{port}")
        };
        (ip.to_string(), port, hdr)
    } else {
        let (h, p) = match authority.rfind(':') {
            Some(colon) if authority[..colon].find(':').is_none() => {
                (&authority[..colon], parse_port(&authority[colon + 1..])?)
            }
            _ => (authority, 443u16),
        };
        if h.is_empty() {
            return Err("Remote URL host is empty".into());
        }
        if let Ok(ip) = h.parse::<IpAddr>() {
            validate_remote_ip(ip)?;
        } else if !is_valid_hostname(h) {
            return Err(format!("Invalid remote hostname {h:?}"));
        }
        let hdr = if p == 443 {
            h.to_string()
        } else {
            format!("{h}:{p}")
        };
        (h.to_string(), p, hdr)
    };

    let base_path = raw_path.trim_end_matches('/').to_string();
    if base_path.contains("..") {
        return Err("Remote URL base path must not contain traversal segments".into());
    }
    let normalized_url = format!("https://{host_header}{base_path}");
    Ok(ParsedRemoteUrl {
        host,
        port,
        base_path,
        host_header,
        normalized_url,
    })
}

fn parse_port(raw: &str) -> Result<u16, String> {
    let p: u16 = raw
        .parse()
        .map_err(|_| format!("Invalid port {raw:?}: expected 1..65535"))?;
    if p == 0 {
        return Err("Port must be between 1 and 65535".into());
    }
    Ok(p)
}

fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    true
}

/// Block cloud metadata (`169.254.0.0/16`), IPv6 link-local (`fe80::/10`), multicast and
/// unspecified (`0.0.0.0`, `::`) addresses while permitting public, LAN, Tailscale (`100.64.0.0/10`)
/// and verified HTTPS loopback endpoints.
pub fn validate_remote_ip(ip: IpAddr) -> Result<(), String> {
    if ip.is_unspecified() || ip.is_multicast() {
        return Err(format!(
            "Refused unspecified or multicast IP {ip} (DENY on miss)"
        ));
    }
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_link_local() || v4.is_broadcast() {
                return Err(format!(
                    "Refused link-local / metadata IP {v4} (DENY on miss)"
                ));
            }
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            if (seg0 & 0xffc0) == 0xfe80 {
                return Err(format!(
                    "Refused IPv6 link-local address {v6} (DENY on miss)"
                ));
            }
            if let Some(mapped) = v6.to_ipv4_mapped() {
                if mapped.is_link_local() || mapped.is_unspecified() || mapped.is_broadcast() {
                    return Err(format!("Refused mapped link-local IP {v6} (DENY on miss)"));
                }
            }
        }
    }
    Ok(())
}

fn validate_bearer_token(tok: &str) -> Result<(), String> {
    if tok.len() > 4096 {
        return Err("Bearer token exceeds 4096 byte limit".into());
    }
    if tok.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err("Bearer token contains forbidden control characters".into());
    }
    Ok(())
}

fn validate_ca_pem_path(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.contains('\0') || trimmed.contains('\r') || trimmed.contains('\n') {
        return Err("CA certificate path contains invalid control characters".into());
    }
    let path = Path::new(trimmed);
    let pem = read_to_string_nofollow(path, MAX_CA_PEM_BYTES)
        .map_err(|e| format!("Cannot read CA PEM file {trimmed:?} (DENY on miss): {e}"))?;
    let mut cursor = Cursor::new(pem.as_bytes());
    let mut count = 0usize;
    for item in rustls_pemfile::certs(&mut cursor) {
        item.map_err(|e| format!("Invalid PEM certificate in {trimmed:?}: {e}"))?;
        count += 1;
    }
    if count == 0 {
        return Err(format!(
            "CA file {trimmed:?} contains zero PEM certificates (DENY on miss)"
        ));
    }
    Ok(())
}

fn build_tls_client_config(ca_pem_path: &str) -> Result<Arc<ClientConfig>, String> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if !ca_pem_path.trim().is_empty() {
        let pem = read_to_string_nofollow(Path::new(ca_pem_path.trim()), MAX_CA_PEM_BYTES)
            .map_err(|e| format!("reading CA PEM file failed (DENY on miss): {e}"))?;
        let mut cursor = Cursor::new(pem.as_bytes());
        let mut added = 0usize;
        for cert in rustls_pemfile::certs(&mut cursor) {
            let der = cert.map_err(|e| format!("invalid CA certificate PEM: {e}"))?;
            roots
                .add(der)
                .map_err(|e| format!("rejected CA certificate: {e}"))?;
            added += 1;
        }
        if added == 0 {
            return Err("CA PEM file contains no certificates (DENY on miss)".into());
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol configuration failed: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn read_bounded_http_response<R: Read>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    let mut limited = reader.take(MAX_BRIDGE_RESPONSE_BYTES);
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

fn parse_health_http_response(raw: &[u8]) -> Result<Value, String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "AEP Base Node returned an incomplete HTTP response".to_string())?;
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| "AEP Base Node returned non-UTF-8 HTTP headers".to_string())?;
    let status_line = head.lines().next().unwrap_or("");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if code == 401 || code == 403 {
        return Err(format!(
            "Authentication refused (HTTP {code}): check your bearer token."
        ));
    }
    if code != 200 {
        return Err(format!(
            "AEP Base Node /health returned HTTP {code} (expected 200)."
        ));
    }
    serde_json::from_slice(&raw[split + 4..])
        .map_err(|e| format!("AEP Base Node /health returned invalid JSON: {e}"))
}

fn format_health_request(path: &str, host_header: &str, bearer_token: &str) -> Zeroizing<String> {
    let mut req = format!(
        "GET {path} HTTP/1.0\r\nHost: {host_header}\r\nAccept: application/json\r\nUser-Agent: AEP-Baseplate/0.1\r\n"
    );
    if !bearer_token.is_empty() {
        req.push_str("Authorization: Bearer ");
        req.push_str(bearer_token);
        req.push_str("\r\n");
    }
    req.push_str("Connection: close\r\n\r\n");
    Zeroizing::new(req)
}

fn apply_health_json(out: &mut BridgeProbeResult, j: &Value) {
    let ok_status = j["status"].as_str() == Some("ok") || j["ok"].as_bool() == Some(true);
    out.ebn_connected = ok_status;
    out.ebn_product = j["product"].as_str().unwrap_or("Base Node").to_string();
    out.ebn_pulse_ms = j["pulse_ms"].as_u64().unwrap_or(100) as u32;
    out.ebn_ledger_entries = j["ledger_entries"].as_u64().unwrap_or(0);
    out.ebn_pipelines = j["pipeline_count"].as_u64().unwrap_or(0);
    out.ebn_stages = j["stage_count"].as_u64().unwrap_or(0);
    if !ok_status {
        out.last_error = "AEP Base Node /health responded without status=ok".to_string();
    }
}

/// Probe a local loopback AEP Base Node over HTTP.
fn probe_local_loopback(cfg: &AepBridgeConfig) -> BridgeProbeResult {
    let mut out = BridgeProbeResult {
        mode: cfg.mode.clone(),
        endpoint: cfg.active_endpoint(),
        ..BridgeProbeResult::default()
    };
    let addr = match validate_local_addr(&cfg.local_addr) {
        Ok(a) => a,
        Err(e) => {
            out.last_error = e;
            return out;
        }
    };
    out.endpoint = format!("http://{addr}");
    let timeout = Duration::from_millis(LOCAL_TIMEOUT_MS);
    let mut stream = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => s,
        Err(e) => {
            out.last_error = format!("No local AEP Base Node listening on {addr} ({e}).");
            return out;
        }
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = format_health_request("/health", &addr.to_string(), &cfg.bearer_token);
    if let Err(e) = stream
        .write_all(req.as_bytes())
        .and_then(|()| stream.flush())
    {
        out.last_error = format!("Write to local AEP Base Node failed: {e}");
        return out;
    }
    let raw = match read_bounded_http_response(&mut stream) {
        Ok(b) => b,
        Err(e) => {
            out.last_error = format!("Read from local AEP Base Node failed: {e}");
            return out;
        }
    };
    match parse_health_http_response(&raw) {
        Ok(j) => apply_health_json(&mut out, &j),
        Err(e) => out.last_error = e,
    }
    out
}

/// Probe a remote AEP Base Node over verified `rustls` TLS 1.2/1.3 HTTPS (`DENY on miss`).
fn probe_remote_https(cfg: &AepBridgeConfig) -> BridgeProbeResult {
    let mut out = BridgeProbeResult {
        mode: MODE_REMOTE_HTTPS.to_string(),
        endpoint: cfg.remote_url.clone(),
        ..BridgeProbeResult::default()
    };
    let parsed = match parse_remote_https_url(&cfg.remote_url) {
        Ok(p) => p,
        Err(e) => {
            out.last_error = e;
            return out;
        }
    };
    out.endpoint = parsed.normalized_url.clone();
    let tls_cfg = match build_tls_client_config(&cfg.ca_pem_path) {
        Ok(c) => c,
        Err(e) => {
            out.last_error = e;
            return out;
        }
    };
    let server_name = match ServerName::try_from(parsed.host.clone()) {
        Ok(sn) => sn,
        Err(e) => {
            out.last_error = format!(
                "Invalid TLS server name {:?} (DENY on miss): {e}",
                parsed.host
            );
            return out;
        }
    };
    let addrs: Vec<SocketAddr> = match (parsed.host.as_str(), parsed.port).to_socket_addrs() {
        Ok(iter) => iter.collect(),
        Err(e) => {
            out.last_error = format!("DNS lookup failed for {}: {e}", parsed.host);
            return out;
        }
    };
    if addrs.is_empty() {
        out.last_error = format!("No IP addresses resolved for {}", parsed.host);
        return out;
    }
    for sock in &addrs {
        if let Err(e) = validate_remote_ip(sock.ip()) {
            out.last_error = e;
            return out;
        }
    }

    let timeout = Duration::from_millis(REMOTE_TIMEOUT_MS);
    let mut tcp_opt = None;
    let mut last_conn_err = String::new();
    for sock in addrs {
        match TcpStream::connect_timeout(&sock, timeout) {
            Ok(s) => {
                tcp_opt = Some(s);
                break;
            }
            Err(e) => last_conn_err = e.to_string(),
        }
    }
    let tcp = match tcp_opt {
        Some(s) => s,
        None => {
            out.last_error = format!(
                "Could not reach {}:{} ({last_conn_err}).",
                parsed.host, parsed.port
            );
            return out;
        }
    };
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));

    let conn = match ClientConnection::new(tls_cfg, server_name) {
        Ok(c) => c,
        Err(e) => {
            out.last_error = format!("TLS setup failed (DENY on miss): {e}");
            return out;
        }
    };
    let mut tls = StreamOwned::new(conn, tcp);
    let health_path = if parsed.base_path.is_empty() {
        "/health".to_string()
    } else {
        format!("{}/health", parsed.base_path)
    };
    let req = format_health_request(&health_path, &parsed.host_header, &cfg.bearer_token);
    if let Err(e) = tls.write_all(req.as_bytes()).and_then(|()| tls.flush()) {
        out.last_error = format!("TLS handshake or request failed (DENY on miss): {e}");
        return out;
    }
    let raw = match read_bounded_http_response(&mut tls) {
        Ok(b) => b,
        Err(e) => {
            out.last_error = format!("TLS read failed (DENY on miss): {e}");
            return out;
        }
    };
    match parse_health_http_response(&raw) {
        Ok(j) => apply_health_json(&mut out, &j),
        Err(e) => out.last_error = e,
    }
    out
}

/// Probe any validated or candidate `AepBridgeConfig` without writing to disk.
pub fn probe_bridge_config(cfg: &AepBridgeConfig) -> BridgeProbeResult {
    if let Err(e) = cfg.validate() {
        return BridgeProbeResult {
            mode: cfg.mode.clone(),
            endpoint: cfg.active_endpoint(),
            last_error: e.to_string(),
            ..BridgeProbeResult::default()
        };
    }
    if cfg.mode == MODE_REMOTE_HTTPS {
        probe_remote_https(cfg)
    } else {
        probe_local_loopback(cfg)
    }
}

type BridgeCacheEntry = (PathBuf, String, Instant, BridgeProbeResult);

fn bridge_probe_cache() -> &'static Mutex<Option<BridgeCacheEntry>> {
    static CACHE: OnceLock<Mutex<Option<BridgeCacheEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

/// Clear the cached AEP bridge probe entry.
pub fn clear_bridge_probe_cache() {
    *bridge_probe_cache()
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = None;
}

/// Probe the saved bridge for `home` behind a 2000 ms TTL cache.
pub fn probe_saved_bridge_cached(home: &Home) -> (AepBridgeConfig, BridgeProbeResult) {
    let cfg = load_bridge_config(home).unwrap_or_default();
    let ttl_ms = std::env::var("BASEPLATE_PROBE_TTL_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_CACHE_TTL_MS);
    let key = cfg.cache_key();
    let now = Instant::now();
    if ttl_ms > 0 {
        let guard = bridge_probe_cache()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some((ref c_root, ref c_key, ts, ref cached)) = *guard {
            if c_root == home.root()
                && c_key == &key
                && now.duration_since(ts) < Duration::from_millis(ttl_ms)
            {
                return (cfg, cached.clone());
            }
        }
    }
    let result = probe_bridge_config(&cfg);
    if ttl_ms > 0 {
        let mut guard = bridge_probe_cache()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        *guard = Some((home.root().to_path_buf(), key, now, result.clone()));
    }
    (cfg, result)
}

fn merge_candidate_config(saved: &AepBridgeConfig, body: &Value) -> AepBridgeConfig {
    let mode = body["mode"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&saved.mode)
        .to_string();
    let local_addr = body["local_addr"]
        .as_str()
        .map(str::trim)
        .map(str::to_string)
        .unwrap_or_else(|| saved.local_addr.clone());
    let remote_url = body["remote_url"]
        .as_str()
        .map(str::trim)
        .map(str::to_string)
        .unwrap_or_else(|| saved.remote_url.clone());
    let ca_pem_path = body["ca_pem_path"]
        .as_str()
        .map(str::trim)
        .map(str::to_string)
        .unwrap_or_else(|| saved.ca_pem_path.clone());
    let clear_token = body["clear_token"].as_bool().unwrap_or(false);
    let bearer_token = if clear_token {
        Zeroizing::new(String::new())
    } else if let Some(tok) = body["bearer_token"].as_str() {
        let trimmed = tok.trim();
        if trimmed.is_empty() {
            saved.bearer_token.clone()
        } else {
            Zeroizing::new(trimmed.to_string())
        }
    } else {
        saved.bearer_token.clone()
    };

    AepBridgeConfig {
        mode,
        local_addr: if local_addr.is_empty() {
            DEFAULT_LOCAL_ADDR.to_string()
        } else {
            local_addr
        },
        remote_url,
        bearer_token,
        ca_pem_path,
    }
}

fn probe_to_json(res: &BridgeProbeResult) -> Value {
    json!({
        "ebn_connected": res.ebn_connected,
        "mode": res.mode,
        "endpoint": res.endpoint,
        "ebn_product": if res.ebn_product.is_empty() { "Base Node" } else { &res.ebn_product },
        "ebn_pulse_ms": res.ebn_pulse_ms,
        "ebn_ledger_entries": res.ebn_ledger_entries,
        "ebn_pipelines": res.ebn_pipelines,
        "ebn_stages": res.ebn_stages,
        "last_error": res.last_error,
    })
}

/// `GET /api/aep-bridge`: current masked configuration plus live bridge status.
pub fn bridge_status_json(home: &Home) -> Result<Value, CoreError> {
    let (cfg, live) = probe_saved_bridge_cached(home);
    Ok(json!({
        "ok": true,
        "config": cfg.public_json(),
        "live": probe_to_json(&live),
    }))
}

/// `POST /api/aep-bridge`: validate, save (`0600`) and immediately probe the AEP Base Node.
pub fn save_bridge_json(home: &Home, body: &Value) -> Result<Value, CoreError> {
    let saved = load_bridge_config(home)?;
    let next = merge_candidate_config(&saved, body);
    save_bridge_config(home, &next)?;
    let live = probe_bridge_config(&next);
    let detail = if live.ebn_connected {
        format!(
            "Connected to {} at {} ({} ledger records).",
            if live.ebn_product.is_empty() {
                "Base Node"
            } else {
                &live.ebn_product
            },
            live.endpoint,
            live.ebn_ledger_entries
        )
    } else {
        format!("Configuration saved. {}", live.last_error)
    };
    Ok(json!({
        "ok": true,
        "connected": live.ebn_connected,
        "detail": detail,
        "config": next.public_json(),
        "live": probe_to_json(&live),
    }))
}

/// `POST /api/aep-bridge/test`: validate and test candidate (or saved) connection without mutating disk.
pub fn test_bridge_json(home: &Home, body: &Value) -> Result<Value, CoreError> {
    let saved = load_bridge_config(home)?;
    let candidate = merge_candidate_config(&saved, body);
    candidate.validate()?;
    let live = probe_bridge_config(&candidate);
    let detail = if live.ebn_connected {
        format!(
            "Connected to {} at {} ({} ledger records, {} pipelines).",
            if live.ebn_product.is_empty() {
                "Base Node"
            } else {
                &live.ebn_product
            },
            live.endpoint,
            live.ebn_ledger_entries,
            live.ebn_pipelines
        )
    } else {
        live.last_error.clone()
    };
    Ok(json!({
        "ok": live.ebn_connected,
        "connected": live.ebn_connected,
        "detail": detail,
        "config": candidate.public_json(),
        "live": probe_to_json(&live),
    }))
}

/// `POST /api/aep-bridge/disconnect`: reset bridge back to default local auto-probe and clear secrets.
pub fn disconnect_bridge_json(home: &Home) -> Result<Value, CoreError> {
    let default_cfg = AepBridgeConfig::default();
    save_bridge_config(home, &default_cfg)?;
    let live = probe_bridge_config(&default_cfg);
    Ok(json!({
        "ok": true,
        "connected": live.ebn_connected,
        "detail": "Reset to local standalone / auto-detect loopback mode.",
        "config": default_cfg.public_json(),
        "live": probe_to_json(&live),
    }))
}
