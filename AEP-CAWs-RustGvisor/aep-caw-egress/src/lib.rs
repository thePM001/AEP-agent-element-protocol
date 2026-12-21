//! Egress proxy of the CAW of AEP.
//!
//! A sandbox has no network device. The only way out is one Unix socket that the gate
//! mounts into the sandbox for one command. This crate serves that socket.
//!
//! A client speaks the HTTP proxy protocol on the socket:
//!
//! - `CONNECT host:port` opens a tunnel for HTTPS. The proxy never sees inside it.
//! - A request with an absolute `http://` URL is forwarded as plain HTTP.
//!
//! For every request the proxy does these steps and stops at the first that fails:
//!
//! 1. Read the request head with a size bound.
//! 2. Judge the scheme, the host name and the port against the routes of the plan.
//!    A destination with no route, an address literal in any spelling and a deny
//!    route are refused.
//! 3. Resolve the host name itself, once.
//! 4. Check every address of the answer with `aep-egress-address`. One refused
//!    address refuses the whole answer, so a name that also answers with a private
//!    address never passes.
//! 5. Dial one of the checked addresses and no other.
//!
//! A tunnel is streamed in both directions and never buffered. Every request leaves
//! one event, allowed or denied, for the audit log.

#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::net::{Shutdown, TcpStream};
use std::net::{SocketAddr, ToSocketAddrs};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(unix)]
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::Arc;
#[cfg(unix)]
use std::thread::JoinHandle;
use std::time::Duration;

use aep_caw_policy::route::{decide, DenyReason, PlanRoute, RouteDecision, Scheme};
#[cfg(unix)]
use aep_egress_address::check_resolved;
use aep_egress_address::EgressPolicy;

/// Largest request head the proxy reads.
pub const MAX_HEAD_BYTES: usize = 16 * 1024;
/// Largest plain-HTTP request body forwarded by the proxy (64 MiB).
pub const MAX_HTTP_BODY_BYTES: u64 = 64 * 1024 * 1024;
/// Default cap on concurrent connection worker threads.
pub const DEFAULT_MAX_CONCURRENT_CONNECTIONS: usize = 64;
/// Bounded capacity of the per-command egress audit event channel.
pub const MAX_EGRESS_EVENTS: usize = 4096;

/// Resolves a host name to its addresses.
pub trait Resolver: Send + Sync {
    /// All addresses of `host` with `port`, or the reason the lookup failed.
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, String>;
}

/// The resolver of the operating system.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
        (host, port)
            .to_socket_addrs()
            .map(Iterator::collect)
            .map_err(|e| e.to_string())
    }
}

/// Request context handed to a live PAM verdict hook on `aep-caw-egress`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PamEgressRequest {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub route: String,
    pub method: String,
}

/// Deterministic PAM verdict returned for an admitted egress route (`DENY on miss`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PamEgressDecision {
    Allow { ocap_lease_id: Option<String> },
    Deny { reason: String },
    EntitlementRequired { code: String, detail: String },
}

/// Live host hook allowing an open-source AEP 2.9 Cartridge Dock running Wasmtime PAM
/// cartridges to enforce PAM verdicts on `aep-caw-egress` without MITM on opaque HTTPS CONNECT.
pub trait PamEgressHook: Send + Sync {
    fn evaluate_egress(&self, req: &PamEgressRequest) -> PamEgressDecision;
}

/// What a proxy needs to judge and to dial.
#[derive(Clone)]
pub struct ProxyConfig {
    /// The routes of the sandbox plan.
    pub routes: Vec<PlanRoute>,
    /// Which address classes a resolved name may have. Public only by default.
    pub address_policy: EgressPolicy,
    /// The resolver.
    pub resolver: Arc<dyn Resolver>,
    /// Longest wait for a connection to the destination.
    pub connect_timeout: Duration,
    /// Longest silence on a connection before it is closed.
    pub idle_timeout: Duration,
    /// Maximum concurrent connection worker threads.
    pub max_concurrent_connections: usize,
    /// Optional live PAM verdict hook backed by a mounted Wasmtime cartridge dock.
    pub pam_verdict_hook: Option<Arc<dyn PamEgressHook>>,
}

impl ProxyConfig {
    /// A proxy for the given routes with the system resolver and public addresses only.
    pub fn new(routes: Vec<PlanRoute>) -> Self {
        Self {
            routes,
            address_policy: EgressPolicy::STRICT,
            resolver: Arc::new(SystemResolver),
            connect_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(300),
            max_concurrent_connections: DEFAULT_MAX_CONCURRENT_CONNECTIONS,
            pam_verdict_hook: None,
        }
    }

    /// Attaches a live PAM verdict hook evaluated after route admission and before upstream relay.
    pub fn with_pam_verdict_hook(mut self, hook: Arc<dyn PamEgressHook>) -> Self {
        self.pam_verdict_hook = Some(hook);
        self
    }
}

/// Why a request did not leave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The request head is not a proxy request the CAW serves.
    Malformed(String),
    /// The request head is larger than [`MAX_HEAD_BYTES`].
    HeadTooLarge,
    /// No route names the destination.
    NoRoute,
    /// A deny route names the destination.
    DenyRoute(String),
    /// The host is an address literal.
    AddressLiteral,
    /// The host is not a host name.
    InvalidHost,
    /// The name did not resolve.
    Lookup(String),
    /// An address of the answer is not allowed.
    Address(String),
    /// No checked address took the connection.
    Dial(String),
    /// Live docked PAM cartridge refused the egress action.
    PamDenied(String),
    /// Live docked PAM cartridge lacked a valid entitlement lease (`aep.pam.entitlement_required`).
    PamEntitlementRequired(String),
}

impl Refusal {
    /// Short name for audit lines.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Malformed(_) => "malformed",
            Self::HeadTooLarge => "head-too-large",
            Self::NoRoute => "no-route",
            Self::DenyRoute(_) => "deny-route",
            Self::AddressLiteral => "address-literal",
            Self::InvalidHost => "invalid-host",
            Self::Lookup(_) => "lookup",
            Self::Address(_) => "address",
            Self::Dial(_) => "dial",
            Self::PamDenied(_) => "pam-denied",
            Self::PamEntitlementRequired(_) => "pam-entitlement-required",
        }
    }

    /// True when the policy refused the request. A lookup or dial that failed for a
    /// destination the policy allows is a failure, not a refusal of the policy.
    pub fn is_policy(&self) -> bool {
        !matches!(
            self,
            Self::Lookup(_) | Self::Dial(_) | Self::Malformed(_) | Self::HeadTooLarge
        )
    }

    #[cfg(unix)]
    fn detail(&self) -> String {
        match self {
            Self::Malformed(text)
            | Self::Lookup(text)
            | Self::Address(text)
            | Self::Dial(text)
            | Self::PamDenied(text)
            | Self::PamEntitlementRequired(text) => text.clone(),
            Self::DenyRoute(route) => format!("route {route}"),
            Self::HeadTooLarge => format!("the request head is larger than {MAX_HEAD_BYTES} bytes"),
            Self::NoRoute => "no route names this destination".to_string(),
            Self::AddressLiteral => "a route names a host, not an address".to_string(),
            Self::InvalidHost => "the host is not a host name".to_string(),
        }
    }

    #[cfg(unix)]
    fn status(&self) -> &'static str {
        match self {
            Self::Malformed(_) => "400 Bad Request",
            Self::HeadTooLarge => "431 Request Header Fields Too Large",
            Self::Lookup(_) | Self::Dial(_) => "502 Bad Gateway",
            _ => "403 Forbidden",
        }
    }
}

/// What happened to one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressEvent {
    /// `http` or `https`. Empty when the head could not be read.
    pub scheme: String,
    /// The host as the request named it.
    pub host: String,
    /// The port the request named.
    pub port: u16,
    /// The route and the dialed address of an allowed request.
    pub allowed: Option<(String, SocketAddr)>,
    /// Why the request did not leave.
    pub refusal: Option<Refusal>,
}

/// One parsed request head.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Request {
    scheme: Scheme,
    host: String,
    port: u16,
    /// For plain HTTP: the head to send to the destination, in origin form.
    #[cfg_attr(not(unix), allow(dead_code))]
    forward_head: Option<Vec<u8>>,
    /// For plain HTTP: exact validated Content-Length (None means 0 bytes; CONNECT leaves None).
    #[cfg_attr(not(unix), allow(dead_code))]
    content_length: Option<u64>,
}

/// Pure policy decision over a raw HTTP proxy request head with zero socket I/O.
pub fn judge_request_head(
    routes: &[PlanRoute],
    head: &[u8],
) -> Result<(Scheme, String, u16, String), Refusal> {
    let request = parse_head(head)?;
    match decide(routes, request.scheme, &request.host, request.port) {
        RouteDecision::Allow { route, host } => Ok((request.scheme, host, request.port, route)),
        RouteDecision::Deny(DenyReason::NoRoute) => Err(Refusal::NoRoute),
        RouteDecision::Deny(DenyReason::DenyRoute(name)) => Err(Refusal::DenyRoute(name)),
        RouteDecision::Deny(DenyReason::AddressLiteral) => Err(Refusal::AddressLiteral),
        RouteDecision::Deny(DenyReason::InvalidHost) => Err(Refusal::InvalidHost),
    }
}

fn malformed(text: &str) -> Refusal {
    Refusal::Malformed(text.to_string())
}

/// Splits `host:port`. An IPv6 literal comes in brackets.
fn split_authority(authority: &str, default_port: Option<u16>) -> Result<(String, u16), Refusal> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| malformed("an address in brackets is not closed"))?;
        let after = &rest[end + 1..];
        (format!("[{}]", &rest[..end]), after.strip_prefix(':'))
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host.to_string(), Some(port)),
            None => (authority.to_string(), None),
        }
    };
    let port = match port {
        Some(text) => text
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0 && text.bytes().all(|b| b.is_ascii_digit()))
            .ok_or_else(|| malformed("the port is not a number from 1 to 65535"))?,
        None => default_port.ok_or_else(|| malformed("the request names no port"))?,
    };
    if host.is_empty() || host.contains(['@', '/', '?', '#', ' ']) {
        return Err(malformed("the host of the request is not plain"));
    }
    Ok((host, port))
}

/// Reads a request head: `CONNECT host:port` or a request with an absolute `http://` URL.
fn parse_head(head: &[u8]) -> Result<Request, Refusal> {
    let text = std::str::from_utf8(head).map_err(|_| malformed("the request head is not text"))?;
    // Reject bare LF or bare CR anywhere in the head to prevent HTTP request smuggling.
    let bytes = text.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' && (i == 0 || bytes[i - 1] != b'\r') {
            return Err(malformed("bare LF in request head"));
        }
        if b == b'\r' && bytes.get(i + 1) != Some(&b'\n') {
            return Err(malformed("bare CR in request head"));
        }
    }
    let (line, rest) = text
        .split_once("\r\n")
        .ok_or_else(|| malformed("the request has no first line"))?;
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(malformed(
            "the first line is not method, target and version",
        ));
    };
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(malformed("the version is not HTTP/1.0 or HTTP/1.1"));
    }
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(malformed("the method is not plain"));
    }
    if method == "CONNECT" {
        let (host, port) = split_authority(target, None)?;
        for header in rest.split("\r\n").filter(|h| !h.is_empty()) {
            if header.starts_with([' ', '\t']) {
                return Err(malformed("obs-fold header continuation is refused"));
            }
            let Some((raw_name, raw_value)) = header.split_once(':') else {
                return Err(malformed("a CONNECT header line has no name"));
            };
            if raw_name.is_empty()
                || raw_name
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || !(0x21..=0x7e).contains(&b))
                || raw_value
                    .bytes()
                    .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
            {
                return Err(malformed("a CONNECT header line is invalid"));
            }
            let name = raw_name.to_ascii_lowercase();
            if matches!(
                name.as_str(),
                "content-length" | "transfer-encoding" | "upgrade" | "expect"
            ) {
                return Err(malformed("framing header is refused on CONNECT"));
            }
        }
        return Ok(Request {
            scheme: Scheme::Https,
            host,
            port,
            forward_head: None,
            content_length: None,
        });
    }
    let after = target
        .strip_prefix("http://")
        .ok_or_else(|| malformed("the target is neither CONNECT nor an absolute http URL"))?;
    if after.bytes().any(|b| b == b'#' || b <= 0x20 || b == 0x7f) {
        return Err(malformed(
            "plain HTTP target contains fragment or control byte",
        ));
    }
    let (authority, path) = match after.find(['/', '?']) {
        Some(at) if after.as_bytes()[at] == b'/' => (&after[..at], after[at..].to_string()),
        Some(at) => (&after[..at], format!("/{}", &after[at..])),
        None => (after, "/".to_string()),
    };
    let (host, port) = split_authority(authority, Some(80))?;
    // The head is sent on in origin form. Connection upgrades and smuggling headers are refused.
    let mut out =
        format!("{method} {path} {version}\r\nHost: {authority}\r\nConnection: close\r\n");
    let mut content_length: Option<u64> = None;
    for header in rest.split("\r\n").filter(|h| !h.is_empty()) {
        if header.starts_with([' ', '\t']) {
            return Err(malformed("obs-fold header continuation is refused"));
        }
        let Some((raw_name, raw_value)) = header.split_once(':') else {
            return Err(malformed("a header line has no name"));
        };
        if raw_name.is_empty()
            || raw_name
                .bytes()
                .any(|b| b.is_ascii_whitespace() || !(0x21..=0x7e).contains(&b))
        {
            return Err(malformed("a header line has an invalid name"));
        }
        if raw_value
            .bytes()
            .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(malformed("a header value contains a control byte"));
        }
        let name = raw_name.to_ascii_lowercase();
        let val_trimmed = raw_value.trim();
        let val_lower = val_trimmed.to_ascii_lowercase();
        if name == "upgrade" || name == "expect" {
            return Err(malformed(
                "HTTP Upgrade or Expect is refused on egress proxy",
            ));
        }
        if name == "connection"
            && (val_lower.contains("upgrade")
                || val_lower.contains("keep-alive")
                || val_lower.contains("transfer-encoding"))
        {
            return Err(malformed("Connection keep-alive or upgrade is refused"));
        }
        if name == "transfer-encoding" {
            return Err(malformed(
                "Transfer-Encoding is refused on plain HTTP egress",
            ));
        }
        if name == "content-length" {
            if content_length.is_some() {
                return Err(malformed("duplicate Content-Length header refused"));
            }
            if val_trimmed.is_empty() || !val_trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(malformed("Content-Length must be ASCII digits"));
            }
            let parsed_len = val_trimmed
                .parse::<u64>()
                .map_err(|_| malformed("Content-Length overflows u64"))?;
            if parsed_len > MAX_HTTP_BODY_BYTES {
                return Err(malformed("Content-Length exceeds proxy limit"));
            }
            content_length = Some(parsed_len);
        }
        if matches!(
            name.as_str(),
            "host"
                | "connection"
                | "proxy-connection"
                | "proxy-authorization"
                | "keep-alive"
                | "te"
                | "trailer"
        ) {
            continue;
        }
        out.push_str(header);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    Ok(Request {
        scheme: Scheme::Http,
        host,
        port,
        forward_head: Some(out.into_bytes()),
        content_length,
    })
}

/// Reads until the end of the request head. Returns the head and what came after it.
#[cfg(unix)]
fn read_head(stream: &mut UnixStream) -> Result<(Vec<u8>, Vec<u8>), Refusal> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buffer.split_off(end + 4);
            buffer.truncate(end + 2);
            return Ok((buffer, rest));
        }
        if buffer.len() > MAX_HEAD_BYTES {
            return Err(Refusal::HeadTooLarge);
        }
        let read = stream
            .read(&mut chunk)
            .map_err(|e| malformed(&format!("read: {e}")))?;
        if read == 0 {
            return Err(malformed("the connection ended inside the request head"));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

/// Judges a request and dials its destination. Returns the route, the stream and
/// the dialed address.
#[cfg(unix)]
fn admit(
    config: &ProxyConfig,
    request: &Request,
) -> Result<(String, TcpStream, SocketAddr), Refusal> {
    let (route, host) = match decide(&config.routes, request.scheme, &request.host, request.port) {
        RouteDecision::Allow { route, host } => (route, host),
        RouteDecision::Deny(DenyReason::NoRoute) => return Err(Refusal::NoRoute),
        RouteDecision::Deny(DenyReason::DenyRoute(name)) => return Err(Refusal::DenyRoute(name)),
        RouteDecision::Deny(DenyReason::AddressLiteral) => return Err(Refusal::AddressLiteral),
        RouteDecision::Deny(DenyReason::InvalidHost) => return Err(Refusal::InvalidHost),
    };
    if let Some(ref hook) = config.pam_verdict_hook {
        let pam_req = PamEgressRequest {
            scheme: match request.scheme {
                Scheme::Http => String::from("http"),
                Scheme::Https => String::from("https"),
            },
            host: host.clone(),
            port: request.port,
            route: route.clone(),
            method: if request.forward_head.is_some() {
                String::from("HTTP")
            } else {
                String::from("CONNECT")
            },
        };
        match hook.evaluate_egress(&pam_req) {
            PamEgressDecision::Allow { .. } => {}
            PamEgressDecision::Deny { reason } => return Err(Refusal::PamDenied(reason)),
            PamEgressDecision::EntitlementRequired { code, detail } => {
                return Err(Refusal::PamEntitlementRequired(format!("{code}: {detail}")));
            }
        }
    }
    let answer = config
        .resolver
        .resolve(&host, request.port)
        .map_err(Refusal::Lookup)?;
    let checked = check_resolved(answer, &config.address_policy)
        .map_err(|e| Refusal::Address(e.to_string()))?;
    let mut last = String::from("no address");
    for address in checked {
        match TcpStream::connect_timeout(&address, config.connect_timeout) {
            Ok(stream) => return Ok((route, stream, address)),
            Err(e) => last = format!("{address}: {e}"),
        }
    }
    Err(Refusal::Dial(last))
}

#[cfg(unix)]
fn refuse(stream: &mut UnixStream, refusal: &Refusal) {
    let body = format!("aep-caw egress: {}: {}\n", refusal.name(), refusal.detail());
    let reply = format!(
        "HTTP/1.1 {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        refusal.status(),
        body.len()
    );
    let _ = stream.write_all(reply.as_bytes());
    let _ = stream.shutdown(Shutdown::Both);
}

/// Copies both directions until done. For plain HTTP, `client_limit` bounds the
/// client-to-upstream body to the exact remaining `Content-Length` bytes so pipelined
/// smuggled requests never reach upstream.
#[cfg(unix)]
fn relay(client: UnixStream, upstream: TcpStream, client_limit: Option<u64>) {
    let up = match client_limit {
        Some(0) => {
            let _ = upstream.shutdown(Shutdown::Write);
            None
        }
        limit => {
            let (Ok(mut client_read), Ok(mut upstream_write)) =
                (client.try_clone(), upstream.try_clone())
            else {
                return;
            };
            Some(std::thread::spawn(move || {
                match limit {
                    Some(max_bytes) => {
                        let _ =
                            std::io::copy(&mut client_read.take(max_bytes), &mut upstream_write);
                    }
                    None => {
                        let _ = std::io::copy(&mut client_read, &mut upstream_write);
                    }
                }
                let _ = upstream_write.shutdown(Shutdown::Write);
            }))
        }
    };
    let (mut upstream_read, mut client_write) = (upstream, client);
    let _ = std::io::copy(&mut upstream_read, &mut client_write);
    let _ = client_write.shutdown(Shutdown::Write);
    if let Some(handle) = up {
        let _ = handle.join();
    }
}

#[cfg(unix)]
fn record_event(events: &SyncSender<EgressEvent>, dropped: &AtomicUsize, event: EgressEvent) {
    if let Err(TrySendError::Full(_)) = events.try_send(event) {
        dropped.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(unix)]
fn serve(
    config: &ProxyConfig,
    mut client: UnixStream,
    events: &SyncSender<EgressEvent>,
    dropped: &AtomicUsize,
) {
    let _ = client.set_read_timeout(Some(config.idle_timeout));
    let _ = client.set_write_timeout(Some(config.idle_timeout));
    let mut event = EgressEvent {
        scheme: String::new(),
        host: String::new(),
        port: 0,
        allowed: None,
        refusal: None,
    };
    let parsed = read_head(&mut client)
        .and_then(|(head, rest)| parse_head(&head).map(|request| (request, rest)));
    let (request, rest) = match parsed {
        Ok(pair) => pair,
        Err(refusal) => {
            refuse(&mut client, &refusal);
            event.refusal = Some(refusal);
            record_event(events, dropped, event);
            return;
        }
    };
    event.scheme = match request.scheme {
        Scheme::Http => "http".to_string(),
        Scheme::Https => "https".to_string(),
    };
    event.host.clone_from(&request.host);
    event.port = request.port;
    let remaining_body = if request.forward_head.is_some() {
        let expected = request.content_length.unwrap_or(0);
        let already = u64::try_from(rest.len()).unwrap_or(u64::MAX);
        if already > expected {
            let refusal = malformed("unexpected trailing bytes after plain HTTP request body");
            refuse(&mut client, &refusal);
            event.refusal = Some(refusal);
            record_event(events, dropped, event);
            return;
        }
        Some(expected - already)
    } else {
        None
    };
    let (route, mut upstream, address) = match admit(config, &request) {
        Ok(found) => found,
        Err(refusal) => {
            refuse(&mut client, &refusal);
            event.refusal = Some(refusal);
            record_event(events, dropped, event);
            return;
        }
    };
    event.allowed = Some((route, address));
    record_event(events, dropped, event);
    let _ = upstream.set_read_timeout(Some(config.idle_timeout));
    let _ = upstream.set_write_timeout(Some(config.idle_timeout));
    let started = match &request.forward_head {
        Some(head) => upstream.write_all(head),
        None => client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n"),
    }
    .and_then(|()| upstream.write_all(&rest));
    if started.is_ok() {
        relay(client, upstream, remaining_body);
    }
}

/// Why the proxy cannot serve its socket.
#[cfg(unix)]
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    /// The socket cannot be bound.
    #[error("egress socket {path}: {source}")]
    Bind {
        /// Path of the socket.
        path: PathBuf,
        /// The error of the operating system.
        source: std::io::Error,
    },
}

/// A running proxy on one Unix socket.
#[cfg(unix)]
pub struct EgressProxy {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
    workers: Arc<std::sync::Mutex<Vec<JoinHandle<()>>>>,
    events: Receiver<EgressEvent>,
    dropped_events: Arc<AtomicUsize>,
}

#[cfg(unix)]
struct ConnPermit {
    active: Arc<AtomicUsize>,
}

#[cfg(unix)]
impl ConnPermit {
    fn try_acquire(active: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        let cap = limit.max(1);
        active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                (cur < cap).then_some(cur + 1)
            })
            .ok()
            .map(|_| Self {
                active: Arc::clone(active),
            })
    }
}

#[cfg(unix)]
impl Drop for ConnPermit {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(unix)]
impl EgressProxy {
    /// Binds the socket at `path` and serves it until [`EgressProxy::finish`].
    /// The path must not exist yet.
    pub fn start(path: &Path, config: ProxyConfig) -> Result<Self, ProxyError> {
        let listener = UnixListener::bind(path).map_err(|source| ProxyError::Bind {
            path: path.to_path_buf(),
            source,
        })?;
        let stop = Arc::new(AtomicBool::new(false));
        let active = Arc::new(AtomicUsize::new(0));
        let (sender, events) = sync_channel(MAX_EGRESS_EVENTS);
        let dropped_events = Arc::new(AtomicUsize::new(0));
        let dropped_accept = Arc::clone(&dropped_events);
        let flag = Arc::clone(&stop);
        let workers: Arc<std::sync::Mutex<Vec<JoinHandle<()>>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let workers_accept = Arc::clone(&workers);
        let accept = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if flag.load(Ordering::SeqCst) {
                    return;
                }
                let Ok(mut stream) = stream else { continue };
                let Some(permit) =
                    ConnPermit::try_acquire(&active, config.max_concurrent_connections)
                else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n",
                    );
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                };
                let config = config.clone();
                let sender = sender.clone();
                let dropped = Arc::clone(&dropped_accept);
                let handle = std::thread::spawn(move || {
                    let _permit = permit;
                    serve(&config, stream, &sender, &dropped);
                });
                if let Ok(mut list) = workers_accept.lock() {
                    list.retain(|h| !h.is_finished());
                    list.push(handle);
                }
            }
        });
        Ok(Self {
            path: path.to_path_buf(),
            stop,
            accept: Some(accept),
            workers,
            events,
            dropped_events,
        })
    }

    /// Number of egress audit events dropped because the bounded channel filled.
    pub fn dropped_events(&self) -> usize {
        self.dropped_events.load(Ordering::Relaxed)
    }

    /// Stops the proxy and returns the events of every request it saw.
    pub fn finish(mut self) -> Vec<EgressEvent> {
        self.stop.store(true, Ordering::SeqCst);
        // One connection wakes the accept loop so that it sees the flag.
        let _ = UnixStream::connect(&self.path);
        if let Some(handle) = self.accept.take() {
            let _ = handle.join();
        }
        let _ = std::fs::remove_file(&self.path);
        // Wait for worker threads to finish judging and emitting their events before draining.
        if let Ok(mut list) = self.workers.lock() {
            for handle in list.drain(..) {
                let _ = handle.join();
            }
        }
        let mut events = Vec::new();
        while let Ok(event) = self.events.try_recv() {
            events.push(event);
        }
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::net::TcpListener;

    /// A resolver with a fixed table.
    struct Table(BTreeMap<String, Vec<SocketAddr>>);

    impl Resolver for Table {
        fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
            self.0
                .get(host)
                .map(|addrs| {
                    addrs
                        .iter()
                        .map(|a| {
                            SocketAddr::new(a.ip(), if a.port() == 0 { port } else { a.port() })
                        })
                        .collect()
                })
                .ok_or_else(|| format!("{host}: name not known"))
        }
    }

    fn route(name: &str, scheme: Scheme, host: &str, port: u16, allow: bool) -> PlanRoute {
        PlanRoute {
            name: name.to_string(),
            scheme,
            host: host.to_string(),
            port,
            allow,
        }
    }

    /// A destination on loopback that answers every connection with one line and
    /// echoes what it read after it.
    fn destination() -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming().take(8) {
                let Ok(mut stream) = stream else { return };
                std::thread::spawn(move || {
                    let mut seen = [0u8; 4096];
                    let read = stream.read(&mut seen).unwrap_or(0);
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nsaw:");
                    let _ = stream.write_all(&seen[..read]);
                    let _ = stream.shutdown(Shutdown::Both);
                });
            }
        });
        (address, handle)
    }

    struct Fixture {
        proxy: Option<EgressProxy>,
        socket: PathBuf,
        dir: PathBuf,
    }

    impl Fixture {
        fn new(
            name: &str,
            routes: Vec<PlanRoute>,
            names: &[(&str, Vec<SocketAddr>)],
            loopback: bool,
        ) -> Self {
            let dir =
                std::env::temp_dir().join(format!("caw-egress-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("temp dir");
            let socket = dir.join("egress.sock");
            let mut config = ProxyConfig::new(routes);
            config.resolver = Arc::new(Table(
                names
                    .iter()
                    .map(|(n, a)| (n.to_string(), a.clone()))
                    .collect(),
            ));
            config.address_policy = EgressPolicy {
                allow_loopback: loopback,
                allow_private: false,
            };
            config.connect_timeout = Duration::from_secs(2);
            config.idle_timeout = Duration::from_secs(5);
            let proxy = EgressProxy::start(&socket, config).expect("start");
            Self {
                proxy: Some(proxy),
                socket,
                dir,
            }
        }

        fn ask(&self, request: &[u8]) -> String {
            let mut stream = UnixStream::connect(&self.socket).expect("connect");
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("timeout");
            stream.write_all(request).expect("write");
            let _ = stream.shutdown(Shutdown::Write);
            let mut reply = Vec::new();
            let _ = stream.read_to_end(&mut reply);
            String::from_utf8_lossy(&reply).into_owned()
        }

        fn finish(mut self) -> Vec<EgressEvent> {
            let events = self
                .proxy
                .take()
                .map(EgressProxy::finish)
                .unwrap_or_default();
            let _ = std::fs::remove_dir_all(&self.dir);
            events
        }
    }

    fn gateway(port: u16) -> Vec<PlanRoute> {
        vec![
            route("gateway", Scheme::Https, "gateway.example.com", port, true),
            route("docs", Scheme::Http, "docs.example.com", port, true),
        ]
    }

    #[test]
    fn a_tunnel_to_a_named_host_and_port_is_streamed() {
        let (address, _server) = destination();
        let f = Fixture::new(
            "tunnel",
            gateway(address.port()),
            &[("gateway.example.com", vec![address])],
            true,
        );
        let reply = f.ask(format!("CONNECT gateway.example.com:{} HTTP/1.1\r\nHost: x\r\n\r\nhello-through-the-tunnel", address.port()).as_bytes());
        assert!(
            reply.starts_with("HTTP/1.1 200 Connection Established\r\n\r\n"),
            "{reply}"
        );
        assert!(reply.ends_with("saw:hello-through-the-tunnel"), "{reply}");
        let events = f.finish();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].scheme, "https");
        assert_eq!(events[0].host, "gateway.example.com");
        assert_eq!(events[0].allowed, Some(("gateway".to_string(), address)));
        assert_eq!(events[0].refusal, None);
    }

    #[test]
    fn plain_http_is_forwarded_in_origin_form_without_the_proxy_headers() {
        let (address, _server) = destination();
        let f = Fixture::new(
            "http",
            gateway(address.port()),
            &[("docs.example.com", vec![address])],
            true,
        );
        let reply = f.ask(
            format!(
                "GET http://docs.example.com:{}/guide?x=1 HTTP/1.1\r\nHost: other\r\nProxy-Authorization: secret\r\nProxy-Connection: keep-alive\r\nAccept: text/plain\r\n\r\n",
                address.port()
            )
            .as_bytes(),
        );
        assert!(reply.starts_with("HTTP/1.1 200 OK"), "{reply}");
        assert!(reply.contains(&format!("saw:GET /guide?x=1 HTTP/1.1\r\nHost: docs.example.com:{}\r\nConnection: close\r\nAccept: text/plain\r\n\r\n", address.port())), "{reply}");
        assert!(!reply.contains("secret"));
        assert!(!reply.contains("Proxy-Connection"));
        assert_eq!(f.finish()[0].scheme, "http");
    }

    #[test]
    fn upper_case_and_a_trailing_dot_reach_the_same_route() {
        let (address, _server) = destination();
        let f = Fixture::new(
            "dot",
            gateway(address.port()),
            &[("gateway.example.com", vec![address])],
            true,
        );
        let reply = f.ask(
            format!(
                "CONNECT Gateway.EXAMPLE.com.:{} HTTP/1.1\r\n\r\n",
                address.port()
            )
            .as_bytes(),
        );
        assert!(reply.starts_with("HTTP/1.1 200 "), "{reply}");
        f.finish();
    }

    #[test]
    fn a_destination_with_no_route_is_refused_with_one_event() {
        let f = Fixture::new("no-route", gateway(443), &[], true);
        for request in [
            "CONNECT other.example.com:443 HTTP/1.1\r\n\r\n",
            "CONNECT gateway.example.com:8443 HTTP/1.1\r\n\r\n",
            "GET http://gateway.example.com:443/ HTTP/1.1\r\n\r\n",
            "CONNECT gateway.example.com.evil.test:443 HTTP/1.1\r\n\r\n",
        ] {
            let reply = f.ask(request.as_bytes());
            assert!(
                reply.starts_with("HTTP/1.1 403 Forbidden"),
                "{request}: {reply}"
            );
            assert!(reply.contains("no-route"), "{reply}");
        }
        let events = f.finish();
        assert_eq!(events.len(), 4);
        assert!(events
            .iter()
            .all(|e| e.refusal == Some(Refusal::NoRoute) && e.allowed.is_none()));
    }

    #[test]
    fn every_spelling_of_an_address_is_refused_before_any_lookup() {
        let f = Fixture::new(
            "literal",
            vec![route("any", Scheme::Https, "*.example.com", 443, true)],
            &[],
            true,
        );
        for host in [
            "127.0.0.1",
            "2130706433",
            "0x7f000001",
            "0177.0.0.1",
            "127.1",
            "[::1]",
            "[::ffff:127.0.0.1]",
            "169.254.169.254",
        ] {
            let reply = f.ask(format!("CONNECT {host}:443 HTTP/1.1\r\n\r\n").as_bytes());
            assert!(
                reply.starts_with("HTTP/1.1 403 Forbidden"),
                "{host}: {reply}"
            );
            assert!(reply.contains("address-literal"), "{host}: {reply}");
        }
        let events = f.finish();
        assert_eq!(events.len(), 8);
        assert!(events
            .iter()
            .all(|e| e.refusal == Some(Refusal::AddressLiteral)));
    }

    #[test]
    fn a_name_with_one_private_answer_is_refused_as_a_whole() {
        let (address, _server) = destination();
        let private: SocketAddr = "10.0.0.5:0".parse().expect("address");
        let metadata: SocketAddr = "169.254.169.254:0".parse().expect("address");
        let f = Fixture::new(
            "rebind",
            vec![route(
                "any",
                Scheme::Https,
                "*.example.com",
                address.port(),
                true,
            )],
            &[
                ("two.example.com", vec![address, private]),
                ("meta.example.com", vec![metadata]),
                ("loop.example.com", vec![address]),
            ],
            true,
        );
        for host in ["two.example.com", "meta.example.com"] {
            let reply =
                f.ask(format!("CONNECT {host}:{} HTTP/1.1\r\n\r\n", address.port()).as_bytes());
            assert!(
                reply.starts_with("HTTP/1.1 403 Forbidden"),
                "{host}: {reply}"
            );
        }
        let events = f.finish();
        assert!(events
            .iter()
            .all(|e| matches!(e.refusal, Some(Refusal::Address(_)))));

        let strict = Fixture::new(
            "rebind-strict",
            vec![route(
                "any",
                Scheme::Https,
                "*.example.com",
                address.port(),
                true,
            )],
            &[("loop.example.com", vec![address])],
            false,
        );
        let reply = strict.ask(
            format!(
                "CONNECT loop.example.com:{} HTTP/1.1\r\n\r\n",
                address.port()
            )
            .as_bytes(),
        );
        assert!(reply.starts_with("HTTP/1.1 403 Forbidden"), "{reply}");
        assert!(matches!(
            strict.finish()[0].refusal,
            Some(Refusal::Address(_))
        ));
    }

    #[test]
    fn bare_lf_and_upgrade_or_keep_alive_smuggling_are_refused() {
        assert!(
            parse_head(b"GET http://docs.example.com/a HTTP/1.1\r\nX-Foo: 1\nHost: evil\r\n")
                .is_err()
        );
        assert!(
            parse_head(b"GET http://docs.example.com/a HTTP/1.1\r\nUpgrade: websocket\r\n")
                .is_err()
        );
        assert!(parse_head(
            b"GET http://docs.example.com/a HTTP/1.1\r\nConnection: keep-alive\r\n"
        )
        .is_err());
        assert!(parse_head(b"POST http://docs.example.com/a HTTP/1.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n").is_err());
    }

    #[test]
    fn a_deny_route_wins_and_names_itself() {
        let f = Fixture::new(
            "deny",
            vec![
                route("all", Scheme::Https, "*.example.com", 443, true),
                route("not-admin", Scheme::Https, "admin.example.com", 443, false),
            ],
            &[],
            true,
        );
        let reply = f.ask(b"CONNECT admin.example.com:443 HTTP/1.1\r\n\r\n");
        assert!(reply.contains("route not-admin"), "{reply}");
        assert_eq!(
            f.finish()[0].refusal,
            Some(Refusal::DenyRoute("not-admin".to_string()))
        );
    }

    #[test]
    fn a_name_that_does_not_resolve_and_a_closed_port_are_failures_not_policy() {
        let closed = {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            listener.local_addr().expect("address")
        };
        let f = Fixture::new(
            "fail",
            vec![route(
                "any",
                Scheme::Https,
                "*.example.com",
                closed.port(),
                true,
            )],
            &[("closed.example.com", vec![closed])],
            true,
        );
        let unknown = f.ask(
            format!(
                "CONNECT unknown.example.com:{} HTTP/1.1\r\n\r\n",
                closed.port()
            )
            .as_bytes(),
        );
        assert!(unknown.starts_with("HTTP/1.1 502 Bad Gateway"), "{unknown}");
        let dial = f.ask(
            format!(
                "CONNECT closed.example.com:{} HTTP/1.1\r\n\r\n",
                closed.port()
            )
            .as_bytes(),
        );
        assert!(dial.starts_with("HTTP/1.1 502 Bad Gateway"), "{dial}");
        let events = f.finish();
        assert!(matches!(events[0].refusal, Some(Refusal::Lookup(_))));
        assert!(matches!(events[1].refusal, Some(Refusal::Dial(_))));
        assert!(events
            .iter()
            .all(|e| e.refusal.as_ref().is_some_and(|r| !r.is_policy())));
        assert!(Refusal::NoRoute.is_policy() && Refusal::AddressLiteral.is_policy());
    }

    #[test]
    fn a_head_above_the_bound_and_a_broken_head_are_refused() {
        let f = Fixture::new("head", gateway(443), &[], true);
        let mut large = b"CONNECT gateway.example.com:443 HTTP/1.1\r\nX-Fill: ".to_vec();
        large.extend(std::iter::repeat_n(b'a', MAX_HEAD_BYTES + 4096));
        large.extend_from_slice(b"\r\n\r\n");
        assert!(f.ask(&large).starts_with("HTTP/1.1 431 "));
        for request in [
            "CONNECT gateway.example.com HTTP/1.1\r\n\r\n",
            "CONNECT gateway.example.com:0 HTTP/1.1\r\n\r\n",
            "CONNECT gateway.example.com:99999 HTTP/1.1\r\n\r\n",
            "CONNECT gateway.example.com:+443 HTTP/1.1\r\n\r\n",
            "CONNECT user@gateway.example.com:443 HTTP/1.1\r\n\r\n",
            "GET /relative HTTP/1.1\r\n\r\n",
            "GET https://gateway.example.com/ HTTP/1.1\r\n\r\n",
            "GET http://docs.example.com/ HTTP/2\r\n\r\n",
            "get http://docs.example.com/ HTTP/1.1\r\n\r\n",
            "CONNECT  gateway.example.com:443 HTTP/1.1\r\n\r\n",
            "GET http://docs.example.com/ HTTP/1.1\r\nno-colon-line\r\n\r\n",
            "\r\n\r\n",
            "CONNECT gateway.example.com:443 HTTP/1.1\r\n",
        ] {
            let reply = f.ask(request.as_bytes());
            assert!(
                reply.starts_with("HTTP/1.1 400 Bad Request"),
                "{request:?}: {reply}"
            );
        }
        let events = f.finish();
        assert_eq!(events.len(), 14);
        assert_eq!(events[0].refusal, Some(Refusal::HeadTooLarge));
        assert!(events[1..]
            .iter()
            .all(|e| matches!(e.refusal, Some(Refusal::Malformed(_)))));
    }

    #[test]
    fn the_socket_is_gone_after_the_proxy_finished() {
        let f = Fixture::new("gone", gateway(443), &[], true);
        let socket = f.socket.clone();
        assert!(socket.exists());
        assert!(f.finish().is_empty());
        assert!(!socket.exists());
    }

    #[test]
    fn authorities_split_into_host_and_port() {
        assert_eq!(
            split_authority("a.example.com:443", None),
            Ok(("a.example.com".to_string(), 443))
        );
        assert_eq!(
            split_authority("a.example.com", Some(80)),
            Ok(("a.example.com".to_string(), 80))
        );
        assert_eq!(
            split_authority("[2001:db8::1]:443", None),
            Ok(("[2001:db8::1]".to_string(), 443))
        );
        assert_eq!(
            split_authority("[2001:db8::1]", Some(80)),
            Ok(("[2001:db8::1]".to_string(), 80))
        );
        for bad in [
            "",
            ":443",
            "a.example.com:",
            "a.example.com:x",
            "[2001:db8::1",
            "a b:443",
            "a/b:443",
        ] {
            assert!(split_authority(bad, None).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn aep_sec_010_egress_proxy_returns_503_when_concurrent_connection_cap_is_saturated() {
        let dir = std::env::temp_dir().join(format!("caw-egress-{}-cap", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let socket = dir.join("egress.sock");
        let mut config = ProxyConfig::new(Vec::new());
        config.max_concurrent_connections = 1;
        config.idle_timeout = Duration::from_secs(2);
        let proxy = EgressProxy::start(&socket, config).expect("start");
        // Hold the sole slot open with a silent connection that has not sent its head yet.
        let holder = UnixStream::connect(&socket).expect("connect holder");
        std::thread::sleep(Duration::from_millis(80));
        // Second connection must be immediately rejected with 503 Service Unavailable.
        let mut excess = UnixStream::connect(&socket).expect("connect excess");
        let mut reply = String::new();
        let _ = excess.read_to_string(&mut reply);
        assert!(
            reply.starts_with("HTTP/1.1 503 Service Unavailable"),
            "expected 503 when saturated, got: {reply:?}"
        );
        drop(holder);
        let _ = proxy.finish();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn aep_sec_050_plain_http_framing_and_trailing_rejected() {
        let fault = std::env::var("AEP_SEC050_FAULT").as_deref() == Ok("1");
        let bad_heads: &[&[u8]] = &[
            b"GET http://docs.example.com/a#frag HTTP/1.1\r\n",
            b"GET http://docs.example.com/a HTTP/1.1\r\nX-A: 1\r\n folded\r\n",
            b"POST http://docs.example.com/a HTTP/1.1\r\nContent-Length: +5\r\n",
            b"POST http://docs.example.com/a HTTP/1.1\r\nTransfer-Encoding: chunked\r\n",
            b"POST http://docs.example.com/a HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 1\r\n",
            b"CONNECT gateway.example.com:443 HTTP/1.1\r\nContent-Length: 4\r\n",
        ];
        for raw in bad_heads {
            assert_eq!(
                parse_head(raw).is_err(),
                !fault,
                "{:?}",
                String::from_utf8_lossy(raw)
            );
        }
        let (address, _server) = destination();
        let f = Fixture::new(
            "smuggle",
            gateway(address.port()),
            &[("docs.example.com", vec![address])],
            true,
        );
        let reply = f.ask(
            format!(
                "GET http://docs.example.com:{}/ok HTTP/1.1\r\n\r\nGET /smuggled HTTP/1.1\r\n\r\n",
                address.port()
            )
            .as_bytes(),
        );
        assert!(reply.starts_with("HTTP/1.1 400 Bad Request"), "{reply}");
        assert!(f.finish()[0].refusal.is_some());

        let (tx, _rx) = sync_channel(1);
        let dropped = AtomicUsize::new(0);
        let ev = EgressEvent {
            scheme: "http".into(),
            host: "docs.example.com".into(),
            port: 80,
            allowed: None,
            refusal: None,
        };
        record_event(&tx, &dropped, ev.clone());
        record_event(&tx, &dropped, ev);
        assert_eq!(dropped.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn pam_verdict_hook_gates_egress_before_dns_or_dial() {
        struct StaticPamHook(std::sync::Mutex<PamEgressDecision>);
        impl PamEgressHook for StaticPamHook {
            fn evaluate_egress(&self, _req: &PamEgressRequest) -> PamEgressDecision {
                match self.0.lock() {
                    Ok(g) => g.clone(),
                    Err(_) => PamEgressDecision::EntitlementRequired {
                        code: String::from("aep.pam.entitlement_required"),
                        detail: String::from("lock poisoned"),
                    },
                }
            }
        }

        let (address, _server) = destination();
        let dir = std::env::temp_dir().join(format!("caw-egress-{}-pam", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let socket = dir.join("egress.sock");

        let hook = Arc::new(StaticPamHook(std::sync::Mutex::new(
            PamEgressDecision::EntitlementRequired {
                code: String::from("aep.pam.entitlement_required"),
                detail: String::from("no active PAM lease"),
            },
        )));
        struct FixedPamResolver(SocketAddr);
        impl Resolver for FixedPamResolver {
            fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<SocketAddr>, String> {
                Ok(vec![self.0])
            }
        }
        let mut config = ProxyConfig::new(gateway(address.port()))
            .with_pam_verdict_hook(hook.clone() as Arc<dyn PamEgressHook>);
        config.resolver = Arc::new(FixedPamResolver(address));
        config.address_policy.allow_loopback = true;
        config.idle_timeout = Duration::from_secs(2);
        let proxy = match EgressProxy::start(&socket, config) {
            Ok(p) => p,
            Err(e) => panic!("proxy start: {e}"),
        };

        let ask_once = |sock: &Path| -> String {
            let mut client = match UnixStream::connect(sock) {
                Ok(s) => s,
                Err(e) => panic!("connect: {e}"),
            };
            let req = format!(
                "GET http://docs.example.com:{}/check HTTP/1.1\r\nHost: docs.example.com\r\n\r\n",
                address.port()
            );
            if let Err(e) = client.write_all(req.as_bytes()) {
                panic!("write: {e}");
            }
            let _ = client.shutdown(Shutdown::Write);
            let mut reply = String::new();
            let _ = client.read_to_string(&mut reply);
            reply
        };

        // 1. Entitlement required -> HTTP 403 with aep.pam.entitlement_required.
        let r1 = ask_once(&socket);
        assert!(r1.starts_with("HTTP/1.1 403 Forbidden"), "{r1}");
        assert!(r1.contains("aep.pam.entitlement_required"), "{r1}");

        // 2. PAM deny -> HTTP 403 pam-denied.
        if let Ok(mut g) = hook.0.lock() {
            *g = PamEgressDecision::Deny {
                reason: String::from("high-risk egress denied"),
            };
        }
        let r2 = ask_once(&socket);
        assert!(r2.starts_with("HTTP/1.1 403 Forbidden"), "{r2}");
        assert!(r2.contains("pam-denied"), "{r2}");

        // 3. PAM allow -> forwarded to upstream server.
        if let Ok(mut g) = hook.0.lock() {
            *g = PamEgressDecision::Allow {
                ocap_lease_id: Some(String::from("lic-pam-01")),
            };
        }
        let r3 = ask_once(&socket);
        assert!(r3.starts_with("HTTP/1.1 200 OK"), "{r3}");

        let _ = proxy.finish();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
