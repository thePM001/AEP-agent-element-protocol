//! Mandatory security configuration, authentication, CORS, rate-limiting and
//! canonical path-allowlist middleware for the Agent Control Hub HTTP router.

use super::{deny, now_unix_secs, SharedHubState};
use axum::extract::{Request, State};
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    AUTHORIZATION, ORIGIN, VARY,
};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// HTTP header accepting the Hub API key alongside `Authorization: Bearer <key>`.
pub const HUB_KEY_HEADER: &str = "x-aep-hub-key";
/// Default maximum Hub HTTP request body size (1 MiB).
pub const HUB_DEFAULT_MAX_BODY_BYTES: usize = 1_048_576;
/// Default maximum Hub HTTP request handling duration (15 s).
pub const HUB_DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Default HTTP header read timeout recommended for listeners serving the Hub router (10 s).
pub const HUB_DEFAULT_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// Default per-caller request rate ceiling per 1 s pulse.
pub const HUB_DEFAULT_MAX_RPS: u32 = 64;
/// Maximum tracked `(caller, second)` entries inside the Hub in-memory rate limiter.
pub const HUB_MAX_RATE_LIMIT_ENTRIES: usize = 4_096;

/// Verified client certificate SHA-256 hex fingerprint attached by a TLS terminator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubClientCertFingerprint(pub String);

/// Mandatory security configuration for the Agent Control Hub HTTP router.
///
/// The default configuration enforces `DENY on miss`: zero API keys, zero mTLS
/// fingerprints, zero allowed CORS origins and zero allowed filesystem roots.
#[derive(Debug, Clone)]
pub struct HubHttpSecurityConfig {
    pub(super) api_key_digest: Option<[u8; 32]>,
    pub(super) allowed_mtls_fingerprints: Vec<[u8; 32]>,
    pub(super) allowed_origins: Vec<String>,
    pub(super) max_requests_per_second: u32,
    pub(super) max_body_bytes: usize,
    pub(super) request_timeout: Duration,
    pub(super) allowed_root_dirs: Vec<PathBuf>,
}

impl Default for HubHttpSecurityConfig {
    fn default() -> Self {
        Self {
            api_key_digest: None,
            allowed_mtls_fingerprints: Vec::new(),
            allowed_origins: Vec::new(),
            max_requests_per_second: HUB_DEFAULT_MAX_RPS,
            max_body_bytes: HUB_DEFAULT_MAX_BODY_BYTES,
            request_timeout: HUB_DEFAULT_REQUEST_TIMEOUT,
            allowed_root_dirs: Vec::new(),
        }
    }
}

impl HubHttpSecurityConfig {
    /// Load API key from `AEP_HUB_API_KEY` when set and non-empty (leaving all other limits at
    /// strict `DENY on miss` defaults).
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Ok(raw) = std::env::var("AEP_HUB_API_KEY") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                cfg.api_key_digest = Some(hash_secret(trimmed));
            }
        }
        cfg
    }

    pub fn with_api_key(mut self, key: &str) -> Self {
        let trimmed = key.trim();
        self.api_key_digest = if trimmed.is_empty() {
            None
        } else {
            Some(hash_secret(trimmed))
        };
        self
    }

    pub fn with_mtls_fingerprint(mut self, fingerprint_hex: &str) -> Self {
        let norm = fingerprint_hex.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            self.allowed_mtls_fingerprints.push(hash_secret(&norm));
        }
        self
    }

    pub fn with_allowed_origin(mut self, origin: impl Into<String>) -> Self {
        let o = origin.into().trim().to_string();
        if !o.is_empty() && o != "*" {
            self.allowed_origins.push(o);
        }
        self
    }

    pub fn with_max_requests_per_second(mut self, rps: u32) -> Self {
        self.max_requests_per_second = rps.max(1);
        self
    }

    pub fn with_max_body_bytes(mut self, bytes: usize) -> Self {
        self.max_body_bytes = bytes.max(256);
        self
    }

    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout.max(Duration::from_millis(10));
        self
    }

    /// Canonicalize and register an allowlisted filesystem root for checkpoint, rollback and mount
    /// operations. Returns an error if the directory does not exist or cannot be canonicalized.
    pub fn allow_root_dir(mut self, root: &Path) -> Result<Self, String> {
        let canon = std::fs::canonicalize(root)
            .map_err(|e| format!("hub allowed root {}: {e}", root.display()))?;
        if !canon.is_dir() {
            return Err(format!(
                "hub allowed root {} is not a directory",
                canon.display()
            ));
        }
        self.allowed_root_dirs.push(canon);
        Ok(self)
    }
}

pub(super) struct HubRateLimiter {
    pub(super) counters: HashMap<(String, u64), u32>,
}

impl HubRateLimiter {
    pub(super) fn new() -> Self {
        Self {
            counters: HashMap::new(),
        }
    }

    fn check(&mut self, caller: &str, max_rps: u32) -> bool {
        self.check_at(caller, now_unix_secs(), max_rps)
    }

    pub(super) fn check_at(&mut self, caller: &str, slot: u64, max_rps: u32) -> bool {
        let key = (caller.to_string(), slot);
        let current = self.counters.get(&key).copied().unwrap_or(0);
        if current >= max_rps {
            return false;
        }
        if self.counters.len() >= HUB_MAX_RATE_LIMIT_ENTRIES && !self.counters.contains_key(&key) {
            self.counters.retain(|(_, s), _| *s >= slot);
            if self.counters.len() >= HUB_MAX_RATE_LIMIT_ENTRIES {
                return false;
            }
        }
        self.counters.insert(key, current.saturating_add(1));
        true
    }
}

pub(super) struct HubRouterContext {
    pub(super) runtime: SharedHubState,
    pub(super) security: HubHttpSecurityConfig,
    pub(super) limiter: Mutex<HubRateLimiter>,
}

pub(super) type SharedHubCtx = Arc<HubRouterContext>;

fn hash_secret(raw: &str) -> [u8; 32] {
    Sha256::digest(raw.as_bytes()).into()
}

fn ct_eq_digest(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn extract_hub_key(headers: &HeaderMap) -> Option<String> {
    if let Some(v) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        let trimmed = v.trim();
        if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
            let tok = trimmed[7..].trim();
            if !tok.is_empty() {
                return Some(tok.to_string());
            }
        }
    }
    headers
        .get(HUB_KEY_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn apply_cors_headers(resp: &mut Response, origin: &str) {
    if let Ok(val) = HeaderValue::from_str(origin) {
        let headers = resp.headers_mut();
        headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, val);
        headers.insert(VARY, HeaderValue::from_static("Origin"));
        headers.insert(
            ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, PUT, DELETE, OPTIONS"),
        );
        headers.insert(
            ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("authorization, content-type, x-aep-hub-key"),
        );
    }
}

pub(super) async fn hub_guard_middleware(
    State(ctx): State<SharedHubCtx>,
    req: Request,
    next: Next,
) -> Response {
    // 1. Explicit CORS check (no wildcard; DENY on miss for unknown Origin).
    let matched_origin = if let Some(raw_origin) = req.headers().get(ORIGIN) {
        let Ok(origin_str) = raw_origin.to_str() else {
            return deny(StatusCode::FORBIDDEN, "invalid Origin header").into_response();
        };
        let allowed = ctx.security.allowed_origins.iter().any(|o| o == origin_str);
        if !allowed {
            return deny(
                StatusCode::FORBIDDEN,
                "cross-origin request denied by Hub CORS allowlist (DENY on miss)",
            )
            .into_response();
        }
        Some(origin_str.to_string())
    } else {
        None
    };

    if req.method() == Method::OPTIONS {
        if let Some(origin) = matched_origin {
            let mut resp = StatusCode::NO_CONTENT.into_response();
            apply_cors_headers(&mut resp, &origin);
            return resp;
        }
        return deny(StatusCode::FORBIDDEN, "OPTIONS requires allowlisted Origin").into_response();
    }

    // 2. Mandatory constant-time API key or mTLS client certificate fingerprint auth.
    let mut caller_id: Option<String> = None;
    if let Some(expected) = ctx.security.api_key_digest {
        if let Some(presented) = extract_hub_key(req.headers()) {
            let digest = hash_secret(&presented);
            if ct_eq_digest(&digest, &expected) {
                caller_id = Some(String::from("api-key"));
            }
        }
    }
    let allowed_fps = &ctx.security.allowed_mtls_fingerprints;
    if caller_id.is_none() && !allowed_fps.is_empty() {
        if let Some(fp) = req.extensions().get::<HubClientCertFingerprint>() {
            let norm = fp.0.trim().to_ascii_lowercase();
            let digest = hash_secret(&norm);
            let fp_ok = allowed_fps
                .iter()
                .any(|allowed| ct_eq_digest(&digest, allowed));
            if fp_ok {
                caller_id = Some(format!("mtls:{norm}"));
            }
        }
    }
    let Some(caller) = caller_id else {
        let mut resp = deny(
            StatusCode::UNAUTHORIZED,
            "Hub authentication required (DENY on miss)",
        )
        .into_response();
        if let Some(origin) = matched_origin {
            apply_cors_headers(&mut resp, &origin);
        }
        return resp;
    };

    // 3. Bounded per-caller rate limit per 1 s pulse.
    let permitted = match ctx.limiter.lock() {
        Ok(mut lim) => lim.check(&caller, ctx.security.max_requests_per_second),
        Err(_) => false,
    };
    if !permitted {
        let mut resp =
            deny(StatusCode::TOO_MANY_REQUESTS, "Hub rate limit exceeded").into_response();
        if let Some(origin) = matched_origin {
            apply_cors_headers(&mut resp, &origin);
        }
        return resp;
    }

    // 4. Bounded request handling timeout.
    let mut resp = match tokio::time::timeout(ctx.security.request_timeout, next.run(req)).await {
        Ok(r) => r,
        Err(_) => deny(StatusCode::REQUEST_TIMEOUT, "Hub request timed out").into_response(),
    };
    if let Some(origin) = matched_origin {
        apply_cors_headers(&mut resp, &origin);
    }
    resp
}

pub(super) fn reject_caller_clock<T>(
    supplied: &Option<T>,
    field: &str,
) -> Result<(), (StatusCode, Json<Value>)> {
    if supplied.is_some() {
        return Err(deny(
            StatusCode::FORBIDDEN,
            format!("caller-supplied {field} is forbidden; timestamps are derived server-side"),
        ));
    }
    Ok(())
}

pub(super) fn resolve_allowed_dir(
    raw: &Path,
    allowed_roots: &[PathBuf],
) -> Result<PathBuf, (StatusCode, Json<Value>)> {
    if allowed_roots.is_empty() {
        return Err(deny(
            StatusCode::FORBIDDEN,
            "no allowlisted filesystem roots configured on Hub (DENY on miss)",
        ));
    }
    if raw.as_os_str().is_empty() {
        return Err(deny(StatusCode::FORBIDDEN, "path must not be empty"));
    }
    if raw.to_string_lossy().contains('\0') {
        return Err(deny(StatusCode::FORBIDDEN, "path contains NUL byte"));
    }
    for comp in raw.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(deny(
                StatusCode::FORBIDDEN,
                "path traversal component '..' is forbidden (DENY on miss)",
            ));
        }
    }
    let canonical = std::fs::canonicalize(raw).map_err(|_| {
        deny(
            StatusCode::FORBIDDEN,
            "path does not resolve inside allowlisted roots",
        )
    })?;
    if !canonical.is_dir() {
        return Err(deny(StatusCode::FORBIDDEN, "path must be a directory"));
    }
    if !allowed_roots.iter().any(|root| canonical.starts_with(root)) {
        return Err(deny(
            StatusCode::FORBIDDEN,
            "canonical path escapes allowlisted Hub roots (DENY on miss)",
        ));
    }
    Ok(canonical)
}
