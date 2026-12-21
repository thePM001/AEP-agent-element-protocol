//! Cryptographic Biscuit lease verification, session ID validation and loopback
//! HTTP URL/request validation shared across `aep-runspace-sdk` transports.

use crate::types::{DockedLeaseInfo, RunspaceSdkError};
use ring::signature::{Ed25519KeyPair, UnparsedPublicKey, ED25519};
use sha2::{Digest, Sha256};
use std::net::{SocketAddr, ToSocketAddrs};
use url::{Host, Url};

/// Domain prefix for canonical length-prefixed `.aep-cart` v2 Biscuit lease bytes.
pub const LEASE_CANONICAL_DOMAIN: &[u8] = b"aep.cartridge.lease.v2\0";
/// Maximum permitted Runspace session identifier length in ASCII bytes.
pub const MAX_SESSION_ID_LEN: usize = 128;

/// Validate that `session_id` matches `^[A-Za-z0-9._-]{1,128}$` and is not `.` or `..`.
pub fn validate_session_id(session_id: &str) -> Result<(), RunspaceSdkError> {
    if session_id.is_empty() || session_id.len() > MAX_SESSION_ID_LEN {
        return Err(RunspaceSdkError::InvalidRequest(
            "session_id must be 1 to 128 ASCII characters".into(),
        ));
    }
    if session_id == "." || session_id == ".." {
        return Err(RunspaceSdkError::InvalidRequest(
            "session_id must not be '.' or '..'".into(),
        ));
    }
    if !session_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
    {
        return Err(RunspaceSdkError::InvalidRequest(
            "session_id contains forbidden characters".into(),
        ));
    }
    Ok(())
}

fn push_len_prefixed(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Deterministic length-prefixed canonical bytes covered by `biscuit_seal_sha256`
/// and the detached Ed25519 issuer signature (`biscuit_signature_hex`).
pub fn canonical_lease_bytes(lease: &DockedLeaseInfo) -> Vec<u8> {
    let cap = LEASE_CANONICAL_DOMAIN.len()
        + 12
        + lease.sku_id.len()
        + lease.licence_id.len()
        + lease.node_did.len()
        + 33;
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(LEASE_CANONICAL_DOMAIN);
    push_len_prefixed(&mut out, &lease.sku_id);
    push_len_prefixed(&mut out, &lease.licence_id);
    push_len_prefixed(&mut out, &lease.node_did);
    out.extend_from_slice(&lease.seat_slot.to_be_bytes());
    out.extend_from_slice(&lease.max_active_nodes.to_be_bytes());
    out.extend_from_slice(&lease.not_before_unix.to_be_bytes());
    out.extend_from_slice(&lease.not_after_unix.to_be_bytes());
    out.push(u8::from(lease.revoked));
    out.extend_from_slice(&(lease.forensic_table_bytes as u64).to_be_bytes());
    out
}

/// Compute the lowercase 64-hex SHA-256 digest over [`canonical_lease_bytes`].
pub fn compute_lease_seal_sha256(lease: &DockedLeaseInfo) -> String {
    hex::encode(Sha256::digest(canonical_lease_bytes(lease)))
}

/// Seal and sign `lease` in place with a PKCS#8 Ed25519 issuer keypair.
pub fn sign_lease_ed25519(
    lease: &mut DockedLeaseInfo,
    pkcs8_bytes: &[u8],
) -> Result<(), RunspaceSdkError> {
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8_bytes).map_err(|_| {
        RunspaceSdkError::InvalidRequest("invalid Ed25519 PKCS#8 issuer key".into())
    })?;
    let canon = canonical_lease_bytes(lease);
    lease.biscuit_seal_sha256 = hex::encode(Sha256::digest(&canon));
    lease.biscuit_signature_hex = hex::encode(kp.sign(&canon).as_ref());
    Ok(())
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a
        .iter()
        .zip(b.iter())
        .fold(0u8, |acc, (&x, &y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// Verify `biscuit_seal_sha256` (constant-time) and `biscuit_signature_hex` (Ed25519)
/// against pinned 32-byte raw issuer public keys (`DENY on miss`).
pub fn verify_lease_signature(
    lease: &DockedLeaseInfo,
    trusted_issuer_public_keys_hex: &[String],
) -> Result<(), RunspaceSdkError> {
    if trusted_issuer_public_keys_hex.is_empty() {
        return Err(RunspaceSdkError::entitlement_required(
            "no trusted Biscuit issuer public keys configured",
        ));
    }
    let presented_seal = hex::decode(lease.biscuit_seal_sha256.trim())
        .map_err(|_| RunspaceSdkError::entitlement_required("malformed Biscuit seal hex"))?;
    if presented_seal.len() != 32 {
        return Err(RunspaceSdkError::entitlement_required(
            "invalid Biscuit seal digest length",
        ));
    }
    let canon = canonical_lease_bytes(lease);
    let expected_seal = Sha256::digest(&canon);
    if !ct_eq_bytes(&presented_seal, expected_seal.as_slice()) {
        return Err(RunspaceSdkError::entitlement_required(
            "Biscuit seal SHA-256 mismatch",
        ));
    }
    let sig_bytes = hex::decode(lease.biscuit_signature_hex.trim())
        .map_err(|_| RunspaceSdkError::entitlement_required("malformed Biscuit signature hex"))?;
    if sig_bytes.len() != 64 {
        return Err(RunspaceSdkError::entitlement_required(
            "missing or invalid 64-byte Ed25519 Biscuit signature",
        ));
    }
    for pk_hex in trusted_issuer_public_keys_hex {
        let Ok(pk_bytes) = hex::decode(pk_hex.trim()) else {
            continue;
        };
        if pk_bytes.len() != 32 {
            continue;
        }
        let verifier = UnparsedPublicKey::new(&ED25519, &pk_bytes);
        if verifier.verify(&canon, &sig_bytes).is_ok() {
            return Ok(());
        }
    }
    Err(RunspaceSdkError::entitlement_required(
        "Biscuit Ed25519 signature did not verify against any trusted issuer key",
    ))
}

/// Parse `base_url` strictly as an `http://` loopback origin with no userinfo, query,
/// fragment, non-root path or control characters (`DENY on miss` on `https://`).
pub(crate) fn parse_loopback_base_url(
    base_url: &str,
) -> Result<(SocketAddr, String), RunspaceSdkError> {
    if base_url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(RunspaceSdkError::InvalidRequest(
            "base_url must not contain whitespace or control characters".into(),
        ));
    }
    let parsed = Url::parse(base_url)
        .map_err(|e| RunspaceSdkError::InvalidRequest(format!("invalid base_url: {e}")))?;
    if parsed.scheme() != "http" {
        return Err(RunspaceSdkError::InvalidRequest(
            "LoopbackHttpRoundTripper only accepts plaintext http:// loopback URLs".into(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(RunspaceSdkError::InvalidRequest(
            "base_url must not contain userinfo".into(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(RunspaceSdkError::InvalidRequest(
            "base_url must not contain query or fragment".into(),
        ));
    }
    if parsed.path() != "/" && !parsed.path().is_empty() {
        return Err(RunspaceSdkError::InvalidRequest(
            "base_url must not contain a path".into(),
        ));
    }
    let port = parsed.port_or_known_default().unwrap_or(80);
    let (addr, host_header) = match parsed.host() {
        Some(Host::Ipv4(v4)) if v4.is_loopback() => {
            (SocketAddr::from((v4, port)), format!("{v4}:{port}"))
        }
        Some(Host::Ipv6(v6)) if v6.is_loopback() => {
            (SocketAddr::from((v6, port)), format!("[{v6}]:{port}"))
        }
        Some(Host::Domain(d)) if d.eq_ignore_ascii_case("localhost") => {
            let addrs: Vec<SocketAddr> = (d, port)
                .to_socket_addrs()
                .map_err(|e| RunspaceSdkError::TransportError {
                    status: 0,
                    detail: format!("resolve localhost:{port}: {e}"),
                })?
                .collect();
            let Some(&first) = addrs.first() else {
                return Err(RunspaceSdkError::TransportError {
                    status: 0,
                    detail: format!("localhost:{port} resolved to no address"),
                });
            };
            if !addrs.iter().all(|a| a.ip().is_loopback()) {
                return Err(RunspaceSdkError::InvalidRequest(
                    "localhost resolved to a non-loopback address".into(),
                ));
            }
            (first, format!("localhost:{port}"))
        }
        _ => {
            return Err(RunspaceSdkError::InvalidRequest(
                "base_url host must be loopback (127.0.0.0/8, ::1 or localhost)".into(),
            ));
        }
    };
    Ok((addr, host_header))
}

/// Validate HTTP method and request-target path against CRLF or header injection.
pub(crate) fn validate_http_request_line(method: &str, path: &str) -> Result<(), RunspaceSdkError> {
    if !matches!(method, "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD") {
        return Err(RunspaceSdkError::InvalidRequest(format!(
            "unsupported HTTP method '{method}'"
        )));
    }
    if !path.starts_with('/') || path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(RunspaceSdkError::InvalidRequest(
            "HTTP request path must start with '/' and contain no whitespace or control bytes"
                .into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transports::{HttpRequest, HttpRoundTripper, LoopbackHttpRoundTripper};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::Duration;

    #[test]
    fn loopback_url_and_request_line_reject_unsafe_inputs() {
        for bad_url in [
            "https://127.0.0.1:8090",
            "http://192.0.2.1:80",
            "http://127.0.0.1:8090?x=1",
            "http://127.0.0.1:8090#frag",
            "http://127.0.0.1:8090/prefix",
            "http://127.0.0.1:8090\r\n",
            "ftp://127.0.0.1:21",
        ] {
            assert!(
                parse_loopback_base_url(bad_url).is_err(),
                "expected refusal for {bad_url:?}"
            );
        }
        let mut with_user = Url::parse("http://127.0.0.1:8090").expect("base");
        assert!(with_user.set_username("caller").is_ok());
        assert!(parse_loopback_base_url(with_user.as_str()).is_err());
        assert!(with_user.set_password(Some("token")).is_ok());
        assert!(parse_loopback_base_url(with_user.as_str()).is_err());
        assert!(parse_loopback_base_url("http://127.0.0.1:8090").is_ok());
        assert!(parse_loopback_base_url("http://[::1]:8090/").is_ok());
        assert!(validate_http_request_line("TRACE", "/v1").is_err());
        assert!(validate_http_request_line("GET", "relative").is_err());
        assert!(validate_http_request_line("GET", "/v1\r\nX-Inject: 1").is_err());
        assert!(validate_http_request_line("POST", "/v1/runspaces/open").is_ok());
    }

    #[test]
    fn loopback_round_tripper_enforces_response_size_cap() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = std::thread::spawn(move || {
            for (idx, stream) in listener.incoming().take(2).enumerate() {
                let Ok(mut s) = stream else { break };
                let mut req_buf = [0u8; 512];
                let _ = s.read(&mut req_buf);
                let body = if idx == 0 {
                    r#"{"ok":true}"#.to_string()
                } else {
                    "x".repeat(512)
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });
        let rt = LoopbackHttpRoundTripper::new(Duration::from_secs(2), 128);
        let base = format!("http://127.0.0.1:{port}");
        let ok = rt
            .send(
                &base,
                HttpRequest {
                    method: "GET".into(),
                    path: "/ok".into(),
                    headers: std::collections::BTreeMap::new(),
                    body: None,
                },
            )
            .expect("small response allowed");
        assert_eq!(ok.status, 200);
        let big = rt.send(
            &base,
            HttpRequest {
                method: "GET".into(),
                path: "/big".into(),
                headers: std::collections::BTreeMap::new(),
                body: None,
            },
        );
        assert!(matches!(big, Err(RunspaceSdkError::TransportError { .. })));
        let _ = server.join();
    }
}
