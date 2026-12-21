//! Bounded fixed-point URI canonicalizer and canonical request SHA-256 digest binding.
//!
//! Blocks `%2F`, `%2E`, `%5C`, `%00`, `%25` (double encoding such as `%252f` or `%252e%252e`),
//! `..`, `.` segments, backslashes, NUL bytes and double slashes (`//`) prior to route matching.

use crate::AirlockError;
use sha2::{Digest, Sha256};
use std::borrow::Cow;

/// Maximum fixed-point percent-decoding iterations permitted before rejecting.
pub const MAX_PERCENT_DECODE_PASSES: usize = 4;

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Inspect raw bytes for forbidden percent-escapes (`%2F`, `%2E`, `%5C`, `%00`, `%25`)
/// or malformed `%` sequences, returning `Err` immediately before any decoding allocation.
fn reject_forbidden_percent_escapes(raw: &str) -> Result<bool, AirlockError> {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut saw_percent = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\0' || b < 0x20 || b == 0x7f {
            return Err(AirlockError::InvalidUri(String::from(
                "URI contains forbidden control or NUL byte",
            )));
        }
        if b == b'\\' {
            return Err(AirlockError::InvalidUri(String::from(
                "URI contains forbidden backslash",
            )));
        }
        if b == b'%' {
            saw_percent = true;
            if i + 2 >= bytes.len() {
                return Err(AirlockError::InvalidUri(String::from(
                    "URI contains truncated percent escape",
                )));
            }
            let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) else {
                return Err(AirlockError::InvalidUri(String::from(
                    "URI contains malformed percent escape",
                )));
            };
            let decoded = (hi << 4) | lo;
            match decoded {
                b'/' => {
                    return Err(AirlockError::InvalidUri(String::from(
                        "percent-encoded slash (%2F) refused",
                    )));
                }
                b'.' => {
                    return Err(AirlockError::InvalidUri(String::from(
                        "percent-encoded dot (%2E) refused",
                    )));
                }
                b'\\' => {
                    return Err(AirlockError::InvalidUri(String::from(
                        "percent-encoded backslash (%5C) refused",
                    )));
                }
                0x00 => {
                    return Err(AirlockError::InvalidUri(String::from(
                        "percent-encoded NUL (%00) refused",
                    )));
                }
                b'%' => {
                    return Err(AirlockError::InvalidUri(String::from(
                        "double percent-encoding (%25) refused",
                    )));
                }
                0x01..=0x1f | 0x7f => {
                    return Err(AirlockError::InvalidUri(String::from(
                        "percent-encoded control character refused",
                    )));
                }
                _ => {}
            }
            i += 3;
            continue;
        }
        i += 1;
    }
    Ok(saw_percent)
}

fn percent_decode_once(raw: &str) -> Result<String, AirlockError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(AirlockError::InvalidUri(String::from(
                    "truncated percent escape",
                )));
            }
            let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) else {
                return Err(AirlockError::InvalidUri(String::from(
                    "malformed percent escape",
                )));
            };
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| AirlockError::InvalidUri(String::from("decoded URI is not valid UTF-8")))
}

fn validate_canonical_segments(path: &str) -> Result<(), AirlockError> {
    if !path.starts_with('/') {
        return Err(AirlockError::InvalidUri(String::from(
            "request path must begin with '/'",
        )));
    }
    if path.contains("//") || path.contains('\\') || path.contains('\0') {
        return Err(AirlockError::InvalidUri(String::from(
            "request path contains forbidden '//', backslash or NUL",
        )));
    }
    for seg in path.split('/') {
        if seg == "." || seg == ".." {
            return Err(AirlockError::InvalidUri(String::from(
                "request path contains dot traversal segment",
            )));
        }
    }
    Ok(())
}

/// Zero-allocation fast-path variant of [`canonicalize_request_path`] returning `Cow::Borrowed`
/// whenever the input path is already clean and percent-free.
pub fn canonicalize_request_path_cow(raw_path: &str) -> Result<Cow<'_, str>, AirlockError> {
    if raw_path.is_empty() {
        return Err(AirlockError::InvalidUri(String::from(
            "empty request path refused",
        )));
    }
    let path_only = raw_path.split(['?', '#']).next().unwrap_or("");
    let saw_percent = reject_forbidden_percent_escapes(path_only)?;
    validate_canonical_segments(path_only)?;
    if !saw_percent {
        return Ok(Cow::Borrowed(path_only));
    }

    let mut current = path_only.to_string();
    for pass in 0..MAX_PERCENT_DECODE_PASSES {
        let next = percent_decode_once(&current)?;
        if next == current {
            validate_canonical_segments(&next)?;
            return Ok(Cow::Owned(next));
        }
        let still_percent = reject_forbidden_percent_escapes(&next)?;
        validate_canonical_segments(&next)?;
        current = next;
        if !still_percent {
            return Ok(Cow::Owned(current));
        }
        if pass + 1 == MAX_PERCENT_DECODE_PASSES {
            return Err(AirlockError::InvalidUri(String::from(
                "percent-encoding failed to reach fixed point within 4 passes",
            )));
        }
    }
    Ok(Cow::Owned(current))
}

/// Canonicalize and validate an HTTP request path using bounded fixed-point percent decoding
/// (at most `MAX_PERCENT_DECODE_PASSES = 4` passes), rejecting `%2F`, `%2E`, `%5C`, `%00`, `%25`,
/// `..`, `.`, `\\` and `//`.
pub fn canonicalize_request_path(raw_path: &str) -> Result<String, AirlockError> {
    canonicalize_request_path_cow(raw_path).map(Cow::into_owned)
}

/// Pre-router URI guard for Axum/Tower middleware (HTTP 400 on violation before route matching).
/// Rejects `%2F`, `%2E`, `%5C`, `%00`, `%25`, `..`, `//` and backslashes on the raw path
/// and `%00`/`%25` injection in the raw query string.
pub fn validate_raw_uri_pre_router(raw_uri: &str) -> Result<(), AirlockError> {
    let (raw_path, raw_query) = match raw_uri.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_uri, None),
    };
    let _ = canonicalize_request_path_cow(raw_path)?;
    if let Some(q) = raw_query {
        let _ = reject_forbidden_percent_escapes(q)?;
    }
    Ok(())
}

fn push_len_prefixed(h: &mut Sha256, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    h.update(len.to_be_bytes());
    h.update(bytes);
}

fn push_ascii_lower_len_prefixed(h: &mut Sha256, s: &str) {
    let len = u64::try_from(s.len()).unwrap_or(u64::MAX);
    h.update(len.to_be_bytes());
    if !s.bytes().any(|b| b.is_ascii_uppercase()) {
        h.update(s.as_bytes());
    } else {
        let mut buf = [0u8; 256];
        let bytes = s.as_bytes();
        let mut offset = 0usize;
        while offset < bytes.len() {
            let chunk = (bytes.len() - offset).min(buf.len());
            for (dst, src) in buf[..chunk].iter_mut().zip(&bytes[offset..offset + chunk]) {
                *dst = src.to_ascii_lowercase();
            }
            h.update(&buf[..chunk]);
            offset += chunk;
        }
    }
}

/// Compute a canonical domain-separated SHA-256 hex digest binding HTTP method, scheme, host,
/// canonicalized path, lexicographically sorted query parameters and raw request body bytes.
pub fn canonical_request_digest_sha256(
    method: &str,
    scheme: &str,
    host: &str,
    path: &str,
    query: Option<&str>,
    body: &[u8],
) -> Result<String, AirlockError> {
    let method_trimmed = method.trim();
    if method_trimmed.is_empty()
        || method_trimmed.len() > 24
        || !method_trimmed.bytes().all(|b| b.is_ascii_alphabetic())
    {
        return Err(AirlockError::InvalidUri(format!(
            "invalid HTTP method '{method}'"
        )));
    }
    let mut method_buf = [0u8; 24];
    for (dst, src) in method_buf.iter_mut().zip(method_trimmed.bytes()) {
        *dst = src.to_ascii_uppercase();
    }
    let method_bytes = &method_buf[..method_trimmed.len()];

    let scheme_trimmed = scheme.trim();
    let scheme_bytes: &[u8] = if scheme_trimmed.eq_ignore_ascii_case("https") {
        b"https"
    } else if scheme_trimmed.eq_ignore_ascii_case("http") {
        b"http"
    } else {
        return Err(AirlockError::InvalidUri(format!(
            "unsupported URI scheme '{scheme}'"
        )));
    };

    let host_trimmed = host.trim();
    if host_trimmed.is_empty() || host_trimmed.contains('/') || host_trimmed.contains('@') {
        return Err(AirlockError::InvalidUri(format!("invalid host '{host}'")));
    }
    let canonical_path = canonicalize_request_path_cow(path)?;

    let mut pairs: Vec<(&str, &str)> = Vec::new();
    let mut sorted_query_len: usize = 0;
    if let Some(q) = query.filter(|s| !s.is_empty()) {
        let _ = reject_forbidden_percent_escapes(q)?;
        for part in q.split('&').filter(|p| !p.is_empty()) {
            let (k, v) = part.split_once('=').unwrap_or((part, ""));
            pairs.push((k, v));
        }
        pairs.sort_unstable();
        for (idx, (k, v)) in pairs.iter().enumerate() {
            if idx > 0 {
                sorted_query_len += 1;
            }
            sorted_query_len += k.len();
            if !v.is_empty() {
                sorted_query_len += 1 + v.len();
            }
        }
    }

    let mut h = Sha256::new();
    h.update(b"aep-x402-canonical-request-v1\0");
    push_len_prefixed(&mut h, method_bytes);
    push_len_prefixed(&mut h, scheme_bytes);
    push_ascii_lower_len_prefixed(&mut h, host_trimmed);
    push_len_prefixed(&mut h, canonical_path.as_bytes());
    h.update(
        u64::try_from(sorted_query_len)
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            h.update(b"&");
        }
        h.update(k.as_bytes());
        if !v.is_empty() {
            h.update(b"=");
            h.update(v.as_bytes());
        }
    }
    push_len_prefixed(&mut h, body);
    Ok(hex::encode(h.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t01_blocks_single_and_double_encoded_traversal() {
        for bad in [
            "/v1%2Fx402%2Funlock",
            "/v1%2fx402",
            "/v1/%2e%2e/admin",
            "/v1/%252fadmin",
            "/v1/%252e%252e/secret",
            "/v1/%5csecret",
            "/v1/%00null",
            "/v1/..%2Fhealth",
            "//v1/x402/unlock",
            "/v1/../secret",
            "/v1/./secret",
            "/v1/bad\\path",
        ] {
            assert!(
                canonicalize_request_path(bad).is_err(),
                "expected refusal for {bad}"
            );
            assert!(
                validate_raw_uri_pre_router(bad).is_err(),
                "expected pre-router refusal for {bad}"
            );
        }
        assert_eq!(
            canonicalize_request_path("/v1/cartridge/aep-starter-addon-v1/purchase").ok(),
            Some(String::from("/v1/cartridge/aep-starter-addon-v1/purchase"))
        );
    }

    #[test]
    fn canonical_digest_sorts_query_deterministically() {
        let d1 = canonical_request_digest_sha256(
            "post",
            "HTTPS",
            "API.FA.NEWLISBON.AGENCY",
            "/v1/probe",
            Some("b=2&a=1"),
            br#"{"ok":true}"#,
        )
        .expect("d1");
        let d2 = canonical_request_digest_sha256(
            "POST",
            "https",
            "api.fa.newlisbon.agency",
            "/v1/probe",
            Some("a=1&b=2"),
            br#"{"ok":true}"#,
        )
        .expect("d2");
        assert_eq!(d1, d2);
        assert_eq!(d1.len(), 64);
    }
}
