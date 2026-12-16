//! Reusable host-delegated authentication helpers for mTLS fingerprints,
//! RFC 9421 HTTP Message Signature bases, content digests and UCB agent credentials.
//!
//! All hashing and constant-time comparisons delegate strictly to `HostCrypto` so
//! guest nodelets stay compact with zero unsafe blocks.

use crate::host::HostCrypto;
use crate::sha256::decode_hex;

/// Normalize a colon- or space-separated SHA-256 certificate fingerprint to 64 lowercase hex chars.
pub fn normalize_fingerprint(raw: &str) -> Result<String, &'static str> {
    let mut out = String::with_capacity(64);
    for b in raw.bytes() {
        if matches!(b, b':' | b' ' | b'-' | b'\t') {
            continue;
        }
        let low = b.to_ascii_lowercase();
        if !(low.is_ascii_digit() || (b'a'..=b'f').contains(&low)) {
            return Err("invalid hex digit in certificate fingerprint");
        }
        out.push(low as char);
    }
    if out.len() != 64 {
        return Err("certificate fingerprint must decode to 64 lowercase hex chars");
    }
    Ok(out)
}

/// Encode raw bytes as standard RFC 4648 base64 without external crate overhead.
#[must_use]
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for c in chunks {
        let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
    }
    match rem {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

/// Compute RFC 9530 `Content-Digest` header (`sha-256=:<base64>:`) via `HostCrypto`.
#[must_use]
pub fn compute_content_digest(body: &[u8], crypto: &dyn HostCrypto) -> String {
    let hex_digest = crypto.sha256_hex(body);
    let raw = decode_hex(&hex_digest).unwrap_or_default();
    format!("sha-256=:{}:", base64_encode(&raw))
}

/// Build canonical RFC 9421 HTTP Message Signature base string.
#[must_use]
pub fn build_rfc9421_signature_base(
    method: &str,
    path: &str,
    content_digest: &str,
    signature_params: &str,
) -> String {
    format!(
        "\"@method\": {}\n\"@path\": {}\n\"content-digest\": {}\n\"@signature-params\": {}",
        method.to_ascii_uppercase(),
        path,
        content_digest,
        signature_params
    )
}

/// Derive a deterministic UCB per-agent credential hash via `HostCrypto`.
#[must_use]
pub fn ucb_credential_hash_hex(secret: &str, crypto: &dyn HostCrypto) -> String {
    crypto.sha256_hex(format!("aep.ucb.cred.v1|{secret}").as_bytes())
}
