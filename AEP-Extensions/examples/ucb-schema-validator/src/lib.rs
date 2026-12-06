//! Deterministic typed UCB schema validator wall (`wasm_extension`).
//!
//! Compiles to `wasm32-unknown-unknown` with zero external dependencies
//! and zero `unsafe` code. Runs identically inside
//! both AEP 2.9 Base Node and AEP 3.0 AX Runspaces via `aep-wasm-sandbox`.

#![deny(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::sync::Mutex;

/// Maximum envelope length accepted by the deterministic validator.
pub const MAX_ENVELOPE_BYTES: usize = 4096;

/// Canonical safe UCB verb numeric codes.
pub const VERB_HTTP_GET_SCOPED: i32 = 100;
pub const VERB_SCHEMA_VALIDATE: i32 = 101;
pub const VERB_DRY_RUN_DIFF: i32 = 102;
pub const VERB_KV_SESSION_STATE: i32 = 103;

static ENVELOPE_BUF: Mutex<Vec<u8>> = Mutex::new(Vec::new());

/// Validates a canonical numeric UCB verb code.
/// Returns `1` (ALLOW) for safe standard zero-shell verbs and `0` (DENY) otherwise.
pub fn validate_verb_code(verb_code: i32) -> i32 {
    match verb_code {
        VERB_HTTP_GET_SCOPED | VERB_SCHEMA_VALIDATE | VERB_DRY_RUN_DIFF | VERB_KV_SESSION_STATE => {
            1
        }
        _ => 0,
    }
}

/// Validates a canonical UTF-8 UCB envelope string (`ucb:v1;verb=<name>;...`).
/// Returns `1` (ALLOW) only when the envelope is valid, bounded and free of
/// shell or path traversal directives; returns `0` (DENY) on any miss.
pub fn validate_ucb_envelope_bytes(bytes: &[u8]) -> i32 {
    if bytes.is_empty() || bytes.len() > MAX_ENVELOPE_BYTES {
        return 0;
    }
    if bytes.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return 0;
    }
    let Ok(text) = core::str::from_utf8(bytes) else {
        return 0;
    };
    if !text.starts_with("ucb:v1;") {
        return 0;
    }
    if text.contains("..") || text.contains("shell:") || text.contains("exec:") {
        return 0;
    }

    let mut verb: Option<&str> = None;
    let mut has_scope = false;
    for part in text.split(';').skip(1) {
        if let Some(v) = part.strip_prefix("verb=") {
            verb = Some(v);
        } else if let Some(s) = part.strip_prefix("scope=") {
            if !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
            {
                has_scope = true;
            } else {
                return 0;
            }
        }
    }

    let verb_ok = matches!(
        verb,
        Some("http_get_scoped" | "schema_validate" | "dry_run_diff" | "kv_session_state")
    );
    if verb_ok && has_scope {
        1
    } else {
        0
    }
}

/// WASM ABI entry point for scalar UCB verb validation (`evaluate(i32) -> i32`).
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn evaluate(verb_code: i32) -> i32 {
    validate_verb_code(verb_code)
}

/// WASM ABI entry point clearing the guest envelope buffer before streaming bytes.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn reset_envelope() {
    if let Ok(mut buf) = ENVELOPE_BUF.lock() {
        buf.clear();
    }
}

/// WASM ABI entry point appending one byte to the guest envelope buffer.
/// Returns `1` on accept and `0` on overflow or out-of-range byte.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn push_envelope_byte(byte: i32) -> i32 {
    let Ok(b) = u8::try_from(byte) else {
        return 0;
    };
    let Ok(mut buf) = ENVELOPE_BUF.lock() else {
        return 0;
    };
    if buf.len() >= MAX_ENVELOPE_BYTES {
        return 0;
    }
    buf.push(b);
    1
}

/// WASM ABI entry point validating the buffered UCB envelope (`1` = ALLOW, `0` = DENY).
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn validate_envelope() -> i32 {
    let Ok(buf) = ENVELOPE_BUF.lock() else {
        return 0;
    };
    validate_ucb_envelope_bytes(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_safe_verbs_and_denies_unknown_or_shell() {
        assert_eq!(validate_verb_code(VERB_HTTP_GET_SCOPED), 1);
        assert_eq!(validate_verb_code(VERB_SCHEMA_VALIDATE), 1);
        assert_eq!(validate_verb_code(VERB_DRY_RUN_DIFF), 1);
        assert_eq!(validate_verb_code(VERB_KV_SESSION_STATE), 1);
        assert_eq!(validate_verb_code(0), 0);
        assert_eq!(validate_verb_code(999), 0);
        assert_eq!(validate_verb_code(-1), 0);
    }

    #[test]
    fn validates_typed_ucb_envelopes_deterministically() {
        assert_eq!(
            validate_ucb_envelope_bytes(b"ucb:v1;verb=http_get_scoped;scope=docs.public"),
            1
        );
        assert_eq!(
            validate_ucb_envelope_bytes(b"ucb:v1;verb=schema_validate;scope=policy-v1"),
            1
        );
        assert_eq!(
            validate_ucb_envelope_bytes(b"ucb:v1;verb=shell:rm;scope=root"),
            0
        );
        assert_eq!(
            validate_ucb_envelope_bytes(b"ucb:v1;verb=http_get_scoped;scope=../etc"),
            0
        );
        assert_eq!(validate_ucb_envelope_bytes(b""), 0);
    }
}
