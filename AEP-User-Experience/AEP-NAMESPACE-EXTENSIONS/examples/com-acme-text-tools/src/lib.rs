//! Reference 3rd-party signed reverse-domain `nodelet_extension` WASM pack
//! (`com.acme.texttools`) under `AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/`.
//!
//! Compiles to `wasm32-unknown-unknown` with zero external dependencies and
//! zero `unsafe` blocks, executing inside `aep-wasm-sandbox` within strict
//! 4 MiB (`max_memory_pages <= 64`) and 1,000,000 fuel bounds.

#![deny(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::sync::Mutex;

pub const MAX_TEXT_PAYLOAD_BYTES: usize = 4096;
pub const ACTION_COUNT_WORDS: i32 = 200;
pub const ACTION_NORMALIZE_TEXT: i32 = 201;
pub const ACTION_CHECK_POLICY: i32 = 202;

/// Parsed text-tool invocation payload streamed through the WASM ABI buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextToolInvocation<'a> {
    pub canonical_verb: &'a str,
    pub tenant_scope: &'a str,
    pub body: &'a str,
}

static STREAM_BUFFER: Mutex<Vec<u8>> = Mutex::new(Vec::new());

/// Count whitespace-delimited words in a bounded UTF-8 text payload.
#[must_use]
pub fn count_words(text: &str) -> usize {
    text.split_whitespace().count()
}

/// Normalize whitespace and lowercase ASCII letters without external crates.
#[must_use]
pub fn normalize_whitespace_lower(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_space = true;
    for ch in text.chars() {
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Parse a structured `nodelet:v1|verb=<ext:...>|scope=<scope>|text=<body>` frame.
pub fn parse_text_invocation(raw: &[u8]) -> Option<TextToolInvocation<'_>> {
    if raw.is_empty() || raw.len() > MAX_TEXT_PAYLOAD_BYTES {
        return None;
    }
    if raw
        .iter()
        .any(|&b| (b < 0x20 && b != b'\t' && b != b'\n') || b == 0x7f)
    {
        return None;
    }
    let text = core::str::from_utf8(raw).ok()?;
    let rest = text.strip_prefix("nodelet:v1|")?;
    let mut canonical_verb: Option<&str> = None;
    let mut tenant_scope: Option<&str> = None;
    let mut body: Option<&str> = None;

    for segment in rest.split('|') {
        if let Some(v) = segment.strip_prefix("verb=") {
            canonical_verb = Some(v);
        } else if let Some(s) = segment.strip_prefix("scope=") {
            tenant_scope = Some(s);
        } else if let Some(t) = segment.strip_prefix("text=") {
            body = Some(t);
        }
    }

    let verb = canonical_verb?;
    let scope = tenant_scope?;
    let payload = body.unwrap_or("");
    if !matches!(
        verb,
        "ext:com.acme.texttools:count_words" | "ext:com.acme.texttools:normalize_text"
    ) {
        return None;
    }
    if scope.is_empty()
        || scope.contains("..")
        || !scope
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return None;
    }
    Some(TextToolInvocation {
        canonical_verb: verb,
        tenant_scope: scope,
        body: payload,
    })
}

/// Evaluate a streamed text-tool invocation: returns `1` on governed allow, `0` on deny.
#[must_use]
pub fn execute_streamed_invocation(raw: &[u8]) -> i32 {
    let Some(inv) = parse_text_invocation(raw) else {
        return 0;
    };
    match inv.canonical_verb {
        "ext:com.acme.texttools:count_words" => {
            if count_words(inv.body) <= 512 {
                1
            } else {
                0
            }
        }
        "ext:com.acme.texttools:normalize_text" => {
            let norm = normalize_whitespace_lower(inv.body);
            if norm.len() <= MAX_TEXT_PAYLOAD_BYTES {
                1
            } else {
                0
            }
        }
        _ => 0,
    }
}

/// WASM ABI entry point for scalar action code admission (`evaluate(i32) -> i32`).
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn evaluate(action_code: i32) -> i32 {
    match action_code {
        ACTION_COUNT_WORDS | ACTION_NORMALIZE_TEXT | ACTION_CHECK_POLICY => 1,
        _ => 0,
    }
}

/// WASM ABI entry point clearing the guest stream buffer.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn reset_envelope() {
    if let Ok(mut guard) = STREAM_BUFFER.lock() {
        guard.clear();
    }
}

/// WASM ABI entry point appending one byte to the guest stream buffer.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn push_envelope_byte(byte: i32) -> i32 {
    let Ok(val) = u8::try_from(byte) else {
        return 0;
    };
    let Ok(mut guard) = STREAM_BUFFER.lock() else {
        return 0;
    };
    if guard.len() >= MAX_TEXT_PAYLOAD_BYTES {
        return 0;
    }
    guard.push(val);
    1
}

/// WASM ABI entry point executing the buffered text-tool invocation (`1` = ALLOW, `0` = DENY).
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn validate_envelope() -> i32 {
    let Ok(guard) = STREAM_BUFFER.lock() else {
        return 0;
    };
    execute_streamed_invocation(&guard)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executes_reverse_domain_text_tools_and_denies_squatted_verbs() {
        assert_eq!(evaluate(ACTION_COUNT_WORDS), 1);
        assert_eq!(evaluate(ACTION_NORMALIZE_TEXT), 1);
        assert_eq!(evaluate(999), 0);
        assert_eq!(count_words("  Hello   governed   world  "), 3);
        assert_eq!(
            normalize_whitespace_lower("  Hello   AEP  Nodelet "),
            "hello aep nodelet"
        );

        let valid = b"nodelet:v1|verb=ext:com.acme.texttools:count_words|scope=tenant.acme|text=hello world";
        assert_eq!(execute_streamed_invocation(valid), 1);

        let squatted = b"nodelet:v1|verb=ext:aep.core.spoof:count_words|scope=tenant.acme|text=hi";
        assert_eq!(execute_streamed_invocation(squatted), 0);

        let traversal = b"nodelet:v1|verb=ext:com.acme.texttools:count_words|scope=../root|text=hi";
        assert_eq!(execute_streamed_invocation(traversal), 0);
    }
}
