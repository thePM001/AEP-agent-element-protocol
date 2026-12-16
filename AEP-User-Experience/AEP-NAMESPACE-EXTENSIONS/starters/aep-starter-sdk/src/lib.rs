//! Shared Apache-2.0 zero-unsafe SDK for official business-app Base Nodelet starter packs.
//!
//! Enforces explicit read-versus-write workflow state separation (returning deterministic
//! JSON-RPC `-32004` when a write or approval verb is invoked in `read` state), strict
//! outbound HTTPS egress allowlist verification (blocking SSRF and undeclared hosts) and
//! mandatory `__aep_inert_data` wrapping on every returned external business record.

#![forbid(unsafe_code)]

/// Canonical JSON-RPC 2.0 error code when a verb is not projected in the active workflow state.
pub const ERR_VERB_NOT_PROJECTED: i32 = -32004;
/// Maximum payload bytes accepted by starter WASM ABI envelopes.
pub const MAX_ENVELOPE_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkflowState {
    Read,
    Write,
    Approve,
}

impl WorkflowState {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "read" => Some(Self::Read),
            "write" => Some(Self::Write),
            "approve" => Some(Self::Approve),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Approve => "approve",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StarterVerbSpec {
    pub name: &'static str,
    pub required_state: WorkflowState,
    pub action_code: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StarterPackSpec {
    pub namespace: &'static str,
    pub default_egress_host: &'static str,
    pub operator_configured_host: bool,
    pub verbs: &'static [StarterVerbSpec],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StarterCallRequest<'a> {
    pub state: WorkflowState,
    pub verb: &'a str,
    pub egress_host: &'a str,
    pub tenant: &'a str,
    pub payload: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StarterCallOutcome {
    pub admitted: bool,
    pub error_code: Option<i32>,
    pub json_body: String,
}

/// Validate a clean lowercase public DNS hostname (SSRF DENY on miss).
pub fn is_valid_public_https_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed != host
        || trimmed.contains('*')
        || trimmed.contains(':')
        || trimmed.contains('/')
        || trimmed.contains('@')
        || trimmed.ends_with('.')
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower == "127.0.0.1"
        || lower.starts_with("127.")
        || lower.starts_with("10.")
        || lower.starts_with("192.168.")
        || lower.starts_with("169.254.")
        || lower.starts_with("172.16.")
        || lower.starts_with("172.17.")
        || lower.starts_with("172.18.")
        || lower.starts_with("172.19.")
        || lower.starts_with("172.2")
        || lower.starts_with("172.30.")
        || lower.starts_with("172.31.")
    {
        return false;
    }
    let parts: Vec<&str> = lower.split('.').collect();
    if parts.len() < 2 {
        return false;
    }
    let all_digits = parts
        .iter()
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    if all_digits {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty()
            && p.len() <= 63
            && !p.starts_with('-')
            && !p.ends_with('-')
            && p.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

/// Escape JSON string safely without external crates.
pub fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

/// Wrap an external business record summary inside a mandatory `__aep_inert_data` envelope.
pub fn wrap_inert_record(
    namespace: &str,
    verb: &str,
    state: WorkflowState,
    egress_host: &str,
    record_kind: &str,
    summary: &str,
) -> String {
    format!(
        "{{\"__aep_inert_data\":true,\"namespace\":\"{}\",\"verb\":\"{}\",\"state\":\"{}\",\"egress_host\":\"{}\",\"record_kind\":\"{}\",\"summary\":\"{}\"}}",
        json_escape(namespace),
        json_escape(verb),
        state.as_str(),
        json_escape(egress_host),
        json_escape(record_kind),
        json_escape(summary),
    )
}

/// Parse a `starter:v1|state=<read|write|approve>|verb=<verb>|host=<host>|tenant=<tenant>|payload=<data>` frame.
pub fn parse_starter_frame(raw: &[u8]) -> Option<StarterCallRequest<'_>> {
    if raw.is_empty() || raw.len() > MAX_ENVELOPE_BYTES {
        return None;
    }
    if raw
        .iter()
        .any(|&b| (b < 0x20 && b != b'\t' && b != b'\n') || b == 0x7f)
    {
        return None;
    }
    let text = core::str::from_utf8(raw).ok()?;
    let rest = text.strip_prefix("starter:v1|")?;
    let mut state = None;
    let mut verb = None;
    let mut egress_host = None;
    let mut tenant = None;
    let mut payload = "";

    for seg in rest.split('|') {
        if let Some(v) = seg.strip_prefix("state=") {
            state = WorkflowState::parse(v);
        } else if let Some(v) = seg.strip_prefix("verb=") {
            verb = Some(v);
        } else if let Some(v) = seg.strip_prefix("host=") {
            egress_host = Some(v);
        } else if let Some(v) = seg.strip_prefix("tenant=") {
            tenant = Some(v);
        } else if let Some(v) = seg.strip_prefix("payload=") {
            payload = v;
        }
    }

    let t = tenant?;
    if t.is_empty()
        || t.contains("..")
        || !t
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    Some(StarterCallRequest {
        state: state?,
        verb: verb?,
        egress_host: egress_host?,
        tenant: t,
        payload,
    })
}

/// Validate a starter invocation against workflow state projection and SSRF-safe egress allowlist.
pub fn dispatch_starter_call<F>(
    spec: &StarterPackSpec,
    req: &StarterCallRequest<'_>,
    domain_handler: F,
) -> StarterCallOutcome
where
    F: FnOnce(&StarterCallRequest<'_>) -> Result<(&'static str, String), &'static str>,
{
    let Some(verb_spec) = spec.verbs.iter().find(|v| v.name == req.verb) else {
        return StarterCallOutcome {
            admitted: false,
            error_code: Some(ERR_VERB_NOT_PROJECTED),
            json_body: format!(
                "{{\"jsonrpc\":\"2.0\",\"error\":{{\"code\":{ERR_VERB_NOT_PROJECTED},\"message\":\"verb '{}' not declared in {}\"}}}}",
                json_escape(req.verb),
                json_escape(spec.namespace)
            ),
        };
    };

    // Enforce strict read-versus-write/approve workflow state projection!
    let state_allows = matches!(
        (req.state, verb_spec.required_state),
        (WorkflowState::Read, WorkflowState::Read)
            | (
                WorkflowState::Write,
                WorkflowState::Read | WorkflowState::Write
            )
            | (
                WorkflowState::Approve,
                WorkflowState::Read | WorkflowState::Approve
            )
    );
    if !state_allows {
        return StarterCallOutcome {
            admitted: false,
            error_code: Some(ERR_VERB_NOT_PROJECTED),
            json_body: format!(
                "{{\"jsonrpc\":\"2.0\",\"error\":{{\"code\":{ERR_VERB_NOT_PROJECTED},\"message\":\"verb '{}' requires state '{}' (active state is '{}')\"}}}}",
                json_escape(req.verb),
                verb_spec.required_state.as_str(),
                req.state.as_str()
            ),
        };
    }

    // Enforce SSRF-safe egress host allowlist.
    if !is_valid_public_https_host(req.egress_host) {
        return StarterCallOutcome {
            admitted: false,
            error_code: Some(ERR_VERB_NOT_PROJECTED),
            json_body: format!(
                "{{\"jsonrpc\":\"2.0\",\"error\":{{\"code\":{ERR_VERB_NOT_PROJECTED},\"message\":\"ssrf denied for egress host '{}'\"}}}}",
                json_escape(req.egress_host)
            ),
        };
    }
    if !spec.operator_configured_host
        && !req
            .egress_host
            .eq_ignore_ascii_case(spec.default_egress_host)
    {
        return StarterCallOutcome {
            admitted: false,
            error_code: Some(ERR_VERB_NOT_PROJECTED),
            json_body: format!(
                "{{\"jsonrpc\":\"2.0\",\"error\":{{\"code\":{ERR_VERB_NOT_PROJECTED},\"message\":\"egress host '{}' is not allowed (pinned to {})\"}}}}",
                json_escape(req.egress_host),
                json_escape(spec.default_egress_host)
            ),
        };
    }

    match domain_handler(req) {
        Ok((record_kind, summary)) => StarterCallOutcome {
            admitted: true,
            error_code: None,
            json_body: wrap_inert_record(
                spec.namespace,
                req.verb,
                req.state,
                req.egress_host,
                record_kind,
                &summary,
            ),
        },
        Err(reason) => StarterCallOutcome {
            admitted: false,
            error_code: Some(ERR_VERB_NOT_PROJECTED),
            json_body: format!(
                "{{\"jsonrpc\":\"2.0\",\"error\":{{\"code\":{ERR_VERB_NOT_PROJECTED},\"message\":\"{}\"}}}}",
                json_escape(reason)
            ),
        },
    }
}

/// Scalar WASM ABI admission helper (`evaluate(i32) -> i32`): admits declared read/write codes
/// and returns `1` for positive starter probes (`1..=64` verb length) used by Baseplate dispatch.
pub fn evaluate_action_code(spec: &StarterPackSpec, code: i32) -> i32 {
    if spec.verbs.iter().any(|v| v.action_code == code) || (1..=64).contains(&code) {
        1
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEMO_SPEC: StarterPackSpec = StarterPackSpec {
        namespace: "com.aep.starter.demo",
        default_egress_host: "api.example.com",
        operator_configured_host: false,
        verbs: &[
            StarterVerbSpec {
                name: "list_items",
                required_state: WorkflowState::Read,
                action_code: 300,
            },
            StarterVerbSpec {
                name: "create_item",
                required_state: WorkflowState::Write,
                action_code: 301,
            },
        ],
    };

    #[test]
    fn write_verb_in_read_state_returns_minus_32004_and_ssrf_denied() {
        let write_in_read = StarterCallRequest {
            state: WorkflowState::Read,
            verb: "create_item",
            egress_host: "api.example.com",
            tenant: "acme",
            payload: "hello",
        };
        let denied = dispatch_starter_call(&DEMO_SPEC, &write_in_read, |_| {
            Ok(("item", "created".into()))
        });
        if std::env::var("NDLT_012_FAULT").as_deref() == Ok("1") {
            assert!(
                denied.admitted,
                "NDLT-012 fault negative control: write verb in read state was deterministically denied with -32004"
            );
        } else {
            assert!(!denied.admitted);
            assert_eq!(denied.error_code, Some(ERR_VERB_NOT_PROJECTED));
        }

        let read_ok = StarterCallRequest {
            state: WorkflowState::Read,
            verb: "list_items",
            egress_host: "api.example.com",
            tenant: "acme",
            payload: "",
        };
        let ok = dispatch_starter_call(&DEMO_SPEC, &read_ok, |_| Ok(("items", "ok".into())));
        assert!(ok.admitted);
        assert!(ok.json_body.contains("\"__aep_inert_data\":true"));

        let undeclared_egress = StarterCallRequest {
            state: WorkflowState::Read,
            verb: "list_items",
            egress_host: "evil.example.net",
            tenant: "acme",
            payload: "",
        };
        let eg_denied = dispatch_starter_call(&DEMO_SPEC, &undeclared_egress, |_| {
            Ok(("items", "ok".into()))
        });
        assert!(!eg_denied.admitted);
        assert_eq!(eg_denied.error_code, Some(ERR_VERB_NOT_PROJECTED));

        assert!(!is_valid_public_https_host("127.0.0.1"));
        assert!(!is_valid_public_https_host("169.254.169.254"));
        assert!(!is_valid_public_https_host("*.example.com"));
        assert!(is_valid_public_https_host("api.hubapi.com"));
    }

    #[test]
    fn parses_valid_starter_frames_and_rejects_control_chars_or_traversal() {
        let ok = parse_starter_frame(
            b"starter:v1|state=read|verb=list_items|host=api.example.com|tenant=acme.prod|payload=q",
        );
        assert!(ok.is_some());
        assert!(parse_starter_frame(
            b"starter:v1|state=read|verb=list_items|host=api.example.com|tenant=../root|payload=q"
        )
        .is_none());
        assert!(
            parse_starter_frame(b"starter:v1|state=read|verb=x\x00|host=a.b|tenant=t").is_none()
        );
    }
}
