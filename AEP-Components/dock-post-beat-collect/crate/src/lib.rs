//! Dock client post-beat collect-by-digest protocol helpers (Component 10 / 01).
//!
//! After the 1000 ms kernel pulse, the client asks for the applied result by
//! capsule digest on the same dock. Enqueue returns `pending: true` (`ok: false`)
//! with the digest and no `event_id`; enqueue is never Admit.

// Sole owner of the pulse constant is aep-kernel-types; re-exported for callers.
pub use aep_kernel_types::PULSE_MS;

/// Build the JSON-escaped Unix dock collect-by-digest line from a capsule digest.
pub fn collect_line(digest: &str) -> String {
    let mut s = String::from("{\"collect\":");
    let escaped = escape_json_string(digest);
    s.push_str(&escaped);
    s.push('}');
    s
}

fn escape_json_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// True when the wire answer is a pending enqueue acknowledgement matching
/// Base Node `pulse_enqueue` (`pending == true`, `ok == false`, non-empty digest,
/// no `event_id` and no `deny`).
pub fn is_pending_enqueue_ack(
    ok: bool,
    pending: Option<bool>,
    has_digest: bool,
    has_event_id: bool,
    has_deny: bool,
) -> bool {
    !ok && pending == Some(true) && has_digest && !has_event_id && !has_deny
}

/// True when the wire line is an enqueue acknowledgement with digest, no `event_id`
/// and no `deny`. Accepts Base Node's live `pending: true, ok: false` wire shape
/// as well as legacy `ok: true` acks.
pub fn is_enqueue_ack(ok: bool, has_digest: bool, has_event_id: bool, has_deny: bool) -> bool {
    let _ = ok;
    has_digest && !has_event_id && !has_deny
}

/// True when the collected line carries allow `event_id`.
pub fn is_applied_allow(has_event_id: bool) -> bool {
    has_event_id
}

/// True when the collected line carries `DenyReport.closed`.
pub fn is_applied_deny(closed_len: usize) -> bool {
    closed_len > 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_id() {
        assert_eq!(PULSE_MS, 1000);
    }

    #[test]
    fn collect_line_is_digest_json() {
        assert_eq!(collect_line("abc"), "{\"collect\":\"abc\"}");
        assert_eq!(
            collect_line("a\"b\\c\nd"),
            "{\"collect\":\"a\\\"b\\\\c\\nd\"}"
        );
    }

    #[test]
    fn pending_enqueue_ack_matches_live_base_node_wire_shape() {
        // Live Base Node pulse_enqueue returns ok=false, pending=Some(true), digest=Some(...).
        assert!(is_pending_enqueue_ack(
            false,
            Some(true),
            true,
            false,
            false
        ));
        // Admitted frame has ok=true and event_id.
        assert!(!is_pending_enqueue_ack(true, None, true, true, false));
        // Denied frame has deny report.
        assert!(!is_pending_enqueue_ack(
            false,
            Some(true),
            true,
            false,
            true
        ));
        // Missing pending flag or missing digest is not a pending ack.
        assert!(!is_pending_enqueue_ack(false, None, true, false, false));
        assert!(!is_pending_enqueue_ack(
            false,
            Some(true),
            false,
            false,
            false
        ));
    }

    #[test]
    fn enqueue_ack_has_digest_and_no_event_id() {
        assert!(is_enqueue_ack(false, true, false, false));
        assert!(is_enqueue_ack(true, true, false, false));
        assert!(!is_enqueue_ack(true, true, true, false));
        assert!(!is_enqueue_ack(false, true, false, true));
        assert!(!is_enqueue_ack(false, false, false, false));
    }

    #[test]
    fn applied_allow_needs_event_id() {
        assert!(is_applied_allow(true));
        assert!(!is_applied_allow(false));
    }

    #[test]
    fn applied_deny_needs_closed() {
        assert!(is_applied_deny(1));
        assert!(!is_applied_deny(0));
    }
}
