//! Canonical dock answer wire shape and verdict classification shared by
//! Base Node docking and UCB (AEP29-UCB-006).

use aep_wall_set_backpressure::DenyReport;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// How a caller reads one dock answer line. This is the normative reading pinned by
/// the conformance vectors across Base Node and UCB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockVerdict {
    /// The dock admitted the frame and recorded an event.
    Admitted,
    /// The dock holds the frame until the pulse. The caller collects with the digest.
    Pending,
    /// The dock answered and did not admit.
    Refused,
    /// The line is not a dock answer.
    Malformed,
}

/// Shared wire representation of one JSON line returned by a Base Node Unix dock.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DockWireResponse {
    #[serde(default)]
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pong: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny: Option<DenyReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow: Option<Value>,
    /// Set while the frame waits for the pulse. The dock answers ok false with no deny
    /// until Admit runs, so a pending answer asks for a collect and is not a refusal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_queued: Option<bool>,
}

/// Canonical verdict classifier shared by Base Node `DockFrameResponse::verdict`
/// and UCB `DockResponse` helpers.
///
/// Only `ok == true` with `event_id.is_some()` and `deny.is_none()` admits.
/// A `pending == Some(true)` answer with `deny.is_none()` and a non-empty digest is
/// `Pending`; without a digest it is `Refused`.
pub fn classify_verdict(
    ok: bool,
    event_id: Option<i64>,
    digest: Option<&str>,
    pending: Option<bool>,
    has_deny: bool,
) -> DockVerdict {
    if has_deny {
        return DockVerdict::Refused;
    }
    if pending == Some(true) {
        return match digest.map(str::trim) {
            Some(d) if !d.is_empty() => DockVerdict::Pending,
            _ => DockVerdict::Refused,
        };
    }
    if ok && event_id.is_some() {
        DockVerdict::Admitted
    } else {
        DockVerdict::Refused
    }
}

impl DockWireResponse {
    pub fn verdict(&self) -> DockVerdict {
        classify_verdict(
            self.ok,
            self.event_id,
            self.digest.as_deref(),
            self.pending,
            self.deny.is_some(),
        )
    }

    pub fn verdict_of_line(line: &str) -> DockVerdict {
        match serde_json::from_str::<DockWireResponse>(line.trim()) {
            Ok(resp) => resp.verdict(),
            Err(_) => DockVerdict::Malformed,
        }
    }

    /// Digest to send in `{"collect":"<digest>"}` when the response is either an
    /// enqueue acknowledgement or a `pending: true` beat hold.
    pub fn collect_digest(&self) -> Option<String> {
        self.digest
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    }

    /// True when the response indicates the frame was enqueued and awaits a post-beat
    /// collect (either enqueue ack `ok: true, digest, no event_id` or `pending: true`).
    pub fn awaits_collect(&self) -> bool {
        if self.deny.is_some() || self.event_id.is_some() {
            return false;
        }
        let has_digest = self.collect_digest().is_some();
        if !has_digest {
            return false;
        }
        self.pending == Some(true) || self.ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_verdict_matches_conformance_vectors() {
        assert_eq!(
            DockWireResponse::verdict_of_line(r#"{"ok":true,"event_id":7,"digest":"abc"}"#),
            DockVerdict::Admitted
        );
        assert_eq!(
            DockWireResponse::verdict_of_line(r#"{"ok":false,"pending":true,"digest":"abc"}"#),
            DockVerdict::Pending
        );
        assert_eq!(
            DockWireResponse::verdict_of_line(r#"{"ok":false,"pending":true}"#),
            DockVerdict::Refused
        );
        assert_eq!(
            DockWireResponse::verdict_of_line(r#"{"ok":true,"digest":"abc"}"#),
            DockVerdict::Refused
        );
        assert_eq!(
            DockWireResponse::verdict_of_line(r#"{"ok":false,"error":"denied"}"#),
            DockVerdict::Refused
        );
        assert_eq!(
            DockWireResponse::verdict_of_line("not json"),
            DockVerdict::Malformed
        );
    }
}
