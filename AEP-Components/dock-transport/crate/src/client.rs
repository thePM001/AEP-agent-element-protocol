//! Bounded Unix-socket dock client using `aep-dock-line-reader`,
//! `aep-dock-post-beat-collect` and canonical `DockVerdict` classification
//! (AEP29-UCB-006).

use crate::verdict::{DockVerdict, DockWireResponse};
use aep_dock_line_reader::{read_line_limited, MAX_LINE_BYTES};
use aep_dock_post_beat_collect::collect_line;
use aep_wall_set_backpressure::DenyReport;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use tokio::time::{timeout, Duration};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DockClientError {
    pub error: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny: Option<Box<DenyReport>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow: Option<Value>,
}

impl DockClientError {
    pub fn msg(error: impl Into<String>) -> Self {
        Self {
            error: error.into(),
            deny: None,
            event_id: None,
            digest: None,
            allow: None,
        }
    }

    pub fn from_response(resp: DockWireResponse, fallback: &str) -> Self {
        Self {
            error: resp.error.clone().unwrap_or_else(|| String::from(fallback)),
            deny: resp.deny.map(Box::new),
            event_id: resp.event_id,
            digest: resp.digest,
            allow: resp.allow,
        }
    }
}

/// Send one sealed frame over a Base Node Unix dock socket, read bounded JSON lines
/// with [`read_line_limited`] and run post-beat collect-by-digest until Base Node
/// Admit returns [`DockVerdict::Admitted`] or [`DockVerdict::Refused`].
pub async fn send_dock_frame(
    socket_path: &Path,
    frame: Value,
    signer_public_hex: Option<&str>,
    dock_timeout: Duration,
) -> Result<DockWireResponse, DockClientError> {
    let Some(hex) = signer_public_hex.filter(|s| !s.is_empty()) else {
        return Err(DockClientError::msg(
            "signer_public_hex required for lattice dock send (refuse unbound key)",
        ));
    };
    let wire = serde_json::json!({
        "frame": frame,
        "signer_public_hex": hex,
    });
    let mut payload =
        serde_json::to_string(&wire).map_err(|e| DockClientError::msg(e.to_string()))?;
    if !payload.ends_with('\n') {
        payload.push('\n');
    }
    let mut stream = UnixStream::connect(socket_path).await.map_err(|e| {
        DockClientError::msg(format!(
            "lattice socket not found: {} ({e})",
            socket_path.display()
        ))
    })?;
    timeout(dock_timeout, async {
        stream
            .write_all(payload.as_bytes())
            .await
            .map_err(|e| DockClientError::msg(e.to_string()))?;
        let mut reader = tokio::io::BufReader::new(stream);
        let first_line = read_line_limited(&mut reader, MAX_LINE_BYTES)
            .await
            .map_err(|e| DockClientError::msg(e.to_string()))?
            .ok_or_else(|| DockClientError::msg("dock closed or oversized answer line"))?;
        let mut resp: DockWireResponse = serde_json::from_str(first_line.trim())
            .map_err(|e| DockClientError::msg(e.to_string()))?;
        loop {
            if resp.verdict() == DockVerdict::Admitted {
                return Ok(resp);
            }
            if !resp.awaits_collect() {
                return Err(DockClientError::from_response(
                    resp,
                    "lattice frame rejected",
                ));
            }
            let Some(digest) = resp.collect_digest() else {
                return Err(DockClientError::from_response(resp, "enqueue is not Admit"));
            };
            let mut collect = collect_line(&digest);
            if !collect.ends_with('\n') {
                collect.push('\n');
            }
            reader
                .get_mut()
                .write_all(collect.as_bytes())
                .await
                .map_err(|e| DockClientError::msg(e.to_string()))?;
            let next_line = read_line_limited(&mut reader, MAX_LINE_BYTES)
                .await
                .map_err(|e| DockClientError::msg(e.to_string()))?
                .ok_or_else(|| DockClientError::msg("dock closed or oversized collect line"))?;
            resp = serde_json::from_str(next_line.trim())
                .map_err(|e| DockClientError::msg(e.to_string()))?;
            if resp.awaits_collect() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    })
    .await
    .map_err(|_| DockClientError::msg("lattice socket timeout"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn send_dock_frame_collects_pending_then_admits() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("validation");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut reader = tokio::io::BufReader::new(r);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            w.write_all(b"{\"ok\":false,\"pending\":true,\"digest\":\"d-1\"}\n")
                .await
                .unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            assert_eq!(line.trim(), "{\"collect\":\"d-1\"}");
            w.write_all(b"{\"ok\":true,\"event_id\":9,\"digest\":\"d-1\"}\n")
                .await
                .unwrap();
        });
        let resp = send_dock_frame(
            &sock,
            serde_json::json!({"fixture": true}),
            Some("ab"),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(resp.verdict(), DockVerdict::Admitted);
        assert_eq!(resp.event_id, Some(9));
        server.await.unwrap();
    }
}
