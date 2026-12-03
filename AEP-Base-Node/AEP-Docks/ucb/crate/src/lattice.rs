//! Lattice transport powered by the shared `aep-dock-transport` foundation
//! (in-process ML-KEM-768 + ML-DSA-65 frame sealing and bounded Unix-socket
//! post-beat collect).

use crate::translator::LatticeEvent;
use aep_dock_transport::{
    classify_verdict, seal_event_in_process, send_dock_frame, validate_lattice_log_bin_path,
    DockClientError, DockVerdict, DockWireResponse, SealedEventInput,
};
use aep_ucb_perimeter_v1::WireLimits;
use aep_wall_set_backpressure::DenyReport;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use tokio::time::{timeout, Duration};

/// Lattice action path of a UCB rollback frame. The operator lattice grants it to
/// the agent ucb-bridge.
pub const ACTION_ROLLBACK: &str = "ucb:rollback";
/// Lattice action path of a UCB delegate gate frame. The operator lattice grants it
/// to each agent that may delegate.
pub const ACTION_DELEGATE: &str = "ucb:delegate";
/// Lattice action path of a UCB egress gate frame.
pub const ACTION_EGRESS: &str = "ucb:egress";
/// Lattice action path of the UCB health ping. The operator lattice grants it to
/// the agent ucb-bridge.
pub const ACTION_HEALTH: &str = "ucb:health";
/// The agent id of the frames UCB sends for itself: rollback and the health ping.
pub const BRIDGE_AGENT: &str = "ucb-bridge";

const DOCK_SUFFIXES: &[(&str, &str)] = &[
    ("inference_engine", "inference"),
    ("validation_engine", "validation"),
    ("future_features", "future"),
    ("regulation_module", "regulation"),
];

#[derive(Debug, Clone)]
pub struct LatticeRuntime {
    pub data_dir: PathBuf,
    pub socket_base: PathBuf,
    pub config_path: Option<PathBuf>,
    /// Optional explicit absolute override binary (used by unit test fixtures).
    /// When empty, `build_frame` seals frames in-process via `aep-dock-transport`
    /// with zero subprocess forks.
    pub lattice_log_bin: PathBuf,
    /// Set when `AEP_LATTICE_LOG_BIN` was configured with a relative or traversal path.
    pub invalid_bin_error: Option<String>,
}

impl LatticeRuntime {
    pub fn from_env(data_dir: &Path) -> Self {
        let socket_base = std::env::var("AEP_SOCKET_BASE")
            .map(PathBuf::from)
            .unwrap_or_else(|_| data_dir.join("sockets"));
        let config_path = data_dir.join("base-node.json");
        let config_path = if config_path.is_file() {
            Some(config_path)
        } else {
            None
        };
        let mut invalid_bin_error = None;
        let mut lattice_log_bin = PathBuf::new();
        if let Ok(raw_bin) = std::env::var("AEP_LATTICE_LOG_BIN") {
            let trimmed = raw_bin.trim();
            if !trimmed.is_empty() {
                let candidate = PathBuf::from(trimmed);
                if let Err(err) = validate_lattice_log_bin_path(&candidate) {
                    invalid_bin_error = Some(err);
                } else if std::env::var("UCB_LEGACY_SUBPROCESS_SEAL")
                    .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                    .unwrap_or(false)
                {
                    lattice_log_bin = candidate;
                }
            }
        }
        Self {
            data_dir: data_dir.to_path_buf(),
            socket_base,
            config_path,
            lattice_log_bin,
            invalid_bin_error,
        }
    }

    pub fn dock_path(&self, dock_port: &str) -> Result<PathBuf, String> {
        let suffix = DOCK_SUFFIXES
            .iter()
            .find(|(p, _)| *p == dock_port)
            .map(|(_, s)| *s)
            .ok_or_else(|| format!("invalid docking_port: {dock_port}"))?;
        Ok(self.socket_base.join(suffix))
    }

    pub fn dock_status(&self) -> Vec<Value> {
        DOCK_SUFFIXES
            .iter()
            .map(|(port, suffix)| {
                let path = self.socket_base.join(suffix);
                json!({
                    "port": port,
                    "path": path,
                    "listening": path.exists(),
                })
            })
            .collect()
    }

    /// Seal `event` into a `LatticeChannelFrame` directly in-process through
    /// `aep-dock-transport` (zero `aep-lattice-log` subprocess forks). When an explicit
    /// absolute binary override is configured on `self.lattice_log_bin` (e.g. test
    /// fixtures), that validated absolute path runs under the dock timeout.
    pub async fn build_frame(&self, event: &LatticeEvent) -> Result<BuiltFrame, String> {
        if let Some(err) = &self.invalid_bin_error {
            return Err(err.clone());
        }
        if self.lattice_log_bin.as_os_str().is_empty() {
            let keys_dir = resolve_keys_dir(&self.data_dir, self.config_path.as_deref());
            let input = SealedEventInput {
                agent_id: event.agent_id.clone(),
                channel_id: event.channel_id.clone(),
                contract_id: event.contract_id.clone(),
                event_type: event.event_type.clone(),
                action_path: event.action_path.clone(),
                session_id: event.session_id.clone(),
                docking_port: event.docking_port.clone(),
                payload: event.payload.clone(),
            };
            let sealed = seal_event_in_process(&keys_dir, &input)?;
            let frame_val = serde_json::to_value(&sealed.frame)
                .map_err(|e| format!("sealed frame serialize failed: {e}"))?;
            return Ok(BuiltFrame {
                frame: frame_val,
                digest: Some(sealed.digest),
                signer_public_hex: Some(sealed.signer_public_hex),
            });
        }
        let bin = validate_lattice_log_bin_path(&self.lattice_log_bin)?;
        #[cfg(all(test, unix))]
        if let Some(built) = crate::test_support::try_record_build_frame(bin, event)? {
            return Ok(built);
        }
        let input = serde_json::to_string(event).map_err(|e| e.to_string())?;
        let mut args = Vec::new();
        if let Some(cfg) = &self.config_path {
            args.push(String::from("--config"));
            args.push(cfg.display().to_string());
        }
        args.push(String::from("build-frame"));
        let text = exec_lattice_log(bin, &args, &input).await?;
        let built: BuiltFrame = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        if built.frame.is_null() {
            return Err("aep-lattice-log build-frame missing LatticeChannelFrame".into());
        }
        Ok(built)
    }

    pub async fn send_frame(
        &self,
        socket_path: &Path,
        frame: Value,
        signer_public_hex: Option<&str>,
    ) -> Result<DockResponse, LatticeDeny> {
        let _collect_op = "collect";
        let wire = send_dock_frame(socket_path, frame, signer_public_hex, dock_timeout())
            .await
            .map_err(LatticeDeny::from)?;
        let resp = DockResponse::from(wire);
        if resp.event_id.is_none() || !admit_allow(&resp) {
            return Err(LatticeDeny::from_dock(resp, "enqueue is not Admit"));
        }
        Ok(resp)
    }

    /// One health ping through the validation dock. It is bounded by the build
    /// timeout and the dock timeout. UCB runs it in the background refresh only and
    /// never per request.
    pub async fn health_ping(&self) -> Result<DockResponse, String> {
        let event = LatticeEvent {
            agent_id: BRIDGE_AGENT.into(),
            channel_id: "ch-lattice-health".into(),
            contract_id: "lattice-channel-default".into(),
            event_type: "LATTICE_HEALTH_PING".into(),
            session_id: "ucb-health".into(),
            docking_port: "validation_engine".into(),
            action_path: ACTION_HEALTH.into(),
            payload: serde_json::json!({ "probe": true }),
        };
        let built = self.build_frame(&event).await?;
        let socket = self.dock_path("validation_engine")?;
        self.send_frame(&socket, built.frame, built.signer_public_hex.as_deref())
            .await
            .map_err(String::from)
    }
}

fn resolve_keys_dir(data_dir: &Path, config_path: Option<&Path>) -> PathBuf {
    if let Some(cfg) = config_path {
        if let Ok(raw) = std::fs::read_to_string(cfg) {
            if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                if let Some(db) = val
                    .get("base_node")
                    .and_then(|b| b.get("lattice_db"))
                    .and_then(Value::as_str)
                {
                    if let Some(parent) = Path::new(db).parent() {
                        if !parent.as_os_str().is_empty() {
                            return parent.to_path_buf();
                        }
                    }
                }
            }
        }
    }
    data_dir.to_path_buf()
}

fn dock_timeout() -> Duration {
    Duration::from_millis(WireLimits::default().dock_timeout_ms)
}

pub fn admit_allow(resp: &DockResponse) -> bool {
    classify_verdict(
        resp.ok,
        resp.event_id,
        resp.digest.as_deref(),
        resp.pending,
        resp.deny.is_some(),
    ) == DockVerdict::Admitted
}

pub fn admit_pending(resp: &DockResponse) -> bool {
    classify_verdict(
        resp.ok,
        resp.event_id,
        resp.digest.as_deref(),
        resp.pending,
        resp.deny.is_some(),
    ) == DockVerdict::Pending
}

pub fn admit_deny(resp: &DockResponse) -> bool {
    if resp.deny.is_some() {
        return true;
    }
    !resp.ok && !admit_pending(resp)
}

#[cfg(test)]
fn collect_digest(resp: &DockResponse) -> Option<String> {
    resp.digest
        .as_ref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuiltFrame {
    pub frame: Value,
    #[serde(default)]
    pub digest: Option<String>,
    #[serde(default)]
    pub signer_public_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DockResponse {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub event_id: Option<i64>,
    #[serde(default)]
    pub digest: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub deny: Option<DenyReport>,
    #[serde(default)]
    pub allow: Option<Value>,
    /// Set while the frame waits for the pulse. The dock answers ok false with
    /// no deny until Admit runs, so a pending answer is not a refusal.
    #[serde(default)]
    pub pending: Option<bool>,
}

impl From<DockWireResponse> for DockResponse {
    fn from(w: DockWireResponse) -> Self {
        Self {
            ok: w.ok,
            event_id: w.event_id,
            digest: w.digest,
            error: w.error,
            deny: w.deny,
            allow: w.allow,
            pending: w.pending,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LatticeDeny {
    pub error: String,
    /// Boxed so the error variant of send_frame stays small. Serde writes a box like
    /// its content, so the wire shape is unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny: Option<Box<DenyReport>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow: Option<Value>,
}

impl LatticeDeny {
    pub fn msg(error: impl Into<String>) -> Self {
        Self {
            error: error.into(),
            deny: None,
            event_id: None,
            digest: None,
            allow: None,
        }
    }

    pub fn from_dock(resp: DockResponse, fallback: &str) -> Self {
        Self {
            error: resp.error.clone().unwrap_or_else(|| String::from(fallback)),
            deny: resp.deny.map(Box::new),
            event_id: resp.event_id,
            digest: resp.digest,
            allow: resp.allow,
        }
    }
}

impl From<DockClientError> for LatticeDeny {
    fn from(e: DockClientError) -> Self {
        Self {
            error: e.error,
            deny: e.deny,
            event_id: e.event_id,
            digest: e.digest,
            allow: e.allow,
        }
    }
}

impl From<LatticeDeny> for String {
    fn from(d: LatticeDeny) -> String {
        d.error
    }
}

/// Run an explicitly validated absolute `aep-lattice-log` override binary under the
/// dock timeout. Production UCB uses in-process sealing via `aep-dock-transport`.
async fn exec_lattice_log(bin: &Path, args: &[String], input: &str) -> Result<String, String> {
    let run = async move {
        let mut attempts = 0u8;
        let mut child = loop {
            match tokio::process::Command::new(bin)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
            {
                Ok(child) => break child,
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 10 => {
                    attempts += 1;
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(e) => return Err(format!("spawn {bin:?}: {e}")),
            }
        };
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(input.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
        }
        child.wait_with_output().await.map_err(|e| e.to_string())
    };
    let out = timeout(dock_timeout(), run)
        .await
        .map_err(|_| String::from("aep-lattice-log timeout"))??;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("aep-lattice-log failed: {}", stderr.trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncBufReadExt;

    fn test_runtime(dir: &Path, bin: PathBuf) -> LatticeRuntime {
        LatticeRuntime {
            data_dir: dir.to_path_buf(),
            socket_base: dir.to_path_buf(),
            config_path: None,
            lattice_log_bin: bin,
            invalid_bin_error: None,
        }
    }

    #[test]
    fn dock_timeout_matches_wire_limits() {
        assert_eq!(WireLimits::default().dock_timeout_ms, 5000);
        assert_eq!(dock_timeout(), Duration::from_millis(5000));
    }

    #[test]
    fn enqueue_is_not_admit_allow() {
        let resp = DockResponse {
            ok: true,
            event_id: None,
            digest: Some(String::from("abc")),
            error: None,
            deny: None,
            allow: None,
            pending: None,
        };
        assert!(!admit_allow(&resp));
        assert!(!admit_deny(&resp));
        assert_eq!(collect_digest(&resp).as_deref(), Some("abc"));
    }

    #[test]
    fn event_id_is_admit_allow() {
        let resp = DockResponse {
            ok: true,
            event_id: Some(7),
            digest: Some(String::from("abc")),
            error: None,
            deny: None,
            allow: None,
            pending: None,
        };
        assert!(admit_allow(&resp));
        assert!(!admit_deny(&resp));
    }

    #[test]
    fn held_frame_pending_is_not_admit_deny() {
        let resp: DockResponse = serde_json::from_str(
            r#"{"ok":false,"event_id":null,"digest":"abc","error":null,"deny":null,"pending":true}"#,
        )
        .expect("pending answer");
        assert!(admit_pending(&resp));
        assert!(!admit_allow(&resp));
        assert!(!admit_deny(&resp));
        assert_eq!(collect_digest(&resp).as_deref(), Some("abc"));
    }

    #[test]
    fn ok_false_without_pending_is_admit_deny() {
        let resp: DockResponse =
            serde_json::from_str(r#"{"ok":false,"digest":"abc","error":"collect unknown digest"}"#)
                .expect("deny answer");
        assert!(!admit_pending(&resp));
        assert!(admit_deny(&resp));
    }

    #[test]
    fn deny_report_is_admit_deny() {
        let resp = DockResponse {
            ok: false,
            event_id: None,
            digest: Some(String::from("abc")),
            error: Some(String::from("closed")),
            deny: Some(DenyReport::from_error("closed")),
            allow: None,
            pending: None,
        };
        assert!(!admit_allow(&resp));
        assert!(admit_deny(&resp));
    }

    #[tokio::test]
    async fn in_process_pq_seal_builds_frame_without_spawning_subprocess() {
        let dir = tempfile::tempdir().unwrap();
        let kem = aep_lattice_crypto::generate_kem_keypair();
        let sign = aep_lattice_crypto::generate_sign_keypair();
        #[cfg(unix)]
        let write_0600 = |p: &Path, s: &str| {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(p)
                .unwrap();
            f.write_all(s.as_bytes()).unwrap();
        };
        write_0600(
            &dir.path().join("dock-kem.json"),
            &serde_json::json!({
                "public_hex": hex::encode(&kem.public),
                "secret_hex": hex::encode(&kem.secret),
            })
            .to_string(),
        );
        write_0600(
            &dir.path().join("agent-sign-keys.json"),
            &serde_json::json!({
                "keys": {
                    "ucb-bridge": {
                        "public_hex": hex::encode(&sign.public),
                        "secret_hex": hex::encode(&sign.secret),
                    }
                }
            })
            .to_string(),
        );
        let rt = test_runtime(dir.path(), PathBuf::new());
        let event = LatticeEvent {
            agent_id: BRIDGE_AGENT.into(),
            channel_id: "ch-inproc".into(),
            contract_id: "dynaep-action-lattice".into(),
            event_type: "UCB_HEALTH".into(),
            session_id: "sess-inproc".into(),
            docking_port: "validation_engine".into(),
            action_path: ACTION_HEALTH.into(),
            payload: serde_json::json!({"probe": true}),
        };
        let built = rt.build_frame(&event).await.expect("in-process PQ seal");
        assert!(!built.frame.is_null());
        assert_eq!(
            built.signer_public_hex.as_deref(),
            Some(hex::encode(&sign.public).as_str())
        );
        assert!(built.digest.as_deref().is_some_and(|d| !d.is_empty()));
    }

    #[tokio::test]
    async fn relative_lattice_log_bin_override_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let rt = test_runtime(dir.path(), PathBuf::from("aep-lattice-log"));
        let event = LatticeEvent {
            agent_id: BRIDGE_AGENT.into(),
            channel_id: "ch-1".into(),
            contract_id: "dynaep-action-lattice".into(),
            event_type: "UCB_HEALTH".into(),
            session_id: "s1".into(),
            docking_port: "validation_engine".into(),
            action_path: ACTION_HEALTH.into(),
            payload: serde_json::json!({}),
        };
        let err = rt.build_frame(&event).await.unwrap_err();
        assert!(err.contains("relative AEP_LATTICE_LOG_BIN"), "{err}");
    }

    #[tokio::test]
    async fn send_frame_collects_enqueue_then_admit_allow() {
        assert_eq!(WireLimits::default().dock_timeout_ms, 5000);
        assert_eq!(dock_timeout(), Duration::from_millis(5000));
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("validation");
        let listener = tokio::net::UnixListener::bind(&sock).expect("bind unix fixture");
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let (reader, mut writer) = stream.into_split();
            let mut reader = tokio::io::BufReader::new(reader);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("frame line");
            let enqueue = serde_json::json!({
                "ok": true,
                "digest": "abc",
            });
            let mut out = enqueue.to_string();
            out.push('\n');
            writer
                .write_all(out.as_bytes())
                .await
                .expect("enqueue write");
            line.clear();
            reader.read_line(&mut line).await.expect("collect line");
            assert!(line.contains("abc"), "{line}");
            let admit = serde_json::json!({
                "ok": true,
                "event_id": 11,
                "digest": "abc",
            });
            let mut out = admit.to_string();
            out.push('\n');
            writer.write_all(out.as_bytes()).await.expect("admit write");
        });
        let rt = test_runtime(dir.path(), PathBuf::new());
        let frame = serde_json::json!({"kind": "fixture"});
        let docked = rt
            .send_frame(&sock, frame, Some("ab"))
            .await
            .expect("admit allow");
        assert!(admit_allow(&docked));
        assert_eq!(docked.event_id, Some(11));
        assert_eq!(docked.digest.as_deref(), Some("abc"));
        assert!(docked.deny.is_none());
        server.await.expect("fixture task");
    }

    #[tokio::test]
    async fn send_frame_collects_enqueue_then_admit_deny() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("validation");
        let listener = tokio::net::UnixListener::bind(&sock).expect("bind unix fixture");
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let (reader, mut writer) = stream.into_split();
            let mut reader = tokio::io::BufReader::new(reader);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("frame line");
            let enqueue = serde_json::json!({"ok": true, "digest": "abc"});
            let mut out = enqueue.to_string();
            out.push(10 as char);
            writer
                .write_all(out.as_bytes())
                .await
                .expect("enqueue write");
            line.clear();
            reader.read_line(&mut line).await.expect("collect line");
            assert!(line.contains("abc"), "{line}");
            let deny = DenyReport::from_error("Admit denied");
            let admit = serde_json::json!({"ok": false, "digest": "abc", "error": "Admit denied", "deny": deny});
            let mut out = admit.to_string();
            out.push(10 as char);
            writer.write_all(out.as_bytes()).await.expect("deny write");
        });
        let rt = test_runtime(dir.path(), PathBuf::new());
        let frame = serde_json::json!({"kind": "fixture"});
        let err = rt
            .send_frame(&sock, frame, Some("ab"))
            .await
            .expect_err("admit deny");
        let resp = DockResponse {
            ok: false,
            event_id: err.event_id,
            digest: err.digest.clone(),
            error: Some(err.error.clone()),
            deny: err.deny.as_deref().cloned(),
            allow: err.allow.clone(),
            pending: None,
        };
        assert!(!admit_allow(&resp));
        assert!(admit_deny(&resp));
        assert!(err.deny.is_some());
        server.await.expect("fixture task");
    }

    #[tokio::test]
    async fn send_frame_silent_dock_times_out() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("validation");
        let listener = tokio::net::UnixListener::bind(&sock).expect("bind unix fixture");
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.expect("accept");
            std::future::pending::<()>().await;
        });
        let rt = test_runtime(dir.path(), PathBuf::new());
        let started = std::time::Instant::now();
        let frame = serde_json::json!({"kind": "fixture"});
        let err = rt
            .send_frame(&sock, frame, Some("ab"))
            .await
            .expect_err("silent dock");
        let elapsed = started.elapsed();
        assert_eq!(err.error, "lattice socket timeout");
        assert!(elapsed >= Duration::from_millis(4000), "{elapsed:?}");
        assert!(elapsed <= Duration::from_millis(9000), "{elapsed:?}");
        server.abort();
    }

    /// UCB 04: the health ping names the action path ucb:health and passes the dock.
    #[tokio::test]
    async fn health_ping_names_its_action_path() {
        let dir = tempfile::tempdir().unwrap();
        let dock = crate::test_support::allowing_dock(&dir.path().join("sockets/validation"));
        let mut rt = test_runtime(
            dir.path(),
            crate::test_support::recording_lattice_log(dir.path()),
        );
        rt.socket_base = dir.path().join("sockets");
        let ping = rt.health_ping().await;
        dock.abort();
        let inputs = crate::test_support::lattice_inputs(dir.path());
        assert_eq!(inputs.len(), 1, "{inputs:?}");
        assert_eq!(inputs[0]["action_path"], "ucb:health");
        assert_eq!(ping.map(|p| p.event_id), Ok(Some(7)));
    }

    /// UCB 06: a hung aep-lattice-log is killed at the dock timeout.
    #[tokio::test]
    async fn build_frame_kills_a_hung_lattice_log() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("hung-lattice-log");
        std::fs::write(&bin, "#!/bin/sh\nexec sleep 30\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut rt = test_runtime(dir.path(), bin);
        rt.socket_base = dir.path().join("sockets");
        let started = std::time::Instant::now();
        let err = rt.health_ping().await.expect_err("hung build");
        let elapsed = started.elapsed();
        assert_eq!(err, "aep-lattice-log timeout");
        assert!(elapsed >= Duration::from_millis(4000), "{elapsed:?}");
        assert!(elapsed <= Duration::from_millis(9000), "{elapsed:?}");
    }

    #[tokio::test]
    async fn send_frame_missing_dock_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("validation");
        let rt = test_runtime(dir.path(), PathBuf::new());
        let frame = serde_json::json!({"kind": "fixture"});
        let err = rt
            .send_frame(&sock, frame, Some("ab"))
            .await
            .expect_err("missing dock");
        assert!(
            err.error.contains("lattice socket not found"),
            "{}",
            err.error
        );
    }
}
