//! Unix socket listeners for AEP 2.9 Base Node docking ports (Phase 4).
//! The docking facade. Children: freshness, pulse, rate, serve and apply in src/docking.

use crate::dock_keys::signer_rate_key;
#[allow(unused_imports)]
use crate::envelope_admit::admit_sealed_payload_report;
use crate::{
    frame_digest_exists, record_side_channel_anomaly, BaseNodeError, SideChannelAnomalyKind,
};
#[allow(unused_imports)]
use aep_base_node_pulse::{MAX_FRAME_AGE_SECS, MAX_FRAME_FUTURE_SKEW_SECS};
use aep_dock_request_poison::{lock_or_poison, poisoned_lock_message};
use aep_lattice_channel::{frame_digest, ContractRegistry, DockingPort, LatticeChannelFrame};
use aep_lattice_gated_fetch::DockHttp;
use aep_wall_set_backpressure::{
    ClosedWall, DenyReport, CLASS_POISON, CLASS_SECURITY, CLASS_TEMPORAL, CLASS_WRITING,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Mutex;

mod apply;
mod freshness;
mod outbound;
mod pulse;
mod rate;
mod serve;

pub use outbound::DockOutbound;
pub use pulse::{pulse_beat, DockingRuntime, PulseState};
pub(crate) use serve::on_blocking_pool;
pub use serve::{drain_docking_servers, run_docking_servers, sockets_exist, unlink_sockets};

use apply::{
    enforce_correctwriting_en_on_payload, is_lrp_allowlisted, reject_side_channel,
    resolve_signer_public,
};
use freshness::frame_is_fresh;
use pulse::{collect_applied, pulse_enqueue, pulse_now_ms};
use rate::rate_limit_response;
use serve::DockRequest;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockFrameResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pong: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<DockHttp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny: Option<DenyReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_queued: Option<bool>,
}

/// How a caller reads one dock answer line. This is the normative reading that the
/// language neutral conformance vectors pin for every other implementation.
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

impl DockFrameResponse {
    /// Only ok with an event_id admits. A pending answer must carry the digest the
    /// caller collects with, so a pending answer without one is a refusal.
    pub fn verdict(&self) -> DockVerdict {
        if self.pending == Some(true) {
            return match self.digest.as_deref() {
                Some(d) if !d.is_empty() => DockVerdict::Pending,
                _ => DockVerdict::Refused,
            };
        }
        if self.ok && self.event_id.is_some() {
            DockVerdict::Admitted
        } else {
            DockVerdict::Refused
        }
    }

    /// Read one answer line as a caller does. A line that does not parse as a dock
    /// answer is malformed.
    pub fn verdict_of_line(line: &str) -> DockVerdict {
        match serde_json::from_str::<DockFrameResponse>(line.trim()) {
            Ok(resp) => resp.verdict(),
            Err(_) => DockVerdict::Malformed,
        }
    }
}

fn poisoned_lock_response(name: &'static str) -> DockFrameResponse {
    let detail = poisoned_lock_message(name);
    deny_closed(None, detail, "lock.poison", CLASS_POISON)
}

// DockFrameResponse is the reply the node sends as is, so the deny path returns it unboxed.
#[allow(clippy::result_large_err)]
pub(crate) fn lock_or_deny<'a, T>(
    mutex: &'a Mutex<T>,
    name: &'static str,
) -> Result<std::sync::MutexGuard<'a, T>, DockFrameResponse> {
    match lock_or_poison(mutex, name) {
        Ok(g) => Ok(g),
        Err(_) => Err(poisoned_lock_response(name)),
    }
}

macro_rules! dock_lock {
    ($mutex:expr, $name:literal) => {
        match $crate::docking::lock_or_deny($mutex, $name) {
            Ok(g) => g,
            Err(resp) => return resp,
        }
    };
}
pub(crate) use dock_lock;

pub fn port_event_type(port: &DockingPort) -> &'static str {
    match port {
        DockingPort::InferenceEngine => "docking_inference_engine",
        DockingPort::ValidationEngine => "docking_validation_engine",
        DockingPort::FutureFeatures => "docking_future_features",
        DockingPort::RegulationModule => "docking_regulation_module",
    }
}

pub(crate) fn deny_closed(
    digest: Option<String>,
    error: String,
    id: &str,
    class: &str,
) -> DockFrameResponse {
    deny_resp_report(
        digest,
        error.clone(),
        DenyReport::from_error_and_closed(
            &error,
            &[ClosedWall::with_class(id, error.clone(), class)],
        ),
    )
}

pub(crate) fn deny_resp(digest: Option<String>, error: String) -> DockFrameResponse {
    deny_resp_report(digest, error.clone(), DenyReport::from_error(&error))
}

pub(crate) fn deny_resp_report(
    digest: Option<String>,
    error: String,
    deny: DenyReport,
) -> DockFrameResponse {
    DockFrameResponse {
        ok: false,
        event_id: None,
        digest,
        error: Some(error),
        pong: None,
        http: None,
        deny: Some(deny),
        pending: None,
        http_queued: None,
    }
}

pub(crate) fn pending_held_response(digest: String) -> DockFrameResponse {
    DockFrameResponse {
        ok: false,
        event_id: None,
        digest: Some(digest),
        error: None,
        pong: None,
        http: None,
        deny: None,
        pending: Some(true),
        http_queued: None,
    }
}

/// Answer one dock line from a connection that presented no certificate.
pub fn process_request(
    runtime: &DockingRuntime,
    port: &DockingPort,
    line: &str,
) -> DockFrameResponse {
    let req: DockRequest = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            let db = dock_lock!(&runtime.record.db, "db");
            let _ = record_side_channel_anomaly(
                &db,
                SideChannelAnomalyKind::InvalidJson,
                "unknown",
                port,
                format!("invalid JSON: {e}"),
            );
            return deny_resp(None, format!("invalid JSON: {e}"));
        }
    };

    match req {
        DockRequest::Frame {
            frame,
            signer_public_hex,
        } => answer_frame(
            runtime,
            port,
            &frame,
            FrameClaims {
                signer_public_hex,
                presented: None,
            },
        ),
        DockRequest::Ping { .. } => reject_side_channel(
            runtime,
            port,
            "unknown",
            SideChannelAnomalyKind::PlainPingRejected,
            "plain ping rejected: LatticeChannelFrame required".into(),
        ),
        DockRequest::Event { event } => reject_side_channel(
            runtime,
            port,
            &event.agent_id,
            SideChannelAnomalyKind::PlainEventRejected,
            "plain event rejected: seal payload into LatticeChannelFrame via aep-lattice-log build-frame"
                .into(),
        ),
        DockRequest::Collect { collect } => collect_applied(runtime, &collect),
        DockRequest::RegisterLrp { register_lrp } => reject_side_channel(
            runtime,
            port,
            "unknown",
            SideChannelAnomalyKind::PlainRegisterLrpRejected,
            format!(
                "plain register_lrp rejected for {}: use LatticeChannelFrame on regulation_module dock",
                register_lrp.lrp_id
            ),
        ),
    }
}

/// Answer one dock line. `presented` is the certificate the peer presented on the
/// connection that carried the line. The ledger row of an admitted frame names it.
/// Every line that is not a frame is answered by `process_request`, because no answer
/// but the ledger row of a frame depends on the certificate.
pub fn process_request_presented(
    runtime: &DockingRuntime,
    port: &DockingPort,
    line: &str,
    presented: Option<&aep_agentmesh::PresentedCertificate>,
) -> DockFrameResponse {
    if let Some(cert) = presented {
        if let Ok(DockRequest::Frame {
            frame,
            signer_public_hex,
        }) = serde_json::from_str::<DockRequest>(line)
        {
            return answer_frame(
                runtime,
                port,
                &frame,
                FrameClaims {
                    signer_public_hex,
                    presented: Some(cert.clone()),
                },
            );
        }
    }
    process_request(runtime, port, line)
}

/// Answer one frame: read the kernel clock, beat, verify and enqueue.
fn answer_frame(
    runtime: &DockingRuntime,
    port: &DockingPort,
    frame: &LatticeChannelFrame,
    claims: FrameClaims,
) -> DockFrameResponse {
    // The kernel clock is read when the frame arrives, before the beat and before
    // the frame is verified. The stamp of the agent is compared with this reading
    // and the freeze takes it, so the time the kernel spends on its own work is
    // never counted against the agent.
    let arrival_ms = pulse_now_ms(runtime);
    let _ = pulse_beat(runtime);
    let resp = match arrival_ms {
        Ok(ms) => handle_frame(runtime, port, frame, claims, ms),
        Err(resp) => resp,
    };
    log_frame_outcome(port, &resp);
    resp
}

/// One kernel event per frame outcome. Only the digest and the deny text are
/// logged, never the frame, the capsule or the signer key.
fn log_frame_outcome(port: &DockingPort, resp: &DockFrameResponse) {
    use crate::dock_log::DockEvent;
    if resp.pending == Some(true) {
        crate::dock_event!(
            debug,
            DockEvent::FramePending,
            port = port_event_type(port),
            digest = resp.digest.as_deref().unwrap_or(""),
            "frame held for the pulse"
        );
        return;
    }
    if resp.ok {
        return;
    }
    let replay = resp
        .deny
        .as_ref()
        .map(|d| d.closed.iter().any(|w| w.class == "frame.replay"))
        .unwrap_or(false);
    let detail = resp.error.as_deref().unwrap_or("");
    if replay {
        crate::dock_event!(
            info,
            DockEvent::FrameReplay,
            port = port_event_type(port),
            error = detail,
            "frame replay refused"
        );
    } else {
        crate::dock_event!(
            info,
            DockEvent::FrameDeny,
            port = port_event_type(port),
            error = detail,
            "frame denied"
        );
    }
}

/// What came with a frame besides the frame: the wire fields of the request and the
/// certificate the peer presented on the connection.
struct FrameClaims {
    signer_public_hex: Option<String>,
    presented: Option<aep_agentmesh::PresentedCertificate>,
}

fn handle_frame(
    runtime: &DockingRuntime,
    expected_port: &DockingPort,
    frame: &LatticeChannelFrame,
    claims: FrameClaims,
    arrival_ms: i64,
) -> DockFrameResponse {
    let FrameClaims {
        signer_public_hex,
        presented,
    } = claims;
    if &frame.docking_port != expected_port {
        let db = dock_lock!(&runtime.record.db, "db");
        let detail = format!(
            "docking_port mismatch: frame={:?} listener={:?}",
            frame.docking_port, expected_port
        );
        let _ = record_side_channel_anomaly(
            &db,
            SideChannelAnomalyKind::PortMismatch,
            &frame.agent_id,
            expected_port,
            detail.clone(),
        );
        return deny_resp(None, detail);
    }

    let signer_public = match resolve_signer_public(runtime, &frame.agent_id, signer_public_hex) {
        Err(resp) => return resp,
        Ok(Some(pk)) => pk,
        Ok(None) => {
            let db = dock_lock!(&runtime.record.db, "db");
            let detail = format!("signer public key unknown for agent_id={}", frame.agent_id);
            let _ = record_side_channel_anomaly(
                &db,
                SideChannelAnomalyKind::CryptoVerificationFailed,
                &frame.agent_id,
                expected_port,
                detail.clone(),
            );
            return deny_resp(None, detail);
        }
    };

    if let Err(err) = frame_is_fresh(frame.sent_at_unix) {
        let detail = err.to_string();
        let db = dock_lock!(&runtime.record.db, "db");
        let _ = record_side_channel_anomaly(
            &db,
            SideChannelAnomalyKind::StaleFrameRejected,
            &frame.agent_id,
            expected_port,
            detail.clone(),
        );
        let (id, class) = match &err {
            BaseNodeError::FrameStale { .. } => ("temporal:wire_freshness", CLASS_TEMPORAL),
            _ => ("temporal:future_skew", CLASS_TEMPORAL),
        };
        return deny_closed(None, detail, id, class);
    }

    let allow_inactive = expected_port == &DockingPort::RegulationModule;
    let allow_inactive = allow_inactive
        && is_lrp_allowlisted(runtime, &frame.contract_id)
        && !dock_lock!(&runtime.admit.contracts, "contracts").is_active(&frame.contract_id);
    let plaintext = if allow_inactive {
        match crate::verify_inbound_dock_frame(
            frame,
            &runtime.keys.dock_kem,
            &signer_public,
            &ContractRegistry::default(),
            true,
        ) {
            Ok(p) => p,
            Err(err) => {
                let detail = err.to_string();
                let db = dock_lock!(&runtime.record.db, "db");
                let _ = record_side_channel_anomaly(
                    &db,
                    SideChannelAnomalyKind::CryptoVerificationFailed,
                    &frame.agent_id,
                    expected_port,
                    detail.clone(),
                );
                return deny_closed(None, detail, "kem.open", CLASS_SECURITY);
            }
        }
    } else {
        // Lock order: the contracts guard is released before record.db is taken.
        let verified = {
            let contracts = dock_lock!(&runtime.admit.contracts, "contracts");
            if contracts.is_active(&frame.contract_id) {
                Some(crate::verify_inbound_dock_frame(
                    frame,
                    &runtime.keys.dock_kem,
                    &signer_public,
                    &contracts,
                    false,
                ))
            } else {
                None
            }
        };
        let Some(verified) = verified else {
            let db = dock_lock!(&runtime.record.db, "db");
            let detail = format!("contract inactive: {}", frame.contract_id);
            let _ = record_side_channel_anomaly(
                &db,
                SideChannelAnomalyKind::ContractInactive,
                &frame.agent_id,
                expected_port,
                detail.clone(),
            );
            return deny_resp(None, detail);
        };
        match verified {
            Ok(p) => p,
            Err(err) => {
                let detail = err.to_string();
                let db = dock_lock!(&runtime.record.db, "db");
                let _ = record_side_channel_anomaly(
                    &db,
                    SideChannelAnomalyKind::CryptoVerificationFailed,
                    &frame.agent_id,
                    expected_port,
                    detail.clone(),
                );
                return deny_closed(None, detail, "kem.open", CLASS_SECURITY);
            }
        }
    };

    // KERNEL-06 / AEP-SEC-010 WP2: check per-signer rate limit BEFORE dock-wide fleet_rate
    // so one flooding agent cannot burn dock-wide slots and starve other agents.
    let rate_key = signer_rate_key(&signer_public);
    if let Err(e) = dock_lock!(&runtime.defence.rate_limiter, "rate_limiter").check(&rate_key) {
        return rate_limit_response(runtime, expected_port, &frame.agent_id, e.to_string());
    }
    if let Err(e) = dock_lock!(&runtime.defence.global_rate_limiter, "fleet_rate").check("global") {
        return rate_limit_response(runtime, expected_port, &frame.agent_id, e.to_string());
    }

    if expected_port == &DockingPort::RegulationModule {
        if let Ok(value) = serde_json::from_slice::<Value>(&plaintext) {
            if value.get("action").and_then(|v| v.as_str()) == Some("register_lrp")
                && !is_lrp_allowlisted(runtime, &frame.contract_id)
            {
                let db = dock_lock!(&runtime.record.db, "db");
                let detail = format!(
                    "lrp {} not allowlisted in AEP-Base-Node config lrps[]",
                    frame.contract_id
                );
                let _ = record_side_channel_anomaly(
                    &db,
                    SideChannelAnomalyKind::LrpNotAllowlisted,
                    &frame.agent_id,
                    expected_port,
                    detail.clone(),
                );
                return deny_resp(None, detail);
            }
        }
    }

    let register_lrp = matches!(
        serde_json::from_slice::<Value>(&plaintext)
            .ok()
            .and_then(|v| v.get("action").and_then(|x| x.as_str()).map(String::from))
            .as_deref(),
        Some("register_lrp")
    );
    let inactive_action = !register_lrp
        && !dock_lock!(&runtime.admit.contracts, "contracts").is_active(&frame.contract_id);
    {
        if inactive_action {
            let db = dock_lock!(&runtime.record.db, "db");
            let detail = format!("contract inactive: {}", frame.contract_id);
            let _ = record_side_channel_anomaly(
                &db,
                SideChannelAnomalyKind::ContractInactive,
                &frame.agent_id,
                expected_port,
                detail.clone(),
            );
            return deny_closed(None, detail, "regulation.inactive_action", CLASS_SECURITY);
        }
    }

    if let Err(err) = enforce_correctwriting_en_on_payload(&plaintext) {
        let detail = err.to_string();
        let db = dock_lock!(&runtime.record.db, "db");
        let _ = record_side_channel_anomaly(
            &db,
            SideChannelAnomalyKind::CorrectwritingEnViolationRejected,
            &frame.agent_id,
            expected_port,
            detail.clone(),
        );
        return deny_closed(None, detail, "writing:correctwriting_en", CLASS_WRITING);
    }

    // Freeze and enqueue after digest replay. Admit collect-all then Apply runs on pulse_beat.
    let digest = match frame_digest(frame) {
        Ok(digest) => digest,
        Err(e) => return deny_closed(None, e.to_string(), "frame.digest", CLASS_SECURITY),
    };
    {
        let db = dock_lock!(&runtime.record.db, "db");
        // Fail closed: DB error treated as replay reject (do not admit frame).
        let seen = match frame_digest_exists(&db, &digest) {
            Ok(v) => v,
            Err(_) => {
                return deny_closed(
                    Some(digest.clone()),
                    String::from("ledger unavailable"),
                    "ledger.unavailable",
                    "ledger.unavailable",
                )
            }
        };
        if seen {
            let detail = format!("frame replay rejected: {digest}");
            let _ = record_side_channel_anomaly(
                &db,
                SideChannelAnomalyKind::FrameReplayRejected,
                &frame.agent_id,
                expected_port,
                detail.clone(),
            );
            return deny_closed(None, detail, "digest.replay", "frame.replay");
        }
    }
    // Lock order: the replay guard is released before record.db is taken.
    let fresh_in_ram = dock_lock!(&runtime.defence.replay_guard, "replay")
        .check_and_record(&digest, frame.sent_at_unix);
    {
        if !fresh_in_ram {
            let db = dock_lock!(&runtime.record.db, "db");
            let detail = format!("frame replay rejected: {digest}");
            let _ = record_side_channel_anomaly(
                &db,
                SideChannelAnomalyKind::FrameReplayRejected,
                &frame.agent_id,
                expected_port,
                detail.clone(),
            );
            return deny_closed(None, detail, "digest.replay", "frame.replay");
        }
    }

    // Lock order: the manifests guard is released before record.db is taken.
    let staging_lease: Option<String> = serde_json::from_slice::<Value>(&plaintext)
        .ok()
        .filter(|v| v.get("event_type").and_then(Value::as_str) == Some("UCB_INGEST"))
        .and_then(|v| {
            v.get("payload")
                .and_then(|p| p.get("manifest_staging_lease"))
                .and_then(Value::as_str)
                .map(str::to_string)
        });
    let manifest_check = {
        let mut manifests = dock_lock!(&runtime.admit.manifests, "manifests");
        manifests.reload_if_stale();
        manifests.validate_agent_with_lease(
            &frame.agent_id,
            Some(frame.session_id.as_str()),
            staging_lease.as_deref(),
        )
    };
    {
        if let Err(err) = manifest_check {
            let detail = err.to_string();
            let kind = match &err {
                BaseNodeError::ManifestProvisional { .. } => {
                    SideChannelAnomalyKind::ProvisionalManifestRejected
                }
                _ => SideChannelAnomalyKind::MissingTaskManifest,
            };
            let db = dock_lock!(&runtime.record.db, "db");
            let _ = record_side_channel_anomaly(
                &db,
                kind,
                &frame.agent_id,
                expected_port,
                detail.clone(),
            );
            return deny_resp(None, detail);
        }
    }

    if let Some(ref cert) = presented {
        let cn = cert.subject_cn.as_deref().unwrap_or("");
        if cn == aep_agentmesh::tls::DOCK_SERVER_NAME {
            return deny_closed(
                None,
                String::from("mTLS client certificate uses reserved dock server identity"),
                "agentmesh.mtls.reserved",
                CLASS_SECURITY,
            );
        }
        if !cert.has_client_auth_eku {
            return deny_closed(
                None,
                String::from("mTLS client certificate missing ClientAuth EKU"),
                "agentmesh.mtls.eku_invalid",
                CLASS_SECURITY,
            );
        }
        if cn != frame.agent_id {
            return deny_closed(
                None,
                format!(
                    "mTLS peer identity '{}' does not match frame agent_id '{}'",
                    cn, frame.agent_id
                ),
                "agentmesh.mtls.identity_mismatch",
                CLASS_SECURITY,
            );
        }
        let trust_domain = aep_agentmesh::configured_trust_domain();
        let expected_spiffe =
            aep_agentmesh::expected_spiffe_uri(&trust_domain, &frame.agent_id, false);
        if cert.spiffe_uri.as_deref() != Some(expected_spiffe.as_str()) {
            return deny_closed(
                None,
                format!(
                    "mTLS peer SPIFFE URI {:?} does not match expected '{}'",
                    cert.spiffe_uri, expected_spiffe
                ),
                "agentmesh.mtls.spiffe_mismatch",
                CLASS_SECURITY,
            );
        }
        match aep_agentmesh::revocation::is_revoked_in(
            &runtime.keys.data_dir,
            cert.serial_hex.as_deref(),
            Some(&cert.cert_fingerprint),
        ) {
            Ok(true) => {
                return deny_closed(
                    None,
                    format!(
                        "mTLS client certificate for '{}' is revoked",
                        frame.agent_id
                    ),
                    "agentmesh.mtls.revoked",
                    CLASS_SECURITY,
                );
            }
            Err(err) => {
                return deny_closed(
                    None,
                    format!("mTLS revocation store unreadable: {err}"),
                    "agentmesh.mtls.revoked",
                    CLASS_SECURITY,
                );
            }
            Ok(false) => {}
        }
        let did_reg = aep_agentmesh::DidRegistry::in_data_dir(&runtime.keys.data_dir);
        if let Ok(path) = did_reg.path_for(&frame.agent_id) {
            if path.exists() {
                match did_reg.load(&frame.agent_id) {
                    Ok(doc) => {
                        if doc.revoked {
                            return deny_closed(
                                None,
                                format!("agent DID '{}' is deactivated", doc.id),
                                "agentmesh.mtls.key_binding_mismatch",
                                CLASS_SECURITY,
                            );
                        }
                        if let Some(ref pinned_fp) = doc.mtls_cert_fingerprint {
                            if pinned_fp != &cert.cert_fingerprint {
                                return deny_closed(
                                    None,
                                    format!(
                                        "mTLS cert fingerprint '{}' does not match DID binding '{}'",
                                        cert.cert_fingerprint, pinned_fp
                                    ),
                                    "agentmesh.mtls.key_binding_mismatch",
                                    CLASS_SECURITY,
                                );
                            }
                        }
                    }
                    Err(err) => {
                        return deny_closed(
                            None,
                            format!("agent DID record unreadable: {err}"),
                            "agentmesh.mtls.key_binding_mismatch",
                            CLASS_SECURITY,
                        );
                    }
                }
            }
        }
    }
    // The ledger row names the certificate the peer presented, never an in-process minted cert.
    let mesh = aep_agentmesh::LedgerMeshRecord::for_frame(&frame.agent_id, presented);
    pulse_enqueue(
        runtime,
        frame,
        &plaintext,
        expected_port,
        digest,
        mesh,
        arrival_ms,
    )
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "../docking_memory_tests.rs"]
mod memory_tests;

#[cfg(test)]
#[path = "../docking_corpus_tests.rs"]
mod corpus_tests;
