//! Host-terminated plaintext-over-Unix-socket x402 v2 buyer forwarder for COSHELL Basic
//! (Cargo feature `x402-firewall`).
//!
//! Architecture contract:
//! - Inside the gVisor CAW guest sandbox there are ZERO wallet private keys and ZERO raw
//!   network devices. The guest posts structured JSON HTTP requests over a mounted Unix domain
//!   socket to this host-side forwarder.
//! - The host executes the upstream HTTPS leg directly (NEVER touching `aep-caw-egress` opaque
//!   CONNECT tunnels and NEVER performing transparent TLS interception / MITM).
//! - On upstream HTTP `402` with `PAYMENT-REQUIRED`, the host attaches AgentMesh local issuance
//!   identity (`WorkloadX509Svid`, `identity_mode = "local-issuance"`, never claiming remote
//!   zero-trust mesh attestation), verifies certificate revocation, runs the single collect-all
//!   `LiveEntry` Admit pass (15 core + 11 economics + 6 x402 buyer walls), locks the payment nonce
//!   before invoking an isolated host `IsolatedPaymentSigner` (`SO_PEERCRED`), and returns the
//!   upstream response or `HumanFallbackReturned` verdict to the guest.

use aep_agentmesh::revocation::RevocationStore;
use aep_agentmesh::spiffe_workload::WorkloadX509Svid;
use aep_agentmesh::tls::HotReloadingClientVerifier;
use aep_economics::{validate_facilitator_url, MicroUsd, PATH_ECONOMICS_X402_PAY};
use aep_live_entry::{LiveEntry, ProcessOut};
use aep_x402_airlock::buyer_firewall::{RetryHttpReply, X402BuyerGateState};
use aep_x402_airlock::{
    AepKyaRequest, BuyerFirewallConfig, BuyerSpendFsm, FirewallVerdict, IsolatedPaymentSigner,
    NonceLockStore, HEADER_EXTENSION_RESPONSES, HEADER_PAYMENT_REQUIRED, HEADER_PAYMENT_RESPONSE,
    HEADER_PAYMENT_SIGNATURE,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::{CoshellError, Result};

/// Maximum plaintext JSON frame size accepted from a gVisor CAW guest over the Unix socket (1 MiB).
pub const MAX_GUEST_X402_FRAME_BYTES: usize = 1024 * 1024;

/// Maximum upstream HTTP response body forwarded back to the guest (1 MiB).
pub const MAX_UPSTREAM_X402_BODY_BYTES: usize = 1024 * 1024;

/// Guest-to-host plaintext HTTP forwarding request carried over the mounted Unix domain socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestX402Request {
    pub agent_id: String,
    pub session_id: String,
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Vec<u8>,
    pub auth_nonce: String,
    #[serde(default)]
    pub target_scene_id: Option<String>,
    #[serde(default)]
    pub sequence_number: Option<i64>,
}

/// Host-to-guest reply carrying the upstream payload or buyer spend firewall verdict.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestX402Response {
    pub ok: bool,
    pub status: u16,
    pub verdict: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(default)]
    pub body: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_fallback_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settled_tx_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settled_micro_usd: Option<u128>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub closed_walls: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Raw upstream HTTP response returned by a [`CoshellUpstreamTransport`].
#[derive(Debug, Clone)]
pub struct UpstreamHttpReply {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
    pub payment_required_header: Option<String>,
    pub payment_response_header: Option<String>,
    pub extension_responses_header: Option<String>,
}

/// Host-executed HTTPS transport abstraction (never uses opaque CONNECT TLS interception).
pub trait CoshellUpstreamTransport: Send + Sync {
    fn execute(
        &self,
        method: &str,
        url: &str,
        headers: &BTreeMap<String, String>,
        body: &[u8],
        payment_signature: Option<&str>,
    ) -> std::result::Result<UpstreamHttpReply, String>;
}

/// Live host HTTPS transport backed by `reqwest::Client` with strict SSRF checks and no redirects.
#[derive(Debug, Clone)]
pub struct ReqwestHttpsTransport {
    client: reqwest::Client,
}

impl ReqwestHttpsTransport {
    pub fn new(timeout_ms: u64) -> Result<Self> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_millis(timeout_ms.clamp(500, 10_000)))
            .timeout(Duration::from_millis(timeout_ms.max(1_000)))
            .build()
            .map_err(|e| CoshellError::CawRuntime(format!("reqwest client build: {e}")))?;
        Ok(Self { client })
    }
}

impl CoshellUpstreamTransport for ReqwestHttpsTransport {
    fn execute(
        &self,
        method: &str,
        url: &str,
        headers: &BTreeMap<String, String>,
        body: &[u8],
        payment_signature: Option<&str>,
    ) -> std::result::Result<UpstreamHttpReply, String> {
        validate_facilitator_url(url).map_err(|e| e.to_string())?;
        let client = self.client.clone();
        let method_str = method.to_ascii_uppercase();
        let url_owned = url.to_string();
        let headers_owned = headers.clone();
        let body_owned = body.to_vec();
        let sig_owned = payment_signature.map(str::to_string);

        let fut = async move {
            let parsed_method = reqwest::Method::from_bytes(method_str.as_bytes())
                .map_err(|e| format!("invalid HTTP method: {e}"))?;
            let mut req = client.request(parsed_method, &url_owned);
            for (k, v) in &headers_owned {
                let lower = k.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "content-type" | "accept" | "idempotency-key" | "x-request-id"
                ) {
                    req = req.header(k.as_str(), v.as_str());
                }
            }
            if let Some(sig) = sig_owned {
                req = req.header(HEADER_PAYMENT_SIGNATURE, sig);
            }
            if !body_owned.is_empty() {
                req = req.body(body_owned);
            }
            let mut resp = req.send().await.map_err(|e| e.to_string())?;
            let status = resp.status().as_u16();
            let hdr_str = |name: &str| {
                resp.headers()
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string)
            };
            let content_type = hdr_str("content-type");
            let payment_required_header = hdr_str(HEADER_PAYMENT_REQUIRED);
            let payment_response_header = hdr_str(HEADER_PAYMENT_RESPONSE);
            let extension_responses_header = hdr_str(HEADER_EXTENSION_RESPONSES);

            let mut acc = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
                if acc.len().saturating_add(chunk.len()) > MAX_UPSTREAM_X402_BODY_BYTES {
                    return Err(String::from("upstream response exceeded 1 MiB cap"));
                }
                acc.extend_from_slice(&chunk);
            }
            Ok(UpstreamHttpReply {
                status,
                content_type,
                body: acc,
                payment_required_header,
                payment_response_header,
                extension_responses_header,
            })
        };

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            std::thread::spawn(move || handle.block_on(fut))
                .join()
                .map_err(|_| String::from("upstream transport join error"))?
        } else {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("runtime init: {e}"))?;
            rt.block_on(fut)
        }
    }
}

/// Optional AgentMesh local-issuance identity context attached by the host forwarder.
/// Certificates here are strictly local issuance (never remote attestation).
#[derive(Debug, Clone)]
pub struct LocalIssuanceKyaIdentity {
    pub svid: WorkloadX509Svid,
    pub did: String,
    pub revocation_store: Option<RevocationStore>,
    /// Cached hot-reloading X.509 / CRL / `revoked.json` verifier (`DENY on miss` on reload failure or revocation).
    pub client_verifier: Option<Arc<HotReloadingClientVerifier>>,
}

impl LocalIssuanceKyaIdentity {
    /// Construct a local-issuance identity backed by a cached [`HotReloadingClientVerifier`].
    pub fn with_hot_reloading_verifier(
        svid: WorkloadX509Svid,
        did: impl Into<String>,
        client_verifier: Arc<HotReloadingClientVerifier>,
    ) -> Self {
        Self {
            svid,
            did: did.into(),
            revocation_store: None,
            client_verifier: Some(client_verifier),
        }
    }

    /// Construct a local-issuance identity loading a hot-reloading verifier from `data_dir`.
    pub fn from_data_dir(
        svid: WorkloadX509Svid,
        did: impl Into<String>,
        data_dir: &Path,
        ca_bundle_pem: &str,
    ) -> Result<Self> {
        let verifier = HotReloadingClientVerifier::from_data_dir(data_dir, ca_bundle_pem)
            .map_err(|e| CoshellError::PolicyDenied(e.to_string()))?;
        Ok(Self::with_hot_reloading_verifier(
            svid,
            did,
            Arc::new(verifier),
        ))
    }

    /// Build compact `extensions.aep` KYA metadata using current wall-clock time.
    pub fn build_kya_request(&self, capsule_hash: &str) -> Result<AepKyaRequest> {
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        self.build_kya_request_at(capsule_hash, now_unix)
    }

    /// Build compact `extensions.aep` KYA metadata if the local-issuance certificate is not revoked.
    /// Checks the cached [`HotReloadingClientVerifier`] when attached (`DENY on miss`).
    pub fn build_kya_request_at(&self, capsule_hash: &str, now_unix: i64) -> Result<AepKyaRequest> {
        if let Some(verifier) = &self.client_verifier {
            let now_u64 = u64::try_from(now_unix.max(0)).unwrap_or(0);
            verifier
                .verify_workload_svid(&self.svid, now_u64)
                .map_err(|e| CoshellError::PolicyDenied(e.to_string()))?;
        }
        if let Some(store) = &self.revocation_store {
            if store.is_revoked(None, Some(&self.svid.cert_fingerprint)) {
                return Err(CoshellError::PolicyDenied(String::from(
                    "AgentMesh local issuance workload certificate is revoked (DENY on miss)",
                )));
            }
        }
        AepKyaRequest::local_issuance(
            self.svid.spiffe_id.clone(),
            self.svid.cert_fingerprint.clone(),
            self.did.clone(),
            capsule_hash.to_string(),
        )
        .map_err(|e| CoshellError::PolicyDenied(e.to_string()))
    }
}

/// Host-side plaintext-over-Unix-socket x402 v2 buyer forwarder for a gVisor CAW cell.
pub struct CoshellX402Forwarder {
    config: BuyerFirewallConfig,
    live_entry: Arc<Mutex<LiveEntry>>,
    lock_store: Arc<dyn NonceLockStore>,
    signer: Arc<dyn IsolatedPaymentSigner>,
    transport: Arc<dyn CoshellUpstreamTransport>,
    kya_identity: Option<LocalIssuanceKyaIdentity>,
}

impl CoshellX402Forwarder {
    pub fn new(
        config: BuyerFirewallConfig,
        mut live_entry: LiveEntry,
        lock_store: Arc<dyn NonceLockStore>,
        signer: Arc<dyn IsolatedPaymentSigner>,
        transport: Arc<dyn CoshellUpstreamTransport>,
        kya_identity: Option<LocalIssuanceKyaIdentity>,
    ) -> Self {
        live_entry.configure_x402_buyer_firewall(Arc::new(X402BuyerGateState::new(
            config.economics_policy.clone(),
            config.buyer_policy.clone(),
        )));
        Self {
            config,
            live_entry: Arc::new(Mutex::new(live_entry)),
            lock_store,
            signer,
            transport,
            kya_identity,
        }
    }

    /// Process one plaintext request received from the gVisor CAW guest over the Unix socket.
    pub fn handle_guest_request(&self, req: &GuestX402Request, now_unix: i64) -> GuestX402Response {
        // 1. Validate canonical request URI and scan outbound body before dialing upstream.
        let parsed = match reqwest::Url::parse(req.url.trim()) {
            Ok(u) => u,
            Err(e) => {
                return denied_response(
                    400,
                    vec![String::from("policy:x402_buyer:header_and_uri")],
                    format!("invalid guest request URL: {e}"),
                );
            }
        };
        if let Err(e) = aep_x402_airlock::canonicalize_request_path(parsed.path()) {
            return denied_response(
                400,
                vec![String::from("policy:x402_buyer:header_and_uri")],
                e.to_string(),
            );
        }
        let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
        if !self.config.buyer_policy.allows_resource_host(&host) {
            return denied_response(
                403,
                vec![String::from("policy:x402_buyer:allowlist")],
                format!("resource host '{host}' not allowlisted"),
            );
        }
        if !req.body.is_empty() {
            let body_text = String::from_utf8_lossy(&req.body);
            if let Err(e) = crate::caw::scan_text_admit(&body_text) {
                return denied_response(
                    422,
                    vec![String::from("policy:economics:scanner_clean")],
                    e.to_string(),
                );
            }
        }

        // 2. First upstream HTTPS leg executed on the host (never inside the CAW guest).
        let first =
            match self
                .transport
                .execute(&req.method, &req.url, &req.headers, &req.body, None)
            {
                Ok(r) => r,
                Err(e) => {
                    return denied_response(
                        502,
                        vec![String::from("coshell:x402_upstream")],
                        format!("upstream request failed: {e}"),
                    );
                }
            };

        // Pass through non-402 responses directly without invoking the signer.
        if first.status != 402 {
            return GuestX402Response {
                ok: first.status < 400,
                status: first.status,
                verdict: String::from("PassThrough"),
                content_type: first.content_type,
                body: first.body,
                human_fallback_url: None,
                settled_tx_hash: None,
                settled_micro_usd: None,
                closed_walls: Vec::new(),
                error: None,
            };
        }

        let Some(payment_required_b64) = first.payment_required_header.as_deref() else {
            return denied_response(
                402,
                vec![String::from("policy:x402_buyer:header_and_uri")],
                String::from("HTTP 402 reply missing PAYMENT-REQUIRED header"),
            );
        };

        // 3. Build optional AgentMesh local-issuance KYA extension (DENY on revoked cert).
        let capsule_seed = aep_x402_airlock::canonical_request_digest_sha256(
            &req.method,
            parsed.scheme(),
            &host,
            parsed.path(),
            parsed.query(),
            &req.body,
        )
        .unwrap_or_else(|_| "0".repeat(64));

        let kya = if self.config.buyer_policy.attach_agentmesh_kya {
            match &self.kya_identity {
                Some(id) => match id.build_kya_request_at(&capsule_seed, now_unix) {
                    Ok(k) => Some(k),
                    Err(e) => {
                        return denied_response(
                            403,
                            vec![String::from("agentmesh:local_issuance_revoked")],
                            e.to_string(),
                        );
                    }
                },
                None => None,
            }
        } else {
            None
        };

        // 4. Execute BuyerSpendFsm backed by single LiveEntry collect-all Admit pass.
        let mut fsm = BuyerSpendFsm::new(self.config.clone());
        let now_ms = now_unix.saturating_mul(1_000);
        let scene_id = req
            .target_scene_id
            .clone()
            .unwrap_or_else(|| String::from("scene-x402"));
        let seq = req.sequence_number.unwrap_or(1);

        let verdict = fsm.handle_402_challenge(
            &req.agent_id,
            &req.session_id,
            &req.method,
            &req.url,
            &req.body,
            payment_required_b64,
            &req.auth_nonce,
            now_unix,
            kya,
            self.lock_store.as_ref(),
            self.signer.as_ref(),
            |proposal, buyer_walls| {
                let mut live = self.live_entry.lock().map_err(|_| {
                    vec![aep_envelope::AdmitWall::close(
                        "lock.poison",
                        "live_entry lock poisoned",
                    )]
                })?;
                live.set_clock_ms(now_ms);
                live.bind_opened_dock("validation_engine");
                live.extra_walls.extend(buyer_walls);
                let ev = json!({
                    "type": "CUSTOM",
                    "action_path": PATH_ECONOMICS_X402_PAY,
                    "agent_id": proposal.agent_id,
                    "timestamp": now_ms,
                    "target_id": scene_id,
                    "dest_dock": "validation_engine",
                    "_sequenceNumber": seq,
                    "payload": {
                        "session_id": proposal.session_id,
                        "proposed_micro_usd": proposal.proposed_micro_usd.raw().to_string(),
                        "rolling_24h_spent_micro_usd": proposal.rolling_24h_spent_micro_usd.raw().to_string(),
                        "network": proposal.selected_accept.network,
                        "asset": proposal.selected_accept.asset,
                        "facilitator_url": proposal.facilitator_url,
                        "resource_url": proposal.resource_url,
                        "authorization_kind": proposal.authorization_kind,
                        "signer_isolated_outside_caw": self.signer.is_isolated_outside_caw(),
                        "header_bytes": proposal.header_bytes,
                        "json_depth": proposal.json_depth,
                        "x402_version": proposal.challenge.x402_version,
                        "bazaar_valid": proposal.bazaar_valid,
                        "payment_required_description": proposal.challenge.resource.description,
                        "payment_required_error": proposal.challenge.error,
                        "outbound_body": String::from_utf8_lossy(&proposal.outbound_body),
                        "scanner_clean": proposal.scanner_clean,
                        "causal_parent_satisfied": true,
                        "model_priced": true
                    }
                });
                match live.process_event(ev) {
                    ProcessOut::Event(_) => Ok((seq, proposal.canonical_request_sha256.clone())),
                    ProcessOut::Reject(rej) => Err(rej.closed),
                }
            },
            |payment_signature_b64| {
                let r = self.transport.execute(
                    &req.method,
                    &req.url,
                    &req.headers,
                    &req.body,
                    Some(payment_signature_b64),
                )?;
                Ok(RetryHttpReply {
                    status: r.status,
                    content_type: r.content_type,
                    body: r.body,
                    payment_response_header: r.payment_response_header,
                    extension_responses_header: r.extension_responses_header,
                })
            },
        );

        match verdict {
            Ok(FirewallVerdict::Settled {
                status,
                content_type,
                body,
                payment_response,
                settled_micro_usd,
                ..
            }) => {
                if let Ok(live) = self.live_entry.lock() {
                    live.record_x402_rolling_spend(&req.agent_id, settled_micro_usd.raw(), now_ms);
                }
                GuestX402Response {
                    ok: true,
                    status,
                    verdict: String::from("Settled"),
                    content_type,
                    body,
                    human_fallback_url: None,
                    settled_tx_hash: if payment_response.transaction.is_empty() {
                        None
                    } else {
                        Some(payment_response.transaction)
                    },
                    settled_micro_usd: Some(settled_micro_usd.raw()),
                    closed_walls: Vec::new(),
                    error: None,
                }
            }
            Ok(FirewallVerdict::HumanFallbackReturned {
                human_fallback_url,
                proposed_micro_usd,
                max_per_call_micro_usd,
                ..
            }) => GuestX402Response {
                ok: false,
                status: 402,
                verdict: String::from("HumanFallbackReturned"),
                content_type: Some(String::from("application/json")),
                body: Vec::new(),
                human_fallback_url: Some(human_fallback_url),
                settled_tx_hash: None,
                settled_micro_usd: None,
                closed_walls: Vec::new(),
                error: Some(format!(
                    "proposed {proposed_micro_usd} exceeds per-call cap {max_per_call_micro_usd}; human checkout fallback returned"
                )),
            },
            Ok(FirewallVerdict::Denied {
                closed_walls,
                reason,
            }) => denied_response(
                422,
                closed_walls.into_iter().map(|w| w.id).collect(),
                reason,
            ),
            Ok(FirewallVerdict::ReleasedDenied { reason, .. }) => {
                denied_response(409, vec![String::from("x402:nonce_lock")], reason)
            }
            Ok(FirewallVerdict::UncertainReconcile { status, reason, .. }) => GuestX402Response {
                ok: false,
                status: status.unwrap_or(502),
                verdict: String::from("UncertainReconcile"),
                content_type: Some(String::from("application/json")),
                body: Vec::new(),
                human_fallback_url: None,
                settled_tx_hash: None,
                settled_micro_usd: None,
                closed_walls: Vec::new(),
                error: Some(reason),
            },
            Err(e) => denied_response(500, vec![String::from("x402:fsm_error")], e.to_string()),
        }
    }

    /// Serve a single plaintext JSON request from a gVisor CAW guest on a bound Unix socket,
    /// enforcing `SO_PEERCRED` verification and a 1 MiB frame ceiling.
    #[cfg(unix)]
    pub async fn serve_one_unix_connection(
        &self,
        socket_path: &Path,
        expected_peer_uid: Option<u32>,
        now_unix: i64,
    ) -> Result<GuestX402Response> {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        if socket_path.exists() {
            let _ = std::fs::remove_file(socket_path);
        }
        let listener = UnixListener::bind(socket_path).map_err(|source| CoshellError::Io {
            path: socket_path.display().to_string(),
            source,
        })?;
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600)).map_err(
            |source| CoshellError::Io {
                path: socket_path.display().to_string(),
                source,
            },
        )?;

        let (mut stream, _) = listener.accept().await.map_err(|source| CoshellError::Io {
            path: socket_path.display().to_string(),
            source,
        })?;
        let cred = stream.peer_cred().map_err(|source| CoshellError::Io {
            path: socket_path.display().to_string(),
            source,
        })?;
        if let Some(want_uid) = expected_peer_uid {
            if cred.uid() != want_uid {
                let deny = denied_response(
                    403,
                    vec![String::from("coshell:so_peercred")],
                    format!("peer uid {} != expected {}", cred.uid(), want_uid),
                );
                let _ = write_framed_json(&mut stream, &deny).await;
                return Ok(deny);
            }
        }

        let mut len_buf = [0u8; 4];
        stream
            .read_exact(&mut len_buf)
            .await
            .map_err(|source| CoshellError::Io {
                path: socket_path.display().to_string(),
                source,
            })?;
        let req_len = u32::from_be_bytes(len_buf) as usize;
        if req_len == 0 || req_len > MAX_GUEST_X402_FRAME_BYTES {
            let deny = denied_response(
                413,
                vec![String::from("coshell:frame_cap")],
                format!("guest request size {req_len} outside 1..={MAX_GUEST_X402_FRAME_BYTES}"),
            );
            let _ = write_framed_json(&mut stream, &deny).await;
            return Ok(deny);
        }
        let mut req_buf = vec![0u8; req_len];
        stream
            .read_exact(&mut req_buf)
            .await
            .map_err(|source| CoshellError::Io {
                path: socket_path.display().to_string(),
                source,
            })?;
        let req: GuestX402Request = serde_json::from_slice(&req_buf)?;
        let resp = self.handle_guest_request(&req, now_unix);
        write_framed_json(&mut stream, &resp).await?;
        let _ = stream.shutdown().await;
        Ok(resp)
    }
}

#[cfg(unix)]
async fn write_framed_json(
    stream: &mut tokio::net::UnixStream,
    resp: &GuestX402Response,
) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    let payload = serde_json::to_vec(resp)?;
    let len = u32::try_from(payload.len())
        .map_err(|_| CoshellError::InvalidInput(String::from("reply frame overflow")))?;
    stream
        .write_all(&len.to_be_bytes())
        .await
        .map_err(|source| CoshellError::Io {
            path: String::from("unix-socket"),
            source,
        })?;
    stream
        .write_all(&payload)
        .await
        .map_err(|source| CoshellError::Io {
            path: String::from("unix-socket"),
            source,
        })?;
    stream.flush().await.map_err(|source| CoshellError::Io {
        path: String::from("unix-socket"),
        source,
    })?;
    Ok(())
}

fn denied_response(status: u16, closed_walls: Vec<String>, reason: String) -> GuestX402Response {
    GuestX402Response {
        ok: false,
        status,
        verdict: String::from("Denied"),
        content_type: Some(String::from("application/json")),
        body: Vec::new(),
        human_fallback_url: None,
        settled_tx_hash: None,
        settled_micro_usd: None,
        closed_walls,
        error: Some(reason),
    }
}

/// Suppress unused-import warnings when serde_json::Value is referenced only in tests.
const _: fn(&Value) = |_| {};
const _: fn(&MicroUsd) = |_| {};

#[cfg(test)]
mod tests {
    use super::*;
    use aep_economics::{load_economics_gap_policy, load_x402_buyer_gap_policy};
    use aep_x402_airlock::{
        encode_payment_required_header, encode_payment_response_header, InMemoryNonceLockStore,
        PaymentRequiredEnvelope, PaymentResponseEnvelope, PaymentSignRequest, SecretSignBuffer,
        SignedPaymentPayload, X402V2Accept, X402V2Resource,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MockTransport {
        challenge_b64: String,
        response_b64: String,
    }

    impl CoshellUpstreamTransport for MockTransport {
        fn execute(
            &self,
            _method: &str,
            _url: &str,
            _headers: &BTreeMap<String, String>,
            _body: &[u8],
            payment_signature: Option<&str>,
        ) -> std::result::Result<UpstreamHttpReply, String> {
            if payment_signature.is_none() {
                Ok(UpstreamHttpReply {
                    status: 402,
                    content_type: Some(String::from("application/json")),
                    body: br#"{"error":"payment required"}"#.to_vec(),
                    payment_required_header: Some(self.challenge_b64.clone()),
                    payment_response_header: None,
                    extension_responses_header: None,
                })
            } else {
                Ok(UpstreamHttpReply {
                    status: 200,
                    content_type: Some(String::from("application/json")),
                    body: br#"{"result":"paid-ok"}"#.to_vec(),
                    payment_required_header: None,
                    payment_response_header: Some(self.response_b64.clone()),
                    extension_responses_header: None,
                })
            }
        }
    }

    struct MockHostSigner {
        calls: AtomicUsize,
    }

    impl IsolatedPaymentSigner for MockHostSigner {
        fn is_isolated_outside_caw(&self) -> bool {
            true
        }

        fn sign_payment(
            &self,
            request: &PaymentSignRequest,
        ) -> std::result::Result<SignedPaymentPayload, aep_x402_airlock::AirlockError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(SignedPaymentPayload {
                payer_wallet: String::from("0x222233334444555566667777888899990000ccdd"),
                auth_nonce: request.auth_nonce.clone(),
                authorization_kind: String::from("eip3009"),
                payload: json!({ "signature": "0xface", "nonce": request.auth_nonce }),
                raw_signature: SecretSignBuffer::new(b"face".to_vec()),
            })
        }
    }

    fn build_live_entry() -> LiveEntry {
        let yaml = "actions:\n  economics:x402:pay:\n    category: agent_action\n    parents: []\n    children: []\n    agent_permission: [\"agent-caw\"]\n";
        let mut live = LiveEntry::from_yaml(yaml).expect("lattice yaml");
        live.register_scene("scene-x402").expect("scene");
        live
    }

    fn load_cfg() -> BuyerFirewallConfig {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        BuyerFirewallConfig {
            buyer_policy: load_x402_buyer_gap_policy(
                &root.join("AEP-Policy-System/reference/x402-buyer-firewall.gap"),
            )
            .expect("buyer gap"),
            economics_policy: load_economics_gap_policy(
                &root.join("AEP-Policy-System/reference/economics.gap"),
            )
            .expect("econ gap"),
            require_bazaar_validation: true,
        }
    }

    #[test]
    fn host_forwarder_enforces_human_fallback_and_settles_under_cap() {
        let mut extra = BTreeMap::new();
        extra.insert(
            String::from("facilitator"),
            Value::String(String::from(
                "https://api.cdp.coinbase.com/platform/v2/x402",
            )),
        );
        let mut ext = BTreeMap::new();
        ext.insert(
            String::from("aep402"),
            json!({
                "quote_id": "q-caw-1",
                "human_fallback_url": "https://fa.newlisbon.agency/pay/q-caw-1"
            }),
        );

        let over_cap_hdr = encode_payment_required_header(&PaymentRequiredEnvelope {
            x402_version: 2,
            error: String::from("payment required"),
            resource: X402V2Resource {
                url: String::from("https://api.fa.newlisbon.agency/v1/probe"),
                description: String::from("Runspaces 54 USDC"),
                mime_type: String::from("application/json"),
                service_name: None,
                tags: vec![],
                icon_url: None,
            },
            accepts: vec![X402V2Accept {
                scheme: String::from("exact"),
                network: String::from("eip155:8453"),
                amount: String::from("54000000"),
                asset: String::from("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
                pay_to: String::from("0x111122223333444455556666777788889999aabb"),
                max_timeout_seconds: 300,
                extra: extra.clone(),
            }],
            extensions: ext.clone(),
        })
        .expect("encode over");

        let resp_hdr = encode_payment_response_header(&PaymentResponseEnvelope {
            success: true,
            transaction: String::from("0xtxcaw001"),
            network: String::from("eip155:8453"),
            payer: String::from("0x222233334444555566667777888899990000ccdd"),
            error_reason: None,
            extensions: BTreeMap::new(),
        })
        .expect("encode resp");

        let signer = Arc::new(MockHostSigner {
            calls: AtomicUsize::new(0),
        });
        let fwd_over = CoshellX402Forwarder::new(
            load_cfg(),
            build_live_entry(),
            Arc::new(InMemoryNonceLockStore::new()),
            signer.clone(),
            Arc::new(MockTransport {
                challenge_b64: over_cap_hdr,
                response_b64: resp_hdr.clone(),
            }),
            None,
        );
        let req = GuestX402Request {
            agent_id: String::from("agent-caw"),
            session_id: String::from("sess-caw"),
            method: String::from("POST"),
            url: String::from("https://api.fa.newlisbon.agency/v1/probe"),
            headers: BTreeMap::new(),
            body: br#"{"target":"check"}"#.to_vec(),
            auth_nonce: String::from("caw-nonce-over"),
            target_scene_id: Some(String::from("scene-x402")),
            sequence_number: Some(1),
        };
        let over_reply = fwd_over.handle_guest_request(&req, 1_797_700_000);
        assert_eq!(over_reply.verdict, "HumanFallbackReturned");
        assert_eq!(signer.calls.load(Ordering::SeqCst), 0);

        // Now test under-cap 0.01 USDC (10_000 micro-USD) -> Settled with 1 signer call!
        let under_cap_hdr = encode_payment_required_header(&PaymentRequiredEnvelope {
            x402_version: 2,
            error: String::from("payment required"),
            resource: X402V2Resource {
                url: String::from("https://api.fa.newlisbon.agency/v1/probe"),
                description: String::from("Exposure probe 0.01 USDC"),
                mime_type: String::from("application/json"),
                service_name: None,
                tags: vec![],
                icon_url: None,
            },
            accepts: vec![X402V2Accept {
                scheme: String::from("exact"),
                network: String::from("eip155:8453"),
                amount: String::from("10000"),
                asset: String::from("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
                pay_to: String::from("0x111122223333444455556666777788889999aabb"),
                max_timeout_seconds: 300,
                extra,
            }],
            extensions: ext,
        })
        .expect("encode under");

        let fwd_ok = CoshellX402Forwarder::new(
            load_cfg(),
            build_live_entry(),
            Arc::new(InMemoryNonceLockStore::new()),
            signer.clone(),
            Arc::new(MockTransport {
                challenge_b64: under_cap_hdr.clone(),
                response_b64: resp_hdr.clone(),
            }),
            None,
        );
        let mut req_ok = req;
        req_ok.auth_nonce = String::from("caw-nonce-under");
        let ok_reply = fwd_ok.handle_guest_request(&req_ok, 1_797_700_000);
        assert!(ok_reply.ok, "{ok_reply:?}");
        assert_eq!(ok_reply.verdict, "Settled");
        assert_eq!(ok_reply.settled_micro_usd, Some(10_000));
        assert_eq!(signer.calls.load(Ordering::SeqCst), 1);

        // Revoked AgentMesh local-issuance cert MUST deny before calling signer.
        let revoked_fp = "a".repeat(64);
        let mut rev_store = RevocationStore::default();
        rev_store.add_entry(aep_agentmesh::revocation::RevocationEntry {
            serial_hex: String::from("01"),
            cert_fingerprint: revoked_fp.clone(),
            agent_id: String::from("agent-caw"),
            revoked_at_unix: 1_797_699_000,
            reason: String::from("key_compromise"),
        });
        let revoked_kya = LocalIssuanceKyaIdentity {
            svid: WorkloadX509Svid {
                spiffe_id: String::from("spiffe://aep.local/ns/default/sa/agent-caw"),
                x509_svid_der: vec![0x30, 0x00],
                x509_svid_key_der: vec![0x01],
                bundle_der: vec![0x30, 0x00],
                cert_fingerprint: revoked_fp,
                validity: aep_agentmesh::tls::Validity {
                    not_before_unix: 1_797_600_000,
                    not_after_unix: 1_797_800_000,
                },
            },
            did: String::from("did:aep:agent-caw"),
            revocation_store: Some(rev_store),
            client_verifier: None,
        };
        let fwd_rev = CoshellX402Forwarder::new(
            load_cfg(),
            build_live_entry(),
            Arc::new(InMemoryNonceLockStore::new()),
            signer.clone(),
            Arc::new(MockTransport {
                challenge_b64: under_cap_hdr.clone(),
                response_b64: resp_hdr.clone(),
            }),
            Some(revoked_kya),
        );
        let mut req_rev = req_ok.clone();
        req_rev.auth_nonce = String::from("caw-nonce-revoked");
        let rev_reply = fwd_rev.handle_guest_request(&req_rev, 1_797_700_000);
        assert_eq!(rev_reply.status, 403);
        assert_eq!(rev_reply.verdict, "Denied");
        assert!(rev_reply
            .closed_walls
            .iter()
            .any(|w| w == "agentmesh:local_issuance_revoked"));
        assert_eq!(signer.calls.load(Ordering::SeqCst), 1);

        // Live plaintext-over-Unix-socket guest->host framing with SO_PEERCRED verification.
        #[cfg(unix)]
        {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio rt");
            let dir = tempfile::tempdir().expect("sock dir");
            let sock = dir.path().join("x402-guest.sock");
            let sock_srv = sock.clone();
            let fwd_unix = Arc::new(CoshellX402Forwarder::new(
                load_cfg(),
                build_live_entry(),
                Arc::new(InMemoryNonceLockStore::new()),
                signer.clone(),
                Arc::new(MockTransport {
                    challenge_b64: under_cap_hdr,
                    response_b64: resp_hdr,
                }),
                None,
            ));
            let fwd_srv = Arc::clone(&fwd_unix);
            let mut req_sock = req_ok;
            req_sock.auth_nonce = String::from("caw-nonce-unix-01");
            let reply = rt.block_on(async move {
                let srv = tokio::spawn(async move {
                    fwd_srv
                        .serve_one_unix_connection(&sock_srv, None, 1_797_700_000)
                        .await
                });
                for _ in 0..40 {
                    if sock.exists() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                let mut client = tokio::net::UnixStream::connect(&sock)
                    .await
                    .expect("connect unix");
                let payload = serde_json::to_vec(&req_sock).expect("req json");
                let len = u32::try_from(payload.len()).expect("len");
                client
                    .write_all(&len.to_be_bytes())
                    .await
                    .expect("write len");
                client.write_all(&payload).await.expect("write body");
                client.flush().await.expect("flush");
                let mut rlen = [0u8; 4];
                client.read_exact(&mut rlen).await.expect("read rlen");
                let mut rbuf = vec![0u8; u32::from_be_bytes(rlen) as usize];
                client.read_exact(&mut rbuf).await.expect("read rbuf");
                let decoded: GuestX402Response =
                    serde_json::from_slice(&rbuf).expect("decode reply");
                let srv_res = srv.await.expect("join").expect("srv ok");
                assert_eq!(srv_res.verdict, decoded.verdict);
                decoded
            });
            assert!(reply.ok, "{reply:?}");
            assert_eq!(reply.verdict, "Settled");
            assert_eq!(signer.calls.load(Ordering::SeqCst), 2);
        }
    }

    #[test]
    fn hot_reloading_client_verifier_attaches_kya_and_denies_live_revoked_svid() {
        use aep_agentmesh::revocation::revoke_certificate;
        use aep_agentmesh::tls::{
            ensure_mesh_ca, first_cert_der_from_pem, issue_client_identity, presented_certificate,
            Validity,
        };

        let dir = tempfile::tempdir().expect("agentmesh dir");
        let now_u64: u64 = 1_797_700_000;
        let now_i64: i64 = 1_797_700_000;
        let (ca_pem, ca_key_pem) = ensure_mesh_ca(dir.path(), now_u64).expect("ca");
        let issued = issue_client_identity(
            &ca_pem,
            &ca_key_pem,
            "agent-caw",
            Validity::starting(now_u64.saturating_sub(60), 3600),
        )
        .expect("issue leaf");
        let leaf_der = first_cert_der_from_pem(&issued.cert_pem).expect("der");
        let ca_der = first_cert_der_from_pem(&ca_pem).expect("ca der");
        let presented = presented_certificate(&leaf_der).expect("presented");
        let spiffe_id = presented
            .spiffe_uri
            .clone()
            .unwrap_or_else(|| String::from("spiffe://aep.local/agent/agent-caw"));

        let svid = WorkloadX509Svid {
            spiffe_id: spiffe_id.clone(),
            x509_svid_der: leaf_der,
            x509_svid_key_der: vec![0x01; 32],
            bundle_der: ca_der,
            cert_fingerprint: presented.cert_fingerprint.clone(),
            validity: Validity::starting(now_u64.saturating_sub(60), 3600),
        };
        let kya_id =
            LocalIssuanceKyaIdentity::from_data_dir(svid, "did:aep:agent-caw", dir.path(), &ca_pem)
                .expect("hot reloading identity");

        let mut extra = BTreeMap::new();
        extra.insert(
            String::from("facilitator"),
            Value::String(String::from(
                "https://api.cdp.coinbase.com/platform/v2/x402",
            )),
        );
        let under_cap_hdr = encode_payment_required_header(&PaymentRequiredEnvelope {
            x402_version: 2,
            error: String::from("payment required"),
            resource: X402V2Resource {
                url: String::from("https://api.fa.newlisbon.agency/v1/probe"),
                description: String::from("Paid probe"),
                mime_type: String::from("application/json"),
                service_name: None,
                tags: vec![],
                icon_url: None,
            },
            accepts: vec![X402V2Accept {
                scheme: String::from("exact"),
                network: String::from("eip155:8453"),
                amount: String::from("10000"),
                asset: String::from("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
                pay_to: String::from("0x111122223333444455556666777788889999aabb"),
                max_timeout_seconds: 300,
                extra,
            }],
            extensions: BTreeMap::new(),
        })
        .expect("challenge");
        let resp_hdr = encode_payment_response_header(&PaymentResponseEnvelope {
            success: true,
            transaction: String::from("0xtxhotreload01"),
            network: String::from("eip155:8453"),
            payer: String::from("0x222233334444555566667777888899990000ccdd"),
            error_reason: None,
            extensions: BTreeMap::new(),
        })
        .expect("resp");

        let signer = Arc::new(MockHostSigner {
            calls: AtomicUsize::new(0),
        });
        let fwd = CoshellX402Forwarder::new(
            load_cfg(),
            build_live_entry(),
            Arc::new(InMemoryNonceLockStore::new()),
            signer.clone(),
            Arc::new(MockTransport {
                challenge_b64: under_cap_hdr,
                response_b64: resp_hdr,
            }),
            Some(kya_id),
        );

        // 1. Clean unrevoked SVID settles with compact local-issuance KYA.
        let req1 = GuestX402Request {
            agent_id: String::from("agent-caw"),
            session_id: String::from("sess-hot-1"),
            method: String::from("POST"),
            url: String::from("https://api.fa.newlisbon.agency/v1/probe"),
            headers: BTreeMap::new(),
            body: br#"{"target":"ok"}"#.to_vec(),
            auth_nonce: String::from("hot-nonce-1"),
            target_scene_id: Some(String::from("scene-x402")),
            sequence_number: Some(1),
        };
        let r1 = fwd.handle_guest_request(&req1, now_i64);
        assert!(r1.ok, "valid SVID must settle: {r1:?}");
        assert_eq!(signer.calls.load(Ordering::SeqCst), 1);

        // 2. Revoke the SVID on disk in revoked.json -> SAME forwarder instance hot-reloads and denies BEFORE signing!
        revoke_certificate(
            dir.path(),
            presented.serial_hex.as_deref().unwrap_or(""),
            &presented.cert_fingerprint,
            "agent-caw",
            "key_compromise",
            now_u64 + 5,
        )
        .expect("revoke cert");
        let mut req2 = req1;
        req2.auth_nonce = String::from("hot-nonce-2");
        req2.sequence_number = Some(2);
        let r2 = fwd.handle_guest_request(&req2, now_i64 + 10);
        assert!(
            !r2.ok,
            "revoked SVID MUST be denied via HotReloadingClientVerifier"
        );
        assert_eq!(r2.status, 403);
        assert!(r2
            .closed_walls
            .iter()
            .any(|w| w == "agentmesh:local_issuance_revoked"));
        assert_eq!(
            signer.calls.load(Ordering::SeqCst),
            1,
            "revoked SVID MUST NOT invoke isolated host signer"
        );
    }
}
