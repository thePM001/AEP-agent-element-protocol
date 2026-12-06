//! Dual transport adapters behind one `RunspaceTransport` interface:
//! 1. `AxHttpTransport` for native AEP 3.0 AX Hangar REST/HTTP and Streamable-HTTP MCP (`/mcp`).
//! 2. `CartridgeDockTransport` for paid docked AEP 2.9 `.aep-cart` v2 cartridges.

use crate::merkle::{canonical_leaf_bytes, compute_merkle_root, hash_leaf};
use crate::types::{
    DockedLeaseInfo, DryRunPreview, DryRunResponse, InvokeVerbRequest, InvokeVerbResponse,
    MerkleReceiptBundle, OpenRunspaceRequest, OpenRunspaceResponse, ProjectCapabilitiesResponse,
    ProjectedVerbDescriptor, ProposeBatchRequest, ProposeBatchResponse, RunspaceEdition,
    RunspaceSdkError, StepReceiptEntry, TeardownResponse, REQUIRED_FORENSIC_TABLE_BYTES,
    RUNSPACES_CARTRIDGE_SKU,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;

/// Unified backend transport trait powering `RunspaceClient`.
pub trait RunspaceTransport {
    fn open_runspace(
        &mut self,
        req: &OpenRunspaceRequest,
    ) -> Result<OpenRunspaceResponse, RunspaceSdkError>;

    fn project_capabilities(
        &self,
        session_id: &str,
    ) -> Result<ProjectCapabilitiesResponse, RunspaceSdkError>;

    fn dry_run(
        &self,
        session_id: &str,
        req: &InvokeVerbRequest,
    ) -> Result<DryRunResponse, RunspaceSdkError>;

    fn propose_batch(
        &mut self,
        session_id: &str,
        req: &ProposeBatchRequest,
    ) -> Result<ProposeBatchResponse, RunspaceSdkError>;

    fn invoke_verb(
        &mut self,
        session_id: &str,
        req: &InvokeVerbRequest,
    ) -> Result<InvokeVerbResponse, RunspaceSdkError>;

    fn teardown(&mut self, session_id: &str) -> Result<TeardownResponse, RunspaceSdkError>;
}

/// Wire framing mode for `AxHttpTransport`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AxTransportMode {
    RestHttp,
    StreamableHttpMcp,
}

/// Minimal HTTP request envelope used by `HttpRoundTripper`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub body: Option<Value>,
}

/// Minimal HTTP response envelope returned by `HttpRoundTripper`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Value,
}

/// Synchronous HTTP round-tripper trait supporting loopback TCP or in-memory test servers.
pub trait HttpRoundTripper {
    fn send(&self, base_url: &str, req: HttpRequest) -> Result<HttpResponse, RunspaceSdkError>;
}

/// Real loopback HTTP/1.1 round-tripper over `std::net::TcpStream` with zero extra dependencies.
#[derive(Debug, Default, Clone)]
pub struct LoopbackHttpRoundTripper;

impl HttpRoundTripper for LoopbackHttpRoundTripper {
    fn send(&self, base_url: &str, req: HttpRequest) -> Result<HttpResponse, RunspaceSdkError> {
        let host_port = base_url
            .strip_prefix("http://")
            .ok_or_else(|| {
                RunspaceSdkError::InvalidRequest("base_url must begin with http://".into())
            })?
            .trim_end_matches('/');
        let mut stream =
            TcpStream::connect(host_port).map_err(|e| RunspaceSdkError::TransportError {
                status: 0,
                detail: format!("connect {host_port}: {e}"),
            })?;
        let payload = req
            .body
            .map(|v| serde_json::to_string(&v).unwrap_or_default())
            .unwrap_or_default();
        let raw_req = format!(
            "{} {} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            req.method,
            req.path,
            payload.len()
        );
        stream
            .write_all(raw_req.as_bytes())
            .map_err(|e| RunspaceSdkError::TransportError {
                status: 0,
                detail: e.to_string(),
            })?;
        let mut raw_resp = String::new();
        stream
            .read_to_string(&mut raw_resp)
            .map_err(|e| RunspaceSdkError::TransportError {
                status: 0,
                detail: e.to_string(),
            })?;
        let Some((head, body_str)) = raw_resp.split_once("\r\n\r\n") else {
            return Err(RunspaceSdkError::TransportError {
                status: 0,
                detail: "malformed HTTP response".into(),
            });
        };
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .unwrap_or(500);
        let body: Value = serde_json::from_str(body_str.trim()).unwrap_or_else(|_| json!({}));
        Ok(HttpResponse { status, body })
    }
}

/// Native AEP 3.0 AX Hangar transport supporting REST/HTTP and Streamable-HTTP MCP (`/mcp`).
pub struct AxHttpTransport<R: HttpRoundTripper> {
    base_url: String,
    mode: AxTransportMode,
    round_tripper: R,
}

impl<R: HttpRoundTripper> AxHttpTransport<R> {
    pub fn new(base_url: impl Into<String>, mode: AxTransportMode, round_tripper: R) -> Self {
        Self {
            base_url: base_url.into(),
            mode,
            round_tripper,
        }
    }

    fn dispatch(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, RunspaceSdkError> {
        let resp = self.round_tripper.send(
            &self.base_url,
            HttpRequest {
                method: method.into(),
                path: path.into(),
                body,
            },
        )?;
        if resp.status >= 400 {
            let detail = resp
                .body
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("request denied")
                .to_string();
            return Err(RunspaceSdkError::TransportError {
                status: resp.status,
                detail,
            });
        }
        Ok(resp.body)
    }

    fn dispatch_mcp(&self, method: &str, params: Value) -> Result<Value, RunspaceSdkError> {
        let envelope = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let resp = self.dispatch("POST", "/mcp", Some(envelope))?;
        if let Some(err) = resp.get("error") {
            let detail = err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("MCP error")
                .to_string();
            return Err(RunspaceSdkError::PolicyDenied {
                code: "aep.runspace.mcp_error".into(),
                detail,
            });
        }
        resp.get("result")
            .cloned()
            .ok_or_else(|| RunspaceSdkError::TransportError {
                status: 500,
                detail: "missing MCP result".into(),
            })
    }
}

impl<R: HttpRoundTripper> RunspaceTransport for AxHttpTransport<R> {
    fn open_runspace(
        &mut self,
        req: &OpenRunspaceRequest,
    ) -> Result<OpenRunspaceResponse, RunspaceSdkError> {
        let body = serde_json::to_value(req)
            .map_err(|e| RunspaceSdkError::InvalidRequest(e.to_string()))?;
        let val = match self.mode {
            AxTransportMode::RestHttp => self.dispatch("POST", "/v1/runspaces/open", Some(body))?,
            AxTransportMode::StreamableHttpMcp => self.dispatch_mcp("runspaces/open", body)?,
        };
        serde_json::from_value(val).map_err(|e| RunspaceSdkError::TransportError {
            status: 500,
            detail: format!("decode open_runspace: {e}"),
        })
    }

    fn project_capabilities(
        &self,
        session_id: &str,
    ) -> Result<ProjectCapabilitiesResponse, RunspaceSdkError> {
        let val = match self.mode {
            AxTransportMode::RestHttp => {
                self.dispatch("GET", &format!("/v1/runspaces/{session_id}/project"), None)?
            }
            AxTransportMode::StreamableHttpMcp => {
                self.dispatch_mcp("tools/list", json!({ "session_id": session_id }))?
            }
        };
        serde_json::from_value(val).map_err(|e| RunspaceSdkError::TransportError {
            status: 500,
            detail: format!("decode project_capabilities: {e}"),
        })
    }

    fn dry_run(
        &self,
        session_id: &str,
        req: &InvokeVerbRequest,
    ) -> Result<DryRunResponse, RunspaceSdkError> {
        let mut dry = req.clone();
        dry.dry_run_only = true;
        let body = serde_json::to_value(&dry)
            .map_err(|e| RunspaceSdkError::InvalidRequest(e.to_string()))?;
        let val = match self.mode {
            AxTransportMode::RestHttp => self.dispatch(
                "POST",
                &format!("/v1/runspaces/{session_id}/dry_run"),
                Some(body),
            )?,
            AxTransportMode::StreamableHttpMcp => self.dispatch_mcp(
                "tools/dry_run",
                json!({ "session_id": session_id, "request": body }),
            )?,
        };
        serde_json::from_value(val).map_err(|e| RunspaceSdkError::TransportError {
            status: 500,
            detail: format!("decode dry_run: {e}"),
        })
    }

    fn propose_batch(
        &mut self,
        session_id: &str,
        req: &ProposeBatchRequest,
    ) -> Result<ProposeBatchResponse, RunspaceSdkError> {
        let mut results = Vec::with_capacity(req.steps.len());
        let mut last_root = String::new();
        for step in &req.steps {
            let res = self.invoke_verb(session_id, step)?;
            last_root = res.merkle_root.clone();
            results.push(res);
        }
        Ok(ProposeBatchResponse {
            session_id: session_id.into(),
            results,
            merkle_root: last_root,
        })
    }

    fn invoke_verb(
        &mut self,
        session_id: &str,
        req: &InvokeVerbRequest,
    ) -> Result<InvokeVerbResponse, RunspaceSdkError> {
        let body = serde_json::to_value(req)
            .map_err(|e| RunspaceSdkError::InvalidRequest(e.to_string()))?;
        let val = match self.mode {
            AxTransportMode::RestHttp => self.dispatch(
                "POST",
                &format!("/v1/runspaces/{session_id}/execute"),
                Some(body),
            )?,
            AxTransportMode::StreamableHttpMcp => self.dispatch_mcp(
                "tools/call",
                json!({ "session_id": session_id, "request": body }),
            )?,
        };
        serde_json::from_value(val).map_err(|e| RunspaceSdkError::TransportError {
            status: 500,
            detail: format!("decode invoke_verb: {e}"),
        })
    }

    fn teardown(&mut self, session_id: &str) -> Result<TeardownResponse, RunspaceSdkError> {
        let val = match self.mode {
            AxTransportMode::RestHttp => self.dispatch(
                "POST",
                &format!("/v1/runspaces/{session_id}/teardown"),
                Some(json!({})),
            )?,
            AxTransportMode::StreamableHttpMcp => {
                self.dispatch_mcp("runspaces/teardown", json!({ "session_id": session_id }))?
            }
        };
        serde_json::from_value(val).map_err(|e| RunspaceSdkError::TransportError {
            status: 500,
            detail: format!("decode teardown: {e}"),
        })
    }
}

/// Trait implemented by a mounted local decrypted `.aep-cart` v2 cartridge backend on AEP 2.9.
pub trait DockedCartridgeHandler {
    fn open_runspace(
        &mut self,
        req: &OpenRunspaceRequest,
    ) -> Result<OpenRunspaceResponse, RunspaceSdkError>;

    fn project_capabilities(
        &self,
        session_id: &str,
    ) -> Result<ProjectCapabilitiesResponse, RunspaceSdkError>;

    fn dry_run(
        &self,
        session_id: &str,
        req: &InvokeVerbRequest,
    ) -> Result<DryRunResponse, RunspaceSdkError>;

    fn invoke_verb(
        &mut self,
        session_id: &str,
        req: &InvokeVerbRequest,
    ) -> Result<InvokeVerbResponse, RunspaceSdkError>;

    fn teardown(&mut self, session_id: &str) -> Result<TeardownResponse, RunspaceSdkError>;
}

/// Paid docked AEP 2.9 Cartridge Dock transport enforcing strict DENY on miss.
pub struct CartridgeDockTransport {
    local_node_did: String,
    now_unix: i64,
    lease: Option<DockedLeaseInfo>,
    handler: Option<Box<dyn DockedCartridgeHandler>>,
}

impl CartridgeDockTransport {
    pub fn new(local_node_did: impl Into<String>, now_unix: i64) -> Self {
        Self {
            local_node_did: local_node_did.into(),
            now_unix,
            lease: None,
            handler: None,
        }
    }

    pub fn mount(&mut self, lease: DockedLeaseInfo, handler: Box<dyn DockedCartridgeHandler>) {
        self.lease = Some(lease);
        self.handler = Some(handler);
    }

    fn verify_entitlement(&self) -> Result<(), RunspaceSdkError> {
        let Some(lease) = &self.lease else {
            return Err(RunspaceSdkError::entitlement_required(
                "no commercial Runspaces cartridge lease mounted",
            ));
        };
        if lease.sku_id != RUNSPACES_CARTRIDGE_SKU {
            return Err(RunspaceSdkError::entitlement_required(format!(
                "invalid cartridge SKU: {}",
                lease.sku_id
            )));
        }
        if lease.revoked {
            return Err(RunspaceSdkError::entitlement_required(
                "mounted Biscuit lease has been revoked",
            ));
        }
        if lease.node_did != self.local_node_did {
            return Err(RunspaceSdkError::entitlement_required(
                "mounted Biscuit lease is bound to a different Base Node DID",
            ));
        }
        if lease.seat_slot == 0 || lease.seat_slot > lease.max_active_nodes {
            return Err(RunspaceSdkError::entitlement_required(
                "seat slot exceeds licensed active node cap",
            ));
        }
        if self.now_unix < lease.not_before_unix || self.now_unix > lease.not_after_unix {
            return Err(RunspaceSdkError::entitlement_required(
                "mounted 30-day offline Biscuit lease is expired or not yet active",
            ));
        }
        if lease.biscuit_seal_sha256.len() != 64 {
            return Err(RunspaceSdkError::entitlement_required(
                "invalid Biscuit seal digest",
            ));
        }
        if lease.forensic_table_bytes != REQUIRED_FORENSIC_TABLE_BYTES {
            return Err(RunspaceSdkError::entitlement_required(
                "missing 4 KiB forensic attribution table",
            ));
        }
        if self.handler.is_none() {
            return Err(RunspaceSdkError::entitlement_required(
                "no decrypted cartridge runtime mounted",
            ));
        }
        Ok(())
    }
}

impl RunspaceTransport for CartridgeDockTransport {
    fn open_runspace(
        &mut self,
        req: &OpenRunspaceRequest,
    ) -> Result<OpenRunspaceResponse, RunspaceSdkError> {
        self.verify_entitlement()?;
        let Some(handler) = self.handler.as_mut() else {
            return Err(RunspaceSdkError::entitlement_required("missing handler"));
        };
        handler.open_runspace(req)
    }

    fn project_capabilities(
        &self,
        session_id: &str,
    ) -> Result<ProjectCapabilitiesResponse, RunspaceSdkError> {
        self.verify_entitlement()?;
        let Some(handler) = self.handler.as_ref() else {
            return Err(RunspaceSdkError::entitlement_required("missing handler"));
        };
        handler.project_capabilities(session_id)
    }

    fn dry_run(
        &self,
        session_id: &str,
        req: &InvokeVerbRequest,
    ) -> Result<DryRunResponse, RunspaceSdkError> {
        self.verify_entitlement()?;
        let Some(handler) = self.handler.as_ref() else {
            return Err(RunspaceSdkError::entitlement_required("missing handler"));
        };
        handler.dry_run(session_id, req)
    }

    fn propose_batch(
        &mut self,
        session_id: &str,
        req: &ProposeBatchRequest,
    ) -> Result<ProposeBatchResponse, RunspaceSdkError> {
        self.verify_entitlement()?;
        let mut results = Vec::with_capacity(req.steps.len());
        let mut last_root = String::new();
        for step in &req.steps {
            let res = self.invoke_verb(session_id, step)?;
            last_root = res.merkle_root.clone();
            results.push(res);
        }
        Ok(ProposeBatchResponse {
            session_id: session_id.into(),
            results,
            merkle_root: last_root,
        })
    }

    fn invoke_verb(
        &mut self,
        session_id: &str,
        req: &InvokeVerbRequest,
    ) -> Result<InvokeVerbResponse, RunspaceSdkError> {
        self.verify_entitlement()?;
        let Some(handler) = self.handler.as_mut() else {
            return Err(RunspaceSdkError::entitlement_required("missing handler"));
        };
        handler.invoke_verb(session_id, req)
    }

    fn teardown(&mut self, session_id: &str) -> Result<TeardownResponse, RunspaceSdkError> {
        self.verify_entitlement()?;
        let Some(handler) = self.handler.as_mut() else {
            return Err(RunspaceSdkError::entitlement_required("missing handler"));
        };
        handler.teardown(session_id)
    }
}

/// Shared deterministic in-memory state machine used by test harnesses to prove
/// bit-for-bit dual-backend SDK parity across AX HTTP, AX MCP and docked AEP 2.9.
#[derive(Debug, Default)]
struct MockSession {
    actor_id: String,
    current_state: String,
    projected_verbs: Vec<String>,
    entries: Vec<StepReceiptEntry>,
    raw_leaves: Vec<Vec<u8>>,
    total_cost_micro_usd: u64,
}

#[derive(Debug, Default)]
struct ParityBackendCore {
    edition: Option<RunspaceEdition>,
    sessions: BTreeMap<String, MockSession>,
}

impl ParityBackendCore {
    fn new(edition: RunspaceEdition) -> Self {
        Self {
            edition: Some(edition),
            sessions: BTreeMap::new(),
        }
    }

    fn open(&mut self, req: &OpenRunspaceRequest) -> OpenRunspaceResponse {
        let verbs = req.allowed_verbs_override.clone().unwrap_or_else(|| {
            vec![
                "http_get_scoped".into(),
                "schema_validate".into(),
                "dry_run_diff".into(),
                "kv_session_state".into(),
            ]
        });
        let sess = MockSession {
            actor_id: req.actor_id.clone(),
            current_state: req.initial_state.clone(),
            projected_verbs: verbs.clone(),
            entries: Vec::new(),
            raw_leaves: Vec::new(),
            total_cost_micro_usd: 0,
        };
        self.sessions.insert(req.session_id.clone(), sess);
        OpenRunspaceResponse {
            session_id: req.session_id.clone(),
            edition: self.edition.unwrap_or(RunspaceEdition::Aep30AxNative),
            current_state: req.initial_state.clone(),
            projected_verbs: verbs,
        }
    }

    fn project(&self, session_id: &str) -> Result<ProjectCapabilitiesResponse, RunspaceSdkError> {
        let Some(sess) = self.sessions.get(session_id) else {
            return Err(RunspaceSdkError::SessionNotFound {
                session_id: session_id.into(),
            });
        };
        let descriptors = sess
            .projected_verbs
            .iter()
            .map(|v| ProjectedVerbDescriptor {
                verb_id: v.clone(),
                ucb_target: format!("ucb://{v}"),
                mutating: v == "kv_session_state",
                require_dry_run: v == "kv_session_state",
                rollback_verb: None,
            })
            .collect();
        Ok(ProjectCapabilitiesResponse {
            session_id: session_id.into(),
            current_state: sess.current_state.clone(),
            projected_verbs: descriptors,
        })
    }

    fn dry_run(
        &self,
        session_id: &str,
        req: &InvokeVerbRequest,
    ) -> Result<DryRunResponse, RunspaceSdkError> {
        let Some(sess) = self.sessions.get(session_id) else {
            return Err(RunspaceSdkError::SessionNotFound {
                session_id: session_id.into(),
            });
        };
        let allowed = sess.projected_verbs.iter().any(|v| v == &req.verb_id);
        Ok(DryRunResponse {
            session_id: session_id.into(),
            preview: DryRunPreview {
                verb_id: req.verb_id.clone(),
                allowed,
                estimated_cost_usd_cents: req.estimated_cost_usd_cents,
                summary: if allowed {
                    format!("dry_run ok for {}", req.verb_id)
                } else {
                    format!("verb {} not projected", req.verb_id)
                },
            },
        })
    }

    fn invoke(
        &mut self,
        session_id: &str,
        req: &InvokeVerbRequest,
    ) -> Result<InvokeVerbResponse, RunspaceSdkError> {
        let Some(sess) = self.sessions.get_mut(session_id) else {
            return Err(RunspaceSdkError::SessionNotFound {
                session_id: session_id.into(),
            });
        };
        if !sess.projected_verbs.iter().any(|v| v == &req.verb_id) {
            return Err(RunspaceSdkError::VerbNotProjected {
                session_id: session_id.into(),
                verb_id: req.verb_id.clone(),
            });
        }
        if let Some(next) = &req.next_state {
            sess.current_state = next.clone();
        }
        let step_seq = (sess.entries.len() as u64) + 1;
        let prev_leaf_id = sess
            .entries
            .last()
            .map(|e| e.leaf_id.clone())
            .unwrap_or_else(|| "genesis".into());
        let payload_str = serde_json::to_string(&req.args).unwrap_or_default();
        let payload_sha256 = hex::encode(Sha256::digest(payload_str.as_bytes()));
        let cost_micro_usd = req.estimated_cost_usd_cents.saturating_mul(10_000);
        sess.total_cost_micro_usd = sess.total_cost_micro_usd.saturating_add(cost_micro_usd);

        let mut entry = StepReceiptEntry {
            step_seq,
            leaf_id: String::new(),
            prev_leaf_id,
            actor_id: sess.actor_id.clone(),
            verb_id: req.verb_id.clone(),
            admitted: true,
            cost_micro_usd,
            payload_sha256,
        };
        let leaf_bytes = canonical_leaf_bytes(&entry);
        entry.leaf_id = hex::encode(hash_leaf(&leaf_bytes));
        sess.entries.push(entry.clone());
        sess.raw_leaves.push(leaf_bytes);
        let merkle_root = compute_merkle_root(&sess.raw_leaves);

        Ok(InvokeVerbResponse {
            session_id: session_id.into(),
            step_seq,
            verb_id: req.verb_id.clone(),
            admitted: true,
            idempotency_key: req.idempotency_key.clone(),
            output: json!({ "ok": true, "verb_id": req.verb_id, "step_seq": step_seq }),
            current_state: sess.current_state.clone(),
            projected_verbs: sess.projected_verbs.clone(),
            receipt: entry,
            merkle_root,
        })
    }

    fn teardown(&mut self, session_id: &str) -> Result<TeardownResponse, RunspaceSdkError> {
        let Some(sess) = self.sessions.remove(session_id) else {
            return Err(RunspaceSdkError::SessionNotFound {
                session_id: session_id.into(),
            });
        };
        let merkle_root = compute_merkle_root(&sess.raw_leaves);
        let total_steps = sess.entries.len();
        let admitted_steps = sess.entries.iter().filter(|e| e.admitted).count();
        let denied_steps = total_steps.saturating_sub(admitted_steps);
        Ok(TeardownResponse {
            session_id: session_id.into(),
            total_steps,
            admitted_steps,
            denied_steps,
            total_cost_micro_usd: sess.total_cost_micro_usd,
            receipts: MerkleReceiptBundle {
                session_id: session_id.into(),
                merkle_root,
                sealed: true,
                entries: sess.entries,
            },
        })
    }
}

/// Deterministic in-memory AX REST/HTTP + Streamable-HTTP MCP server for parity testing.
pub struct InMemoryAxServer {
    core: RefCell<ParityBackendCore>,
}

impl InMemoryAxServer {
    pub fn new() -> Self {
        Self {
            core: RefCell::new(ParityBackendCore::new(RunspaceEdition::Aep30AxNative)),
        }
    }
}

impl Default for InMemoryAxServer {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpRoundTripper for InMemoryAxServer {
    fn send(&self, _base_url: &str, req: HttpRequest) -> Result<HttpResponse, RunspaceSdkError> {
        let mut core = self.core.borrow_mut();
        if req.path == "/mcp" {
            let body = req.body.unwrap_or_else(|| json!({}));
            let method = body.get("method").and_then(Value::as_str).unwrap_or("");
            let params = body.get("params").cloned().unwrap_or_else(|| json!({}));
            let result = match method {
                "runspaces/open" => {
                    let parsed: OpenRunspaceRequest = serde_json::from_value(params)
                        .map_err(|e| RunspaceSdkError::InvalidRequest(e.to_string()))?;
                    serde_json::to_value(core.open(&parsed)).unwrap_or_default()
                }
                "tools/list" => {
                    let sid = params
                        .get("session_id")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    serde_json::to_value(core.project(sid)?).unwrap_or_default()
                }
                "tools/dry_run" => {
                    let sid = params
                        .get("session_id")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let r: InvokeVerbRequest =
                        serde_json::from_value(params.get("request").cloned().unwrap_or_default())
                            .map_err(|e| RunspaceSdkError::InvalidRequest(e.to_string()))?;
                    serde_json::to_value(core.dry_run(sid, &r)?).unwrap_or_default()
                }
                "tools/call" => {
                    let sid = params
                        .get("session_id")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let r: InvokeVerbRequest =
                        serde_json::from_value(params.get("request").cloned().unwrap_or_default())
                            .map_err(|e| RunspaceSdkError::InvalidRequest(e.to_string()))?;
                    serde_json::to_value(core.invoke(sid, &r)?).unwrap_or_default()
                }
                "runspaces/teardown" => {
                    let sid = params
                        .get("session_id")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    serde_json::to_value(core.teardown(sid)?).unwrap_or_default()
                }
                other => {
                    return Ok(HttpResponse {
                        status: 200,
                        body: json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "error": { "code": -32601, "message": format!("unknown method {other}") }
                        }),
                    });
                }
            };
            return Ok(HttpResponse {
                status: 200,
                body: json!({ "jsonrpc": "2.0", "id": 1, "result": result }),
            });
        }

        if req.path == "/v1/runspaces/open" {
            let parsed: OpenRunspaceRequest = serde_json::from_value(req.body.unwrap_or_default())
                .map_err(|e| RunspaceSdkError::InvalidRequest(e.to_string()))?;
            return Ok(HttpResponse {
                status: 200,
                body: serde_json::to_value(core.open(&parsed)).unwrap_or_default(),
            });
        }

        if let Some(rest) = req.path.strip_prefix("/v1/runspaces/") {
            if let Some(sid) = rest.strip_suffix("/project") {
                return Ok(HttpResponse {
                    status: 200,
                    body: serde_json::to_value(core.project(sid)?).unwrap_or_default(),
                });
            }
            if let Some(sid) = rest.strip_suffix("/dry_run") {
                let parsed: InvokeVerbRequest =
                    serde_json::from_value(req.body.unwrap_or_default())
                        .map_err(|e| RunspaceSdkError::InvalidRequest(e.to_string()))?;
                return Ok(HttpResponse {
                    status: 200,
                    body: serde_json::to_value(core.dry_run(sid, &parsed)?).unwrap_or_default(),
                });
            }
            if let Some(sid) = rest.strip_suffix("/execute") {
                let parsed: InvokeVerbRequest =
                    serde_json::from_value(req.body.unwrap_or_default())
                        .map_err(|e| RunspaceSdkError::InvalidRequest(e.to_string()))?;
                return Ok(HttpResponse {
                    status: 200,
                    body: serde_json::to_value(core.invoke(sid, &parsed)?).unwrap_or_default(),
                });
            }
            if let Some(sid) = rest.strip_suffix("/teardown") {
                return Ok(HttpResponse {
                    status: 200,
                    body: serde_json::to_value(core.teardown(sid)?).unwrap_or_default(),
                });
            }
        }

        Ok(HttpResponse {
            status: 404,
            body: json!({ "error": format!("unknown route {}", req.path) }),
        })
    }
}

/// Deterministic docked cartridge handler used in dual-backend parity tests.
pub struct SimulatedDockedCartridge {
    core: ParityBackendCore,
}

impl SimulatedDockedCartridge {
    pub fn new() -> Self {
        Self {
            core: ParityBackendCore::new(RunspaceEdition::Aep29DockedCartridge),
        }
    }
}

impl Default for SimulatedDockedCartridge {
    fn default() -> Self {
        Self::new()
    }
}

impl DockedCartridgeHandler for SimulatedDockedCartridge {
    fn open_runspace(
        &mut self,
        req: &OpenRunspaceRequest,
    ) -> Result<OpenRunspaceResponse, RunspaceSdkError> {
        Ok(self.core.open(req))
    }

    fn project_capabilities(
        &self,
        session_id: &str,
    ) -> Result<ProjectCapabilitiesResponse, RunspaceSdkError> {
        self.core.project(session_id)
    }

    fn dry_run(
        &self,
        session_id: &str,
        req: &InvokeVerbRequest,
    ) -> Result<DryRunResponse, RunspaceSdkError> {
        self.core.dry_run(session_id, req)
    }

    fn invoke_verb(
        &mut self,
        session_id: &str,
        req: &InvokeVerbRequest,
    ) -> Result<InvokeVerbResponse, RunspaceSdkError> {
        self.core.invoke(session_id, req)
    }

    fn teardown(&mut self, session_id: &str) -> Result<TeardownResponse, RunspaceSdkError> {
        self.core.teardown(session_id)
    }
}
