use super::*;

#[derive(Debug, Deserialize)]
pub(super) struct EgressBody {
    agent_id: String,
    method: String,
    path: String,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    body: Option<String>,
}

pub(super) fn egress_body_sha256(body: Option<&str>) -> String {
    let mut h = Sha256::new();
    h.update(body.unwrap_or("").as_bytes());
    hex::encode(h.finalize())
}

pub(super) fn egress_deny_response(
    status: StatusCode,
    report: DenyReport,
) -> axum::response::Response {
    (status, Json(deny_to_value(report))).into_response()
}

/// Run a confined collect-all perimeter content scan over text crossing the egress airlock.
pub async fn scan_egress_text(
    rt: &UcbRuntime,
    wall_prefix: &str,
    label: &str,
    text: &str,
) -> Result<(), DenyReport> {
    if text.is_empty() {
        return Ok(());
    }
    let scanned = rt
        .validator
        .scan_text(
            &rt.validate_slots,
            rt.config.wire_limits.validate_timeout_ms,
            text,
        )
        .await;
    match scanned {
        Ok(res) if res.ok => Ok(()),
        Ok(res) => Err(scan_findings_to_deny(wall_prefix, label, &res.findings)),
        Err(ValidateWaitError::Busy) => Err(DenyReport::from_error_and_closed(
            "validate busy",
            &[ClosedWall::with_class(
                wall_prefix,
                "validate busy",
                CLASS_SECURITY,
            )],
        )),
        Err(ValidateWaitError::Timeout) => Err(DenyReport::from_error_and_closed(
            "validate timeout",
            &[ClosedWall::with_class(
                wall_prefix,
                "validate timeout",
                CLASS_SECURITY,
            )],
        )),
        Err(ValidateWaitError::Join) => Err(DenyReport::from_error_and_closed(
            "validate join refused",
            &[ClosedWall::with_class(
                wall_prefix,
                "validate join refused",
                CLASS_SECURITY,
            )],
        )),
    }
}

/// Scan an inbound upstream egress response body inside the confined validator process
/// before releasing it to the caller.
pub async fn scan_egress_response(rt: &UcbRuntime, body: &[u8]) -> Result<(), DenyReport> {
    if body.is_empty() {
        return Ok(());
    }
    let text = String::from_utf8_lossy(body);
    scan_egress_text(rt, "ucb.egress.inbound_scan", "egress response", &text).await
}

pub(super) async fn egress_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer_cert: Option<Extension<crate::tls::PeerCertFingerprint>>,
    Json(body): Json<EgressBody>,
) -> impl IntoResponse {
    let identity = match require_auth(&state, &headers, Scope::Egress).await {
        Ok(i) => i,
        Err(resp) => return *resp,
    };
    if let Err(resp) = enforce_rate_limit(&state, &identity) {
        return *resp;
    }
    if let Err(resp) = bound_agent(&identity, Some(&body.agent_id)) {
        return *resp;
    }
    if let Err(resp) = enforce_identity_did(
        &state,
        Some(&body.agent_id),
        peer_cert.as_ref().map(|e| &e.0),
    )
    .await
    {
        return *resp;
    }
    let isolated = strip_caller_headers(&headers);
    let body_bytes = body.body.as_ref().map(String::len).unwrap_or(0);
    let egress_cap = state.runtime.config.wire_limits.egress_default_bytes;
    if body_bytes > egress_cap {
        return egress_deny_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            DenyReport::from_error_and_closed(
                &format!("egress request body over cap: {body_bytes} > {egress_cap}"),
                &[ClosedWall::with_class(
                    "ucb.egress.body_cap",
                    "egress request body exceeds configured byte cap",
                    CLASS_STRUCTURAL,
                )],
            ),
        );
    }
    let Some(manifest) = state.runtime.manifests.load(&body.agent_id) else {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(obj(vec![
                ("ok", Value::Bool(false)),
                (
                    "error",
                    Value::String(String::from("task manifest missing")),
                ),
            ])),
        )
            .into_response();
    };
    // The manifest must be stored under the agent it names, its digest must match the
    // one serialization that is digested and signed, and its signature must verify
    // against the signer key registered for that agent.
    if manifest.agent_id != body.agent_id {
        return egress_deny_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            crate::manifest::agent_id_mismatch(),
        );
    }
    let signed = signed_from_task(&manifest);
    if let Err(e) = egress_power_allowed(
        &signed,
        StrictMode::On,
        state.runtime.signers.get(&body.agent_id),
    ) {
        return egress_deny_response(StatusCode::UNPROCESSABLE_ENTITY, manifest_error_report(&e));
    }
    let session_id = match body
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(req_session) => {
            if let Err(report) = bind_session(&manifest, req_session) {
                return egress_deny_response(StatusCode::UNPROCESSABLE_ENTITY, report);
            }
            req_session.to_string()
        }
        None => manifest
            .session_id
            .clone()
            .unwrap_or_else(|| String::from("ucb-egress")),
    };
    let cfg = manifest
        .egress
        .as_ref()
        .map(|v| EgressConfig::from_manifest_egress(v, state.runtime.config.strict_egress))
        .unwrap_or_default();
    let Some(route) = match_route(&cfg, &body.path) else {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(obj(vec![
                ("ok", Value::Bool(false)),
                ("error", Value::String(String::from("no egress route"))),
            ])),
        )
            .into_response();
    };
    // Enforce AccessRule locally before spending a Base Node Admit pulse.
    if !evaluate_access(&route.access_rules, &body.method, &body.path) {
        return egress_deny_response(
            StatusCode::FORBIDDEN,
            DenyReport::from_error_and_closed(
                "egress access denied by manifest rule",
                &[ClosedWall::with_class(
                    "ucb.egress.access_rule",
                    "method and path not allowed by manifest egress access_rules",
                    CLASS_CAPABILITY,
                )],
            ),
        );
    }
    // egress_power_allowed has verified the signature and refused a provisional manifest.
    let inject = credential_inject_allowed(true, signed.provisional);
    if auth_token_env_denied(inject, route.auth_token_env.as_deref()) {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(obj(vec![
                ("ok", Value::Bool(false)),
                (
                    "error",
                    Value::String(String::from(
                        "auth_token_env denied unless signed and non-provisional",
                    )),
                ),
            ])),
        )
            .into_response();
    }
    if let Some(env_key) = route.auth_token_env.as_deref() {
        if !auth_token_env_allowed(env_key) {
            return egress_deny_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                DenyReport::from_error_and_closed(
                    &format!("auth_token_env not allowlisted: {env_key}"),
                    &[ClosedWall::with_class(
                        "ucb.egress.secret_env",
                        "auth_token_env is outside allowlisted secret prefixes",
                        CLASS_SECURITY,
                    )],
                ),
            );
        }
    }
    if let Err(e) = check_upstream_url(&route.upstream).and_then(|_| {
        build_upstream_url(
            &route.upstream,
            route.strip_prefix.as_deref(),
            &route.path_prefix,
            &body.path,
        )
    }) {
        return egress_deny_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            DenyReport::from_error_and_closed(
                &e,
                &[ClosedWall::with_class(
                    "ucb.egress.upstream_url",
                    "upstream URL refused by egress SSRF gate",
                    CLASS_SECURITY,
                )],
            ),
        );
    }
    // Confined outbound body scan before Base Node Admit or any external connect.
    if let Some(ref text) = body.body {
        if let Err(report) = scan_egress_text(
            &state.runtime,
            "ucb.egress.outbound_scan",
            "egress request body",
            text,
        )
        .await
        {
            return egress_deny_response(StatusCode::UNPROCESSABLE_ENTITY, report);
        }
    }
    // DENY on miss before any external side-effect if the audit journal chain is corrupt.
    // Verified on startup and re-checked via cached metadata stamps off the async worker.
    let journal_check = {
        let _guard = state.runtime.journal.lock_guard().await;
        let j = state.runtime.journal.clone();
        tokio::task::spawn_blocking(move || j.verify_chain_cached())
            .await
            .map_err(|e| format!("journal verify task join failed: {e}"))
            .and_then(|r| r)
    };
    if let Err(e) = journal_check {
        return egress_deny_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            DenyReport::from_error_and_closed(
                &format!("egress audit journal unavailable: {e}"),
                &[ClosedWall::with_class(
                    "ucb.egress.journal",
                    "audit journal failed integrity check before egress",
                    CLASS_SECURITY,
                )],
            ),
        );
    }
    let body_sha256 = egress_body_sha256(body.body.as_deref());
    let egress_event = crate::translator::LatticeEvent {
        agent_id: body.agent_id.clone(),
        channel_id: String::from("ch-ucb-egress"),
        contract_id: String::from("lattice-channel-default"),
        event_type: String::from("UCB_EGRESS"),
        session_id: session_id.clone(),
        docking_port: String::from("validation_engine"),
        action_path: String::from(crate::lattice::ACTION_EGRESS),
        payload: obj(vec![
            ("route", Value::String(route.path_prefix.clone())),
            ("method", Value::String(body.method.clone())),
            ("path", Value::String(body.path.clone())),
            ("host", Value::String(audit_host(&route.upstream))),
            ("manifest_digest", Value::String(signed.digest.clone())),
            ("session_id", Value::String(session_id)),
            ("body_bytes", Value::from(body_bytes)),
            ("body_sha256", Value::String(body_sha256)),
        ]),
    };
    let egress_socket = match state.runtime.lattice.dock_path("validation_engine") {
        Ok(p) => p,
        Err(e) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(obj(vec![
                    ("ok", Value::Bool(false)),
                    ("error", Value::String(e)),
                ])),
            )
                .into_response();
        }
    };
    let built = match state.runtime.lattice.build_frame(&egress_event).await {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(obj(vec![
                    ("ok", Value::Bool(false)),
                    (
                        "error",
                        Value::String(format!("egress admit frame build failed: {e}")),
                    ),
                ])),
            )
                .into_response();
        }
    };
    if let Err(deny) = state
        .runtime
        .lattice
        .send_frame(
            &egress_socket,
            built.frame,
            built.signer_public_hex.as_deref(),
        )
        .await
    {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(obj(vec![
                ("ok", Value::Bool(false)),
                (
                    "error",
                    Value::String(format!("egress denied by Base Node Admit: {}", deny.error)),
                ),
            ])),
        )
            .into_response();
    }
    let bytes = body.body.as_ref().map(|s| s.as_bytes().to_vec());
    let result = proxy_request_isolated(
        route,
        &body.method,
        &body.path,
        bytes,
        inject,
        Some(&isolated),
    )
    .await;
    match result {
        Ok(resp) => {
            let audit = EgressAudit {
                agent_id: body.agent_id.clone(),
                route: route.path_prefix.clone(),
                method: body.method.clone(),
                host: audit_host(&route.upstream),
                bytes: resp.body.len(),
                status: resp.status,
                manifest_digest: signed.digest.clone(),
            };
            // Confined inbound response scan before releasing upstream data to caller.
            if let Err(report) = scan_egress_response(&state.runtime, &resp.body).await {
                let mut rec = serde_json::Map::new();
                rec.insert(
                    String::from("operation"),
                    Value::String(String::from("egress_inbound_blocked")),
                );
                rec.insert(
                    String::from("snapshot"),
                    serde_json::to_value(&audit).unwrap_or(Value::Null),
                );
                let append_res = {
                    let _guard = state.runtime.journal.lock_guard().await;
                    let j = state.runtime.journal.clone();
                    tokio::task::spawn_blocking(move || j.append(Value::Object(rec)))
                        .await
                        .map_err(std::io::Error::other)
                        .and_then(|r| r)
                };
                if let Err(e) = append_res {
                    return egress_deny_response(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        DenyReport::from_error_and_closed(
                            &format!("egress audit journal failed after inbound block: {e}"),
                            &[ClosedWall::with_class(
                                "ucb.egress.journal",
                                "audit journal append failed",
                                CLASS_SECURITY,
                            )],
                        ),
                    );
                }
                return egress_deny_response(StatusCode::UNPROCESSABLE_ENTITY, report);
            }
            let mut rec = serde_json::Map::new();
            rec.insert(
                String::from("operation"),
                Value::String(String::from("egress_audit")),
            );
            rec.insert(
                String::from("snapshot"),
                serde_json::to_value(&audit).unwrap_or(Value::Null),
            );
            let append_res = {
                let _guard = state.runtime.journal.lock_guard().await;
                let j = state.runtime.journal.clone();
                tokio::task::spawn_blocking(move || j.append(Value::Object(rec)))
                    .await
                    .map_err(std::io::Error::other)
                    .and_then(|r| r)
            };
            if let Err(e) = append_res {
                return egress_deny_response(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    DenyReport::from_error_and_closed(
                        &format!("egress audit journal failed: {e}"),
                        &[ClosedWall::with_class(
                            "ucb.egress.journal",
                            "audit journal append failed",
                            CLASS_SECURITY,
                        )],
                    ),
                );
            }
            (
                StatusCode::from_u16(resp.status).unwrap_or(StatusCode::OK),
                Json(obj(vec![
                    ("ok", Value::Bool(resp.status < 400)),
                    ("status", Value::from(resp.status)),
                    ("audit", serde_json::to_value(&audit).unwrap_or(Value::Null)),
                    (
                        "content_type",
                        resp.content_type.map(Value::String).unwrap_or(Value::Null),
                    ),
                    ("body_b64", Value::String(encode_base64(&resp.body))),
                ])),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(obj(vec![
                ("ok", Value::Bool(false)),
                ("error", Value::String(e)),
            ])),
        )
            .into_response(),
    }
}
