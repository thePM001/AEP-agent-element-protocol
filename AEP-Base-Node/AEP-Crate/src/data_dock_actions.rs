use super::*;

pub(super) fn parse_docking_port(raw: Option<&str>) -> Result<DockingPortWire, String> {
    match raw.unwrap_or("validation_engine") {
        "inference_engine" | "inference" => Ok(DockingPortWire::InferenceEngine),
        "validation_engine" | "validation" => Ok(DockingPortWire::ValidationEngine),
        "future_features" | "future" => Ok(DockingPortWire::FutureFeatures),
        "regulation_module" | "regulation" => Ok(DockingPortWire::RegulationModule),
        other => Err(format!("unknown docking_port: {other}")),
    }
}

pub(super) fn wire_to_port(wire: &DockingPortWire) -> DockingPort {
    match wire {
        DockingPortWire::InferenceEngine => DockingPort::InferenceEngine,
        DockingPortWire::ValidationEngine => DockingPort::ValidationEngine,
        DockingPortWire::FutureFeatures => DockingPort::FutureFeatures,
        DockingPortWire::RegulationModule => DockingPort::RegulationModule,
    }
}

pub(super) fn signer_public_hex(
    runtime: &DockingRuntime,
    agent_id: &str,
) -> Result<String, String> {
    let store = runtime
        .keys
        .agent_sign_keys
        .lock()
        .map_err(|_| String::from("agent_sign_keys lock poisoned"))?;
    let key = store.get(agent_id).map_err(|e| e.to_string())?;
    Ok(hex::encode(&key.public))
}

/// Runs the DockDefence limiters for the data-dock signer before any frame is
/// built. The check does not spend a slot, so the dock counts each action once.
/// Per-signer quota is checked before the fleet limiter so a bursting signer
/// gets its own refusal first.
pub(super) fn http_rate_gate(runtime: &DockingRuntime, signer_hex: &str) -> Result<(), String> {
    let signer = hex::decode(signer_hex).map_err(|e| e.to_string())?;
    let rate_key = signer_rate_key(&signer);
    let signer_ok = match runtime.defence.rate_limiter.lock() {
        Ok(g) => g.would_allow(&rate_key),
        Err(_) => false,
    };
    if !signer_ok {
        return Err(String::from("rate limited: data-dock signer limit reached"));
    }
    let global_ok = match runtime.defence.global_rate_limiter.lock() {
        Ok(g) => g.would_allow("global"),
        Err(_) => false,
    };
    if !global_ok {
        return Err(String::from("rate limited: fleet limit reached"));
    }
    Ok(())
}

pub(super) async fn submit_action(
    runtime: &Arc<DockingRuntime>,
    body: Value,
) -> Result<DataDockLedgerRow, (StatusCode, Value)> {
    if let Some(hit) = first_forbidden(&body) {
        return Err((
            StatusCode::BAD_REQUEST,
            json!({
                "ok": false,
                "error": format!("frontend wire refused field {hit}")
            }),
        ));
    }
    let action_path = body
        .get("action_path")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if action_path.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            json!({
                "ok": false,
                "error": "action_path is required"
            }),
        ));
    }
    let mut payload = body.get("payload").cloned().unwrap_or_else(|| json!({}));
    if !payload.is_object() {
        return Err((
            StatusCode::BAD_REQUEST,
            json!({
                "ok": false,
                "error": "payload must be an object"
            }),
        ));
    }
    if let Some(hit) = first_forbidden(&payload) {
        return Err((
            StatusCode::BAD_REQUEST,
            json!({
                "ok": false,
                "error": format!("frontend wire refused field {hit}")
            }),
        ));
    }
    if let Some(obj) = payload.as_object_mut() {
        obj.entry(String::from("action_path"))
            .or_insert_with(|| Value::String(action_path.clone()));
        if !obj.contains_key("target_id") {
            if let Some(target) = body.get("target_id").cloned() {
                obj.insert(String::from("target_id"), target);
            }
        }
    }
    let channel_id = body
        .get("channel_id")
        .and_then(Value::as_str)
        .unwrap_or(DATA_DOCK_CHANNEL)
        .to_string();
    let docking_port = match parse_docking_port(body.get("docking_port").and_then(Value::as_str)) {
        Ok(p) => p,
        Err(error) => {
            return Err((
                StatusCode::BAD_REQUEST,
                json!({ "ok": false, "error": error }),
            ));
        }
    };
    let input = DynAepEventInput {
        agent_id: String::from(DATA_DOCK_AGENT),
        channel_id,
        contract_id: String::from("dynaep-action-lattice"),
        event_type: body
            .get("event_type")
            .and_then(Value::as_str)
            .unwrap_or("STATE_DELTA")
            .to_string(),
        action_path,
        session_id: Some(String::from(DATA_DOCK_SESSION)),
        docking_port: docking_port.clone(),
        payload,
    };
    let rt_build = runtime.clone();
    let input_for_build = input.clone();
    let build_res = match tokio::task::spawn_blocking(
        move || -> Result<(String, aep_lattice_channel::LatticeChannelFrame), (StatusCode, Value)> {
            let signer = signer_public_hex(&rt_build, DATA_DOCK_AGENT).map_err(|error| {
                (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    json!({ "ok": false, "error": error }),
                )
            })?;
            if let Err(detail) = http_rate_gate(&rt_build, &signer) {
                dock_event!(
                    warn,
                    DockEvent::DataDockRateLimited,
                    "Data Dock action over the defence limit"
                );
                return Err((
                    StatusCode::TOO_MANY_REQUESTS,
                    json!({ "ok": false, "error": detail }),
                ));
            }
            let contract_active = {
                let contracts = rt_build.admit.contracts.lock().map_err(|_| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        json!({ "ok": false, "error": "contracts lock poisoned" }),
                    )
                })?;
                contracts.is_active(&input_for_build.contract_id)
            };
            if !contract_active {
                return Err((
                    StatusCode::UNPROCESSABLE_ENTITY,
                    json!({
                        "ok": false,
                        "error": format!("contract inactive: {}", input_for_build.contract_id)
                    }),
                ));
            }
            let sign = {
                let store = rt_build.keys.agent_sign_keys.lock().map_err(|_| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        json!({ "ok": false, "error": "agent_sign_keys lock poisoned" }),
                    )
                })?;
                store.get(&input_for_build.agent_id).map_err(|e| {
                    (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        json!({ "ok": false, "error": e.to_string() }),
                    )
                })?
            };
            // Contracts lock is released before ML-KEM/ML-DSA sealing; reuse in-memory keys.
            let frame = crate::lattice_log::build_transport_frame_with_keys(
                &input_for_build,
                &rt_build.keys.dock_kem.public,
                &sign,
            )
            .map_err(|e| {
                (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    json!({
                        "ok": false,
                        "error": e.to_string()
                    }),
                )
            })?;
            Ok((signer, frame))
        },
    )
    .await
    {
        Ok(res) => res,
        Err(e) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "ok": false, "error": format!("blocking pool error: {e}") }),
            ));
        }
    };
    let (signer, frame) = match build_res {
        Ok(pair) => pair,
        Err(err) => return Err(err),
    };
    let line = json!({
        "frame": frame,
        "signer_public_hex": signer
    })
    .to_string();
    let port = wire_to_port(&docking_port);
    // Admit and Apply run on the blocking pool, never on the worker that serves HTTP.
    let rt = runtime.clone();
    let first = on_blocking_pool(move || process_request(&rt, &port, &line)).await;
    let resp = wait_for_admit(runtime, first).await;
    if let Some(deny) = resp.deny {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({
                "ok": false,
                "error": resp.error.unwrap_or_else(|| String::from("Admit denied")),
                "deny": deny
            }),
        ));
    }
    if !resp.ok || resp.event_id.is_none() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({
                "ok": false,
                "error": resp.error.unwrap_or_else(|| String::from("dock did not admit"))
            }),
        ));
    }
    let digest = match resp.digest.clone() {
        Some(d) => d,
        None => {
            return Err((
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({
                    "ok": false,
                    "error": "admitted row missing digest"
                }),
            ));
        }
    };
    let rt_rows = runtime.clone();
    let digest_for_lookup = digest.clone();
    let row_res = match tokio::task::spawn_blocking(move || {
        read_public_row_by_digest(&rt_rows, &digest_for_lookup)
    })
    .await
    {
        Ok(res) => res,
        Err(e) => Err(format!("blocking pool error: {e}")),
    };
    let found = match row_res {
        Ok(r) => r,
        Err(error) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "ok": false, "error": error }),
            ));
        }
    };
    if let Some(row) = found {
        return Ok(row);
    }
    Ok(DataDockLedgerRow {
        id: resp.event_id.unwrap_or(0),
        event_type: input.event_type,
        frame_digest: digest,
        recorded_at_unix: crate::now_unix(),
        channel_id: input.channel_id,
        contract_id: input.contract_id,
        payload: strip_public_payload(&input.payload),
    })
}

pub(super) async fn wait_for_admit(
    runtime: &Arc<DockingRuntime>,
    first: DockFrameResponse,
) -> DockFrameResponse {
    if first.pending != Some(true) {
        return first;
    }
    let Some(digest) = first.digest.clone() else {
        return first;
    };
    let deadline = tokio::time::Instant::now() + Duration::from_millis((3 * PULSE_MS as u64) + 250);
    let mut settle_rx = runtime.record.settle_notify.subscribe();
    let mut stop_rx = runtime.io.stop.subscribe();
    loop {
        let now = tokio::time::Instant::now();
        if runtime.is_stopping() || now >= deadline {
            let rt = runtime.clone();
            let d = digest.clone();
            return on_blocking_pool(move || crate::docking::collect_applied(&rt, &d)).await;
        }
        let next_ms = crate::docking::pulse_next_wake_ms_async(runtime)
            .await
            .map(|ms| ms.clamp(10, PULSE_MS as u64))
            .unwrap_or(50);
        let wake_at = (now + Duration::from_millis(next_ms)).min(deadline);
        tokio::select! {
            biased;
            _ = async { let _ = stop_rx.wait_for(|v| *v).await; } => {
                let rt = runtime.clone();
                let d = digest.clone();
                return on_blocking_pool(move || crate::docking::collect_applied(&rt, &d)).await;
            }
            _ = settle_rx.changed() => {}
            _ = tokio::time::sleep_until(wake_at) => {}
        }
        // A collect beats first, so a capsule that became ready is applied by this call.
        let rt = runtime.clone();
        let d = digest.clone();
        let resp = on_blocking_pool(move || crate::docking::collect_applied(&rt, &d)).await;
        if resp.pending != Some(true) {
            return resp;
        }
    }
}

pub(super) async fn actions_handler(
    State(state): State<DataDockState>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    match submit_action(&state.runtime, body).await {
        Ok(row) => {
            dock_event!(info, DockEvent::DataDockActionAccept, digest = %row.frame_digest, "Data Dock action admitted");
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "row": row
                })),
            )
                .into_response()
        }
        Err((status, payload)) => {
            if status == StatusCode::UNPROCESSABLE_ENTITY {
                dock_event!(
                    info,
                    DockEvent::DataDockActionDeny,
                    status = status.as_u16(),
                    "Data Dock action denied"
                );
            }
            (status, Json(payload)).into_response()
        }
    }
}
