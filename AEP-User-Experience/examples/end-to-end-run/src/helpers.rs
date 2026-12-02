use super::*;

pub(super) fn build_kernel(ctx: &Ctx, ts_ms: i64) -> Result<Kernel, String> {
    let nodes = load_lattice_yaml(&lattice_yaml(&ctx.attach_action, &ctx.attach_agent))
        .map_err(|e| e.to_string())?;
    let mut satisfied = BTreeSet::new();
    satisfied.insert(String::from("root:ping"));
    let mut snap = snapshot_from_nodes(nodes, satisfied, ts_ms);
    snap.proven_scene_ids.insert(ctx.attach_scene.clone());
    snap.allowed_docks.insert(String::from("inference_engine"));
    snap.allowed_docks.insert(String::from("validation_engine"));

    let refuse_action = EnvelopeAction {
        action_path: ctx.attach_action.clone(),
        agent_id: ctx.refuse_agent.clone(),
        payload: serde_json::json!({"ok": false}),
        tool: String::new(),
        dest_dock: String::from("validation_engine"),
        scene_id: String::new(),
        agent_ts_ms: ts_ms + 500,
        sequence_number: 0,
        anomaly_score: 0.0,
    };
    let pass_action = EnvelopeAction {
        action_path: ctx.attach_action.clone(),
        agent_id: ctx.attach_agent.clone(),
        payload: serde_json::json!({"ok": true}),
        tool: String::new(),
        dest_dock: String::from("inference_engine"),
        scene_id: ctx.attach_scene.clone(),
        agent_ts_ms: ts_ms,
        sequence_number: 1,
        anomaly_score: 0.0,
    };
    let refuse_admit = admit(&refuse_action, &snap);
    let pass_admit = admit(&pass_action, &snap);
    let pass_plan = plan_apply(&pass_admit, &snap);
    apply(&mut snap, &pass_plan);
    let applied_rate = snap.event_rate;
    Ok(Kernel {
        snap,
        refuse_admit,
        pass_admit,
        pass_plan,
        applied_rate,
    })
}

pub(super) fn ledger_count(ctx: &Ctx) -> Result<u64, String> {
    let config = ctx.base_node_config.to_string_lossy().to_string();
    let (code, out, err) = run(&ctx.lattice_log_bin, &["--config", &config, "count"], &[]);
    if code != 0 {
        return Err(format!(
            "count refused with exit {code}: {}",
            first_line(&err)
        ));
    }
    let value: serde_json::Value =
        serde_json::from_str(&out).map_err(|e| format!("count is not JSON: {e}"))?;
    value
        .get("count")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| String::from("count field missing"))
}

pub(super) fn ledger_tail(ctx: &Ctx) -> Result<Vec<serde_json::Value>, String> {
    let config = ctx.base_node_config.to_string_lossy().to_string();
    let (code, out, err) = run(
        &ctx.lattice_log_bin,
        &["--config", &config, "export", "--limit", "1"],
        &[],
    );
    if code != 0 {
        return Err(format!(
            "export refused with exit {code}: {}",
            first_line(&err)
        ));
    }
    serde_json::from_str(&out).map_err(|e| format!("export is not JSON: {e}"))
}

pub(super) fn ucb_ingest(
    ctx: &Ctx,
    name: &str,
    body: &serde_json::Value,
) -> Result<(String, serde_json::Value), String> {
    let body_path = ctx.run_dir.join(format!("ucb-{name}-body.json"));
    fs::write(&body_path, body.to_string()).map_err(|e| e.to_string())?;
    let out_path = ctx.run_dir.join(format!("ucb-{name}-reply.json"));
    let url = format!("{}/ucb/v1/ingest", ctx.ucb_url);
    let auth = format!("Authorization: Bearer {}", ctx.ucb_key);
    let data = format!("@{}", body_path.to_string_lossy());
    let (code, http_code, err) = run(
        "curl",
        &[
            "-sS",
            "--max-time",
            "20",
            "-o",
            &out_path.to_string_lossy(),
            "-w",
            "%{http_code}",
            "-H",
            &auth,
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            &data,
            &url,
        ],
        &[],
    );
    if code != 0 {
        return Err(format!(
            "curl refused with exit {code}: {}",
            first_line(&err)
        ));
    }
    let raw = fs::read_to_string(&out_path).map_err(|e| e.to_string())?;
    let value: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("ingest reply is not JSON: {e}"))?;
    Ok((first_line(&http_code), value))
}

/// The task manifest of the attach agent, signed with its registered key. The gateway
/// compiles the provided manifest and checks an ML-DSA-65 signature over the digest of
/// the compiled form, so the run signs that same form.
pub(super) fn manifest_body(ctx: &Ctx) -> Result<serde_json::Value, String> {
    let mut raw = serde_json::json!({
        "manifest_version": "1",
        "id": "tm-e2e-dock-attach",
        "agent_id": ctx.attach_agent,
        "session_id": SESSION_PASS,
        "intent": {
            "summary": "E2E dock attach",
            "allowed_operations": [ctx.attach_action]
        },
        "provisional": false,
        "synthesized_by": "provided",
        "signature": "00",
        "created_at_unix": 0
    });
    let compiled = aep_ucb::gap_manifest::compile_provided_json(raw.clone())
        .map_err(|e| format!("the task manifest does not compile: {}", e.error))?;
    let digest = aep_ucb::manifest::compute_manifest_digest(&compiled);
    let message = aep_ucb_perimeter_v1::manifest_signing_message(&digest);
    let signature = aep_lattice_crypto::mldsa65_sign_detached(&message, &ctx.manifest_signer)
        .map_err(|e| format!("the task manifest cannot be signed: {e}"))?;
    raw["signature"] = serde_json::Value::String(hex::encode(signature));
    Ok(raw)
}

/// Ingest body for one attach. The provenance digest binds the provenance
/// triple, because the perimeter refuses an unbound provenance. The action
/// path and the scene are named, because the dock Admit reads both from the
/// sealed event.
pub(super) fn ingest_body(
    ctx: &Ctx,
    agent_id: &str,
    session_id: &str,
    provenance_digest: &str,
    with_manifest: bool,
) -> Result<serde_json::Value, String> {
    let payload = serde_json::json!({
        "subject": "E2E",
        "predicate": "attaches",
        "object": "UCB"
    });
    let mut provenance = serde_json::json!({
        "source": PROVENANCE_SOURCE,
        "protocol": PROVENANCE_PROTOCOL,
        "session_id": session_id,
        "digest": provenance_digest
    });
    if with_manifest {
        let ts_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let nonce = format!("e2e-{session_id}-{ts_ms}");
        let msg = aep_ucb_perimeter_v1::provenance_signing_message(
            PROVENANCE_SOURCE,
            PROVENANCE_PROTOCOL,
            session_id,
            &payload,
            ts_ms,
            &nonce,
        );
        let sig = aep_lattice_crypto::mldsa65_sign_detached(&msg, &ctx.manifest_signer)
            .map_err(|e| format!("provenance cannot be signed: {e}"))?;
        provenance["timestamp_ms"] = serde_json::Value::from(ts_ms);
        provenance["nonce"] = serde_json::Value::String(nonce);
        provenance["signature"] = serde_json::Value::String(hex::encode(sig));
    }
    let mut body = serde_json::json!({
        "protocol": "mcp",
        "session_id": session_id,
        "agent_id": agent_id,
        "action_path": ctx.attach_action,
        "target_id": ctx.attach_scene,
        "provenance": provenance,
        "payload": payload
    });
    if with_manifest {
        body["task_manifest"] = manifest_body(ctx)?;
    }
    Ok(body)
}

pub(super) fn caw_layers(caw: &Caw) -> Result<(Vec<Step>, Vec<Step>, bool), String> {
    const SESSION: &str = "7 CAW session";
    const COMMAND: &str = "8 CAW command";
    let data = caw.data.to_string_lossy().into_owned();
    let workspace = caw.workspace.to_string_lossy().into_owned();
    let home = format!("HOME={}", caw.home);
    let mut refuse = Vec::new();
    let mut pass = Vec::new();
    let mut ok = true;

    let (code, out, err) = run(
        &caw.bin,
        &[
            "session",
            "create",
            "--data",
            &data,
            "--profile",
            "e2e-absent",
            "--workspace",
            &workspace,
        ],
        &[],
    );
    if code != 0 && out.trim().is_empty() && err.contains("not in the allowed list") {
        refuse.push(Step::refuse(
            SESSION,
            format!("the profile e2e-absent is not in the allowed list of caw.toml and no session opens (exit {code})"),
        ));
    } else {
        ok = false;
        refuse.push(Step::fail(
            SESSION,
            format!(
                "a profile outside the allowed list did not refuse as expected (exit {code}): {}",
                first_line(&err)
            ),
        ));
    }

    let (code, out, err) = run(
        &caw.bin,
        &[
            "session",
            "create",
            "--data",
            &data,
            "--profile",
            &caw.profile,
            "--workspace",
            &workspace,
            "--var",
            &home,
        ],
        &[],
    );
    let session = out.trim().to_string();
    if code != 0 || session.len() != 32 || !session.bytes().all(|b| b.is_ascii_hexdigit()) {
        let line = format!(
            "the session did not open (exit {code}): {}",
            first_line(&err)
        );
        pass.push(Step::fail(SESSION, line));
        refuse.push(Step::fail(
            COMMAND,
            String::from("no session, so no command ran"),
        ));
        pass.push(Step::fail(
            COMMAND,
            String::from("no session, so no command ran"),
        ));
        return Ok((refuse, pass, false));
    }
    pass.push(Step::pass(
        SESSION,
        format!(
            "the session opens on the workspace under the profile {} and its plan holds {}",
            caw.profile,
            // The digest of the plan names the random run folder, so the line leaves it out.
            first_line(&err)
                .split_once(" with ")
                .map_or("", |(_, rest)| rest)
        ),
    ));

    let outside = caw.outside.to_string_lossy().into_owned();
    let script = format!("(exec < {outside}) 2> /dev/null; exit 7");
    let (code, _, err) = run(
        &caw.bin,
        &[
            "exec",
            "--data",
            &data,
            "--session",
            &session,
            "--run",
            "sh",
            "-c",
            &script,
        ],
        &[],
    );
    let (_, events) = caw.audit(&session)?;
    let denies = deny_events(&events);
    let denied_here = denies.len() == 1 && denies[0]["target"] == outside.as_str();
    if code == 7 && denied_here {
        refuse.push(Step::refuse(
            COMMAND,
            format!(
                "the read of a host file outside the workspace fails inside the sandbox and the audit log holds one deny event {} on {outside}",
                denies[0]["deny"].as_str().unwrap_or("")
            ),
        ));
    } else {
        ok = false;
        refuse.push(Step::fail(
            COMMAND,
            format!(
                "the denied read left {} deny events (exit {code}): {}",
                denies.len(),
                first_line(&err)
            ),
        ));
    }

    let target = caw.workspace.join("e2e-command.txt");
    let script = format!("echo e2e-command-ran > {0} && cat {0}", target.display());
    let (code, out, err) = run(
        &caw.bin,
        &[
            "exec",
            "--data",
            &data,
            "--session",
            &session,
            "--run",
            "sh",
            "-c",
            &script,
        ],
        &[],
    );
    let (lines, after) = caw.audit(&session)?;
    let new_denies = deny_events(&after).len().saturating_sub(denies.len());
    let on_host = fs::read_to_string(&target)
        .map(|text| text.trim() == "e2e-command-ran")
        .unwrap_or(false);
    if code == 0 && out.contains("e2e-command-ran") && on_host && new_denies == 0 {
        pass.push(Step::pass(
            COMMAND,
            format!("the command returns exit 0 and prints e2e-command-ran, its write reaches the workspace on the host and the audit chain of {lines} lines holds with no new deny event"),
        ));
    } else {
        ok = false;
        pass.push(Step::fail(
            COMMAND,
            format!(
                "the allowed command did not pass (exit {code}, written {on_host}, new deny events {new_denies}): {}",
                first_line(&err)
            ),
        ));
    }
    Ok((refuse, pass, ok))
}
