use super::*;

/// A refusal reply is either an ok false body or a DenyReport body, which
/// carries an error line and a closed set and no ok field.
pub(super) fn refusal_shaped(value: &serde_json::Value) -> bool {
    if value.get("ok").and_then(|v| v.as_bool()) == Some(false) {
        return true;
    }
    value
        .get("error")
        .and_then(|v| v.as_str())
        .map(|e| !e.trim().is_empty())
        .unwrap_or(false)
}

pub(super) fn refusal_line(value: &serde_json::Value) -> String {
    let error = value
        .get("error")
        .and_then(|v| v.as_str())
        .unwrap_or("no error line");
    let closed: Vec<String> = value
        .get("closed")
        .and_then(|v| v.as_array())
        .map(|rows| {
            rows.iter()
                .map(|row| {
                    let id = row.get("id").and_then(|v| v.as_str()).unwrap_or("unknown");
                    let class = row
                        .get("class")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown");
                    format!("{id}={class}")
                })
                .collect()
        })
        .unwrap_or_default();
    if closed.is_empty() {
        return format!("the DenyReport error is {error}");
    }
    format!(
        "the DenyReport error is {error} and the closed walls are {}",
        closed.join(" ")
    )
}

pub(super) fn admit_row(body: &serde_json::Value) -> String {
    let row = body
        .get("admit")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let event_id = row
        .get("event_id")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let allow = row.get("allow").cloned().unwrap_or(serde_json::Value::Null);
    let digest = row
        .get("digest")
        .and_then(|v| v.as_str())
        .map(short_digest)
        .unwrap_or_else(|| String::from("none"));
    format!("event_id {event_id} allow {allow} digest {digest}")
}

pub(super) fn row_line(rows: &[serde_json::Value]) -> String {
    match rows.first() {
        Some(row) => {
            let id = row.get("id").cloned().unwrap_or(serde_json::Value::Null);
            let agent = row.get("agent_id").and_then(|v| v.as_str()).unwrap_or("");
            let event_type = row.get("event_type").and_then(|v| v.as_str()).unwrap_or("");
            let digest = row
                .get("frame_digest")
                .and_then(|v| v.as_str())
                .map(short_digest)
                .unwrap_or_else(|| String::from("none"));
            format!("id {id} agent {agent} event_type {event_type} frame_digest {digest}")
        }
        None => String::from("none"),
    }
}

pub(super) fn short_digest(digest: &str) -> String {
    let head: String = digest.chars().take(12).collect();
    format!("{head}...")
}

pub(super) struct EnvelopeGraphAdmit<'a> {
    snap: &'a Snapshot,
    action_path: &'a str,
    scene_id: &'a str,
    ts_ms: i64,
    sequence_number: i64,
}

impl<'a> AdmitGate for EnvelopeGraphAdmit<'a> {
    fn admit(&self, node: &GraphNode, ctx: &GraphExecutionContext) -> Result<bool, String> {
        let action = EnvelopeAction {
            action_path: self.action_path.to_string(),
            agent_id: ctx.agent_id.clone(),
            payload: serde_json::json!({ "node_id": node.id }),
            tool: String::new(),
            dest_dock: String::from("inference_engine"),
            scene_id: self.scene_id.to_string(),
            agent_ts_ms: self.ts_ms,
            sequence_number: self.sequence_number,
            anomaly_score: 0.0,
        };
        Ok(admit(&action, self.snap).allow)
    }
}

pub(super) struct E2eGraphExecutor;
impl NodeExecutor for E2eGraphExecutor {
    fn execute(
        &self,
        node: &GraphNode,
        _ctx: &GraphExecutionContext,
    ) -> Result<BTreeMap<String, serde_json::Value>, String> {
        let mut out = BTreeMap::new();
        out.insert(format!("branch_{}", node.id), serde_json::json!(true));
        Ok(out)
    }
}

pub(super) struct E2ePauseWaitGate;
impl WaitGate for E2ePauseWaitGate {
    fn check(
        &self,
        _node: &GraphNode,
        _ctx: &GraphExecutionContext,
    ) -> Result<WaitVerdict, String> {
        Ok(WaitVerdict::Waiting)
    }
}

pub(super) fn e2e_parallel_graph_spec() -> GraphSpec {
    let mut join = GraphNode::simple("join", NodeKind::Join, vec![String::from("finish")]);
    join.join_mode = Some(JoinMode::All);
    GraphSpec {
        entry_node_id: Some(String::from("fan")),
        nodes: vec![
            GraphNode::simple(
                "fan",
                NodeKind::Parallel,
                vec![String::from("branch_a"), String::from("branch_b")],
            ),
            GraphNode::simple(
                "branch_a",
                NodeKind::Action,
                vec![String::from("gate_wait")],
            ),
            GraphNode::simple("gate_wait", NodeKind::Wait, vec![String::from("join")]),
            GraphNode::simple("branch_b", NodeKind::Action, vec![String::from("join")]),
            join,
            GraphNode::simple("finish", NodeKind::Action, vec![]),
        ],
    }
}

/// Layer 9: Graph Engine refuse-then-pass multi-branch and checkpoint-resume verification
/// backed by `aep-envelope::admit` and `aep-lattice-memory` domain `graph`.
pub(super) fn graph_engine_stage(
    ctx: &Ctx,
    kernel: &Kernel,
    ts_ms: i64,
) -> Result<(Step, Step, bool), String> {
    const LABEL: &str = "9 graph engine";
    let spec = e2e_parallel_graph_spec();
    let mut ok = true;

    let refuse_store =
        LatticeMemoryCheckpointStore::in_memory().map_err(|e| format!("graph store: {e}"))?;
    let refuse_gate = EnvelopeGraphAdmit {
        snap: &kernel.snap,
        action_path: &ctx.attach_action,
        scene_id: "",
        ts_ms: ts_ms + 500,
        sequence_number: 0,
    };
    let mut refuse_engine = GraphEngine::with_components(spec.clone(), refuse_gate, refuse_store);
    let mut refuse_opts = RunOptions::new("e2e-graph-refuse");
    refuse_opts.now_ms = Some(ts_ms);
    refuse_opts.executor = Some(&E2eGraphExecutor);
    refuse_opts.wait_gate = Some(&E2ePauseWaitGate);
    let refuse_res = refuse_engine
        .execute(
            GraphExecutionContext {
                agent_id: ctx.refuse_agent.clone(),
                session_id: String::from(SESSION_REFUSE),
                variables: BTreeMap::new(),
                trace_id: None,
            },
            refuse_opts,
        )
        .map_err(|e| format!("graph refuse execute: {e}"))?;
    let refuse_saved = refuse_engine
        .checkpoint_store()
        .list("e2e-graph-refuse")
        .map_err(|e| format!("graph refuse list: {e}"))?;
    let refuse_step = if refuse_res.status == RunStatus::Failed
        && refuse_res.vector_clock.is_empty()
        && refuse_saved.is_empty()
    {
        Step::refuse(
            LABEL,
            String::from(
                "unlisted agent is denied before the entry node executes, vector clock remains empty and zero checkpoints are written to Lattice Memory",
            ),
        )
    } else {
        ok = false;
        Step::fail(
            LABEL,
            format!(
                "refuse graph run returned {:?} with {} checkpoints",
                refuse_res.status,
                refuse_saved.len()
            ),
        )
    };

    let pass_store =
        LatticeMemoryCheckpointStore::in_memory().map_err(|e| format!("graph store: {e}"))?;
    let pass_gate = EnvelopeGraphAdmit {
        snap: &kernel.snap,
        action_path: &ctx.attach_action,
        scene_id: &ctx.attach_scene,
        ts_ms,
        sequence_number: 2,
    };
    let mut pass_engine = GraphEngine::with_components(spec, pass_gate, pass_store);
    let mut pass_opts = RunOptions::new("e2e-graph-pass");
    pass_opts.now_ms = Some(ts_ms);
    pass_opts.executor = Some(&E2eGraphExecutor);
    pass_opts.wait_gate = Some(&E2ePauseWaitGate);
    let paused = pass_engine
        .execute(
            GraphExecutionContext {
                agent_id: ctx.attach_agent.clone(),
                session_id: String::from(SESSION_PASS),
                variables: BTreeMap::new(),
                trace_id: None,
            },
            pass_opts,
        )
        .map_err(|e| format!("graph pass execute: {e}"))?;

    let mut approved = BTreeSet::new();
    approved.insert(String::from("gate_wait"));
    let mut resume_opts = RunOptions::new("e2e-graph-pass");
    resume_opts.now_ms = Some(ts_ms + 100);
    resume_opts.executor = Some(&E2eGraphExecutor);
    resume_opts.wait_gate = Some(&E2ePauseWaitGate);
    let resumed = pass_engine
        .resume(resume_opts, &approved)
        .map_err(|e| format!("graph pass resume: {e}"))?;

    let chain_ok = verify_checkpoint_chain(&resumed.checkpoints, &resumed.graph_digest)
        == ChainVerification::Valid;
    let mem_verify = pass_engine
        .checkpoint_store()
        .backend()
        .verify()
        .map_err(|e| format!("lattice memory verify: {e}"))?;

    let pass_step = if paused.status == RunStatus::Waiting
        && resumed.status == RunStatus::Completed
        && resumed.completed_nodes.contains(&String::from("join"))
        && resumed.completed_nodes.contains(&String::from("finish"))
        && chain_ok
        && mem_verify.records as usize == resumed.checkpoints.len()
    {
        Step::pass(
            LABEL,
            format!(
                "parallel fan-out paused at gate_wait, resumed from Lattice Memory domain graph, completed join and finish and verified {} hash-chained checkpoints",
                resumed.checkpoints.len()
            ),
        )
    } else {
        ok = false;
        Step::fail(
            LABEL,
            format!(
                "pass graph run paused={:?} resumed={:?} chain_ok={chain_ok} mem_records={}",
                paused.status, resumed.status, mem_verify.records
            ),
        )
    };

    Ok((refuse_step, pass_step, ok))
}

/// Live Layer 10 Model Gateway verification stage:
/// - Refuse path: denies an unallowlisted model plus obfuscated forbidden input and aborts a
///   split-chunk secret stream under holdback with zero leaked prefix bytes and a redacted SHA-256 receipt.
/// - Pass path: admits an allowlisted model, routes to the lowest-latency healthy provider after a
///   transport failure on the primary and settles exact micro-USD spend without false health penalties.
pub(super) fn model_gateway_stage() -> (Step, Step, bool) {
    use aep_model_gateway::{
        evaluate_pre_call, ForbiddenRule, GatewayPolicy, ModelGatewayEngine, ProviderKind,
        ProviderPrice, RuleSeverity, StreamGuardState, TokenUsage,
    };
    const LABEL: &str = "10 model gateway";
    let mut ok = true;

    let mut policy = GatewayPolicy::default();
    policy
        .allowed_models
        .insert(String::from("openai"), vec![String::from("gpt-4o")]);
    policy.allowed_models.insert(
        String::from("anthropic"),
        vec![String::from("claude-sonnet-4")],
    );
    policy.forbidden.push(ForbiddenRule {
        pattern: String::from("TOKEN"),
        reason: Some(String::from("secret_leak")),
        severity: RuleSeverity::Hard,
    });
    policy.pricing.insert(
        String::from("anthropic"),
        ProviderPrice {
            prompt_per_million_usd: 3.0,
            completion_per_million_usd: 15.0,
        },
    );

    let refuse_verdict = evaluate_pre_call(
        &policy,
        ProviderKind::Openai,
        "unlisted-model",
        "exfiltrate TO\u{200B}KEN",
        true,
        None,
    );
    let mut guard = StreamGuardState::new(5, policy.forbidden.clone());
    let mut emitted = String::new();
    let mut stream_aborted = false;
    let mut receipt_redacted = false;
    for (idx, chunk) in ["ok ", "TO", "KEN", " tail"].iter().enumerate() {
        let step = guard.push_chunk(chunk, idx == 3);
        emitted.push_str(&step.emitted);
        if step.aborted {
            stream_aborted = true;
            if let Some(r) = step.receipt {
                receipt_redacted =
                    r.accumulated == "[REDACTED]" && r.accumulated_sha256.len() == 64;
            }
            break;
        }
    }

    let refuse_step = if !refuse_verdict.allow
        && refuse_verdict.closed_walls.len() >= 2
        && stream_aborted
        && !emitted.contains("TO")
        && receipt_redacted
    {
        Step::refuse(
            LABEL,
            format!(
                "pre-call closed {} walls together and holdback stream aborted with zero secret prefix leakage and a redacted SHA-256 receipt",
                refuse_verdict.closed_walls.len()
            ),
        )
    } else {
        ok = false;
        Step::fail(
            LABEL,
            format!(
                "model gateway refuse path failed (walls={} aborted={stream_aborted} leaked={})",
                refuse_verdict.closed_walls.len(),
                emitted.contains("TO")
            ),
        )
    };

    let mut engine = ModelGatewayEngine::new(policy.clone());
    engine.router.record_success(ProviderKind::Openai, 340);
    engine.router.record_success(ProviderKind::Anthropic, 45);
    engine.router.record_transport_error(ProviderKind::Openai);
    let selected = engine
        .router
        .select_best(&[ProviderKind::Openai, ProviderKind::Anthropic]);
    let pass_verdict = evaluate_pre_call(
        &policy,
        ProviderKind::Anthropic,
        "claude-sonnet-4",
        "summarize the release notes",
        true,
        Some(0.021),
    );
    let settled = engine.settle_governed_block(
        ProviderKind::Anthropic,
        "claude-sonnet-4",
        TokenUsage {
            input_tokens: 2000,
            output_tokens: 1000,
            total_tokens: 3000,
        },
        45,
        0,
    );

    let pass_step = if pass_verdict.allow
        && selected == Some(ProviderKind::Anthropic)
        && (settled.total_cost_usd - 0.021).abs() < 1e-9
        && engine.router.is_healthy(ProviderKind::Anthropic)
    {
        Step::pass(
            LABEL,
            String::from(
                "allowlisted call admitted, latency router selected healthy anthropic fallback and spend settled to 0.021 USD",
            ),
        )
    } else {
        ok = false;
        Step::fail(
            LABEL,
            format!(
                "model gateway pass path failed (allow={} selected={selected:?} cost={})",
                pass_verdict.allow, settled.total_cost_usd
            ),
        )
    };

    (refuse_step, pass_step, ok)
}

/// Layer 11: AgentMesh refuse-then-pass identity verification proving reserved dock name
/// denial, SPIFFE URI SAN mismatch denial, expiry denial, live CRL revocation denial and
/// dual-root CA overlap + signed W3C `did:aep` admission.
pub(super) fn agentmesh_stage(ctx: &Ctx) -> Result<(Step, Step, bool), String> {
    use rustls_pki_types::pem::PemObject;

    const LABEL: &str = "11 agentmesh";
    let mesh_dir = ctx.run_dir.join("agentmesh-stage");
    fs::create_dir_all(&mesh_dir).map_err(|e| format!("create agentmesh stage dir: {e}"))?;
    let now = aep_agentmesh::tls::now_unix();
    let td = aep_agentmesh::configured_trust_domain();

    let (ca1, ca1_key) =
        aep_agentmesh::tls::ensure_mesh_ca(&mesh_dir, now).map_err(|e| format!("mesh ca: {e}"))?;
    let reserved_denied = aep_agentmesh::tls::issue_client_identity(
        &ca1,
        &ca1_key,
        aep_agentmesh::tls::DOCK_SERVER_NAME,
        aep_agentmesh::Validity::starting(now, 3600),
    )
    .is_err();

    let wrong_client = aep_agentmesh::tls::issue_client_identity(
        &ca1,
        &ca1_key,
        "AG-WRONG",
        aep_agentmesh::Validity::starting(now, 3600),
    )
    .map_err(|e| format!("issue wrong client: {e}"))?;
    let expected_pass_spiffe = aep_agentmesh::expected_spiffe_uri(&td, &ctx.attach_agent, false);
    let spiffe_mismatch_denied = aep_agentmesh::tls::verify_client_cert_pem(
        &ca1,
        &wrong_client.cert_pem,
        None,
        Some(&expected_pass_spiffe),
        now,
    )
    .is_err();

    let expired_client = aep_agentmesh::tls::issue_client_identity(
        &ca1,
        &ca1_key,
        &ctx.attach_agent,
        aep_agentmesh::Validity::starting(now.saturating_sub(7200), 3600),
    )
    .map_err(|e| format!("issue expired client: {e}"))?;
    let expired_denied = aep_agentmesh::tls::verify_client_cert_pem(
        &ca1,
        &expired_client.cert_pem,
        None,
        Some(&expected_pass_spiffe),
        now,
    )
    .is_err();

    let rev_client = aep_agentmesh::tls::issue_client_identity(
        &ca1,
        &ca1_key,
        &ctx.attach_agent,
        aep_agentmesh::Validity::starting(now, 3600),
    )
    .map_err(|e| format!("issue rev client: {e}"))?;
    let rev_der = rustls_pki_types::CertificateDer::from_pem_slice(rev_client.cert_pem.as_bytes())
        .map_err(|e| format!("parse rev der: {e}"))?;
    let rev_presented = aep_agentmesh::tls::presented_certificate(rev_der.as_ref())
        .map_err(|e| format!("read rev cert: {e}"))?;
    let rev_serial = rev_presented.serial_hex.as_deref().unwrap_or("");
    let rev_store = aep_agentmesh::revocation::revoke_certificate(
        &mesh_dir,
        rev_serial,
        &rev_client.cert_fingerprint,
        &ctx.attach_agent,
        "key_compromise",
        now,
    )
    .map_err(|e| format!("revoke cert: {e}"))?;
    let revoked_denied = aep_agentmesh::tls::verify_client_cert_pem(
        &ca1,
        &rev_client.cert_pem,
        Some(&rev_store),
        Some(&expected_pass_spiffe),
        now,
    )
    .is_err();

    let refuse_ok = reserved_denied && spiffe_mismatch_denied && expired_denied && revoked_denied;
    let refuse_step = if refuse_ok {
        Step::refuse(
            LABEL,
            String::from(
                "reserved dock server issuance, SPIFFE SAN mismatch, expired cert and revoked cert all denied",
            ),
        )
    } else {
        Step::fail(
            LABEL,
            format!(
                "AgentMesh refuse checks incomplete: reserved={reserved_denied} spiffe={spiffe_mismatch_denied} expired={expired_denied} revoked={revoked_denied}"
            ),
        )
    };

    // Pass path: valid client cert remains valid across dual-root CA rotation + signed W3C did:aep verifies.
    let valid_client = aep_agentmesh::tls::issue_client_identity(
        &ca1,
        &ca1_key,
        &ctx.attach_agent,
        aep_agentmesh::Validity::starting(now, 3600),
    )
    .map_err(|e| format!("issue valid client: {e}"))?;
    let (_ca2, _ca2_key, bundle_pem) = aep_agentmesh::tls::rotate_mesh_ca(&mesh_dir, now + 5)
        .map_err(|e| format!("rotate mesh ca: {e}"))?;
    let verified = aep_agentmesh::tls::verify_client_cert_pem(
        &bundle_pem,
        &valid_client.cert_pem,
        Some(&rev_store),
        Some(&expected_pass_spiffe),
        now + 10,
    );

    let (sk, pk) =
        aep_agentmesh::did::generate_ed25519_keypair().map_err(|e| format!("ed25519 kp: {e}"))?;
    let mut did_doc = aep_agentmesh::did::build_did_document(
        &ctx.attach_agent,
        &pk,
        "Ed25519VerificationKey2020",
        vec!["dock.frame".into(), "lattice.channel".into()],
        vec![],
        Some(valid_client.cert_fingerprint.clone()),
        now,
    );
    aep_agentmesh::did::sign_did_ed25519(&mut did_doc, &sk, None, now)
        .map_err(|e| format!("sign did: {e}"))?;
    let mut anchors = aep_agentmesh::DidTrustAnchors::new();
    anchors.pin_key(&ctx.attach_agent, pk);
    let did_ok = aep_agentmesh::did::verify_did_document(&did_doc, &anchors, now + 10).is_ok();

    let (pass_step, pass_ok) = match verified {
        Ok(presented) if did_ok => (
            Step::pass(
                LABEL,
                format!(
                    "dual-root CA overlap admitted {} ({}) and trust-anchored {} verified",
                    presented.spiffe_uri.as_deref().unwrap_or("<none>"),
                    &presented.cert_fingerprint[..16],
                    did_doc.id
                ),
            ),
            true,
        ),
        Ok(_) => (
            Step::fail(
                LABEL,
                String::from("signed W3C did:aep verification failed"),
            ),
            false,
        ),
        Err(e) => (
            Step::fail(
                LABEL,
                format!("valid client cert refused during overlap: {e}"),
            ),
            false,
        ),
    };

    Ok((refuse_step, pass_step, refuse_ok && pass_ok))
}
