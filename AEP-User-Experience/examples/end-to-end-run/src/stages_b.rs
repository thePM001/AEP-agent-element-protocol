use super::*;

/// Layer 12: Unified Validation Envelope (Component 03) live refuse-then-pass proof.
pub(super) fn unified_validation_envelope_stage() -> (Step, Step, bool) {
    let mut snap = Snapshot {
        session_id: String::from("sess-uve"),
        bridge_ts_ms: 10_000,
        session_rate_window_ms: 60_000,
        session_rate_max: 3,
        max_simultaneous_outputs: 3,
        ..Default::default()
    };
    snap.proven_scene_ids.insert(String::from("scene-uve"));
    snap.allowed_docks.insert(String::from("inference_engine"));
    snap.lattice_nodes.insert(
        String::from("root:ping"),
        aep_envelope::LatticeNode {
            action_path: String::from("root:ping"),
            parents: Vec::new(),
            agent_permission: vec![String::from("*")],
            category: String::from("system_event"),
            wrap: String::new(),
        },
    );
    snap.lattice_nodes.insert(
        String::from("output:notify"),
        aep_envelope::LatticeNode {
            action_path: String::from("output:notify"),
            parents: vec![String::from("root:ping")],
            agent_permission: vec![String::from("agent-uve")],
            category: String::from("agent_action"),
            wrap: String::new(),
        },
    );
    aep_envelope::record_satisfied(&mut snap, "root:ping", "agent-uve");

    for seq in 1..=3 {
        let act = EnvelopeAction {
            action_path: String::from("output:notify"),
            agent_id: String::from("agent-uve"),
            payload: serde_json::json!({ "msg": "ok" }),
            tool: String::new(),
            dest_dock: String::from("inference_engine"),
            scene_id: String::from("scene-uve"),
            agent_ts_ms: 10_000,
            sequence_number: seq,
            anomaly_score: 0.1,
        };
        let r = admit(&act, &snap);
        if !r.allow {
            return (
                Step::fail(
                    "12 unified validation envelope",
                    format!("warmup output {seq} unexpectedly refused"),
                ),
                Step::fail(
                    "12 unified validation envelope",
                    String::from("pass path skipped after warmup failure"),
                ),
                false,
            );
        }
        let plan = plan_apply(&r, &snap);
        aep_envelope::apply_admit(&mut snap, &act, &plan);
    }

    let hostile = EnvelopeAction {
        action_path: String::from("output:notify"),
        agent_id: String::from("agent-uve"),
        payload: serde_json::json!({ "bad\u{2014}key": "alpha, and beta" }),
        tool: String::new(),
        dest_dock: String::from("inference_engine"),
        scene_id: String::from("scene-uve"),
        agent_ts_ms: 10_000,
        sequence_number: 3,
        anomaly_score: f64::NAN,
    };
    let refuse_res = admit(&hostile, &snap);
    let refuse_names = aep_envelope::closed_names(&refuse_res);
    let refuse_chain = aep_evaluation_chain::project_from_admit(&refuse_res);
    let refuse_ok = !refuse_res.allow
        && !refuse_chain.allow
        && refuse_chain.ledger.len() == aep_evaluation_chain::CHAIN_STEP_COUNT
        && refuse_names.contains("rate.session")
        && refuse_names.contains("rego.output_ceiling")
        && refuse_names.contains("causal.sequence")
        && refuse_names.contains("forecast.anomaly")
        && refuse_names.contains("gap.writing");

    let refuse_step = if refuse_ok {
        Step::refuse(
            "12 unified validation envelope",
            format!(
                "refused {} walls in one pass (rate.session, rego.output_ceiling, causal.sequence, forecast.anomaly, gap.writing) and projected {}-row evaluation-chain ledger",
                refuse_res.closed.len(),
                refuse_chain.ledger.len()
            ),
        )
    } else {
        Step::fail(
            "12 unified validation envelope",
            format!("expected 5 closed walls, got {:?}", refuse_names),
        )
    };

    snap.bridge_ts_ms = 70_001;
    let now = snap.bridge_ts_ms;
    aep_envelope::pulse_beat_reset(&mut snap, now);
    let clean = EnvelopeAction {
        action_path: String::from("output:notify"),
        agent_id: String::from("agent-uve"),
        payload: serde_json::json!({ "msg": "post-reset clean output" }),
        tool: String::new(),
        dest_dock: String::from("inference_engine"),
        scene_id: String::from("scene-uve"),
        agent_ts_ms: now,
        sequence_number: 4,
        anomaly_score: 0.2,
    };
    let pass_res = admit(&clean, &snap);
    let pass_chain = aep_evaluation_chain::project_from_admit(&pass_res);
    let pass_plan = plan_apply(&pass_res, &snap);
    aep_envelope::apply_admit(&mut snap, &clean, &pass_plan);
    let pass_ok = pass_res.allow
        && pass_chain.allow
        && pass_chain.closed.is_empty()
        && pass_chain.ledger.len() == aep_evaluation_chain::CHAIN_STEP_COUNT
        && snap.simultaneous_outputs == 1;

    let pass_step = if pass_ok {
        Step::pass(
            "12 unified validation envelope",
            format!(
                "pulse_beat_reset reopened rate.session and rego.output_ceiling; seq=4 passed all {} core walls with 15-row evaluation-chain projection",
                pass_res.open.len()
            ),
        )
    } else {
        Step::fail(
            "12 unified validation envelope",
            format!(
                "pass path failed: closed={:?}",
                aep_envelope::closed_names(&pass_res)
            ),
        )
    };

    (refuse_step, pass_step, refuse_ok && pass_ok)
}

/// Live Layer 13 Admit Gate verification stage:
/// - Refuse path: folds non-opt-in operator LRP (gdpr), covenant hard-forbid precedence,
///   JSON-key writing violation and strict empty-set DENY in one collect-all pass with zero mutation.
/// - Pass path: admits a clean signed lattice frame with active LRP and covenant permit in one pass.
pub(super) fn admit_gate_stage() -> (Step, Step, bool) {
    use aep_admit::{admit_collect_all, admit_collect_all_strict, WALL_ADMIT_EMPTY_SET};
    use aep_admit_live_dock::{compile_live_walls_and_charge, LiveDockContext};
    use aep_covenant::parse_covenant;
    use aep_live_entry::LiveEntry;
    const LABEL: &str = "13 admit gate";
    let mut ok = true;

    let yaml = "actions:\n  root:ping:\n    category: agent_action\n    parents: []\n    children: []\n    agent_permission: [\"agent-a\"]\n";
    let mut live = match LiveEntry::from_yaml(yaml) {
        Ok(le) => le,
        Err(e) => {
            return (
                Step::fail(LABEL, format!("live entry failed: {e}")),
                Step::fail(LABEL, String::from("skipped")),
                false,
            );
        }
    };
    live.set_clock_ms(1_700_000_000_000);

    let cov = match parse_covenant(
        "covenant StageCov {\n  forbid root:ping (mode == \"unsafe\") [soft];\n  forbid root:ping (mode == \"unsafe\") [hard];\n  permit root:ping;\n}",
    ) {
        Ok(c) => c,
        Err(e) => {
            return (
                Step::fail(LABEL, format!("covenant parse failed: {e}")),
                Step::fail(LABEL, String::from("skipped")),
                false,
            );
        }
    };

    let refuse_dock = LiveDockContext::from_open_frame(
        "ex.dynaep.event",
        "agent-a",
        "sess-e2e",
        "inference_engine",
        "PM-DYNAEP-001",
    )
    .with_hub_permission(true)
    .with_active_lrps(vec![String::from("gdpr")])
    .with_covenants(vec![cov.clone()]);

    let refuse_event = serde_json::json!({
        "action_path": "root:ping",
        "timestamp": 1_700_000_000_000_i64,
        "payload": {
            "mode": "unsafe",
            "red, white, and blue": "user@example.invalid"
        }
    });
    let (refuse_walls, _refuse_charge) =
        compile_live_walls_and_charge(&live, &refuse_event, &refuse_dock);
    let refuse_res = admit_collect_all(&refuse_walls);
    let empty_strict = admit_collect_all_strict(&[]);
    let saw_gdpr = refuse_res
        .closed
        .iter()
        .any(|w| w.id.starts_with("policy:gdpr:"));
    let saw_cov = refuse_res
        .closed
        .iter()
        .any(|w| w.id == "covenant:StageCov:forbid:root:ping");
    let saw_key_writing = refuse_res
        .closed
        .iter()
        .any(|w| w.id == "writing:no_oxford_comma");
    let saw_empty_deny = !empty_strict.allow
        && empty_strict
            .closed
            .iter()
            .any(|w| w.id == WALL_ADMIT_EMPTY_SET);

    let refuse_step = if !refuse_res.allow
        && saw_gdpr
        && saw_cov
        && saw_key_writing
        && saw_empty_deny
    {
        Step::refuse(
            LABEL,
            format!(
                "single collect-all pass closed {} walls together including non-opt-in gdpr LRP, covenant hard forbid, JSON-key writing rule and strict empty-set DENY",
                refuse_res.closed.len()
            ),
        )
    } else {
        ok = false;
        Step::fail(
            LABEL,
            format!(
                "admit gate refuse failed (allow={} gdpr={saw_gdpr} cov={saw_cov} writing={saw_key_writing} empty={saw_empty_deny})",
                refuse_res.allow
            ),
        )
    };

    let pass_event = serde_json::json!({
        "action_path": "root:ping",
        "timestamp": 1_700_000_000_000_i64,
        "payload": {
            "mode": "safe",
            "note": "Clean prose under active LRP and covenant."
        }
    });
    let (pass_walls, pass_charge) = compile_live_walls_and_charge(&live, &pass_event, &refuse_dock);
    let pass_res = admit_collect_all(&pass_walls);
    let pass_step = if pass_res.allow && pass_res.closed.is_empty() {
        Step::pass(
            LABEL,
            format!(
                "signed frame with active gdpr LRP and StageCov covenant opened all {} walls with budget charge staged={}",
                pass_res.open.len(),
                pass_charge.is_some()
            ),
        )
    } else {
        ok = false;
        Step::fail(
            LABEL,
            format!("admit gate pass closed {:?}", pass_res.closed_ids()),
        )
    };

    (refuse_step, pass_step, ok)
}

/// Layer 14: Intent Ledger refuse-then-pass Dual-Galois verification proving path escape denial,
/// Morpho-Logic envelope breach plus Betti-0 split-cluster denial, tampered signature denial and
/// coherent signed canonical solidify admission with bounded-window FCA implications.
pub(super) fn intent_ledger_stage(ctx: &Ctx) -> Result<(Step, Step, bool), String> {
    const LABEL: &str = "14 intent ledger";
    let il_dir = ctx.run_dir.join("intent-ledger-stage");
    fs::create_dir_all(&il_dir).map_err(|e| format!("create intent ledger stage dir: {e}"))?;
    let store = aep_intent_ledger::chain::IntentLedgerStore::new(&il_dir);
    let graph = aep_intent_ledger::topology::DependencyGraph::aep_default();
    let policy = aep_intent_ledger::GeometryPolicy::default();

    let mut fca = aep_intent_ledger::fca::FormalContext::with_window(64);
    fca.add_object(
        "INT-HIST-1",
        ["intent-ledger", "intent"]
            .into_iter()
            .map(String::from)
            .collect(),
    );
    fca.add_object(
        "INT-HIST-2",
        ["intent-ledger", "intent", "conformance"]
            .into_iter()
            .map(String::from)
            .collect(),
    );

    let escape = aep_intent_ledger::evaluate_commit_geometry(
        &[String::from("AEP-Components/intent-ledger")],
        &[],
        &[String::from("/etc/passwd")],
        None,
        &graph,
        &fca,
        &policy,
    )
    .map_err(|e| format!("escape eval: {e}"))?;
    let breach = aep_intent_ledger::evaluate_commit_geometry(
        &[String::from("AEP-Components/intent-ledger")],
        &[],
        &[
            String::from("AEP-Components/intent-ledger/crate/src/morpho.rs"),
            String::from("AEP-Components/economics/lib/x402.ts"),
        ],
        None,
        &graph,
        &fca,
        &policy,
    )
    .map_err(|e| format!("breach eval: {e}"))?;

    let (sk, pk) = aep_intent_ledger::chain::generate_ed25519_keypair()
        .map_err(|e| format!("il keygen: {e}"))?;
    let (_, wrong_pk) = aep_intent_ledger::chain::generate_ed25519_keypair()
        .map_err(|e| format!("il keygen2: {e}"))?;

    let coherent = aep_intent_ledger::evaluate_commit_geometry(
        &[String::from("AEP-Components/intent-ledger")],
        &[],
        &[
            String::from("AEP-Components/intent-ledger/crate/src/morpho.rs"),
            String::from("AEP-Components/intent/lib/detector.ts"),
        ],
        None,
        &graph,
        &fca,
        &policy,
    )
    .map_err(|e| format!("coherent eval: {e}"))?;

    let mut rec = serde_json::Map::new();
    rec.insert(
        "intent_id".into(),
        serde_json::Value::String("INT-E2E-1".into()),
    );
    rec.insert(
        "agent_id".into(),
        serde_json::Value::String(ctx.attach_agent.clone()),
    );
    rec.insert("envelope_breach".into(), serde_json::Value::Bool(false));
    rec.insert(
        "touched_components".into(),
        serde_json::to_value(&coherent.morpho.actual).map_err(|e| e.to_string())?,
    );
    store
        .append_solidify(rec, Some(&sk))
        .map_err(|e| format!("append solidify: {e}"))?;

    let mut bad_anchors = BTreeMap::new();
    bad_anchors.insert(ctx.attach_agent.clone(), wrong_pk);
    let wrong_sig_denied = !store
        .verify_chain(Some(&bad_anchors), true)
        .map_err(|e| format!("verify wrong anchor: {e}"))?
        .valid;

    let refuse_ok = !escape.allowed
        && !escape.denied_paths.is_empty()
        && !breach.allowed
        && breach.betti_0 == 2
        && !breach.morpho.breached.is_empty()
        && wrong_sig_denied;
    let refuse_step = if refuse_ok {
        Step::refuse(
            LABEL,
            String::from(
                "outside absolute path, Morpho-Logic envelope breach (betti_0=2) and unpinned Ed25519 signature all denied",
            ),
        )
    } else {
        Step::fail(
            LABEL,
            format!(
                "Intent Ledger refuse checks incomplete: escape={} breach={} betti0={} sig_denied={}",
                !escape.allowed, !breach.allowed, breach.betti_0, wrong_sig_denied
            ),
        )
    };

    let mut good_anchors = BTreeMap::new();
    good_anchors.insert(ctx.attach_agent.clone(), pk);
    let chain_ok = store
        .verify_chain(Some(&good_anchors), true)
        .map_err(|e| format!("verify good anchor: {e}"))?
        .valid;
    let pass_ok = coherent.allowed && coherent.betti_0 == 1 && chain_ok;
    let pass_step = if pass_ok {
        Step::pass(
            LABEL,
            format!(
                "Dual-Galois Morpho-Logic admitted coherent change (distance={:?}, betti_0={}) and pinned Ed25519 canonical chain verified",
                coherent.morpho.morphological_distance, coherent.betti_0
            ),
        )
    } else {
        Step::fail(
            LABEL,
            format!(
                "Intent Ledger pass path failed: allowed={} betti_0={} chain_ok={chain_ok}",
                coherent.allowed, coherent.betti_0
            ),
        )
    };

    Ok((refuse_step, pass_step, refuse_ok && pass_ok))
}

/// Layer 15: Content Scanners refuse-then-pass verification backed by `aep-scanners`
/// and the `aep-envelope` `scanner.bundle` wall.
pub(super) fn scanners_stage(ctx: &Ctx, kernel: &Kernel, ts_ms: i64) -> (Step, Step, bool) {
    const LABEL: &str = "15 scanners";
    let mut ok = true;

    let synthetic_secret = ["sk", "-proj-", &"x".repeat(32)].concat();
    let obfuscated_payload = serde_json::json!({
        "note": format!("leak {synthetic_secret} and %253Cscr\u{200B}ipt%253E")
    });
    let refuse_action = EnvelopeAction {
        action_path: ctx.attach_action.clone(),
        agent_id: ctx.attach_agent.clone(),
        payload: obfuscated_payload,
        tool: String::new(),
        dest_dock: String::from("validation_engine"),
        scene_id: ctx.attach_scene.clone(),
        agent_ts_ms: ts_ms,
        sequence_number: 1,
        anomaly_score: 0.0,
    };
    let refuse_res = admit(&refuse_action, &kernel.snap);
    let scanner_wall = refuse_res.closed.iter().find(|w| w.id == "scanner.bundle");
    let raw_leaked = scanner_wall
        .map(|w| w.reason.contains(&synthetic_secret))
        .unwrap_or(false);
    let refuse_step = if !refuse_res.allow && scanner_wall.is_some() && !raw_leaked {
        let reason = scanner_wall.map_or("", |w| w.reason.as_str());
        Step::refuse(
            LABEL,
            format!(
                "obfuscated secret and XSS closed scanner.bundle with redacted reason ({reason}) using {} shared rules",
                aep_scanners::admit_rule_count()
            ),
        )
    } else {
        ok = false;
        Step::fail(
            LABEL,
            format!(
                "expected scanner.bundle deny without secret leakage (allow={} raw_leaked={raw_leaked})",
                refuse_res.allow
            ),
        )
    };

    let pass_action = EnvelopeAction {
        action_path: ctx.attach_action.clone(),
        agent_id: ctx.attach_agent.clone(),
        payload: serde_json::json!({"note": "clean operational update for board review"}),
        tool: String::new(),
        dest_dock: String::from("validation_engine"),
        scene_id: ctx.attach_scene.clone(),
        agent_ts_ms: ts_ms,
        sequence_number: 1,
        anomaly_score: 0.0,
    };
    let pass_res = admit(&pass_action, &kernel.snap);
    let pass_step = if pass_res.allow {
        Step::pass(
            LABEL,
            String::from("clean payload opened scanner.bundle (clean) and passed Admit"),
        )
    } else {
        ok = false;
        Step::fail(
            LABEL,
            format!(
                "clean payload closed walls: {:?}",
                pass_res
                    .closed
                    .iter()
                    .map(|w| format!("{}={}", w.id, w.reason))
                    .collect::<Vec<_>>()
            ),
        )
    };

    (refuse_step, pass_step, ok)
}

/// Layer 16: Evidence Ledger refuse-then-pass Coupled Double-Helix Dual-DAG verification
/// proving dot-segment containment, corrupt-line DENY on miss, metadata tamper refusal,
/// equivocation detection, RFC 6962 consistency and ML-DSA-65 + Ed25519 rung sealing.
pub(super) fn evidence_ledger_stage(ctx: &Ctx) -> Result<(Step, Step, bool), String> {
    const LABEL: &str = "16 evidence ledger";
    let el_dir = ctx.run_dir.join("evidence-ledger-stage");
    fs::create_dir_all(&el_dir).map_err(|e| format!("create evidence ledger stage dir: {e}"))?;

    let mut ok = true;

    // 1. Refuse path: dot-segment escape, same-actor equivocation, metadata tamper and corrupt JSONL line.
    let escape_refused = aep_evidence_ledger::HelicalLedgerStore::open(&el_dir, "..").is_err();

    let mut helix = aep_evidence_ledger::HelicalLedger::new("e2e-helix-session", Some(4))
        .map_err(|e| format!("init helix: {e}"))?;
    let e1 = helix
        .append_entry(aep_evidence_ledger::EntryAppendInput {
            ts: "2026-12-02T08:00:00.000Z".into(),
            actor_id: "e2e-agent-a".into(),
            entry_type: "session:start".into(),
            parents: None,
            anchor_verif_id: None,
            compensates_vertex_id: None,
            data: serde_json::json!({"scene": ctx.attach_scene}),
            state_ref: None,
            tokens: None,
            cost: None,
            policy_scope_hash: None,
        })
        .map_err(|e| format!("append e1: {e}"))?;
    let _e2a = helix
        .append_entry(aep_evidence_ledger::EntryAppendInput {
            ts: "2026-12-02T08:00:01.000Z".into(),
            actor_id: "e2e-agent-a".into(),
            entry_type: "action:evaluate".into(),
            parents: Some(vec![e1.vertex_id.clone()]),
            anchor_verif_id: None,
            compensates_vertex_id: None,
            data: serde_json::json!({"decision": "allow"}),
            state_ref: None,
            tokens: Some(aep_evidence_ledger::TokenUsage {
                input: 12,
                output: 8,
                total: 20,
            }),
            cost: None,
            policy_scope_hash: None,
        })
        .map_err(|e| format!("append e2a: {e}"))?;
    let _e2b = helix
        .append_entry(aep_evidence_ledger::EntryAppendInput {
            ts: "2026-12-02T08:00:01.500Z".into(),
            actor_id: "e2e-agent-b".into(),
            entry_type: "model:call".into(),
            parents: Some(vec![e1.vertex_id.clone()]),
            anchor_verif_id: None,
            compensates_vertex_id: None,
            data: serde_json::json!({"provider": "local"}),
            state_ref: None,
            tokens: None,
            cost: None,
            policy_scope_hash: None,
        })
        .map_err(|e| format!("append e2b: {e}"))?;

    let equiv_refused = helix
        .append_entry(aep_evidence_ledger::EntryAppendInput {
            ts: "2026-12-02T08:00:01.600Z".into(),
            actor_id: "e2e-agent-a".into(),
            entry_type: "action:evaluate".into(),
            parents: Some(vec![e1.vertex_id.clone()]),
            anchor_verif_id: None,
            compensates_vertex_id: None,
            data: serde_json::json!({"decision": "forged-fork"}),
            state_ref: None,
            tokens: None,
            cost: None,
            policy_scope_hash: None,
        })
        .is_err();

    let mut tampered = helix.clone();
    tampered.entries[1].tokens = Some(aep_evidence_ledger::TokenUsage {
        input: 999,
        output: 999,
        total: 1998,
    });
    let tamper_refused = !tampered
        .verify_helix(&aep_evidence_ledger::HelixVerifyOptions::default())
        .valid;

    let corrupt_store = aep_evidence_ledger::HelicalLedgerStore::open(&el_dir, "corrupt-probe")
        .map_err(|e| format!("open corrupt store: {e}"))?;
    fs::write(corrupt_store.path(), "{not_json\n")
        .map_err(|e| format!("write corrupt probe: {e}"))?;
    let corrupt_refused = corrupt_store.load(None).is_err();

    let refuse_step = if escape_refused && equiv_refused && tamper_refused && corrupt_refused {
        Step::refuse(
            LABEL,
            String::from(
                "dot-segment escape, same-actor equivocation, token metadata tampering and corrupt JSONL line all returned DENY on miss",
            ),
        )
    } else {
        ok = false;
        Step::fail(
            LABEL,
            format!(
                "refuse checks incomplete (escape={escape_refused} equiv={equiv_refused} tamper={tamper_refused} corrupt={corrupt_refused})"
            ),
        )
    };

    // 2. Pass path: seal ML-DSA-65 Rung 1, append anchored join entry, seal Ed25519 Rung 2 with RFC 6962 consistency proof and reload atomically.
    let pq_key = aep_evidence_ledger::MlDsaWitnessKey::generate("e2e-pq-witness");
    let r1 = helix
        .seal_verification_rung(aep_evidence_ledger::VerificationRungInput {
            ts: "2026-12-02T08:00:02.000Z".into(),
            kind: aep_evidence_ledger::VerificationKind::PqAttestation,
            witness_id: "e2e-pq-witness".into(),
            entry_frontier: None,
            verif_parents: None,
            metadata: serde_json::json!({"turn": 1}),
            signatures: Vec::new(),
        })
        .map_err(|e| format!("seal r1: {e}"))?;
    let pq_sig = pq_key
        .sign(r1.verif_id.as_bytes())
        .map_err(|e| format!("pq sign r1: {e}"))?;
    helix
        .attach_signature(&r1.verif_id, pq_sig)
        .map_err(|e| format!("attach pq sig: {e}"))?;

    let _join = helix
        .append_entry(aep_evidence_ledger::EntryAppendInput {
            ts: "2026-12-02T08:00:03.000Z".into(),
            actor_id: "e2e-agent-a".into(),
            entry_type: "workflow:phase_verdict".into(),
            parents: None,
            anchor_verif_id: None,
            compensates_vertex_id: None,
            data: serde_json::json!({"joined": true}),
            state_ref: None,
            tokens: None,
            cost: None,
            policy_scope_hash: None,
        })
        .map_err(|e| format!("append join: {e}"))?;

    let ed_key = aep_evidence_ledger::Ed25519WitnessKey::generate("e2e-ed-witness")
        .map_err(|e| format!("ed keygen: {e}"))?;
    let r2 = helix
        .seal_verification_rung(aep_evidence_ledger::VerificationRungInput {
            ts: "2026-12-02T08:00:04.000Z".into(),
            kind: aep_evidence_ledger::VerificationKind::MerkleCheckpoint,
            witness_id: "e2e-ed-witness".into(),
            entry_frontier: None,
            verif_parents: None,
            metadata: serde_json::json!({"turn": 2}),
            signatures: Vec::new(),
        })
        .map_err(|e| format!("seal r2: {e}"))?;
    let ed_sig = ed_key
        .sign(r2.verif_id.as_bytes())
        .map_err(|e| format!("ed sign r2: {e}"))?;
    helix
        .attach_signature(&r2.verif_id, ed_sig)
        .map_err(|e| format!("attach ed sig: {e}"))?;

    let store = aep_evidence_ledger::HelicalLedgerStore::open(&el_dir, "e2e-helix-session")
        .map_err(|e| format!("open store: {e}"))?;
    store
        .save_atomic(&helix)
        .map_err(|e| format!("save atomic: {e}"))?;
    let reloaded = store
        .load(Some(4))
        .map_err(|e| format!("reload store: {e}"))?;

    let mut anchors = std::collections::BTreeMap::new();
    anchors.insert("e2e-pq-witness".to_string(), pq_key.public_hex);
    anchors.insert("e2e-ed-witness".to_string(), ed_key.public_hex);
    let report = reloaded.verify_helix(&aep_evidence_ledger::HelixVerifyOptions {
        max_unverified_pitch: Some(4),
        min_quorum: 3,
        trusted_witness_keys: anchors,
        require_signatures: true,
    });

    let pass_step = if report.valid && report.acyclic_union && report.effective_quorum >= 3 {
        Step::pass(
            LABEL,
            format!(
                "coupled double-helix verified (entries={} verifs={} turn={} quorum={} RFC 6962 consistency and ML-DSA-65/Ed25519 valid)",
                report.entry_count, report.verif_count, report.latest_helical_turn, report.effective_quorum
            ),
        )
    } else {
        ok = false;
        Step::fail(
            LABEL,
            format!("double-helix verification failed: {:?}", report.errors),
        )
    };

    Ok((refuse_step, pass_step, ok))
}
