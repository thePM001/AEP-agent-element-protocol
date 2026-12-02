use super::*;

pub(super) fn evidence_ledger_helix(case: &Case) -> Result<Value, String> {
    let kind = case
        .input
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{}: missing kind", case.id))?;
    match kind {
        "session_id_guard" => {
            let sid = case.input["session_id"].as_str().unwrap_or("");
            Ok(json!({
                "valid": aep_evidence_ledger::validate_session_id(sid).is_ok()
            }))
        }
        "rfc6962_tail_guard" => {
            let leaves: Vec<String> = case.input["leaves"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let root = aep_evidence_ledger::rfc6962_compute_root(&leaves);
            let mut dup = leaves.clone();
            if let Some(last) = leaves.last().cloned() {
                dup.push(last);
            }
            let dup_root = aep_evidence_ledger::rfc6962_compute_root(&dup);
            let all_ok = leaves.iter().enumerate().all(|(i, leaf)| {
                aep_evidence_ledger::generate_inclusion_proof(&leaves, i)
                    .map(|p| aep_evidence_ledger::verify_inclusion_proof(leaf, &p, &root))
                    .unwrap_or(false)
            });
            Ok(json!({
                "root_len": root.len(),
                "tail_dup_differs": root != dup_root,
                "all_inclusion_proofs_valid": all_ok,
            }))
        }
        "rfc6962_consistency" => {
            let leaves: Vec<String> = case.input["leaves"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let old_size = case.input["old_size"].as_u64().unwrap_or(0) as usize;
            let old_root = aep_evidence_ledger::rfc6962_compute_root(&leaves[..old_size]);
            let new_root = aep_evidence_ledger::rfc6962_compute_root(&leaves);
            let proof = aep_evidence_ledger::generate_consistency_proof(&leaves, old_size)
                .ok_or_else(|| "consistency proof failed".to_string())?;
            let valid = aep_evidence_ledger::verify_consistency_proof(
                &old_root,
                old_size,
                &new_root,
                leaves.len(),
                &proof,
            );
            let mut bad_old = old_root.clone();
            let rep = if bad_old.starts_with('0') { "1" } else { "0" };
            bad_old.replace_range(0..1, rep);
            let tampered_rejected = !aep_evidence_ledger::verify_consistency_proof(
                &bad_old,
                old_size,
                &new_root,
                leaves.len(),
                &proof,
            );
            Ok(json!({
                "valid": valid,
                "tampered_old_root_rejected": tampered_rejected,
            }))
        }
        "helix_lifecycle" => {
            let sid = case.input["session_id"].as_str().unwrap_or("conformance");
            let max_pitch = case.input["max_pitch"].as_u64().map(|v| v as usize);
            let mut ledger = aep_evidence_ledger::HelicalLedger::new(sid, max_pitch)
                .map_err(|e| e.to_string())?;
            let e1 = ledger
                .append_entry(aep_evidence_ledger::EntryAppendInput {
                    ts: "2026-12-02T08:00:00.000Z".into(),
                    actor_id: "agent-a".into(),
                    entry_type: "session:start".into(),
                    parents: None,
                    anchor_verif_id: None,
                    compensates_vertex_id: None,
                    data: json!({"policy": "strict"}),
                    state_ref: None,
                    tokens: None,
                    cost: None,
                    policy_scope_hash: None,
                })
                .map_err(|e| e.to_string())?;
            let _e2a = ledger
                .append_entry(aep_evidence_ledger::EntryAppendInput {
                    ts: "2026-12-02T08:00:01.000Z".into(),
                    actor_id: "agent-a".into(),
                    entry_type: "action:evaluate".into(),
                    parents: Some(vec![e1.vertex_id.clone()]),
                    anchor_verif_id: None,
                    compensates_vertex_id: None,
                    data: json!({"decision": "allow"}),
                    state_ref: None,
                    tokens: Some(aep_evidence_ledger::TokenUsage {
                        input: 10,
                        output: 5,
                        total: 15,
                    }),
                    cost: None,
                    policy_scope_hash: None,
                })
                .map_err(|e| e.to_string())?;
            let _e2b = ledger
                .append_entry(aep_evidence_ledger::EntryAppendInput {
                    ts: "2026-12-02T08:00:01.500Z".into(),
                    actor_id: "agent-b".into(),
                    entry_type: "model:call".into(),
                    parents: Some(vec![e1.vertex_id.clone()]),
                    anchor_verif_id: None,
                    compensates_vertex_id: None,
                    data: json!({"provider": "local"}),
                    state_ref: None,
                    tokens: None,
                    cost: None,
                    policy_scope_hash: None,
                })
                .map_err(|e| e.to_string())?;
            let equiv_rejected = ledger
                .append_entry(aep_evidence_ledger::EntryAppendInput {
                    ts: "2026-12-02T08:00:01.600Z".into(),
                    actor_id: "agent-a".into(),
                    entry_type: "action:evaluate".into(),
                    parents: Some(vec![e1.vertex_id.clone()]),
                    anchor_verif_id: None,
                    compensates_vertex_id: None,
                    data: json!({"decision": "forged-fork"}),
                    state_ref: None,
                    tokens: None,
                    cost: None,
                    policy_scope_hash: None,
                })
                .is_err();
            let _r1 = ledger
                .seal_verification_rung(aep_evidence_ledger::VerificationRungInput {
                    ts: "2026-12-02T08:00:02.000Z".into(),
                    kind: aep_evidence_ledger::VerificationKind::MerkleCheckpoint,
                    witness_id: "witness-1".into(),
                    entry_frontier: None,
                    verif_parents: None,
                    metadata: json!({"turn": 1}),
                    signatures: Vec::new(),
                })
                .map_err(|e| e.to_string())?;
            let _e3 = ledger
                .append_entry(aep_evidence_ledger::EntryAppendInput {
                    ts: "2026-12-02T08:00:03.000Z".into(),
                    actor_id: "agent-a".into(),
                    entry_type: "workflow:phase_verdict".into(),
                    parents: None,
                    anchor_verif_id: None,
                    compensates_vertex_id: None,
                    data: json!({"joined": true}),
                    state_ref: None,
                    tokens: None,
                    cost: None,
                    policy_scope_hash: None,
                })
                .map_err(|e| e.to_string())?;
            let _r2 = ledger
                .seal_verification_rung(aep_evidence_ledger::VerificationRungInput {
                    ts: "2026-12-02T08:00:04.000Z".into(),
                    kind: aep_evidence_ledger::VerificationKind::MerkleCheckpoint,
                    witness_id: "witness-2".into(),
                    entry_frontier: None,
                    verif_parents: None,
                    metadata: json!({"turn": 2}),
                    signatures: Vec::new(),
                })
                .map_err(|e| e.to_string())?;

            let rep = ledger.verify_helix(&aep_evidence_ledger::HelixVerifyOptions::default());

            let mut t_tok = ledger.clone();
            t_tok.entries[1].tokens = Some(aep_evidence_ledger::TokenUsage {
                input: 999,
                output: 999,
                total: 1998,
            });
            let tok_rejected = !t_tok
                .verify_helix(&aep_evidence_ledger::HelixVerifyOptions::default())
                .valid;

            let mut t_ts = ledger.clone();
            t_ts.entries[0].ts = "2099-01-01T00:00:00.000Z".into();
            let ts_rejected = !t_ts
                .verify_helix(&aep_evidence_ledger::HelixVerifyOptions::default())
                .valid;

            Ok(json!({
                "valid": rep.valid,
                "acyclic_union": rep.acyclic_union,
                "entry_count": rep.entry_count,
                "verif_count": rep.verif_count,
                "unverified_pitch": rep.unverified_pitch,
                "latest_helical_turn": rep.latest_helical_turn,
                "max_causal_depth": rep.max_causal_depth,
                "tampered_tokens_rejected": tok_rejected,
                "tampered_ts_rejected": ts_rejected,
                "equivocation_rejected": equiv_rejected,
            }))
        }
        "helix_pitch_overflow" => {
            let sid = case.input["session_id"].as_str().unwrap_or("pitch");
            let max_pitch = case.input["max_pitch"].as_u64().map(|v| v as usize);
            let mut ledger = aep_evidence_ledger::HelicalLedger::new(sid, max_pitch)
                .map_err(|e| e.to_string())?;
            for i in 0..2 {
                let _ = ledger
                    .append_entry(aep_evidence_ledger::EntryAppendInput {
                        ts: format!("2026-12-02T08:00:0{i}.000Z"),
                        actor_id: "agent-a".into(),
                        entry_type: "action:evaluate".into(),
                        parents: None,
                        anchor_verif_id: None,
                        compensates_vertex_id: None,
                        data: json!({"i": i}),
                        state_ref: None,
                        tokens: None,
                        cost: None,
                        policy_scope_hash: None,
                    })
                    .map_err(|e| e.to_string())?;
            }
            let third_refused = ledger
                .append_entry(aep_evidence_ledger::EntryAppendInput {
                    ts: "2026-12-02T08:00:03.000Z".into(),
                    actor_id: "agent-a".into(),
                    entry_type: "action:evaluate".into(),
                    parents: None,
                    anchor_verif_id: None,
                    compensates_vertex_id: None,
                    data: json!({"i": 2}),
                    state_ref: None,
                    tokens: None,
                    cost: None,
                    policy_scope_hash: None,
                })
                .is_err();
            Ok(json!({ "third_entry_refused": third_refused }))
        }
        other => Err(format!(
            "{}: unknown evidence-ledger-helix kind {other}",
            case.id
        )),
    }
}

pub(super) fn economics_governance(case: &Case) -> Result<Value, String> {
    let kind = case
        .input
        .get("kind")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("{}: missing kind", case.id))?;
    match kind {
        "exact_usage_cost" => {
            let provider = case.input["provider"].as_str().unwrap_or("");
            let model = case.input["model"].as_str().unwrap_or("");
            let p_usd = case.input["prompt_usd_per_m"].as_f64().unwrap_or(0.0);
            let c_usd = case.input["completion_usd_per_m"].as_f64().unwrap_or(0.0);
            let cr_usd = case.input["cache_read_usd_per_m"].as_f64();
            let cw_usd = case.input["cache_write_usd_per_m"].as_f64();
            let price =
                aep_economics::ModelPrice::from_usd_per_million(p_usd, c_usd, cr_usd, cw_usd)
                    .map_err(|e| format!("{}: {e}", case.id))?;
            let entry = aep_economics::PriceCatalogEntry {
                provider: provider.to_string(),
                model: model.to_string(),
                price,
                context_window: None,
                max_output_tokens: None,
                capabilities: Vec::new(),
            };
            let est = aep_economics::estimate_cost_from_usage(
                case.input["input_tokens"].as_u64().unwrap_or(0),
                case.input["output_tokens"].as_u64().unwrap_or(0),
                case.input["cache_read_tokens"].as_u64().unwrap_or(0),
                case.input["cache_write_tokens"].as_u64().unwrap_or(0),
                &entry,
            );
            Ok(json!({
                "prompt_micro_usd": est.prompt_micro_usd.raw() as u64,
                "completion_micro_usd": est.completion_micro_usd.raw() as u64,
                "cache_read_micro_usd": est.cache_read_micro_usd.raw() as u64,
                "cache_write_micro_usd": est.cache_write_micro_usd.raw() as u64,
                "total_micro_usd": est.total_micro_usd.raw() as u64,
                "formatted_usd": est.total_micro_usd.format_usd(),
            }))
        }
        "unknown_model_lookup" => {
            let catalog = aep_economics::PriceCatalog::default();
            let provider = case.input["provider"].as_str().unwrap_or("");
            let model = case.input["model"].as_str().unwrap_or("");
            Ok(json!({ "allowed": catalog.resolve_strict(provider, model).is_ok() }))
        }
        "facilitator_url_guard" => {
            let url = case.input["url"].as_str().unwrap_or("");
            Ok(json!({ "allowed": aep_economics::validate_facilitator_url(url).is_ok() }))
        }
        "x402_challenge_scan" => {
            let header = case.input["header"].as_str().unwrap_or("");
            Ok(json!({ "allowed": aep_economics::parse_payment_required_header(header).is_ok() }))
        }
        "billing_redaction" => {
            let text = case.input["text"].as_str().unwrap_or("");
            let scrubbed = aep_economics::redact_billing_text(text);
            Ok(json!({ "leaks_secret": scrubbed.contains("super-secret-token-99999") }))
        }
        "dynaep_causal_order" => {
            let seq = case.input["sequence"]
                .as_array()
                .ok_or_else(|| format!("{}: missing sequence", case.id))?;
            let mut guard = aep_economics::EconomicsDynAepGuard::new(
                "sess-conf",
                10_000,
                &[String::from("agent-conf")],
            );
            let mut all_allowed = true;
            for step in seq {
                let path = step.as_str().unwrap_or("");
                if guard
                    .evaluate_and_apply(path, "agent-conf", 10_000, json!({}))
                    .is_err()
                {
                    all_allowed = false;
                    break;
                }
            }
            Ok(json!({ "all_allowed": all_allowed }))
        }
        "x402_idempotency_key" => {
            let sid = case.input["session_id"].as_str().unwrap_or("");
            let seq = case.input["batch_seq"].as_u64().unwrap_or(0);
            let amt = case.input["amount_micro_usd"].as_u64().unwrap_or(0);
            let ids: Vec<String> = case.input["payment_ids"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let k1 = aep_economics::compute_settlement_idempotency_key(
                sid,
                seq,
                aep_economics::MicroUsd::new(amt as u128),
                &ids,
            );
            let k2 = aep_economics::compute_settlement_idempotency_key(
                sid,
                seq,
                aep_economics::MicroUsd::new(amt as u128),
                &ids,
            );
            Ok(json!({
                "key_len": k1.len(),
                "deterministic": k1 == k2
            }))
        }
        other => Err(format!(
            "{}: unknown economics-governance kind {other}",
            case.id
        )),
    }
}

pub(super) fn base_node_pulse(case: &Case) -> Result<Value, String> {
    use aep_base_node_pulse::{
        check_stamp_window, fate_at, freeze_temporal_snapshot_dual, hold_age_ms, CapsuleFate,
        PulseQueue, QueuedCapsule, MAX_AGE_MS, MAX_DRIFT_MS, MAX_FRAME_AGE_SECS,
        MAX_FRAME_FUTURE_SKEW_SECS, PULSE_MS, QUEUE_CAP_BYTES, QUEUE_CAP_CAPSULES,
        QUEUE_SIGNER_SHARE_BYTES, QUEUE_SIGNER_SHARE_CAPSULES,
    };
    let op = str_input(case, "op")?;
    match op {
        "constants" => Ok(json!({
            "pulse_ms": PULSE_MS,
            "max_drift_ms": MAX_DRIFT_MS,
            "max_age_ms": MAX_AGE_MS,
            "max_frame_age_secs": MAX_FRAME_AGE_SECS,
            "max_frame_future_skew_secs": MAX_FRAME_FUTURE_SKEW_SECS,
            "queue_cap_capsules": QUEUE_CAP_CAPSULES,
            "queue_cap_bytes": QUEUE_CAP_BYTES,
            "queue_signer_share_capsules": QUEUE_SIGNER_SHARE_CAPSULES,
            "queue_signer_share_bytes": QUEUE_SIGNER_SHARE_BYTES,
        })),
        "fate_at" => {
            let bridge = case.input["bridge_ts_ms"]
                .as_i64()
                .ok_or("input.bridge_ts_ms")?;
            let arrival_mono = case.input["arrival_mono_ms"]
                .as_i64()
                .ok_or("input.arrival_mono_ms")?;
            let now_mono = case.input["now_mono_ms"]
                .as_i64()
                .ok_or("input.now_mono_ms")?;
            let req_drift = case.input["requested_drift_ms"].as_i64().unwrap_or(0);
            let req_age = case.input["requested_age_ms"].as_i64().unwrap_or(0);
            let freeze = freeze_temporal_snapshot_dual(bridge, arrival_mono, 1, req_drift, req_age);
            let fate = match fate_at(now_mono, &freeze) {
                CapsuleFate::Ready => "Ready",
                CapsuleFate::Wait => "Wait",
                CapsuleFate::Aged => "Aged",
            };
            Ok(json!({
                "fate": fate,
                "hold_age_ms": hold_age_ms(now_mono, &freeze),
                "effective_drift_ms": freeze.max_drift_ms,
                "effective_age_ms": freeze.max_age_ms,
            }))
        }
        "check_stamp_window" => {
            let kernel_wall = case.input["kernel_wall_ms"]
                .as_i64()
                .ok_or("input.kernel_wall_ms")?;
            let stamp = case.input["stamp_ms"].as_i64().ok_or("input.stamp_ms")?;
            let req_drift = case.input["requested_drift_ms"].as_i64().unwrap_or(0);
            let req_age = case.input["requested_age_ms"].as_i64().unwrap_or(0);
            match check_stamp_window(stamp, kernel_wall, req_drift, req_age) {
                None => Ok(json!({ "open": true })),
                Some((wall_id, _)) => Ok(json!({ "open": false, "wall_id": wall_id })),
            }
        }
        "simulate_beat" => {
            let now_mono = case.input["now_mono_ms"]
                .as_i64()
                .ok_or("input.now_mono_ms")?;
            let caps = case.input["capsules"].as_array().ok_or("input.capsules")?;
            let mut q = PulseQueue::new();
            for item in caps {
                let digest = item["digest"].as_str().ok_or("digest")?.to_string();
                let agent_id = item["agent_id"].as_str().ok_or("agent_id")?.to_string();
                let seq = item["sequence_number"].as_i64().unwrap_or(0);
                let bytes = item["byte_len"].as_u64().unwrap_or(1) as usize;
                let arrival = item["arrival_mono_ms"].as_i64().ok_or("arrival_mono_ms")?;
                let freeze =
                    freeze_temporal_snapshot_dual(arrival, arrival, 0, MAX_DRIFT_MS, MAX_AGE_MS);
                q.enqueue(QueuedCapsule {
                    digest,
                    agent_id,
                    sequence_number: seq,
                    byte_len: bytes,
                    freeze,
                })
                .map_err(|e| e.as_str().to_string())?;
            }
            let rel = q.beat(now_mono);
            let ready_digests: Vec<String> = rel.ready.into_iter().map(|c| c.digest).collect();
            let aged_digests: Vec<String> = rel.aged.into_iter().map(|c| c.digest).collect();
            Ok(json!({
                "ready_digests": ready_digests,
                "aged_digests": aged_digests,
                "remaining_len": q.len(),
            }))
        }
        "collect_protocol" => {
            let digest = str_input(case, "digest")?;
            let ok = case.input["ok"].as_bool().unwrap_or(false);
            let pending = case.input["pending"].as_bool();
            let has_digest = case.input["has_digest"].as_bool().unwrap_or(false);
            let has_event_id = case.input["has_event_id"].as_bool().unwrap_or(false);
            let has_deny = case.input["has_deny"].as_bool().unwrap_or(false);
            Ok(json!({
                "collect_line": aep_dock_post_beat_collect::collect_line(digest),
                "is_pending_enqueue_ack": aep_dock_post_beat_collect::is_pending_enqueue_ack(
                    ok, pending, has_digest, has_event_id, has_deny
                ),
                "is_enqueue_ack": aep_dock_post_beat_collect::is_enqueue_ack(
                    ok, has_digest, has_event_id, has_deny
                ),
            }))
        }
        other => Err(format!("{}: unknown base-node-pulse op {other}", case.id)),
    }
}
