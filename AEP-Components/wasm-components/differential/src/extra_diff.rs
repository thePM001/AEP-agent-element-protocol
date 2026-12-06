//! Byte-for-byte differential verification of `aep:envelope@2.9.0`, `aep:policy@2.9.0`
//! and `aep:lattice@2.9.0` against their native Rust kernel crates.

use crate::{
    create_envelope_linker, create_lattice_linker, create_policy_linker, EnvelopeHostState,
    HostError, LatticeHostState, PolicyHostState, DEFAULT_CALL_FUEL,
};
use aep_dynaep::{
    admit as dynaep_admit, apply_admit, plan_apply, LatticeEvent, LatticeNode,
    Snapshot as DynSnapshot,
};
use aep_envelope::{admit as envelope_admit, EnvelopeAction, Snapshot as EnvSnapshot};
use aep_evaluation_chain::project_from_admit;
use aep_kernel_types::{from_closed, AdmitResult, ClosedWall};
use aep_lattice_channel::{build_frame, frame_digest, DockingPort};
use aep_lattice_crypto::{
    generate_kem_keypair, generate_sign_keypair, kem_fingerprint, mldsa65_sign_detached,
    seal_with_binding,
};
use gap_schema_profile_v13::{permissions_from_doc, read_gap_documents, validate_schema_v13};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;
use wasmtime::component::Component;
use wasmtime::{Engine, Store};

#[derive(Debug, Clone, Serialize)]
pub struct ExtraDiffReport {
    pub envelope_cases: usize,
    pub policy_gap_cases: usize,
    pub policy_dynaep_cases: usize,
    pub lattice_cases: usize,
    pub total_cases: usize,
}

#[derive(Debug, Serialize)]
struct NormEnvelope {
    allow: bool,
    closed_ids: Vec<String>,
    closed_set_key: String,
    deny_report_json: Option<String>,
    evaluation_chain_json: String,
}

fn native_envelope(res: &AdmitResult) -> NormEnvelope {
    let closed_kernel: Vec<ClosedWall> = res
        .closed
        .iter()
        .map(|w| ClosedWall::new(w.id.clone(), w.reason.clone()))
        .collect();
    let deny_report_json = if res.allow {
        None
    } else {
        serde_json::to_string(&from_closed(&closed_kernel)).ok()
    };
    let evaluation_chain_json =
        serde_json::to_string(&project_from_admit(res)).unwrap_or_else(|_| "{}".to_string());
    NormEnvelope {
        allow: res.allow,
        closed_ids: res.closed_ids(),
        closed_set_key: res.closed_set_key(),
        deny_report_json,
        evaluation_chain_json,
    }
}

fn assert_json_eq<T: Serialize>(
    suite: &str,
    case: &str,
    native: &T,
    wasm: &T,
) -> Result<(), HostError> {
    let a = serde_json::to_vec(native).map_err(|e| HostError::Vector(e.to_string()))?;
    let b = serde_json::to_vec(wasm).map_err(|e| HostError::Vector(e.to_string()))?;
    if a != b {
        return Err(HostError::Mismatch {
            suite: suite.into(),
            case: case.into(),
            detail: format!(
                "native != wasm\n  native: {}\n  wasm:   {}",
                String::from_utf8_lossy(&a),
                String::from_utf8_lossy(&b)
            ),
        });
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct EnvCase {
    #[serde(default)]
    id: String,
    action: Value,
    snapshot: Value,
}

pub fn run_envelope_differential(
    engine: &Engine,
    component: &Component,
    repo_root: &Path,
) -> Result<usize, HostError> {
    let linker = create_envelope_linker(engine)?;
    let mut store = Store::new(engine, EnvelopeHostState::new(0, "2026-12-06T00:00:00Z"));
    store
        .set_fuel(DEFAULT_CALL_FUEL)
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    let inst = crate::envelope_world::Envelope::instantiate(&mut store, component, &linker)
        .map_err(|e| HostError::Runtime(e.to_string()))?;

    let raw =
        std::fs::read_to_string(repo_root.join("AEP-Components/envelope/vectors/envelope-v1.json"))
            .map_err(|e| HostError::Vector(e.to_string()))?;
    let doc: Value = serde_json::from_str(&raw).map_err(|e| HostError::Vector(e.to_string()))?;
    let cases_val = doc["vectors"]
        .as_array()
        .ok_or_else(|| HostError::Vector("envelope-v1.json missing vectors array".into()))?;

    let mut count = 0usize;
    for (idx, c) in cases_val.iter().enumerate() {
        let parsed_case: EnvCase =
            serde_json::from_value(c.clone()).map_err(|e| HostError::Vector(e.to_string()))?;
        let action: EnvelopeAction = serde_json::from_value(parsed_case.action.clone())
            .map_err(|e| HostError::Vector(e.to_string()))?;
        let snap: EnvSnapshot = serde_json::from_value(parsed_case.snapshot.clone())
            .map_err(|e| HostError::Vector(e.to_string()))?;
        let native = native_envelope(&envelope_admit(&action, &snap));

        store
            .set_fuel(DEFAULT_CALL_FUEL)
            .map_err(|e| HostError::Runtime(e.to_string()))?;
        let out = inst
            .aep_envelope_collector()
            .call_collect(
                &mut store,
                &parsed_case.action.to_string(),
                &parsed_case.snapshot.to_string(),
            )
            .map_err(|e| HostError::Runtime(e.to_string()))?;
        let wasm = NormEnvelope {
            allow: out.allow,
            closed_ids: out.closed_ids,
            closed_set_key: out.closed_set_key,
            deny_report_json: out.deny_report_json,
            evaluation_chain_json: out.evaluation_chain_json,
        };
        let label = if parsed_case.id.is_empty() {
            format!("case-{idx}")
        } else {
            parsed_case.id
        };
        assert_json_eq("envelope", &label, &native, &wasm)?;
        count += 1;
    }

    // Malformed proposal denies as a value without trapping.
    store
        .set_fuel(DEFAULT_CALL_FUEL)
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    let bad = inst
        .aep_envelope_collector()
        .call_collect(&mut store, "{not json", "{}")
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    if bad.allow || bad.closed_ids != vec!["envelope.malformed_proposal".to_string()] {
        return Err(HostError::Mismatch {
            suite: "envelope".into(),
            case: "malformed_proposal".into(),
            detail: format!("unexpected malformed_proposal result: {bad:?}"),
        });
    }
    count += 1;
    Ok(count)
}

#[derive(Debug, Serialize)]
struct NormGap {
    valid: bool,
    document_count: u32,
    permission_count: u32,
    canonical_json: Option<String>,
}

#[derive(Debug, Serialize)]
struct NormDynaep {
    allow: bool,
    closed_ids: Vec<String>,
    closed_reasons: Vec<String>,
    deny_report_json: Option<String>,
    events_checked: u32,
}

fn native_load_gap(text: &str) -> NormGap {
    let mut docs = Vec::new();
    let mut err = String::new();
    read_gap_documents(text, &mut docs, &mut err);
    if !err.is_empty() || docs.is_empty() {
        return NormGap {
            valid: false,
            document_count: 0,
            permission_count: 0,
            canonical_json: None,
        };
    }
    let mut perm_count = 0usize;
    for doc in &docs {
        let mut verr = String::new();
        validate_schema_v13(doc, &mut verr);
        if !verr.is_empty() {
            return NormGap {
                valid: false,
                document_count: docs.len() as u32,
                permission_count: 0,
                canonical_json: None,
            };
        }
        let mut perms = Vec::new();
        permissions_from_doc(doc, &mut perms);
        perm_count += perms.len();
    }
    NormGap {
        valid: true,
        document_count: docs.len() as u32,
        permission_count: perm_count as u32,
        canonical_json: serde_json::to_string(&Value::Array(docs)).ok(),
    }
}

pub fn run_policy_differential(
    engine: &Engine,
    component: &Component,
    repo_root: &Path,
) -> Result<(usize, usize), HostError> {
    let linker = create_policy_linker(engine)?;
    let mut store = Store::new(engine, PolicyHostState::new());
    store
        .set_fuel(DEFAULT_CALL_FUEL)
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    let inst = crate::policy_world::Policy::instantiate(&mut store, component, &linker)
        .map_err(|e| HostError::Runtime(e.to_string()))?;

    let mut gap_samples: Vec<(&str, String)> = vec![
        (
            "minimal_valid",
            "address:\n  domain: com.example.aep\n  id: diff.v1\npattern: \"allow\"\naction:\n  type: allow\ncomposition:\n  type: atomic\nweight: 1.0\nmetadata:\n  version: \"1.0.0\"\n"
                .to_string(),
        ),
        ("empty", String::new()),
        ("invalid_yaml", "::: [broken".to_string()),
        ("invalid_schema", "just_a_key: 42\n".to_string()),
    ];
    for rel in [
        "AEP-Policy-System/reference/writing.gap",
        "AEP-Policy-System/reference/security.gap",
        "AEP-Policy-System/reference/budget.gap",
    ] {
        let full = repo_root.join(rel);
        if let Ok(text) = std::fs::read_to_string(&full) {
            gap_samples.push((rel, text));
        }
    }

    let mut gap_cases = 0usize;
    for (name, text) in &gap_samples {
        let native = native_load_gap(text);
        store
            .set_fuel(DEFAULT_CALL_FUEL)
            .map_err(|e| HostError::Runtime(e.to_string()))?;
        let out = inst
            .aep_policy_evaluator()
            .call_load_gap(&mut store, text)
            .map_err(|e| HostError::Runtime(e.to_string()))?;
        let wasm = NormGap {
            valid: out.valid,
            document_count: out.document_count,
            permission_count: out.permission_count,
            canonical_json: out.canonical_json,
        };
        assert_json_eq("policy/gap", name, &native, &wasm)?;
        gap_cases += 1;
    }

    // dynAEP causal-admit differential cases:
    let mut nodes: HashMap<String, LatticeNode> = HashMap::new();
    nodes.insert(
        "step.init".into(),
        LatticeNode {
            action_path: "step.init".into(),
            parents: vec![],
            children: vec!["step.deploy".into()],
            agent_permission: vec!["agent-a".into()],
            category: "work".into(),
            constraints: vec![],
            temporal_rules: vec![],
            system1_rules: vec![],
            consume_parents: false,
        },
    );
    nodes.insert(
        "step.deploy".into(),
        LatticeNode {
            action_path: "step.deploy".into(),
            parents: vec!["step.init".into()],
            children: vec![],
            agent_permission: vec!["agent-a".into()],
            category: "work".into(),
            constraints: vec![],
            temporal_rules: vec![],
            system1_rules: vec![],
            consume_parents: false,
        },
    );
    let mut snap = aep_dynaep::snapshot_from_nodes(
        nodes,
        std::collections::BTreeSet::new(),
        1_700_000_000_000,
    );
    snap.session_id = "sess-diff".into();
    let ev_init = LatticeEvent {
        source: "test".into(),
        action_path: "step.init".into(),
        agent_id: "agent-a".into(),
        payload: serde_json::json!({}),
        agent_ts_ms: 1_700_000_000_100,
        sender_clock_offset_ms: None,
        perception: Default::default(),
        causal: None,
    };
    let ev_deploy = LatticeEvent {
        source: "test".into(),
        action_path: "step.deploy".into(),
        agent_id: "agent-a".into(),
        payload: serde_json::json!({}),
        agent_ts_ms: 1_700_000_000_200,
        sender_clock_offset_ms: None,
        perception: Default::default(),
        causal: None,
    };
    let dynaep_cases: Vec<(&str, DynSnapshot, Vec<LatticeEvent>)> = vec![
        (
            "valid_order",
            snap.clone(),
            vec![ev_init.clone(), ev_deploy.clone()],
        ),
        ("missing_parent", snap.clone(), vec![ev_deploy]),
    ];

    let mut dynaep_count = 0usize;
    for (name, base_snap, events) in &dynaep_cases {
        let mut working = base_snap.clone();
        let mut native = NormDynaep {
            allow: true,
            closed_ids: vec![],
            closed_reasons: vec![],
            deny_report_json: None,
            events_checked: 0,
        };
        for ev in events {
            native.events_checked += 1;
            let res = dynaep_admit(ev, &working);
            if !res.allow {
                let ck: Vec<ClosedWall> = res
                    .closed
                    .iter()
                    .map(|w| ClosedWall::new(w.id.clone(), w.reason.clone()))
                    .collect();
                native.allow = false;
                native.closed_ids = res.closed_ids();
                native.closed_reasons = res.closed.iter().map(|w| w.reason.clone()).collect();
                native.deny_report_json = serde_json::to_string(&from_closed(&ck)).ok();
                break;
            }
            let plan = plan_apply(&res);
            apply_admit(&mut working, ev, &plan);
        }

        let payload = serde_json::json!({
            "snapshot": base_snap,
            "events": events,
        })
        .to_string();
        store
            .set_fuel(DEFAULT_CALL_FUEL)
            .map_err(|e| HostError::Runtime(e.to_string()))?;
        let out = inst
            .aep_policy_evaluator()
            .call_dynaep_check(&mut store, &payload)
            .map_err(|e| HostError::Runtime(e.to_string()))?;
        let wasm = NormDynaep {
            allow: out.allow,
            closed_ids: out.closed_ids,
            closed_reasons: out.closed_reasons,
            deny_report_json: out.deny_report_json,
            events_checked: out.events_checked,
        };
        assert_json_eq("policy/dynaep", name, &native, &wasm)?;
        dynaep_count += 1;
    }

    Ok((gap_cases, dynaep_count))
}

#[derive(Debug, Serialize)]
struct NormLattice {
    valid: bool,
    frame_digest: Option<String>,
    kem_fingerprint: Option<String>,
}

pub fn run_lattice_differential(
    engine: &Engine,
    component: &Component,
) -> Result<usize, HostError> {
    let sign_kp = generate_sign_keypair();
    let kem_kp = generate_kem_keypair();
    let expected_fp = kem_fingerprint(&sign_kp.public);

    let mut host_state = LatticeHostState::new();
    host_state.register_public_key("agent-diff", sign_kp.public.clone());

    let linker = create_lattice_linker(engine)?;
    let mut store = Store::new(engine, host_state);
    store
        .set_fuel(DEFAULT_CALL_FUEL)
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    let inst = crate::lattice_world::Lattice::instantiate(&mut store, component, &linker)
        .map_err(|e| HostError::Runtime(e.to_string()))?;

    let frame = build_frame(
        "chan-diff",
        "agent-diff",
        "sess-diff",
        DockingPort::ValidationEngine,
        "contract-diff",
        b"{\"action_path\":\"dock.entry\"}",
        &kem_kp,
        &sign_kp,
        1_700_000_000,
    )
    .map_err(|e| HostError::Vector(e.to_string()))?;
    let frame_json = serde_json::to_string(&frame).map_err(|e| HostError::Vector(e.to_string()))?;
    let expected_digest = frame_digest(&frame).map_err(|e| HostError::Vector(e.to_string()))?;

    let mut cases = 0usize;

    // 1. Frame digest matches native byte-for-byte.
    store
        .set_fuel(DEFAULT_CALL_FUEL)
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    let got_digest = inst
        .aep_lattice_verifier()
        .call_frame_digest(&mut store, &frame_json)
        .map_err(|e| HostError::Runtime(e.to_string()))?
        .map_err(HostError::Runtime)?;
    assert_json_eq("lattice", "frame_digest", &expected_digest, &got_digest)?;
    cases += 1;

    // 2. Valid signed channel frame verifies with matching digest and fingerprint.
    store
        .set_fuel(DEFAULT_CALL_FUEL)
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    let got_frame = inst
        .aep_lattice_verifier()
        .call_verify_frame(&mut store, &frame_json, "agent-diff")
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    assert_json_eq(
        "lattice",
        "verify_frame_valid",
        &NormLattice {
            valid: true,
            frame_digest: Some(expected_digest.clone()),
            kem_fingerprint: Some(expected_fp.clone()),
        },
        &NormLattice {
            valid: got_frame.valid,
            frame_digest: got_frame.frame_digest,
            kem_fingerprint: got_frame.kem_fingerprint,
        },
    )?;
    cases += 1;

    // 3. Unknown key refuses verification (DENY on miss).
    store
        .set_fuel(DEFAULT_CALL_FUEL)
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    let got_unknown = inst
        .aep_lattice_verifier()
        .call_verify_frame(&mut store, &frame_json, "no-such-key")
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    assert_json_eq(
        "lattice",
        "verify_frame_missing_key",
        &false,
        &got_unknown.valid,
    )?;
    cases += 1;

    // 4. Bound capsule verification succeeds with matching binding and fails with wrong binding.
    let binding = b"aep-binding-v2";
    let cap = seal_with_binding(b"payload", &kem_kp.public, &sign_kp, binding)
        .map_err(|e| HostError::Vector(e.to_string()))?;
    let cap_json = serde_json::to_string(&cap).map_err(|e| HostError::Vector(e.to_string()))?;
    store
        .set_fuel(DEFAULT_CALL_FUEL)
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    let ok_cap = inst
        .aep_lattice_verifier()
        .call_verify_capsule(&mut store, &cap_json, "agent-diff", Some(binding))
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    assert_json_eq("lattice", "verify_capsule_bound_ok", &true, &ok_cap.valid)?;
    cases += 1;

    store
        .set_fuel(DEFAULT_CALL_FUEL)
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    let bad_cap = inst
        .aep_lattice_verifier()
        .call_verify_capsule(&mut store, &cap_json, "agent-diff", Some(b"wrong-binding"))
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    assert_json_eq(
        "lattice",
        "verify_capsule_wrong_binding",
        &false,
        &bad_cap.valid,
    )?;
    cases += 1;

    // 5. Detached ML-DSA-65 verification (valid vs tampered).
    let sig = mldsa65_sign_detached(b"detached-msg", &sign_kp)
        .map_err(|e| HostError::Vector(e.to_string()))?;
    store
        .set_fuel(DEFAULT_CALL_FUEL)
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    let ok_det = inst
        .aep_lattice_verifier()
        .call_verify_detached(&mut store, b"detached-msg", &sig, "agent-diff")
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    assert_json_eq("lattice", "verify_detached_ok", &true, &ok_det.valid)?;
    cases += 1;

    store
        .set_fuel(DEFAULT_CALL_FUEL)
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    let bad_det = inst
        .aep_lattice_verifier()
        .call_verify_detached(&mut store, b"detached-tampered", &sig, "agent-diff")
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    assert_json_eq(
        "lattice",
        "verify_detached_tampered",
        &false,
        &bad_det.valid,
    )?;
    cases += 1;

    Ok(cases)
}
