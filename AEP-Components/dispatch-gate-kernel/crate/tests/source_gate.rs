#![forbid(unsafe_code)]

//! Cross-crate `aep-source-check` single-gate lock for AEP 2.9 sealed write-ahead
//! dispatch and CAW launch capability enforcement.
//!
//! Reads production AST items across Base Node docking (`apply.rs`, `outbound.rs`),
//! `envelope_admit.rs`, `aep-live-entry` (`lib.rs`, `dispatch_gate.rs`) and
//! `aep-caw-runtime` (`session.rs`, `sandbox.rs`) through `aep-source-check` so any
//! bypass removing `DockDispatchCap` or `CawLaunchCap` or reordering capability minting
//! ahead of durable lattice-log or audit-log commit fails deterministically.

use aep_source_check::{workspace_path, RustSource};

fn scan_dock_apply(apply: &RustSource) -> Result<(), String> {
    let record_fn = apply.function("record_admitted_frame")?;
    if !record_fn.contains("admitted: &AdmittedFrame") {
        return Err(String::from(
            "record_admitted_frame must require a sealed &AdmittedFrame",
        ));
    }
    if !record_fn.contains("CommitReceipt::new(") {
        return Err(String::from(
            "record_admitted_frame must return a CommitReceipt",
        ));
    }
    let admit_apply = apply.function("admit_and_apply")?;
    if !admit_apply.contains("Result<DockDispatchCap, DockFrameResponse>") {
        return Err(String::from(
            "admit_and_apply must return Result<DockDispatchCap, DockFrameResponse>",
        ));
    }
    if !admit_apply.contains("admit_sealed_payload_report_with_cap(") {
        return Err(String::from(
            "admit_and_apply must invoke admit_sealed_payload_report_with_cap",
        ));
    }
    let hand_off = apply.function("hand_off")?;
    if !hand_off.contains("dispatch_cap: DockDispatchCap") || !hand_off.contains("outbound::start(")
    {
        return Err(String::from(
            "HeldGuard::hand_off must forward DockDispatchCap to outbound::start",
        ));
    }
    Ok(())
}

fn scan_dock_outbound(outbound: &RustSource) -> Result<(), String> {
    let start_fn = outbound.function("start")?;
    if !start_fn.contains("dispatch_cap: DockDispatchCap") {
        return Err(String::from(
            "outbound::start must require a sealed DockDispatchCap parameter",
        ));
    }
    if !start_fn.contains("dispatch_cap.verify_binding(") {
        return Err(String::from(
            "outbound::start must verify DockDispatchCap binding before spawn",
        ));
    }
    let verify_pos = start_fn
        .find("dispatch_cap.verify_binding(")
        .ok_or_else(|| String::from("missing verify_binding offset"))?;
    let spawn_pos = start_fn
        .find(".spawn(")
        .ok_or_else(|| String::from("missing thread spawn offset"))?;
    if verify_pos >= spawn_pos {
        return Err(String::from(
            "outbound::start must verify DockDispatchCap before spawning worker thread",
        ));
    }
    Ok(())
}

fn scan_envelope_admit(env_admit: &RustSource) -> Result<(), String> {
    let fn_body = env_admit.function("admit_sealed_payload_report_with_cap")?;
    let attach = fn_body
        .find("attach_live_walls_in_view(")
        .ok_or_else(|| String::from("missing attach_live_walls_in_view"))?;
    let proc_ev = fn_body
        .find("live.process_event_with_dispatch_cap(")
        .ok_or_else(|| String::from("missing process_event_with_dispatch_cap"))?;
    if attach >= proc_ev {
        return Err(String::from(
            "admit_sealed_payload_report_with_cap must attach live walls before process_event_with_dispatch_cap",
        ));
    }
    Ok(())
}

fn scan_live_entry(live_lib: &RustSource, live_gate: &RustSource) -> Result<(), String> {
    let recorded = live_lib.function("process_event_recorded")?;
    let admit_pos = recorded
        .find("admit_frame(proposed, result.allow)")
        .ok_or_else(|| String::from("process_event_recorded missing admit_frame"))?;
    let record_pos = recorded
        .find("record()")
        .ok_or_else(|| String::from("process_event_recorded missing record()"))?;
    let commit_pos = recorded
        .find("commit_lattice_evidence(")
        .ok_or_else(|| String::from("process_event_recorded missing commit_lattice_evidence"))?;
    let mint_pos = recorded
        .find("mint_dock_dispatch_cap(")
        .ok_or_else(|| String::from("process_event_recorded missing mint_dock_dispatch_cap"))?;
    let apply_pos = recorded
        .find("apply_admit(")
        .ok_or_else(|| String::from("process_event_recorded missing apply_admit"))?;
    if !(admit_pos < record_pos
        && record_pos < commit_pos
        && commit_pos < mint_pos
        && mint_pos < apply_pos)
    {
        return Err(String::from(
            "process_event_recorded write-ahead ordering violated",
        ));
    }

    let bridged = live_gate.function("process_event_with_dispatch_cap")?;
    for required in [
        "propose_frame(",
        "admit_frame(proposed, true)",
        "commit_lattice_evidence(admitted, &receipt)",
        "mint_dock_dispatch_cap(evidence, receipt.event_id, &digest)",
    ] {
        if !bridged.contains(required) {
            return Err(format!(
                "process_event_with_dispatch_cap missing {required}"
            ));
        }
    }
    Ok(())
}

fn scan_caw_runtime(session: &RustSource, sandbox: &RustSource) -> Result<(), String> {
    let run_fn = sandbox.function("run")?;
    if !run_fn.contains("launch_cap: CawLaunchCap") {
        return Err(String::from(
            "sandbox::run must require sealed CawLaunchCap",
        ));
    }
    let verify_pos = run_fn
        .find("launch_cap.verify_plan_digest(")
        .ok_or_else(|| String::from("sandbox::run missing verify_plan_digest"))?;
    let spawn_pos = run_fn
        .find("spawn_runsc(")
        .ok_or_else(|| String::from("sandbox::run missing spawn_runsc"))?;
    if verify_pos >= spawn_pos {
        return Err(String::from(
            "sandbox::run must verify CawLaunchCap before spawn_runsc",
        ));
    }

    let exec_fn = session.function("exec")?;
    let propose = exec_fn
        .find("propose_frame(")
        .ok_or_else(|| String::from("session::exec missing propose_frame"))?;
    let dock_admit = exec_fn
        .find("gate.admit(")
        .ok_or_else(|| String::from("session::exec missing gate.admit"))?;
    let admit_cap = exec_fn
        .find("admit_frame(proposed, true)")
        .ok_or_else(|| String::from("session::exec missing admit_frame"))?;
    let start_log = exec_fn
        .find("\"kind\": \"start\"")
        .ok_or_else(|| String::from("session::exec missing start audit append"))?;
    let commit_ev = exec_fn
        .find("commit_lattice_evidence(")
        .ok_or_else(|| String::from("session::exec missing commit_lattice_evidence"))?;
    let mint_cap = exec_fn
        .find("mint_caw_launch_cap(")
        .ok_or_else(|| String::from("session::exec missing mint_caw_launch_cap"))?;
    let sandbox_call = exec_fn
        .find("let result = run(")
        .ok_or_else(|| String::from("session::exec missing run("))?;
    if !(propose < dock_admit
        && dock_admit < admit_cap
        && admit_cap < start_log
        && start_log < commit_ev
        && commit_ev < mint_cap
        && mint_cap < sandbox_call)
    {
        return Err(String::from(
            "session::exec write-ahead ordering violated before sandbox::run",
        ));
    }
    Ok(())
}

fn read(parts: &[&str]) -> Result<RustSource, String> {
    Ok(RustSource::read(&workspace_path(parts)?)?)
}

#[test]
fn all_four_outer_shells_enforce_sealed_write_ahead_capabilities() -> Result<(), String> {
    let apply = read(&["AEP-Base-Node", "AEP-Crate", "src", "docking", "apply.rs"])?;
    let outbound = read(&[
        "AEP-Base-Node",
        "AEP-Crate",
        "src",
        "docking",
        "outbound.rs",
    ])?;
    let env_admit = read(&["AEP-Base-Node", "AEP-Crate", "src", "envelope_admit.rs"])?;
    let live_lib = read(&["AEP-Components", "live-entry", "crate", "src", "lib.rs"])?;
    let live_gate = read(&[
        "AEP-Components",
        "live-entry",
        "crate",
        "src",
        "dispatch_gate.rs",
    ])?;
    let session = read(&[
        "AEP-CAWs-RustGvisor",
        "aep-caw-runtime",
        "src",
        "session.rs",
    ])?;
    let sandbox = read(&[
        "AEP-CAWs-RustGvisor",
        "aep-caw-runtime",
        "src",
        "sandbox.rs",
    ])?;

    scan_dock_apply(&apply)?;
    scan_dock_outbound(&outbound)?;
    scan_envelope_admit(&env_admit)?;
    scan_live_entry(&live_lib, &live_gate)?;
    scan_caw_runtime(&session, &sandbox)?;
    println!("METRIC source_check_single_gate_pass=1");
    Ok(())
}

#[test]
fn source_gate_rejects_removed_or_reordered_capabilities() -> Result<(), String> {
    let bad_outbound = RustSource::parse(
        "outbound.rs",
        "pub(crate) fn start(pulse: &Pulse, job: OutboundJob) { std::thread::Builder::new().spawn(|| {}); }",
    )?;
    assert!(scan_dock_outbound(&bad_outbound).is_err());

    let bad_sandbox = RustSource::parse(
        "sandbox.rs",
        "pub fn run(plan: &SandboxPlan, input: &RunInput<'_>) { spawn_runsc(cmd); }",
    )?;
    let dummy_session = RustSource::parse("session.rs", "pub fn exec() {}")?;
    assert!(scan_caw_runtime(&dummy_session, &bad_sandbox).is_err());

    let reordered_session = RustSource::parse(
        "session.rs",
        "pub fn exec() { propose_frame(d, a, t); gate.admit(&r); admit_frame(proposed, true); mint_caw_launch_cap(ev, 1, d); audit.append(json!({\"kind\": \"start\"})); commit_lattice_evidence(a, &rc); let result = run(plan, input, cap); }",
    )?;
    let ok_sandbox = RustSource::parse(
        "sandbox.rs",
        "pub fn run(plan: &SandboxPlan, input: &RunInput<'_>, launch_cap: CawLaunchCap) { launch_cap.verify_plan_digest(&plan.digest)?; spawn_runsc(cmd); }",
    )?;
    assert!(scan_caw_runtime(&reordered_session, &ok_sandbox).is_err());

    let bad_apply = RustSource::parse(
        "apply.rs",
        "fn record_admitted_frame() {} fn admit_and_apply() -> Result<i64, DockFrameResponse> { Ok(1) } fn hand_off(job: OutboundJob) { outbound::start(p, pol, job); }",
    )?;
    assert!(scan_dock_apply(&bad_apply).is_err());

    let bad_env = RustSource::parse(
        "envelope_admit.rs",
        "pub fn admit_sealed_payload_report_with_cap() { live.process_event_with_dispatch_cap(v, d, c); attach_live_walls_in_view(live, &v, dock, view); }",
    )?;
    assert!(scan_envelope_admit(&bad_env).is_err());
    Ok(())
}
