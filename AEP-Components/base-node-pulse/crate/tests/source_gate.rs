//! Source gate: the Base Node docking module owns the one pulse, dynAEP is not a second
//! pulse owner, no drift bound is set to the pulse length, policy bounds clamp against
//! compiled ceilings, periodic beats run on a fixed interval with poison-safe locking
//! and live walls measure drift against the frozen time.

use aep_base_node_pulse::{MAX_DRIFT_MS, PULSE_MS};
use aep_source_check::{workspace_path, CodeText, RustSource};

/// handle_frame enqueues into the pulse and never Admits before the enqueue.
fn scan_docking_pulse_owner(src: &RustSource) -> Result<(), String> {
    let code = src.production();
    if !code.contains("aep_base_node_pulse") {
        return Err(String::from(
            "the docking module is not the Base Node pulse owner",
        ));
    }
    if !code.contains("pulse_beat") {
        return Err(String::from("the docking module has no pulse beat"));
    }
    let handle = src.function("handle_frame")?;
    match (
        handle.find("admit_sealed_payload_on_live_dock"),
        handle.find("pulse_enqueue"),
    ) {
        (Some(a), Some(e)) if a < e => {
            Err(String::from("handle_frame still Admits before enqueue"))
        }
        (Some(_), None) => Err(String::from("handle_frame still Admits immediately")),
        (None, None) => Err(String::from("handle_frame has no pulse enqueue")),
        _ => Ok(()),
    }
}

fn scan_dynaep_not_pulse_owner(code: &CodeText) -> Result<(), String> {
    if code.contains("QUEUE_CAP_CAPSULES")
        || code.contains("QUEUE_CAP_BYTES")
        || code.contains("PulseQueue")
    {
        return Err(String::from("aep-dynaep is a second pulse owner"));
    }
    Ok(())
}

fn scan_drift_not_pulse_length(code: &CodeText) -> Result<(), String> {
    for forbidden in [
        "max_drift_ms = 1000",
        "max_drift_ms = 1_000",
        "max_drift_ms: 1000",
        "max_drift_ms: 1_000",
        "max_drift_ms = PULSE_MS",
        "max_drift_ms = PULSE_MS as i64",
        "DEFAULT_MAX_DRIFT_MS: i64 = 1000",
        "DEFAULT_MAX_DRIFT_MS: i64 = 1_000",
        "fn default_drift() -> i64 { 1000 }",
        "fn default_drift() -> i64 { 1_000 }",
    ] {
        if code.contains(forbidden) {
            return Err(format!("max_drift_ms is set to pulse length ({forbidden})"));
        }
    }
    Ok(())
}

fn scan_docking_no_local_wire_clocks(code: &CodeText) -> Result<(), String> {
    if code.contains("const MAX_FRAME_AGE_SECS") {
        return Err(String::from(
            "the docking module keeps local const MAX_FRAME_AGE_SECS",
        ));
    }
    if code.contains("const MAX_FRAME_FUTURE_SKEW_SECS") {
        return Err(String::from(
            "the docking module keeps local const MAX_FRAME_FUTURE_SKEW_SECS",
        ));
    }
    if !code.contains("MAX_FRAME_AGE_SECS") || !code.contains("MAX_FRAME_FUTURE_SKEW_SECS") {
        return Err(String::from(
            "the docking module does not use the pulse crate wire clocks",
        ));
    }
    Ok(())
}

/// Hardening gate for Component 10 docking integration:
/// - `pulse_enqueue` clamps policy bounds against compiled ceilings.
/// - `pulse_beat_inner` distinguishes `TryLockError::Poisoned` (DENY on miss).
/// - `sequence_from_plaintext` standardizes strictly on `_sequenceNumber`.
/// - `spawn_pulse_task` uses fixed-cadence `tokio::time::interval` and calls
///   `pulse_periodic_beat` (never invoking `pulse_decay_rate` outside `beat_lock`).
fn scan_docking_pulse_hardening(src: &RustSource) -> Result<(), String> {
    let enq = src.function("pulse_enqueue")?;
    if !enq.contains("clamp_temporal_bounds(") {
        return Err(String::from(
            "pulse_enqueue must clamp policy bounds via clamp_temporal_bounds",
        ));
    }
    let beat_inner = src.function("pulse_beat_inner")?;
    if !beat_inner.contains("TryLockError::Poisoned") {
        return Err(String::from(
            "pulse_beat_inner must handle TryLockError::Poisoned explicitly",
        ));
    }
    let seq_fn = src.function("sequence_from_plaintext")?;
    if !seq_fn.contains("\"_sequenceNumber\"") || seq_fn.contains("\"sequence_number\"") {
        return Err(String::from(
            "sequence_from_plaintext must standardize strictly on _sequenceNumber",
        ));
    }
    let task = src.function("spawn_pulse_task")?;
    if !task.contains("tokio::time::interval(") {
        return Err(String::from(
            "spawn_pulse_task must use fixed-cadence tokio::time::interval",
        ));
    }
    if task.contains("pulse_decay_rate(") {
        return Err(String::from(
            "spawn_pulse_task must not call pulse_decay_rate outside beat_lock",
        ));
    }
    if !task.contains("pulse_periodic_beat(") {
        return Err(String::from(
            "spawn_pulse_task must drive serialized pulse_periodic_beat",
        ));
    }
    Ok(())
}

fn scan_kernel_types_owns_pulse_ms(code: &CodeText) -> Result<(), String> {
    if !code.contains("pub const PULSE_MS: i64 = 1000;") {
        return Err(String::from(
            "aep-kernel-types must remain the sole compiled owner of PULSE_MS = 1000",
        ));
    }
    Ok(())
}

/// Live walls compile in `compile_live_walls_in_view` and measure drift against
/// the frozen time rather than live now.
fn scan_compile_live_walls_freeze(src: &RustSource) -> Result<(), String> {
    if !src
        .function("compile_live_walls")?
        .contains("compile_live_walls_in_view(")
    {
        return Err(String::from(
            "compile_live_walls does not compile in the one view",
        ));
    }
    let code = src.function("compile_live_walls_in_view")?;
    if code.contains("let bridge = live.now_ms()") {
        return Err(String::from(
            "compile_live_walls_in_view still uses live now as pulse bridge",
        ));
    }
    if !code.contains("live.wall_bridge_ts_ms()") {
        return Err(String::from(
            "compile_live_walls_in_view has no freeze bind",
        ));
    }
    Ok(())
}

fn read(parts: &[&str]) -> Result<RustSource, String> {
    Ok(RustSource::read(&workspace_path(parts)?)?)
}

fn parse(text: &str) -> RustSource {
    match RustSource::parse("sample.rs", text) {
        Ok(s) => s,
        Err(e) => panic!("sample does not parse: {e}"),
    }
}

#[test]
fn the_docking_module_owns_the_one_pulse() -> Result<(), String> {
    let dir = workspace_path(&["AEP-Base-Node", "AEP-Crate", "src", "docking"])?;
    let dock = RustSource::read_module_dir(&dir, &["tests.rs"])?;
    let dynaep = read(&["AEP-Components", "dynAEP", "crate", "src", "lib.rs"])?;
    let envelope = read(&["AEP-Components", "envelope", "crate", "src", "lib.rs"])?;
    let live = read(&["AEP-Components", "live-entry", "crate", "src", "lib.rs"])?;
    let kernel_types = read(&["AEP-Components", "kernel-types", "crate", "src", "lib.rs"])?;
    let temporal = read(&[
        "AEP-Components",
        "admit-temporal-bounds",
        "crate",
        "src",
        "compile.rs",
    ])?;
    let live_dock = read(&[
        "AEP-Components",
        "admit-live-dock",
        "crate",
        "src",
        "lib.rs",
    ])?;
    scan_docking_pulse_owner(&dock)?;
    scan_docking_pulse_hardening(&dock)?;
    scan_kernel_types_owns_pulse_ms(&kernel_types.production())?;
    scan_dynaep_not_pulse_owner(&dynaep.production())?;
    for src in [&envelope, &temporal, &live, &dock, &live_dock] {
        scan_drift_not_pulse_length(&src.production())?;
    }
    scan_compile_live_walls_freeze(&live_dock)?;
    scan_docking_no_local_wire_clocks(&dock.production())?;
    let live_code = live.production();
    if !live_code.contains("freeze_temporal_snapshot") {
        return Err(String::from("live-entry has no freeze_temporal_snapshot"));
    }
    if !live_code.contains("wall_bridge_ts_ms") {
        return Err(String::from("live-entry has no wall_bridge_ts_ms"));
    }
    if let Ok(yaml_path) = workspace_path(&["AEP-Components", "dynAEP", "dynaep-config.yaml"]) {
        if let Ok(yaml) = std::fs::read_to_string(&yaml_path) {
            for line in yaml.lines() {
                let active = line.split('#').next().unwrap_or("").trim();
                if active.contains("pulse_ms") {
                    return Err(String::from(
                        "dynaep-config.yaml must not define a pulse_ms key",
                    ));
                }
            }
        }
    }
    assert_eq!(PULSE_MS, 1000);
    Ok(())
}

#[test]
fn the_scans_refuse_a_second_owner_and_a_pulse_length_drift() {
    let bad = parse("fn handle_frame() { admit_sealed_payload_on_live_dock(&mut live, &plaintext, &dock); }\nuse aep_base_node_pulse::pulse_beat;");
    assert!(scan_docking_pulse_owner(&bad).is_err());
    let ordered = parse(
        "use aep_base_node_pulse::pulse_beat;\nfn handle_frame() { pulse_enqueue(&rt, cap); }",
    );
    assert_eq!(scan_docking_pulse_owner(&ordered), Ok(()));
    let renamed = parse(
        "use aep_base_node_pulse::pulse_beat;\nfn handle_line() { pulse_enqueue(&rt, cap); }",
    );
    assert!(scan_docking_pulse_owner(&renamed).is_err());
    assert!(scan_dynaep_not_pulse_owner(
        &parse("pub const QUEUE_CAP_CAPSULES: usize = 256; struct PulseQueue {}").production()
    )
    .is_err());
    for drift_sample in [
        "fn default_drift() -> i64 { 1000 }",
        "fn default_drift() -> i64 { 1_000 }",
        "const DEFAULT_MAX_DRIFT_MS: i64 = 1000;",
        "fn f() { let max_drift_ms = PULSE_MS as i64; }",
    ] {
        assert!(scan_drift_not_pulse_length(&parse(drift_sample).production()).is_err());
    }
    let entry =
        "pub fn compile_live_walls() { compile_live_walls_in_view(live, event, dock, &view).walls }";
    assert!(scan_compile_live_walls_freeze(&parse(&format!(
        "{entry}\npub fn compile_live_walls_in_view() {{ let bridge = live.now_ms(); }}"
    )))
    .is_err());
    assert!(scan_compile_live_walls_freeze(&parse(&format!(
        "{entry}\npub fn compile_live_walls_in_view() {{ let bridge = live.wall_bridge_ts_ms(); }}"
    )))
    .is_ok());
    assert!(scan_compile_live_walls_freeze(&parse(entry)).is_err());
    assert_ne!(MAX_DRIFT_MS, 1000);
    assert!(scan_docking_no_local_wire_clocks(
        &parse("const MAX_FRAME_AGE_SECS: u64 = 300;\nconst MAX_FRAME_FUTURE_SKEW_SECS: u64 = 60;")
            .production()
    )
    .is_err());
    assert!(scan_docking_no_local_wire_clocks(
        &parse("use aep_base_node_pulse::{MAX_FRAME_AGE_SECS, MAX_FRAME_FUTURE_SKEW_SECS};")
            .production()
    )
    .is_ok());
}
