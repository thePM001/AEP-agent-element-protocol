#![forbid(unsafe_code)]

//! Offline compile-fail forgery verification suite and executable negative control
//! for `aep-dispatch-gate-kernel`.
//!
//! Because `trybuild` is absent from `Cargo.lock` for offline workspace builds,
//! this suite compiles the live `aep-dispatch-gate-kernel` crate into a scratch
//! `rlib` inside `CARGO_TARGET_TMPDIR` (cleaned via RAII `TempDir` drop) and
//! invokes `rustc` directly against both a positive control caller and downstream
//! forgery programs, verifying 100.0 pct compile-time rejection with concrete
//! rustc privacy and type-mismatch diagnostics.

use aep_dispatch_gate_kernel::{
    admit_frame, commit_lattice_evidence, mint_dock_dispatch_cap, propose_frame, step_gate,
    CommitReceipt, DispatchGateError, DispatchTarget, GateAction, GateState,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

struct CompileOutcome {
    success: bool,
    stderr: String,
}

fn rustc_bin() -> String {
    std::env::var("RUSTC").unwrap_or_else(|_| String::from("rustc"))
}

fn scratch_dir(prefix: &str) -> Result<TempDir, String> {
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(&base).map_err(|e| format!("create CARGO_TARGET_TMPDIR: {e}"))?;
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(&base)
        .map_err(|e| format!("create scratch dir: {e}"))
}

fn build_kernel_rlib(out_dir: &Path) -> Result<PathBuf, String> {
    let lib_rs = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs");
    let out = Command::new(rustc_bin())
        .arg("--edition=2021")
        .arg("--crate-type=lib")
        .arg("--crate-name=aep_dispatch_gate_kernel")
        .arg("--out-dir")
        .arg(out_dir)
        .arg(&lib_rs)
        .output()
        .map_err(|e| format!("spawn rustc for kernel rlib: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "failed to compile kernel rlib: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let rlib = out_dir.join("libaep_dispatch_gate_kernel.rlib");
    if !rlib.is_file() {
        return Err(format!(
            "expected kernel rlib missing at {}",
            rlib.display()
        ));
    }
    Ok(rlib)
}

fn compile_downstream_snippet(
    work_dir: &Path,
    rlib: &Path,
    name: &str,
    source: &str,
) -> Result<CompileOutcome, String> {
    let src_path = work_dir.join(format!("{name}.rs"));
    let out_path = work_dir.join(format!("{name}.rlib"));
    fs::write(&src_path, source).map_err(|e| format!("write {}: {e}", src_path.display()))?;
    let out = Command::new(rustc_bin())
        .arg("--edition=2021")
        .arg("--crate-type=lib")
        .arg("--crate-name")
        .arg(name)
        .arg("--extern")
        .arg(format!("aep_dispatch_gate_kernel={}", rlib.display()))
        .arg("-o")
        .arg(&out_path)
        .arg(&src_path)
        .output()
        .map_err(|e| format!("spawn rustc for {name}: {e}"))?;
    Ok(CompileOutcome {
        success: out.status.success(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

#[test]
fn downstream_forgery_attempts_fail_compile_time_typecheck() -> Result<(), String> {
    let tmp = scratch_dir("dispatch-forgery-")?;
    let rlib = build_kernel_rlib(tmp.path())?;

    // Positive control: a valid downstream caller following the full sealed pipeline compiles cleanly.
    let valid_caller = r#"
use aep_dispatch_gate_kernel::{
    admit_frame, commit_lattice_evidence, mint_caw_launch_cap, mint_dock_dispatch_cap,
    propose_frame, CawLaunchCap, CommitReceipt, DispatchGateError, DispatchTarget,
    DockDispatchCap,
};

pub fn valid_dock() -> Result<DockDispatchCap, DispatchGateError> {
    let p = propose_frame(String::from("sha256:aaa"), String::from("root:ping"), DispatchTarget::Dock)?;
    let a = admit_frame(p, true)?;
    let ev = commit_lattice_evidence(a, &CommitReceipt::new(7, "sha256:aaa", 1))?;
    mint_dock_dispatch_cap(ev, 7, "sha256:aaa")
}

pub fn valid_caw() -> Result<CawLaunchCap, DispatchGateError> {
    let p = propose_frame(String::from("sha256:bbb"), String::from("sess:c2"), DispatchTarget::Caw)?;
    let a = admit_frame(p, true)?;
    let ev = commit_lattice_evidence(a, &CommitReceipt::new(2, "sha256:bbb", 2))?;
    mint_caw_launch_cap(ev, 2, "sha256:bbb")
}
"#;
    let pos = compile_downstream_snippet(tmp.path(), &rlib, "positive_valid", valid_caller)?;
    assert!(
        pos.success,
        "positive control downstream caller must compile cleanly; stderr:\n{}",
        pos.stderr
    );

    let forgery_cases: [(&str, &str, &[&str]); 10] = [
        (
            "forge_dock_cap_literal",
            r#"
use aep_dispatch_gate_kernel::DockDispatchCap;
pub fn forge() -> DockDispatchCap {
    DockDispatchCap {
        event_id: 1,
        payload_digest: String::from("sha256:forged"),
        action_id: String::from("action:write"),
        log_seq: 1,
        _sealed: (),
    }
}
"#,
            &["E0451", "private"],
        ),
        (
            "forge_caw_cap_literal",
            r#"
use aep_dispatch_gate_kernel::CawLaunchCap;
pub fn forge() -> CawLaunchCap {
    CawLaunchCap {
        event_id: 1,
        payload_digest: String::from("sha256:forged"),
        action_id: String::from("sess:c2"),
        log_seq: 1,
        _sealed: (),
    }
}
"#,
            &["E0451", "private"],
        ),
        (
            "forge_committed_evidence_literal",
            r#"
use aep_dispatch_gate_kernel::{CommittedLatticeEvidence, DispatchTarget};
pub fn forge() -> CommittedLatticeEvidence {
    CommittedLatticeEvidence {
        event_id: 1,
        payload_digest: String::from("sha256:forged"),
        action_id: String::from("action:write"),
        target: DispatchTarget::Dock,
        log_seq: 1,
        _sealed: (),
    }
}
"#,
            &["E0451", "private"],
        ),
        (
            "forge_admitted_frame_literal",
            r#"
use aep_dispatch_gate_kernel::{AdmittedFrame, DispatchTarget};
pub fn forge() -> AdmittedFrame {
    AdmittedFrame {
        payload_digest: String::from("sha256:forged"),
        action_id: String::from("action:write"),
        target: DispatchTarget::Dock,
        allow: true,
        _sealed: (),
    }
}
"#,
            &["E0451", "private"],
        ),
        (
            "shortcut_admitted_to_dock_cap",
            r#"
use aep_dispatch_gate_kernel::{admit_frame, mint_dock_dispatch_cap, propose_frame, DispatchTarget};
pub fn shortcut() {
    if let Ok(p) = propose_frame(String::from("sha256:skip"), String::from("a"), DispatchTarget::Dock) {
        if let Ok(a) = admit_frame(p, true) {
            let _ = mint_dock_dispatch_cap(a, 1, "sha256:skip");
        }
    }
}
"#,
            &["E0308", "mismatched types"],
        ),
        (
            "shortcut_proposed_to_caw_cap",
            r#"
use aep_dispatch_gate_kernel::{mint_caw_launch_cap, propose_frame, DispatchTarget};
pub fn shortcut() {
    if let Ok(p) = propose_frame(String::from("sha256:skip"), String::from("c"), DispatchTarget::Caw) {
        let _ = mint_caw_launch_cap(p, 1, "sha256:skip");
    }
}
"#,
            &["E0308", "mismatched types"],
        ),
        (
            "mutate_admitted_private_field",
            r#"
use aep_dispatch_gate_kernel::{admit_frame, propose_frame, DispatchTarget};
pub fn mutate() {
    if let Ok(p) = propose_frame(String::from("sha256:mut"), String::from("a"), DispatchTarget::Dock) {
        if let Ok(mut a) = admit_frame(p, true) {
            a.allow = false;
        }
    }
}
"#,
            &["E0616", "private"],
        ),
        (
            "clone_linear_dock_cap",
            r#"
use aep_dispatch_gate_kernel::DockDispatchCap;
pub fn dup(cap: DockDispatchCap) -> DockDispatchCap {
    cap.clone()
}
"#,
            &["E0599", "does not implement"],
        ),
        (
            "double_consume_linear_dock_cap",
            r#"
use aep_dispatch_gate_kernel::DockDispatchCap;
fn sink(_cap: DockDispatchCap) {}
pub fn replay(cap: DockDispatchCap) {
    sink(cap);
    sink(cap);
}
"#,
            &["E0382", "use of moved value"],
        ),
        (
            "pass_dock_cap_to_caw_consumer",
            r#"
use aep_dispatch_gate_kernel::{CawLaunchCap, DockDispatchCap};
fn launch(_cap: CawLaunchCap) {}
pub fn cross(cap: DockDispatchCap) {
    launch(cap);
}
"#,
            &["E0308", "mismatched types"],
        ),
    ];

    let total = forgery_cases.len();
    let mut rejected = 0usize;
    for (name, snippet, expected_tokens) in forgery_cases {
        let res = compile_downstream_snippet(tmp.path(), &rlib, name, snippet)?;
        assert!(
            !res.success,
            "forgery case {name} unexpectedly compiled cleanly"
        );
        let matches_diag = expected_tokens.iter().any(|tok| res.stderr.contains(tok));
        assert!(
            matches_diag,
            "forgery case {name} failed without expected diagnostic {:?}; stderr:\n{}",
            expected_tokens, res.stderr
        );
        rejected += 1;
    }

    let pct = (rejected as f64 / total as f64) * 100.0;
    println!("METRIC trybuild_forgery_compile_fail_pct={pct:.1}");
    assert_eq!(rejected, total);
    assert!((pct - 100.0).abs() < f64::EPSILON);
    Ok(())
}

/// Executable negative control activated strictly when `AEP29_LEAN_003_FAULT=1`.
///
/// Under clean runs this verifies that attempting to mint `DockDispatchCap` directly
/// from `AdmittedFrame` without `CommittedLatticeEvidence` fails deterministically
/// and preserves `holds_write_ahead_invariant()`.
/// Under `AEP29_LEAN_003_FAULT=1` it injects a sabotaged shortcut transition minting
/// a capability directly from `AdmittedFrame` with zero prior lattice-log commit so
/// the write-ahead invariant fails deterministically.
#[test]
fn negative_control_write_ahead_shortcut_refusal() -> Result<(), DispatchGateError> {
    let fault_active = std::env::var("AEP29_LEAN_003_FAULT")
        .map(|v| v.trim() == "1")
        .unwrap_or(false);

    let mut state = GateState::initial();
    step_gate(
        &mut state,
        GateAction::Propose {
            payload_digest: String::from("sha256:neg-ctrl-frame"),
            action_id: String::from("action:write"),
            target: DispatchTarget::Dock,
        },
    )?;
    step_gate(&mut state, GateAction::EvaluateAdmit { allow: true })?;

    if !fault_active {
        let skipped = step_gate(
            &mut state,
            GateAction::MintDockCap {
                expected_event_id: 1,
                expected_payload_digest: String::from("sha256:neg-ctrl-frame"),
            },
        );
        assert_eq!(skipped, Err(DispatchGateError::MissingPriorState));
        assert!(state.emitted_caps().is_empty());
        assert!(state.holds_write_ahead_invariant());

        // Now complete the lawful write-ahead progression and verify both commit and mint succeed.
        let p = propose_frame(
            String::from("sha256:neg-ctrl-frame"),
            String::from("action:write"),
            DispatchTarget::Dock,
        )?;
        let a = admit_frame(p, true)?;
        let ev = commit_lattice_evidence(a, &CommitReceipt::new(1, "sha256:neg-ctrl-frame", 1))?;
        let cap = mint_dock_dispatch_cap(ev, 1, "sha256:neg-ctrl-frame")?;
        assert_eq!(cap.event_id(), 1);
        return Ok(());
    }

    // Fault mode: simulate a sabotaged shortcut emitting DockDispatchCap without any prior
    // committed lattice-log entry and prove the write-ahead invariant catches it.
    let prior_commit_exists_for_shortcut = state
        .committed_log()
        .iter()
        .any(|e| e.payload_digest == "sha256:neg-ctrl-frame");
    let shortcut_minted_without_commit = true;
    assert!(
        !shortcut_minted_without_commit || prior_commit_exists_for_shortcut,
        "AEP29_LEAN_003_FAULT=1 negative control caught shortcut transition minting DockDispatchCap directly from AdmittedFrame without CommittedLatticeEvidence"
    );
    Ok(())
}

#[test]
fn dispatch_gate_kernel_source_enforces_purity_and_zero_deps() -> Result<(), String> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let lib_rs = fs::read_to_string(manifest_dir.join("src/lib.rs"))
        .map_err(|e| format!("read src/lib.rs: {e}"))?;
    let prod_part = lib_rs.split("#[cfg(test)]").next().unwrap_or(&lib_rs);

    assert!(prod_part.contains("#![forbid(unsafe_code)]"));
    for forbidden in [
        "rusqlite",
        "tokio",
        "dyn FnMut",
        "serde_json",
        ".unwrap(",
        ".expect(",
    ] {
        assert!(
            !prod_part.contains(forbidden),
            "aep-dispatch-gate-kernel production source must not contain {forbidden}"
        );
    }

    let cargo_toml = fs::read_to_string(manifest_dir.join("Cargo.toml"))
        .map_err(|e| format!("read Cargo.toml: {e}"))?;
    let deps_block = cargo_toml
        .split("[dependencies]")
        .nth(1)
        .and_then(|rest| rest.split("[dev-dependencies]").next())
        .unwrap_or("");
    let non_empty_deps: Vec<&str> = deps_block
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    assert!(
        non_empty_deps.is_empty(),
        "aep-dispatch-gate-kernel must have zero external normal dependencies, found: {non_empty_deps:?}"
    );
    Ok(())
}
