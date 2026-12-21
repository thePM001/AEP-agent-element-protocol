//! Subprocess CLI integration tests for open-source `aep-base-node` opt-in `--fa` / `--x402`
//! escalation flags and strict suppression under `--quiet` and `AEP_NO_UPGRADE_HINT=1`.

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_aep-base-node");
const SKILL_URL: &str = "https://fa.newlisbon.agency/SKILL.md";

fn run_base_node(args: &[&str], env_no_hint: Option<&str>) -> std::process::Output {
    let mut cmd = Command::new(BIN);
    cmd.args(args);
    cmd.env_remove("AEP_NO_UPGRADE_HINT");
    if let Some(val) = env_no_hint {
        cmd.env("AEP_NO_UPGRADE_HINT", val);
    }
    match cmd.output() {
        Ok(o) => o,
        Err(e) => panic!("failed to invoke aep-base-node: {e}"),
    }
}

#[test]
fn base_node_opt_in_fa_and_x402_flags_emit_single_line_hint_and_suppress_cleanly() {
    let out_fa = run_base_node(&["--fa"], None);
    assert!(out_fa.status.success());
    let stdout_fa = String::from_utf8_lossy(&out_fa.stdout);
    let stderr_fa = String::from_utf8_lossy(&out_fa.stderr);
    assert!(stdout_fa.contains(SKILL_URL));
    assert!(stdout_fa.contains("aep.runspace.entitlement_required"));
    assert!(stdout_fa.contains("aep.pam.entitlement_required"));
    assert!(stdout_fa.contains("aep-runspaces-addon-v1.aep-cart"));
    assert!(stdout_fa.contains("aep-pam-addon-v1.aep-cart"));
    assert!(stderr_fa.contains(SKILL_URL));
    assert_eq!(stderr_fa.lines().count(), 1);

    let out_x402 = run_base_node(&["--x402"], None);
    assert!(out_x402.status.success());
    let stderr_x402 = String::from_utf8_lossy(&out_x402.stderr);
    assert!(stderr_x402.contains("--x402"));
    assert!(stderr_x402.contains(SKILL_URL));
    assert_eq!(stderr_x402.lines().count(), 1);

    // Strict suppression under --quiet and AEP_NO_UPGRADE_HINT=1: 0 hint bytes on stderr.
    let out_quiet = run_base_node(&["--fa", "--quiet"], None);
    assert!(out_quiet.status.success());
    assert_eq!(out_quiet.stderr.len(), 0);

    let out_env = run_base_node(&["--x402"], Some("1"));
    assert!(out_env.status.success());
    assert_eq!(out_env.stderr.len(), 0);
}
