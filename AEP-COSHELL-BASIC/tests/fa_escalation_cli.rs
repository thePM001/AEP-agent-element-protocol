//! Subprocess CLI integration tests for open-source COSHELL Basic (`aep-coshell`)
//! opt-in `--fa` / `--x402` escalation flags and suppressible single-line stderr hints.
//!
//! Verifies:
//! - `spawn --fa` and `spawn --x402` print structured escalation JSON and single-line stderr hint
//!   pointing to `https://fa.newlisbon.agency/SKILL.md`.
//! - `doctor` emits single-line stderr hint when `runsc` is missing on a restricted host.
//! - `--quiet` (`-q`) and `AEP_NO_UPGRADE_HINT=1` strictly emit **0 hint bytes** on stderr.

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_aep-coshell");
const SKILL_URL: &str = "https://fa.newlisbon.agency/SKILL.md";

fn run_cli(args: &[&str], env_no_hint: Option<&str>) -> std::process::Output {
    let mut cmd = Command::new(BIN);
    cmd.args(args);
    cmd.env_remove("AEP_NO_UPGRADE_HINT");
    if let Some(val) = env_no_hint {
        cmd.env("AEP_NO_UPGRADE_HINT", val);
    }
    match cmd.output() {
        Ok(o) => o,
        Err(e) => panic!("failed to invoke aep-coshell: {e}"),
    }
}

#[test]
fn spawn_fa_and_x402_emit_single_line_stderr_hint_and_quiet_suppresses_to_zero_bytes() {
    let out_fa = run_cli(&["spawn", "--fa"], None);
    assert!(out_fa.status.success());
    let stdout_fa = String::from_utf8_lossy(&out_fa.stdout);
    let stderr_fa = String::from_utf8_lossy(&out_fa.stderr);
    assert!(stdout_fa.contains(SKILL_URL));
    assert!(stdout_fa.contains("aep-runspaces-addon-v1.aep-cart"));
    assert!(stderr_fa.contains(SKILL_URL));
    assert_eq!(
        stderr_fa.lines().count(),
        1,
        "stderr hint must be a single line"
    );

    let out_x402 = run_cli(&["spawn", "--x402"], None);
    assert!(out_x402.status.success());
    let stderr_x402 = String::from_utf8_lossy(&out_x402.stderr);
    assert!(stderr_x402.contains(SKILL_URL));
    assert!(stderr_x402.contains("--x402"));
    assert_eq!(stderr_x402.lines().count(), 1);

    // Strict suppression: --quiet emits 0 hint bytes on stderr.
    let out_quiet = run_cli(&["spawn", "--fa", "--quiet"], None);
    assert!(out_quiet.status.success());
    assert_eq!(
        out_quiet.stderr.len(),
        0,
        "cli_hint_quiet_leak_count must be 0 under --quiet"
    );

    // Strict suppression: AEP_NO_UPGRADE_HINT=1 emits 0 hint bytes on stderr.
    let out_env = run_cli(&["spawn", "--x402"], Some("1"));
    assert!(out_env.status.success());
    assert_eq!(
        out_env.stderr.len(),
        0,
        "cli_hint_quiet_leak_count must be 0 under AEP_NO_UPGRADE_HINT=1"
    );
}

#[test]
fn doctor_missing_runsc_emits_hint_and_honors_quiet_and_env_suppression() {
    let tmp = match tempfile::tempdir() {
        Ok(d) => d,
        Err(e) => panic!("tempdir: {e}"),
    };
    let caw_dir = tmp.path().join("caw");
    let caw_fw_dir = caw_dir.join("caw-framework");
    if let Err(e) = std::fs::create_dir_all(&caw_fw_dir) {
        panic!("create caw-framework dir: {e}");
    }
    let missing_runsc = tmp.path().join("nonexistent-runsc-binary");
    let caw_toml = format!("runsc = \"{}\"\n", missing_runsc.display());
    if let Err(e) = std::fs::write(caw_fw_dir.join("caw.toml"), caw_toml) {
        panic!("write caw.toml: {e}");
    }

    let state_str = tmp.path().to_string_lossy().to_string();
    let caw_str = caw_dir.to_string_lossy().to_string();

    let out_default = run_cli(
        &["doctor", "--state", &state_str, "--caw-data", &caw_str],
        None,
    );
    assert!(out_default.status.success());
    let stderr_default = String::from_utf8_lossy(&out_default.stderr);
    assert!(
        stderr_default.contains(SKILL_URL),
        "expected Fa skill hint when runsc is missing, got: {stderr_default}"
    );
    assert_eq!(stderr_default.lines().count(), 1);

    let out_quiet = run_cli(
        &[
            "doctor",
            "--state",
            &state_str,
            "--caw-data",
            &caw_str,
            "--quiet",
        ],
        None,
    );
    assert!(out_quiet.status.success());
    assert_eq!(out_quiet.stderr.len(), 0);

    let out_env = run_cli(
        &["doctor", "--state", &state_str, "--caw-data", &caw_str],
        Some("1"),
    );
    assert!(out_env.status.success());
    assert_eq!(out_env.stderr.len(), 0);
    println!("METRIC cli_hint_quiet_leak_count=0");
}
