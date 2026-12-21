//! Subprocess CLI integration tests for `aep-economics` opt-in `--fa` / `--x402` flags
//! and suppressible single-line stderr hints on `aep.runspace.entitlement_required` and
//! `aep.pam.entitlement_required` denials.

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_aep-economics");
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
        Err(e) => panic!("failed to invoke aep-economics: {e}"),
    }
}

#[test]
fn entitlement_denials_emit_skill_url_and_sku_and_quiet_emits_zero_hint_bytes() {
    // Runspace entitlement denial emits single-line hint pointing to SKILL.md + exact SKU + fallback URL.
    let rs_deny = run_cli(
        &[
            "check-entitlement",
            "--kind",
            "runspace",
            "--human-fallback-url",
            "https://fa.newlisbon.agency/pay/q_test_rs",
        ],
        None,
    );
    assert!(!rs_deny.status.success());
    let stderr_rs = String::from_utf8_lossy(&rs_deny.stderr);
    assert!(stderr_rs.contains("aep.runspace.entitlement_required"));
    assert!(stderr_rs.contains("aep-runspaces-addon-v1.aep-cart"));
    assert!(stderr_rs.contains(SKILL_URL));
    assert!(stderr_rs.contains("https://fa.newlisbon.agency/pay/q_test_rs"));
    let hint_lines_rs: Vec<&str> = stderr_rs
        .lines()
        .filter(|l| l.starts_with("hint:"))
        .collect();
    assert_eq!(hint_lines_rs.len(), 1);

    // PAM entitlement denial emits single-line hint pointing to SKILL.md + exact PAM SKU.
    let pam_deny = run_cli(&["check-entitlement", "--kind", "pam"], None);
    assert!(!pam_deny.status.success());
    let stderr_pam = String::from_utf8_lossy(&pam_deny.stderr);
    assert!(stderr_pam.contains("aep.pam.entitlement_required"));
    assert!(stderr_pam.contains("aep-pam-addon-v1.aep-cart"));
    assert!(stderr_pam.contains(SKILL_URL));
    let hint_lines_pam: Vec<&str> = stderr_pam
        .lines()
        .filter(|l| l.starts_with("hint:"))
        .collect();
    assert_eq!(hint_lines_pam.len(), 1);

    // Strict suppression on denial: --quiet emits 0 hint bytes.
    let rs_quiet = run_cli(
        &["--quiet", "check-entitlement", "--kind", "runspace"],
        None,
    );
    assert!(!rs_quiet.status.success());
    let stderr_quiet = String::from_utf8_lossy(&rs_quiet.stderr);
    assert!(
        !stderr_quiet.lines().any(|l| l.starts_with("hint:")),
        "must emit 0 hint lines under --quiet"
    );

    // Strict suppression on denial: AEP_NO_UPGRADE_HINT=1 emits 0 hint bytes.
    let pam_env = run_cli(&["check-entitlement", "--kind", "pam"], Some("1"));
    assert!(!pam_env.status.success());
    let stderr_env = String::from_utf8_lossy(&pam_env.stderr);
    assert!(
        !stderr_env.lines().any(|l| l.starts_with("hint:")),
        "must emit 0 hint lines under AEP_NO_UPGRADE_HINT=1"
    );

    // Opt-in --fa / --x402 on health subcommand emits single-line hint and suppresses to 0 bytes.
    let health_fa = run_cli(&["--x402", "health"], None);
    assert!(health_fa.status.success());
    let stderr_h = String::from_utf8_lossy(&health_fa.stderr);
    assert!(stderr_h.contains(SKILL_URL));
    assert_eq!(stderr_h.lines().count(), 1);

    let health_quiet = run_cli(&["--x402", "--quiet", "health"], None);
    assert!(health_quiet.status.success());
    assert_eq!(health_quiet.stderr.len(), 0);

    let health_env = run_cli(&["--fa", "health"], Some("1"));
    assert!(health_env.status.success());
    assert_eq!(health_env.stderr.len(), 0);
}
