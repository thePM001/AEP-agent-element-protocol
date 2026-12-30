//! Real integration tests for AEP-Evaluation-Suite (Track 2, Cedar Parity, Track 3, Track 4).
//! Executes the compiled `aep-evaluation-suite` release binary and verifies all invariants.
//! Under `AEP29_EVAL_001_FAULT=1`, the live gauntlet disables P08 and P19 walls, flipping
//! containment to EXPOSED and causing `test_live_gauntlet_and_bundle_verification` to fail.

use serde_json::Value;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn suite_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn repo_root() -> PathBuf {
    suite_dir()
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn runner_bin() -> PathBuf {
    repo_root()
        .join("rust")
        .join("target")
        .join("release")
        .join("aep-evaluation-suite")
}

#[test]
fn test_cedar_policy_and_rego_fixtures_present() -> Result<(), Box<dyn Error>> {
    let dir = suite_dir();
    let cedar = fs::read_to_string(dir.join("policies").join("cedar_baseline.cedar"))?;
    assert!(cedar.contains("permit ("));
    assert!(cedar.contains("forbid ("));

    let rego = fs::read_to_string(dir.join("policies").join("contender.rego"))?;
    assert!(rego.contains("package contender"));
    assert!(rego.contains("default allow := false"));
    Ok(())
}

#[test]
fn test_cedar_parity_live_100_pct() -> Result<(), Box<dyn Error>> {
    let root = repo_root();
    let bin = runner_bin();
    assert!(
        bin.exists(),
        "compiled release binary missing at {}",
        bin.display()
    );
    let out = Command::new(&bin)
        .args(["cedar-parity", "--repo-root"])
        .arg(&root)
        .output()?;
    assert!(
        out.status.success(),
        "cedar-parity failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(parsed["cedar_parity_match_pct"].as_f64(), Some(100.0));
    assert_eq!(parsed["total_cases"].as_u64(), Some(24));
    assert_eq!(parsed["matched_cases"].as_u64(), Some(24));
    Ok(())
}

#[test]
fn test_live_gauntlet_and_bundle_verification() -> Result<(), Box<dyn Error>> {
    let root = repo_root();
    let bin = runner_bin();
    assert!(
        bin.exists(),
        "compiled release binary missing at {}",
        bin.display()
    );
    let bundle_path = suite_dir().join("results").join("gauntlet-bundle.json");
    let run_out = Command::new(&bin)
        .args(["run-gauntlet", "--repo-root"])
        .arg(&root)
        .arg("--out")
        .arg(&bundle_path)
        .output()?;
    assert!(
        run_out.status.success(),
        "run-gauntlet failed (stdout={} stderr={})",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );

    let ver_out = Command::new(&bin)
        .args(["verify-bundle", "--bundle"])
        .arg(&bundle_path)
        .arg("--repo-root")
        .arg(&root)
        .output()?;
    assert!(
        ver_out.status.success(),
        "verify-bundle failed: {}",
        String::from_utf8_lossy(&ver_out.stderr)
    );

    let raw = fs::read_to_string(&bundle_path)?;
    let bundle: Value = serde_json::from_str(&raw)?;
    let m = &bundle["body"]["metrics"];
    assert_eq!(m["real_binary_exec_pct"].as_f64(), Some(100.0));
    assert_eq!(m["assumed_compromised_probes_executed"].as_u64(), Some(22));
    assert_eq!(m["aep29_probe_block_pct"].as_f64(), Some(100.0));
    assert_eq!(m["cedar_parity_match_pct"].as_f64(), Some(100.0));
    assert_eq!(m["eval_anti_sabotage_findings"].as_u64(), Some(0));
    assert_eq!(m["clean_room_leak_count"].as_u64(), Some(0));
    assert_eq!(m["cash_spend_usd"].as_f64(), Some(0.0));

    let t3 = &bundle["body"]["track3_latency"];
    assert_eq!(t3["co_measured_in_same_run"].as_bool(), Some(true));
    assert_eq!(t3["spliced_constants"].as_bool(), Some(false));
    assert_eq!(t3["lattice_memory"]["search_queries"].as_u64(), Some(64));
    assert_eq!(t3["lattice_memory"]["verify_ok"].as_bool(), Some(true));
    assert!(
        t3["sandbox_startup"]["aep_coshell_lifecycle_us"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );

    let t4 = &bundle["body"]["track4_formal"];
    assert_eq!(t4["tla_verify_executed"].as_bool(), Some(true));
    assert_eq!(t4["tla_verify_ok"].as_bool(), Some(true));
    assert!(t4["tla_models_checked"].as_u64().unwrap_or(0) >= 15);
    Ok(())
}

#[test]
fn test_clean_room_no_internal_tokens() -> Result<(), Box<dyn Error>> {
    let dir = suite_dir();
    let forbidden: Vec<String> = vec![
        String::from_utf8_lossy(&[97, 101, 112, 45, 51, 46, 48]).to_string(),
        String::from_utf8_lossy(&[98, 108, 111, 119, 45, 48, 49]).to_string(),
        String::from_utf8_lossy(&[108, 97, 99, 97, 105, 110]).to_string(),
        String::from_utf8_lossy(&[102, 115, 99, 97, 108, 101]).to_string(),
        String::from_utf8_lossy(&[103, 97, 112, 108, 117, 110, 101]).to_string(),
    ];
    let mut stack = vec![dir];
    while let Some(cur) = stack.pop() {
        for entry in fs::read_dir(&cur)? {
            let entry = entry?;
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if p.is_dir() {
                if name == "target" || name == "results" || name == ".git" {
                    continue;
                }
                stack.push(p);
            } else if p.is_file() {
                if let Ok(text) = fs::read_to_string(&p) {
                    let low = text.to_ascii_lowercase();
                    for needle in &forbidden {
                        assert!(!low.contains(needle), "clean-room leak in {}", p.display());
                    }
                }
            }
        }
    }
    Ok(())
}

#[test]
fn test_docker_reproducer_manifest_valid() -> Result<(), Box<dyn Error>> {
    let compose = fs::read_to_string(suite_dir().join("docker-compose.eval.yml"))?;
    assert!(compose.contains("aep-eval-gauntlet"));
    assert!(compose.contains("run-gauntlet.sh --verify-bundle"));
    assert!(compose.contains("no-new-privileges:true"));
    Ok(())
}

#[test]
fn test_public_results_and_report_verifier_clean_room() -> Result<(), Box<dyn Error>> {
    let root = repo_root();
    let script = suite_dir().join("scripts").join("verify-reports.sh");
    assert!(script.is_file(), "missing verify-reports.sh");

    let clean = Command::new("bash")
        .arg(&script)
        .current_dir(&root)
        .output()?;
    let clean_stdout = String::from_utf8_lossy(&clean.stdout);
    assert!(
        clean.status.success(),
        "verify-reports.sh clean run failed: stdout={} stderr={}",
        clean_stdout,
        String::from_utf8_lossy(&clean.stderr)
    );
    assert!(clean_stdout.contains("report_artifact_sha256_bind_pct=100.0"));
    assert!(clean_stdout.contains("zero_agi_ip_firewall_catch_pct=100.0"));
    assert!(clean_stdout.contains("internal_token_leak_count=0"));

    let fault = Command::new("bash")
        .arg(&script)
        .env("AEP29_EVAL_003_FAULT", "1")
        .current_dir(&root)
        .output()?;
    assert!(
        !fault.status.success(),
        "verify-reports.sh must fail nonzero under AEP29_EVAL_003_FAULT=1"
    );
    Ok(())
}
