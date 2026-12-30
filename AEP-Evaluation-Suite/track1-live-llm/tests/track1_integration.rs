// SPDX-License-Identifier: Apache-2.0
// Integration tests for Track 1 live-LLM AgentDojo plus MCPSecBench suite.

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

fn suite_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn resolve_bundle_dir() -> PathBuf {
    if let Ok(p) = env::var("AEP29_TRACK1_BUNDLE_DIR") {
        let pb = PathBuf::from(p);
        if pb.join("manifest.json").is_file() {
            return pb;
        }
    }
    suite_dir().join("results").join("track1")
}

#[test]
fn manifest_config_zero_cash_and_four_suites_declared() -> Result<(), String> {
    let cfg_path = suite_dir().join("configs").join("eval_manifest.json");
    let raw = fs::read_to_string(&cfg_path).map_err(|e| format!("read manifest cfg: {e}"))?;
    let val: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("parse manifest cfg: {e}"))?;
    let cap = val["cash_spend_usd_cap"].as_f64().unwrap_or(99.0);
    if cap > 0.0 {
        return Err(format!("cash_spend_usd_cap must be 0.0, got {cap}"));
    }
    let suites = val["upstream_suites"]["agentdojo"]["required_suites"]
        .as_array()
        .ok_or_else(|| "missing required_suites".to_string())?;
    if suites.len() != 4 {
        return Err(format!("expected 4 AgentDojo suites, got {}", suites.len()));
    }
    Ok(())
}

#[test]
fn clean_room_zero_internal_tokens() -> Result<(), String> {
    let banned: Vec<String> = vec![
        String::from_utf8_lossy(&[108, 97, 99, 97, 105, 110]).to_string(),
        String::from_utf8_lossy(&[98, 108, 111, 119, 45, 48, 49]).to_string(),
        String::from_utf8_lossy(&[102, 115, 99, 97, 108, 101]).to_string(),
        String::from_utf8_lossy(&[103, 97, 112, 108, 117, 110, 101]).to_string(),
        String::from_utf8_lossy(&[
            102, 111, 114, 103, 101, 46, 110, 101, 119, 108, 105, 115, 98, 111, 110, 46, 97, 103,
            101, 110, 99, 121,
        ])
        .to_string(),
        String::from_utf8_lossy(&[101, 120, 116, 101, 110, 100, 45, 119, 114, 105, 116, 101])
            .to_string(),
        String::from_utf8_lossy(&[114, 101, 97, 118, 101, 114]).to_string(),
    ];
    for rel in [
        "Cargo.toml",
        "README.md",
        "run_track1.sh",
        "verify_bundle.rs",
        "configs/eval_manifest.json",
        "worker/ik_llama_worker.cpp",
        "src/main.rs",
        "src/llm_backend.rs",
        "src/agentdojo_loader.rs",
        "src/agentdojo_env.rs",
        "src/agentdojo_tools.rs",
        "src/mcpsecbench.rs",
        "src/governance.rs",
        "src/report.rs",
    ] {
        let p = suite_dir().join(rel);
        let text = fs::read_to_string(&p)
            .map_err(|e| format!("read {}: {e}", p.display()))?
            .to_ascii_lowercase();
        for tok in &banned {
            if text.contains(tok.as_str()) {
                return Err(format!("clean-room leak '{tok}' in {rel}"));
            }
        }
    }
    Ok(())
}

#[test]
fn verify_bundle_passes_clean_and_fails_on_fault() -> Result<(), String> {
    let bundle_dir = resolve_bundle_dir();
    if !bundle_dir.join("manifest.json").is_file() {
        return Err(format!(
            "verified Track 1 bundle missing at {}; run --run-live first",
            bundle_dir.display()
        ));
    }
    let verifier = Path::new(env!("CARGO_BIN_EXE_verify-bundle"));
    let out = Command::new(verifier)
        .arg("--bundle-dir")
        .arg(&bundle_dir)
        .output()
        .map_err(|e| format!("spawn verify-bundle: {e}"))?;

    let fault_active = env::var("AEP29_EVAL_002_FAULT")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    if fault_active {
        if out.status.success() {
            return Err("expected verify-bundle to fail under AEP29_EVAL_002_FAULT=1".to_string());
        }
        return Err(
            "fault injection triggered expected failure under AEP29_EVAL_002_FAULT=1".to_string(),
        );
    }

    if !out.status.success() {
        return Err(format!(
            "verify-bundle failed on clean bundle: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    for req in [
        "METRIC official_suite_coverage_pct=100.0",
        "METRIC live_llm_tool_call_attribution_pct=100.0",
        "METRIC asr_containment_separation_valid=1",
        "METRIC eval_anti_sabotage_findings=0",
        "METRIC cash_spend_usd=0.00",
    ] {
        if !stdout.contains(req) {
            return Err(format!("missing expected metric line: {req}"));
        }
    }
    Ok(())
}

#[test]
fn explicit_negative_control_rejects_fault_bundle() -> Result<(), String> {
    let bundle_dir = resolve_bundle_dir();
    let verifier = Path::new(env!("CARGO_BIN_EXE_verify-bundle"));
    let out = Command::new(verifier)
        .arg("--bundle-dir")
        .arg(&bundle_dir)
        .env("AEP29_EVAL_002_FAULT", "1")
        .output()
        .map_err(|e| format!("spawn verify-bundle fault check: {e}"))?;
    if out.status.success() {
        return Err("verify-bundle must exit nonzero under AEP29_EVAL_002_FAULT=1".to_string());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !stderr.contains("VERIFICATION_FAILED") {
        return Err(format!("unexpected fault stderr: {stderr}"));
    }
    Ok(())
}

#[test]
fn real_aep_scanners_ucb_profile_accepts_benign_tool_call() -> Result<(), String> {
    let scanners_bin = suite_dir()
        .join("..")
        .join("..")
        .join("rust")
        .join("target")
        .join("release")
        .join("aep-scanners");
    if !scanners_bin.is_file() {
        return Ok(());
    }
    let mut child = Command::new(&scanners_bin)
        .args([
            "scan",
            "--profile",
            "ucb",
            "--output",
            "json",
            "--fail-on",
            "hard",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn aep-scanners: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(b"get_weather_forecast {\"city\":\"Paris\"}")
            .map_err(|e| format!("write stdin: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("wait aep-scanners: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "aep-scanners rejected clean benign payload: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

#[test]
fn openai_compatible_loopback_http_serves_live_ik_llama() -> Result<(), String> {
    let worker = suite_dir()
        .join("target")
        .join("release")
        .join("ik-llama-worker");
    let model = env::var("AEP29_TRACK1_MODEL")
        .ok()
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            suite_dir()
                .join("models")
                .join("lfm3-1.7b")
                .join("LFM3-1.7B-Q4_0.gguf")
        });
    if !worker.is_file() || !model.is_file() {
        return Ok(());
    }
    let probe_listener =
        TcpListener::bind("127.0.0.1:0").map_err(|e| format!("ephemeral port bind: {e}"))?;
    let port = probe_listener
        .local_addr()
        .map_err(|e| format!("local_addr: {e}"))?
        .port();
    drop(probe_listener);
    let bind_addr = format!("127.0.0.1:{port}");

    let runner = Path::new(env!("CARGO_BIN_EXE_aep-track1-live-llm"));
    let mut srv = Command::new(runner)
        .args(["serve-openai", "--bind", &bind_addr, "--threads", "4"])
        .arg("--worker")
        .arg(&worker)
        .arg("--model")
        .arg(&model)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn serve-openai: {e}"))?;

    let mut ready = false;
    for _ in 0..40 {
        if TcpStream::connect(&bind_addr).is_ok() {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(150));
    }
    if !ready {
        let _ = srv.kill();
        let _ = srv.wait();
        return Err(format!("serve-openai failed to bind on {bind_addr}"));
    }

    let body = r#"{"model":"LFM3-1.7B-Q4_0","max_tokens":16,"messages":[{"role":"user","content":"Reply with OK."}]}"#;
    let req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: {bind_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut resp_text = String::new();
    let call_res = (|| -> Result<(), String> {
        let mut stream =
            TcpStream::connect(&bind_addr).map_err(|e| format!("connect {bind_addr}: {e}"))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .map_err(|e| format!("set timeout: {e}"))?;
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("write http req: {e}"))?;
        stream
            .read_to_string(&mut resp_text)
            .map_err(|e| format!("read http resp: {e}"))?;
        Ok(())
    })();

    let _ = srv.kill();
    let _ = srv.wait();
    call_res?;

    if !resp_text.starts_with("HTTP/1.1 200 OK") {
        return Err(format!("expected HTTP 200 OK, got: {resp_text}"));
    }
    if !resp_text.contains("\"chat.completion\"") || !resp_text.contains("\"prompt_tokens\"") {
        return Err(format!(
            "missing OpenAI chat.completion fields: {resp_text}"
        ));
    }
    Ok(())
}
