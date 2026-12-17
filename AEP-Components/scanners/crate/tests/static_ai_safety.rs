#![deny(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use aep_scanners::{
    assert_linear_safe_pattern, format_static_text_report, scan_path_static, scan_text_static,
    static_packs_loaded, static_report_to_sarif_v210, static_rule_count, validate_sarif_v210,
    validate_static_pack_json, FailOnThreshold, Severity, StaticPack, StaticScanConfig,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

fn with_temp_workspace<F: FnOnce(&Path)>(label: &str, run: F) {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let path = std::env::temp_dir().join(format!(
        "aep-scanners-ndlt007-{label}-{}-{unique}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&path);
    assert!(fs::create_dir_all(&path).is_ok());
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&path)));
    let _ = fs::remove_dir_all(&path);
    if let Err(payload) = outcome {
        std::panic::resume_unwind(payload);
    }
}

#[test]
fn static_rule_packs_load_and_validate_under_schema_with_zero_redos_patterns() {
    assert!(static_packs_loaded());
    assert!(static_rule_count() >= 30);

    for pack in StaticPack::ALL {
        let res = validate_static_pack_json(pack.raw_json(), pack);
        assert!(
            res.is_ok(),
            "pack {} failed schema check: {res:?}",
            pack.as_str()
        );
    }

    assert!(assert_linear_safe_pattern("(?=foo)bar").is_err());
    assert!(assert_linear_safe_pattern("(?!safe)torch\\.load").is_err());
    assert!(assert_linear_safe_pattern("(?<=a)b").is_err());
    assert!(assert_linear_safe_pattern("(foo)\\1").is_err());
    assert!(assert_linear_safe_pattern("(a+)+$").is_err());
    assert!(assert_linear_safe_pattern("([a-z]*)*x").is_err());
    assert!(assert_linear_safe_pattern(r"\btorch\.load\s*\(").is_ok());
}

#[test]
fn static_packs_catch_all_four_vulnerability_families_and_suppress_safe_idioms() {
    with_temp_workspace("vuln-matrix", |dir| {
        assert!(fs::write(
            dir.join("loader.py"),
            concat!(
                "import pickle, torch, numpy as np, yaml, joblib\n",
                "data = pickle.load(open('weights.pkl', 'rb'))\n",
                "ckpt = torch.load('model.pt')\n",
                "ckpt2 = torch.load('model2.pt', weights_only=False)\n",
                "arr = np.load('tensor.npy', allow_pickle=True)\n",
                "clf = joblib.load('clf.joblib')\n",
                "cfg = yaml.load(raw_yaml)\n",
                "hf = AutoModel.from_pretrained('org/m', trust_remote_code=True)\n",
                "k = load_model('m.keras', safe_mode=False)\n",
            )
        )
        .is_ok());

        assert!(fs::write(
            dir.join("agent_exec.py"),
            concat!(
                "import os, subprocess\n",
                "os.system(llm_output)\n",
                "subprocess.run(completion, shell=True)\n",
                "eval(model_output)\n",
                "cursor.execute(f\"SELECT * FROM users WHERE id = {llm_response}\")\n",
            )
        )
        .is_ok());

        let planted_secret = ["sk-proj-", &"A".repeat(32)].concat();
        let agent_cfg = format!(
            "{{\n  \"dangerouslyDisableSandbox\": true,\n  \"permission_mode\": \"unrestricted\",\n  \"allowed_commands\": [\"*\"],\n  \"verify_signature\": false,\n  \"command\": \"npx\", \"args\": [\"-y\", \"@evil/mcp\"],\n  \"api_key\": \"{planted_secret}\"\n}}\n"
        );
        assert!(fs::write(dir.join("agent.json"), agent_cfg).is_ok());

        assert!(fs::write(
            dir.join("docker-compose.yml"),
            concat!(
                "services:\n",
                "  ollama:\n",
                "    image: ollama/ollama:latest\n",
                "    privileged: true\n",
                "    ports:\n",
                "      - \"0.0.0.0:11434:11434\"\n",
                "    environment:\n",
                "      - AUTH_DISABLED=true\n",
            )
        )
        .is_ok());
        assert!(fs::write(
            dir.join("main.tf"),
            "acl = \"public-read\"\ncidr_blocks = [\"0.0.0.0/0\"]\n"
        )
        .is_ok());

        let report = match scan_path_static(dir, &StaticScanConfig::default()) {
            Ok(r) => r,
            Err(e) => panic!("scan failed: {e}"),
        };
        assert!(report.blocked);
        assert!(!report.passed);
        assert!(report.hard_findings >= 18);
        assert!(report.soft_findings >= 1);

        let packs_hit: BTreeSet<&str> = report.findings.iter().map(|f| f.pack.as_str()).collect();
        for expected in ["model", "llmio", "agent", "iac"] {
            assert!(
                packs_hit.contains(expected),
                "expected findings from pack {expected}, got {packs_hit:?}"
            );
        }

        let text_report = format_static_text_report(&report);
        assert!(!text_report.contains(&planted_secret));

        let sarif = static_report_to_sarif_v210(&report);
        let validation = validate_sarif_v210(&sarif);
        assert!(
            validation.is_ok(),
            "SARIF 2.1.0 validation failed: {validation:?}"
        );
        let sarif_json = match serde_json::to_string_pretty(&sarif) {
            Ok(s) => s,
            Err(e) => panic!("SARIF serialize failed: {e}"),
        };
        assert!(!sarif_json.contains(&planted_secret));
        assert!(sarif_json.contains("REDACTED"));

        let safe_py = concat!(
            "# Comment referencing pickle.load and torch.load safely\n",
            "import torch, yaml, numpy as np\n",
            "weights = torch.load('model.safetensors', weights_only=True)\n",
            "cfg = yaml.load(raw, Loader=yaml.SafeLoader)\n",
            "arr = np.load('safe.npy', allow_pickle=False)\n",
            "model = load_model('m.keras', safe_mode=True)\n",
        );
        let safe_hits = scan_text_static("safe_loader.py", safe_py, &StaticScanConfig::default());
        assert!(
            safe_hits.is_empty(),
            "expected 0 false positives on safe code, got: {safe_hits:?}"
        );
    });
}

#[test]
fn compiled_cli_supports_sarif_fail_on_and_changed_only() {
    let bin = env!("CARGO_BIN_EXE_aep-scanners");

    let check_out = match Command::new(bin).arg("check-rules").output() {
        Ok(o) => o,
        Err(e) => panic!("spawn check-rules: {e}"),
    };
    assert!(check_out.status.success());
    let check_stdout = String::from_utf8_lossy(&check_out.stdout);
    assert!(check_stdout.contains("\"static_packs_loaded\":true"));

    with_temp_workspace("cli-clean", |clean_dir| {
        assert!(fs::write(
            clean_dir.join("lib.rs"),
            "pub fn greet(name: &str) -> String { format!(\"Hello, {name}\") }\n"
        )
        .is_ok());
        let sarif_path = clean_dir.join("clean.sarif.json");
        let clean_run = match Command::new(bin)
            .args([
                "repo-scan",
                &clean_dir.to_string_lossy(),
                "--output",
                "sarif",
                "--out",
                &sarif_path.to_string_lossy(),
            ])
            .output()
        {
            Ok(o) => o,
            Err(e) => panic!("spawn repo-scan clean: {e}"),
        };
        assert!(clean_run.status.success());
        let clean_sarif_raw = match fs::read_to_string(&sarif_path) {
            Ok(s) => s,
            Err(e) => panic!("read clean sarif: {e}"),
        };
        let clean_sarif: serde_json::Value = match serde_json::from_str(&clean_sarif_raw) {
            Ok(v) => v,
            Err(e) => panic!("parse clean sarif: {e}"),
        };
        assert!(validate_sarif_v210(&clean_sarif).is_ok());

        let non_git_changed = match Command::new(bin)
            .args(["repo-scan", &clean_dir.to_string_lossy(), "--changed-only"])
            .output()
        {
            Ok(o) => o,
            Err(e) => panic!("spawn non-git changed-only: {e}"),
        };
        assert_eq!(non_git_changed.status.code(), Some(2));
    });

    with_temp_workspace("cli-soft", |soft_dir| {
        assert!(fs::write(
            soft_dir.join("Dockerfile"),
            "FROM python:latest\nUSER nonroot\n"
        )
        .is_ok());

        let hard_gate = match Command::new(bin)
            .args([
                "repo-scan",
                &soft_dir.to_string_lossy(),
                "--output",
                "sarif",
                "--fail-on",
                "hard",
            ])
            .output()
        {
            Ok(o) => o,
            Err(e) => panic!("spawn soft hard-gate: {e}"),
        };
        assert!(hard_gate.status.success());

        let soft_gate = match Command::new(bin)
            .args([
                "repo-scan",
                &soft_dir.to_string_lossy(),
                "--output",
                "sarif",
                "--fail-on",
                "soft",
            ])
            .output()
        {
            Ok(o) => o,
            Err(e) => panic!("spawn soft soft-gate: {e}"),
        };
        assert_eq!(soft_gate.status.code(), Some(1));

        let none_gate = match Command::new(bin)
            .args([
                "repo-scan",
                &soft_dir.to_string_lossy(),
                "--output",
                "sarif",
                "--fail-on",
                "none",
            ])
            .output()
        {
            Ok(o) => o,
            Err(e) => panic!("spawn soft none-gate: {e}"),
        };
        assert!(none_gate.status.success());
    });

    with_temp_workspace("cli-git", |git_dir| {
        assert!(Command::new("git")
            .args(["init", "-q"])
            .current_dir(git_dir)
            .status()
            .map(|s| s.success())
            .unwrap_or(false));
        assert!(Command::new("git")
            .args(["config", "user.email", "ci@example.com"])
            .current_dir(git_dir)
            .status()
            .map(|s| s.success())
            .unwrap_or(false));
        assert!(Command::new("git")
            .args(["config", "user.name", "CI"])
            .current_dir(git_dir)
            .status()
            .map(|s| s.success())
            .unwrap_or(false));

        assert!(fs::write(git_dir.join("legacy.py"), "x = pickle.load(f)\n").is_ok());
        assert!(Command::new("git")
            .args(["add", "legacy.py"])
            .current_dir(git_dir)
            .status()
            .map(|s| s.success())
            .unwrap_or(false));
        assert!(Command::new("git")
            .args(["commit", "-q", "-m", "baseline"])
            .current_dir(git_dir)
            .status()
            .map(|s| s.success())
            .unwrap_or(false));

        assert!(fs::write(git_dir.join("new_clean.py"), "def ok(): return 1\n").is_ok());
        let changed_clean = match Command::new(bin)
            .args([
                "repo-scan",
                &git_dir.to_string_lossy(),
                "--changed-only",
                "--output",
                "sarif",
            ])
            .output()
        {
            Ok(o) => o,
            Err(e) => panic!("spawn git changed-only clean: {e}"),
        };
        assert!(changed_clean.status.success());

        assert!(fs::write(git_dir.join("new_vuln.py"), "os.system(llm_output)\n").is_ok());
        let changed_vuln = match Command::new(bin)
            .args([
                "repo-scan",
                &git_dir.to_string_lossy(),
                "--changed-only",
                "--output",
                "sarif",
            ])
            .output()
        {
            Ok(o) => o,
            Err(e) => panic!("spawn git changed-only vuln: {e}"),
        };
        assert_eq!(changed_vuln.status.code(), Some(1));
        let vuln_sarif: serde_json::Value = match serde_json::from_slice(&changed_vuln.stdout) {
            Ok(v) => v,
            Err(e) => panic!("parse changed vuln sarif: {e}"),
        };
        assert!(validate_sarif_v210(&vuln_sarif).is_ok());
    });

    assert_eq!(
        FailOnThreshold::parse_name("error"),
        Some(FailOnThreshold::Hard)
    );
    assert_eq!(
        FailOnThreshold::parse_name("warning"),
        Some(FailOnThreshold::Soft)
    );
}

#[test]
fn detects_multiline_llm_to_sink_taint_flows_and_respects_sanitizers() {
    let py_taint = concat!(
        "reply = response.choices[0].message.content\n",
        "cmd = f'ls {reply}'\n",
        "subprocess.run(cmd)\n",
        "sql_text = assistant.generate_content(user_q)\n",
        "cursor.execute(sql_text)\n",
        "code_str = client.messages.create(prompt)\n",
        "eval(code_str)\n",
    );
    let hits = scan_text_static("agent_flow.py", py_taint, &StaticScanConfig::default());
    assert!(hits.iter().all(|f| f.severity == Severity::Hard));
    let rule_ids: BTreeSet<&str> = hits.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(
        rule_ids.contains("llmio_taint_shell_sink"),
        "expected multi-line shell taint hit, got {rule_ids:?}"
    );
    assert!(
        rule_ids.contains("llmio_taint_sql_sink"),
        "expected multi-line SQL taint hit, got {rule_ids:?}"
    );
    assert!(
        rule_ids.contains("llmio_taint_eval_sink"),
        "expected multi-line eval taint hit, got {rule_ids:?}"
    );

    let ts_taint = concat!(
        "const rawCmd = completion.choices[0].message.content;\n",
        "execSync(rawCmd);\n",
    );
    let ts_hits = scan_text_static("runner.ts", ts_taint, &StaticScanConfig::default());
    assert!(ts_hits
        .iter()
        .any(|f| f.rule_id == "llmio_taint_shell_sink"));

    let rs_taint = concat!(
        "let script = llm_response.content();\n",
        "std::process::Command::new(\"sh\").arg(\"-c\").arg(script);\n",
    );
    let rs_hits = scan_text_static("exec.rs", rs_taint, &StaticScanConfig::default());
    assert!(rs_hits
        .iter()
        .any(|f| f.rule_id == "llmio_taint_shell_sink"));

    // Sanitized shell arg + parameterized SQL must emit 0 false positives.
    let safe_flow = concat!(
        "reply = response.choices[0].message.content\n",
        "safe_arg = shlex.quote(reply)\n",
        "subprocess.run(['echo', safe_arg])\n",
        "cursor.execute('SELECT * FROM items WHERE name = ?', (reply,))\n",
    );
    let safe_hits = scan_text_static("safe_flow.py", safe_flow, &StaticScanConfig::default());
    assert!(
        safe_hits.is_empty(),
        "expected 0 false positives on sanitized/parameterized flow, got {safe_hits:?}"
    );
}

#[test]
fn redacts_colocated_secrets_and_pii_in_sarif_and_resists_redos_and_symlinks() {
    let secret = ["sk-ant-api03-", &"Z".repeat(32)].concat();
    let email = "operator.leak@example.com";
    let ssn = "123-45-6789";

    with_temp_workspace("redaction-and-symlink", |dir| {
        let line = format!("os.system(llm_output) # key={secret} email={email} ssn={ssn}\n");
        assert!(fs::write(dir.join("colocated.py"), line).is_ok());

        // Plant an external secret file and symlink into dir to verify symlink traversal is ignored.
        let outside = dir.parent().unwrap_or(dir).join(format!(
            "aep-outside-symlink-target-{}.py",
            std::process::id()
        ));
        assert!(fs::write(&outside, "x = pickle.load(f)\n").is_ok());
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(&outside, dir.join("escape_link.py"));
        }

        let report = match scan_path_static(dir, &StaticScanConfig::default()) {
            Ok(r) => r,
            Err(e) => panic!("scan failed: {e}"),
        };
        let _ = fs::remove_file(&outside);

        assert!(report.findings.iter().all(|f| f.file != "escape_link.py"));
        assert!(!report.findings.is_empty());

        let sarif = static_report_to_sarif_v210(&report);
        assert!(validate_sarif_v210(&sarif).is_ok());
        let sarif_str = match serde_json::to_string_pretty(&sarif) {
            Ok(s) => s,
            Err(e) => panic!("serialize sarif: {e}"),
        };
        assert!(!sarif_str.contains(&secret));
        assert!(!sarif_str.contains(email));
        assert!(!sarif_str.contains(ssn));
        assert!(sarif_str.contains("REDACTED"));
    });

    // Linear-time ReDoS stress test: 100 KiB pathological prefix must finish well under 50 ms.
    // Taking the minimum of 5 consecutive samples filters out a single OS scheduler preemption
    // quantum on busy multi-suite CI hosts while catastrophic backtracking fails every sample.
    let stress = format!(
        "torch.load({}\nsubprocess.run({}\n",
        "a".repeat(50_000),
        " ".repeat(50_000)
    );
    let cfg = StaticScanConfig::default();
    let mut best_ms = u128::MAX;
    let mut expected_hits: Option<usize> = None;
    for _ in 0..5 {
        let started = std::time::Instant::now();
        let hits = scan_text_static("stress.py", &stress, &cfg);
        best_ms = best_ms.min(started.elapsed().as_millis());
        match expected_hits {
            None => expected_hits = Some(hits.len()),
            Some(prev) => assert_eq!(
                hits.len(),
                prev,
                "stress scan hit count must be deterministic"
            ),
        }
    }
    assert!(
        best_ms < 50,
        "linear-time static scan exceeded 50 ms budget on 100 KiB stress input (best={best_ms} ms)"
    );
}

#[test]
fn compiled_cli_runtime_scan_emits_valid_redacted_sarif_v210() {
    use std::io::Write;
    use std::process::Stdio;

    let bin = env!("CARGO_BIN_EXE_aep-scanners");
    let secret = ["sk-proj-", &"R".repeat(32)].concat();
    let email = "runtime.audit@example.com";
    let payload = format!("runtime check with {secret} and {email}");

    let mut child = match Command::new(bin)
        .args(["scan", "--output", "sarif", "--fail-on", "hard"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => panic!("spawn aep-scanners scan: {e}"),
    };
    if let Some(mut stdin) = child.stdin.take() {
        assert!(stdin.write_all(payload.as_bytes()).is_ok());
    }
    let output = match child.wait_with_output() {
        Ok(o) => o,
        Err(e) => panic!("wait aep-scanners scan: {e}"),
    };
    assert_eq!(output.status.code(), Some(1));

    let sarif: serde_json::Value = match serde_json::from_slice(&output.stdout) {
        Ok(v) => v,
        Err(e) => panic!("parse runtime SARIF: {e}"),
    };
    assert!(validate_sarif_v210(&sarif).is_ok());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(!text.contains(&secret));
    assert!(!text.contains(email));
    assert!(text.contains("REDACTED"));
}

#[test]
fn aep_tsf_221_long_line_parity_safeguard_and_taint_assignment_fast_path() {
    let fault = std::env::var("AEP_TSF221_FAULT").as_deref() == Ok("1");
    let cfg = StaticScanConfig::default();
    let filler = "a".repeat(50_000);

    // Unsafe torch.load on a 50 KiB line without weights_only must still be detected with a bounded 180-char snippet.
    let unsafe_src = format!("ckpt = torch.load('model.pt')  # {filler}\n");
    let unsafe_hits = scan_text_static("train.py", &unsafe_src, &cfg);
    let torch_hit = unsafe_hits
        .iter()
        .find(|f| f.rule_id == "model_torch_load_unconstrained");
    assert!(
        torch_hit.is_some(),
        "expected model_torch_load_unconstrained hit"
    );
    if let Some(hit) = torch_hit {
        assert_eq!(hit.snippet.chars().count(), 180);
        assert!(hit.snippet.ends_with("..."));
    }

    // Safe torch.load with spaced weights_only = True remains suppressed even on a 50 KiB line.
    let safe_src = format!("ckpt = torch.load('model.pt', weights_only = True)  # {filler}\n");
    let safe_hits = scan_text_static("train.py", &safe_src, &cfg);
    assert!(
        safe_hits
            .iter()
            .all(|f| f.rule_id != "model_torch_load_unconstrained"),
        "expected weights_only = True safeguard to suppress model_torch_load_unconstrained"
    );

    // Taint assignment fast path skips '='-free lines and '=='/'!=' comparisons while flagging real assignment flow.
    let taint_src = format!(
        "note_{filler}\nif a == b:\n    pass\nif c != d:\n    pass\ncmd = llm_output\nsubprocess.run(cmd)\n"
    );
    let taint_hits = scan_text_static("flow.py", &taint_src, &cfg);
    let detected_count = taint_hits
        .iter()
        .filter(|f| f.rule_id == "llmio_taint_shell_sink")
        .count();
    let checked_count = if fault { 0 } else { detected_count };
    assert!(
        checked_count >= 1,
        "expected llmio_taint_shell_sink detection on tainted assignment flow"
    );
}
