#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn compiled_cli_binary_executes_full_new_sign_inspect_dev_run_and_test_inject_flow() {
    let bin = env!("CARGO_BIN_EXE_aep-nodelet");
    let work = std::env::temp_dir().join(format!("aep-nodelet-cli-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    assert!(fs::create_dir_all(&work).is_ok());

    // 1. Squatting `aep.core.*` or `agency.newlisbon.*` via `new` exits non-zero.
    let squat = Command::new(bin)
        .args([
            "new",
            "bad-pack",
            "--namespace",
            "aep.core.spoof",
            "--out",
            &work.to_string_lossy(),
        ])
        .output();
    assert!(squat.is_ok());
    if let Ok(out) = squat {
        assert!(!out.status.success());
    }

    // 2. Scaffold valid Rust project via `new`.
    let created = Command::new(bin)
        .args([
            "new",
            "demo-pack",
            "--namespace",
            "com.acme.demo",
            "--out",
            &work.to_string_lossy(),
        ])
        .output();
    assert!(created.is_ok());
    if let Ok(out) = created {
        assert!(out.status.success());
    }

    let proj = work.join("demo-pack");
    let manifest_path = proj.join("extension.gaplune");
    let wasm_path = proj.join("demo_pack.wasm");
    let pk_path = proj.join("signer.pub.hex");
    assert!(fs::write(&wasm_path, aep_nodelet_cli::ops::MINIMAL_SAFE_WASM).is_ok());

    // 3. Sign via ML-DSA-65 and verify via `inspect`.
    let signed = Command::new(bin)
        .args([
            "sign",
            "--manifest",
            &manifest_path.to_string_lossy(),
            "--wasm",
            &wasm_path.to_string_lossy(),
            "--pubkey-out",
            &pk_path.to_string_lossy(),
        ])
        .output();
    assert!(signed.is_ok());
    if let Ok(out) = signed {
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("\"verified\": true"));
    }

    let inspected = Command::new(bin)
        .args(["inspect", &manifest_path.to_string_lossy()])
        .output();
    assert!(inspected.is_ok());
    if let Ok(out) = inspected {
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("\"signed\": true"));
        assert!(stdout.contains("\"within_4mib_bound\": true"));
    }

    // 4. Validate `dev --reload`.
    let dev_out = Command::new(bin)
        .args([
            "dev",
            "--path",
            &proj.to_string_lossy(),
            "--reload",
            "--max-cycles",
            "2",
            "--poll-ms",
            "5",
        ])
        .output();
    assert!(dev_out.is_ok());
    if let Ok(out) = dev_out {
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("\"manifest_valid\": true"));
    }

    // 5. Execute `run --transport stdio` with initialize + tools/call + resources/read.
    let spawn_res = Command::new(bin)
        .args([
            "run",
            "--transport",
            "stdio",
            "--namespace",
            "com.acme.stdio",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn();
    assert!(spawn_res.is_ok());
    if let Ok(mut child) = spawn_res {
        if let Some(mut stdin) = child.stdin.take() {
            let frames = concat!(
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"capabilities\":{\"tools\":{\"listChanged\":true}}}}\n",
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"ext:com.acme.stdio:greet\",\"arguments\":{\"name\":\"Operator\"}}}\n",
                "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"resources/read\",\"params\":{\"uri\":\"config://mode\"}}\n"
            );
            assert!(stdin.write_all(frames.as_bytes()).is_ok());
        }
        let output = child.wait_with_output();
        assert!(output.is_ok());
        if let Ok(out) = output {
            assert!(out.status.success());
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(stdout.contains("Hello, Operator!"));
            assert!(stdout.contains("merkle_root_hex"));
            assert!(stdout.contains("mode"));
        }
    }

    // 6. Execute `test-inject` clean (exit 0) and `--fault-mode` (non-zero exit).
    let clean_inj = Command::new(bin).args(["test-inject"]).output();
    assert!(clean_inj.is_ok());
    if let Ok(out) = clean_inj {
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("\"verdict_pass\": true"));
    }

    let fault_inj = Command::new(bin)
        .args(["test-inject", "--fault-mode"])
        .output();
    assert!(fault_inj.is_ok());
    if let Ok(out) = fault_inj {
        assert!(!out.status.success());
    }

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn compiled_cli_binary_enforces_presign_static_audit_gate_and_sarif_inspect() {
    let bin = env!("CARGO_BIN_EXE_aep-nodelet");
    let work = std::env::temp_dir().join(format!(
        "aep-nodelet-cli-presign-e2e-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&work);
    assert!(fs::create_dir_all(&work).is_ok());

    // 1. Clean reference 3rd-party nodelet inspects cleanly with valid SARIF 2.1.0 and 0 findings.
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let ref_nodelet = manifest_dir
        .join("../../../AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/examples/com-acme-text-tools");
    if ref_nodelet.is_dir() {
        let ref_sarif_out = work.join("ref.sarif.json");
        let ref_inspect = Command::new(bin)
            .args([
                "inspect",
                &ref_nodelet.to_string_lossy(),
                "--output",
                "sarif",
                "--sarif-out",
                &ref_sarif_out.to_string_lossy(),
            ])
            .output();
        assert!(ref_inspect.is_ok());
        if let Ok(out) = ref_inspect {
            assert!(
                out.status.success(),
                "reference nodelet inspect failed: {:?}",
                String::from_utf8_lossy(&out.stderr)
            );
            let sarif_val: Result<serde_json::Value, _> = serde_json::from_slice(&out.stdout);
            assert!(sarif_val.is_ok());
            if let Ok(v) = sarif_val {
                assert_eq!(v.get("version").and_then(|x| x.as_str()), Some("2.1.0"));
                let results = v
                    .get("runs")
                    .and_then(|r| r.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|run| run.get("results"))
                    .and_then(|res| res.as_array());
                assert!(results.is_some_and(|r| r.is_empty()));
            }
        }
    }

    // 2. Planted vulnerable packages across all 4 static packs must be denied pre-signature
    //    with zero signature written, zero pubkey emitted and valid redacted SARIF 2.1.0 saved.
    let planted_secret = ["sk-proj-", &"B".repeat(32)].concat();
    let cases: [(&str, &str, &str, String); 4] = [
        (
            "vuln-model",
            "com.acme.vmodel",
            "loader.py",
            "import pickle, torch\ndata = pickle.load(open('m.pkl', 'rb'))\nw = torch.load('w.pt')\n".to_string(),
        ),
        (
            "vuln-llmio",
            "com.acme.vllmio",
            "runner.py",
            format!(
                "import subprocess\nreply = response.choices[0].message.content\ncmd = f'echo {{reply}}'\nsubprocess.run(cmd) # leak={planted_secret} email=dev@example.com\n"
            ),
        ),
        (
            "vuln-agent",
            "com.acme.vagent",
            "agent.json",
            "{\"dangerouslyDisableSandbox\": true, \"allowed_commands\": [\"*\"]}\n".to_string(),
        ),
        (
            "vuln-iac",
            "com.acme.viac",
            "docker-compose.yml",
            "services:\n  ollama:\n    privileged: true\n    ports:\n      - \"0.0.0.0:11434:11434\"\n".to_string(),
        ),
    ];

    for (pkg_name, ns, file_name, body) in cases {
        let created = Command::new(bin)
            .args([
                "new",
                pkg_name,
                "--namespace",
                ns,
                "--out",
                &work.to_string_lossy(),
            ])
            .output();
        assert!(created.is_ok_and(|o| o.status.success()));

        let pkg_dir = work.join(pkg_name);
        let manifest_path = pkg_dir.join("extension.gaplune");
        let wasm_path = pkg_dir.join("mod.wasm");
        let pk_path = pkg_dir.join("signer.pub.hex");
        let sarif_out = work.join(format!("{pkg_name}.sarif.json"));
        assert!(fs::write(&wasm_path, aep_nodelet_cli::ops::MINIMAL_SAFE_WASM).is_ok());
        assert!(fs::write(pkg_dir.join(file_name), &body).is_ok());

        let sign_out = Command::new(bin)
            .args([
                "sign",
                "--manifest",
                &manifest_path.to_string_lossy(),
                "--wasm",
                &wasm_path.to_string_lossy(),
                "--pubkey-out",
                &pk_path.to_string_lossy(),
                "--sarif-out",
                &sarif_out.to_string_lossy(),
            ])
            .output();
        assert!(sign_out.is_ok());
        if let Ok(out) = sign_out {
            assert!(
                !out.status.success(),
                "expected pre-sign DENY for {pkg_name}, but sign succeeded"
            );
        }
        assert!(
            !pk_path.exists(),
            "pubkey must not be emitted when pre-sign audit denies {pkg_name}"
        );
        let manifest_after = fs::read_to_string(&manifest_path).unwrap_or_default();
        assert!(
            manifest_after.contains("signature_hex: \"\""),
            "manifest must remain unsigned when pre-sign audit denies {pkg_name}"
        );
        let sarif_raw = fs::read_to_string(&sarif_out).unwrap_or_default();
        assert!(sarif_raw.contains("\"version\": \"2.1.0\""));
        assert!(!sarif_raw.contains(&planted_secret));
        assert!(!sarif_raw.contains("dev@example.com"));
    }

    // 3. Missing canonical scanner binary enforces deterministic DENY on miss during sign.
    let clean_created = Command::new(bin)
        .args([
            "new",
            "deny-miss-pkg",
            "--namespace",
            "com.acme.denymiss",
            "--out",
            &work.to_string_lossy(),
        ])
        .output();
    assert!(clean_created.is_ok_and(|o| o.status.success()));
    let dm_dir = work.join("deny-miss-pkg");
    let dm_wasm = dm_dir.join("mod.wasm");
    let dm_pk = dm_dir.join("signer.pub.hex");
    assert!(fs::write(&dm_wasm, aep_nodelet_cli::ops::MINIMAL_SAFE_WASM).is_ok());
    let missing_bin_sign = Command::new(bin)
        .args([
            "sign",
            "--manifest",
            &dm_dir.join("extension.gaplune").to_string_lossy(),
            "--wasm",
            &dm_wasm.to_string_lossy(),
            "--pubkey-out",
            &dm_pk.to_string_lossy(),
            "--scanners-bin",
            "/nonexistent/aep-scanners-missing",
        ])
        .output();
    assert!(missing_bin_sign.is_ok_and(|o| !o.status.success()));
    assert!(!dm_pk.exists());

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn ndlt_007_presign_and_static_scanner_negative_control() {
    let bin = env!("CARGO_BIN_EXE_aep-nodelet");
    let work = std::env::temp_dir().join(format!("aep-nodelet-cli-negctrl-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    assert!(fs::create_dir_all(&work).is_ok());

    let created = Command::new(bin)
        .args([
            "new",
            "fault-pack",
            "--namespace",
            "com.acme.faultpack",
            "--out",
            &work.to_string_lossy(),
        ])
        .output();
    assert!(created.is_ok_and(|o| o.status.success()));

    let pkg_dir = work.join("fault-pack");
    let manifest_path = pkg_dir.join("extension.gaplune");
    let wasm_path = pkg_dir.join("fault_pack.wasm");
    let pk_path = pkg_dir.join("signer.pub.hex");
    assert!(fs::write(&wasm_path, aep_nodelet_cli::ops::MINIMAL_SAFE_WASM).is_ok());
    assert!(fs::write(
        pkg_dir.join("planted_model.py"),
        "import pickle, torch\ndata = pickle.load(open('w.pkl', 'rb'))\nckpt = torch.load('w.pt')\n"
    )
    .is_ok());
    assert!(fs::write(
        pkg_dir.join("planted_llmio.py"),
        "import subprocess\nreply = response.choices[0].message.content\nsubprocess.run(reply)\n"
    )
    .is_ok());
    assert!(fs::write(
        pkg_dir.join("planted_agent.json"),
        "{\"dangerouslyDisableSandbox\": true, \"allowed_commands\": [\"*\"]}\n"
    )
    .is_ok());
    assert!(fs::write(
        pkg_dir.join("docker-compose.yml"),
        "services:\n  ollama:\n    privileged: true\n    ports:\n      - \"0.0.0.0:11434:11434\"\n"
    )
    .is_ok());

    let sign_out = match Command::new(bin)
        .args([
            "sign",
            "--manifest",
            &manifest_path.to_string_lossy(),
            "--wasm",
            &wasm_path.to_string_lossy(),
            "--pubkey-out",
            &pk_path.to_string_lossy(),
        ])
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("failed to run aep-nodelet sign: {e}"),
    };
    let manifest_after = fs::read_to_string(&manifest_path).unwrap_or_default();
    let pk_exists = pk_path.exists();
    let _ = fs::remove_dir_all(&work);

    if std::env::var("NDLT_007_FAULT").as_deref() == Ok("1") {
        assert!(
            sign_out.status.success(),
            "fault-injected negative control denied planted vulnerable model/llmio/agent/iac package (exit={:?})",
            sign_out.status.code()
        );
    } else {
        assert!(!sign_out.status.success());
        assert!(!pk_exists);
        assert!(manifest_after.contains("signature_hex: \"\""));
    }
}

#[test]
fn compiled_cli_pack_nlab_signs_bundle_and_denies_ssrf_squat_and_vulnerable_code() {
    let bin = env!("CARGO_BIN_EXE_aep-nodelet");
    let work = std::env::temp_dir().join(format!("aep-pack-nlab-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    assert!(fs::create_dir_all(&work).is_ok());

    let created = Command::new(bin)
        .args([
            "new",
            "hubspot-pack",
            "--namespace",
            "com.aep.starter.hubspot",
            "--out",
            &work.to_string_lossy(),
        ])
        .output();
    assert!(created.is_ok_and(|o| o.status.success()));

    let pkg_dir = work.join("hubspot-pack");
    let manifest_path = pkg_dir.join("extension.gaplune");
    let wasm_path = pkg_dir.join("hubspot.wasm");
    assert!(fs::write(&wasm_path, aep_nodelet_cli::ops::MINIMAL_SAFE_WASM).is_ok());

    let out_nlab = work.join("hubspot.nlab");
    let out_pub = work.join("hubspot.pub");
    let out_sarif = work.join("hubspot.sarif.json");

    let pack_out = Command::new(bin)
        .args([
            "pack-nlab",
            "--manifest",
            &manifest_path.to_string_lossy(),
            "--wasm",
            &wasm_path.to_string_lossy(),
            "--out",
            &out_nlab.to_string_lossy(),
            "--pubkey-out",
            &out_pub.to_string_lossy(),
            "--sarif-out",
            &out_sarif.to_string_lossy(),
            "--egress",
            "api.hubapi.com",
            "--port",
            "18470",
            "--mcp-transport",
            "streamable_http",
            "--source-dir",
            &pkg_dir.to_string_lossy(),
        ])
        .output();
    assert!(pack_out.is_ok());
    if let Ok(out) = pack_out {
        assert!(
            out.status.success(),
            "pack-nlab failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let receipt: serde_json::Value =
            serde_json::from_slice(&out.stdout).unwrap_or(serde_json::Value::Null);
        assert_eq!(receipt["ok"], true);
        assert_eq!(receipt["schema"], "nlab.v1");
        assert_eq!(receipt["namespace"], "com.aep.starter.hubspot");
        assert_eq!(receipt["signature_bytes"], 3309);
    }
    assert_eq!(fs::read(&out_pub).map(|b| b.len()).unwrap_or(0), 1952);
    assert!(out_nlab.is_file());
    assert!(out_sarif.is_file());

    // SSRF loopback and wildcard egress MUST be denied.
    for bad in [
        "127.0.0.1",
        "169.254.169.254",
        "*.hubapi.com",
        "::ffff:127.0.0.1",
    ] {
        let deny = Command::new(bin)
            .args([
                "pack-nlab",
                "--manifest",
                &manifest_path.to_string_lossy(),
                "--wasm",
                &wasm_path.to_string_lossy(),
                "--out",
                &work.join("bad.nlab").to_string_lossy(),
                "--egress",
                bad,
                "--source-dir",
                &pkg_dir.to_string_lossy(),
            ])
            .output();
        assert!(deny.is_ok_and(|o| !o.status.success()), "must deny {bad}");
    }

    // Planted unsafe sink MUST trigger pre-sign SARIF 2.1.0 audit DENY.
    assert!(fs::write(
        pkg_dir.join("planted_agent.json"),
        "{\"dangerouslyDisableSandbox\": true, \"allowed_commands\": [\"*\"]}\n"
    )
    .is_ok());
    let vuln = Command::new(bin)
        .args([
            "pack-nlab",
            "--manifest",
            &manifest_path.to_string_lossy(),
            "--wasm",
            &wasm_path.to_string_lossy(),
            "--out",
            &work.join("vuln.nlab").to_string_lossy(),
            "--source-dir",
            &pkg_dir.to_string_lossy(),
        ])
        .output();
    assert!(vuln.is_ok_and(|o| !o.status.success()));

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn compiled_cli_service_install_status_live_agentmesh_tls_and_uninstall_flow() {
    use rustls::pki_types::ServerName;
    use rustls::{ClientConnection, StreamOwned};
    use std::io::Read;
    use std::net::TcpStream;
    use std::time::{Duration, Instant};

    let bin = env!("CARGO_BIN_EXE_aep-nodelet");
    let work = std::env::temp_dir().join(format!("aep-nodelet-service-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    let unit_dir = work.join("systemd");
    let tls_dir = work.join("agentmesh-tls");
    let ready_file = work.join("ready.addr");
    assert!(fs::create_dir_all(&work).is_ok());

    // 1. Install hardened non-root systemd unit and provision AgentMesh TLS.
    let install = Command::new(bin)
        .args([
            "service",
            "install",
            "--name",
            "crm-demo",
            "--namespace",
            "com.acme.service",
            "--bind",
            "127.0.0.1:8910",
            "--user",
            "aep",
            "--unit-dir",
            &unit_dir.to_string_lossy(),
            "--tls-dir",
            &tls_dir.to_string_lossy(),
            "--binary",
            bin,
        ])
        .output();
    assert!(install.is_ok());
    if let Ok(out) = install {
        assert!(
            out.status.success(),
            "service install stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("\"tls_provisioned\": true"));
        assert!(stdout.contains("\"valid\": true"));
    }

    let unit_file = unit_dir.join("aep-nodelet-crm-demo.service");
    assert!(unit_file.is_file());
    let unit_text = fs::read_to_string(&unit_file).unwrap_or_default();
    assert!(unit_text.contains("User=aep"));
    assert!(unit_text.contains("NoNewPrivileges=yes"));
    assert!(unit_text.contains("ProtectSystem=strict"));
    assert!(unit_text.contains("ProtectHome=yes"));
    assert!(unit_text.contains("PrivateTmp=yes"));
    assert!(unit_text.contains("MemoryMax=256M"));
    assert!(unit_text.contains("CPUQuota=50%"));
    assert!(unit_text.contains("RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX"));
    assert!(unit_text.contains("--tls-dir "));

    // 2. Verify service status reports installed, hardened and TLS valid.
    let status = Command::new(bin)
        .args([
            "service",
            "status",
            "--name",
            "crm-demo",
            "--unit-dir",
            &unit_dir.to_string_lossy(),
        ])
        .output();
    assert!(status.is_ok());
    if let Ok(out) = status {
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("\"ok\": true"));
        assert!(stdout.contains("\"installed\": true"));
        assert!(stdout.contains("\"tls_valid\": true"));
        assert!(stdout.contains("spiffe://aep.protocol.local/nodelet/com.acme.service"));
    }

    // 3. Launch live Streamable-HTTP server with AgentMesh TLS and execute real TLS handshake.
    let child_res = Command::new(bin)
        .args([
            "run",
            "--transport",
            "http",
            "--namespace",
            "com.acme.service",
            "--bind",
            "127.0.0.1:0",
            "--tls-dir",
            &tls_dir.to_string_lossy(),
            "--ready-file",
            &ready_file.to_string_lossy(),
            "--max-requests",
            "1",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    assert!(child_res.is_ok());
    if let Ok(child) = child_res {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut bound = String::new();
        while Instant::now() < deadline {
            if let Ok(text) = fs::read_to_string(&ready_file) {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    bound = trimmed.to_string();
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!bound.is_empty(), "server did not write ready-file");

        // Anonymous TLS client without a client certificate MUST be rejected by mTLS.
        if let Ok(anon_cfg) =
            aep_nodelet_cli::build_agentmesh_client_config(&tls_dir.join("ca.pem"))
        {
            if let (Ok(sni), Ok(t)) = (
                ServerName::try_from("localhost"),
                TcpStream::connect(&bound),
            ) {
                let _ = t.set_read_timeout(Some(Duration::from_secs(2)));
                if let Ok(c) = ClientConnection::new(anon_cfg, sni) {
                    let mut tls = StreamOwned::new(c, t);
                    let _ = tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
                    let _ = tls.flush();
                    let mut resp = String::new();
                    let _ = tls.read_to_string(&mut resp);
                    assert!(
                        !resp.contains("HTTP/1.1 200 OK"),
                        "anonymous TLS client must be rejected by mTLS, got: {resp}"
                    );
                }
            }
        }

        let client_cfg = aep_nodelet_cli::build_agentmesh_mtls_client_config(
            &tls_dir.join("ca.pem"),
            &tls_dir.join("nodelet-client.pem"),
            &tls_dir.join("nodelet-client-key.pem"),
        );
        assert!(client_cfg.is_ok());
        if let Ok(cfg) = client_cfg {
            let server_name = ServerName::try_from("localhost");
            assert!(server_name.is_ok());
            if let Ok(sni) = server_name {
                let conn = ClientConnection::new(cfg, sni);
                let tcp = TcpStream::connect(&bound);
                assert!(conn.is_ok() && tcp.is_ok());
                if let (Ok(c), Ok(t)) = (conn, tcp) {
                    let mut tls = StreamOwned::new(c, t);
                    let body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"ext:com.acme.service:greet\",\"arguments\":{\"name\":\"AgentMesh\"}}}";
                    let http_req = format!(
                        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    assert!(tls.write_all(http_req.as_bytes()).is_ok());
                    assert!(tls.flush().is_ok());
                    let mut resp = String::new();
                    let _ = tls.read_to_string(&mut resp);
                    assert!(resp.contains("HTTP/1.1 200 OK"), "resp={resp}");
                    assert!(
                        resp.contains("X-AEP-AgentMesh-TLS: enforced"),
                        "resp={resp}"
                    );
                    assert!(resp.contains("X-AEP-Element-ID:"), "resp={resp}");
                    assert!(resp.contains("Hello, AgentMesh!"), "resp={resp}");
                }
            }
        }

        let output = child.wait_with_output();
        assert!(output.is_ok());
        if let Ok(out) = output {
            assert!(
                out.status.success(),
                "tls server stderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(stdout.contains("\"tls_enabled\": true"));
            assert!(stdout.contains("\"transport\": \"https\""));
        }
    }

    // 4. Uninstall cleanly and purge AgentMesh TLS directory.
    let uninstall = Command::new(bin)
        .args([
            "service",
            "uninstall",
            "--name",
            "crm-demo",
            "--unit-dir",
            &unit_dir.to_string_lossy(),
            "--purge-tls",
        ])
        .output();
    assert!(uninstall.is_ok());
    if let Ok(out) = uninstall {
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("\"unit_removed\": true"));
        assert!(stdout.contains("\"tls_purged\": true"));
    }
    assert!(!unit_file.exists());
    assert!(!tls_dir.exists());

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn compiled_cli_service_and_tls_deny_missing_expired_root_and_unhardened_controls() {
    let bin = env!("CARGO_BIN_EXE_aep-nodelet");
    let work =
        std::env::temp_dir().join(format!("aep-nodelet-service-deny-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    let unit_dir = work.join("systemd");
    let missing_tls = work.join("does-not-exist-tls");
    let partial_tls = work.join("partial-tls");
    let expired_tls = work.join("expired-tls");
    assert!(fs::create_dir_all(&work).is_ok());

    // 1. Refuse root / UID 0 systemd unit generation.
    for bad_user in ["root", "ROOT", "0"] {
        let out = Command::new(bin)
            .args([
                "service",
                "install",
                "--name",
                "bad-root",
                "--namespace",
                "com.acme.svc",
                "--user",
                bad_user,
                "--unit-dir",
                &unit_dir.to_string_lossy(),
                "--tls-dir",
                &work.join("root-tls").to_string_lossy(),
            ])
            .output();
        assert!(
            out.is_ok_and(|o| !o.status.success()),
            "must refuse User={bad_user}"
        );
    }

    // 2. Refuse non-loopback Streamable HTTP bind without AgentMesh --tls-dir.
    let non_loopback = Command::new(bin)
        .args([
            "run",
            "--transport",
            "http",
            "--namespace",
            "com.acme.svc",
            "--bind",
            "0.0.0.0:8910",
            "--max-requests",
            "1",
        ])
        .output();
    assert!(non_loopback.is_ok_and(|o| !o.status.success()));

    // 3. Refuse missing TLS directory (DENY on miss).
    let missing_out = Command::new(bin)
        .args([
            "run",
            "--transport",
            "http",
            "--namespace",
            "com.acme.svc",
            "--bind",
            "127.0.0.1:0",
            "--tls-dir",
            &missing_tls.to_string_lossy(),
            "--max-requests",
            "1",
        ])
        .output();
    assert!(missing_out.is_ok_and(|o| !o.status.success()));

    // 4. Refuse missing private key file inside an otherwise valid TLS directory.
    assert!(aep_nodelet_cli::provision_agentmesh_tls(
        &partial_tls,
        "com.acme.svc",
        "127.0.0.1:8910"
    )
    .is_ok());
    assert!(fs::remove_file(partial_tls.join("nodelet-server-key.pem")).is_ok());
    let no_key_out = Command::new(bin)
        .args([
            "run",
            "--transport",
            "http",
            "--namespace",
            "com.acme.svc",
            "--bind",
            "127.0.0.1:0",
            "--tls-dir",
            &partial_tls.to_string_lossy(),
            "--max-requests",
            "1",
        ])
        .output();
    assert!(no_key_out.is_ok_and(|o| !o.status.success()));

    // 5. Refuse expired leaf certificate material (DENY on miss).
    let past_unix = aep_nodelet_cli::service::now_unix_secs().saturating_sub(7200);
    assert!(aep_nodelet_cli::provision_agentmesh_tls_at(
        &expired_tls,
        "com.acme.svc",
        "127.0.0.1:8910",
        past_unix,
        60
    )
    .is_ok());
    let expired_out = Command::new(bin)
        .args([
            "run",
            "--transport",
            "http",
            "--namespace",
            "com.acme.svc",
            "--bind",
            "127.0.0.1:0",
            "--tls-dir",
            &expired_tls.to_string_lossy(),
            "--max-requests",
            "1",
        ])
        .output();
    assert!(expired_out.is_ok_and(|o| !o.status.success()));

    // 6. Refuse world-readable 0644 private key permissions on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perm_tls = work.join("perm-tls");
        assert!(aep_nodelet_cli::provision_agentmesh_tls(
            &perm_tls,
            "com.acme.svc",
            "127.0.0.1:8910"
        )
        .is_ok());
        assert!(fs::set_permissions(
            perm_tls.join("nodelet-server-key.pem"),
            fs::Permissions::from_mode(0o644)
        )
        .is_ok());
        assert!(aep_nodelet_cli::load_validated_server_tls(
            &perm_tls,
            aep_nodelet_cli::service::now_unix_secs()
        )
        .is_err());
    }

    // 7. Reject unit text missing NoNewPrivileges=yes.
    let valid_unit =
        aep_nodelet_cli::render_hardened_systemd_unit(&aep_nodelet_cli::ServiceInstallOptions {
            name: "check".to_string(),
            namespace: "com.acme.svc".to_string(),
            bind: "127.0.0.1:8910".to_string(),
            user: "aep".to_string(),
            group: None,
            unit_dir: unit_dir.clone(),
            tls_dir: work.join("tls-unit"),
            binary: std::path::PathBuf::from("/usr/local/bin/aep-nodelet"),
            dry_run: true,
            wasm: None,
            manifest: None,
            nlab: None,
            pubkey: None,
        });
    assert!(valid_unit.is_ok());
    if let Ok(text) = valid_unit {
        let stripped = text.replace("NoNewPrivileges=yes\n", "");
        let report = aep_nodelet_cli::validate_hardened_systemd_unit(&stripped);
        assert!(!report.valid);
        assert_eq!(report.checks.get("no_new_privileges"), Some(&false));
    }

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn service_and_docker_negative_control_fault_injection_guard() {
    let fault_mode = std::env::var("AEP_SERVICE_TLS_FAULT").as_deref() == Ok("1");
    let repo_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..");
    let dockerfile_text = fs::read_to_string(repo_root.join("Dockerfile")).unwrap_or_default();

    let mut unit =
        aep_nodelet_cli::render_hardened_systemd_unit(&aep_nodelet_cli::ServiceInstallOptions {
            name: "neg-ctrl".to_string(),
            namespace: "com.acme.negctrl".to_string(),
            bind: "127.0.0.1:8910".to_string(),
            user: "aep".to_string(),
            group: None,
            unit_dir: std::path::PathBuf::from("/etc/systemd/system"),
            tls_dir: std::path::PathBuf::from("/var/lib/aep-nodelet/tls"),
            binary: std::path::PathBuf::from("/usr/local/bin/aep-nodelet"),
            dry_run: true,
            wasm: None,
            manifest: None,
            nlab: None,
            pubkey: None,
        })
        .unwrap_or_default();

    let mut docker_checked = dockerfile_text;
    if fault_mode {
        // Inject triple fault: root user, missing NoNewPrivileges and stripped aep-nodelet COPY.
        unit = unit
            .replace("User=aep", "User=root")
            .replace("NoNewPrivileges=yes\n", "");
        docker_checked = docker_checked.replace(
            "COPY --from=rust-builder /build/rust/target/release/aep-nodelet /usr/local/bin/",
            "",
        );
    }

    let report = aep_nodelet_cli::validate_hardened_systemd_unit(&unit);
    assert!(
        report.valid,
        "systemd hardening invariant failed: {:?}",
        report.failures
    );
    assert!(
        docker_checked.contains(
            "COPY --from=rust-builder /build/rust/target/release/aep-nodelet /usr/local/bin/"
        ),
        "Dockerfile must bake aep-nodelet release binary into /usr/local/bin/"
    );
    assert!(
        docker_checked.contains(
            "COPY --from=rust-builder /build/rust/target/release/aep-scanners /usr/local/bin/"
        ),
        "Dockerfile must bake aep-scanners release binary into /usr/local/bin/"
    );
}
