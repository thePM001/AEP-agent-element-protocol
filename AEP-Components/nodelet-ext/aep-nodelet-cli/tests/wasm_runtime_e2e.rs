#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn locate_artifact(env_var: &str, suffix: &str) -> Option<PathBuf> {
    if let Ok(p) = std::env::var(env_var) {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut roots = Vec::new();
    if let Ok(td) = std::env::var("CARGO_TARGET_DIR") {
        roots.push(PathBuf::from(td));
    }
    roots.push(manifest_dir.join("../../../rust/target"));
    roots.push(manifest_dir.join("target"));
    for root in roots {
        let candidate = root.join(suffix);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn wait_for_ready_file(ready_file: &Path) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(text) = fs::read_to_string(ready_file) {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    String::new()
}

fn post_http_json(addr: &str, body: &str) -> String {
    let mut stream = match TcpStream::connect(addr) {
        Ok(s) => s,
        Err(e) => panic!("failed to connect to {addr}: {e}"),
    };
    let req = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    assert!(stream.write_all(req.as_bytes()).is_ok());
    assert!(stream.flush().is_ok());
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    resp
}

#[test]
fn compiled_cli_run_and_service_execute_real_wasm_and_nlab_in_wasmtime() {
    let bin = env!("CARGO_BIN_EXE_aep-nodelet");
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let acme_dir = manifest_dir
        .join("../../../AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/examples/com-acme-text-tools");
    let acme_wasm = locate_artifact(
        "AEP_ACME_TEXT_TOOLS_WASM",
        "wasm32-unknown-unknown/release/com_acme_text_tools.wasm",
    );
    let wasm_path_src = match acme_wasm {
        Some(p) => p,
        None => {
            if std::env::var("AEP_ACME_TEXT_TOOLS_WASM").is_ok() {
                panic!("AEP_ACME_TEXT_TOOLS_WASM was set but does not exist");
            }
            return;
        }
    };

    let work = std::env::temp_dir().join(format!("aep-nodelet-wasm-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    assert!(fs::create_dir_all(&work).is_ok());

    let signed_manifest = work.join("extension.gaplune");
    let pubkey_hex = work.join("signer.pub.hex");
    let sarif_out = work.join("audit.sarif.json");

    // 1. Sign compiled com_acme_text_tools.wasm via FIPS 204 ML-DSA-65 after static audit.
    let sign_out = Command::new(bin)
        .args([
            "sign",
            "--manifest",
            &acme_dir.join("extension.gaplune").to_string_lossy(),
            "--wasm",
            &wasm_path_src.to_string_lossy(),
            "--out",
            &signed_manifest.to_string_lossy(),
            "--pubkey-out",
            &pubkey_hex.to_string_lossy(),
            "--source-dir",
            &acme_dir.to_string_lossy(),
            "--sarif-out",
            &sarif_out.to_string_lossy(),
        ])
        .output();
    assert!(
        sign_out.is_ok_and(|o| o.status.success()),
        "aep-nodelet sign on com_acme_text_tools.wasm failed"
    );

    // 2. Serve verified .wasm + extension.gaplune over Streamable-HTTP and dispatch live calls.
    let ready_wasm = work.join("ready-wasm.txt");
    let child_wasm = match Command::new(bin)
        .args([
            "run",
            "--transport",
            "http",
            "--bind",
            "127.0.0.1:0",
            "--wasm",
            &wasm_path_src.to_string_lossy(),
            "--manifest",
            &signed_manifest.to_string_lossy(),
            "--pubkey",
            &pubkey_hex.to_string_lossy(),
            "--ready-file",
            &ready_wasm.to_string_lossy(),
            "--max-requests",
            "2",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => panic!("failed to spawn aep-nodelet run --wasm: {e}"),
    };
    let addr_wasm = wait_for_ready_file(&ready_wasm);
    assert!(
        !addr_wasm.is_empty(),
        "wasm HTTP server did not become ready"
    );

    let ok_resp = post_http_json(
        &addr_wasm,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ext:com.acme.texttools:count_words","arguments":{"action_code":200}}}"#,
    );
    assert!(ok_resp.contains("HTTP/1.1 200 OK"), "resp={ok_resp}");
    assert!(ok_resp.contains("X-AEP-Receipt-Root:"), "resp={ok_resp}");
    assert!(ok_resp.contains("\"wasm_executed\":true"), "resp={ok_resp}");
    assert!(ok_resp.contains("\"wasm_evaluate_rc\":1"), "resp={ok_resp}");
    assert!(
        ok_resp.contains("\"__aep_inert_data\":true"),
        "resp={ok_resp}"
    );

    let bad_resp = post_http_json(
        &addr_wasm,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ext:com.acme.texttools:undeclared_verb","arguments":{}}}"#,
    );
    assert!(bad_resp.contains("-32004"), "resp={bad_resp}");

    let wasm_exit = child_wasm.wait_with_output();
    assert!(wasm_exit.is_ok_and(|o| o.status.success()));

    // 2b. Verify stdio transport also dispatches real WASM evaluate() including deny code 999 -> rc 0.
    let mut stdio_child = match Command::new(bin)
        .args([
            "run",
            "--transport",
            "stdio",
            "--wasm",
            &wasm_path_src.to_string_lossy(),
            "--manifest",
            &signed_manifest.to_string_lossy(),
            "--pubkey",
            &pubkey_hex.to_string_lossy(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => panic!("failed to spawn stdio wasm runner: {e}"),
    };
    if let Some(mut sin) = stdio_child.stdin.take() {
        let frames = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"ext:com.acme.texttools:count_words\",\"arguments\":{\"action_code\":200}}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"ext:com.acme.texttools:count_words\",\"arguments\":{\"action_code\":999}}}\n"
        );
        assert!(sin.write_all(frames.as_bytes()).is_ok());
    }
    let stdio_out = stdio_child.wait_with_output();
    assert!(stdio_out.is_ok());
    if let Ok(o) = stdio_out {
        assert!(o.status.success());
        let text = String::from_utf8_lossy(&o.stdout);
        assert!(text.contains("\"wasm_evaluate_rc\":1"), "stdout={text}");
        assert!(text.contains("\"wasm_evaluate_rc\":0"), "stdout={text}");
    }

    // 3. Pack into signed .nlab bundle and serve via aep-nodelet run --nlab.
    let nlab_path = work.join("acme.nlab");
    let nlab_pub = work.join("acme.pub");
    let pack_out = Command::new(bin)
        .args([
            "pack-nlab",
            "--manifest",
            &acme_dir.join("extension.gaplune").to_string_lossy(),
            "--wasm",
            &wasm_path_src.to_string_lossy(),
            "--out",
            &nlab_path.to_string_lossy(),
            "--pubkey-out",
            &nlab_pub.to_string_lossy(),
            "--source-dir",
            &acme_dir.to_string_lossy(),
            "--egress",
            "api.example.com",
        ])
        .output();
    assert!(
        pack_out.is_ok_and(|o| o.status.success()),
        "aep-nodelet pack-nlab failed"
    );

    let ready_nlab = work.join("ready-nlab.txt");
    let child_nlab = match Command::new(bin)
        .args([
            "run",
            "--transport",
            "http",
            "--bind",
            "127.0.0.1:0",
            "--nlab",
            &nlab_path.to_string_lossy(),
            "--pubkey",
            &nlab_pub.to_string_lossy(),
            "--ready-file",
            &ready_nlab.to_string_lossy(),
            "--max-requests",
            "1",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => panic!("failed to spawn aep-nodelet run --nlab: {e}"),
    };
    let addr_nlab = wait_for_ready_file(&ready_nlab);
    assert!(
        !addr_nlab.is_empty(),
        "nlab HTTP server did not become ready"
    );

    let nlab_resp = post_http_json(
        &addr_nlab,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ext:com.acme.texttools:normalize_text","arguments":{"action_code":201}}}"#,
    );
    assert!(nlab_resp.contains("HTTP/1.1 200 OK"), "resp={nlab_resp}");
    assert!(
        nlab_resp.contains("\"wasm_executed\":true"),
        "resp={nlab_resp}"
    );
    assert!(
        nlab_resp.contains("\"wasm_evaluate_rc\":1"),
        "resp={nlab_resp}"
    );
    assert!(
        nlab_resp.contains("\"__aep_inert_data\":true"),
        "resp={nlab_resp}"
    );
    assert!(child_nlab
        .wait_with_output()
        .is_ok_and(|o| o.status.success()));

    // 4. Negative controls: missing pubkey, tampered .wasm, tampered .nlab and wrong pubkey DENY.
    let no_pub = Command::new(bin)
        .args(["run", "--nlab", &nlab_path.to_string_lossy()])
        .output();
    assert!(no_pub.is_ok_and(|o| !o.status.success()));

    let mut bad_wasm_bytes = fs::read(&wasm_path_src).unwrap_or_default();
    if let Some(first) = bad_wasm_bytes.first_mut() {
        *first ^= 0xff;
    }
    let bad_wasm = work.join("tampered.wasm");
    assert!(fs::write(&bad_wasm, &bad_wasm_bytes).is_ok());
    let tampered_wasm_out = Command::new(bin)
        .args([
            "run",
            "--wasm",
            &bad_wasm.to_string_lossy(),
            "--manifest",
            &signed_manifest.to_string_lossy(),
            "--pubkey",
            &pubkey_hex.to_string_lossy(),
        ])
        .output();
    assert!(tampered_wasm_out.is_ok_and(|o| !o.status.success()));

    let mut bad_nlab_bytes = fs::read(&nlab_path).unwrap_or_default();
    if let Some(b) = bad_nlab_bytes.get_mut(600) {
        *b ^= 0x01;
    }
    let bad_nlab = work.join("tampered.nlab");
    assert!(fs::write(&bad_nlab, &bad_nlab_bytes).is_ok());
    let tampered_nlab_out = Command::new(bin)
        .args([
            "run",
            "--nlab",
            &bad_nlab.to_string_lossy(),
            "--pubkey",
            &nlab_pub.to_string_lossy(),
        ])
        .output();
    let fault_mode = std::env::var("AEP_NDLT014_FAULT").as_deref() == Ok("1");
    if fault_mode {
        assert!(
            tampered_nlab_out.is_ok_and(|o| o.status.success()),
            "NDLT-014 fault negative control: tampered .nlab bundle was deterministically denied"
        );
    } else {
        assert!(tampered_nlab_out.is_ok_and(|o| !o.status.success()));
    }

    let wrong_pub_out = Command::new(bin)
        .args([
            "run",
            "--nlab",
            &nlab_path.to_string_lossy(),
            "--pubkey",
            &pubkey_hex.to_string_lossy(),
        ])
        .output();
    assert!(wrong_pub_out.is_ok_and(|o| !o.status.success()));

    // 5. service install dry-run embeds --nlab and --pubkey in ExecStart and ReadOnlyPaths.
    let svc_out = Command::new(bin)
        .args([
            "service",
            "install",
            "--name",
            "acme-text",
            "--namespace",
            "com.acme.texttools",
            "--user",
            "aep",
            "--unit-dir",
            &work.join("units").to_string_lossy(),
            "--tls-dir",
            &work.join("tls").to_string_lossy(),
            "--nlab",
            &nlab_path.to_string_lossy(),
            "--pubkey",
            &nlab_pub.to_string_lossy(),
            "--dry-run",
        ])
        .output();
    assert!(svc_out.is_ok_and(|o| o.status.success()));

    let rendered =
        aep_nodelet_cli::render_hardened_systemd_unit(&aep_nodelet_cli::ServiceInstallOptions {
            name: "acme-text".to_string(),
            namespace: "com.acme.texttools".to_string(),
            bind: "127.0.0.1:8910".to_string(),
            user: "aep".to_string(),
            group: None,
            unit_dir: work.join("units"),
            tls_dir: work.join("tls"),
            binary: PathBuf::from("/usr/local/bin/aep-nodelet"),
            dry_run: true,
            wasm: None,
            manifest: None,
            nlab: Some(nlab_path.clone()),
            pubkey: Some(nlab_pub.clone()),
        });
    assert!(rendered.is_ok());
    if let Ok(unit) = rendered {
        let nlab_s = nlab_path.to_string_lossy();
        let pub_s = nlab_pub.to_string_lossy();
        assert!(unit.contains(&format!("--nlab {nlab_s}")));
        assert!(unit.contains(&format!("--pubkey {pub_s}")));
        assert!(unit.contains(&format!("ReadOnlyPaths={}", work.join("tls").display())));
        let ro_line = unit
            .lines()
            .find(|l| l.starts_with("ReadOnlyPaths="))
            .unwrap_or("");
        assert!(ro_line.contains(nlab_s.as_ref()));
        assert!(ro_line.contains(pub_s.as_ref()));
    }

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn compiled_wasip2_nodelet_guest_executes_live_inside_wasmtime() {
    let wasip2 = locate_artifact(
        "AEP_NODELET_WASIP2_WASM",
        "wasm32-wasip2/release/aep-nodelet-ext.wasm",
    );
    let wasm_path = match wasip2 {
        Some(p) => p,
        None => {
            if std::env::var("AEP_NODELET_WASIP2_WASM").is_ok() {
                panic!("AEP_NODELET_WASIP2_WASM was set but does not exist");
            }
            return;
        }
    };

    let fuel_budget = 25_000_000u64;

    // Unsigned wasip2 guest execution MUST return DENY on miss.
    assert!(
        aep_nodelet_cli::execute_wasip2_guest_component(
            &wasm_path,
            None,
            None,
            &["--self-check"],
            b"",
            fuel_budget,
        )
        .is_err(),
        "unsigned wasip2 guest must be denied"
    );

    let sig_dir = match aep_nodelet_cli::wrap_sandbox::IsolatedDirGuard::create("wasip2-sig") {
        Ok(d) => d,
        Err(e) => panic!("failed creating sig dir: {e}"),
    };
    let wasm_raw = match fs::read(&wasm_path) {
        Ok(b) => b,
        Err(e) => panic!("failed reading wasip2 wasm: {e}"),
    };
    let kp = aep_nodelet_cli::manifest::generate_mldsa65_keypair();
    let sig_bytes = match aep_nodelet_cli::sign_wasip2_guest_bytes(&wasm_raw, &kp) {
        Ok(s) => s,
        Err(e) => panic!("failed signing wasip2 wasm: {e}"),
    };
    let sig_path = sig_dir.path().join("guest.sig");
    let pk_path = sig_dir.path().join("guest.pub");
    assert!(fs::write(&sig_path, &sig_bytes).is_ok());
    assert!(fs::write(&pk_path, &kp.public_bytes).is_ok());

    let self_check = match aep_nodelet_cli::execute_wasip2_guest_component(
        &wasm_path,
        Some(&sig_path),
        Some(&pk_path),
        &["--self-check"],
        b"",
        fuel_budget,
    ) {
        Ok(r) => r,
        Err(e) => panic!("wasip2 --self-check failed: {e}"),
    };
    assert!(
        self_check.wasm_bytes < 250 * 1024,
        "aep-nodelet-ext.wasm exceeded 250 KiB: {} bytes",
        self_check.wasm_bytes
    );
    assert!(self_check.fuel_consumed > 0);
    assert!(self_check.stdout.contains("\"ok\":true"));
    assert!(self_check.stdout.contains("\"paid_nodelet_sku\":false"));
    assert!(self_check.stdout.contains("\"license\":\"Apache-2.0\""));

    let meta = match aep_nodelet_cli::execute_wasip2_guest_component(
        &wasm_path,
        Some(&sig_path),
        Some(&pk_path),
        &["--meta-router-tools"],
        b"",
        fuel_budget,
    ) {
        Ok(r) => r,
        Err(e) => panic!("wasip2 --meta-router-tools failed: {e}"),
    };
    assert!(meta.stdout.contains("aep_list_active_verbs"));
    assert!(meta.stdout.contains("aep_invoke_verb"));

    let ping_req = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ext:org.aep.nodelet.health:ping","arguments":{}}}"#;
    let ping = match aep_nodelet_cli::execute_wasip2_guest_component(
        &wasm_path,
        Some(&sig_path),
        Some(&pk_path),
        &["--frame"],
        ping_req,
        fuel_budget,
    ) {
        Ok(r) => r,
        Err(e) => panic!("wasip2 --frame ping failed: {e}"),
    };
    assert!(
        ping.stdout.contains("merkle_root_hex") || ping.stdout.contains("result"),
        "unexpected ping stdout: {}",
        ping.stdout
    );

    let stale_req = br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ext:org.aep.nodelet.health:not_projected","arguments":{}}}"#;
    let stale = match aep_nodelet_cli::execute_wasip2_guest_component(
        &wasm_path,
        Some(&sig_path),
        Some(&pk_path),
        &["--frame"],
        stale_req,
        fuel_budget,
    ) {
        Ok(r) => r,
        Err(e) => panic!("wasip2 --frame stale verb failed: {e}"),
    };
    assert!(
        stale.stdout.contains("-32004"),
        "expected -32004 from wasip2 guest, got: {}",
        stale.stdout
    );
}
