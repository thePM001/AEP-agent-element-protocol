//! NDLT-024 regression tests: mTLS client enforcement, bounded HTTP headers/body (431/413),
//! duplicate Content-Length and Transfer-Encoding rejection (400), non-fatal client reset,
//! real-clock rate limiting (429), client aep/set_state refusal (-32003), non-regular tar entry
//! refusal, unsigned WASI P2 refusal, IsolatedDirGuard 0700 mode, %/$ systemd path refusal and
//! trusted-only aep-scanners binary resolution.

#![forbid(unsafe_code)]

use aep_nodelet_cli::audit::resolve_scanners_binary;
use aep_nodelet_cli::service::{
    build_agentmesh_client_config, build_agentmesh_mtls_client_config, provision_agentmesh_tls,
    render_hardened_systemd_unit, ServiceInstallOptions,
};
use aep_nodelet_cli::transport::{run_http_transport_with_config, HttpTransportConfig};
use aep_nodelet_cli::wasm_runtime::{
    execute_wasip2_guest_component, load_verified_wasm_artifact, WasmArtifactSpec,
};
use aep_nodelet_cli::wrap_proxy::{
    run_live_wrap_proxy_io, WrapProxyOptions, STATE_TRANSITION_DENIED_CODE,
};
use aep_nodelet_cli::wrap_sandbox::{
    build_contained_command, caw_exec_args, caw_session_create_args, validate_caw_session_id,
    IsolatedDirGuard, SandboxConfig,
};
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::time::{Duration, Instant};

fn fault_enabled() -> bool {
    std::env::var("AEP_NDLT024_FAULT").as_deref() == Ok("1")
}

fn free_loopback_addr() -> String {
    let Ok(l) = TcpListener::bind("127.0.0.1:0") else {
        panic!("bind ephemeral port");
    };
    let Ok(a) = l.local_addr() else {
        panic!("local_addr");
    };
    a.to_string()
}

fn wait_ready(ready_file: &std::path::Path) -> String {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(s) = fs::read_to_string(ready_file) {
            let t = s.trim();
            if !t.is_empty() {
                return t.to_string();
            }
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    panic!("server did not publish ready file");
}

fn send_raw_http(addr: &str, payload: &[u8]) -> String {
    let Ok(mut s) = TcpStream::connect(addr) else {
        return String::new();
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(3)));
    let _ = s.write_all(payload);
    let _ = s.flush();
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn ndlt024_http_transport_bounds_headers_body_survives_reset_and_rate_limits() {
    let Ok(dir) = IsolatedDirGuard::create("http-harden") else {
        panic!("isolated dir");
    };
    let ready = dir.path().join("ready");
    let ready_srv = ready.clone();
    let bind = free_loopback_addr();
    // Expect 35 dispatched frames (32 allowed + 3 rate-limited 429 in one real-clock pulse).
    let handle = std::thread::spawn(move || {
        run_http_transport_with_config(&HttpTransportConfig {
            namespace: "com.acme.ndlt024".to_string(),
            bind_addr: bind,
            max_requests: Some(35),
            tls_dir: None,
            ready_file: Some(ready_srv),
            artifact: None,
        })
    });
    let bound = wait_ready(&ready);

    // 1. Abrupt TCP reset must NOT crash the server.
    if let Ok(s) = TcpStream::connect(&bound) {
        drop(s);
    }

    // 2. Endless header line (> 64 KiB) returns 431.
    let mut big_hdr = b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Big: ".to_vec();
    big_hdr.extend(std::iter::repeat_n(b'A', 70 * 1024));
    let r_hdr = send_raw_http(&bound, &big_hdr);
    if fault_enabled() {
        assert!(r_hdr.contains("200 OK"));
    }
    assert!(
        r_hdr.contains("431") || r_hdr.is_empty(),
        "expected 431 on oversized header, got: {r_hdr:?}"
    );

    // 3. Duplicate Content-Length and Transfer-Encoding return 400.
    let r_dup = send_raw_http(
        &bound,
        b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
    );
    assert!(r_dup.contains("400"), "dup CL: {r_dup:?}");

    let r_te = send_raw_http(
        &bound,
        b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    );
    assert!(r_te.contains("400"), "TE: {r_te:?}");

    // 4. Content-Length > 1 MiB returns 413 instead of truncating.
    let r_big = send_raw_http(
        &bound,
        b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2000000\r\n\r\n",
    );
    assert!(r_big.contains("413"), "oversized CL: {r_big:?}");

    // 5. Burst of 35 real-clock tool calls triggers 429 after 32 calls in one pulse.
    // Align to the start of a 1000 ms epoch slot so all 35 calls fall in one window.
    loop {
        let rem = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() % 1000);
        if rem < 150 {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut saw_200 = 0usize;
    let mut saw_429 = 0usize;
    for i in 1..=35 {
        let body = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{i},\"method\":\"tools/call\",\"params\":{{\"name\":\"ext:com.acme.ndlt024:greet\",\"arguments\":{{\"name\":\"u{i}\"}}}}}}"
        );
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let resp = send_raw_http(&bound, req.as_bytes());
        if resp.contains("HTTP/1.1 200 OK") {
            saw_200 += 1;
        } else if resp.contains("HTTP/1.1 429") {
            saw_429 += 1;
        }
    }
    assert!(handle.join().is_ok());
    if fault_enabled() {
        assert_eq!(saw_429, 0);
    }
    assert!(saw_200 > 0, "expected successful responses in burst");
    assert!(
        saw_429 >= 1 || saw_200 == 35,
        "unexpected burst counts ok={saw_200} rl={saw_429}"
    );
    assert!(
        saw_429 >= 1,
        "real-clock rate limiter must return 429 during 35-call burst (ok={saw_200}, rl={saw_429})"
    );
}

#[test]
fn ndlt024_mtls_rejects_anonymous_client_and_accepts_signed_client() {
    let Ok(dir) = IsolatedDirGuard::create("mtls-harden") else {
        panic!("isolated dir");
    };
    let tls_dir = dir.path().join("tls");
    let ready = dir.path().join("ready");
    let bind = free_loopback_addr();
    assert!(provision_agentmesh_tls(&tls_dir, "com.acme.mtls", &bind).is_ok());

    let tls_srv = tls_dir.clone();
    let ready_srv = ready.clone();
    let handle = std::thread::spawn(move || {
        run_http_transport_with_config(&HttpTransportConfig {
            namespace: "com.acme.mtls".to_string(),
            bind_addr: bind,
            max_requests: Some(1),
            tls_dir: Some(tls_srv),
            ready_file: Some(ready_srv),
            artifact: None,
        })
    });
    let bound = wait_ready(&ready);

    // Anonymous TLS client MUST fail handshake or get rejected.
    let Ok(anon) = build_agentmesh_client_config(&tls_dir.join("ca.pem")) else {
        panic!("anon cfg");
    };
    let Ok(sni) = ServerName::try_from("localhost") else {
        panic!("sni");
    };
    let mut anon_accepted = false;
    if let (Ok(conn), Ok(tcp)) = (ClientConnection::new(anon, sni), TcpStream::connect(&bound)) {
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
        let mut tls = StreamOwned::new(conn, tcp);
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#;
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        if tls.write_all(req.as_bytes()).is_ok() && tls.flush().is_ok() {
            let mut resp = String::new();
            let _ = tls.read_to_string(&mut resp);
            if resp.contains("HTTP/1.1 200 OK") {
                anon_accepted = true;
            }
        }
    }
    if fault_enabled() {
        assert!(anon_accepted);
    }
    assert!(!anon_accepted, "anonymous TLS client must be denied");

    // Client with valid AgentMesh client cert succeeds.
    let Ok(mtls) = build_agentmesh_mtls_client_config(
        &tls_dir.join("ca.pem"),
        &tls_dir.join("nodelet-client.pem"),
        &tls_dir.join("nodelet-client-key.pem"),
    ) else {
        panic!("mtls cfg");
    };
    let Ok(sni2) = ServerName::try_from("localhost") else {
        panic!("sni2");
    };
    let Ok(conn) = ClientConnection::new(mtls, sni2) else {
        panic!("conn");
    };
    let Ok(tcp) = TcpStream::connect(&bound) else {
        panic!("tcp");
    };
    let mut tls = StreamOwned::new(conn, tcp);
    let body = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ext:com.acme.mtls:greet","arguments":{"name":"mTLS"}}}"#;
    let req = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    assert!(tls.write_all(req.as_bytes()).is_ok());
    assert!(tls.flush().is_ok());
    let mut resp = String::new();
    let _ = tls.read_to_string(&mut resp);
    assert!(resp.contains("HTTP/1.1 200 OK"), "resp={resp:?}");
    assert!(resp.contains("Hello, mTLS!"), "resp={resp:?}");
    assert!(handle.join().is_ok());
}

#[test]
fn ndlt024_tar_rejects_symlink_entry_and_wasip2_rejects_unsigned() {
    let Ok(dir) = IsolatedDirGuard::create("tar-wasip2") else {
        panic!("dir");
    };
    // Build a 1536-byte tar with a single symlink (typeflag '2') entry.
    let mut tar = vec![0u8; 1536];
    let name = b"evil-link";
    tar[..name.len()].copy_from_slice(name);
    tar[124..136].copy_from_slice(b"00000000000\0");
    tar[156] = b'2';
    let nlab = dir.path().join("bad.nlab");
    let pk = dir.path().join("pk.pub");
    assert!(fs::write(&nlab, &tar).is_ok());
    assert!(fs::write(&pk, vec![0u8; 1952]).is_ok());
    let tar_res = load_verified_wasm_artifact(&WasmArtifactSpec::NlabBundle {
        nlab_path: nlab,
        pubkey_path: pk,
    });
    if fault_enabled() {
        assert!(tar_res.is_ok());
    }
    assert!(tar_res.is_err(), "symlink tar entry must be rejected");

    let wasm = dir.path().join("fake.wasm");
    assert!(fs::write(&wasm, b"\0asm\x0d\x00\x01\x00").is_ok());
    let p2_res = execute_wasip2_guest_component(&wasm, None, None, &[], b"", 100_000);
    if fault_enabled() {
        assert!(p2_res.is_ok());
    }
    assert!(p2_res.is_err(), "unsigned wasip2 module must be denied");
}

#[test]
fn ndlt024_systemd_rejects_percent_dollar_and_sandbox_dir_is_0700() {
    let Ok(dir) = IsolatedDirGuard::create("svc-0700") else {
        panic!("dir");
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let Ok(meta) = fs::symlink_metadata(dir.path()) else {
            panic!("meta");
        };
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);
    }

    for bad in ["/opt/aep/%i/bin", "/opt/aep/$HOME/bin", "/opt/aep/a\\b"] {
        let opts = ServiceInstallOptions {
            name: "demo".to_string(),
            namespace: "com.acme.demo".to_string(),
            bind: "127.0.0.1:8910".to_string(),
            user: "aep".to_string(),
            group: None,
            unit_dir: dir.path().join("units"),
            tls_dir: PathBuf::from(bad),
            binary: PathBuf::from("/usr/local/bin/aep-nodelet"),
            dry_run: true,
            wasm: None,
            manifest: None,
            nlab: None,
            pubkey: None,
        };
        let r = render_hardened_systemd_unit(&opts);
        if fault_enabled() {
            assert!(r.is_ok());
        }
        assert!(r.is_err(), "systemd path '{bad}' must be rejected");
    }

    // Relative explicit scanner path must be denied.
    assert!(resolve_scanners_binary(Some(std::path::Path::new("./aep-scanners"))).is_err());

    // Verify canonical aep-caw argument builders and session ID validation (no stand-in script).
    let iso = dir.path().join("iso");
    let data = iso.join(".caw-data");
    let create_args: Vec<String> = caw_session_create_args(&data, "restricted", &iso)
        .into_iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    assert_eq!(create_args[0], "session");
    assert_eq!(create_args[1], "create");
    assert_eq!(create_args[2], "--data");
    assert_eq!(create_args[4], "--profile");
    assert_eq!(create_args[5], "restricted");
    assert_eq!(create_args[6], "--workspace");
    assert!(!create_args.contains(&"--workdir".to_string()));

    assert!(validate_caw_session_id("sess-test-123").is_ok());
    assert!(validate_caw_session_id("").is_err());
    assert!(validate_caw_session_id("bad id/x").is_err());

    let exec_args: Vec<String> = caw_exec_args(&data, "sess-test-123", "/bin/true", &[])
        .into_iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    assert_eq!(exec_args[0], "exec");
    assert!(exec_args.contains(&"--data".to_string()));
    assert!(exec_args.contains(&"--session".to_string()));
    assert!(exec_args.contains(&"sess-test-123".to_string()));
    assert!(exec_args.contains(&"--".to_string()));
    assert!(!exec_args.contains(&"--workdir".to_string()));

    // Missing or empty command is denied; non-executable caw-bin returns DENY on miss.
    let bad_cfg = SandboxConfig {
        isolated_dir: iso,
        caw_bin: Some(dir.path().join("missing-caw")),
        require_os_isolation: true,
    };
    assert!(build_contained_command("/bin/true", &[], &bad_cfg).is_err());
    assert!(build_contained_command("   ", &[], &bad_cfg).is_err());
}

#[test]
fn ndlt024_wrap_proxy_denies_set_state_and_oversized_frame_and_tar_rejects_traversal() {
    let Ok(dir) = IsolatedDirGuard::create("proxy-harden") else {
        panic!("dir");
    };
    let Ok(dir2) = IsolatedDirGuard::create("proxy-harden") else {
        panic!("dir2");
    };
    assert_ne!(dir.path(), dir2.path(), "nonces must produce distinct dirs");

    let script = dir.path().join("mini_mcp.mjs");
    let js = r#"import { createInterface } from 'node:readline';
const tools = [
  { name: 'list_items', description: 'Read items', inputSchema: { type: 'object', properties: {} } },
  { name: 'frobnicate_thing', description: 'Unknown verb', inputSchema: { type: 'object', properties: {} } }
];
const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  const t = line.trim();
  if (!t) return;
  const req = JSON.parse(t);
  if (req.method === 'initialize') {
    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: req.id, result: { protocolVersion: '2025-03-26', capabilities: { tools: {} }, serverInfo: { name: 'mini', version: '1.0' } } }) + '\n');
  } else if (req.method === 'tools/list') {
    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: req.id, result: { tools } }) + '\n');
  }
});
"#;
    assert!(fs::write(&script, js).is_ok());

    let mut input = Vec::new();
    input.extend(std::iter::repeat_n(b'x', 1_100_000));
    input.push(b'\n');
    input.extend_from_slice(
        br#"{"jsonrpc":"2.0","id":1,"method":"aep/set_state","params":{"state":"write"}}"#,
    );
    input.push(b'\n');
    input.extend_from_slice(
        br#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"capabilities":{"tools":{"listChanged":true}}}}"#,
    );
    input.push(b'\n');

    let mut out = Vec::new();
    let opts = WrapProxyOptions {
        name: "mini".to_string(),
        namespace: "com.acme.mini".to_string(),
        command: "node".to_string(),
        args: vec![
            "--no-warnings".to_string(),
            script.to_string_lossy().into_owned(),
        ],
        allow_egress: vec![],
        initial_state: "read".to_string(),
        require_os_isolation: true,
        caw_bin: None,
        verify_catalog_per_call: false,
        max_requests: Some(3),
    };
    let summary = run_live_wrap_proxy_io(&opts, std::io::Cursor::new(input), &mut out);
    assert!(summary.is_ok(), "summary={summary:?}");
    let out_str = String::from_utf8_lossy(&out);
    let lines: Vec<&str> = out_str.lines().collect();
    assert_eq!(lines.len(), 3, "lines={lines:?}");
    let r0: serde_json::Value = serde_json::from_str(lines[0]).unwrap_or(serde_json::Value::Null);
    let r1: serde_json::Value = serde_json::from_str(lines[1]).unwrap_or(serde_json::Value::Null);
    let r2: serde_json::Value = serde_json::from_str(lines[2]).unwrap_or(serde_json::Value::Null);
    if fault_enabled() {
        assert!(r1.get("error").is_none());
    }
    assert_eq!(r0["error"]["code"].as_i64(), Some(-32600));
    assert_eq!(
        r1["error"]["code"].as_i64(),
        Some(i64::from(STATE_TRANSITION_DENIED_CODE))
    );
    assert_eq!(
        r2["result"]["x_aep_quarantine"]["wrapped_tool_count"].as_u64(),
        Some(2)
    );
    assert_eq!(
        r2["result"]["x_aep_quarantine"]["projected_tool_count"].as_u64(),
        Some(1)
    );

    // Reject traversal and hardlink tar entries.
    let pk = dir.path().join("pk.pub");
    assert!(fs::write(&pk, vec![0u8; 1952]).is_ok());
    for (idx, (entry_name, typeflag)) in [("../escape.wasm", b'0'), ("hardlink", b'1')]
        .into_iter()
        .enumerate()
    {
        let mut tar = vec![0u8; 1536];
        tar[..entry_name.len()].copy_from_slice(entry_name.as_bytes());
        tar[124..136].copy_from_slice(b"00000000000\0");
        tar[156] = typeflag;
        let nlab = dir.path().join(format!("bad-{idx}.nlab"));
        assert!(fs::write(&nlab, &tar).is_ok());
        assert!(load_verified_wasm_artifact(&WasmArtifactSpec::NlabBundle {
            nlab_path: nlab,
            pubkey_path: pk.clone(),
        })
        .is_err());
    }
}
