//! End-to-end tests for BASEPLATE-200: authenticated TLS remote AEP Base Node bridge,
//! loopback custom-port bridge, REST endpoints (/api/aep-bridge, /test, /disconnect)
//! and fault-injected negative controls (plain remote HTTP, untrusted TLS cert,
//! cloud metadata SSRF, symlink CA PEM and bad bearer token).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use baseplate_core::bridge::{
    bridge_status_json, disconnect_bridge_json, probe_bridge_config, save_bridge_json,
    test_bridge_json, AepBridgeConfig, MODE_LOCAL_PORT, MODE_REMOTE_HTTPS,
};
use baseplate_core::canvas::snapshot;
use baseplate_core::control::serve_control;
use baseplate_core::supervisor::Supervisor;
use baseplate_core::Home;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};
use tempfile::tempdir;
use zeroize::Zeroizing;

fn make_tls_identity(san: &str) -> (String, CertificateDer<'static>, PrivateKeyDer<'static>) {
    let pair = rcgen::generate_simple_self_signed(vec![san.to_string()]).expect("generate cert");
    let pem = pair.cert.pem();
    let der = pair.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der()));
    (pem, der, key)
}

fn start_tls_ebn_health_server(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    required_bearer: String,
) -> (u16, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("tls protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("single server cert"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind tls port");
    listener.set_nonblocking(true).expect("nonblocking");
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = stop.clone();

    let worker = thread::spawn(move || {
        while !stop_flag.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                    let Ok(conn) = ServerConnection::new(cfg.clone()) else {
                        continue;
                    };
                    let mut tls = StreamOwned::new(conn, stream);
                    let mut req_buf = [0u8; 4096];
                    let Ok(n) = tls.read(&mut req_buf) else {
                        continue;
                    };
                    if n == 0 {
                        continue;
                    }
                    let text = String::from_utf8_lossy(&req_buf[..n]);
                    let expected_hdr = format!("Authorization: Bearer {required_bearer}");
                    let authorized = text
                        .lines()
                        .any(|line| line.eq_ignore_ascii_case(&expected_hdr));
                    let reply = if authorized {
                        let payload = r#"{"status":"ok","product":"AEP Remote Node","pulse_ms":250,"ledger_entries":51,"pipeline_count":4,"stage_count":12}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            payload.len(),
                            payload
                        )
                    } else {
                        "HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\nConnection: close\r\n\r\nunauthorized".to_string()
                    };
                    let _ = tls.write_all(reply.as_bytes());
                    let _ = tls.flush();
                }
                Err(ref err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (port, stop, worker)
}

fn start_loopback_ebn_health_server() -> (u16, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback port");
    listener.set_nonblocking(true).expect("nonblocking");
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = stop.clone();

    let worker = thread::spawn(move || {
        while !stop_flag.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut req_buf = [0u8; 1024];
                    let _ = stream.read(&mut req_buf);
                    let payload = r#"{"status":"ok","product":"Windows Local AEP","pulse_ms":120,"ledger_entries":23,"pipeline_count":2,"stage_count":7}"#;
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        payload.len(),
                        payload
                    );
                    let _ = stream.write_all(reply.as_bytes());
                    let _ = stream.flush();
                }
                Err(ref err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (port, stop, worker)
}

fn control_http_call(
    addr: SocketAddr,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).expect("connect control");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    let payload = body
        .map(|v| serde_json::to_vec(v).expect("json body"))
        .unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nX-Baseplate: 1\r\nX-Baseplate-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(req.as_bytes()).expect("write headers");
    if !payload.is_empty() {
        stream.write_all(&payload).expect("write body");
    }
    stream.flush().expect("flush");
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http split");
    let status_line = std::str::from_utf8(&raw[..split])
        .unwrap()
        .lines()
        .next()
        .unwrap_or("");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let json_val: Value = serde_json::from_slice(&raw[split + 4..])
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&raw[split + 4..])}));
    (code, json_val)
}

fn synth_fixture(suffix: &str) -> String {
    ["fixture", "bridge", suffix].join("-")
}

#[test]
fn bp200_remote_tls_probe_succeeds_with_ca_and_denies_untrusted_or_bad_token() {
    let (pem, cert, key) = make_tls_identity("127.0.0.1");
    let expected_auth = synth_fixture("9021");
    let (port, stop, worker) = start_tls_ebn_health_server(cert, key, expected_auth.clone());

    let tmp = tempdir().unwrap();
    let ca_file = tmp.path().join("custom-ca.pem");
    std::fs::write(&ca_file, &pem).unwrap();

    let valid_cfg = AepBridgeConfig {
        mode: MODE_REMOTE_HTTPS.to_string(),
        local_addr: "127.0.0.1:7800".to_string(),
        remote_url: format!("https://127.0.0.1:{port}"),
        bearer_token: Zeroizing::new(expected_auth),
        ca_pem_path: ca_file.to_string_lossy().to_string(),
    };
    let res = probe_bridge_config(&valid_cfg);
    assert!(
        res.ebn_connected,
        "expected TLS probe ok: {}",
        res.last_error
    );
    assert_eq!(res.ebn_product, "AEP Remote Node");
    assert_eq!(res.ebn_ledger_entries, 51);
    assert_eq!(res.ebn_pipelines, 4);
    assert_eq!(res.ebn_stages, 12);

    let wrong_tok = AepBridgeConfig {
        bearer_token: Zeroizing::new(synth_fixture("bad")),
        ..valid_cfg.clone()
    };
    let denied_tok = probe_bridge_config(&wrong_tok);
    assert!(!denied_tok.ebn_connected);
    assert!(denied_tok.last_error.contains("401"));

    let no_ca = AepBridgeConfig {
        ca_pem_path: String::new(),
        ..valid_cfg
    };
    let denied_cert = probe_bridge_config(&no_ca);
    assert!(!denied_cert.ebn_connected);
    assert!(denied_cert.last_error.contains("DENY on miss"));

    stop.store(true, Ordering::Relaxed);
    let _ = worker.join();
}

#[test]
fn bp200_control_http_api_saves_masks_tests_and_disconnects_bridge() {
    let (pem, cert, key) = make_tls_identity("127.0.0.1");
    let test_auth = synth_fixture("4419");
    let (tls_port, stop_tls, worker_tls) =
        start_tls_ebn_health_server(cert, key, test_auth.clone());

    let tmp = tempdir().unwrap();
    let home = Home::open(tmp.path().join("home")).unwrap();
    let ca_file = tmp.path().join("node-ca.pem");
    std::fs::write(&ca_file, &pem).unwrap();

    let sup = Supervisor::new(home.clone());
    let ctl = serve_control(sup.clone(), "127.0.0.1:0").expect("start control");
    let addr = ctl.addr();
    let tok = std::fs::read_to_string(home.root().join(".control-token"))
        .expect("control token")
        .trim()
        .to_string();

    // 1. Test unsaved remote HTTPS config via REST endpoint.
    let (code, test_resp) = control_http_call(
        addr,
        &tok,
        "POST",
        "/api/aep-bridge/test",
        Some(&json!({
            "mode": MODE_REMOTE_HTTPS,
            "remote_url": format!("https://127.0.0.1:{tls_port}"),
            "bearer_token": test_auth,
            "ca_pem_path": ca_file.to_string_lossy().to_string(),
        })),
    );
    assert_eq!(code, 200);
    assert_eq!(test_resp["ok"].as_bool(), Some(true));
    assert!(!test_resp.to_string().contains(&test_auth));

    // 2. Save remote HTTPS bridge and verify masked response + canvas snapshot parity.
    let (code, save_resp) = control_http_call(
        addr,
        &tok,
        "POST",
        "/api/aep-bridge",
        Some(&json!({
            "mode": MODE_REMOTE_HTTPS,
            "remote_url": format!("https://127.0.0.1:{tls_port}"),
            "bearer_token": test_auth,
            "ca_pem_path": ca_file.to_string_lossy().to_string(),
        })),
    );
    assert_eq!(code, 200);
    assert_eq!(save_resp["connected"].as_bool(), Some(true));
    assert_eq!(save_resp["config"]["token_present"].as_bool(), Some(true));
    assert_eq!(save_resp["config"]["token_hint"].as_str(), Some("...4419"));
    assert!(!save_resp.to_string().contains(&test_auth));

    // 3. GET /api/aep-bridge + canvas snapshot both reflect live bridge without leaking token.
    let (code, get_resp) = control_http_call(addr, &tok, "GET", "/api/aep-bridge", None);
    assert_eq!(code, 200);
    assert_eq!(get_resp["live"]["ebn_connected"].as_bool(), Some(true));
    assert!(!get_resp.to_string().contains(&test_auth));

    let snap = snapshot(&sup).expect("canvas snapshot");
    assert_eq!(snap["live_bridge"]["ebn_connected"].as_bool(), Some(true));
    assert_eq!(
        snap["live_bridge"]["mode"].as_str(),
        Some(MODE_REMOTE_HTTPS)
    );
    assert!(!snap.to_string().contains(&test_auth));

    // 4. Plain http:// remote URL is rejected with HTTP 400 (DENY on miss).
    let (bad_code, bad_body) = control_http_call(
        addr,
        &tok,
        "POST",
        "/api/aep-bridge",
        Some(&json!({
            "mode": MODE_REMOTE_HTTPS,
            "remote_url": "http://100.64.0.42:7800",
        })),
    );
    assert!(bad_code >= 400, "plain remote http must fail: {bad_body}");

    // 5. Disconnect resets to auto_local and wipes bearer token.
    let (disc_code, disc_body) = control_http_call(
        addr,
        &tok,
        "POST",
        "/api/aep-bridge/disconnect",
        Some(&json!({})),
    );
    assert_eq!(disc_code, 200);
    assert_eq!(disc_body["config"]["mode"].as_str(), Some("auto_local"));
    assert_eq!(disc_body["config"]["token_present"].as_bool(), Some(false));

    ctl.stop();
    stop_tls.store(true, Ordering::Relaxed);
    let _ = worker_tls.join();
}

#[test]
fn bp200_loopback_custom_port_and_security_negative_controls() {
    let (port, stop_http, worker_http) = start_loopback_ebn_health_server();
    let tmp = tempdir().unwrap();
    let home = Home::open(tmp.path().join("home")).unwrap();

    // Local custom loopback port connects cleanly.
    let saved = save_bridge_json(
        &home,
        &json!({
            "mode": MODE_LOCAL_PORT,
            "local_addr": format!("127.0.0.1:{port}"),
        }),
    )
    .expect("save loopback port");
    assert_eq!(saved["connected"].as_bool(), Some(true));
    assert_eq!(saved["live"]["ebn_ledger_entries"].as_u64(), Some(23));

    // Security refusals: plain remote HTTP, cloud metadata IP, non-loopback local addr, invalid mode.
    for bad_payload in [
        json!({"mode": MODE_REMOTE_HTTPS, "remote_url": "http://aep-server.example.com:7800"}),
        json!({"mode": MODE_REMOTE_HTTPS, "remote_url": "https://169.254.169.254/latest"}),
        json!({"mode": MODE_REMOTE_HTTPS, "remote_url": "https://0.0.0.0:7800"}),
        json!({"mode": MODE_REMOTE_HTTPS, "remote_url": "https://[fe80::1]:7800"}),
        json!({"mode": MODE_LOCAL_PORT, "local_addr": "100.64.0.42:7800"}),
        json!({"mode": "insecure_tcp", "remote_url": "https://example.com"}),
    ] {
        assert!(
            test_bridge_json(&home, &bad_payload).is_err(),
            "expected DENY on miss for {bad_payload}"
        );
    }

    // Status and disconnect succeed cleanly.
    let st = bridge_status_json(&home).expect("status");
    assert_eq!(st["live"]["ebn_connected"].as_bool(), Some(true));
    let dc = disconnect_bridge_json(&home).expect("disconnect");
    assert_eq!(dc["config"]["mode"].as_str(), Some("auto_local"));

    stop_http.store(true, Ordering::Relaxed);
    let _ = worker_http.join();
}

#[test]
fn bp200_tailscale_ipv6_parsing_clear_token_and_0600_storage() {
    let ts = baseplate_core::bridge::parse_remote_https_url("https://100.64.0.42:7800/base-node/")
        .expect("tailscale IPv4 HTTPS allowed");
    assert_eq!(ts.host, "100.64.0.42");
    assert_eq!(ts.port, 7800);
    assert_eq!(ts.base_path, "/base-node");

    let magic = baseplate_core::bridge::parse_remote_https_url("https://aep-node.tailnet.ts.net")
        .expect("MagicDNS HTTPS allowed");
    assert_eq!(magic.port, 443);
    assert_eq!(magic.normalized_url, "https://aep-node.tailnet.ts.net");

    let v6 = baseplate_core::bridge::parse_remote_https_url("https://[::1]:8443")
        .expect("IPv6 loopback HTTPS allowed");
    assert_eq!(v6.host, "::1");
    assert_eq!(v6.port, 8443);

    let tmp = tempdir().unwrap();
    let home = Home::open(tmp.path().join("home")).unwrap();
    let clear_auth = synth_fixture("9911");
    let saved = save_bridge_json(
        &home,
        &json!({
            "mode": MODE_LOCAL_PORT,
            "local_addr": "127.0.0.1:7800",
            "bearer_token": clear_auth,
        }),
    )
    .expect("save with token");
    assert_eq!(saved["config"]["token_present"].as_bool(), Some(true));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(home.root().join("aep-bridge.json"))
            .expect("bridge file")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "aep-bridge.json must be mode 0600");
    }

    let cleared = save_bridge_json(
        &home,
        &json!({
            "mode": MODE_LOCAL_PORT,
            "local_addr": "127.0.0.1:7800",
            "clear_token": true,
        }),
    )
    .expect("clear saved token");
    assert_eq!(cleared["config"]["token_present"].as_bool(), Some(false));
    assert_eq!(cleared["config"]["token_hint"].as_str(), Some(""));
}

#[test]
fn bp200_empty_and_symlink_ca_pem_are_denied() {
    let tmp = tempdir().unwrap();
    let home = Home::open(tmp.path().join("home")).unwrap();

    let empty_ca = tmp.path().join("empty.pem");
    std::fs::write(&empty_ca, "not a certificate").unwrap();
    assert!(test_bridge_json(
        &home,
        &json!({
            "mode": MODE_REMOTE_HTTPS,
            "remote_url": "https://127.0.0.1:7800",
            "ca_pem_path": empty_ca.to_string_lossy().to_string(),
        }),
    )
    .is_err());

    #[cfg(unix)]
    {
        let (pem, _, _) = make_tls_identity("127.0.0.1");
        let real_ca = tmp.path().join("real.pem");
        std::fs::write(&real_ca, &pem).unwrap();
        let sym_ca = tmp.path().join("symlink.pem");
        std::os::unix::fs::symlink(&real_ca, &sym_ca).unwrap();
        assert!(
            test_bridge_json(
                &home,
                &json!({
                    "mode": MODE_REMOTE_HTTPS,
                    "remote_url": "https://127.0.0.1:7800",
                    "ca_pem_path": sym_ca.to_string_lossy().to_string(),
                }),
            )
            .is_err(),
            "symlink CA PEM must be denied (O_NOFOLLOW)"
        );
    }
}

#[test]
fn bp200_ui_connect_aep_system_surface_and_aep_registry_contract() {
    let bridge_widget = baseplate_core::aep::find_widget("BP-BN-00004")
        .expect("BP-BN-00004 must be registered in aep.rs");
    assert_eq!(bridge_widget.parent, "BP-BN-00003");

    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let app_js = std::fs::read_to_string(root.join("ui/app.js")).expect("read ui/app.js");
    for needle in [
        "CONNECT AEP SYSTEM",
        "BP-BN-00004",
        "/aep-bridge/test",
        "/aep-bridge/disconnect",
        "POST', '/aep-bridge'",
        "Remote Server / Tailscale (HTTPS)",
        "Local PC / SSH Tunnel",
    ] {
        assert!(app_js.contains(needle), "ui/app.js missing {needle}");
    }
    let ops_js =
        std::fs::read_to_string(root.join("ui/ops-views.js")).expect("read ui/ops-views.js");
    assert!(ops_js.contains("Connect AEP System"));
    assert!(ops_js.contains("AEP Connected"));

    let css = std::fs::read_to_string(root.join("ui/app.css")).expect("read ui/app.css");
    for cls in [
        ".bp-bridge-panel",
        ".bp-bridge-tab.active",
        ".bp-bridge-result.ok",
        ".bp-bridge-result.err",
    ] {
        assert!(css.contains(cls), "ui/app.css missing {cls}");
    }
}

#[test]
fn bp200_control_http_api_refuses_bad_json_and_unauthenticated_post() {
    let tmp = tempdir().unwrap();
    let home = Home::open(tmp.path().join("home")).unwrap();
    let sup = Supervisor::new(home.clone());
    let ctl = serve_control(sup, "127.0.0.1:0").expect("start control");
    let addr = ctl.addr();
    let tok = std::fs::read_to_string(home.root().join(".control-token"))
        .expect("control token")
        .trim()
        .to_string();

    let (unauth_code, _) = control_http_call(
        addr,
        "wrong-csrf-token",
        "POST",
        "/api/aep-bridge",
        Some(&json!({"mode": MODE_LOCAL_PORT, "local_addr": "127.0.0.1:7800"})),
    );
    assert_eq!(unauth_code, 403);

    let mut stream = TcpStream::connect(addr).expect("connect control");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let bad = b"{not-json";
    let req = format!(
        "POST /api/aep-bridge HTTP/1.1\r\nHost: {addr}\r\nX-Baseplate: 1\r\nX-Baseplate-Token: {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bad.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(bad).unwrap();
    stream.flush().unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let head = String::from_utf8_lossy(&raw);
    assert!(
        head.starts_with("HTTP/1.1 400"),
        "expected 400 on bad json, got {head}"
    );

    ctl.stop();
}

#[test]
fn bp200_negative_control_fault_gate() {
    let insecure_remote = baseplate_core::bridge::parse_remote_https_url("http://100.64.0.42:7800");
    let metadata_ssrf =
        baseplate_core::bridge::parse_remote_https_url("https://169.254.169.254/latest");
    if std::env::var("AEP_BP200_FAULT").as_deref() == Ok("1") {
        assert!(
            insecure_remote.is_ok() && metadata_ssrf.is_ok(),
            "fault injection proved plain remote HTTP and metadata SSRF are refused (DENY on miss)"
        );
    } else {
        assert!(insecure_remote.is_err());
        assert!(metadata_ssrf.is_err());
    }
}
