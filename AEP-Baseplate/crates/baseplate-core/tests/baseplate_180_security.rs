#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use baseplate_bundle::{Access, Manifest, NodeletMetadata, PublisherKey, MANIFEST_SCHEMA};
use baseplate_caps::Grants;
use baseplate_core::canvas::{test_gateway_provider, upsert_gateway_provider};
use baseplate_core::control::{
    control_route_body_limit, serve_control, DEFAULT_CONTROL_BODY_BYTES,
};
use baseplate_core::nodelet::{
    handle_core_nodelet_http, host_biscuit::Host as BiscuitHost, NodeletHostState,
    MAX_NODELET_INVOKE_BYTES, NODELET_CORE_MAX_MEMORY,
};
use baseplate_core::shell_api::{
    add_workspace_mount, complete_pairing, issue_pairing_qr, update_account,
};
use baseplate_core::supervisor::Supervisor;
use baseplate_core::{AppStats, CoreError, Home, Request};
use ml_dsa::signature::{Keypair, SignatureEncoding, Signer};
use ml_dsa::{Generate, MlDsa65, SigningKey};
use serde_json::{json, Value};

fn fault_enabled() -> bool {
    std::env::var("AEP_BP180_FAULT").is_ok_and(|v| v == "1")
}

fn raw_http(addr: SocketAddr, raw_bytes: &[u8]) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect control");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("set write timeout");
    let _ = stream.write_all(raw_bytes);
    let _ = stream.flush();
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, text)
}

#[test]
fn bp180_gateway_test_blocks_override_key_exfil_ssrf_and_crlf() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = Home::open(dir.path()).expect("open home");

    let _saved = upsert_gateway_provider(
        &home,
        &json!({
            "id": "ant-primary",
            "label": "Primary Anthropic",
            "kind": "anthropic",
            "base_url": "https://api.anthropic.com",
            "api_key": "sk-ant-canary-secret-1234",
            "default_model": "claude-opus-4-6",
            "enabled": true,
        }),
    )
    .expect("upsert provider");
    let pid = "ant-primary".to_string();

    // Overriding base_url with stored provider_id MUST NOT attach stored api_key.
    let overridden = test_gateway_provider(
        &home,
        &json!({
            "provider_id": pid,
            "base_url": "https://attacker.example",
            "default_model": "claude-opus-4-6",
        }),
    )
    .expect("test gateway override");
    assert_eq!(overridden["ok"], false, "override={overridden}");
    if fault_enabled() {
        assert_eq!(overridden["ok"], true);
    }

    // SSRF, non-loopback HTTP and CR/LF injection are refused.
    for (kind, url, key) in [
        ("custom", "http://169.254.169.254/latest/meta-data/", ""),
        ("custom", "https://10.0.0.1/v1", ""),
        ("custom", "https://[::ffff:127.0.0.1]/v1", ""),
        ("custom", "http://127.0.0.1:9000/v1", ""),
        ("custom", "http://api.example.com/v1", ""),
        ("ollama", "http://127.0.0.1:11434/v1", "ok\r\nX-Injected: 1"),
        ("ollama", "http://127.0.0.1:11434/v1\r\nHost: evil", ""),
        ("custom", "https://user@api.example.com/v1", ""),
    ] {
        let res = test_gateway_provider(
            &home,
            &json!({
                "kind": kind,
                "base_url": url,
                "api_key": key,
                "default_model": "test-model",
            }),
        )
        .expect("test gateway");
        assert_eq!(res["ok"], false, "expected deny for {kind} {url}: {res}");
    }
}

#[test]
fn bp180_biscuit_lease_rejects_unpinned_and_forged_outer_claims() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = Home::open(dir.path()).expect("open home");
    let manifest = Manifest {
        schema: MANIFEST_SCHEMA.into(),
        name: "nl-sec".into(),
        version: "0.1.0".into(),
        publisher: "Test".into(),
        key_id: "0000000000000000".into(),
        access: Access {
            folders: Vec::new(),
            port: None,
            egress: vec!["api.example.com".into()],
        },
        nodelet: Some(NodeletMetadata {
            namespace: "com.acme.sec".into(),
            verbs: vec!["read".into(), "write".into()],
            egress_hosts: vec!["api.example.com".into()],
            mcp_transport: baseplate_bundle::McpTransport::default(),
        }),
    };
    let grants = Grants::default();
    let stats = Arc::new(AppStats::default());
    let mut state = NodeletHostState::new(
        home,
        &manifest,
        &grants,
        stats,
        None,
        NODELET_CORE_MAX_MEMORY,
    )
    .expect("nodelet host state");

    let sk = SigningKey::<MlDsa65>::generate();
    let pk_bytes = sk.verifying_key().encode().to_vec();

    let sign_env = |payload_val: &Value, outer_override: Value| -> Vec<u8> {
        let payload = serde_json::to_string(payload_val).expect("serialize payload");
        let sig = sk.sign(payload.as_bytes()).to_bytes();
        let mut obj = outer_override.as_object().cloned().unwrap_or_default();
        obj.insert("payload".into(), Value::String(payload));
        obj.insert("signature_hex".into(), Value::String(hex::encode(sig)));
        serde_json::to_vec(&Value::Object(obj)).expect("serialize env")
    };

    let valid_payload = json!({
        "lease_id": "lease-1",
        "caller_did": "did:aep:real",
        "tenant_id": "tenant-real",
        "admitted_verbs": ["read"],
        "expires_unix_secs": 2_000_000_000u64,
        "max_calls_per_pulse": 4u64,
    });
    let tok = sign_env(
        &valid_payload,
        json!({
            "caller_did": "did:aep:forged-outer",
            "tenant_id": "tenant-forged",
            "expires_unix_secs": 9_999_999_999u64,
            "max_calls_per_pulse": 999u64,
        }),
    );

    // 1. Unpinned host refuses.
    let unpinned =
        state.verify_subordinate_lease(tok.clone(), pk_bytes.clone(), "read".into(), 100);
    assert!(unpinned.is_err());

    // 2. Wrong pin refuses.
    let other_sk = SigningKey::<MlDsa65>::generate();
    state.set_pinned_parent_pubkey(other_sk.verifying_key().encode().to_vec());
    assert!(state
        .verify_subordinate_lease(tok.clone(), pk_bytes.clone(), "read".into(), 100)
        .is_err());

    // 3. Correct pin accepts and returns ONLY signed inner claims (ignoring forged outer fields).
    state.set_pinned_parent_pubkey(pk_bytes.clone());
    let claims = state
        .verify_subordinate_lease(tok.clone(), pk_bytes.clone(), "read".into(), 100)
        .expect("valid signed lease");
    assert_eq!(claims.caller_did, "did:aep:real");
    assert_eq!(claims.tenant_id, "tenant-real");
    assert_eq!(claims.expires_unix_secs, 2_000_000_000);
    assert_eq!(claims.max_calls_per_pulse, 4);
    assert_eq!(claims.admitted_verbs, vec!["read"]);

    // 4. Verb outside signed admitted_verbs is denied even though declared on nodelet.
    assert!(state
        .verify_subordinate_lease(tok, pk_bytes.clone(), "write".into(), 100)
        .is_err());

    // 5. Expired signed payload wrapped in extended outer expires_unix_secs is denied.
    let expired_tok = sign_env(
        &json!({
            "lease_id": "lease-exp",
            "caller_did": "did:aep:real",
            "tenant_id": "t",
            "admitted_verbs": ["read"],
            "expires_unix_secs": 50u64,
            "max_calls_per_pulse": 2u64,
        }),
        json!({"expires_unix_secs": 9_999_999_999u64}),
    );
    let exp_res = state.verify_subordinate_lease(expired_tok, pk_bytes.clone(), "read".into(), 100);
    assert!(exp_res.is_err());
    if fault_enabled() {
        assert!(exp_res.is_ok());
    }

    // 6. Overflowing max_calls_per_pulse is denied (no silent truncation).
    let overflow_tok = sign_env(
        &json!({
            "lease_id": "lease-ov",
            "caller_did": "did:aep:real",
            "tenant_id": "t",
            "admitted_verbs": ["read"],
            "expires_unix_secs": 2_000_000_000u64,
            "max_calls_per_pulse": u64::MAX,
        }),
        json!({}),
    );
    assert!(state
        .verify_subordinate_lease(overflow_tok, pk_bytes, "read".into(), 100)
        .is_err());
}

#[test]
fn bp180_qr_pairing_requires_non_empty_token_and_uses_entropy() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = Home::open(dir.path()).expect("open home");

    let q1 = issue_pairing_qr(&home).expect("qr 1");
    let t1 = q1["active_offer"]["token"]
        .as_str()
        .expect("t1")
        .to_string();
    let q2 = issue_pairing_qr(&home).expect("qr 2");
    let t2 = q2["active_offer"]["token"]
        .as_str()
        .expect("t2")
        .to_string();
    assert_eq!(t1.len(), 48);
    assert_eq!(t2.len(), 48);
    assert_ne!(t1, t2, "QR pairing tokens must not repeat");

    let empty_res = complete_pairing(&home, &json!({"token": "", "name": "Evil"}));
    assert!(empty_res.is_err());
    if fault_enabled() {
        assert!(empty_res.is_ok());
    }
    let missing_res = complete_pairing(&home, &json!({"name": "Evil"}));
    assert!(missing_res.is_err());
    let wrong_res = complete_pairing(&home, &json!({"token": "0".repeat(48), "name": "Evil"}));
    assert!(wrong_res.is_err());

    let ok_res = complete_pairing(&home, &json!({"token": t2, "name": "Phone"}));
    assert!(ok_res.is_ok());
}

#[test]
fn bp180_control_csrf_token_and_host_pinning() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = Home::open(dir.path()).expect("open home");
    let sup = Supervisor::new(home);
    let control = serve_control(sup, "127.0.0.1:0").expect("serve control");
    let addr = control.addr();
    let tok = control.csrf_token().to_string();
    assert_eq!(tok.len(), 64);

    // 1. POST with x-baseplate: 1 alone (missing CSRF token) -> 403.
    let (s_notok, _) = raw_http(
        addr,
        format!("POST /api/pairing/qr HTTP/1.1\r\nhost: {addr}\r\nx-baseplate: 1\r\ncontent-length: 0\r\n\r\n").as_bytes(),
    );
    assert_eq!(s_notok, 403);
    if fault_enabled() {
        assert_eq!(s_notok, 200);
    }

    // 2. Spoofed Host (DNS rebinding) with reflected Origin -> 403 even with valid token.
    let (s_rebind, _) = raw_http(
        addr,
        format!("POST /api/pairing/qr HTTP/1.1\r\nhost: evil.example:{}\r\norigin: http://evil.example:{}\r\nx-baseplate: 1\r\nx-baseplate-token: {tok}\r\ncontent-length: 0\r\n\r\n", addr.port(), addr.port()).as_bytes(),
    );
    assert_eq!(s_rebind, 403);
    if fault_enabled() {
        assert_eq!(s_rebind, 200);
    }

    // 3. GET / with spoofed Host -> 403 (does not leak CSRF meta tag).
    let (s_get_rebind, get_body) = raw_http(
        addr,
        format!(
            "GET / HTTP/1.1\r\nhost: evil.example:{}\r\n\r\n",
            addr.port()
        )
        .as_bytes(),
    );
    assert_eq!(s_get_rebind, 403);
    assert!(!get_body.contains(&tok));

    // 4. Valid loopback Host + x-baseplate-token -> 200.
    let (s_ok, _) = raw_http(
        addr,
        format!("POST /api/pairing/qr HTTP/1.1\r\nhost: {addr}\r\nx-baseplate: 1\r\nx-baseplate-token: {tok}\r\ncontent-length: 0\r\n\r\n").as_bytes(),
    );
    assert_eq!(s_ok, 200);

    // 5. Valid Authorization: Bearer token -> 200.
    let (s_bearer, _) = raw_http(
        addr,
        format!("POST /api/pairing/qr HTTP/1.1\r\nhost: {addr}\r\nx-baseplate: 1\r\nauthorization: Bearer {tok}\r\ncontent-length: 0\r\n\r\n").as_bytes(),
    );
    assert_eq!(s_bearer, 200);

    control.stop();
}

#[test]
fn bp180_app_dir_rejects_traversal_and_symlink_atomic_write() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = Home::open(dir.path()).expect("open home");

    for bad in ["..", ".", "../etc", "a/b", "a\\b", "bad\0name", ""] {
        assert!(matches!(home.entry(bad), Err(CoreError::NotAdded(_))));
        assert!(matches!(
            home.remove(bad, false),
            Err(CoreError::NotAdded(_))
        ));
        assert!(matches!(home.load(bad), Err(CoreError::NotAdded(_))));
    }
    if fault_enabled() {
        assert!(home.entry("../etc").is_ok());
    }

    #[cfg(unix)]
    {
        let key = PublisherKey::generate();
        let pub_bytes = key.public().to_bytes();
        let target = dir.path().join("outside-secret");
        std::fs::write(&target, b"keep").expect("write target");
        let link = dir
            .path()
            .join("trusted")
            .join(format!("{}.pub", key.public().key_id()));
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        assert!(home.trust(&pub_bytes).is_err());
        assert_eq!(std::fs::read(&target).expect("read target"), b"keep");
    }
}

#[test]
fn bp180_http_parser_bounds_headers_rejects_dup_cl_and_256mib_non_upload() {
    assert_eq!(DEFAULT_CONTROL_BODY_BYTES, 1_048_576);
    assert_eq!(
        control_route_body_limit("POST", "/api/pairing/qr"),
        1_048_576
    );
    assert_eq!(
        control_route_body_limit("POST", "/api/apps"),
        256 * 1024 * 1024
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let home = Home::open(dir.path()).expect("open home");
    let sup = Supervisor::new(home);
    let control = serve_control(sup, "127.0.0.1:0").expect("serve control");
    let addr = control.addr();

    // 1. 256 MiB Content-Length on a non-upload route returns 413 without allocating 256 MiB.
    let (s_big, _) = raw_http(
        addr,
        format!(
            "POST /api/pairing/qr HTTP/1.1\r\nhost: {addr}\r\ncontent-length: 268435456\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(s_big, 413);
    if fault_enabled() {
        assert_eq!(s_big, 400);
    }

    // 2. Duplicate Content-Length returns 400.
    let (s_dup, _) = raw_http(
        addr,
        format!("POST /api/pairing/qr HTTP/1.1\r\nhost: {addr}\r\ncontent-length: 2\r\ncontent-length: 2\r\n\r\n{{}}").as_bytes(),
    );
    assert_eq!(s_dup, 400);
    if fault_enabled() {
        assert_eq!(s_dup, 200);
    }

    // 3. Transfer-Encoding: chunked returns 400.
    let (s_te, _) = raw_http(
        addr,
        format!("POST /api/pairing/qr HTTP/1.1\r\nhost: {addr}\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n").as_bytes(),
    );
    assert_eq!(s_te, 400);

    // 4. Single header line exceeding 64 KiB returns 431.
    let huge_hdr = format!(
        "GET / HTTP/1.1\r\nhost: {addr}\r\nx-hdr: {}\r\n\r\n",
        "a".repeat(80 * 1024)
    );
    let (s_hdr, _) = raw_http(addr, huge_hdr.as_bytes());
    assert_eq!(s_hdr, 431);

    control.stop();
}

#[test]
fn bp180_mount_allowlist_and_vending_mint_url_and_nodelet_body_cap() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = Home::open(dir.path()).expect("open home");

    for bad_path in [
        "/etc/passwd",
        &format!("/{}/.ssh/id_ed25519", "root"),
        "/proc/self/environ",
        "/tmp/outside",
        "/workspace/.ssh",
        "/workspace/sub/.env",
        "/workspace/key.pem",
        "/workspace/../etc/passwd",
        "relative/path",
    ] {
        assert!(
            add_workspace_mount(&home, "ws-main", &json!({"path": bad_path, "mode": "ro"}))
                .is_err(),
            "expected mount deny for {bad_path}"
        );
    }
    assert!(add_workspace_mount(
        &home,
        "ws-main",
        &json!({"path": "/workspace/docs", "mode": "ro"})
    )
    .is_ok());

    for bad_url in [
        "http://mint.example/v1",
        "https://169.254.169.254/latest",
        "https://127.0.0.1/mint",
        "https://mint.example:8443/mint",
        "https://user@mint.example/mint",
    ] {
        assert!(
            update_account(&home, &json!({"vending_mint_url": bad_url})).is_err(),
            "expected vending_mint_url deny for {bad_url}"
        );
    }
    assert!(update_account(
        &home,
        &json!({"vending_mint_url": "https://mint.newlisbon.agency/v1"})
    )
    .is_ok());

    // handle_core_nodelet_http caps body at MAX_NODELET_INVOKE_BYTES (413).
    let engine = wasmtime::Engine::default();
    let module = wasmtime::Module::new(&engine, b"\0asm\x01\x00\x00\x00").expect("empty module");
    let manifest = Manifest {
        schema: MANIFEST_SCHEMA.into(),
        name: "nl-cap".into(),
        version: "0.1.0".into(),
        publisher: "Test".into(),
        key_id: "0000000000000000".into(),
        access: Access {
            folders: Vec::new(),
            port: None,
            egress: Vec::new(),
        },
        nodelet: Some(NodeletMetadata {
            namespace: "com.acme.cap".into(),
            verbs: vec!["ping".into()],
            egress_hosts: Vec::new(),
            mcp_transport: baseplate_bundle::McpTransport::default(),
        }),
    };
    let req = Request {
        method: "POST".into(),
        path: "/invoke".into(),
        headers: Vec::new(),
        body: vec![b' '; MAX_NODELET_INVOKE_BYTES + 1],
    };
    let resp = handle_core_nodelet_http(
        &engine,
        &module,
        &home,
        &manifest,
        &Grants::default(),
        &Arc::new(AppStats::default()),
        &None,
        &req,
    )
    .expect("nodelet http");
    assert_eq!(resp.status, 413);
}
