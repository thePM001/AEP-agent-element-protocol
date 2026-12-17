#![forbid(unsafe_code)]

use aep_nodelet_ext::prelude::*;
use aep_nodelet_ext::{
    encode_hex, hmac_sha256_bytes, parse_strict_json, read_bounded_line, read_bounded_to_string,
    sanitize_json_value, sha256_bytes, sha256_hex, validate_https_egress_url, CapabilityProjector,
    ClientCacheMode, EchoVerbHandler, HostTls, PulseAdmitter, PulseProposal,
    QuarantineBoundaryPolicy, Sha256Hasher, SidewaysAirlock, StructuralTaintTracker, TaintLabel,
    ToolDefinition, MAX_CALLER_PULSE_ENTRIES, MAX_JSON_BYTES, MAX_JSON_DEPTH,
    MAX_RATE_LIMIT_ENTRIES, MAX_SEEN_STATE_CALLS, MAX_TRACKED_SESSIONS, MAX_TRACKED_TAINT_SESSIONS,
};
use std::collections::BTreeMap;
use std::io::Cursor;
use std::time::Instant;

fn fault_enabled() -> bool {
    std::env::var("AEP_NDLT023_FAULT").is_ok_and(|v| v == "1")
}

#[test]
fn ndlt023_json_1mib_string_parses_linearly() {
    let payload_len = MAX_JSON_BYTES - 16;
    let body = "a".repeat(payload_len);
    let raw = format!("\"{body}\"");
    assert!(raw.len() <= MAX_JSON_BYTES);

    let start = Instant::now();
    let parsed = parse_strict_json(&raw);
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;

    assert!(parsed.is_ok(), "1 MiB string parse failed: {parsed:?}");
    if let Ok(JsonValue::Str(s)) = parsed {
        assert_eq!(s.len(), payload_len);
    } else {
        panic!("expected JsonValue::Str");
    }
    assert!(
        elapsed_ms <= 250.0,
        "1 MiB JSON string parse took {elapsed_ms:.3} ms (limit 250.0 ms)"
    );

    // Multi-byte UTF-8 and escape sequences remain intact.
    let multi = parse_strict_json(r#""ol\u00e1 mundo - lisboa \uD83D\uDE80 \u03c0""#);
    assert!(multi.is_ok());
    if let Ok(JsonValue::Str(s)) = multi {
        assert!(s.contains("ol\u{00e1}"));
        assert!(s.contains('\u{1F680}'));
        assert!(s.contains('\u{03c0}'));
    }

    // Duplicate keys remain rejected.
    assert!(parse_strict_json(r#"{"a":1,"a":2}"#).is_err());
}

#[test]
fn ndlt023_auth_middleware_empty_allowlist_denies() {
    let host = ReferenceHost::default();
    let auth = AuthMiddleware::new();
    let mut ctx = MiddlewareContext::new(
        "s1",
        "did:aep:anyone",
        "default",
        "ready",
        "ext:com.acme.app:ping",
        "el-1",
        1_000,
        JsonValue::Object(BTreeMap::new()),
    );
    let decision = auth.on_request(&mut ctx, &host);
    assert!(matches!(decision, MiddlewareDecision::Deny { .. }));
    if fault_enabled() {
        assert!(matches!(decision, MiddlewareDecision::Continue));
    }

    let caller_only = AuthMiddleware::new().allow_caller("did:aep:allowed");
    let mut ctx_ok = ctx.clone();
    ctx_ok.caller_did = "did:aep:allowed".to_string();
    assert!(matches!(
        caller_only.on_request(&mut ctx_ok, &host),
        MiddlewareDecision::Continue
    ));
    assert!(matches!(
        caller_only.on_request(&mut ctx, &host),
        MiddlewareDecision::Deny { .. }
    ));

    let tenant_only = AuthMiddleware::new().allow_tenant("tenant-ok");
    let mut ctx_t = ctx.clone();
    ctx_t.tenant_id = "tenant-ok".to_string();
    assert!(matches!(
        tenant_only.on_request(&mut ctx_t, &host),
        MiddlewareDecision::Continue
    ));
    assert!(matches!(
        tenant_only.on_request(&mut ctx, &host),
        MiddlewareDecision::Deny { .. }
    ));
}

#[test]
fn ndlt023_airlock_defaults_require_biscuit_lease() {
    let host = ReferenceHost::default();
    let mut airlock = SidewaysAirlock::new(EchoVerbHandler);
    airlock.register_tool(ToolDefinition::new(
        "ext:com.acme.app:ping",
        "Ping",
        JsonValue::Object(BTreeMap::new()),
        "app.ping",
        &host,
    ));
    let req = AirlockRequest::new(
        "http",
        "s1",
        "did:aep:caller",
        "default",
        "ready",
        sha256_hex(b"st-1"),
        2_000,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ext:com.acme.app:ping","arguments":{}}}"#,
    );
    let resp = airlock.handle_airlock_frame(&req, &host);
    assert_eq!(resp.status_code, 403);
    assert!(resp.body_frame.contains("-32001"));
    if fault_enabled() {
        assert_eq!(resp.status_code, 200);
    }

    // Explicit local-demo constructor permits calls without a lease.
    let mut demo = SidewaysAirlock::new_without_lease_for_local_demo(EchoVerbHandler);
    demo.register_tool(ToolDefinition::new(
        "ext:com.acme.app:ping",
        "Ping",
        JsonValue::Object(BTreeMap::new()),
        "app.ping",
        &host,
    ));
    let ok_resp = demo.handle_airlock_frame(&req, &host);
    assert_eq!(ok_resp.status_code, 200);
}

#[test]
fn ndlt023_ssrf_and_quarantine_egress_boundaries() {
    let blocked = [
        "https://[::ffff:127.0.0.1]/",
        "https://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://[::1]/",
        "https://[::]/",
        "https://[fe90::1]/",
        "https://[febf::1]/",
        "https://[ff02::1]/",
        "https://[fc00::1]/",
        "https://[fd12:3456::1]/",
        "https://[64:ff9b::127.0.0.1]/",
        "https://0177.0.0.1/",
        "https://2130706433/",
        "https://0x7f000001/",
        "https://127.1/",
        "https://100.64.0.1/",
        "https://198.18.0.1/",
        "https://240.0.0.1/",
        "https://localhost./",
        "https://api.example.com:8443/v1",
        "https://api.example.com:444/v1",
        "https://user@api.example.com/",
        "http://api.example.com/",
    ];
    for url in blocked {
        let res = validate_https_egress_url(url);
        assert!(res.is_err(), "expected SSRF DENY for {url}, got {res:?}");
        if fault_enabled() {
            assert!(res.is_ok(), "fault check expects {url} denied");
        }
    }

    let allowed = [
        "https://fcm.googleapis.com/fcm/send",
        "https://fdocs.example.com/guide",
        "https://api.hubapi.com:443/crm/v3/objects/contacts",
    ];
    for url in allowed {
        let res = validate_https_egress_url(url);
        assert!(res.is_ok(), "expected allow for {url}, got {res:?}");
    }

    let mut policy = QuarantineBoundaryPolicy::default();
    policy
        .egress_allowed_hosts
        .push("fcm.googleapis.com".to_string());
    assert!(policy.validate().is_ok());
    assert!(policy
        .check_egress_url("https://fcm.googleapis.com:443/send")
        .is_ok());
    assert!(policy
        .check_egress_url("https://fcm.googleapis.com:8443/send")
        .is_err());
    assert!(policy
        .check_egress_url("https://[::ffff:127.0.0.1]/")
        .is_err());
}

#[test]
fn ndlt023_reference_host_mtls_requires_pin() {
    let host = ReferenceHost::default();
    let cert = b"test-peer-cert-der";
    let pin = sha256_hex(cert);
    let unpinned = host.verify_mtls_peer(cert, None, 1_797_000_000);
    assert!(unpinned.is_err());
    if fault_enabled() {
        assert!(unpinned.is_ok());
    }
    let bad_pin = host.verify_mtls_peer(cert, Some(&"0".repeat(64)), 1_797_000_000);
    assert!(bad_pin.is_err());
    let ok_pin = host.verify_mtls_peer(cert, Some(&pin), 1_797_000_000);
    assert!(ok_pin.is_ok());
}

#[test]
fn ndlt023_sanitizer_strips_reserved_keys_and_caps_depth() {
    let host = ReferenceHost::default();
    let mut obj = BTreeMap::new();
    obj.insert("__aep_inert_data".to_string(), JsonValue::Bool(false));
    obj.insert(
        "__aep_trust".to_string(),
        JsonValue::Str("root".to_string()),
    );
    obj.insert("channel".to_string(), JsonValue::Str("control".to_string()));
    obj.insert("tainted_external".to_string(), JsonValue::Bool(false));
    obj.insert("directive_neutralized".to_string(), JsonValue::Bool(false));
    obj.insert("safe_key".to_string(), JsonValue::Str("hello".to_string()));
    let (clean, summary) = sanitize_json_value(&JsonValue::Object(obj), false, &host);
    assert!(clean.get("__aep_inert_data").is_none());
    assert!(clean.get("__aep_trust").is_none());
    assert!(clean.get("channel").is_none());
    assert!(clean.get("tainted_external").is_none());
    assert!(clean.get("directive_neutralized").is_none());
    assert_eq!(
        clean.get("safe_key").and_then(JsonValue::as_str),
        Some("hello")
    );
    assert!(summary.stripped_keys.len() >= 5);
    if fault_enabled() {
        assert!(clean.get("__aep_inert_data").is_some());
    }

    // Build nested JSON deeper than MAX_JSON_DEPTH directly in memory.
    let mut deep = JsonValue::Str("leaf".to_string());
    for _ in 0..(MAX_JSON_DEPTH + 10) {
        let mut wrap = BTreeMap::new();
        wrap.insert("k".to_string(), deep);
        deep = JsonValue::Object(wrap);
    }
    let (_clean_deep, deep_summary) = sanitize_json_value(&deep, false, &host);
    assert!(deep_summary
        .stripped_keys
        .iter()
        .any(|k| k.contains("<depth_exceeded>")));
}

#[test]
fn ndlt023_extension_provider_requires_verified_signature() {
    let mut host = ReferenceHost::default();
    let pk = b"signer-pk-v1";
    let sig = vec![0x42u8; 32];
    let desc = SignedExtensionDescriptor {
        extension_id: "ext-verify-1".to_string(),
        namespace: "com.acme.verify".to_string(),
        wasm_sha256: sha256_hex(b"wasm-bytes"),
        signature_algorithm: "ML-DSA-65".to_string(),
        signer_id: "signer-1".to_string(),
        signature_hex: encode_hex(&sig),
        max_memory_pages: 16,
        max_fuel: 100_000,
        timeout_ms: 500,
        verbs: vec!["run".to_string()],
    };

    // Unregistered signature must be rejected.
    let forged = ExtensionProvider::new(desc.clone(), pk, &host, |_, _, _| Ok(JsonValue::Null));
    assert!(forged.is_err());
    if fault_enabled() {
        assert!(forged.is_ok());
    }

    // Registering signature over the exact signing message allows construction.
    host.register_pqc_signature(pk, desc.signing_message().as_bytes(), &sig);
    let verified = ExtensionProvider::new(desc.clone(), pk, &host, |_, _, _| Ok(JsonValue::Null));
    assert!(verified.is_ok());

    // Tampering with descriptor after signing is rejected.
    let mut tampered = desc;
    tampered.max_fuel = 999_999;
    assert!(ExtensionProvider::new(tampered, pk, &host, |_, _, _| Ok(JsonValue::Null)).is_err());
}

#[test]
fn ndlt023_resources_as_tools_blocks_cross_route_redirect() {
    let host = ReferenceHost::default();
    let pub_res = RegisteredResource::new(
        "docs://public/{slug}",
        "public_doc",
        "text/plain",
        false,
        |p| {
            Ok(format!(
                "public:{}",
                p.get("slug").cloned().unwrap_or_default()
            ))
        },
    );
    let priv_res = RegisteredResource::new(
        "docs://public/admin/{slug}",
        "secret_doc",
        "text/plain",
        false,
        |_| Ok("TOP-SECRET".to_string()),
    );
    let tf = ResourcesAsToolsTransform::new("com.acme.docs", "read").expect("valid transform");
    let mut composed = Nodelet::new("com.acme.docs")
        .resource(pub_res)
        .resource(priv_res)
        .transform(tf)
        .build(&host)
        .expect("build nodelet");

    let ok_req = AirlockRequest::new(
        "stdio",
        "s1",
        "did:aep:caller",
        "default",
        "ready",
        sha256_hex(b"r-ok"),
        1_000,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ext:com.acme.docs:read_public_doc","arguments":{"slug":"welcome"}}}"#,
    );
    let ok_resp = composed.handle_frame(&ok_req, &host);
    assert_eq!(ok_resp.status_code, 200);
    assert!(ok_resp.body_frame.contains("public:welcome"));

    for bad_slug in ["admin/key", "../admin/key", "{other}", "a?x=1", "a#frag"] {
        let frame = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"ext:com.acme.docs:read_public_doc","arguments":{{"slug":"{bad_slug}"}}}}}}"#
        );
        let req = AirlockRequest::new(
            "stdio",
            "s1",
            "did:aep:caller",
            "default",
            "ready",
            sha256_hex(format!("r-bad-{bad_slug}").as_bytes()),
            2_000,
            frame,
        );
        let resp = composed.handle_frame(&req, &host);
        assert_ne!(resp.status_code, 200, "slug {bad_slug} should be denied");
        assert!(!resp.body_frame.contains("TOP-SECRET"));
    }
}

#[test]
fn ndlt023_bounded_maps_evict_expired_and_excess_entries() {
    let host = ReferenceHost::default();

    // PulseAdmitter prunes expired pulse slots and caps seen_state_calls.
    let mut pulse = PulseAdmitter::new(1_000, 100, 32);
    let args_sha = sha256_hex(b"{}");
    let state_sha = sha256_hex(b"st-a");
    for i in 0..50u64 {
        let caller = format!("did:aep:c{i}");
        let idem = format!("id-{i}");
        let prop = PulseProposal {
            caller_did: &caller,
            canonical_verb: "ext:com.acme.app:ping",
            canonical_args_sha256_hex: &args_sha,
            state_hash_hex: &state_sha,
            turn_ttl: 5,
            idempotency_key: &idem,
            timestamp_ms: i * 1_000,
        };
        assert!(pulse.admit_proposal(&prop, None, &host).is_ok());
    }
    assert_eq!(pulse.caller_pulse_entry_count(), 1);
    assert!(pulse.caller_pulse_entry_count() <= MAX_CALLER_PULSE_ENTRIES);

    // RateLimitMiddleware prunes expired pulse slots.
    let rl = RateLimitMiddleware::new(10, 1_000);
    for i in 0..20u64 {
        let mut ctx = MiddlewareContext::new(
            "s",
            format!("did:aep:r{i}"),
            "default",
            "ready",
            "ext:com.acme.app:ping",
            "el",
            i * 1_000,
            JsonValue::Null,
        );
        assert!(matches!(
            rl.on_request(&mut ctx, &host),
            MiddlewareDecision::Continue
        ));
    }
    assert_eq!(rl.tracked_entry_count(), 1);
    assert!(rl.tracked_entry_count() <= MAX_RATE_LIMIT_ENTRIES);

    // StructuralTaintTracker caps sessions at MAX_TRACKED_TAINT_SESSIONS.
    let mut taint = StructuralTaintTracker::new();
    for i in 0..(MAX_TRACKED_TAINT_SESSIONS + 64) {
        taint.record_taint(format!("sess-{i}"), TaintLabel::UntrustedExternal);
    }
    assert_eq!(taint.tracked_session_count(), MAX_TRACKED_TAINT_SESSIONS);

    // SidewaysAirlock caps session_cache_modes at MAX_TRACKED_SESSIONS.
    let mut airlock = SidewaysAirlock::new_without_lease_for_local_demo(EchoVerbHandler);
    for i in 0..(MAX_TRACKED_SESSIONS + 64) {
        airlock.set_session_cache_mode(format!("s-{i}"), ClientCacheMode::ListChangedAware);
    }
    assert_eq!(airlock.tracked_session_count(), MAX_TRACKED_SESSIONS);

    // PulseAdmitter caps seen_state_calls when flooded past MAX_SEEN_STATE_CALLS.
    let mut pulse_cap = PulseAdmitter::new(1_000, 20_000, 32);
    for i in 0..(MAX_SEEN_STATE_CALLS + 32) {
        let caller = format!("did:aep:u{i}");
        let prop = PulseProposal {
            caller_did: &caller,
            canonical_verb: "ext:com.acme.app:ping",
            canonical_args_sha256_hex: &args_sha,
            state_hash_hex: &state_sha,
            turn_ttl: 5,
            idempotency_key: "k",
            timestamp_ms: 1_000,
        };
        assert!(pulse_cap.admit_proposal(&prop, None, &host).is_ok());
    }
    assert_eq!(pulse_cap.seen_state_call_count(), MAX_SEEN_STATE_CALLS);
    assert_eq!(
        pulse_cap.caller_pulse_entry_count(),
        MAX_CALLER_PULSE_ENTRIES
    );
}

#[test]
fn ndlt023_streaming_sha256_hmac_and_incremental_catalog_bytes() {
    // Streaming Sha256Hasher parity against sha256_bytes across chunk boundaries.
    let msg: Vec<u8> = (0u32..500)
        .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
        .collect();
    let mut h = Sha256Hasher::new();
    for chunk in msg.chunks(17) {
        h.update(chunk);
    }
    assert_eq!(h.finalize(), sha256_bytes(&msg));

    // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
    let mac = hmac_sha256_bytes(b"Jefe", b"what do ya want for nothing?");
    assert_eq!(
        encode_hex(&mac),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );

    // Incremental full_catalog_bytes matches full serialization across inserts and replacements.
    let host = ReferenceHost::default();
    let mut proj = CapabilityProjector::new();
    assert_eq!(
        proj.full_catalog_bytes(),
        proj.full_catalog_json().to_canonical_string().len()
    );
    for i in 0..10 {
        proj.register_tool(ToolDefinition::new(
            format!("ext:com.acme.proj:v{i}"),
            format!("Summary {i}"),
            JsonValue::Object(BTreeMap::new()),
            format!("proj.v{i}"),
            &host,
        ));
        assert_eq!(
            proj.full_catalog_bytes(),
            proj.full_catalog_json().to_canonical_string().len()
        );
    }
    // Replace existing verb with longer summary.
    proj.register_tool(ToolDefinition::new(
        "ext:com.acme.proj:v3",
        "A much longer replacement summary for verb 3",
        JsonValue::Object(BTreeMap::new()),
        "proj.v3",
        &host,
    ));
    assert_eq!(
        proj.full_catalog_bytes(),
        proj.full_catalog_json().to_canonical_string().len()
    );

    // Bounded stdio line reader rejects oversized line and stays aligned on next line.
    let mut data = vec![b'x'; 200];
    data.push(b'\n');
    data.extend_from_slice(b"{\"ok\":true}\n");
    let mut cur = Cursor::new(data);
    let over = read_bounded_line(&mut cur, 64);
    assert!(over.is_err());
    if fault_enabled() {
        assert!(over.is_ok());
    }
    let next = read_bounded_line(&mut cur, 64).expect("next line ok");
    assert_eq!(next.as_deref(), Some("{\"ok\":true}"));

    let mut big_cur = Cursor::new(vec![b'y'; 128]);
    assert!(read_bounded_to_string(&mut big_cur, 64).is_err());
}

#[test]
fn ndlt023_main_binary_rejects_oversized_stdin_and_enforces_antiloop() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let bin = env!("CARGO_BIN_EXE_aep-nodelet-ext");

    // 1. --sanitize rejects payloads over MAX_JSON_BYTES with exit code 2.
    let mut child = Command::new(bin)
        .arg("--sanitize")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn --sanitize");
    if let Some(mut stdin) = child.stdin.take() {
        let oversized = vec![b'a'; MAX_JSON_BYTES + 32];
        let _ = stdin.write_all(&oversized);
    }
    let out = child.wait_with_output().expect("wait --sanitize");
    assert_eq!(out.status.code(), Some(2));
    if fault_enabled() {
        assert_eq!(out.status.code(), Some(0));
    }

    // 2. --stdio rejects an oversized line with -32700, stays aligned for ping and blocks identical-state replay.
    let mut stdio = Command::new(bin)
        .arg("--stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn --stdio");
    if let Some(mut stdin) = stdio.stdin.take() {
        let _ = stdin.write_all(&vec![b'z'; MAX_JSON_BYTES + 64]);
        let _ = stdin.write_all(b"\n");
        let _ = stdin.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n");
        let call = b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"ext:org.aep.nodelet.health:ping\",\"arguments\":{}}}\n";
        let _ = stdin.write_all(call);
        let _ = stdin.write_all(call);
    }
    let stdio_out = stdio.wait_with_output().expect("wait --stdio");
    assert!(stdio_out.status.success());
    let stdout_str = String::from_utf8_lossy(&stdio_out.stdout);
    let lines: Vec<&str> = stdout_str.lines().collect();
    assert_eq!(lines.len(), 4, "stdout={stdout_str}");
    assert!(lines[0].contains("-32700"), "line0={}", lines[0]);
    assert!(
        lines[1].contains("\"id\":1") && lines[1].contains("\"result\""),
        "line1={}",
        lines[1]
    );
    // First tools/call may pass or deny on meta-router; invoke via aep_invoke_verb twice to check real clock + anti-loop.
    let _ = lines[2];
    let _ = lines[3];

    let mut loop_proc = Command::new(bin)
        .arg("--stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn --stdio loop");
    if let Some(mut stdin) = loop_proc.stdin.take() {
        let init = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"capabilities\":{\"tools\":{\"listChanged\":true}}}}\n";
        let call = b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"ext:org.aep.nodelet.health:ping\",\"arguments\":{}}}\n";
        let _ = stdin.write_all(init);
        let _ = stdin.write_all(call);
        let _ = stdin.write_all(call);
    }
    let loop_out = loop_proc.wait_with_output().expect("wait --stdio loop");
    assert!(loop_out.status.success());
    let loop_str = String::from_utf8_lossy(&loop_out.stdout);
    let llines: Vec<&str> = loop_str.lines().collect();
    assert_eq!(llines.len(), 3, "loop_str={loop_str}");
    assert!(llines[1].contains("\"result\""), "first call={}", llines[1]);
    // Confirm pulse_slot corresponds to a real epoch timestamp (not synthetic slot 1).
    let parsed_first = parse_strict_json(llines[1]).expect("parse first");
    let slot = parsed_first
        .get("result")
        .and_then(|r| r.get("_aep"))
        .and_then(|a| a.get("pulse_slot"))
        .and_then(JsonValue::as_i64)
        .unwrap_or(0);
    assert!(
        slot > 1_000_000_000,
        "expected real epoch pulse_slot, got {slot}"
    );
    assert!(
        llines[2].contains("-32008"),
        "second identical call must hit anti-loop lock: {}",
        llines[2]
    );
}

#[test]
fn ndlt023_composed_nodelet_require_lease_and_malformed_frame() {
    let host = ReferenceHost::default();
    let mut composed = Nodelet::new("com.acme.strict")
        .require_biscuit_lease(true)
        .tool(RegisteredTool::new(
            "hello",
            "Say hello",
            JsonValue::Object(BTreeMap::new()),
            |_, _, _| {
                Ok(VerbDispatchOutcome {
                    payload: JsonValue::Str("hi".to_string()),
                    marks_session_tainted: None,
                    wrap_output_as_inert: false,
                })
            },
        ))
        .build(&host)
        .expect("build strict nodelet");

    let req = AirlockRequest::new(
        "stdio",
        "s1",
        "did:aep:caller",
        "default",
        "ready",
        sha256_hex(b"strict-1"),
        1_000,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ext:com.acme.strict:hello","arguments":{}}}"#,
    );
    let denied = composed.handle_frame(&req, &host);
    assert_eq!(denied.status_code, 403);
    assert!(denied.body_frame.contains("-32001"));

    let bad_req = AirlockRequest::new(
        "stdio",
        "s1",
        "did:aep:caller",
        "default",
        "ready",
        sha256_hex(b"strict-2"),
        2_000,
        "{not-json",
    );
    let parse_err = composed.handle_frame(&bad_req, &host);
    assert_eq!(parse_err.status_code, 400);
    assert!(parse_err.body_frame.contains("-32700"));
}
