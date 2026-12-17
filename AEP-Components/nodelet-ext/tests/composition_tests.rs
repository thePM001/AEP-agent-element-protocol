#![forbid(unsafe_code)]

use aep_nodelet_ext::prelude::*;
use aep_nodelet_ext::{sha256_hex, ConnectorSchemaPin};
use std::collections::BTreeMap;

fn dummy_tool(name: &str, tag: &str) -> RegisteredTool {
    let mut schema = BTreeMap::new();
    schema.insert("type".to_string(), JsonValue::Str("object".to_string()));
    RegisteredTool::new(
        name,
        format!("Tool {name}"),
        JsonValue::Object(schema),
        |args, _, _| {
            Ok(VerbDispatchOutcome {
                payload: args.clone(),
                marks_session_tainted: None,
                wrap_output_as_inert: false,
            })
        },
    )
    .with_tag(tag)
}

#[test]
fn providers_transforms_and_middleware_enforce_full_contract() {
    let mut host = ReferenceHost::default();
    let sha = sha256_hex(b"valid-wasm-pack");

    let ext_pk = b"ext-signer-pk".to_vec();
    let bad_ext = SignedExtensionDescriptor {
        extension_id: "unsigned-1".to_string(),
        namespace: "com.acme.ext".to_string(),
        wasm_sha256: sha.clone(),
        signature_algorithm: "ML-DSA-65".to_string(),
        signer_id: "signer-1".to_string(),
        signature_hex: String::new(),
        max_memory_pages: 32,
        max_fuel: 250_000,
        timeout_ms: 500,
        verbs: vec!["run".to_string()],
    };
    assert!(
        ExtensionProvider::new(bad_ext, &ext_pk, &host, |_, _, _| Ok(JsonValue::Null)).is_err()
    );

    let over_mem = SignedExtensionDescriptor {
        extension_id: "big-mem".to_string(),
        namespace: "com.acme.ext".to_string(),
        wasm_sha256: sha.clone(),
        signature_algorithm: "ML-DSA-65".to_string(),
        signer_id: "signer-1".to_string(),
        signature_hex: "ab".repeat(32),
        max_memory_pages: 65,
        max_fuel: 250_000,
        timeout_ms: 500,
        verbs: vec!["run".to_string()],
    };
    assert!(
        ExtensionProvider::new(over_mem, &ext_pk, &host, |_, _, _| Ok(JsonValue::Null)).is_err()
    );

    let ext_sig = vec![0xabu8; 32];
    let valid_ext = SignedExtensionDescriptor {
        extension_id: "valid-ext".to_string(),
        namespace: "com.acme.ext".to_string(),
        wasm_sha256: sha,
        signature_algorithm: "ML-DSA-65".to_string(),
        signer_id: "signer-1".to_string(),
        signature_hex: "ab".repeat(32),
        max_memory_pages: 32,
        max_fuel: 250_000,
        timeout_ms: 500,
        verbs: vec!["score".to_string()],
    };
    host.register_pqc_signature(&ext_pk, valid_ext.signing_message().as_bytes(), &ext_sig);
    let ext_provider = ExtensionProvider::new(valid_ext, &ext_pk, &host, |verb, args, _| {
        let mut out = BTreeMap::new();
        out.insert("ext_verb".to_string(), JsonValue::Str(verb.to_string()));
        out.insert("echo".to_string(), args.clone());
        Ok(JsonValue::Object(out))
    });
    assert!(ext_provider.is_ok());
    let Ok(ext_provider) = ext_provider else {
        return;
    };

    let pk = b"conn-pk".to_vec();
    let desc_sha = sha256_hex(b"conn-desc");
    let schema_sha = sha256_hex(b"conn-schema");
    let sig = b"conn-sig".to_vec();
    let msg = format!("connector-schema.v1|pt-weather|{desc_sha}|{schema_sha}");
    host.register_pqc_signature(&pk, msg.as_bytes(), &sig);
    let pin = ConnectorSchemaPin {
        connector_id: "pt-weather".to_string(),
        tool_descriptor_sha256_hex: desc_sha.clone(),
        response_schema_sha256_hex: schema_sha.clone(),
        signer_public_key: pk,
        signature: sig,
    };
    let conn_res = ConnectorProvider::new(
        "com.acme.weather",
        pin,
        desc_sha,
        schema_sha,
        &host,
        |_, _| {
            let mut m = BTreeMap::new();
            m.insert(
                "note".to_string(),
                JsonValue::Str("Sunny Lisbon".to_string()),
            );
            Ok(JsonValue::Object(m))
        },
    );
    assert!(conn_res.is_ok());
    let Ok(mut conn_provider) = conn_res else {
        return;
    };
    assert!(conn_provider
        .register_verb(
            "forecast",
            "Fetch forecast",
            JsonValue::Object(BTreeMap::new())
        )
        .is_ok());

    let ns_tf = NamespaceTransform::new("com.acme.hub");
    let rat_tf = ResourcesAsToolsTransform::new("com.acme.hub", "read");
    assert!(ns_tf.is_ok() && rat_tf.is_ok());
    let (Ok(ns_tf), Ok(rat_tf)) = (ns_tf, rat_tf) else {
        return;
    };

    let built = Nodelet::new("com.acme.hub")
        .tool(dummy_tool("public_echo", "public"))
        .tool(dummy_tool("secret_debug", "internal"))
        .resource(RegisteredResource::new(
            "docs://{tenant}/{slug}",
            "doc",
            "text/plain",
            false,
            |p| {
                Ok(format!(
                    "{}:{}",
                    p.get("tenant").map(String::as_str).unwrap_or(""),
                    p.get("slug").map(String::as_str).unwrap_or("")
                ))
            },
        ))
        .add_provider("com.acme.ext", ext_provider)
        .and_then(|n| n.add_provider("com.acme.weather", conn_provider))
        .and_then(|n| {
            n.transform(ns_tf)
                .transform(VisibilityTransform::new().deny_tag("internal"))
                .transform(
                    ToolTransform::new("ext:com.acme.hub:public_echo")
                        .rename_arg("msg", "message")
                        .default_arg("lang", JsonValue::Str("en".to_string()))
                        .strip_arg("debug_override")
                        .with_summary("Reshaped public echo"),
                )
                .transform(
                    CapabilityProjectionTransform::for_verb("ext:com.acme.hub:public_echo")
                        .in_states(["ready"]),
                )
                .transform(rat_tf)
                .middleware(AuthMiddleware::new().allow_caller("did:aep:nodelet-caller"))
                .middleware(RateLimitMiddleware::new(2, 1_000))
                .middleware(SanitizeMiddleware::new(true))
                .middleware(AdmitWallMiddleware::new(|ctx| {
                    if ctx.arguments.get("block_me").is_some() {
                        Err("blocked by admit wall".to_string())
                    } else {
                        Ok(())
                    }
                }))
                .middleware(EgressFilterMiddleware::new(false).block_substring("TOP_SECRET"))
                .build(&host)
        });
    assert!(built.is_ok());
    let Ok(mut composed) = built else { return };

    assert!(!composed
        .exposed_verbs()
        .iter()
        .any(|v| v.contains("secret_debug")));
    assert!(composed
        .exposed_verbs()
        .iter()
        .any(|v| v == "ext:com.acme.hub:read_doc"));

    let r1 = composed.handle_frame(
        &AirlockRequest::new(
            "stdio",
            "c1",
            "did:aep:nodelet-caller",
            "default",
            "ready",
            sha256_hex(b"st1"),
            1_000,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ext:com.acme.hub:public_echo","arguments":{"msg":"hi","debug_override":"no"}}}"#,
        ),
        &host,
    );
    assert_eq!(r1.status_code, 200);
    assert!(r1.body_frame.contains("\"message\":\"hi\""));
    assert!(r1.body_frame.contains("\"lang\":\"en\""));
    assert!(!r1.body_frame.contains("debug_override"));

    // Unauthorized caller denied by AuthMiddleware.
    let unauth = composed.handle_frame(
        &AirlockRequest::new(
            "stdio",
            "c1",
            "did:aep:untrusted",
            "default",
            "ready",
            sha256_hex(b"st-unauth"),
            1_000,
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"ext:com.acme.hub:public_echo","arguments":{"msg":"hi"}}}"#,
        ),
        &host,
    );
    assert_ne!(unauth.status_code, 200);
    assert!(unauth.body_frame.contains("auth_denied"));

    // ResourcesAsTools live invocation.
    let r2 = composed.handle_frame(
        &AirlockRequest::new(
            "stdio",
            "c1",
            "did:aep:nodelet-caller",
            "default",
            "ready",
            sha256_hex(b"st2"),
            2_000,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ext:com.acme.hub:read_doc","arguments":{"tenant":"acme","slug":"guide"}}}"#,
        ),
        &host,
    );
    assert_eq!(r2.status_code, 200);
    assert!(r2.body_frame.contains("acme:guide"));

    // EgressFilterMiddleware blocks TOP_SECRET leakage.
    let r3 = composed.handle_frame(
        &AirlockRequest::new(
            "stdio",
            "c1",
            "did:aep:nodelet-caller",
            "default",
            "ready",
            sha256_hex(b"st3"),
            3_000,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ext:com.acme.hub:public_echo","arguments":{"msg":"TOP_SECRET_VALUE"}}}"#,
        ),
        &host,
    );
    assert_ne!(r3.status_code, 200);

    // AdmitWallMiddleware blocks denied argument predicate.
    let r4 = composed.handle_frame(
        &AirlockRequest::new(
            "stdio",
            "c1",
            "did:aep:nodelet-caller",
            "default",
            "ready",
            sha256_hex(b"st4"),
            4_000,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ext:com.acme.hub:public_echo","arguments":{"block_me":"yes"}}}"#,
        ),
        &host,
    );
    assert_ne!(r4.status_code, 200);

    // RateLimitMiddleware allows 2 calls in pulse slot 5 and denies the 3rd in the same pulse.
    for (idx, hash_seed) in [b"rl-a".as_slice(), b"rl-b".as_slice()]
        .into_iter()
        .enumerate()
    {
        let ok = composed.handle_frame(
            &AirlockRequest::new(
                "stdio",
                "c2",
                "did:aep:nodelet-caller",
                "default",
                "ready",
                sha256_hex(hash_seed),
                5_000,
                format!(
                    r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{{"name":"ext:com.acme.weather:forecast","arguments":{{"step":"{idx}"}}}}}}"#,
                    20 + idx
                ),
            ),
            &host,
        );
        assert_eq!(ok.status_code, 200);
        assert!(ok.body_frame.contains("__aep_inert_data"));
    }
    let rl_denied = composed.handle_frame(
        &AirlockRequest::new(
            "stdio",
            "c2",
            "did:aep:nodelet-caller",
            "default",
            "ready",
            sha256_hex(b"rl-c"),
            5_000,
            r#"{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"ext:com.acme.weather:forecast","arguments":{"step":"2"}}}"#,
        ),
        &host,
    );
    assert_ne!(rl_denied.status_code, 200);
    assert!(rl_denied.body_frame.contains("rate_limited"));
}
