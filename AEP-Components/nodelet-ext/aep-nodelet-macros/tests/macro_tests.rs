#![forbid(unsafe_code)]

use aep_nodelet_ext::prelude::*;
use aep_nodelet_ext::{parse_strict_json, sha256_hex};
use aep_nodelet_macros::{aep_prompt, aep_resource, aep_tool};
use std::collections::BTreeMap;

#[aep_tool(description = "Add two integers deterministically", states = "ready")]
fn add_numbers(a: i64, b: i64) -> String {
    format!("{}", a + b)
}

#[aep_resource(uri = "config://{key}", mime = "application/json")]
fn read_config(key: String) -> String {
    format!("{{\"key\":\"{key}\",\"governed\":true}}")
}

#[aep_prompt(description = "Generate a governed security summary prompt")]
fn summarize_topic(topic: String) -> String {
    format!("Summarize security posture for {topic}")
}

#[aep_tool(
    description = "Divide integers with typed Result error propagation",
    states = "ready"
)]
fn safe_divide(numerator: i64, denominator: i64, verbose: bool) -> Result<String, String> {
    if denominator == 0 {
        return Err("division by zero denied".to_string());
    }
    let q = numerator / denominator;
    if verbose {
        Ok(format!("{numerator}/{denominator}={q}"))
    } else {
        Ok(format!("{q}"))
    }
}

#[aep_resource(uri = "docs://{tenant}/{slug}", mime = "text/plain", tainted = true)]
fn tenant_doc(tenant: String, slug: String) -> String {
    format!("doc:{tenant}/{slug}:external")
}

#[test]
fn macro_authored_nodelet_executes_tools_uri_resources_and_prompts() {
    let host = ReferenceHost::default();
    let composed_res = Nodelet::new("com.acme.math")
        .tool(add_numbers_tool_registration())
        .resource(read_config_resource_registration())
        .prompt(summarize_topic_prompt_registration())
        .build(&host);
    assert!(composed_res.is_ok());
    let Ok(mut nodelet) = composed_res else {
        return;
    };

    assert_eq!(nodelet.exposed_verbs(), &["ext:com.acme.math:add_numbers"]);

    // 1. Invoke macro-authored tool over MCP JSON-RPC.
    let call_req = AirlockRequest::new(
        "stdio",
        "macro-sess",
        "did:aep:dev-1",
        "default",
        "ready",
        sha256_hex(b"s1"),
        1_000,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ext:com.acme.math:add_numbers","arguments":{"a":19,"b":23}}}"#,
    );
    let resp = nodelet.handle_frame(&call_req, &host);
    assert_eq!(resp.status_code, 200);
    assert!(resp.element_id.is_some());
    assert!(resp.receipt_root_hex.is_some());
    assert!(resp.body_frame.contains("42"));

    // 2. Read URI-template resource `config://theme` via `resources/read`.
    let res_req = AirlockRequest::new(
        "stdio",
        "macro-sess",
        "did:aep:dev-1",
        "default",
        "ready",
        sha256_hex(b"s2"),
        2_000,
        r#"{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"config://theme"}}"#,
    );
    let res_resp = nodelet.handle_frame(&res_req, &host);
    assert_eq!(res_resp.status_code, 200);
    assert!(res_resp.body_frame.contains("theme"));

    // 3. Render macro-authored prompt with argument substitution via `prompts/get`.
    let prompt_req = AirlockRequest::new(
        "stdio",
        "macro-sess",
        "did:aep:dev-1",
        "default",
        "ready",
        sha256_hex(b"s3"),
        3_000,
        r#"{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{"name":"summarize_topic","arguments":{"topic":"nodelets"}}}"#,
    );
    let prompt_resp = nodelet.handle_frame(&prompt_req, &host);
    assert_eq!(prompt_resp.status_code, 200);
    assert!(prompt_resp
        .body_frame
        .contains("Summarize security posture for nodelets"));

    // 4. Verify direct prompt and resource helper calls.
    let mut args = BTreeMap::new();
    args.insert("topic".to_string(), "extensions".to_string());
    assert_eq!(
        nodelet
            .render_prompt("summarize_topic", &args)
            .ok()
            .as_deref(),
        Some("Summarize security posture for extensions")
    );
    let parsed = parse_strict_json(&resp.body_frame);
    assert!(parsed.is_ok());
}

#[test]
fn mount_transforms_and_ordered_middleware_enforce_isolation_and_order() {
    let host = ReferenceHost::default();
    let sub = Nodelet::new("com.partner.sub").tool(add_numbers_tool_registration());

    // Reserved-prefix squat via mount() MUST return deterministic DENY.
    let squat = Nodelet::new("com.acme.root").mount("aep.core.spoof", sub);
    assert!(squat.is_err());

    let sub2 = Nodelet::new("com.partner.sub").tool(add_numbers_tool_registration());
    let agency_squat = Nodelet::new("com.acme.root").mount("agency.newlisbon.spoof", sub2);
    assert!(agency_squat.is_err());

    // Valid mount + ResourcesAsTools + ordered middleware pipeline.
    let sub_ok = Nodelet::new("com.partner.sub").tool(add_numbers_tool_registration());
    let rat_tf = ResourcesAsToolsTransform::new("com.acme.root", "read_res");
    assert!(rat_tf.is_ok());
    let Ok(rat_tf) = rat_tf else { return };

    let built = Nodelet::new("com.acme.root")
        .resource(read_config_resource_registration())
        .mount("com.partner.sub", sub_ok)
        .and_then(|n| {
            n.transform(rat_tf)
                .middleware(AuthMiddleware::new().allow_caller("did:aep:nodelet-caller"))
                .middleware(RateLimitMiddleware::new(10, 1_000))
                .middleware(SanitizeMiddleware::new(true))
                .middleware(AdmitWallMiddleware::new(|_| Ok(())))
                .middleware(EgressFilterMiddleware::new(false).block_substring("SECRET_TOKEN"))
                .build(&host)
        });
    assert!(built.is_ok());
    let Ok(mut composed) = built else { return };

    let req = AirlockRequest::new(
        "http",
        "mw-sess",
        "did:aep:nodelet-caller",
        "default",
        "ready",
        sha256_hex(b"mw-1"),
        1_000,
        r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"ext:com.partner.sub:add_numbers","arguments":{"a":7,"b":8}}}"#,
    );
    let resp = composed.handle_frame(&req, &host);
    assert_eq!(resp.status_code, 200);
    assert!(resp.body_frame.contains("15"));
    assert_eq!(
        composed.last_middleware_trace(),
        &[
            "in:auth",
            "in:rate_limit",
            "in:sanitize",
            "in:admit_wall",
            "in:egress_filter",
            "handler",
            "out:egress_filter",
            "out:admit_wall",
            "out:sanitize",
            "out:rate_limit",
            "out:auth",
        ]
    );
}

#[test]
fn macro_result_errors_bool_args_and_tainted_multi_param_uri_templates_work() {
    let host = ReferenceHost::default();
    let built = Nodelet::new("com.acme.calc")
        .tool(safe_divide_tool_registration())
        .resource(tenant_doc_resource_registration())
        .build(&host);
    assert!(built.is_ok());
    let Ok(mut nodelet) = built else { return };

    // Valid call with bool parameter.
    let ok_resp = nodelet.handle_frame(
        &AirlockRequest::new(
            "stdio",
            "calc-s1",
            "did:aep:dev-1",
            "default",
            "ready",
            sha256_hex(b"calc-1"),
            1_000,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ext:com.acme.calc:safe_divide","arguments":{"numerator":42,"denominator":6,"verbose":true}}}"#,
        ),
        &host,
    );
    assert_eq!(ok_resp.status_code, 200);
    assert!(ok_resp.body_frame.contains("42/6=7"));

    // Result::Err propagates cleanly as JSON-RPC error without panic.
    let err_resp = nodelet.handle_frame(
        &AirlockRequest::new(
            "stdio",
            "calc-s1",
            "did:aep:dev-1",
            "default",
            "ready",
            sha256_hex(b"calc-2"),
            2_000,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ext:com.acme.calc:safe_divide","arguments":{"numerator":42,"denominator":0,"verbose":false}}}"#,
        ),
        &host,
    );
    assert_eq!(err_resp.status_code, 500);
    assert!(err_resp.body_frame.contains("division by zero denied"));

    // Multi-placeholder tainted URI template wraps output as inert external data.
    let doc_resp = nodelet.handle_frame(
        &AirlockRequest::new(
            "stdio",
            "calc-s1",
            "did:aep:dev-1",
            "default",
            "ready",
            sha256_hex(b"calc-3"),
            3_000,
            r#"{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"docs://acme/security-guide"}}"#,
        ),
        &host,
    );
    assert_eq!(doc_resp.status_code, 200);
    assert!(doc_resp.body_frame.contains("__aep_inert_data"));
    assert!(doc_resp.body_frame.contains("acme/security-guide"));
}
