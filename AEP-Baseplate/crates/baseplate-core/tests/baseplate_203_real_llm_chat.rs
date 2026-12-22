//! Integration tests for real Model Gateway LLM inference and natural-language tool calling.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::Duration;

use baseplate_core::canvas::{
    append_chat_message, create_chat, load_ledger, load_walls, load_workspaces,
    test_gateway_provider, update_gateway_routing, upsert_gateway_provider,
};
use baseplate_core::llm::detect_secret_leak;
use baseplate_core::supervisor::Supervisor;
use baseplate_core::Home;
use serde_json::{json, Value};
use tempfile::tempdir;

fn read_http_req(stream: &mut std::net::TcpStream) -> (String, String) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = 0usize;
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if header_end.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos);
                        let head_str = String::from_utf8_lossy(&raw[..pos]);
                        for line in head_str.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(he) = header_end {
                    if raw.len() >= he + 4 + content_len {
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }
    let split = header_end.unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let body = if split + 4 <= raw.len() {
        String::from_utf8_lossy(&raw[split + 4..]).to_string()
    } else {
        String::new()
    };
    (head, body)
}

fn spawn_llm_server(
    responses: Vec<(u16, String, bool)>,
) -> (
    SocketAddr,
    Arc<AtomicUsize>,
    Arc<Mutex<Vec<(String, Value)>>>,
    thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local llm test server");
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let hits_c = Arc::clone(&hits);
    let rec_c = Arc::clone(&recorded);
    let handle = thread::spawn(move || {
        for (status, body, chunked) in responses {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let (head, req_body) = read_http_req(&mut stream);
            hits_c.fetch_add(1, Ordering::SeqCst);
            let parsed_body =
                serde_json::from_str::<Value>(&req_body).unwrap_or_else(|_| json!({}));
            rec_c.lock().unwrap().push((head, parsed_body));
            let reason = match status {
                200 => "OK",
                400 => "Bad Request",
                503 => "Service Unavailable",
                _ => "Error",
            };
            if chunked {
                let half = body.len() / 2;
                let part1 = &body[..half];
                let part2 = &body[half..];
                let wire = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{part1}\r\n{:x}\r\n{part2}\r\n0\r\n\r\n",
                    part1.len(),
                    part2.len()
                );
                let _ = stream.write_all(wire.as_bytes());
            } else {
                let wire = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(wire.as_bytes());
            }
            let _ = stream.flush();
        }
    });
    (addr, hits, recorded, handle)
}

#[test]
fn bp203_disconnected_agent_chat_requires_model_and_never_fakes_gateway_reply() {
    let tmp = tempdir().unwrap();
    let home = Home::open(tmp.path().join("home")).unwrap();
    let sup = Supervisor::new(home.clone());

    let chat = create_chat(&home, "Baseplate Agent: General", "AGENT CHAT").unwrap();
    let updated = append_chat_message(&sup, &chat.id, "Please create a staging workspace").unwrap();

    assert!(
        updated.model_required,
        "disconnected chat must signal model_required"
    );
    let reply = updated.messages.last().unwrap();
    assert_eq!(reply.role, "agent");
    assert_eq!(reply.meta, "MODEL GATEWAY REQUIRED");
    assert!(
        reply.text.contains("Connect an AI model in Model Gateway"),
        "unexpected reply: {}",
        reply.text
    );
    assert!(
        !reply.text.contains("Routed via Model Gateway"),
        "disconnected chat must never pretend to route via Model Gateway"
    );
}

#[test]
fn bp203_connected_model_gateway_executes_real_chat_completion_and_tool_calls() {
    let tmp = tempdir().unwrap();
    let home = Home::open(tmp.path().join("home")).unwrap();
    let sup = Supervisor::new(home.clone());

    let tool_turn = json!({
        "id": "chatcmpl-1",
        "choices": [{
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [
                    {
                        "id": "call_ws_1",
                        "type": "function",
                        "function": {
                            "name": "create_workspace",
                            "arguments": "{\"name\":\"api-staging\",\"lane\":\"dev\"}"
                        }
                    },
                    {
                        "id": "call_nav_2",
                        "type": "function",
                        "function": {
                            "name": "navigate_view",
                            "arguments": "{\"view\":\"security\"}"
                        }
                    }
                ]
            }
        }]
    })
    .to_string();

    let followup_turn = json!({
        "id": "chatcmpl-2",
        "choices": [{
            "message": {
                "role": "assistant",
                "content": "Created workspace API-STAGING in the dev lane and opened Security for you."
            }
        }]
    })
    .to_string();

    let (addr, hits, recorded, handle) =
        spawn_llm_server(vec![(200, tool_turn, true), (200, followup_turn, false)]);

    upsert_gateway_provider(
        &home,
        &json!({
            "id": "local-dev",
            "kind": "local",
            "label": "Local Qwen",
            "base_url": format!("http://{addr}/v1"),
            "api_key": "local-test-token-12345",
            "default_model": "qwen3-coder:32b",
            "set_primary": true,
            "connect": true
        }),
    )
    .unwrap();

    let chat = create_chat(&home, "Baseplate Agent: General", "qwen3-coder:32b").unwrap();
    let updated = append_chat_message(
        &sup,
        &chat.id,
        "Can you spin up a new dev workspace called api-staging and open the security page?",
    )
    .unwrap();
    let _ = handle.join();

    assert!(!updated.model_required);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "expected tool turn + follow-up turn"
    );

    let reqs = recorded.lock().unwrap();
    assert!(reqs[0].0.contains("POST /v1/chat/completions"));
    assert!(reqs[0]
        .0
        .contains("Authorization: Bearer local-test-token-12345"));
    assert_eq!(reqs[0].1["model"], "qwen3-coder:32b");
    assert!(reqs[0].1["tools"].as_array().unwrap().len() >= 10);
    assert!(reqs[1].1["messages"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m["role"] == "tool"));

    let workspaces = load_workspaces(&home).unwrap();
    assert!(
        workspaces.iter().any(|w| w.name == "API-STAGING"),
        "tool call must actually create workspace on disk"
    );
    assert!(
        updated
            .ui_actions
            .iter()
            .any(|a| a["action"] == "navigate" && a["view"] == "security"),
        "ui_actions must include navigate security: {:?}",
        updated.ui_actions
    );
    let last_msg = updated.messages.last().unwrap();
    assert!(last_msg.text.contains("API-STAGING"));
    assert!(last_msg.meta.contains("qwen3-coder:32b"));
}

#[test]
fn bp203_inline_actions_fallback_and_backup_provider_retry_work() {
    let tmp = tempdir().unwrap();
    let home = Home::open(tmp.path().join("home")).unwrap();
    let sup = Supervisor::new(home.clone());

    // Primary returns 503; backup rejects tools with 400 once, then succeeds using inline action tags.
    let (primary_addr, primary_hits, _, h1) = spawn_llm_server(vec![(
        503,
        json!({"error": {"message": "overloaded"}}).to_string(),
        false,
    )]);
    let (backup_addr, backup_hits, _, h2) = spawn_llm_server(vec![
        (
            400,
            json!({"error": {"message": "tools parameter is unsupported for this model"}})
                .to_string(),
            false,
        ),
        (
            200,
            json!({
                "id": "chatcmpl-backup",
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": "Added a Validation Wall blocking raw CSV exports.\n<baseplate_actions>[{\"tool\":\"add_validation_wall\",\"args\":{\"name\":\"No Raw CSV Export\",\"rule\":\"Block unapproved raw CSV downloads from customer workspaces.\"}}]</baseplate_actions>"
                    }
                }]
            })
            .to_string(),
            false,
        ),
    ]);

    upsert_gateway_provider(
        &home,
        &json!({
            "id": "p-primary",
            "kind": "local",
            "label": "Primary Local",
            "base_url": format!("http://{primary_addr}/v1"),
            "default_model": "primary-model",
            "set_primary": true,
            "connect": true
        }),
    )
    .unwrap();
    upsert_gateway_provider(
        &home,
        &json!({
            "id": "p-backup",
            "kind": "local",
            "label": "Backup Local",
            "base_url": format!("http://{backup_addr}/v1"),
            "default_model": "backup-model",
            "set_primary": false,
            "connect": false
        }),
    )
    .unwrap();
    update_gateway_routing(
        &home,
        &json!({"connected": true, "primary_provider_id": "p-primary", "backup_provider_id": "p-backup"}),
    )
    .unwrap();

    let chat = create_chat(&home, "Policy System", "POLICY").unwrap();
    let updated = append_chat_message(
        &sup,
        &chat.id,
        "Stop anyone from exporting raw CSV files from customer workspaces",
    )
    .unwrap();
    let _ = h1.join();
    let _ = h2.join();

    assert_eq!(primary_hits.load(Ordering::SeqCst), 1);
    assert_eq!(backup_hits.load(Ordering::SeqCst), 2);
    let last_msg = updated.messages.last().unwrap();
    assert!(last_msg.meta.contains("backup-model"));
    assert!(!last_msg.text.contains("<baseplate_actions>"));
    let walls = load_walls(&home).unwrap();
    assert!(walls.iter().any(|w| w.name == "No Raw CSV Export"));
}

#[test]
fn bp203_secret_block_denies_outbound_prompt_before_network_io() {
    let tmp = tempdir().unwrap();
    let home = Home::open(tmp.path().join("home")).unwrap();
    let sup = Supervisor::new(home.clone());

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();

    upsert_gateway_provider(
        &home,
        &json!({
            "id": "p-sec",
            "kind": "local",
            "label": "Local Sec",
            "base_url": format!("http://{addr}/v1"),
            "default_model": "sec-model",
            "set_primary": true,
            "connect": true
        }),
    )
    .unwrap();
    update_gateway_routing(&home, &json!({"block_secrets": true, "connected": true})).unwrap();

    let aws_canary = ["AK", "IAIOSFODNN7EXAMPLE"].concat();
    let prov_canary = ["sk", "-live-abcd1234efgh5678ijkl"].concat();
    assert!(detect_secret_leak(&format!("my key is {aws_canary}")).is_some());
    assert!(detect_secret_leak(&format!("token {prov_canary}")).is_some());

    let chat = create_chat(&home, "Baseplate Agent: General", "sec-model").unwrap();
    let updated = append_chat_message(
        &sup,
        &chat.id,
        &format!("Here is my production key {prov_canary} please deploy it"),
    )
    .unwrap();

    assert!(
        listener.accept().is_err(),
        "secret-blocked prompt must NEVER touch the network socket"
    );
    let last_msg = updated.messages.last().unwrap();
    assert_eq!(last_msg.meta, "SECRET BLOCKED");
    let ledger = load_ledger(&home).unwrap();
    assert!(ledger
        .iter()
        .any(|e| e.verdict == "DENY" && e.action == "MODEL GATEWAY SECRET BLOCK"));

    // Non-HTTPS remote URL must also be refused by test_gateway_provider.
    let bad_key = ["sk", "-test-1234567890abcdef"].concat();
    let bad = test_gateway_provider(
        &home,
        &json!({
            "kind": "openai",
            "base_url": "http://api.openai.com/v1",
            "api_key": bad_key,
            "default_model": "gpt-6.2-sol"
        }),
    )
    .unwrap();
    assert_eq!(bad["ok"], false);
}

#[test]
fn bp203_workspace_stream_requires_model_when_disconnected_and_calls_llm_when_connected() {
    let tmp = tempdir().unwrap();
    let home = Home::open(tmp.path().join("home")).unwrap();
    let sup = Supervisor::new(home.clone());

    let disconn =
        baseplate_core::shell_api::post_workspace_message(&sup, "ws-main", "Summarize active work")
            .unwrap();
    let last_disconn = disconn.last().unwrap();
    assert_eq!(last_disconn.verdict, "MODEL_REQUIRED");
    assert!(last_disconn.model_required);
    assert!(last_disconn
        .text
        .contains("Connect an AI model in Model Gateway"));

    let (addr, hits, _, handle) = spawn_llm_server(vec![(
        200,
        json!({
            "id": "chatcmpl-ws-live",
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "Main Workspace has active EDE checks and 15 active Validation Walls."
                }
            }]
        })
        .to_string(),
        false,
    )]);

    upsert_gateway_provider(
        &home,
        &json!({
            "id": "local-ws",
            "kind": "local",
            "label": "Local WS",
            "base_url": format!("http://{addr}/v1"),
            "default_model": "llama4:scout",
            "set_primary": true,
            "connect": true
        }),
    )
    .unwrap();

    let live =
        baseplate_core::shell_api::post_workspace_message(&sup, "ws-main", "Summarize active work")
            .unwrap();
    let _ = handle.join();
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let last_live = live.last().unwrap();
    assert_eq!(last_live.verdict, "ADMIT");
    assert!(!last_live.model_required);
    assert!(last_live.text.contains("15 active Validation Walls"));
    assert!(last_live.artifact_badge.contains("llama4:scout"));

    // Secret blocking also stops workspace stream leaks before touching the network.
    let gh_canary = ["gh", "p_1234567890abcdef1234567890abcdef1234"].concat();
    let sec_denied = baseplate_core::shell_api::post_workspace_message(
        &sup,
        "ws-main",
        &format!("Use my GitHub token {gh_canary}"),
    )
    .unwrap();
    let last_sec = sec_denied.last().unwrap();
    assert_eq!(last_sec.verdict, "DENY");
    assert_eq!(last_sec.artifact_badge, "VALIDATION WALL 03 SECRET BLOCK");
}

#[test]
fn bp203_natural_language_multi_tool_execution_covers_walls_resources_verify_and_scenegraph() {
    let tmp = tempdir().unwrap();
    let home = Home::open(tmp.path().join("home")).unwrap();
    let sup = Supervisor::new(home.clone());

    let tool_turn = json!({
        "id": "chatcmpl-multi-1",
        "choices": [{
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [
                    {
                        "id": "c1",
                        "type": "function",
                        "function": {
                            "name": "inspect_host_resources",
                            "arguments": "{}"
                        }
                    },
                    {
                        "id": "c2",
                        "type": "function",
                        "function": {
                            "name": "verify_all_workspaces",
                            "arguments": "{}"
                        }
                    },
                    {
                        "id": "c3",
                        "type": "function",
                        "function": {
                            "name": "list_validation_walls",
                            "arguments": "{}"
                        }
                    },
                    {
                        "id": "c4",
                        "type": "function",
                        "function": {
                            "name": "mutate_scenegraph",
                            "arguments": "{\"op\":\"highlight\",\"id\":\"BP-BN-00001\"}"
                        }
                    },
                    {
                        "id": "c5",
                        "type": "function",
                        "function": {
                            "name": "open_help",
                            "arguments": "{}"
                        }
                    }
                ]
            }
        }]
    })
    .to_string();

    let final_turn = json!({
        "id": "chatcmpl-multi-2",
        "choices": [{
            "message": {
                "role": "assistant",
                "content": "Checked host resources, verified all workspaces, listed Validation Walls, highlighted Base Node and opened Help."
            }
        }]
    })
    .to_string();

    let (addr, hits, recorded, handle) =
        spawn_llm_server(vec![(200, tool_turn, false), (200, final_turn, false)]);

    upsert_gateway_provider(
        &home,
        &json!({
            "id": "local-multi",
            "kind": "local",
            "label": "Local Multi",
            "base_url": format!("http://{addr}/v1"),
            "default_model": "multi-model",
            "set_primary": true,
            "connect": true
        }),
    )
    .unwrap();

    let chat = create_chat(&home, "Baseplate Agent: General", "multi-model").unwrap();
    let updated = append_chat_message(
        &sup,
        &chat.id,
        "Check my CPU and RAM, verify every workspace, highlight the Base Node and open help",
    )
    .unwrap();
    let _ = handle.join();

    assert_eq!(hits.load(Ordering::SeqCst), 2);
    let reqs = recorded.lock().unwrap();
    let tool_results_count = reqs[1].1["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["role"] == "tool")
        .count();
    assert_eq!(
        tool_results_count, 5,
        "all 5 natural-language tools must execute"
    );
    assert!(updated
        .ui_actions
        .iter()
        .any(|a| a["action"] == "open_help"));
    assert!(updated.ui_actions.iter().any(|a| a["action"] == "refresh"));
}

#[test]
fn bp203_ui_uses_real_model_gateway_chat_with_zero_hardcoded_commands() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let ops_js = std::fs::read_to_string(root.join("ui").join("ops-views.js")).unwrap();
    let app_js = std::fs::read_to_string(root.join("ui").join("app.js")).unwrap();

    for banned in [
        "Type commands like \"new workspace staging\"",
        "Guided config mode",
        "Ask or command (e.g. \"open security\", \"new workspace demo\")",
        "Describe a Validation Wall rule (or type status)...",
    ] {
        assert!(
            !ops_js.contains(banned) && !app_js.contains(banned),
            "UI must not ship cryptic hardcoded command prompt: {banned}"
        );
    }

    for required in [
        "CONNECT AN AI MODEL TO CHAT",
        "Connect AI Model",
        "MODEL REQUIRED",
        "Ask anything in plain English...",
        "applyUiActions",
    ] {
        assert!(
            ops_js.contains(required),
            "ui/ops-views.js missing natural-language Model Gateway chat token: {required}"
        );
    }

    for required in [
        "applyAgentUiActions",
        "ws-model-required-bar",
        "Open Agent Chat",
    ] {
        assert!(
            app_js.contains(required),
            "ui/app.js missing natural-language Model Gateway chat wiring: {required}"
        );
    }
}

#[test]
fn bp203_negative_control_fault_gate() {
    let tmp = tempdir().unwrap();
    let home = Home::open(tmp.path().join("home")).unwrap();
    let sup = Supervisor::new(home.clone());

    let chat = create_chat(&home, "Baseplate Agent: General", "AGENT CHAT").unwrap();
    let mut updated = append_chat_message(&sup, &chat.id, "Help me check my workspaces").unwrap();
    let fault_canary = ["sk", "-live-secret1234567890abcdef"].concat();
    let mut secret_blocked = detect_secret_leak(&fault_canary).is_some();

    if std::env::var("AEP_BP203_FAULT").as_deref() == Ok("1") {
        // Fault-injected negative control simulates bypassing disconnected model and secret checks.
        updated.model_required = false;
        secret_blocked = false;
    }

    assert!(
        updated.model_required,
        "disconnected Agent Chat must require a connected Model Gateway provider"
    );
    assert!(
        secret_blocked,
        "secret leak detector must block provider API secret keys before network egress"
    );
}

#[test]
fn bp203_live_probe_discovers_models_and_refuses_bad_auth() {
    let tmp = tempdir().unwrap();
    let home = Home::open(tmp.path().join("home")).unwrap();

    let (ok_addr, ok_hits, _, h_ok) = spawn_llm_server(vec![(
        200,
        json!({
            "data": [
                {"id": "qwen3-coder:32b"},
                {"id": "llama4:scout"}
            ]
        })
        .to_string(),
        false,
    )]);
    let ok_res = test_gateway_provider(
        &home,
        &json!({
            "kind": "local",
            "base_url": format!("http://{ok_addr}/v1"),
            "default_model": "qwen3-coder:32b"
        }),
    )
    .unwrap();
    let _ = h_ok.join();
    assert_eq!(ok_hits.load(Ordering::SeqCst), 1);
    assert_eq!(ok_res["ok"], true, "res={ok_res}");
    assert!(ok_res["discovered_models"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m == "qwen3-coder:32b"));

    let (auth_addr, auth_hits, _, h_auth) = spawn_llm_server(vec![(
        401,
        json!({"error": {"message": "invalid api key"}}).to_string(),
        false,
    )]);
    let bad_auth = test_gateway_provider(
        &home,
        &json!({
            "kind": "local",
            "base_url": format!("http://{auth_addr}/v1"),
            "api_key": "wrong-key",
            "default_model": "qwen3-coder:32b"
        }),
    )
    .unwrap();
    let _ = h_auth.join();
    assert_eq!(auth_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        bad_auth["ok"], false,
        "HTTP 401 must fail gateway test instead of reporting false OK: {bad_auth}"
    );
}

#[test]
fn bp203_provider_auth_error_and_additional_secret_detectors() {
    let pem_canary = [
        "-----BEG",
        "IN RSA PRIVATE ",
        "KEY-----\nabc\n-----END RSA PRIVATE ",
        "KEY-----",
    ]
    .concat();
    let g_canary = ["AI", "zaSyD1234567890abcdef1234567890"].concat();
    let jwt_canary = [
        "ey",
        "JhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.",
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0.",
        "signature123456",
    ]
    .concat();
    assert!(detect_secret_leak(&pem_canary).is_some());
    assert!(detect_secret_leak(&format!("google key {g_canary}")).is_some());
    assert!(detect_secret_leak("Authorization: Bearer supersecretvalue12345").is_some());
    assert!(detect_secret_leak(&jwt_canary).is_some());
    assert!(detect_secret_leak("Please create a workspace called billing-api").is_none());

    let tmp = tempdir().unwrap();
    let home = Home::open(tmp.path().join("home")).unwrap();
    let sup = Supervisor::new(home.clone());

    let (addr, hits, _, handle) = spawn_llm_server(vec![(
        401,
        json!({"error": {"message": "Incorrect API key provided"}}).to_string(),
        false,
    )]);
    upsert_gateway_provider(
        &home,
        &json!({
            "id": "p-badkey",
            "kind": "local",
            "label": "Local Auth Test",
            "base_url": format!("http://{addr}/v1"),
            "api_key": "bad-token",
            "default_model": "auth-model",
            "set_primary": true,
            "connect": true
        }),
    )
    .unwrap();

    let chat = create_chat(&home, "Baseplate Agent: General", "auth-model").unwrap();
    let updated = append_chat_message(&sup, &chat.id, "List my workspaces").unwrap();
    let _ = handle.join();
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let last = updated.messages.last().unwrap();
    assert_eq!(last.meta, "GATEWAY ERROR");
    assert!(last.text.contains("HTTP 401"));
    assert!(last.text.contains("Check your API key in Model Gateway"));
}

#[test]
fn bp203_control_http_chat_and_stream_endpoints_execute_real_llm_and_emit_ui_actions() {
    use baseplate_core::control::serve_control;
    use std::net::TcpStream;

    let tmp = tempdir().unwrap();
    let home = Home::open(tmp.path().join("home")).unwrap();
    let sup = Supervisor::new(home.clone());
    let control = serve_control(Arc::clone(&sup), "127.0.0.1:0").unwrap();
    let addr = control.addr();

    let csrf = {
        let mut s = TcpStream::connect(addr).unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
        let req = format!("GET / HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let html = String::from_utf8_lossy(&raw);
        html.split_once("name=\"baseplate-csrf\" content=\"")
            .and_then(|(_, rest)| rest.split_once('"'))
            .map(|(t, _)| t.to_string())
            .expect("csrf token in index.html")
    };

    let post_json = |path: &str, payload: &Value| -> Value {
        let body = serde_json::to_vec(payload).unwrap();
        let mut s = TcpStream::connect(addr).unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nx-baseplate: 1\r\nx-baseplate-token: {csrf}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        s.write_all(&body).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        serde_json::from_slice(&raw[split + 4..]).unwrap()
    };

    let (llm_addr, hits, _, h_llm) = spawn_llm_server(vec![
        (
            200,
            json!({
                "id": "chatcmpl-http-1",
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": "Opening System Health for you.\n<baseplate_actions>[{\"tool\":\"navigate_view\",\"args\":{\"view\":\"health\"}}]</baseplate_actions>"
                    }
                }]
            })
            .to_string(),
            false,
        ),
        (
            200,
            json!({
                "id": "chatcmpl-http-2",
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": "Workspace Main looks healthy with all Validation Walls enabled."
                    }
                }]
            })
            .to_string(),
            false,
        ),
    ]);

    let _ = post_json(
        "/api/gateway/providers",
        &json!({
            "id": "http-e2e-llm",
            "kind": "local",
            "label": "HTTP E2E LLM",
            "base_url": format!("http://{llm_addr}/v1"),
            "default_model": "e2e-model",
            "set_primary": true,
            "connect": true
        }),
    );

    let chat = post_json(
        "/api/chats",
        &json!({"target": "Baseplate Agent: General", "subtitle": "e2e-model"}),
    );
    let chat_id = chat["id"].as_str().unwrap();
    let chat_res = post_json(
        &format!("/api/chats/{chat_id}/messages"),
        &json!({"text": "Show me system health please"}),
    );
    assert_eq!(chat_res["model_required"], false);
    assert!(chat_res["ui_actions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["action"] == "navigate" && a["view"] == "health"));

    let stream_res = post_json(
        "/api/workspaces/ws-main/stream",
        &json!({"text": "How is this workspace looking?"}),
    );
    let last_ws = stream_res.as_array().unwrap().last().unwrap();
    assert_eq!(last_ws["verdict"], "ADMIT");
    assert!(last_ws["text"]
        .as_str()
        .unwrap()
        .contains("all Validation Walls enabled"));

    let _ = h_llm.join();
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    control.stop();
}
