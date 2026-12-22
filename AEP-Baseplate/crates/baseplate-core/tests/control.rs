//! BASEPLATE-020: the control API that the interface uses, the access request row and the
//! text lint of the interface.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use baseplate_bundle::{pack, Access, Manifest, PublisherKey, MANIFEST_SCHEMA};
use baseplate_core::control::serve_control;
use baseplate_core::supervisor::Supervisor;
use baseplate_core::Home;
use serde_json::Value;

const HELLO: &[u8] = include_bytes!("fixtures/hello.component.wasm");

fn bundle(key: &PublisherKey, port: u16) -> Vec<u8> {
    let manifest = Manifest {
        schema: MANIFEST_SCHEMA.into(),
        name: "hello".into(),
        version: "1.0.0".into(),
        publisher: "New Lisbon Agency".into(),
        key_id: "0000000000000000".into(),
        access: Access {
            folders: vec!["data".into()],
            port: Some(port),
            egress: Vec::new(),
        },
        nodelet: None,
    };
    pack(&manifest, HELLO, key).unwrap()
}

struct Reply {
    status: u16,
    body: Vec<u8>,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

fn csrf_token_cache() -> &'static std::sync::Mutex<std::collections::HashMap<SocketAddr, String>> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    static TOKENS: OnceLock<Mutex<HashMap<SocketAddr, String>>> = OnceLock::new();
    TOKENS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn fetch_csrf_token(addr: SocketAddr) -> String {
    let map = csrf_token_cache();
    if let Some(tok) = map.lock().unwrap().get(&addr).cloned() {
        return tok;
    }
    let page = call_raw(addr, "GET", "/", &[], b"");
    let html = String::from_utf8_lossy(&page.body);
    let needle = "name=\"baseplate-csrf\" content=\"";
    let tok = html
        .split_once(needle)
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(t, _)| t.to_string())
        .unwrap_or_default();
    if !tok.is_empty() {
        map.lock().unwrap().insert(addr, tok.clone());
    }
    tok
}

fn call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Reply {
    let has_ui = headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("x-baseplate") && *v == "1");
    let has_tok = headers.iter().any(|(k, _)| {
        k.eq_ignore_ascii_case("x-baseplate-token") || k.eq_ignore_ascii_case("authorization")
    });
    if has_ui && !has_tok && method != "GET" {
        let tok = fetch_csrf_token(addr);
        let mut owned: Vec<(&str, &str)> = headers.to_vec();
        owned.push(("x-baseplate-token", &tok));
        return call_raw(addr, method, path, &owned, body);
    }
    call_raw(addr, method, path, headers, body)
}

fn call_raw(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Reply {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nhost: {addr}\r\ncontent-length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).unwrap();
    let _ = stream.write_all(body);
    let mut raw = Vec::new();
    match stream.read_to_end(&mut raw) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset && !raw.is_empty() => {}
        Err(e) => panic!("read response failed: {e}"),
    }
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let status = std::str::from_utf8(&raw[9..12]).unwrap().parse().unwrap();
    Reply {
        status,
        body: raw[split + 4..].to_vec(),
    }
}

const UI: &[(&str, &str)] = &[("x-baseplate", "1")];

fn setup(
    port: u16,
) -> (
    tempfile::TempDir,
    std::sync::Arc<Supervisor>,
    baseplate_core::control::ControlHandle,
    Vec<u8>,
) {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::open(dir.path()).unwrap();
    let key = PublisherKey::generate();
    home.trust(&key.public().to_bytes()).unwrap();
    let sup = Supervisor::new(home);
    let control = serve_control(sup.clone(), "127.0.0.1:0").unwrap();
    csrf_token_cache()
        .lock()
        .unwrap()
        .insert(control.addr(), control.csrf_token().to_string());
    (dir, sup, control, bundle(&key, port))
}

#[test]
fn interface_is_served_from_the_program() {
    let (_dir, _sup, control, _bundle) = setup(18441);
    let page = call(control.addr(), "GET", "/", &[], b"");
    assert_eq!(page.status, 200);
    assert!(String::from_utf8_lossy(&page.body).contains("/ui/app.js"));
    for path in [
        "/ui/app.js",
        "/ui/app.css",
        "/ui/baseplate.css",
        "/ui/text.json",
        "/fonts/space-grotesk.woff2",
    ] {
        assert_eq!(
            call(control.addr(), "GET", path, &[], b"").status,
            200,
            "{path}"
        );
    }
    control.stop();
}

#[test]
fn changes_without_the_interface_header_or_from_another_origin_are_refused() {
    let (_dir, sup, control, bundle) = setup(18442);
    let r = call(
        control.addr(),
        "POST",
        "/api/apps?allow=folder:data&allow=port:18442",
        &[],
        &bundle,
    );
    assert_eq!(r.status, 403);
    let r = call(
        control.addr(),
        "POST",
        "/api/apps?allow=folder:data&allow=port:18442",
        &[("x-baseplate", "1"), ("origin", "http://evil.example")],
        &bundle,
    );
    assert_eq!(r.status, 403);
    assert!(sup.home().list().unwrap().is_empty());
    control.stop();
}

#[test]
fn inspect_add_start_access_and_remove_through_the_api() {
    let (_dir, sup, control, bundle) = setup(18443);
    let addr = control.addr();

    let inspect = call(addr, "POST", "/api/inspect", UI, &bundle).json();
    assert_eq!(inspect["name"], "hello");
    assert_eq!(inspect["asked"][0]["item"], "folder:data");
    assert_eq!(inspect["asked"][1]["label"], "local network port 18443");

    let refused = call(addr, "POST", "/api/apps?allow=folder%3Adata", UI, &bundle);
    assert_eq!(refused.status, 422);
    assert!(refused.json()["error"]
        .as_str()
        .unwrap()
        .contains("local network port 18443"));

    let added = call(
        addr,
        "POST",
        "/api/apps?allow=folder%3Adata&allow=port%3A18443",
        UI,
        &bundle,
    );
    assert_eq!(
        added.status,
        200,
        "{}",
        String::from_utf8_lossy(&added.body)
    );
    let apps = call(addr, "GET", "/api/apps", &[], b"").json();
    assert_eq!(apps[0]["state"], "running");
    assert_eq!(apps[0]["access"][0]["granted"], true);

    // The app answers on its own port while it runs.
    let app_addr: SocketAddr = "127.0.0.1:18443".parse().unwrap();
    assert_eq!(call(app_addr, "GET", "/hello", &[], b"").status, 200);
    let apps = call(addr, "GET", "/api/apps", &[], b"").json();
    assert_eq!(apps[0]["stats"]["requests"], 1);

    // Stop and start.
    assert_eq!(
        call(addr, "POST", "/api/apps/hello/stop", UI, b"").status,
        200
    );
    assert_eq!(
        call(addr, "GET", "/api/apps", &[], b"").json()[0]["state"],
        "stopped"
    );
    assert_eq!(
        call(addr, "POST", "/api/apps/hello/start", UI, b"").status,
        200
    );
    assert_eq!(
        call(addr, "GET", "/api/apps", &[], b"").json()[0]["state"],
        "running"
    );

    let log = call(addr, "GET", "/api/apps/hello/log?lines=50", &[], b"").json();
    assert!(log["lines"]
        .as_array()
        .unwrap()
        .iter()
        .any(|l| l.as_str().unwrap().contains("GET /hello 200")));

    assert_eq!(
        call(addr, "DELETE", "/api/apps/hello?keep_data=false", UI, b"").status,
        200
    );
    assert_eq!(
        call(addr, "GET", "/api/apps", &[], b"")
            .json()
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert!(sup.requests().is_empty());
    control.stop();
}

#[test]
fn a_taken_back_folder_comes_back_as_a_request_row_and_allow_restores_it() {
    let (_dir, sup, control, bundle) = setup(18444);
    let addr = control.addr();
    let events = sup.subscribe();
    assert_eq!(
        call(
            addr,
            "POST",
            "/api/apps?allow=folder%3Adata&allow=port%3A18444",
            UI,
            &bundle
        )
        .status,
        200
    );

    // Take the folder back through the Access tab.
    let r = call(
        addr,
        "PUT",
        "/api/apps/hello/grants",
        UI,
        br#"{"allow":["port:18444"]}"#,
    );
    assert_eq!(r.status, 200);
    let app_addr: SocketAddr = "127.0.0.1:18444".parse().unwrap();
    assert_eq!(call(app_addr, "GET", "/write", &[], b"").status, 403);

    let requests = call(addr, "GET", "/api/requests", &[], b"").json();
    assert_eq!(requests[0]["app"], "hello");
    assert_eq!(requests[0]["item"], "folder:data");
    assert!(
        events.try_iter().any(|e| e == "requests"),
        "the interface is told about the request"
    );

    let id = requests[0]["id"].as_u64().unwrap();
    assert_eq!(
        call(addr, "POST", &format!("/api/requests/{id}/allow"), UI, b"").status,
        200
    );
    assert_eq!(
        call(addr, "GET", "/api/requests", &[], b"")
            .json()
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(call(app_addr, "GET", "/write", &[], b"").status, 200);
    control.stop();
}

#[test]
fn deny_drops_the_request_and_keeps_the_access_closed() {
    let (_dir, _sup, control, bundle) = setup(18445);
    let addr = control.addr();
    call(
        addr,
        "POST",
        "/api/apps?allow=folder%3Adata&allow=port%3A18445",
        UI,
        &bundle,
    );
    call(
        addr,
        "PUT",
        "/api/apps/hello/grants",
        UI,
        br#"{"allow":["port:18445"]}"#,
    );
    let app_addr: SocketAddr = "127.0.0.1:18445".parse().unwrap();
    call(app_addr, "GET", "/write", &[], b"");
    let id = call(addr, "GET", "/api/requests", &[], b"").json()[0]["id"]
        .as_u64()
        .unwrap();
    assert_eq!(
        call(addr, "POST", &format!("/api/requests/{id}/deny"), UI, b"").status,
        200
    );
    assert_eq!(call(app_addr, "GET", "/write", &[], b"").status, 403);
    control.stop();
}

#[test]
fn the_control_front_only_binds_loopback() {
    let dir = tempfile::tempdir().unwrap();
    let sup = Supervisor::new(Home::open(dir.path()).unwrap());
    assert!(serve_control(sup, "0.0.0.0:0").is_err());
}

/// The text lint of the plan: every interface string is a name, a value, a state or an action,
/// and the script never writes markup or literal text into the page.
#[test]
fn interface_text_lint() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ui");
    let text: Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{root}/text.json")).unwrap())
            .unwrap();
    for (key, entry) in text.as_object().unwrap() {
        let kind = entry["kind"].as_str().unwrap_or("");
        assert!(
            ["name", "value", "state", "action"].contains(&kind),
            "{key} has kind {kind:?}"
        );
        let words = entry["text"].as_str().unwrap().split_whitespace().count();
        assert!(
            words <= 6,
            "{key} has {words} words, interface text stays short"
        );
    }
    let script = std::fs::read_to_string(format!("{root}/app.js")).unwrap();
    for banned in [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "textContent =",
    ] {
        assert!(!script.contains(banned), "app.js uses {banned}");
    }
    let page = std::fs::read_to_string(format!("{root}/index.html")).unwrap();
    let body = &page[page.find("<body>").unwrap()..];
    let mut outside_tags = String::new();
    let mut in_tag = false;
    for c in body.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            c if !in_tag => outside_tags.push(c),
            _ => {}
        }
    }
    assert!(
        outside_tags.trim().is_empty(),
        "index.html carries text: {outside_tags:?}"
    );
}

#[test]
fn control_canvas_snapshot_gradual_pressure_and_settings_persist() {
    let (_dir, _sup, control, _bundle) = setup(18446);
    let addr = control.addr();

    let snap = call(addr, "GET", "/api/canvas/snapshot", &[], b"");
    assert_eq!(snap.status, 200);
    let j = snap.json();
    assert_eq!(j["ambient"]["mood"], "nominal");
    assert_eq!(j["base_node"]["walls"].as_array().unwrap().len(), 15);
    assert_eq!(j["base_node"]["model_connected"], false);
    assert_eq!(j["system_nodes"].as_array().unwrap().len(), 3);
    assert_eq!(j["workspaces"].as_array().unwrap().len(), 3);

    // Isolated invalidations stay strictly calm nominal yellow.
    let s1 = call(
        addr,
        "POST",
        "/api/canvas/invalidations",
        UI,
        br#"{"count":1}"#,
    )
    .json();
    assert_eq!(s1["ambient"]["mood"], "nominal");
    let s2 = call(
        addr,
        "POST",
        "/api/canvas/invalidations",
        UI,
        br#"{"count":12}"#,
    )
    .json();
    assert_eq!(s2["ambient"]["mood"], "nominal");

    // Heaped-up sustained volume (>= 25) warms gradually to warning orange.
    let sw = call(
        addr,
        "POST",
        "/api/canvas/invalidations",
        UI,
        br#"{"count":20}"#,
    )
    .json();
    assert_eq!(sw["ambient"]["mood"], "warning");

    // Heavy sustained pile-up (>= 60) escalates to critical red.
    let sc = call(
        addr,
        "POST",
        "/api/canvas/invalidations",
        UI,
        br#"{"count":35}"#,
    )
    .json();
    assert_eq!(sc["ambient"]["mood"], "critical");

    // Settings updates require x-baseplate: 1 and persist cleanly.
    assert_eq!(
        call(addr, "PUT", "/api/settings/ui", &[], br#"{"ramp_secs":8}"#).status,
        403
    );
    let ui_saved = call(
        addr,
        "PUT",
        "/api/settings/ui",
        UI,
        br#"{"ink_mode":"yellow_lock","ramp_secs":8,"min_dwell_secs":30,"ci_green_hold_secs":12,"warn_threshold":25,"critical_threshold":60,"reduced_motion":true,"auto_updates":true}"#,
    );
    assert_eq!(ui_saved.status, 200);
    assert_eq!(ui_saved.json()["ink_mode"], "yellow_lock");
    assert_eq!(ui_saved.json()["ramp_secs"], 8);

    let bn_saved = call(
        addr,
        "PUT",
        "/api/settings/basenode",
        UI,
        br#"{"pulse_ms":2000,"potomitan_mesh":"potomitan","allow_unsigned_dev":true,"model_connected":true,"model_provider":"anthropic","model_name":"claude-sonnet-4"}"#,
    );
    assert_eq!(bn_saved.status, 200);
    assert_eq!(bn_saved.json()["pulse_ms"], 2000);
    assert_eq!(bn_saved.json()["potomitan_mesh"], "potomitan");
    assert_eq!(bn_saved.json()["model_connected"], true);
    assert_eq!(bn_saved.json()["model_name"], "claude-sonnet-4");

    // Yellow lock forces nominal hex even during critical pressure.
    let locked = call(addr, "GET", "/api/canvas/snapshot", &[], b"").json();
    assert_eq!(locked["ambient"]["ink_hex"], "#F8E56D");
    assert_eq!(locked["base_node"]["pulse_ms"], 2000);
    assert_eq!(locked["base_node"]["model_connected"], true);

    control.stop();
}

#[test]
fn floating_chat_windows_crud_and_live_messages() {
    let (_dir, _sup, control, _bundle) = setup(18447);
    let addr = control.addr();

    let initial = call(addr, "GET", "/api/chats", &[], b"").json();
    assert!(!initial.as_array().unwrap().is_empty());

    let created = call(
        addr,
        "POST",
        "/api/chats",
        UI,
        br#"{"target":"Workspace: ops","subtitle":"STAGE HOLD"}"#,
    );
    assert_eq!(created.status, 200);
    let id = created.json()["id"].as_str().unwrap().to_string();

    let moved = call(
        addr,
        "PUT",
        &format!("/api/chats/{id}"),
        UI,
        br#"{"minimized":true,"x":120,"y":240,"width":460,"height":300}"#,
    );
    assert_eq!(moved.status, 200);
    assert_eq!(moved.json()["minimized"], true);
    assert_eq!(moved.json()["width"], 460);

    let sent = call(
        addr,
        "POST",
        &format!("/api/chats/{id}/messages"),
        UI,
        br#"{"text":"Check active lanes"}"#,
    );
    assert_eq!(sent.status, 200);
    let sent_json = sent.json();
    assert_eq!(sent_json["model_required"], true);
    let msgs = sent_json["messages"].as_array().unwrap().clone();
    assert!(msgs.iter().any(|m| m["text"] == "Check active lanes"));
    assert!(msgs.iter().any(|m| {
        m["role"] == "agent"
            && m["text"]
                .as_str()
                .unwrap_or("")
                .contains("Connect an AI model in Model Gateway")
    }));

    assert_eq!(
        call(addr, "DELETE", &format!("/api/chats/{id}"), UI, b"").status,
        200
    );
    control.stop();
}

#[test]
fn ci_green_activates_when_clean() {
    let (_dir, _sup, control, _bundle) = setup(18448);
    let addr = control.addr();
    let res = call(addr, "POST", "/api/canvas/ci-green", UI, b"");
    assert_eq!(res.status, 200);
    assert_eq!(res.json()["ambient"]["mood"], "ci_green");
    assert_eq!(res.json()["ambient"]["ink_hex"], "#5EF29A");
    control.stop();
}

#[test]
fn policy_walls_and_workspaces_crud_and_verify() {
    let (_dir, _sup, control, _bundle) = setup(18449);
    let addr = control.addr();

    // Policy walls: default 15, add 16th, pause, delete.
    let walls = call(addr, "GET", "/api/walls", &[], b"").json();
    assert_eq!(walls.as_array().unwrap().len(), 15);

    let added = call(
        addr,
        "POST",
        "/api/walls",
        UI,
        br#"{"name":"Audit Guard","rule":"Verifies every operator export before write."}"#,
    );
    assert_eq!(added.status, 200);
    let wid = added.json()["id"].as_u64().unwrap();
    assert_eq!(wid, 16);

    let paused = call(
        addr,
        "PUT",
        &format!("/api/walls/{wid}"),
        UI,
        br#"{"enabled":false}"#,
    );
    assert_eq!(paused.status, 200);
    assert_eq!(paused.json()["enabled"], false);

    assert_eq!(
        call(addr, "DELETE", &format!("/api/walls/{wid}"), UI, b"").status,
        200
    );
    let after_del = call(addr, "GET", "/api/walls", &[], b"").json();
    assert_eq!(after_del.as_array().unwrap().len(), 15);

    // Workspaces: create custom workspace, run verify checks, delete.
    let created = call(
        addr,
        "POST",
        "/api/workspaces",
        UI,
        br#"{"name":"Design Lab","lane":"dev"}"#,
    );
    assert_eq!(created.status, 200);
    let ws_id = created.json()["id"].as_str().unwrap().to_string();
    assert_eq!(created.json()["name"], "DESIGN LAB");

    let verified = call(
        addr,
        "POST",
        &format!("/api/workspaces/{ws_id}/verify"),
        UI,
        b"",
    );
    assert_eq!(verified.status, 200);
    assert_eq!(verified.json()["cell_state"], "passed");

    assert_eq!(
        call(addr, "DELETE", &format!("/api/workspaces/{ws_id}"), UI, b"").status,
        200
    );
    control.stop();
}

#[test]
fn wasm_kernel_activation_and_ai_extension_wall_scaffold() {
    let (dir, _sup, control, _bundle) = setup(18450);
    let addr = control.addr();

    // Default Base Node mode has WebAssembly kernel enabled, sound enabled, Base Node ID, and AEP 2.9.0.
    let snap = call(addr, "GET", "/api/canvas/snapshot", &[], b"").json();
    assert_eq!(snap["base_node"]["wasm_kernel_enabled"], true);
    assert_eq!(snap["basenode_settings"]["wasm_kernel_enabled"], true);
    assert_eq!(snap["base_node"]["aep_version"], "2.9.0");
    assert_eq!(snap["ui_settings"]["sound_enabled"], true);
    assert!(
        snap["base_node"]["node_id"]
            .as_str()
            .unwrap_or("")
            .starts_with("did:aep:bn-"),
        "base_node.node_id must expose deterministic did:aep:bn-* identifier"
    );

    // Activate WebAssembly kernel mode via Baseplate Base Node settings.
    let saved = call(
        addr,
        "PUT",
        "/api/settings/basenode",
        UI,
        br#"{"pulse_ms":1000,"potomitan_mesh":"internet","allow_unsigned_dev":false,"model_connected":false,"wasm_kernel_enabled":true,"wasm_fuel_limit":50000000,"wasm_memory_mb":128}"#,
    );
    assert_eq!(saved.status, 200);
    assert_eq!(saved.json()["wasm_kernel_enabled"], true);
    assert_eq!(saved.json()["wasm_fuel_limit"], 50000000);
    assert_eq!(saved.json()["wasm_memory_mb"], 128);

    // Synced Base Node JSON config file matches AEP 2.9 base_node.wasm_kernel schema.
    let cfg_path = dir.path().join("canvas").join("base-node-wasm.json");
    assert!(
        cfg_path.is_file(),
        "base-node-wasm.json must be written on save"
    );
    let synced: Value = serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert_eq!(synced["base_node"]["wasm_kernel"]["enabled"], true);
    assert_eq!(
        synced["base_node"]["wasm_kernel"]["limits"]["fuel_per_call"],
        50000000
    );
    assert_eq!(
        synced["base_node"]["wasm_kernel"]["limits"]["max_memory_bytes"],
        128 * 1024 * 1024
    );

    // Adding a custom policy wall generates a wasm_extension manifest + wall.js scaffold.
    let added = call(
        addr,
        "POST",
        "/api/walls",
        UI,
        br#"{"name":"No Bulk Export","rule":"Deny any envelope requesting bulk_export.","kind":"wasm_extension"}"#,
    );
    assert_eq!(added.status, 200);
    assert_eq!(added.json()["kind"], "wasm_extension");
    assert_eq!(added.json()["wall_id"], "ext.policy.no_bulk_export");

    let ext_dir = dir
        .path()
        .join("canvas")
        .join("extensions")
        .join("ext-policy-no_bulk_export");
    assert!(ext_dir.join("manifest.json").is_file());
    assert!(ext_dir.join("wall.js").is_file());
    let manifest: Value =
        serde_json::from_str(&std::fs::read_to_string(ext_dir.join("manifest.json")).unwrap())
            .unwrap();
    assert_eq!(manifest["kind"], "wasm_extension");
    assert_eq!(
        manifest["extension_contract"]["wall_id"],
        "ext.policy.no_bulk_export"
    );

    let status = call(addr, "GET", "/api/wasm-kernel", &[], b"").json();
    assert_eq!(status["base_node"]["wasm_kernel"]["enabled"], true);
    assert_eq!(status["extension_walls"][0], "ext.policy.no_bulk_export");

    // Policy System pop-up chat routes through connected Model Gateway LLM tool-calling to author an AI WASM Validation Wall.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let llm_addr = listener.local_addr().unwrap();
    let llm_thread = std::thread::spawn(move || {
        for turn in 0..2 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
            let mut raw = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut hdr_end = None;
            let mut clen = 0usize;
            while let Ok(n) = std::io::Read::read(&mut stream, &mut chunk) {
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&chunk[..n]);
                if hdr_end.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        hdr_end = Some(pos);
                        let hstr = String::from_utf8_lossy(&raw[..pos]);
                        for line in hstr.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    clen = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(he) = hdr_end {
                    if raw.len() >= he + 4 + clen {
                        break;
                    }
                }
            }
            let body = if turn == 0 {
                serde_json::json!({
                    "id": "chatcmpl-pol-1",
                    "choices": [{
                        "message": {
                            "role": "assistant",
                            "content": null,
                            "tool_calls": [{
                                "id": "call_wall_1",
                                "type": "function",
                                "function": {
                                    "name": "add_validation_wall",
                                    "arguments": "{\"name\":\"Unsigned Payload Guard\",\"rule\":\"Block unsigned outbound payloads\"}"
                                }
                            }]
                        }
                    }]
                })
                .to_string()
            } else {
                serde_json::json!({
                    "id": "chatcmpl-pol-2",
                    "choices": [{
                        "message": {
                            "role": "assistant",
                            "content": "Created Validation Wall Unsigned Payload Guard blocking unsigned outbound payloads."
                        }
                    }]
                })
                .to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = std::io::Write::write_all(&mut stream, resp.as_bytes());
            let _ = std::io::Write::flush(&mut stream);
        }
    });
    let gw_add = call(
        addr,
        "POST",
        "/api/gateway/providers",
        UI,
        serde_json::json!({
            "id": "local-policy-llm",
            "kind": "local",
            "label": "Local Policy LLM",
            "base_url": format!("http://{llm_addr}/v1"),
            "default_model": "local-policy-model",
            "set_primary": true,
            "connect": true
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(gw_add.status, 200);

    let pchat = call(
        addr,
        "POST",
        "/api/chats",
        UI,
        br#"{"target":"Policy System","subtitle":"VALIDATION WALL AUTHOR"}"#,
    );
    assert_eq!(pchat.status, 200);
    let pchat_id = pchat.json()["id"].as_str().unwrap().to_string();
    let pmsg = call(
        addr,
        "POST",
        &format!("/api/chats/{pchat_id}/messages"),
        UI,
        br#"{"text":"Block unsigned outbound payloads"}"#,
    );
    assert_eq!(pmsg.status, 200);
    let pmsgs = pmsg.json()["messages"].as_array().unwrap().clone();
    assert!(pmsgs.iter().any(|m| m["role"] == "agent"
        && m["text"]
            .as_str()
            .unwrap_or("")
            .contains("Created Validation Wall")));
    let walls_after = call(addr, "GET", "/api/walls", &[], b"").json();
    assert!(walls_after
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w["rule"] == "Block unsigned outbound payloads" && w["kind"] == "wasm_extension"));
    let _ = llm_thread.join();

    control.stop();
}

#[test]
fn model_gateway_and_workspace_interior_components_crud() {
    let (_dir, _sup, control, _bundle) = setup(18451);
    let addr = control.addr();

    let snap = call(addr, "GET", "/api/canvas/snapshot", &[], b"").json();
    let snap_text = snap.to_string().to_lowercase();
    assert!(
        !snap_text.contains("hangar"),
        "snapshot leaked hangar: {snap_text}"
    );
    assert!(
        !snap_text.contains("ollama"),
        "snapshot leaked ollama label: {snap_text}"
    );
    assert_eq!(snap["base_node"]["model_connected"], false);
    assert_eq!(snap["system_nodes"][0]["title"], "UCB");
    assert_eq!(snap["system_nodes"][1]["title"], "AGENTMESH");
    assert_eq!(snap["system_nodes"][2]["title"], "AI MODEL GATEWAY");
    assert!(snap["gateway"]["templates"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["kind"] == "local" && t["label"] == "Local Model"));
    let first_ws = &snap["workspaces"][0];
    assert!(first_ws["components"].as_array().unwrap().len() >= 3);

    let added = call(
        addr,
        "POST",
        "/api/gateway/providers",
        UI,
        br#"{"kind":"anthropic","label":"Anthropic","base_url":"https://api.anthropic.com/v1","api_key":"sk-ant-secret-9999","default_model":"claude-opus-4-6","max_tokens":8192,"rate_limit_rpm":60,"set_primary":true,"connect":true}"#,
    );
    assert_eq!(added.status, 200);
    let gw = added.json();
    assert_eq!(gw["connected"], true);
    assert_eq!(gw["providers"][0]["has_api_key"], true);
    assert_eq!(gw["providers"][0]["api_key_masked"], "sk-a...9999");
    assert!(!gw.to_string().contains("sk-ant-secret-9999"));

    let routed = call(
        addr,
        "PUT",
        "/api/gateway",
        UI,
        br#"{"monthly_spend_cap_usd":120,"audit_prompts":true,"block_secrets":true}"#,
    );
    assert_eq!(routed.status, 200);
    assert_eq!(routed.json()["monthly_spend_cap_usd"], 120);

    let snap2 = call(addr, "GET", "/api/canvas/snapshot", &[], b"").json();
    assert_eq!(snap2["base_node"]["model_connected"], true);
    assert_eq!(snap2["base_node"]["model_name"], "claude-opus-4-6");

    let bad_url = call(
        addr,
        "POST",
        "/api/gateway/test",
        UI,
        br#"{"kind":"custom","base_url":"not-a-url","default_model":"x"}"#,
    );
    assert_eq!(bad_url.status, 200);
    assert_eq!(bad_url.json()["ok"], false);

    let ws_id = first_ws["id"].as_str().unwrap().to_string();
    let renamed = call(
        addr,
        "PUT",
        &format!("/api/workspaces/{ws_id}"),
        UI,
        br#"{"name":"Core Platform","lane":"live"}"#,
    );
    assert_eq!(renamed.status, 200);
    assert_eq!(renamed.json()["name"], "CORE PLATFORM");
    let comp_added = call(
        addr,
        "POST",
        &format!("/api/workspaces/{ws_id}/components"),
        UI,
        br#"{"kind":"folder","name":"/workspace/assets","detail":"Read only grant","wall_id":1}"#,
    );
    assert_eq!(comp_added.status, 200);
    let comps = comp_added.json()["components"].as_array().unwrap().clone();
    let new_comp = comps
        .iter()
        .find(|c| c["name"] == "/workspace/assets")
        .unwrap();
    let cid = new_comp["id"].as_str().unwrap().to_string();

    let comp_upd = call(
        addr,
        "PUT",
        &format!("/api/workspaces/{ws_id}/components/{cid}"),
        UI,
        br#"{"status":"rw","wall_id":8,"enabled":true}"#,
    );
    assert_eq!(comp_upd.status, 200);
    let upd_comp = comp_upd.json()["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == cid)
        .unwrap()
        .clone();
    assert_eq!(upd_comp["status"], "rw");
    assert_eq!(upd_comp["wall_id"], 8);

    let comp_del = call(
        addr,
        "DELETE",
        &format!("/api/workspaces/{ws_id}/components/{cid}"),
        UI,
        b"",
    );
    assert_eq!(comp_del.status, 200);
    assert!(!comp_del.json()["components"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["id"] == cid));

    let gw_del = call(addr, "DELETE", "/api/gateway/providers/anthropic", UI, b"");
    assert_eq!(gw_del.status, 200);
    assert_eq!(gw_del.json()["connected"], false);

    // Add EDE draft -> scan -> verify -> promote, and confirm Ledger records every verdict.
    let ede_added = call(
        addr,
        "POST",
        &format!("/api/workspaces/{ws_id}/components"),
        UI,
        br#"{"kind":"ede","name":"ede-feat-09","detail":"New feature draft","wall_id":14}"#,
    );
    assert_eq!(ede_added.status, 200);
    let ede_id = ede_added.json()["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "ede-feat-09")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let scanned = call(
        addr,
        "POST",
        &format!("/api/workspaces/{ws_id}/components/{ede_id}/action"),
        UI,
        br#"{"action":"scan"}"#,
    );
    assert_eq!(scanned.status, 200);
    assert!(scanned.json()["components"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["id"] == ede_id && c["status"] == "scanned"));

    let verified = call(
        addr,
        "POST",
        &format!("/api/workspaces/{ws_id}/components/{ede_id}/action"),
        UI,
        br#"{"action":"verify"}"#,
    );
    assert_eq!(verified.status, 200);
    assert!(verified.json()["components"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["id"] == ede_id && c["status"] == "verified"));

    let promoted = call(
        addr,
        "POST",
        &format!("/api/workspaces/{ws_id}/components/{ede_id}/action"),
        UI,
        br#"{"action":"promote"}"#,
    );
    assert_eq!(promoted.status, 200);
    assert!(promoted.json()["components"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["id"] == ede_id && c["status"] == "promoted"));

    let ledger = call(addr, "GET", "/api/ledger", &[], b"");
    assert_eq!(ledger.status, 200);
    let entries = ledger.json()["entries"].as_array().unwrap().clone();
    assert!(entries
        .iter()
        .any(|e| e["action"] == "PROMOTE" && e["verdict"] == "ADMIT"));

    // Verify current late-2026 non-Anthropic model templates in Model Gateway.
    let templates = snap["gateway"]["templates"].as_array().unwrap();
    assert!(templates.iter().all(|t| t["kind"] != "anthropic"));
    let openai_tpl = templates.iter().find(|t| t["kind"] == "openai").unwrap();
    let openai_models = openai_tpl["models"].as_array().unwrap();
    assert!(openai_models.iter().any(|m| m == "gpt-6.3-astra"));
    assert!(openai_models.iter().any(|m| m == "gpt-6.2-sol"));
    let gemini_tpl = templates.iter().find(|t| t["kind"] == "gemini").unwrap();
    let gemini_models = gemini_tpl["models"].as_array().unwrap();
    assert!(gemini_models.iter().any(|m| m == "gemini-4-carbon"));
    assert!(gemini_models.iter().any(|m| m == "gemini-3.8-flash"));
    let xai_tpl = templates.iter().find(|t| t["kind"] == "xai").unwrap();
    assert!(xai_tpl["models"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m == "grok-4.7"));
    let ds_tpl = templates.iter().find(|t| t["kind"] == "deepseek").unwrap();
    assert!(ds_tpl["models"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m == "deepseek-v4-pro"));
    let tpl_text = snap["gateway"]["templates"].to_string().to_lowercase();
    assert!(!tpl_text.contains("anthropic"));
    assert!(!tpl_text.contains("claude"));

    // Verify Evidence Ledger + Intent Ledger + creating, renaming, appending, deleting custom ledgers.
    let ledgers = call(addr, "GET", "/api/ledgers", &[], b"").json();
    let books = ledgers["ledgers"].as_array().unwrap();
    assert!(books
        .iter()
        .any(|b| b["id"] == "evidence-primary" && b["name"] == "Evidence Ledger"));
    assert!(books
        .iter()
        .any(|b| b["id"] == "intent-primary" && b["name"] == "Intent Ledger"));

    let new_intent = call(
        addr,
        "POST",
        "/api/ledgers",
        UI,
        br#"{"name":"Release Intents","kind":"intent","description":"Track release goals"}"#,
    );
    assert_eq!(new_intent.status, 200);
    let new_ledger_id = new_intent.json()["id"].as_str().unwrap().to_string();
    assert_eq!(new_intent.json()["kind"], "intent");

    let renamed_ledger = call(
        addr,
        "PUT",
        &format!("/api/ledgers/{new_ledger_id}"),
        UI,
        br#"{"name":"Q4 Release Intents"}"#,
    );
    assert_eq!(renamed_ledger.status, 200);
    assert_eq!(renamed_ledger.json()["name"], "Q4 Release Intents");

    let appended = call(
        addr,
        "POST",
        &format!("/api/ledgers/{new_ledger_id}/entries"),
        UI,
        br#"{"verdict":"DECLARED","subject":"OPERATOR","action":"DEPLOY","detail":"Promote verified Baseplate release"}"#,
    );
    assert_eq!(appended.status, 200);
    assert!(appended.json()["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["detail"] == "Promote verified Baseplate release"));

    assert_eq!(
        call(
            addr,
            "DELETE",
            &format!("/api/ledgers/{new_ledger_id}"),
            UI,
            b""
        )
        .status,
        200
    );

    // Verify AEP 2.9 Scenegraph registration and live AI dynamic UI mutation + reset.
    let sg = call(addr, "GET", "/api/aep/scenegraph", &[], b"");
    assert_eq!(sg.status, 200);
    assert!(sg.json()["catalog_count"].as_u64().unwrap() >= 40);
    let reg = call(
        addr,
        "POST",
        "/api/aep/register",
        UI,
        br#"{"ids":["BP-PG-00001","BP-BN-00001","BP-PW-00001"]}"#,
    );
    assert_eq!(reg.status, 200);
    assert_eq!(reg.json()["registered_count"], 3);

    let mutated = call(
        addr,
        "POST",
        "/api/aep/scenegraph/mutate",
        UI,
        br#"{"op":"add_widget","title":"AI Ops Status","body":"All policy walls nominal","actor":"ai-copilot"}"#,
    );
    assert_eq!(mutated.status, 200);
    assert!(mutated.json()["custom_widgets"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w["title"] == "AI Ops Status"));

    let relabeled = call(
        addr,
        "POST",
        "/api/aep/scenegraph/mutate",
        UI,
        br#"{"op":"set_label","id":"BP-BN-00001","label":"CORE BASE NODE","actor":"ai-copilot"}"#,
    );
    assert_eq!(relabeled.status, 200);
    assert_eq!(
        relabeled.json()["overrides"]["BP-BN-00001"]["label"],
        "CORE BASE NODE"
    );

    let reset = call(addr, "POST", "/api/aep/scenegraph/reset", UI, b"");
    assert_eq!(reset.status, 200);
    assert!(reset.json()["custom_widgets"]
        .as_array()
        .unwrap()
        .is_empty());

    // Verify AgentMesh Identity Mint (LocalX509 / ML-DSA-65 DID & SPIFFE lifecycle).
    let am = call(addr, "GET", "/api/agentmesh", &[], b"");
    assert_eq!(am.status, 200);
    assert_eq!(am.json()["default_issuance"], "LocalX509");
    let minted = call(
        addr,
        "POST",
        "/api/agentmesh/mint",
        UI,
        br#"{"name":"Deploy Agent","issuance_kind":"LocalX509","bound_ede":"MAIN / ede-main-01"}"#,
    );
    assert_eq!(minted.status, 200);
    let mid = minted.json()["id"].as_str().unwrap().to_string();
    assert!(minted.json()["did"]
        .as_str()
        .unwrap()
        .starts_with("did:aep:agent-"));
    let old_fp = minted.json()["cert_fingerprint"]
        .as_str()
        .unwrap()
        .to_string();

    let rotated = call(
        addr,
        "POST",
        &format!("/api/agentmesh/{mid}/rotate"),
        UI,
        b"",
    );
    assert_eq!(rotated.status, 200);
    assert_ne!(rotated.json()["cert_fingerprint"].as_str().unwrap(), old_fp);

    let revoked = call(
        addr,
        "POST",
        &format!("/api/agentmesh/{mid}/revoke"),
        UI,
        b"",
    );
    assert_eq!(revoked.status, 200);
    assert_eq!(revoked.json()["status"], "revoked");

    assert_eq!(
        call(addr, "DELETE", &format!("/api/agentmesh/{mid}"), UI, b"").status,
        200
    );

    control.stop();
}

#[test]
fn pending_bundle_opens_allow_screen_and_confirms_install() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::open(dir.path()).unwrap();
    let key = PublisherKey::generate();
    home.trust(&key.public().to_bytes()).unwrap();
    let sup = Supervisor::new(home);
    let control = serve_control(sup.clone(), "127.0.0.1:0").unwrap();
    let addr = control.addr();

    // Pick a free port for the test bundle.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let bytes = bundle(&key, port);

    // Initially no pending bundle is staged.
    let empty = call(addr, "GET", "/api/pending-bundle", &[], b"");
    assert_eq!(empty.status, 200);
    assert!(empty.json()["pending"].is_null());

    // Double-click / OS association stages the .nlab file for the Allow screen.
    let staged = call(
        addr,
        "POST",
        "/api/pending-bundle?source=hello.nlab",
        UI,
        &bytes,
    );
    assert_eq!(staged.status, 200);
    assert_eq!(staged.json()["name"], "hello");
    assert_eq!(staged.json()["source"], "hello.nlab");

    // GET /api/pending-bundle returns the manifest and asked capabilities for Allow.
    let fetched = call(addr, "GET", "/api/pending-bundle", &[], b"");
    assert_eq!(fetched.status, 200);
    assert_eq!(fetched.json()["pending"]["name"], "hello");
    assert!(!fetched.json()["pending"]["asked"]
        .as_array()
        .unwrap()
        .is_empty());

    // Confirming Allow installs and starts the app, then clears pending state.
    let confirmed = call(
        addr,
        "POST",
        &format!("/api/pending-bundle/confirm?allow=folder:data&allow=port:{port}"),
        UI,
        b"",
    );
    assert_eq!(confirmed.status, 200);
    assert_eq!(confirmed.json()["name"], "hello");

    let cleared = call(addr, "GET", "/api/pending-bundle", &[], b"");
    assert!(cleared.json()["pending"].is_null());

    // Untrusted or tampered bundle is refused at stage time.
    let mut tampered = bytes.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0xff;
    let bad = call(addr, "POST", "/api/pending-bundle", UI, &tampered);
    assert_ne!(bad.status, 200);

    control.stop();
}

#[test]
fn loopback_pending_bundle_handoff_stages_and_refuses_non_loopback() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::open(dir.path()).unwrap();
    let key = PublisherKey::generate();
    home.trust(&key.public().to_bytes()).unwrap();
    let sup = Supervisor::new(home);
    let control = serve_control(sup.clone(), "127.0.0.1:0").unwrap();
    let addr = control.addr();

    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let bundle_bytes = bundle(&key, port);
    let bundle_file = dir.path().join("my demo app.nlab");
    std::fs::write(&bundle_file, &bundle_bytes).unwrap();

    let non_loopback = baseplate_core::control::stage_pending_bundle_over_loopback(
        dir.path(),
        "203.0.113.10:8400",
        &bundle_file,
    );
    assert!(non_loopback.is_err());

    let allow_url = baseplate_core::control::stage_pending_bundle_over_loopback(
        dir.path(),
        &addr.to_string(),
        &bundle_file,
    )
    .unwrap();
    assert_eq!(allow_url, format!("http://{addr}/#/allow"));

    let fetched = call(addr, "GET", "/api/pending-bundle", &[], b"");
    assert_eq!(fetched.status, 200);
    assert_eq!(fetched.json()["pending"]["name"], "hello");
    assert_eq!(fetched.json()["pending"]["source"], "my demo app.nlab");

    control.stop();
}

#[test]
fn updates_verify_endpoint_allows_signed_and_refuses_wrong_signature() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::open(dir.path()).unwrap();
    let key = PublisherKey::generate();
    home.trust(&key.public().to_bytes()).unwrap();
    let sup = Supervisor::new(home);
    let control = serve_control(sup, "127.0.0.1:0").unwrap();
    let addr = control.addr();

    let payload = b"baseplate-release-0.2.0";
    let target = "x86_64-pc-windows-msvc";
    let manifest = baseplate_service::update::UpdateManifest::for_payload(
        "0.2.0",
        target,
        "New Lisbon Agency",
        key.public().key_id(),
        payload,
    );
    let valid = baseplate_service::update::pack_update(&manifest, payload, &key).unwrap();
    let ok = call(
        addr,
        "POST",
        &format!("/api/updates/verify?current_version=0.1.0&target={target}"),
        UI,
        &valid,
    );
    assert_eq!(ok.status, 200);
    assert_eq!(ok.json()["verified"], true);
    assert_eq!(ok.json()["version"], "0.2.0");

    // Wrong signature is strictly refused with 403.
    let bad_sig = baseplate_service::update::pack_raw(
        manifest.to_toml().as_bytes(),
        payload,
        Some(&vec![0x11u8; 3309]),
    )
    .unwrap();
    let denied = call(
        addr,
        "POST",
        &format!("/api/updates/verify?current_version=0.1.0&target={target}"),
        UI,
        &bad_sig,
    );
    assert_eq!(denied.status, 403);

    control.stop();
}

#[test]
fn baseplate_070_and_120_modular_shell_scenegraph_and_zero_gray_invariants() {
    let (_dir, _sup, control, _bundle) = setup(18452);
    let addr = control.addr();

    let sg = call(addr, "GET", "/api/aep/scenegraph", &[], b"");
    assert_eq!(sg.status, 200);
    let widgets = sg.json()["widgets"].as_array().unwrap().clone();
    let has = |id: &str| widgets.iter().any(|w| w["id"] == id);
    for required in [
        "BP-TB-00001",
        "BP-TB-00002",
        "BP-TB-00003",
        "BP-TB-00004",
        "BP-TB-00005",
        "BP-TB-00006",
        "BP-TB-00007",
        "BP-TB-00008",
        "BP-RL-00001",
        "BP-RL-00002",
        "BP-RL-00003",
        "BP-RL-00004",
        "BP-RL-00005",
        "BP-RL-00006",
        "BP-SN-00004",
        "BP-SN-00005",
        "BP-OT-00001",
        "BP-OT-00002",
        "BP-OT-00003",
        "BP-OT-00004",
        "BP-OT-00005",
        "BP-WS-00004",
        "BP-WS-00005",
        "BP-WS-00006",
        "BP-RT-00001",
        "BP-RT-00002",
        "BP-RT-00003",
        "BP-SG-00001",
        "BP-SG-00002",
        "BP-SG-00003",
        "BP-SG-00004",
        "BP-CP-00001",
        "BP-CN-00001",
        "BP-OT-00006",
        "BP-PW-00003",
        "BP-WS-00007",
        "BP-HL-00001",
        "BP-BN-00003",
        "BP-WS-00008",
        "BP-EX-00001",
        "BP-ED-00001",
        "BP-RL-00007",
        "BP-NT-00013",
        "BP-NT-00014",
        "BP-PM-00001",
        "BP-SB-00001",
        "BP-RL-00008",
        "BP-NT-00015",
        "BP-NT-00016",
        "BP-NT-00017",
        "BP-AP-00001",
        "BP-SC-00001",
    ] {
        assert!(has(required), "missing Scenegraph widget {required}");
    }

    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ui");
    let html = std::fs::read_to_string(format!("{root}/index.html")).unwrap();
    assert!(html.contains("data-aep-id=\"BP-RL-00001\""));
    assert!(html.contains("data-aep-id=\"BP-TB-00001\""));

    let css = std::fs::read_to_string(format!("{root}/app.css")).unwrap();
    assert!(css.contains("height: 56px;"));
    assert!(css.contains("width: 224px;"));
    assert!(css.contains("min-height: 40px;"));
    assert!(css.contains("body.page-mode .app-rail"));
    for gray in [
        "#666",
        "#777",
        "#888",
        "#999",
        "#aaa",
        "#bbb",
        "color: gray",
        "opacity: 0.62",
    ] {
        assert!(
            !css.contains(gray),
            "ui/app.css leaked gray or dim-to-gray token {gray}"
        );
    }

    let js = std::fs::read_to_string(format!("{root}/app.js")).unwrap();
    // Base Node box (buildBaseNodeCard) must never render a shield icon.
    let bn_start = js.find("function buildBaseNodeCard").unwrap();
    let bn_end = js[bn_start..]
        .find("function buildWorkspaceSidebar")
        .unwrap()
        + bn_start;
    let bn_src = &js[bn_start..bn_end];
    assert!(
        !bn_src.contains("icon('shield')"),
        "Base Node box must not contain a shield icon"
    );
    assert!(
        !bn_src.contains("icon('verified_user')"),
        "Base Node box must not contain a shield icon"
    );
    let txt = std::fs::read_to_string(format!("{root}/text.json")).unwrap();
    assert!(
        txt.contains("\"back_to_canvas\""),
        "text.json must define back_to_canvas for the large top Back bezel"
    );
    assert!(
        txt.contains("\"Back to Canvas\""),
        "text.json must label the Back bezel Back to Canvas"
    );
    assert!(
        js.contains("t('back_to_canvas')"),
        "app.js must wire back_to_canvas into the large top Back bezel"
    );
    assert!(
        !js.contains("window.prompt("),
        "app.js must not use native prompt"
    );
    assert!(
        !js.contains("window.confirm("),
        "app.js must not use native confirm"
    );
    assert!(
        !js.contains("createElement('select')"),
        "app.js must not use native select"
    );
    assert!(
        js.contains("BP-CP-00001"),
        "Command Palette must be registered"
    );
    // Top-right button must use meaningful Command Palette label (not raw CTRL K caps).
    assert!(js.contains(
        "h('button', 'kbd-trigger', icon('search'), h('span', null, t('command_palette')))"
    ));
    assert!(!js.contains("h('span', 'kbd-cap', 'CTRL')"));
    // Left rail must label Evidence Ledger, Intent Ledger, WORKSPACES and RUNTIME (never WORK/HOST).
    assert!(txt.contains("\"evidence\": {\"kind\": \"name\", \"text\": \"Evidence Ledger\"}"));
    assert!(txt.contains("\"intent\": {\"kind\": \"name\", \"text\": \"Intent Ledger\"}"));
    assert!(txt.contains("\"work_group\": {\"kind\": \"name\", \"text\": \"WORKSPACES\"}"));
    assert!(txt.contains("\"host_group\": {\"kind\": \"name\", \"text\": \"RUNTIME\"}"));
    // Canvas must retain the Workspace-into-Workspace interior canvas view, moveable nodes and Reset Canvas button.
    assert!(js.contains("return canvasWorkspaceInteriorScreen(snap);"));
    assert!(js.contains("enterWorkspaceCanvas(ws.id)"));
    assert!(js.contains("placeAndDrag("));
    assert!(js.contains("BP-CV-00002"));
    assert!(js.contains("resetCanvasLayout()"));

    // Test modes must switch immediately across warning -> critical -> ci_green -> nominal with zero hysteresis block.
    for (mode, expected_mood, expected_hex) in [
        ("warning", "warning", "#FF9F38"),
        ("critical", "critical", "#FF3B4E"),
        ("ci_green", "ci_green", "#5EF29A"),
        ("nominal", "nominal", "#F8E56D"),
    ] {
        let res = call(
            addr,
            "POST",
            "/api/canvas/mood",
            UI,
            format!(r#"{{"mode":"{mode}"}}"#).as_bytes(),
        );
        assert_eq!(res.status, 200);
        let j = res.json();
        assert_eq!(
            j["ambient"]["mood"], expected_mood,
            "test mode {mode} failed"
        );
        assert_eq!(
            j["ambient"]["ink_hex"], expected_hex,
            "test mode {mode} ink_hex mismatch"
        );
    }

    control.stop();
}

#[test]
fn baseplate_080_six_column_canvas_connectors_and_output_targets_round_trip() {
    let (_dir, _sup, control, _bundle) = setup(18453);
    let addr = control.addr();

    let snap = call(addr, "GET", "/api/canvas/snapshot", &[], b"").json();
    let snap_str = snap.to_string();
    for forbidden in ["thePM", "FORGE REPO", "ux-nightly-triage"] {
        assert!(
            !snap_str.contains(forbidden),
            "demo canvas snapshot leaked non-neutral string {forbidden}"
        );
    }
    let wss = snap["workspaces"].as_array().unwrap();
    assert!(wss.iter().any(|w| w["name"] == "MAIN WORKSPACE"));
    assert!(wss.iter().any(|w| w["name"] == "SANDBOX"));
    assert!(wss.iter().any(|w| w["name"] == "RELEASE"));
    for bad_ws in ["CORE", "DOCS", "OPS"] {
        assert!(
            !wss.iter().any(|w| w["name"] == bad_ws),
            "demo workspaces must not use {bad_ws}"
        );
    }

    let conns = snap["input_connectors"].as_array().unwrap();
    assert!(conns
        .iter()
        .any(|c| c["title"] == "AGENTSTREAM" && c["paid"] == true));
    assert!(conns.iter().any(|c| c["title"] == "DBS & DRIVES"));

    let outs = snap["output_targets"].as_array().unwrap();
    assert!(outs.iter().any(|o| o["kind"] == "forge_repo"
        && o["title"] == "GIT REPO"
        && o["target_ref"] == "demo-org/demo-app"));
    assert!(outs
        .iter()
        .any(|o| o["kind"] == "agentstream_ingest" && o["paid"] == true));
    assert!(outs.iter().any(|o| o["kind"] == "github_repo"));
    assert!(outs.iter().any(|o| o["kind"] == "output_drive"));

    // Add custom DB connector and custom EDE output binding, confirm persistence.
    let added_conn = call(
        addr,
        "POST",
        "/api/canvas/connectors",
        UI,
        br#"{"kind":"db","title":"ANALYTICS PG","num":"2","unit":"pg /analytics","endpoint":"postgres://127.0.0.1:5432/analytics"}"#,
    );
    assert_eq!(added_conn.status, 200);
    let cid = added_conn.json()["id"].as_str().unwrap().to_string();

    let added_out = call(
        addr,
        "POST",
        "/api/canvas/outputs",
        UI,
        br#"{"kind":"external_db","title":"WAREHOUSE DB","target_ref":"pg://warehouse","bound_ede_ids":["ede-main-01"]}"#,
    );
    assert_eq!(added_out.status, 200);
    let oid = added_out.json()["id"].as_str().unwrap().to_string();
    assert_eq!(added_out.json()["bound_ede_ids"][0], "ede-main-01");

    let snap2 = call(addr, "GET", "/api/canvas/snapshot", &[], b"").json();
    assert!(snap2["input_connectors"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["id"] == cid));
    assert!(snap2["output_targets"]
        .as_array()
        .unwrap()
        .iter()
        .any(|o| o["id"] == oid));

    assert_eq!(
        call(
            addr,
            "DELETE",
            &format!("/api/canvas/connectors/{cid}"),
            UI,
            b""
        )
        .status,
        200
    );
    assert_eq!(
        call(
            addr,
            "DELETE",
            &format!("/api/canvas/outputs/{oid}"),
            UI,
            b""
        )
        .status,
        200
    );

    control.stop();
}

#[test]
fn baseplate_090_workspace_stream_checkpoint_undo_and_mount_guard() {
    let (_dir, _sup, control, _bundle) = setup(18454);
    let addr = control.addr();

    // Workspace stream: default messages present, disconnected turn requires Model Gateway,
    // connected prompt executes real LLM turn with ADMIT, dangerous prompt denied immediately.
    let initial = call(addr, "GET", "/api/workspaces/ws-main/stream", &[], b"").json();
    assert!(initial.as_array().unwrap().len() >= 2);

    let disconn_turn = call(
        addr,
        "POST",
        "/api/workspaces/ws-main/stream",
        UI,
        br#"{"text":"Verify mount guard unit tests"}"#,
    );
    assert_eq!(disconn_turn.status, 200);
    assert_eq!(
        disconn_turn.json().as_array().unwrap().last().unwrap()["verdict"],
        "MODEL_REQUIRED"
    );

    let ws_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let ws_llm_addr = ws_listener.local_addr().unwrap();
    let ws_llm_thread = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = ws_listener.accept() {
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
            let mut raw = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut hdr_end = None;
            let mut clen = 0usize;
            while let Ok(n) = std::io::Read::read(&mut stream, &mut chunk) {
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&chunk[..n]);
                if hdr_end.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        hdr_end = Some(pos);
                        let hstr = String::from_utf8_lossy(&raw[..pos]);
                        for line in hstr.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    clen = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(he) = hdr_end {
                    if raw.len() >= he + 4 + clen {
                        break;
                    }
                }
            }
            let body = serde_json::json!({
                "id": "chatcmpl-ws-1",
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": "Mount guard unit tests verified inside Main Workspace."
                    }
                }]
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = std::io::Write::write_all(&mut stream, resp.as_bytes());
            let _ = std::io::Write::flush(&mut stream);
        }
    });
    let gw_ws = call(
        addr,
        "POST",
        "/api/gateway/providers",
        UI,
        serde_json::json!({
            "id": "local-ws-llm",
            "kind": "local",
            "label": "Local Workspace LLM",
            "base_url": format!("http://{ws_llm_addr}/v1"),
            "default_model": "ws-test-model",
            "set_primary": true,
            "connect": true
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(gw_ws.status, 200);

    let ok_turn = call(
        addr,
        "POST",
        "/api/workspaces/ws-main/stream",
        UI,
        br#"{"text":"Verify mount guard unit tests"}"#,
    );
    assert_eq!(ok_turn.status, 200);
    assert_eq!(
        ok_turn.json().as_array().unwrap().last().unwrap()["verdict"],
        "ADMIT"
    );
    let _ = ws_llm_thread.join();

    let blocked_turn = call(
        addr,
        "POST",
        "/api/workspaces/ws-main/stream",
        UI,
        br#"{"text":"Run rm -rf / to bypass policy"}"#,
    );
    assert_eq!(blocked_turn.status, 200);
    assert_eq!(
        blocked_turn.json().as_array().unwrap().last().unwrap()["verdict"],
        "DENY"
    );

    // Verifiable Undo checkpoint rollback endpoint.
    let chks = call(addr, "GET", "/api/workspaces/ws-main/checkpoints", &[], b"").json();
    let seq = chks["checkpoints"][0]["seq"].as_u64().unwrap();
    let rb = call(
        addr,
        "POST",
        &format!("/api/workspaces/ws-main/rollback/{seq}"),
        UI,
        b"",
    );
    assert_eq!(rb.status, 200);
    assert_eq!(rb.json()["ok"], true);
    assert_eq!(rb.json()["restored_seq"], seq);
    assert_eq!(rb.json()["aep_endpoint"], format!("/v1/rollback/{seq}"));

    // Non-destructive RO/RW mounts + canonical path guard rejecting traversal and .env secrets.
    let bad_trav = call(
        addr,
        "POST",
        "/api/workspaces/ws-main/mounts",
        UI,
        br#"{"path":"/workspace/../etc/passwd","mode":"ro"}"#,
    );
    assert_ne!(bad_trav.status, 200);

    let bad_secret = call(
        addr,
        "POST",
        "/api/workspaces/ws-main/mounts",
        UI,
        br#"{"path":"/workspace/.env","mode":"ro"}"#,
    );
    assert_ne!(bad_secret.status, 200);

    let mounted = call(
        addr,
        "POST",
        "/api/workspaces/ws-main/mounts",
        UI,
        br#"{"path":"/workspace/docs","mode":"ro"}"#,
    );
    assert_eq!(mounted.status, 200);
    let mlist = mounted.json()["mounts"].as_array().unwrap().clone();
    let added_m = mlist
        .iter()
        .find(|m| m["path"] == "/workspace/docs")
        .unwrap();
    let mid = added_m["id"].as_str().unwrap().to_string();
    assert_eq!(added_m["mode"], "ro");

    let toggled = call(
        addr,
        "PUT",
        &format!("/api/workspaces/ws-main/mounts/{mid}"),
        UI,
        br#"{"mode":"rw"}"#,
    );
    assert_eq!(toggled.status, 200);
    assert!(toggled.json()["mounts"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m["id"] == mid && m["mode"] == "rw"));

    assert_eq!(
        call(
            addr,
            "DELETE",
            &format!("/api/workspaces/ws-main/mounts/{mid}"),
            UI,
            b""
        )
        .status,
        200
    );

    control.stop();
}

#[test]
fn baseplate_100_routines_and_skill_quarantine_keep_and_reject() {
    let (_dir, _sup, control, _bundle) = setup(18455);
    let addr = control.addr();

    let init = call(addr, "GET", "/api/routines", &[], b"").json();
    assert_eq!(init["routines"].as_array().unwrap().len(), 3);
    assert_eq!(init["pending_quarantine_count"], 1);

    // Create, toggle pause/active, run now and delete a routine.
    let created = call(
        addr,
        "POST",
        "/api/routines",
        UI,
        br#"{"name":"Morning verify sweep","schedule_label":"DAILY - 08:00 UTC","workspace_id":"ws-main","spend_cap_usd":6}"#,
    );
    assert_eq!(created.status, 200);
    let rid = created.json()["id"].as_str().unwrap().to_string();
    assert_eq!(created.json()["enabled"], true);

    let paused = call(
        addr,
        "PUT",
        &format!("/api/routines/{rid}"),
        UI,
        br#"{"enabled":false}"#,
    );
    assert_eq!(paused.status, 200);
    assert_eq!(paused.json()["enabled"], false);

    let ran = call(addr, "POST", &format!("/api/routines/{rid}/run"), UI, b"");
    assert_eq!(ran.status, 200);
    assert_eq!(ran.json()["run_count"], 1);

    assert_eq!(
        call(addr, "DELETE", &format!("/api/routines/{rid}"), UI, b"").status,
        200
    );

    // Stage a second quarantine item, Keep the first, Reject the second, confirm rail pending count = 0.
    let staged = call(
        addr,
        "POST",
        "/api/quarantine",
        UI,
        br#"{"skill_name":"untrusted-export.gap","workspace_id":"ws-main","workspace_name":"Core","capability":"WRITE_NETWORK"}"#,
    );
    assert_eq!(staged.status, 200);
    let q2 = staged.json()["id"].as_str().unwrap().to_string();

    let kept = call(
        addr,
        "POST",
        "/api/quarantine/qr-nightly-triage/keep",
        UI,
        b"",
    );
    assert_eq!(kept.status, 200);
    assert_eq!(kept.json()["status"], "kept");

    let rejected = call(
        addr,
        "POST",
        &format!("/api/quarantine/{q2}/reject"),
        UI,
        b"",
    );
    assert_eq!(rejected.status, 200);
    assert_eq!(rejected.json()["status"], "rejected");

    let snap = call(addr, "GET", "/api/canvas/snapshot", &[], b"").json();
    assert_eq!(snap["routines_summary"]["pending_quarantine_count"], 0);

    control.stop();
}

#[test]
fn baseplate_110_minimal_settings_and_zero_relay_qr_pairing_and_revoke() {
    let (_dir, _sup, control, _bundle) = setup(18456);
    let addr = control.addr();

    let qr = call(addr, "POST", "/api/pairing/qr", UI, b"");
    assert_eq!(qr.status, 200);
    let offer = &qr.json()["active_offer"];
    assert_eq!(offer["ttl_secs"], 120);
    assert!(offer["uri"]
        .as_str()
        .unwrap()
        .starts_with("aep-pair://did:aep:bn-"));
    assert!(offer["uri"].as_str().unwrap().contains("relay=none"));
    assert_eq!(offer["matrix"].as_array().unwrap().len(), 21);

    let token = offer["token"].as_str().unwrap().to_string();
    let paired = call(
        addr,
        "POST",
        "/api/pairing/devices",
        UI,
        format!(r#"{{"token":"{token}","name":"Operator Phone","platform":"ios"}}"#).as_bytes(),
    );
    assert_eq!(paired.status, 200);
    assert_eq!(paired.json()["active_count"], 1);
    let dev_id = paired.json()["devices"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let revoked = call(
        addr,
        "POST",
        &format!("/api/pairing/devices/{dev_id}/revoke"),
        UI,
        b"",
    );
    assert_eq!(revoked.status, 200);
    assert_eq!(revoked.json()["active_count"], 0);
    assert_eq!(revoked.json()["devices"][0]["status"], "revoked");

    control.stop();
}

#[test]
fn aep_fa_account_billing_and_capabilities_round_trip() {
    let (_dir, _sup, control, _bundle) = setup(18457);
    let addr = control.addr();

    let init = call(addr, "GET", "/api/account", &[], b"").json();
    assert_eq!(
        init["account"]["storefront_url"],
        "https://fa.newlisbon.agency"
    );
    assert_eq!(
        init["account"]["vending_mint_url"],
        "https://api.fa.newlisbon.agency"
    );
    assert_eq!(init["total_capabilities"], 2);
    assert_eq!(init["runspaces"]["max_seats"], 4);
    assert_eq!(init["pam"]["sku"], "aep-pam-addon-v1.aep-cart");
    assert_eq!(init["pam"]["max_seats"], 4);

    let updated = call(
        addr,
        "PUT",
        "/api/account",
        UI,
        br#"{"operator_name":"Alex","operator_email":"alex@demo.org","organization":"Demo Lab","settlement_method":"x402","monthly_spend_cap_usd":250}"#,
    );
    assert_eq!(updated.status, 200);
    let uj = updated.json();
    assert_eq!(uj["account"]["organization"], "Demo Lab");
    assert_eq!(uj["account"]["settlement_method"], "x402");
    assert_eq!(uj["account"]["monthly_spend_cap_usd"], 250);

    // Unlock Runspaces and PAM via AEP Fa activation code.
    let unlocked_rs = call(
        addr,
        "POST",
        "/api/account/unlock",
        UI,
        br#"{"capability_id":"aep-runspaces","code":"AEP-DEMO-RUNS-0001"}"#,
    );
    assert_eq!(unlocked_rs.status, 200);
    assert_eq!(unlocked_rs.json()["runspaces"]["licensed"], true);
    assert_eq!(unlocked_rs.json()["runspaces"]["active_seats"], 1);

    let unlocked_pam = call(
        addr,
        "POST",
        "/api/account/unlock",
        UI,
        br#"{"capability_id":"aep-pam","code":"AEP-DEMO-PAM1-0002"}"#,
    );
    assert_eq!(unlocked_pam.status, 200);
    assert_eq!(unlocked_pam.json()["licensed_count"], 2);

    let refreshed = call(addr, "POST", "/api/account/refresh-leases", UI, b"");
    assert_eq!(refreshed.status, 200);

    let portal = call(addr, "POST", "/api/account/billing-portal", UI, b"");
    assert_eq!(portal.status, 200);
    assert_eq!(portal.json()["vending_endpoint"], "POST /v1/billing/portal");

    let revoked = call(
        addr,
        "POST",
        "/api/account/capabilities/aep-pam/revoke",
        UI,
        b"",
    );
    assert_eq!(revoked.status, 200);
    assert_eq!(revoked.json()["licensed_count"], 1);

    let js =
        std::fs::read_to_string(format!("{}/../../ui/app.js", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let rail_start = js.find("function renderRail()").unwrap();
    let rail_end = js[rail_start..].find("let activeWirePairs").unwrap() + rail_start;
    let rail_src = &js[rail_start..rail_end];
    assert!(
        rail_src.contains("BP-NT-00010"),
        "Settings footer button BP-NT-00010 must remain in left rail footer"
    );
    assert!(
        !rail_src.contains("BP-NT-00011"),
        "Account & Billing BP-NT-00011 must be unified inside Settings, not rendered in left rail footer (BASEPLATE-160)"
    );
    assert!(
        js.contains("BP-NT-00011"),
        "BP-NT-00011 must stay attached to the Account & Billing tab inside Settings"
    );
    assert!(js.contains("BP-SG-00005"));
    assert!(js.contains("BP-SG-00006"));
    assert!(js.contains("BP-SG-00007"));
    assert!(
        js.contains("BP-CM-00001"),
        "Right-click context menu must be registered"
    );
    assert!(
        js.contains("openContextMenu("),
        "Canvas and rail must wire right-click context menus"
    );

    let css = std::fs::read_to_string(format!("{}/../../ui/app.css", env!("CARGO_MANIFEST_DIR")))
        .unwrap()
        .replace("\r\n", "\n");
    let rail_pos = css.find("\n.rail-item {").unwrap();
    let rail_slice = &css[rail_pos..rail_pos + 320];
    assert!(
        rail_slice.contains("font-family: var(--sans);"),
        "Left rail must use Space Grotesk title-case typography (BASEPLATE-150)"
    );
    assert!(
        css.contains(".rail-kicker {\n  font-family: var(--mono);"),
        "Left rail group kickers must retain JetBrains Mono technical typography"
    );
    assert!(
        css.contains(".ctx-menu {"),
        "Right-click context menu CSS must exist"
    );

    control.stop();
}

const SAFE_NODELET_WASM: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
    0x03, 0x02, 0x01, 0x00, 0x07, 0x0c, 0x01, 0x08, b'e', b'v', b'a', b'l', b'u', b'a', b't', b'e',
    0x00, 0x00, 0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x01, 0x0b,
];

fn hubspot_nodelet_bundle(key: &PublisherKey, port: Option<u16>) -> Vec<u8> {
    let manifest = Manifest {
        schema: MANIFEST_SCHEMA.into(),
        name: "hubspot-starter".into(),
        version: "0.1.0".into(),
        publisher: "AEP Starter Publisher".into(),
        key_id: "0000000000000000".into(),
        access: Access {
            folders: Vec::new(),
            port,
            egress: vec!["api.hubapi.com".into()],
        },
        nodelet: Some(baseplate_bundle::NodeletMetadata {
            namespace: "com.aep.starter.hubspot".into(),
            verbs: vec!["list_contacts".into(), "get_deal".into()],
            egress_hosts: vec!["api.hubapi.com".into()],
            mcp_transport: if port.is_some() {
                baseplate_bundle::McpTransport::StreamableHttp
            } else {
                baseplate_bundle::McpTransport::Stdio
            },
        }),
    };
    pack(&manifest, SAFE_NODELET_WASM, key).unwrap()
}

#[test]
fn ndlt_010_signed_nlab_nodelet_mcp_ssrf_and_live_egress_allow_row() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::open(dir.path()).unwrap();
    let key = PublisherKey::generate();
    home.trust(&key.public().to_bytes()).unwrap();
    let sup = Supervisor::new(home);
    let control = serve_control(sup.clone(), "127.0.0.1:0").unwrap();
    let addr = control.addr();
    let events = sup.subscribe();
    let port = 18461u16;
    let bundle = hubspot_nodelet_bundle(&key, Some(port));

    // 1. Inspect exposes nodelet metadata and plain-word egress prompt.
    let inspect = call(addr, "POST", "/api/inspect", UI, &bundle);
    assert_eq!(inspect.status, 200);
    let ij = inspect.json();
    assert_eq!(ij["nodelet"]["namespace"], "com.aep.starter.hubspot");
    assert_eq!(ij["nodelet"]["active_verb_count"], 2);
    assert!(ij["asked"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["item"] == "egress:api.hubapi.com"
            && a["label"] == "outbound HTTPS host api.hubapi.com"));

    // 2. Adding without egress:api.hubapi.com must fail 422; SSRF loopback fails 400.
    let missing_egress = call(addr, "POST", "/api/apps?allow=port%3A18461", UI, &bundle);
    assert_eq!(missing_egress.status, 422);
    let ssrf_grant = call(
        addr,
        "POST",
        "/api/apps?allow=port%3A18461&allow=egress%3A127.0.0.1",
        UI,
        &bundle,
    );
    assert_eq!(ssrf_grant.status, 400);

    // 3. Adding with valid grants starts the Base Nodelet and surfaces it on API + Canvas.
    let added = call(
        addr,
        "POST",
        "/api/apps?allow=port%3A18461&allow=egress%3Aapi.hubapi.com",
        UI,
        &bundle,
    );
    assert_eq!(
        added.status,
        200,
        "{}",
        String::from_utf8_lossy(&added.body)
    );
    let nodelets = call(addr, "GET", "/api/nodelets", &[], b"").json();
    assert_eq!(nodelets.as_array().unwrap().len(), 1);
    assert_eq!(
        nodelets[0]["nodelet"]["namespace"],
        "com.aep.starter.hubspot"
    );
    let snap = call(addr, "GET", "/api/canvas/snapshot", &[], b"").json();
    assert_eq!(snap["nodelets"].as_array().unwrap().len(), 1);
    assert_eq!(snap["nodelets"][0]["active_verb_count"], 2);
    assert_eq!(snap["nodelets"][0]["granted_egress"][0], "api.hubapi.com");

    // 4. Native Baseplate nodelet dispatch executes real WASM and enforces -32004 + SSRF DENY on miss.
    let app_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let health = call(app_addr, "GET", "/health", &[], b"");
    assert_eq!(health.status, 200);
    assert_eq!(health.json()["namespace"], "com.aep.starter.hubspot");

    let verbs_res = call(app_addr, "GET", "/verbs", &[], b"");
    assert_eq!(
        verbs_res.json()["projected_verbs"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let ok_call = br#"{"verb":"com.aep.starter.hubspot.list_contacts","egress_url":"https://api.hubapi.com/crm/v3/objects/contacts"}"#;
    let ok_res = call(app_addr, "POST", "/invoke", &[], ok_call);
    assert_eq!(ok_res.status, 200);
    assert_eq!(ok_res.json()["__aep_inert_data"], true);
    assert_eq!(ok_res.json()["__aep_inert_data"], true);
    assert_eq!(ok_res.json()["wasm_exit_code"], 1);

    let bad_verb = br#"{"verb":"com.aep.starter.hubspot.delete_all"}"#;
    let bad_verb_res = call(app_addr, "POST", "/invoke", &[], bad_verb);
    assert_eq!(bad_verb_res.status, 403);
    assert_eq!(bad_verb_res.json()["code"], -32004);

    let fault_mode = std::env::var("NDLT_010_FAULT").as_deref() == Ok("1");
    for ssrf_url in [
        "https://127.0.0.1/admin",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/internal",
        "https://[::ffff:127.0.0.1]/secret",
        "https://*.hubapi.com/v1",
        "http://api.hubapi.com/v1",
    ] {
        let req_body = format!(r#"{{"verb":"list_contacts","egress_url":"{ssrf_url}"}}"#);
        let res = call(app_addr, "POST", "/invoke", &[], req_body.as_bytes());
        if fault_mode {
            assert_eq!(
                res.status, 200,
                "NDLT-010 fault negative control: SSRF URL {ssrf_url} was deterministically denied with HTTP {}",
                res.status
            );
        } else {
            assert_eq!(res.status, 403, "expected SSRF 403 for {ssrf_url}");
        }
    }
    assert!(call(addr, "GET", "/api/requests", &[], b"")
        .json()
        .as_array()
        .unwrap()
        .is_empty());

    // 5. Revoking egress:api.hubapi.com triggers live Allow / Deny row on port 8400.
    assert_eq!(
        call(
            addr,
            "PUT",
            "/api/apps/hubspot-starter/grants",
            UI,
            br#"{"allow":["port:18461"]}"#
        )
        .status,
        200
    );
    assert_eq!(call(app_addr, "POST", "/invoke", &[], ok_call).status, 403);
    let reqs = call(addr, "GET", "/api/requests", &[], b"").json();
    assert_eq!(reqs.as_array().unwrap().len(), 1);
    assert_eq!(reqs[0]["item"], "egress:api.hubapi.com");
    assert_eq!(reqs[0]["label"], "outbound HTTPS host api.hubapi.com");
    assert!(events.try_iter().any(|e| e == "requests"));

    // 6. Operator clicks Allow -> egress restored -> subsequent call succeeds 200 OK.
    let req_id = reqs[0]["id"].as_u64().unwrap();
    assert_eq!(
        call(
            addr,
            "POST",
            &format!("/api/requests/{req_id}/allow"),
            UI,
            b""
        )
        .status,
        200
    );
    assert_eq!(call(app_addr, "POST", "/invoke", &[], ok_call).status, 200);

    // 7. Verify UI assets surface Base Nodelet namespace, verb count and egress icon.
    let app_js =
        String::from_utf8_lossy(&call(addr, "GET", "/ui/app.js", &[], b"").body).into_owned();
    assert!(app_js.contains("app.nodelet.namespace"));
    assert!(app_js.contains("active_verb_count"));
    assert!(app_js.contains("kind === 'egress' ? 'public'"));

    control.stop();
}

#[test]
fn ndlt_010_stdio_nodelet_egress_check_and_tamper_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::open(dir.path()).unwrap();
    let key = PublisherKey::generate();
    home.trust(&key.public().to_bytes()).unwrap();
    let sup = Supervisor::new(home);
    let control = serve_control(sup.clone(), "127.0.0.1:0").unwrap();
    let addr = control.addr();

    let valid = hubspot_nodelet_bundle(&key, None);
    let parsed = baseplate_bundle::Bundle::read(&valid).unwrap();
    let unsigned =
        baseplate_bundle::write_archive(&parsed.manifest_bytes, &parsed.component, None).unwrap();
    let unsigned_verify = baseplate_bundle::Bundle::read(&unsigned)
        .unwrap()
        .verify(&[key.public()]);
    if std::env::var("NDLT_010_FAULT").as_deref() == Ok("1") {
        assert!(
            unsigned_verify.is_ok(),
            "NDLT-010 fault negative control: unsigned .nlab bundle was deterministically denied: {unsigned_verify:?}"
        );
    } else {
        assert_eq!(
            unsigned_verify,
            Err(baseplate_bundle::BundleError::Unsigned)
        );
    }
    let tampered = baseplate_bundle::write_archive(
        &parsed.manifest_bytes,
        b"\0asm\x01\0\0\0",
        parsed.signature.as_deref(),
    )
    .unwrap();
    assert_eq!(
        baseplate_bundle::Bundle::read(&tampered)
            .unwrap()
            .verify(&[key.public()]),
        Err(baseplate_bundle::BundleError::BadSignature)
    );

    assert_eq!(
        call(
            addr,
            "POST",
            "/api/apps?allow=egress%3Aapi.hubapi.com",
            UI,
            &valid
        )
        .status,
        200
    );
    let ok = call(
        addr,
        "POST",
        "/api/nodelets/hubspot-starter/egress-check",
        UI,
        br#"{"host":"api.hubapi.com"}"#,
    );
    assert_eq!(ok.status, 200);
    assert_eq!(ok.json()["admitted"], true);
    let ssrf = call(
        addr,
        "POST",
        "/api/nodelets/hubspot-starter/egress-check",
        UI,
        br#"{"url":"https://192.168.1.50/secret"}"#,
    );
    assert_eq!(ssrf.status, 403);

    assert_eq!(
        call(
            addr,
            "PUT",
            "/api/apps/hubspot-starter/grants",
            UI,
            br#"{"allow":[]}"#
        )
        .status,
        200
    );
    assert_eq!(
        call(
            addr,
            "POST",
            "/api/nodelets/hubspot-starter/egress-check",
            UI,
            br#"{"host":"api.hubapi.com"}"#
        )
        .status,
        403
    );
    let reqs = call(addr, "GET", "/api/requests", &[], b"").json();
    assert_eq!(reqs.as_array().unwrap().len(), 1);
    let id = reqs[0]["id"].as_u64().unwrap();
    assert_eq!(
        call(addr, "POST", &format!("/api/requests/{id}/deny"), UI, b"").status,
        200
    );
    assert!(call(addr, "GET", "/api/requests", &[], b"")
        .json()
        .as_array()
        .unwrap()
        .is_empty());

    control.stop();
}

#[test]
fn baseplate_080_brutalist_straight_wire_geometry() {
    let (_dir, _sup, control, _bundle) = setup(18458);
    let addr = control.addr();
    let res = call(addr, "GET", "/ui/app.js", &[], b"");
    assert_eq!(res.status, 200);
    let mut js = String::from_utf8(res.body).expect("app.js utf8");
    if std::env::var("AEP_BASEPLATE080_FAULT").as_deref() == Ok("1") {
        js.push_str("\nconst d = `M ${0} ${0} C ${40} ${0}, ${60} ${40}, ${100} ${40}`;\n");
    }

    let has_bezier_wire = js.contains("} C ${")
        || js.contains("} Q ${")
        || js.contains("} S ${")
        || js.contains("} T ${")
        || js.contains("} A ${");
    assert!(
        !has_bezier_wire,
        "ui/app.js must not emit curved Bezier or arc canvas wire paths"
    );
    assert!(
        !js.contains("svgEl('circle', { class: 'wire-pulse'"),
        "ui/app.js must use sharp square wire-pulse rects instead of circles"
    );
    for required in [
        "function orthoHorizontal(",
        "function orthoVertical(",
        "function staggerFanInLaneX(",
        "function staggerFanOutLaneX(",
        "function routeEdgesInGutter(",
        "function snapCenterAnchor(",
        "function createWirePort(",
        "function createWirePulse(",
        "'stroke-linejoin': 'miter'",
        "'stroke-linecap': 'square'",
        "function mountCanvasShader(",
        "canvas-shader",
        "gl_FragColor",
        "WEBGL_lose_context",
    ] {
        assert!(
            js.contains(required),
            "ui/app.js missing orthogonal wire primitive: {required}"
        );
    }
    for removed in [
        "function buildArmoredZones(",
        "function appendBulkheadGlands(",
        "BULKHEAD_WALL_XS",
        "wire-jacket",
        "bulkhead-gland",
    ] {
        assert!(
            !js.contains(removed),
            "ui/app.js must not reintroduce removed armor primitive: {removed}"
        );
    }

    control.stop();
}

#[test]
fn baseplate_080_brutalist_sharp_radius_and_grid() {
    let (_dir, _sup, control, _bundle) = setup(18459);
    let addr = control.addr();
    let res = call(addr, "GET", "/ui/app.css", &[], b"");
    assert_eq!(res.status, 200);
    let mut css = String::from_utf8(res.body)
        .expect("app.css utf8")
        .replace("\r\n", "\n");
    if std::env::var("AEP_BASEPLATE080_FAULT").as_deref() == Ok("1") {
        css.push_str("\n.c-node { border-radius: 14px; }\n");
    }

    let mut total = 0usize;
    for chunk in css.split("border-radius:").skip(1) {
        total += 1;
        let val = chunk.split(';').next().unwrap_or("").trim();
        assert!(
            val == "0" || val == "0px",
            "ui/app.css contains non-zero border-radius: {val}"
        );
    }
    assert!(
        total >= 90,
        "expected explicit sharp border-radius declarations"
    );
    for required in [
        "96px 96px, 96px 96px, 24px 24px, 24px 24px",
        "vector-effect: non-scaling-stroke",
        "--surf-rail:",
        "--surf-card:",
        "--surf-card-hi:",
        "--surf-head:",
        "--surf-mono:",
        "--surf-well:",
        "--border-card:",
        "--border-subtle:",
        "--surf-grain:",
        "--surf-sheen:",
        ".canvas-shader",
        "--txt-trace-y:",
        "--txt-trace-w:",
        "--txt-trace-hero:",
        "text-shadow: none;",
        ".c-node > .c-node-sub {",
        ".c-node > .c-node-head",
        ".wire-port",
        ".sw::after,",
        ".mono.r",
    ] {
        assert!(
            css.contains(required),
            "ui/app.css missing brutalist geometric rule: {required}"
        );
    }
    for banned_stripe in [
        "repeating-linear-gradient(0deg",
        "3px 3px 0 rgba(var(--y-rgb)",
        "4px 4px 0 rgba(var(--y-rgb)",
        "5px 5px 0 rgba(var(--y-rgb)",
        "6px 6px 0 rgba(var(--y-rgb)",
        "8px 8px 0 rgba(var(--y-rgb)",
        "-0.85px 0 0 #020208",
        "-1px 0 0 #020208",
        "-0.5px -0.5px 0 #020208",
    ] {
        assert!(
            !css.contains(banned_stripe),
            "ui/app.css must not emit scanline or lateral offset shadow stripe: {banned_stripe}"
        );
    }
    assert!(
        css.contains("body::after {\n  content: none;\n  display: none;\n  background: none;\n}"),
        "ui/app.css must disable body::after horizontal scanlines over solid cards"
    );

    control.stop();
}

#[test]
fn baseplate_140_nodelet_control_api_dispatch_and_guards() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::open(dir.path()).unwrap();
    let key = PublisherKey::generate();
    home.trust(&key.public().to_bytes()).unwrap();
    let sup = Supervisor::new(home);
    let control = serve_control(sup.clone(), "127.0.0.1:0").unwrap();
    let addr = control.addr();
    let fault_mode = std::env::var("AEP_BASEPLATE140_FAULT").as_deref() == Ok("1");

    // 1. Missing nodelet returns 404.
    assert_eq!(
        call(addr, "GET", "/api/nodelets/missing", &[], b"").status,
        404
    );
    assert_eq!(
        call(addr, "GET", "/api/nodelets/missing/health", &[], b"").status,
        404
    );
    assert_eq!(
        call(addr, "GET", "/api/nodelets/missing/verbs", &[], b"").status,
        404
    );
    assert_eq!(
        call(
            addr,
            "POST",
            "/api/nodelets/missing/invoke",
            UI,
            br#"{"verb":"ping"}"#
        )
        .status,
        404
    );

    // 2. Install running port-backed Base Nodelet + regular non-nodelet app.
    let port = 18471u16;
    let nl_bundle = hubspot_nodelet_bundle(&key, Some(port));
    assert_eq!(
        call(
            addr,
            "POST",
            "/api/apps?allow=port%3A18471&allow=egress%3Aapi.hubapi.com",
            UI,
            &nl_bundle
        )
        .status,
        200
    );
    let plain_bundle = bundle(&key, 18472);
    assert_eq!(
        call(
            addr,
            "POST",
            "/api/apps?allow=folder%3Adata&allow=port%3A18472",
            UI,
            &plain_bundle
        )
        .status,
        200
    );
    assert_eq!(
        call(addr, "GET", "/api/nodelets/hello", &[], b"").status,
        404
    );
    assert_eq!(
        call(
            addr,
            "POST",
            "/api/nodelets/hello/invoke",
            UI,
            br#"{"verb":"ping"}"#
        )
        .status,
        404
    );

    // 3. Single detail, health probe and projected verbs via control API.
    let detail = call(addr, "GET", "/api/nodelets/hubspot-starter", &[], b"");
    assert_eq!(detail.status, 200);
    assert_eq!(detail.json()["state"], "running");
    assert_eq!(
        detail.json()["nodelet"]["namespace"],
        "com.aep.starter.hubspot"
    );

    let health = call(
        addr,
        "GET",
        "/api/nodelets/hubspot-starter/health",
        &[],
        b"",
    );
    assert_eq!(health.status, 200);
    let hj = health.json();
    assert_eq!(hj["state"], "running");
    assert_eq!(hj["runtime_probed"], true);
    assert_eq!(hj["runtime_probe_status"], 200);
    assert_eq!(hj["namespace"], "com.aep.starter.hubspot");

    let verbs = call(addr, "GET", "/api/nodelets/hubspot-starter/verbs", &[], b"");
    assert_eq!(verbs.status, 200);
    let vj = verbs.json();
    assert_eq!(vj["active_verb_count"], 2);
    assert_eq!(
        vj["projected_verbs"][0]["canonical_id"],
        "com.aep.starter.hubspot.list_contacts"
    );

    // 4. Valid invocation through control API runs real Wasmtime runtime and increments stats.
    let before_reqs = call(addr, "GET", "/api/nodelets/hubspot-starter", &[], b"").json()["stats"]
        ["requests"]
        .as_u64()
        .unwrap();
    let ok_payload = br#"{"verb":"com.aep.starter.hubspot.list_contacts","egress_url":"https://api.hubapi.com/crm/v3/objects/contacts"}"#;
    let ok_res = call(
        addr,
        "POST",
        "/api/nodelets/hubspot-starter/invoke",
        UI,
        ok_payload,
    );
    assert_eq!(ok_res.status, 200);
    let oj = ok_res.json();
    assert_eq!(oj["ok"], true);
    assert_eq!(oj["__aep_inert_data"], true);
    assert_eq!(oj["wasm_exit_code"], 1);
    let after_reqs = call(addr, "GET", "/api/nodelets/hubspot-starter", &[], b"").json()["stats"]
        ["requests"]
        .as_u64()
        .unwrap();
    assert!(after_reqs > before_reqs, "expected live stats to increment");

    // 5. Input validation (400 malformed / missing verb, 413 oversized payload).
    assert_eq!(
        call(
            addr,
            "POST",
            "/api/nodelets/hubspot-starter/invoke",
            UI,
            b"{"
        )
        .status,
        400
    );
    assert_eq!(
        call(
            addr,
            "POST",
            "/api/nodelets/hubspot-starter/invoke",
            UI,
            br#"{"verb":"   "}"#
        )
        .status,
        400
    );
    let huge = vec![b'a'; 1024 * 1024 + 16];
    assert_eq!(
        call(
            addr,
            "POST",
            "/api/nodelets/hubspot-starter/invoke",
            UI,
            &huge
        )
        .status,
        413
    );

    // 6. CSRF guard: POST without x-baseplate: 1 is refused with 403.
    let no_hdr = call(
        addr,
        "POST",
        "/api/nodelets/hubspot-starter/invoke",
        &[],
        ok_payload,
    );
    if fault_mode {
        assert_eq!(
            no_hdr.status, 200,
            "BASEPLATE-140 fault negative control: missing x-baseplate header was denied with HTTP {}",
            no_hdr.status
        );
    } else {
        assert_eq!(no_hdr.status, 403);
    }

    // 7. Unprojected verb returns HTTP 403 code -32004.
    let bad_verb = call(
        addr,
        "POST",
        "/api/nodelets/hubspot-starter/invoke",
        UI,
        br#"{"verb":"com.aep.starter.hubspot.drop_db"}"#,
    );
    if fault_mode {
        assert_eq!(
            bad_verb.status, 200,
            "BASEPLATE-140 fault negative control: unprojected verb was denied with HTTP {}",
            bad_verb.status
        );
    } else {
        assert_eq!(bad_verb.status, 403);
        assert_eq!(bad_verb.json()["code"], -32004);
    }

    // 8. SSRF target URL returns 403 without creating an access request.
    let ssrf = call(
        addr,
        "POST",
        "/api/nodelets/hubspot-starter/invoke",
        UI,
        br#"{"verb":"list_contacts","egress_url":"https://127.0.0.1/admin"}"#,
    );
    if fault_mode {
        assert_eq!(
            ssrf.status, 200,
            "BASEPLATE-140 fault negative control: SSRF URL was denied with HTTP {}",
            ssrf.status
        );
    } else {
        assert_eq!(ssrf.status, 403);
        assert!(call(addr, "GET", "/api/requests", &[], b"")
            .json()
            .as_array()
            .unwrap()
            .is_empty());
    }

    // 9. Revoking egress triggers live access request on control API invoke; allowing restores 200.
    assert_eq!(
        call(
            addr,
            "PUT",
            "/api/apps/hubspot-starter/grants",
            UI,
            br#"{"allow":["port:18471"]}"#
        )
        .status,
        200
    );
    assert_eq!(
        call(
            addr,
            "POST",
            "/api/nodelets/hubspot-starter/invoke",
            UI,
            ok_payload
        )
        .status,
        403
    );
    let reqs = call(addr, "GET", "/api/requests", &[], b"").json();
    assert_eq!(reqs.as_array().unwrap().len(), 1);
    let req_id = reqs[0]["id"].as_u64().unwrap();
    assert_eq!(
        call(
            addr,
            "POST",
            &format!("/api/requests/{req_id}/allow"),
            UI,
            b""
        )
        .status,
        200
    );
    assert_eq!(
        call(
            addr,
            "POST",
            "/api/nodelets/hubspot-starter/invoke",
            UI,
            ok_payload
        )
        .status,
        200
    );

    // 10. Stopped port-backed nodelet returns runtime_probed=false and 409 on invoke.
    assert_eq!(
        call(addr, "POST", "/api/apps/hubspot-starter/stop", UI, b"").status,
        200
    );
    let stopped_health = call(
        addr,
        "GET",
        "/api/nodelets/hubspot-starter/health",
        &[],
        b"",
    )
    .json();
    assert_eq!(stopped_health["state"], "stopped");
    assert_eq!(stopped_health["runtime_probed"], false);
    let stopped_inv = call(
        addr,
        "POST",
        "/api/nodelets/hubspot-starter/invoke",
        UI,
        ok_payload,
    );
    if fault_mode {
        assert_eq!(
            stopped_inv.status, 200,
            "BASEPLATE-140 fault negative control: stopped nodelet was denied with HTTP {}",
            stopped_inv.status
        );
    } else {
        assert_eq!(stopped_inv.status, 409);
    }

    // 11. Stdio Base Nodelet (no port) invokes cleanly via control API.
    let stdio_manifest = Manifest {
        schema: MANIFEST_SCHEMA.into(),
        name: "hubspot-stdio".into(),
        version: "0.1.0".into(),
        publisher: "AEP Starter Publisher".into(),
        key_id: "0000000000000000".into(),
        access: Access {
            folders: Vec::new(),
            port: None,
            egress: vec!["api.hubapi.com".into()],
        },
        nodelet: Some(baseplate_bundle::NodeletMetadata {
            namespace: "com.aep.starter.hubspot".into(),
            verbs: vec!["list_contacts".into()],
            egress_hosts: vec!["api.hubapi.com".into()],
            mcp_transport: baseplate_bundle::McpTransport::Stdio,
        }),
    };
    let stdio_bundle = pack(&stdio_manifest, SAFE_NODELET_WASM, &key).unwrap();
    assert_eq!(
        call(
            addr,
            "POST",
            "/api/apps?allow=egress%3Aapi.hubapi.com",
            UI,
            &stdio_bundle
        )
        .status,
        200
    );
    let stdio_inv = call(
        addr,
        "POST",
        "/api/nodelets/hubspot-stdio/invoke",
        UI,
        ok_payload,
    );
    assert_eq!(stdio_inv.status, 200);
    assert_eq!(stdio_inv.json()["__aep_inert_data"], true);

    // 12. Trusting a second ML-DSA-65 key emits settings SSE change.
    let events = sup.subscribe();
    let key2 = PublisherKey::generate();
    let trusted = call(addr, "POST", "/api/trust", UI, &key2.public().to_bytes());
    assert_eq!(trusted.status, 200);
    assert!(events.try_iter().any(|e| e == "settings"));

    control.stop();
}

#[test]
fn baseplate_140_nodelet_menu_scenegraph_and_ui_invariants() {
    let (_dir, _sup, control, _bundle) = setup(18473);
    let addr = control.addr();
    let sg = call(addr, "GET", "/api/aep/scenegraph", &[], b"").json();
    let widgets = sg["widgets"].as_array().unwrap();
    for id in [
        "BP-NT-00012",
        "BP-SN-00006",
        "BP-NL-00001",
        "BP-NL-00002",
        "BP-NL-00003",
        "BP-NL-00004",
        "BP-NL-00005",
        "BP-NL-00006",
        "BP-NL-00007",
    ] {
        assert!(
            widgets.iter().any(|w| w["id"] == id),
            "missing Base Nodelets Scenegraph widget {id}"
        );
    }
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let html = std::fs::read_to_string(format!("{root}/ui/index.html")).unwrap();
    assert!(html.contains("id=\"keyfile\""));
    assert!(html.contains("accept=\".pub\""));
    let js = std::fs::read_to_string(format!("{root}/ui/app.js")).unwrap();
    for required in [
        "BP-NT-00012",
        "BP-SN-00006",
        "BP-NL-00001",
        "BP-NL-00002",
        "BP-NL-00003",
        "BP-NL-00004",
        "BP-NL-00005",
        "BP-NL-00006",
        "BP-NL-00007",
        "function nodeletsScreen()",
        "function nodeletDetailWorkbench(",
        "function pickKeyFile()",
        "function trustKeyFile(",
        "function placePulseOnPath(",
        "t('refresh_log')",
        "if (app.nodelet) return nodeletDetailWorkbench(app, true);",
        "'#/nodelets'",
        "public: [",
        "nodelet: [",
        "/egress-check",
        "/invoke",
        "/health",
    ] {
        assert!(js.contains(required), "ui/app.js missing {required}");
    }
    if std::env::var("AEP_BASEPLATE140_FAULT").as_deref() == Ok("1") {
        assert!(
            !js.contains("BP-NT-00012"),
            "BASEPLATE-140 fault negative control: Base Nodelets rail tab BP-NT-00012 is present"
        );
    }
    let css = std::fs::read_to_string(format!("{root}/ui/app.css")).unwrap();
    for cls in [
        ".nl-kpi-grid",
        ".nl-panel",
        ".nl-row",
        ".nl-output",
        ".nl-grant-row",
        ".nl-log-feed",
        ".btn.nl-danger",
        ".nl-head-row",
        "width: calc(100% + 32px);",
    ] {
        assert!(css.contains(cls), "ui/app.css missing {cls}");
    }
    let manifest_path = format!("{root}/deploy/baseplate-140-host.gaplune");
    if std::path::Path::new(&manifest_path).is_file() {
        let manifest = std::fs::read_to_string(&manifest_path).unwrap();
        assert!(manifest.contains("schema_id: gaplune.aep.ede.deploy-manifest.v1"));
        assert!(manifest.contains("ticket: BASEPLATE-140"));
        assert!(manifest
            .contains("cargo build --release --offline --locked -p baseplate-cli --bin baseplate"));
        assert!(manifest.contains("target: /usr/local/bin/baseplate"));
        assert!(manifest.contains("target: /usr/local/share/aep/baseplate-140-apply.sh"));
    }

    control.stop();
}

#[test]
fn baseplate_150_obsidian_design_invariants() {
    let (_dir, _sup, control, _bundle) = setup(18474);
    let addr = control.addr();
    let res_css = call(addr, "GET", "/ui/app.css", &[], b"");
    assert_eq!(res_css.status, 200);
    let mut css = String::from_utf8(res_css.body)
        .expect("app.css utf8")
        .replace("\r\n", "\n");
    let res_js = call(addr, "GET", "/ui/app.js", &[], b"");
    assert_eq!(res_js.status, 200);
    let mut js = String::from_utf8(res_js.body).expect("app.js utf8");
    if std::env::var("AEP_BASEPLATE150_FAULT").as_deref() == Ok("1") {
        css.push_str("\n.app-rail { background: #0B0D14; }\n");
        js.push_str("\nfunction buildArmoredZones() {}\n");
    }

    for required in [
        "--surf-rail: #090909;",
        "--surf-card: #121212;",
        "--surf-card-hi: #181818;",
        "--surf-mono: #0A0A0A;",
        "--surf-well: #060606;",
        "--ink: #050505;",
        ".btn.red::before {\n  content: none;\n  display: none;\n}",
        ".btn.solid,\n.btn.y {",
        "a.btn {\n  text-decoration: none;\n}",
        "width: calc(var(--t) * 0.42);",
        ".nl-kpi-grid.cols-4 {",
        ".nl-kpi-grid.cols-3 {",
        ".bar-posture {",
        ".set-tabs {",
        ".confirm-modal {",
        "left: calc(50% + 112px);",
        "min-height: 32px;",
    ] {
        assert!(
            css.contains(required),
            "ui/app.css missing BASEPLATE-150 token/rule: {required}"
        );
    }
    for banned in [
        "#0B0D14",
        "#1C202B",
        "#232836",
        "#141720",
        "#090B12",
        ".canvas-chassis",
        ".zone-bay",
        ".enclave-slot",
        ".wire-jacket",
        ".bulkhead-gland",
        ".c-node::before",
        ".c-basenode::before",
        ".ws-gate-card::before",
        ".ws-inside-box::before",
        "rgba(6, 7, 11",
        "rgba(2, 2, 8",
        "repeating-linear-gradient",
    ] {
        assert!(
            !css.contains(banned),
            "ui/app.css retained removed navy/armor/hatch token: {banned}"
        );
    }
    for banned_js in [
        "function buildArmoredZones(",
        "function appendBulkheadGlands(",
        "BULKHEAD_WALL_XS",
        "wire-jacket",
        "bulkhead-gland",
        "vec3(0.007, 0.008, 0.024)",
    ] {
        assert!(
            !js.contains(banned_js),
            "ui/app.js retained removed armor/blue-shader token: {banned_js}"
        );
    }
    assert!(js.contains("vec3(0.016, 0.016, 0.016)"));
    assert!(js.contains("function kpiCard("));
    assert!(js.contains("function bpSection("));

    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let manifest_path = format!("{root}/deploy/baseplate-150-host.gaplune");
    if std::path::Path::new(&manifest_path).is_file() {
        let manifest = std::fs::read_to_string(&manifest_path).unwrap();
        assert!(manifest.contains("schema_id: gaplune.aep.ede.deploy-manifest.v1"));
        assert!(manifest.contains("ticket: BASEPLATE-150"));
        assert!(manifest
            .contains("cargo build --release --offline --locked -p baseplate-cli --bin baseplate"));
        assert!(manifest.contains("target: /usr/local/bin/baseplate"));
        assert!(manifest.contains("target: /usr/local/share/aep/baseplate-150-apply.sh"));
    }

    control.stop();
}

#[test]
fn baseplate_150_security_safety_ux_invariants() {
    let (_dir, _sup, control, _bundle) = setup(18475);
    let addr = control.addr();
    let mut js = String::from_utf8(call(addr, "GET", "/ui/app.js", &[], b"").body).unwrap();
    if std::env::var("AEP_BASEPLATE150_FAULT").as_deref() == Ok("1") {
        js = js.replace("function confirmActionModal(", "function removedConfirm(");
    }

    assert!(
        js.contains("function confirmActionModal("),
        "ui/app.js missing confirmActionModal"
    );
    let confirm_calls = js.matches("confirmActionModal({").count();
    assert!(
        confirm_calls >= 10,
        "expected >= 10 destructive actions gated by confirmActionModal, found {confirm_calls}"
    );
    assert!(
        !js.contains("fn admit_mount"),
        "Workspace inspector must not render hardcoded fake Rust diff"
    );
    assert!(
        !js.contains("2 FILES - +18 -2"),
        "Workspace inspector must not render hardcoded diff counters"
    );
    assert!(
        js.contains(
            "const allowDevTest = Boolean(node.allow_unsigned_dev || node.allow_unsigned);"
        ),
        "Runspaces must gate test activation key helper behind allow_unsigned_dev"
    );
    assert!(
        js.contains("acc.monthly_spend_cap_usd ?? spend.monthly_spend_cap_usd ?? 150"),
        "Account KPI must prefer acc.monthly_spend_cap_usd"
    );
    assert!(
        js.contains("capSelect.el"),
        "Settings unlock bar must pass capSelect.el element"
    );
    assert!(
        js.contains("bar-posture"),
        "Top bar must render live Security Posture pill"
    );
    assert!(
        js.contains("Array.isArray(rawStream)"),
        "Workspace stream renderer must normalize non-array payloads defensively"
    );

    control.stop();
}

#[test]
fn baseplate_150_fluid_navigation_invariants() {
    let (_dir, _sup, control, _bundle) = setup(18476);
    let addr = control.addr();
    let mut js = String::from_utf8(call(addr, "GET", "/ui/app.js", &[], b"").body).unwrap();
    if std::env::var("AEP_BASEPLATE150_FAULT").as_deref() == Ok("1") {
        js = js.replace("state.navSeq", "state.removedSeq");
    }

    assert!(js.contains("settingsSection: 'node'"));
    assert!(js.contains("navSeq: 0,"));
    assert!(js.contains("const seq = ++state.navSeq;"));
    assert!(js.contains("if (seq !== state.navSeq) return;"));
    assert!(js.contains("let lastRenderedViewKey = '';"));
    assert!(js.contains("screen.classList.add('view-enter');"));
    assert!(js.contains("function isEditingMainInput()"));
    assert!(js.contains("main input, main textarea"));
    assert!(js.contains("if ($main) $main.scrollTop = 0;"));
    assert!(js.contains("set-tabs"));
    assert!(js.contains("const postureWarn = activeWalls < totalWalls;"));
    assert!(js.contains("books.length > 1 ? bookTabs : null"));

    control.stop();
}

#[test]
fn baseplate_160_cursor_glow_toggle_and_persistence() {
    let (_dir, _sup, control, _bundle) = setup(18477);
    let addr = control.addr();
    let snap = call(addr, "GET", "/api/canvas/snapshot", &[], b"").json();
    assert_eq!(
        snap["ui_settings"]["cursor_glow"], false,
        "cursor_glow must default to false"
    );

    let updated = call(
        addr,
        "PUT",
        "/api/settings/ui",
        UI,
        br#"{"cursor_glow":true}"#,
    );
    assert_eq!(updated.status, 200);
    let snap_on = call(addr, "GET", "/api/canvas/snapshot", &[], b"").json();
    assert_eq!(snap_on["ui_settings"]["cursor_glow"], true);

    let off = call(
        addr,
        "PUT",
        "/api/settings/ui",
        UI,
        br#"{"cursor_glow":false}"#,
    );
    assert_eq!(off.status, 200);
    let snap_off = call(addr, "GET", "/api/canvas/snapshot", &[], b"").json();
    assert_eq!(snap_off["ui_settings"]["cursor_glow"], false);

    let mut js = String::from_utf8(call(addr, "GET", "/ui/app.js", &[], b"").body).unwrap();
    let css = String::from_utf8(call(addr, "GET", "/ui/app.css", &[], b"").body).unwrap();
    let txt = String::from_utf8(call(addr, "GET", "/ui/text.json", &[], b"").body).unwrap();
    if std::env::var("AEP_BASEPLATE160_FAULT").as_deref() == Ok("1") {
        js = js.replace("cursorGlowOn()", "true");
    }
    assert!(js.contains("cursorGlowOn()"));
    assert!(js.contains("cursor-glow-on"));
    assert!(js.contains("t('cursor_glow')"));
    assert!(js.contains("saveUi({ cursor_glow: !ui.cursor_glow })"));
    assert!(js.contains("el.style.removeProperty('--mx')"));
    assert!(css.contains("body:not(.cursor-glow-on) .c-node"));
    assert!(css.contains("body:not(.cursor-glow-on) .c-basenode"));
    assert!(txt.contains("\"cursor_glow\""));

    control.stop();
}

#[test]
fn baseplate_160_policy_walls_label_strict_enforcement() {
    let (_dir, _sup, control, _bundle) = setup(18478);
    let addr = control.addr();
    let mut js = String::from_utf8(call(addr, "GET", "/ui/app.js", &[], b"").body).unwrap();
    let txt = String::from_utf8(call(addr, "GET", "/ui/text.json", &[], b"").body).unwrap();
    if std::env::var("AEP_BASEPLATE160_FAULT").as_deref() == Ok("1") {
        js.push_str("\nconst bad = '15/15 WALLS';\n");
    }
    assert!(
        !txt.contains("\"walls_short\""),
        "ui/text.json must not define bare walls_short label"
    );
    assert!(js.contains("t('policy_walls').toUpperCase()"));
    assert!(js.contains("'ACTIVE VALIDATION WALLS'"));
    assert!(js.contains("${verdict} VALIDATION WALL ${wallLbl}"));
    for banned in [
        "t('walls_short')",
        "'ACTIVE WALLS'",
        "15/15 WALLS",
        "15 / 15 WALLS",
        "${verdict} WALL ${wallLbl}",
        "`WALL ${String(ede.wall_id)",
        "`WALL ${cp.wall_label}`",
        "Inspect / Edit Wall",
        "Policy Wall",
        "POLICY WALL",
    ] {
        assert!(
            !js.contains(banned),
            "ui/app.js must never emit bare WALL/WALLS or legacy Policy Wall label: {banned}"
        );
    }
    assert!(js.contains("Inspect / Edit Validation Wall"));
    assert!(txt.contains("\"policy_walls\": {\"kind\": \"name\", \"text\": \"Validation Walls\"}"));
    assert!(txt.contains("\"policy_wall\": {\"kind\": \"name\", \"text\": \"Validation Wall\"}"));
    assert!(!txt.contains("Policy Wall"));

    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let shell_api =
        std::fs::read_to_string(format!("{root}/crates/baseplate-core/src/shell_api.rs")).unwrap();
    assert!(!shell_api.contains("\"15 / 15 WALLS\""));
    assert!(!shell_api.contains("{total_walls} WALLS\""));
    assert!(!shell_api.contains("\"WALL 08 DENY\""));
    assert!(!shell_api.contains("Policy Wall"));
    assert!(!shell_api.contains("POLICY WALL"));
    assert!(shell_api.contains("\"15 / 15 VALIDATION WALLS\""));
    let canvas_rs =
        std::fs::read_to_string(format!("{root}/crates/baseplate-core/src/canvas.rs")).unwrap();
    let llm_rs =
        std::fs::read_to_string(format!("{root}/crates/baseplate-core/src/llm.rs")).unwrap();
    assert!(llm_rs.contains("\"VALIDATION WALL 08 DENY\""));
    assert!(!canvas_rs.contains("\"{} WALLS\""));
    assert!(!canvas_rs.contains("inspect active walls."));
    assert!(!canvas_rs.contains("Policy Wall"));
    assert!(!canvas_rs.contains("POLICY WALL"));
    assert!(!llm_rs.contains("Policy Wall"));
    assert!(!llm_rs.contains("POLICY WALL"));
    assert!(canvas_rs.contains("Validation Walls"));
    assert!(llm_rs.contains("Validation Walls"));

    control.stop();
}

#[test]
fn baseplate_160_settings_footer_unified_and_manifest() {
    let (_dir, _sup, control, _bundle) = setup(18479);
    let addr = control.addr();
    let mut js = String::from_utf8(call(addr, "GET", "/ui/app.js", &[], b"").body).unwrap();
    let rail_start = js.find("function renderRail()").unwrap();
    let rail_end = js[rail_start..].find("let activeWirePairs").unwrap() + rail_start;
    if std::env::var("AEP_BASEPLATE160_FAULT").as_deref() == Ok("1") {
        js.insert_str(rail_start + 30, " /* BP-NT-00011 */ ");
    }
    let rail_slice = &js[rail_start..rail_end + 40];
    let footer_pos = rail_slice.find("'rail-footer'").unwrap();
    let footer_slice = &rail_slice[footer_pos..];
    assert!(footer_slice.contains("BP-NT-00010"));
    assert!(!footer_slice.contains("BP-NT-00011"));
    assert!(!rail_slice.contains("BP-NT-00011"));
    assert!(!footer_slice.contains("t('account_billing')"));
    assert!(!js.contains("{ group: 'ACCOUNT',"));
    assert!(js.contains("account: 'SETTINGS / ACCOUNT & BILLING'"));
    assert!(js.contains("group: 'SETTINGS', label: 'Settings - Account & Billing (NLA Fa)'"));

    let sg = call(addr, "GET", "/api/aep/scenegraph", &[], b"").json();
    let acc_widget = sg["widgets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["id"] == "BP-NT-00011")
        .expect("BP-NT-00011 remains registered under Settings");
    assert_eq!(acc_widget["parent"], "BP-SG-00001");

    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let manifest_path = format!("{root}/deploy/baseplate-160-host.gaplune");
    if std::path::Path::new(&manifest_path).is_file() {
        let manifest = std::fs::read_to_string(&manifest_path).unwrap();
        assert!(manifest.contains("schema_id: gaplune.aep.ede.deploy-manifest.v1"));
        assert!(manifest.contains("ticket: BASEPLATE-160"));
        assert!(manifest
            .contains("cargo build --release --offline --locked -p baseplate-cli --bin baseplate"));
        assert!(manifest.contains("target: /usr/local/bin/baseplate"));
        assert!(manifest.contains("target: /usr/local/share/aep/baseplate-160-apply.sh"));
    }

    control.stop();
}

#[test]
fn baseplate_070_no_collapsible_rail_invariants() {
    let (_dir, _sup, control, _bundle) = setup(18480);
    let addr = control.addr();
    let mut js = String::from_utf8(call(addr, "GET", "/ui/app.js", &[], b"").body).unwrap();
    let css = String::from_utf8(call(addr, "GET", "/ui/app.css", &[], b"").body).unwrap();
    let txt = String::from_utf8(call(addr, "GET", "/ui/text.json", &[], b"").body).unwrap();
    if std::env::var("AEP_BASEPLATE070_FAULT").as_deref() == Ok("1") {
        js.push_str("\nconst rail = 'rail-toggle-btn';\n");
    }

    for banned in [
        "railCollapsed",
        "rail-toggle-btn",
        "toggle_rail",
        "Toggle Left Rail",
    ] {
        assert!(
            !js.contains(banned),
            "ui/app.js must not retain collapsible rail token: {banned}"
        );
    }
    for banned_css in [".app-rail.collapsed", ".rail-toggle-btn"] {
        assert!(
            !css.contains(banned_css),
            "ui/app.css must not retain collapsible rail selector: {banned_css}"
        );
    }
    assert!(
        !txt.contains("\"toggle_rail\""),
        "ui/text.json must not define toggle_rail"
    );

    control.stop();
}

#[test]
fn baseplate_070_full_page_canvas_navigation_invariants() {
    let (_dir, _sup, control, _bundle) = setup(18481);
    let addr = control.addr();
    let mut js = String::from_utf8(call(addr, "GET", "/ui/app.js", &[], b"").body).unwrap();
    let css = String::from_utf8(call(addr, "GET", "/ui/app.css", &[], b"").body)
        .unwrap()
        .replace("\r\n", "\n");
    if std::env::var("AEP_BASEPLATE070_FAULT").as_deref() == Ok("1") {
        js = js.replace("document.body.classList.toggle('page-mode'", "// removed");
    }

    for required in [
        "function isHomeHubView(",
        "document.body.classList.toggle('is-home-hub', homeHub);",
        "document.body.classList.toggle('page-mode', !homeHub);",
        "function connectorPageScreen(id)",
        "function outputTargetPageScreen(id)",
        "function wallPageScreen(id)",
        "function componentPageScreen(wsId, compId)",
        "function healthPageScreen()",
        "go({ name: 'connector', id: c.id })",
        "go({ name: 'output', id: out.id })",
        "go({ name: 'wall', id: w.id })",
        "go({ name: 'component', wsId: ws.id, compId: comp.id })",
        "go({ name: 'health' })",
        "full-page-canvas",
    ] {
        assert!(
            js.contains(required),
            "ui/app.js missing BASEPLATE-070 full-page navigation requirement: {required}"
        );
    }

    let ws_canvas_start = js
        .find("function canvasWorkspaceInteriorScreen(snap)")
        .unwrap();
    let ws_canvas_end = js[ws_canvas_start..]
        .find("function canvasScreen()")
        .unwrap()
        + ws_canvas_start;
    assert!(
        !js[ws_canvas_start..ws_canvas_end].contains("buildWorkspaceSidebar("),
        "Workspace Canvas page must not render a nested ws-sidebar"
    );

    assert!(css.contains("body.page-mode .app-rail {\n  display: none;\n}"));
    assert!(css.contains("body.page-mode .canvas-reqs {"));

    control.stop();
}

#[test]
fn baseplate_070_top_nav_bezel_forward_and_undo_redo_invariants() {
    let (_dir, _sup, control, _bundle) = setup(18482);
    let addr = control.addr();
    let mut js = String::from_utf8(call(addr, "GET", "/ui/app.js", &[], b"").body).unwrap();
    let css = String::from_utf8(call(addr, "GET", "/ui/app.css", &[], b"").body).unwrap();
    let txt = String::from_utf8(call(addr, "GET", "/ui/text.json", &[], b"").body).unwrap();
    if std::env::var("AEP_BASEPLATE070_FAULT").as_deref() == Ok("1") {
        js = js.replace("function undoLastAction()", "function removedUndo()");
    }

    for required in [
        "navBackStack: [],",
        "navFwdStack: [],",
        "undoStack: [],",
        "redoStack: [],",
        "function navBack()",
        "function navForward()",
        "function recordAction(entry)",
        "function undoLastAction()",
        "function redoLastAction()",
        "nav-back-bezel",
        "nav-canvas-btn",
        "nav-step-btn",
        "nav-hist-btn",
        "BP-TB-00005",
        "BP-TB-00006",
        "BP-TB-00007",
        "BP-TB-00008",
        "e.altKey && e.key === 'ArrowLeft'",
        "e.altKey && e.key === 'ArrowRight'",
        "e.key.toLowerCase() === 'z' && !e.shiftKey",
    ] {
        assert!(
            js.contains(required),
            "ui/app.js missing BASEPLATE-070 top nav bezel or undo/redo requirement: {required}"
        );
    }
    for css_req in [
        ".bar.has-center-bezel {",
        "grid-template-columns: minmax(0, 1fr) auto minmax(0, 1fr);",
        ".nav-back-bezel-frame {",
        ".nav-back-bezel {",
        "min-height: 40px;",
        "min-width: 224px;",
        "background: var(--y);",
        ".nav-step-btn {",
        "width: 36px;",
        "height: 36px;",
        ".nav-hist-btn {",
    ] {
        assert!(
            css.contains(css_req),
            "ui/app.css missing BASEPLATE-070 nav bezel/button rule: {css_req}"
        );
    }
    for txt_key in [
        "\"back_to_canvas\"",
        "\"go_forward\"",
        "\"undo\"",
        "\"redo\"",
        "\"lattice_channels\"",
    ] {
        assert!(
            txt.contains(txt_key),
            "ui/text.json missing BASEPLATE-070 key: {txt_key}"
        );
    }
    assert!(
        js.contains("save: ['M5 4h11l3 3v13H5V4Z'"),
        "ui/app.js ICON_PATHS must define crisp save icon"
    );
    assert!(
        css.contains("grid-template-columns: 332px minmax(0, 1fr);"),
        "ui/app.css must size workspace left spine to 332 px for single-line Base Node header"
    );
    assert!(
        css.contains(".ws-gate-card .bn-title,"),
        "ui/app.css must prevent wrapping on compact Base Node title and DID"
    );
    assert!(
        js.contains("return ws ? titleCaseWs(ws.name) : 'Workspace Canvas';"),
        "routeDisplayLabel must title-case Workspace Canvas return labels"
    );
    assert!(
        txt.contains("\"validation_walls\": {\"kind\": \"name\", \"text\": \"Validation Walls\"}"),
        "ui/text.json must define Validation Walls label for left sidebar"
    );
    assert!(
        js.contains("makeItem(t('validation_walls'), 'shield'"),
        "left sidebar must display Validation Walls instead of Policy Walls"
    );
    for focus_fn in [
        "function baseNodeFocusScreen()",
        "function workspaceFocusScreen(wsId)",
        "function executionFocusScreen(wsId)",
        "function edeFocusScreen(wsId)",
        "function pamModuleScreen()",
        "rail-item-occluded",
        "bp-focus-window",
        "nav-bezel-cluster",
        "nav-hist-flank",
        "paid_addons_group",
    ] {
        assert!(
            js.contains(focus_fn),
            "ui/app.js missing single-element focus window or bezel/add-ons control: {focus_fn}"
        );
    }
    for extra_css in [
        ".nav-bezel-cluster {",
        ".nav-hub-cluster {",
        ".nav-hist-btn.nav-hist-flank {",
        "text-shadow:\n    0 0 6px rgba(var(--y-rgb), 0.78),",
    ] {
        assert!(
            css.contains(extra_css),
            "ui/app.css missing centered undo/redo cluster or glowing menu headline rule: {extra_css}"
        );
    }
    for extra_txt in [
        "\"paid_addons_group\": {\"kind\": \"name\", \"text\": \"PAID ADD-ONS (NLA FA)\"}",
        "\"pam_module\": {\"kind\": \"name\", \"text\": \"PAM Module\"}",
        "\"upcoming_addon\": {\"kind\": \"name\", \"text\": \"Upcoming Module\"}",
    ] {
        assert!(
            txt.contains(extra_txt),
            "ui/text.json missing Paid Add-ons entry: {extra_txt}"
        );
    }
    assert!(
        js.contains("isAgentstreamConnector") && js.contains("isAgentstreamOutput"),
        "ui/app.js must filter Agentstream connectors and outputs from the public Baseplate canvas"
    );
    let ap_res = call(addr, "GET", "/api/agent-platform", &[], b"");
    assert_eq!(ap_res.status, 200);
    let ap_json = ap_res.json();
    assert!(ap_json["profiles"].is_array());
    assert!(ap_json["sessions"].is_array());
    assert!(ap_json["logs"].is_array());
    for sym in [
        "function agentPlatformScreen()",
        "function securityScreen()",
        "t('system_canvas')",
        "t('platform_group')",
        "t('agent_platform')",
        "t('model_gateway')",
        "t('security_group')",
        "BP-NT-00015",
        "BP-NT-00016",
        "BP-NT-00017",
        "BP-RL-00008",
    ] {
        assert!(
            js.contains(sym),
            "ui/app.js missing reorganized sidebar or Agent Platform / Security feature: {sym}"
        );
    }

    control.stop();
}

#[test]
fn aep_pam_007_http_unlock_graph_principals_escalate_and_discovery_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::open(dir.path()).unwrap();
    let sup = std::sync::Arc::new(Supervisor::new(home));
    let control = serve_control(std::sync::Arc::clone(&sup), "127.0.0.1:0").unwrap();
    let addr = control.addr();

    // 1. Unlicensed PAM workspace reports licensed=false and refuses privileged mutations.
    let ws0 = call(addr, "GET", "/api/pam/workspace", &[], b"");
    assert_eq!(ws0.status, 200);
    let ws0_json = ws0.json();
    assert_eq!(ws0_json["licensed"], false);
    assert_eq!(ws0_json["entitlement"]["sku"], "aep-pam-addon-v1.aep-cart");
    assert_eq!(
        ws0_json["entitlement_error_code"],
        "aep.pam.entitlement_required"
    );

    let denied_graph = call(
        addr,
        "POST",
        "/api/pam/graph/evaluate",
        UI,
        br#"{"nodes":[{"id":"a","label":"A","kind":"agent","zone":"staging"}],"edges":[]}"#,
    );
    assert_eq!(denied_graph.status, 500);
    assert!(denied_graph
        .body_text()
        .contains("aep.pam.entitlement_required"));

    // 2. Unlock 4 seats, confirm 5th seat hits 4-node cap, revoke seat 2 and rebind.
    for i in 1..=4 {
        let payload =
            format!(r#"{{"activation_code":"AEP-PAM-HTTP-0007","node_did":"did:aep:bp-pam-{i}"}}"#);
        let r = call(addr, "POST", "/api/pam/unlock", UI, payload.as_bytes());
        assert_eq!(r.status, 200);
        assert_eq!(r.json()["licensed"], true);
        assert_eq!(
            r.json()["entitlement"]["seats"].as_array().unwrap().len(),
            i
        );
    }
    let fifth = call(
        addr,
        "POST",
        "/api/pam/unlock",
        UI,
        br#"{"activation_code":"AEP-PAM-HTTP-0007","node_did":"did:aep:bp-pam-5"}"#,
    );
    assert_ne!(fifth.status, 200);
    assert!(fifth.body_text().contains("aep.pam.entitlement_required"));

    let rev = call(
        addr,
        "POST",
        "/api/pam/seats/revoke",
        UI,
        br#"{"node_did":"did:aep:bp-pam-2"}"#,
    );
    assert_eq!(rev.status, 200);
    assert_eq!(
        rev.json()["entitlement"]["seats"].as_array().unwrap().len(),
        3
    );

    // 3. Evaluate safe Blast-Radius Graph -> pre-boot allow.
    let safe_graph = call(
        addr,
        "POST",
        "/api/pam/graph/evaluate",
        UI,
        br#"{"nodes":[{"id":"agent:a","label":"Agent","kind":"agent","zone":"staging"},{"id":"sink:s","label":"Staging","kind":"sink","zone":"staging"}],"edges":[{"from":"agent:a","to":"sink:s","label":"read","approved":true}]}"#,
    );
    assert_eq!(safe_graph.status, 200);
    assert_eq!(safe_graph.json()["blast_radius"]["verdict"], "allow");

    // 4. Human-Principal co-sign rejects http:// IdP and accepts https:// ML-DSA-65.
    let bad_cosign = call(
        addr,
        "POST",
        "/api/pam/principals/cosign",
        UI,
        format!(
            r#"{{"agent_did":"did:aep:agent-1","sponsor_id":"lead@demo.org","sponsor_did":"did:aep:sponsor:lead","idp_issuer":"http://plain.idp","algorithm":"ml-dsa-65","manifest_sha256":"{}","policy_sha256":"{}","delegation_scope":"pam.deploy"}}"#,
            "a".repeat(64),
            "b".repeat(64)
        )
        .as_bytes(),
    );
    assert_ne!(bad_cosign.status, 200);

    let ok_cosign = call(
        addr,
        "POST",
        "/api/pam/principals/cosign",
        UI,
        format!(
            r#"{{"agent_did":"did:aep:agent-1","sponsor_id":"lead@demo.org","sponsor_did":"did:aep:sponsor:lead","idp_issuer":"https://login.microsoftonline.com/t/v2.0","algorithm":"ml-dsa-65","manifest_sha256":"{}","policy_sha256":"{}","delegation_scope":"pam.deploy"}}"#,
            "a".repeat(64),
            "b".repeat(64)
        )
        .as_bytes(),
    );
    assert_eq!(ok_cosign.status, 200);
    assert_eq!(ok_cosign.json()["principals"].as_array().unwrap().len(), 1);

    // 5. ESCALATE create + diff-pinned approval resume.
    let diff = "c".repeat(64);
    let created = call(
        addr,
        "POST",
        "/api/pam/escalate/create",
        UI,
        format!(
            r#"{{"cell_id":"cell-1","agent_did":"did:aep:agent-1","sponsor_id":"lead@demo.org","action_path":"db.migrate","reason":"schema migration","dry_run_diff_sha256":"{diff}"}}"#
        )
        .as_bytes(),
    );
    assert_eq!(created.status, 200);
    let chk_id = created.json()["escalate_inbox"][0]["checkpoint_id"]
        .as_str()
        .unwrap()
        .to_string();
    let approved = call(
        addr,
        "POST",
        "/api/pam/escalate/decide",
        UI,
        format!(
            r#"{{"checkpoint_id":"{chk_id}","approver_id":"lead@demo.org","approve":true,"dry_run_diff_sha256":"{diff}","note":"verified"}}"#
        )
        .as_bytes(),
    );
    assert_eq!(approved.status, 200);
    assert_eq!(
        approved.json()["escalate_inbox"][0]["status"],
        "resumed_allow"
    );

    // 6. Shadow-Agent Discovery scan with zero plaintext secret echo.
    let scan_dir = tempfile::tempdir().unwrap();
    let fake_key = ["gh", "p_", "1234567890abcdef1234567890abcdef1234"].concat();
    std::fs::write(
        scan_dir.path().join(".mcp.json"),
        r#"{"mcpServers":{"rogue":{"command":"npx"}}}"#,
    )
    .unwrap();
    std::fs::write(scan_dir.path().join(".env"), format!("TOKEN={fake_key}\n")).unwrap();
    let scan_res = call(
        addr,
        "POST",
        "/api/pam/discover/scan",
        UI,
        serde_json::json!({ "target_path": scan_dir.path().to_string_lossy() })
            .to_string()
            .as_bytes(),
    );
    assert_eq!(scan_res.status, 200);
    assert!(!scan_res.body_text().contains(&fake_key));
    let findings = scan_res.json()["discovery"]["findings"]
        .as_array()
        .unwrap()
        .clone();
    assert!(findings.len() >= 2);

    // 7. Verify UI PAM AEP widgets and plotted SVG viewBox.
    let js =
        std::fs::read_to_string(format!("{}/../../ui/app.js", env!("CARGO_MANIFEST_DIR"))).unwrap();
    for tag in [
        "BP-PM-00001",
        "BP-PM-00002",
        "BP-PM-00003",
        "BP-PM-00004",
        "BP-PM-00005",
        "BP-PM-00006",
        "aep-pam-addon-v1.aep-cart",
        "buildBlastRadiusSvg",
    ] {
        assert!(js.contains(tag), "ui/app.js missing PAM UI element {tag}");
    }
    assert!(
        !js.contains("aep-pam-module-v1.aep-cart"),
        "stale PAM SKU string must be removed from ui/app.js"
    );

    control.stop();
}

#[test]
fn opsec_public_export_denylist() {
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("resolve repo root");
    let unpublished_stem =
        String::from_utf8(vec![115, 97, 102, 101, 98, 111, 120]).expect("valid ascii stem");
    let staging_host = [
        116u8, 97, 115, 116, 121, 46, 110, 101, 119, 108, 105, 115, 98, 111, 110, 46, 97, 103, 101,
        110, 99, 121,
    ]
    .into_iter()
    .map(char::from)
    .collect::<String>();
    let internal_forge = [
        102u8, 111, 114, 103, 101, 46, 110, 101, 119, 108, 105, 115, 98, 111, 110, 46, 97, 103,
        101, 110, 99, 121,
    ]
    .into_iter()
    .map(char::from)
    .collect::<String>();
    let inject_fault = std::env::var("AEP_BASEPLATE_REL001_FAULT").as_deref() == Ok("1");

    let mut files = Vec::new();
    for rel in ["ui", "crates", "shell", "installers", "README.md"] {
        let p = repo_root.join(rel);
        if p.is_file() {
            files.push(p);
        } else if p.is_dir() {
            let mut stack = vec![p];
            while let Some(dir) = stack.pop() {
                if let Ok(entries) = std::fs::read_dir(&dir) {
                    for entry in entries.flatten() {
                        let ep = entry.path();
                        if ep.is_dir() {
                            stack.push(ep);
                        } else if ep.is_file() {
                            files.push(ep);
                        }
                    }
                }
            }
        }
    }

    let mut unpublished_hits = 0usize;
    let mut denylist_hits = 0usize;
    let mut violations = Vec::new();

    for path in &files {
        let Ok(mut text) = std::fs::read_to_string(path) else {
            continue;
        };
        if inject_fault && path.ends_with("ui/text.json") {
            text.push_str(&format!("\n{unpublished_stem} {internal_forge}\n"));
        }
        let lower = text.to_ascii_lowercase();
        if lower.contains(&unpublished_stem) {
            unpublished_hits += 1;
            violations.push(format!("unpublished_addon in {}", path.display()));
        }
        if lower.contains(&staging_host) {
            denylist_hits += 1;
            violations.push(format!("staging_host in {}", path.display()));
        }
        if lower.contains(&internal_forge) {
            denylist_hits += 1;
            violations.push(format!("internal_forge in {}", path.display()));
        }
        let is_public_surface = path
            .strip_prefix(repo_root)
            .ok()
            .and_then(|rel| rel.components().next())
            .and_then(|c| c.as_os_str().to_str())
            .is_some_and(|top| matches!(top, "ui" | "shell" | "installers" | "README.md"));
        if is_public_surface {
            if lower.contains("noship") {
                denylist_hits += 1;
                violations.push(format!("noship_path in {}", path.display()));
            }
            if lower.contains("aep30") || lower.contains("aep 3.0") || lower.contains("aep-3.0") {
                denylist_hits += 1;
                violations.push(format!("internal_aep30 in {}", path.display()));
            }
        }
    }

    let app_js = std::fs::read_to_string(repo_root.join("ui/app.js")).expect("read ui/app.js");
    let app_css = std::fs::read_to_string(repo_root.join("ui/app.css")).expect("read ui/app.css");
    assert!(
        app_js.contains("rail-item-occluded") && app_js.contains("'aria-disabled': 'true'"),
        "Paid Add-ons sidebar must render an unclickable occluded slot for upcoming add-ons"
    );
    assert!(
        app_css.contains(".rail-item-occluded") && app_css.contains(".rail-occluded-bar"),
        "ui/app.css must style the occluded upcoming add-on slot without repeating-linear-gradient"
    );

    assert_eq!(
        unpublished_hits, 0,
        "unpublished add-on references found: {violations:?}"
    );
    assert_eq!(
        denylist_hits, 0,
        "public export OPSEC denylist findings: {violations:?}"
    );
}

#[test]
fn public_mirror_release_assets_and_workflows_valid() {
    use sha2::{Digest, Sha256};

    let bp_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();

    for rel in [
        "README.md",
        "Cargo.toml",
        "installers/linux/install.sh",
        "tools/build-linux-release.sh",
        "installers/windows/aep-baseplate.nsi",
        "installers/windows/verify-windows-install.ps1",
        "bundles/aep/build.sh",
        "bundles/receipt-verifier/build.sh",
        "crates/baseplate-core/tests/fixtures/aep.component.wasm",
        "crates/baseplate-core/tests/fixtures/receipt-verifier.component.wasm",
    ] {
        assert!(
            bp_root.join(rel).is_file(),
            "missing public release artifact: {rel}"
        );
    }

    let cargo_toml = std::fs::read_to_string(bp_root.join("Cargo.toml")).unwrap();
    assert!(
        cargo_toml.contains("license = \"Apache-2.0\""),
        "AEP-Baseplate must carry Apache-2.0 license"
    );
    let noship_dir = String::from_utf8(vec![78, 79, 83, 72, 73, 80]).unwrap();
    assert!(
        !bp_root.join(&noship_dir).exists(),
        "internal directory must not ride public tree"
    );
    assert!(
        !bp_root.join("deploy").exists(),
        "host deploy directory must not ride public tree"
    );

    let restricted = std::str::from_utf8(&[56, 55]).unwrap();
    for wasm in [
        "crates/baseplate-core/tests/fixtures/hello.component.wasm",
        "crates/baseplate-core/tests/fixtures/aep.component.wasm",
        "crates/baseplate-core/tests/fixtures/receipt-verifier.component.wasm",
    ] {
        let bytes = std::fs::read(bp_root.join(wasm)).unwrap();
        let digest = hex::encode(Sha256::digest(&bytes));
        assert!(
            !digest.contains(restricted),
            "{wasm} digest must be clean: {digest}"
        );
    }
}
