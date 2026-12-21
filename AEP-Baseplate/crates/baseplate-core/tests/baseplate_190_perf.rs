#![forbid(unsafe_code)]

//! BASEPLATE-190 regression tests: blocking accept wakeup, bounded worker pools with
//! HTTP 503 backpressure, direct single-entry nodelet_status lookup, stdio AppRuntime
//! caching with invalidation and TTL-cached 256 KiB-capped loopback Base Node probes.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

fn probe_env_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

use baseplate_bundle::{
    pack, Access, Manifest, McpTransport, NodeletMetadata, PublisherKey, MANIFEST_SCHEMA,
};
use baseplate_core::canvas::{clear_live_node_probe_cache, probe_live_node};
use baseplate_core::control::serve_control_with_max_workers;
use baseplate_core::supervisor::Supervisor;
use baseplate_core::{serve_with_max_workers, Home};

const HEALTH_PATH: &str = "/_baseplate/health";

const HELLO: &[u8] = include_bytes!("fixtures/hello.component.wasm");
const MIN_CORE_WASM: &[u8] = b"\0asm\x01\x00\x00\x00";

fn fault_enabled() -> bool {
    std::env::var("AEP_BP190_FAULT").as_deref() == Ok("1")
}

fn send_raw_get(addr: SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nhost: {addr}\r\nconnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut buf = String::new();
    let _ = stream.read_to_string(&mut buf);
    buf
}

fn make_stdio_nodelet_bundle(key: &PublisherKey, name: &str, version: &str) -> Vec<u8> {
    let manifest = Manifest {
        schema: MANIFEST_SCHEMA.into(),
        name: name.into(),
        version: version.into(),
        publisher: "New Lisbon Agency".into(),
        key_id: "0000000000000000".into(),
        access: Access {
            folders: Vec::new(),
            port: None,
            egress: vec!["api.example.com".into()],
        },
        nodelet: Some(NodeletMetadata {
            namespace: "com.acme.stdio".into(),
            verbs: vec!["ping".into()],
            egress_hosts: vec!["api.example.com".into()],
            mcp_transport: McpTransport::default(),
        }),
    };
    pack(&manifest, MIN_CORE_WASM, key).unwrap()
}

fn make_app_bundle(key: &PublisherKey, name: &str, port: u16) -> Vec<u8> {
    let manifest = Manifest {
        schema: MANIFEST_SCHEMA.into(),
        name: name.into(),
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

#[test]
fn bp190_control_worker_pool_returns_503_when_saturated() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::open(dir.path()).unwrap();
    let sup = Supervisor::new(home);
    let control = serve_control_with_max_workers(sup, "127.0.0.1:0", 1).unwrap();
    let addr = control.addr();

    // Hold the single worker with an incomplete HTTP request head.
    let mut holder = TcpStream::connect(addr).unwrap();
    holder.write_all(b"GET / HTTP/1.1\r\n").unwrap();
    holder.flush().unwrap();
    std::thread::sleep(Duration::from_millis(80));

    let overflow = send_raw_get(addr, "/");
    if fault_enabled() {
        assert!(
            overflow.starts_with("HTTP/1.1 200"),
            "fault check expects non-200 on saturated pool"
        );
    }
    assert!(
        overflow.starts_with("HTTP/1.1 503"),
        "expected HTTP 503 backpressure, got: {overflow:?}"
    );

    drop(holder);
    std::thread::sleep(Duration::from_millis(80));

    let ok = send_raw_get(addr, "/");
    assert!(
        ok.starts_with("HTTP/1.1 200"),
        "expected pool recovery 200, got: {ok:?}"
    );
    control.stop();
}

#[test]
fn bp190_app_worker_pool_returns_503_when_saturated() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::open(dir.path()).unwrap();
    let key = PublisherKey::generate();
    home.trust(&key.public().to_bytes()).unwrap();
    let bundle = make_app_bundle(&key, "hello", 18491);
    home.add(
        &bundle,
        &[
            baseplate_caps::AccessItem::Folder("data".into()),
            baseplate_caps::AccessItem::Port(18491),
        ],
    )
    .unwrap();
    let app = home.load("hello").unwrap();
    let handle = serve_with_max_workers(app, 0, 1).unwrap();
    let addr = handle.addr();

    let mut holder = TcpStream::connect(addr).unwrap();
    holder.write_all(b"GET / HTTP/1.1\r\n").unwrap();
    holder.flush().unwrap();
    std::thread::sleep(Duration::from_millis(80));

    let overflow = send_raw_get(addr, HEALTH_PATH);
    if fault_enabled() {
        assert!(overflow.starts_with("HTTP/1.1 200"));
    }
    assert!(
        overflow.starts_with("HTTP/1.1 503"),
        "expected app listener HTTP 503 backpressure, got: {overflow:?}"
    );

    drop(holder);
    std::thread::sleep(Duration::from_millis(80));

    let ok = send_raw_get(addr, HEALTH_PATH);
    assert!(
        ok.starts_with("HTTP/1.1 200"),
        "expected app listener recovery 200, got: {ok:?}"
    );
    handle.stop();
}

#[test]
fn bp190_control_blocking_accept_and_sse_stop_promptly() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::open(dir.path()).unwrap();
    let sup = Supervisor::new(home);
    let control = serve_control_with_max_workers(sup, "127.0.0.1:0", 4).unwrap();
    let addr = control.addr();

    // Open an SSE subscriber to verify stop wakes it without waiting for the 15 s keepalive.
    let mut sse = TcpStream::connect(addr).unwrap();
    sse.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let req = format!("GET /api/events HTTP/1.1\r\nhost: {addr}\r\n\r\n");
    sse.write_all(req.as_bytes()).unwrap();
    sse.flush().unwrap();
    let mut head_buf = [0u8; 64];
    let _ = sse.read(&mut head_buf);

    let start = Instant::now();
    for _ in 0..8 {
        let reply = send_raw_get(addr, "/");
        assert!(reply.starts_with("HTTP/1.1 200"));
    }
    let burst_ms = start.elapsed().as_millis();
    assert!(
        burst_ms < 2_000,
        "burst of 8 GET / requests took unexpectedly long: {burst_ms} ms"
    );

    let stop_begin = Instant::now();
    control.stop();
    let stop_ms = stop_begin.elapsed().as_millis();
    drop(sse);
    if fault_enabled() {
        assert!(stop_ms >= 15_000);
    }
    assert!(
        stop_ms < 2_000,
        "control.stop() with open SSE stream took {stop_ms} ms"
    );
}

#[test]
fn bp190_nodelet_status_direct_lookup_and_stdio_cache_invalidation() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::open(dir.path()).unwrap();
    let key = PublisherKey::generate();
    home.trust(&key.public().to_bytes()).unwrap();
    let bundle = make_stdio_nodelet_bundle(&key, "stdio-demo", "1.0.0");
    let sup = Supervisor::new(home);
    sup.add(
        &bundle,
        &[baseplate_caps::AccessItem::Egress("api.example.com".into())],
    )
    .unwrap();

    // Plant a malformed sibling app entry to prove nodelet_status does not run home.list().
    let broken_dir = sup.home().root().join("apps").join("broken-sibling");
    std::fs::create_dir_all(&broken_dir).unwrap();
    std::fs::write(broken_dir.join("app.nlab"), b"not-a-valid-tar").unwrap();

    let st = sup.nodelet_status("stdio-demo").unwrap();
    assert_eq!(st.entry.name, "stdio-demo");
    assert!(!sup.has_cached_nodelet("stdio-demo"));

    let r1 = sup
        .dispatch_nodelet("stdio-demo", "GET", "/health", Vec::new())
        .unwrap();
    assert_eq!(r1.status, 200);
    assert!(sup.has_cached_nodelet("stdio-demo"));

    let r2 = sup
        .dispatch_nodelet("stdio-demo", "GET", "/health", Vec::new())
        .unwrap();
    assert_eq!(r2.status, 200);
    assert!(sup.has_cached_nodelet("stdio-demo"));

    // Updating grants invalidates the cached runtime.
    sup.set_grants(
        "stdio-demo",
        &[baseplate_caps::AccessItem::Egress("api.example.com".into())],
    )
    .unwrap();
    if fault_enabled() {
        assert!(sup.has_cached_nodelet("stdio-demo"));
    }
    assert!(!sup.has_cached_nodelet("stdio-demo"));

    let _ = sup
        .dispatch_nodelet("stdio-demo", "GET", "/health", Vec::new())
        .unwrap();
    assert!(sup.has_cached_nodelet("stdio-demo"));

    sup.remove("stdio-demo", false).unwrap();
    assert!(!sup.has_cached_nodelet("stdio-demo"));
}

#[test]
fn bp190_live_node_probe_caches_within_ttl_and_caps_response() {
    let _env_guard = probe_env_lock().lock().unwrap_or_else(|e| e.into_inner());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let hits_bg = Arc::clone(&hits);
    let done_bg = Arc::clone(&done);
    let server = std::thread::spawn(move || {
        let body = r#"{"status":"ok","product":"Base Node","pulse_ms":1000,"ledger_entries":42}"#;
        let resp = format!(
            "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        while !done_bg.load(Ordering::SeqCst) {
            if let Ok((mut s, _)) = listener.accept() {
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let _ = s.set_read_timeout(Some(Duration::from_millis(100)));
                let mut req_buf = [0u8; 512];
                let _ = s.read(&mut req_buf);
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
            } else {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    });

    let ede_dir = tempfile::tempdir().unwrap();
    let _env_guard = probe_env_lock().lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("BASEPLATE_OFFLINE", "0");
    std::env::set_var("BASEPLATE_EBN_ADDR", addr.to_string());
    std::env::set_var("BASEPLATE_EDE_ROOT", ede_dir.path());
    std::env::set_var("BASEPLATE_PROBE_TTL_MS", "5000");
    clear_live_node_probe_cache();

    let p1 = probe_live_node();
    let p2 = probe_live_node();
    assert!(p1.ebn_connected);
    assert_eq!(p1.ebn_pulse_ms, 1000);
    assert_eq!(p2.ebn_ledger_entries, 42);
    let total_hits = hits.load(Ordering::SeqCst);
    done.store(true, Ordering::SeqCst);
    let _ = server.join();
    if fault_enabled() {
        assert_eq!(total_hits, 2);
    }
    assert_eq!(
        total_hits, 1,
        "expected TTL cache to coalesce 2 probes into 1, got {total_hits}"
    );

    // Oversized (> 256 KiB) response must be truncated cleanly and fail JSON parse.
    let big_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let big_addr = big_listener.local_addr().unwrap();
    let big_server = std::thread::spawn(move || {
        if let Ok((mut s, _)) = big_listener.accept() {
            let mut req_buf = [0u8; 512];
            let _ = s.set_read_timeout(Some(Duration::from_millis(100)));
            let _ = s.read(&mut req_buf);
            let _ =
                s.write_all(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{\"x\":\"");
            let chunk = vec![b'a'; 32 * 1024];
            for _ in 0..16 {
                if s.write_all(&chunk).is_err() {
                    break;
                }
            }
            let _ = s.write_all(b"\"}");
        }
    });
    std::env::set_var("BASEPLATE_EBN_ADDR", big_addr.to_string());
    clear_live_node_probe_cache();
    let big_probe = probe_live_node();
    let _ = big_server.join();
    assert!(!big_probe.ebn_connected);

    std::env::remove_var("BASEPLATE_OFFLINE");
    std::env::remove_var("BASEPLATE_EBN_ADDR");
    std::env::remove_var("BASEPLATE_EDE_ROOT");
    std::env::remove_var("BASEPLATE_PROBE_TTL_MS");
    clear_live_node_probe_cache();
}

#[test]
fn bp190_probe_rejects_non_loopback_and_nodelet_status_rejects_non_nodelet() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::open(dir.path()).unwrap();
    let key = PublisherKey::generate();
    home.trust(&key.public().to_bytes()).unwrap();
    let bundle = make_app_bundle(&key, "plain-app", 18492);
    let sup = Supervisor::new(home);
    sup.add(
        &bundle,
        &[
            baseplate_caps::AccessItem::Folder("data".into()),
            baseplate_caps::AccessItem::Port(18492),
        ],
    )
    .unwrap();
    assert!(sup.nodelet_status("plain-app").is_err());
    assert!(sup.nodelet_status("does-not-exist").is_err());
    sup.stop("plain-app");

    let _env_guard = probe_env_lock().lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("BASEPLATE_OFFLINE", "0");
    std::env::set_var("BASEPLATE_EBN_ADDR", "169.254.169.254:80");
    clear_live_node_probe_cache();
    let p = probe_live_node();
    assert!(!p.ebn_connected);
    std::env::remove_var("BASEPLATE_OFFLINE");
    std::env::remove_var("BASEPLATE_EBN_ADDR");
    clear_live_node_probe_cache();
}
