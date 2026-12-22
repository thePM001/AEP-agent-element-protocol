//! Regression tests for BASEPLATE-202: built-in New Lisbon Agency ML-DSA-65
//! publisher key auto-trust and one-click Official App Catalog.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use baseplate_bundle::{pack, Access, Manifest, PublisherKey, MANIFEST_SCHEMA};
use baseplate_core::catalog::{
    decode_chunked_body, fetch_verified_official_bundle, official_catalog_json,
    validate_catalog_download_url, verify_bundle_sha256, OFFICIAL_APP_CATALOG,
};
use baseplate_core::control::serve_control;
use baseplate_core::supervisor::Supervisor;
use baseplate_core::{
    is_official_publisher_key_id, official_publisher_key, Home, OFFICIAL_PUBLISHER_KEY_ID,
    OFFICIAL_PUBLISHER_PUB,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::tempdir;

static ENV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn live_release_dir() -> Option<PathBuf> {
    let p = PathBuf::from("/var/www/aep-baseplate");
    if p.join("aep-2.9.0.nlab").is_file() && p.join("receipt-verifier-0.1.0.nlab").is_file() {
        Some(p)
    } else {
        None
    }
}

struct HttpResp {
    status: u16,
    body: String,
}

fn http_call_raw(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> HttpResp {
    let mut s = TcpStream::connect(addr).expect("connect loopback control");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http headers");
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let status = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    let body_str = String::from_utf8_lossy(&raw[split + 4..]).to_string();
    HttpResp {
        status,
        body: body_str,
    }
}

fn fetch_csrf_token(addr: SocketAddr) -> String {
    let page = http_call_raw(addr, "GET", "/", &[], b"");
    let needle = "name=\"baseplate-csrf\" content=\"";
    page.body
        .split_once(needle)
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(t, _)| t.to_string())
        .unwrap_or_default()
}

fn http_call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> HttpResp {
    if method != "GET" {
        let tok = fetch_csrf_token(addr);
        let mut owned: Vec<(&str, &str)> = headers.to_vec();
        owned.push(("x-baseplate-token", &tok));
        return http_call_raw(addr, method, path, &owned, body);
    }
    http_call_raw(addr, method, path, headers, body)
}

#[test]
fn bp202_fresh_home_auto_trusts_official_publisher_key() {
    assert_eq!(OFFICIAL_PUBLISHER_PUB.len(), 1952);
    let embedded = official_publisher_key();
    assert_eq!(embedded.key_id(), OFFICIAL_PUBLISHER_KEY_ID);
    assert!(is_official_publisher_key_id(&embedded.key_id()));

    let tmp = tempdir().unwrap();
    let home_dir = tmp.path().join("home");
    let home = Home::open(&home_dir).unwrap();

    let trusted = home.trusted().unwrap();
    assert!(
        trusted
            .iter()
            .any(|k| k.key_id() == OFFICIAL_PUBLISHER_KEY_ID),
        "fresh Home::open must auto-trust official publisher key"
    );

    let details = home.trusted_details().unwrap();
    assert_eq!(details.len(), 1);
    assert_eq!(details[0].key_id, OFFICIAL_PUBLISHER_KEY_ID);
    assert!(details[0].builtin);

    let key_file = home_dir
        .join("trusted")
        .join(format!("{OFFICIAL_PUBLISHER_KEY_ID}.pub"));
    assert!(key_file.is_file());
    std::fs::remove_file(&key_file).unwrap();
    let reopened = Home::open(&home_dir).unwrap();
    assert!(reopened
        .trusted()
        .unwrap()
        .iter()
        .any(|k| k.key_id() == OFFICIAL_PUBLISHER_KEY_ID));
}

#[test]
fn bp202_untrusted_third_party_key_still_denied_on_miss() {
    let tmp = tempdir().unwrap();
    let home = Home::open(tmp.path().join("home")).unwrap();

    let rogue = PublisherKey::generate();
    let manifest = Manifest {
        schema: MANIFEST_SCHEMA.into(),
        name: "rogue-app".into(),
        version: "0.1.0".into(),
        publisher: "Unknown Third Party".into(),
        key_id: rogue.public().key_id(),
        access: Access {
            folders: vec![],
            port: None,
            egress: vec![],
        },
        nodelet: None,
    };
    let bundle = pack(&manifest, b"\0asm\x01\0\0\0", &rogue).unwrap();
    let err = home
        .inspect(&bundle)
        .expect_err("untrusted third-party publisher must be denied under DENY on miss");
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("trust") || msg.contains("key") || msg.contains("sign"),
        "unexpected denial reason: {msg}"
    );
}

#[test]
fn bp202_official_catalog_lists_two_verified_apps_and_rejects_non_https() {
    let tmp = tempdir().unwrap();
    let home = Home::open(tmp.path().join("home")).unwrap();

    assert_eq!(OFFICIAL_APP_CATALOG.len(), 2);
    let snap = official_catalog_json(&home);
    assert_eq!(snap["official_key_trusted"].as_bool(), Some(true));
    assert_eq!(snap["manual_pub_required"].as_bool(), Some(false));
    assert_eq!(
        snap["official_publisher_key_id"].as_str(),
        Some(OFFICIAL_PUBLISHER_KEY_ID)
    );
    let apps = snap["apps"].as_array().expect("official apps array");
    assert_eq!(apps.len(), 2);
    assert_eq!(apps[0]["id"].as_str(), Some("aep"));
    assert_eq!(apps[1]["id"].as_str(), Some("receipt-verifier"));

    let err_http =
        validate_catalog_download_url("http://aep.newlisbon.agency/baseplate/aep-2.9.0.nlab")
            .expect_err("plain http catalog download must be refused");
    assert!(err_http.to_string().contains("DENY on miss"));

    let (host, port, path) =
        validate_catalog_download_url("https://aep.newlisbon.agency/baseplate/aep-2.9.0.nlab")
            .expect("https catalog url valid");
    assert_eq!(host, "aep.newlisbon.agency");
    assert_eq!(port, 443);
    assert_eq!(path, "/baseplate/aep-2.9.0.nlab");
}

#[test]
fn bp202_real_signed_official_bundles_verify_without_manual_pub_import() {
    let pub_sha = hex::encode(Sha256::digest(OFFICIAL_PUBLISHER_PUB));
    assert_eq!(
        pub_sha,
        "245e15386ed29f185fc9a4059142fb8d908636294678539233b0c3f664e66431"
    );

    let tmp = tempdir().unwrap();
    let home = Home::open(tmp.path().join("home")).unwrap();

    if let Some(rel_dir) = live_release_dir() {
        for app in OFFICIAL_APP_CATALOG {
            let bundle_path = rel_dir.join(app.filename);
            let bytes = std::fs::read(&bundle_path).unwrap_or_else(|e| {
                panic!("missing official release {}: {e}", bundle_path.display())
            });
            verify_bundle_sha256(&bytes, app.sha256)
                .expect("official release sha256 matches catalog");
            let manifest = home.inspect(&bytes).unwrap_or_else(|e| {
                panic!(
                    "official bundle {} must verify on day zero: {e}",
                    app.filename
                )
            });
            assert_eq!(manifest.key_id, OFFICIAL_PUBLISHER_KEY_ID);
        }
    }
}

#[test]
fn bp202_one_click_catalog_stage_installs_official_app_and_rejects_tamper() {
    let _guard = ENV_LOCK.get_or_init(|| Mutex::new(())).lock().unwrap();
    let tmp = tempdir().unwrap();
    let home = Home::open(tmp.path().join("home")).unwrap();
    let sup = Supervisor::new(home);
    let server = serve_control(sup, "127.0.0.1:0").unwrap();
    let addr = server.addr();
    let ui_hdr = [("x-baseplate", "1"), ("Content-Type", "application/json")];

    let settings = http_call(addr, "GET", "/api/settings", &[], b"");
    assert_eq!(settings.status, 200);
    let sj: Value = serde_json::from_str(&settings.body).unwrap();
    assert_eq!(
        sj["official_publisher_key_id"].as_str(),
        Some(OFFICIAL_PUBLISHER_KEY_ID)
    );
    let details = sj["trusted_details"].as_array().expect("trusted_details");
    assert_eq!(details.len(), 1);
    assert_eq!(details[0]["builtin"].as_bool(), Some(true));

    if let Some(rel_dir) = live_release_dir() {
        std::env::set_var("BASEPLATE_OFFICIAL_CATALOG_DIR", &rel_dir);
        let stage = http_call(
            addr,
            "POST",
            "/api/catalog/official/stage",
            &ui_hdr,
            br#"{"id":"receipt-verifier"}"#,
        );
        assert_eq!(stage.status, 200, "stage body: {}", stage.body);
        let stj: Value = serde_json::from_str(&stage.body).unwrap();
        assert_eq!(stj["name"].as_str(), Some("receipt-verifier"));
        assert_eq!(stj["verified_official"].as_bool(), Some(true));
        assert_eq!(stj["key_id"].as_str(), Some(OFFICIAL_PUBLISHER_KEY_ID));

        let mut query = Vec::new();
        for item in stj["asked"].as_array().unwrap() {
            let code = item["item"].as_str().unwrap();
            query.push(format!("allow={code}"));
        }
        let confirm_path = format!("/api/pending-bundle/confirm?{}", query.join("&"));
        let confirm = http_call(addr, "POST", &confirm_path, &[("x-baseplate", "1")], b"");
        assert_eq!(confirm.status, 200, "confirm body: {}", confirm.body);

        let cat = http_call(addr, "GET", "/api/catalog/official", &[], b"");
        assert_eq!(cat.status, 200);
        let cj: Value = serde_json::from_str(&cat.body).unwrap();
        let rv = cj["apps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"].as_str() == Some("receipt-verifier"))
            .unwrap();
        assert_eq!(rv["installed"].as_bool(), Some(true));
    }

    let unknown = http_call(
        addr,
        "POST",
        "/api/catalog/official/stage",
        &ui_hdr,
        &serde_json::to_vec(&json!({"id": "nonexistent-app"})).unwrap(),
    );
    assert_eq!(unknown.status, 404);

    let tamper_dir = tmp.path().join("tamper");
    std::fs::create_dir_all(&tamper_dir).unwrap();
    std::fs::write(tamper_dir.join("aep-2.9.0.nlab"), b"tampered-nlab-payload").unwrap();
    std::env::set_var("BASEPLATE_OFFICIAL_CATALOG_DIR", &tamper_dir);

    let bad = http_call(
        addr,
        "POST",
        "/api/catalog/official/stage",
        &ui_hdr,
        br#"{"id":"aep"}"#,
    );
    assert_eq!(bad.status, 403, "tampered catalog bundle must return 403");
    assert!(bad.body.contains("SHA-256 mismatch"));

    let fetch_err = fetch_verified_official_bundle("aep")
        .expect_err("direct fetch must reject tampered bundle");
    assert!(fetch_err.to_string().contains("DENY on miss"));

    std::env::remove_var("BASEPLATE_OFFICIAL_CATALOG_DIR");
    drop(server);
}

#[test]
fn bp202_ui_exposes_official_catalog_and_removes_pub_nag() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let app_js = std::fs::read_to_string(root.join("ui").join("app.js")).unwrap();
    let ops_js = std::fs::read_to_string(root.join("ui").join("ops-views.js")).unwrap();

    for required in [
        "/catalog/official",
        "/catalog/official/stage",
        "OFFICIAL NLA APPLICATIONS",
        "NEW LISBON AGENCY KEY BUILT-IN",
        "NEW LISBON AGENCY (BUILT-IN)",
        "Add Third-Party .pub Key",
    ] {
        assert!(
            app_js.contains(required),
            "ui/app.js missing BASEPLATE-202 official catalog UI token: {required}"
        );
    }
    assert!(
        !app_js.contains("No ML-DSA-65 publisher keys are trusted yet"),
        "ui/app.js must not show empty-trust nag when official key is built-in"
    );
    assert!(
        ops_js.contains("New Lisbon Agency signing key is trusted automatically"),
        "ui/ops-views.js Help modal must document built-in official trust"
    );
}

#[test]
fn bp202_local_catalog_refuses_symlinks_and_http_chunked_decodes_cleanly() {
    let _guard = ENV_LOCK.get_or_init(|| Mutex::new(())).lock().unwrap();
    let decoded =
        decode_chunked_body(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n").expect("valid chunked body");
    assert_eq!(decoded, b"hello world");
    assert!(decode_chunked_body(b"ZZ\r\nbad\r\n0\r\n\r\n").is_err());

    #[cfg(unix)]
    {
        let tmp = tempdir().unwrap();
        let real = tmp.path().join("real-target.bin");
        std::fs::write(&real, b"symlink-target").unwrap();
        let link = tmp.path().join("aep-2.9.0.nlab");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        std::env::set_var("BASEPLATE_OFFICIAL_CATALOG_DIR", tmp.path());
        let err = fetch_verified_official_bundle("aep")
            .expect_err("symlink in local catalog directory must be denied");
        std::env::remove_var("BASEPLATE_OFFICIAL_CATALOG_DIR");
        assert!(err.to_string().contains("non-symlink"));
    }
}

#[test]
fn bp202_negative_control_fault_gate() {
    let tmp = tempdir().unwrap();
    let home = Home::open(tmp.path().join("home")).unwrap();
    let mut snap = official_catalog_json(&home);
    if std::env::var("AEP_BP202_FAULT").as_deref() == Ok("1") {
        snap["official_key_trusted"] = json!(false);
    }
    assert_eq!(
        snap["official_key_trusted"].as_bool(),
        Some(true),
        "official New Lisbon Agency publisher key must be trusted automatically"
    );
    assert_eq!(
        snap["manual_pub_required"].as_bool(),
        Some(false),
        "official New Lisbon Agency apps must require zero manual .pub import steps"
    );
}
