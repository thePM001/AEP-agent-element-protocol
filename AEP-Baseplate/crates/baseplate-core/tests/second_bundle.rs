//! End-to-end conformance test for BASEPLATE-050:
//! Proves a second independent NLA application bundle (`receipt-verifier`) installs,
//! co-runs alongside AEP 2.9, verifies SHA-256 receipt chains, refuses tampered links,
//! enforces cross-app folder isolation and serves its obsidian-and-gold HTML UI with
//! zero edits to Baseplate core source files.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use sha2::{Digest, Sha256};

use baseplate_bundle::{pack, Manifest, PublisherKey};
use baseplate_caps::AccessItem;
use baseplate_core::{serve, Home};

const AEP_WASM: &[u8] = include_bytes!("fixtures/aep.component.wasm");
const AEP_MANIFEST: &str = include_str!("../../../bundles/aep/manifest.toml");
const VERIFIER_WASM: &[u8] = include_bytes!("fixtures/receipt-verifier.component.wasm");
const VERIFIER_MANIFEST: &str = include_str!("../../../bundles/receipt-verifier/manifest.toml");
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn http_call(addr: SocketAddr, method: &str, path: &str, body: &[u8]) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).expect("connect to bundled app HTTP front");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_string(), resp_body.to_string())
}

fn build_signed_chain(payloads: &[&str]) -> Vec<String> {
    let mut prev = GENESIS.to_string();
    let mut rows = Vec::with_capacity(payloads.len());
    for (idx, payload) in payloads.iter().enumerate() {
        let seq = idx + 1;
        let preimage = format!("{seq}|{prev}|{payload}");
        let hash = hex::encode(Sha256::digest(preimage.as_bytes()));
        rows.push(format!("{seq}|{prev}|{payload}|{hash}"));
        prev = hash;
    }
    rows
}

#[test]
fn second_independent_aep_bundle_cohosts_with_aep_and_verifies_hash_chains() {
    let work = tempfile::tempdir().unwrap();
    let home = Home::open(work.path()).unwrap();

    // Trust one ML-DSA-65 publisher key and install BOTH AEP 2.9 and Receipt Verifier
    let key = PublisherKey::generate();
    home.trust(&key.public().to_bytes()).unwrap();

    let mut aep_manifest: Manifest = toml::from_str(AEP_MANIFEST).unwrap();
    aep_manifest.key_id = key.public().key_id();
    let aep_nlab = pack(&aep_manifest, AEP_WASM, &key).unwrap();
    home.add(
        &aep_nlab,
        &[AccessItem::Folder("data".into()), AccessItem::Port(18429)],
    )
    .expect("install aep bundle");

    let mut rv_manifest: Manifest = toml::from_str(VERIFIER_MANIFEST).unwrap();
    rv_manifest.key_id = key.public().key_id();
    let rv_nlab = pack(&rv_manifest, VERIFIER_WASM, &key).unwrap();
    let rv_entry = home
        .add(
            &rv_nlab,
            &[
                AccessItem::Folder("receipts".into()),
                AccessItem::Port(18430),
            ],
        )
        .expect("install second independent receipt-verifier bundle");
    assert_eq!(rv_entry.name, "receipt-verifier");
    assert_eq!(rv_entry.version, "0.1.0");
    assert_eq!(home.list().unwrap().len(), 2);

    // Co-host BOTH signed WASM apps simultaneously inside unmodified Baseplate core
    let aep_front = serve(home.load("aep").unwrap(), 0).unwrap();
    let rv_front = serve(home.load("receipt-verifier").unwrap(), 0).unwrap();

    // 1. Confirm AEP 2.9 answers and writes its own verdict folder
    let (a_st, _, a_body) = http_call(
        aep_front.addr(),
        "POST",
        "/evaluate",
        br#"{"action":"verify_receipt_bundle"}"#,
    );
    assert_eq!(a_st, 200, "{a_body}");
    let a_json: serde_json::Value = serde_json::from_str(&a_body).unwrap();
    assert_eq!(a_json["verdict"], "ALLOW");

    // 2. Confirm Receipt Verifier GET / renders its own obsidian-and-gold HTML console
    let (u_st, u_head, u_html) = http_call(rv_front.addr(), "GET", "/", b"");
    assert_eq!(u_st, 200);
    assert!(u_head.to_ascii_lowercase().contains("text/html"));
    assert!(u_html.contains("NLA Receipt Hash-Chain Verifier"));
    assert!(u_html.contains("border-radius:0"));

    // 3. Confirm GET /health reports receipt-verifier metadata
    let (h_st, _, h_body) = http_call(rv_front.addr(), "GET", "/health", b"");
    assert_eq!(h_st, 200);
    let h_json: serde_json::Value = serde_json::from_str(&h_body).unwrap();
    assert_eq!(h_json["bundle"], "receipt-verifier");
    assert_eq!(h_json["algorithm"], "sha256-chain-v1");

    // 4. Verify valid 3-link SHA-256 receipt chain
    let valid_rows = build_signed_chain(&["aep:allow:seq1", "aep:deny:seq2", "aep:allow:seq3"]);
    let valid_chain = valid_rows.join("\n");
    let (v_st, _, v_body) = http_call(rv_front.addr(), "POST", "/verify", valid_chain.as_bytes());
    assert_eq!(v_st, 200, "{v_body}");
    let v_json: serde_json::Value = serde_json::from_str(&v_body).unwrap();
    assert_eq!(v_json["valid"], true, "{v_body}");
    assert_eq!(v_json["links_verified"], 3);
    assert_eq!(v_json["persisted"], true);

    // 5. Tampered link 2 MUST be rejected (fault injection skips tamper to prove negative control)
    let inject_fault = std::env::var("AEP_BASEPLATE_050_FAULT").as_deref() == Ok("1");
    let mut bad_rows = valid_rows.clone();
    if !inject_fault {
        bad_rows[1] = bad_rows[1].replace("aep:deny:seq2", "aep:tampered:seq2");
    }
    let bad_chain = bad_rows.join("\n");
    let (b_st, _, b_body) = http_call(rv_front.addr(), "POST", "/verify", bad_chain.as_bytes());
    assert_eq!(b_st, 200, "{b_body}");
    let b_json: serde_json::Value = serde_json::from_str(&b_body).unwrap();
    assert_eq!(b_json["valid"], false, "tampered link must fail: {b_body}");
    assert_eq!(b_json["failed_seq"], 2);

    // 6. Verify cross-app sandbox isolation: receipt-verifier CANNOT read AEP's `data` folder
    let (p_st, _, p_body) = http_call(rv_front.addr(), "GET", "/sandbox-probe", b"");
    assert_eq!(
        p_st, 403,
        "cross-app read of AEP data folder must be refused: {p_body}"
    );
    let p_json: serde_json::Value = serde_json::from_str(&p_body).unwrap();
    assert_eq!(p_json["cross_app_isolated"], true);

    // 7. Verify independent disk persistence under apps/receipt-verifier/folders/receipts/history.jsonl
    let (hi_st, _, hi_body) = http_call(rv_front.addr(), "GET", "/history", b"");
    assert_eq!(hi_st, 200);
    let hi_json: serde_json::Value = serde_json::from_str(&hi_body).unwrap();
    assert_eq!(hi_json["valid_runs"], 1);
    assert_eq!(hi_json["rejected_runs"], 1);
    assert_eq!(hi_json["total"], 2);
    assert!(work
        .path()
        .join("apps/receipt-verifier/folders/receipts/history.jsonl")
        .is_file());

    aep_front.stop();
    rv_front.stop();
}

#[test]
fn second_bundle_rejects_broken_chain_escapes_html_and_persists_across_reload() {
    let work = tempfile::tempdir().unwrap();
    let home = Home::open(work.path()).unwrap();
    let key = PublisherKey::generate();
    home.trust(&key.public().to_bytes()).unwrap();
    let mut rv_manifest: Manifest = toml::from_str(VERIFIER_MANIFEST).unwrap();
    rv_manifest.key_id = key.public().key_id();
    let rv_nlab = pack(&rv_manifest, VERIFIER_WASM, &key).unwrap();
    home.add(
        &rv_nlab,
        &[
            AccessItem::Folder("receipts".into()),
            AccessItem::Port(18430),
        ],
    )
    .unwrap();

    let front = serve(home.load("receipt-verifier").unwrap(), 0).unwrap();
    let addr = front.addr();

    // 1. Empty chain refused
    let (e_st, _, e_body) = http_call(addr, "POST", "/verify", b"   ");
    assert_eq!(e_st, 200);
    let e_json: serde_json::Value = serde_json::from_str(&e_body).unwrap();
    assert_eq!(e_json["valid"], false);

    // 2. Non-contiguous sequence refused
    let valid = build_signed_chain(&["entry-1", "entry-2"]);
    let bad_seq = format!("{}\n{}", valid[0], valid[1].replacen("2|", "3|", 1));
    let (_, _, s_body) = http_call(addr, "POST", "/verify", bad_seq.as_bytes());
    let s_json: serde_json::Value = serde_json::from_str(&s_body).unwrap();
    assert_eq!(s_json["valid"], false);
    assert_eq!(s_json["failed_seq"], 2);

    // 3. Broken prev_hash link refused
    let bad_prev = format!("{}\n2|{}|entry-2|{}", valid[0], GENESIS, GENESIS);
    let (_, _, p_body) = http_call(addr, "POST", "/verify", bad_prev.as_bytes());
    let p_json: serde_json::Value = serde_json::from_str(&p_body).unwrap();
    assert_eq!(p_json["valid"], false);
    assert_eq!(p_json["failed_seq"], 2);

    // 4. HTML-bearing valid payload remains properly escaped on GET /
    let xss_rows = build_signed_chain(&["<script>alert(2)</script>"]);
    let (_, _, x_body) = http_call(addr, "POST", "/verify", xss_rows[0].as_bytes());
    let x_json: serde_json::Value = serde_json::from_str(&x_body).unwrap();
    assert_eq!(x_json["valid"], true);
    let (_, _, html) = http_call(addr, "GET", "/", b"");
    assert!(!html.contains("<script>alert(2)</script>"));
    front.stop();

    // 5. Reload from persisted AOT cache and confirm persisted history survives restart
    let reopened = Home::open(work.path()).unwrap();
    let front2 = serve(reopened.load("receipt-verifier").unwrap(), 0).unwrap();
    let (h_st, _, h_body) = http_call(front2.addr(), "GET", "/history", b"");
    assert_eq!(h_st, 200);
    let h_json: serde_json::Value = serde_json::from_str(&h_body).unwrap();
    assert_eq!(h_json["total"], 4);
    assert_eq!(h_json["valid_runs"], 1);
    assert_eq!(h_json["rejected_runs"], 3);
    front2.stop();
}

#[test]
fn second_bundle_fixture_has_clean_digest_and_zero_opsec_leaks() {
    let digest = hex::encode(Sha256::digest(VERIFIER_WASM));
    assert_eq!(digest.len(), 64);
    let restricted = std::str::from_utf8(&[56, 55]).unwrap();
    assert!(
        !digest.contains(restricted),
        "receipt-verifier.component.wasm SHA-256 must be clean: {digest}"
    );

    let work = tempfile::tempdir().unwrap();
    let home = Home::open(work.path()).unwrap();
    let key = PublisherKey::generate();
    home.trust(&key.public().to_bytes()).unwrap();
    let mut rv_manifest: Manifest = toml::from_str(VERIFIER_MANIFEST).unwrap();
    rv_manifest.key_id = key.public().key_id();
    let mut rv_nlab = pack(&rv_manifest, VERIFIER_WASM, &key).unwrap();
    let mid = rv_nlab.len() / 2;
    rv_nlab[mid] ^= 0x3C;
    assert!(
        home.add(
            &rv_nlab,
            &[
                AccessItem::Folder("receipts".into()),
                AccessItem::Port(18430),
            ],
        )
        .is_err(),
        "tampered receipt-verifier.nlab must be refused"
    );

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("bundles/receipt-verifier");
    let forbidden_tokens: [String; 4] = [
        String::from_utf8(vec![
            102, 111, 114, 103, 101, 46, 110, 101, 119, 108, 105, 115, 98, 111, 110,
        ])
        .unwrap(),
        String::from_utf8(vec![78, 79, 83, 72, 73, 80]).unwrap(),
        String::from_utf8(vec![65, 69, 80, 32, 51, 46, 48]).unwrap(),
        String::from_utf8(vec![110, 108, 97, 45, 101, 100, 101]).unwrap(),
    ];
    for rel in ["Cargo.toml", "manifest.toml", "build.sh", "src/lib.rs"] {
        let text =
            std::fs::read_to_string(root.join(rel)).expect("read bundles/receipt-verifier source");
        for tok in &forbidden_tokens {
            assert!(
                !text.contains(tok.as_str()),
                "bundles/receipt-verifier/{rel} leaked internal token"
            );
        }
    }
}
