//! End-to-end integration tests wiring live Wasmtime PAM cartridges into
//! `AEP-COSHELL-BASIC` freeze/resume, `aep-caw-egress` PAM egress enforcement
//! and headless `aep-coshell` CLI subcommands (`unlock`, `renew`, `seats`, `status`).

#![forbid(unsafe_code)]

use aep_cartridge_dock::{
    vending_biscuit_authority_canonical_bytes, verify_vending_biscuit_v2_offline, CartridgeDock,
    VendingBiscuitAuthority, VendingBiscuitToken, WasmtimePamCartridge, WasmtimePamLimits,
    CART_V2_MAGIC, FA_PAM_SKU, HEADER_ACTIVATION_CODE, PAM_ENTITLEMENT_REQUIRED_CODE,
    REQUIRED_FORENSIC_TABLE_BYTES, VENDING_BISCUIT_FORMAT_V2,
};
use aep_caw_egress::{EgressProxy, PamEgressHook, ProxyConfig, Resolver};
use aep_caw_policy::route::{PlanRoute, Scheme};
use aep_coshell::caw::{approval_transcript, ocap_lease_transcript, SignedOcapLease};
use aep_coshell::cell::{CellManager, SpawnOptions};
use aep_coshell::pam_hook::{
    freeze_cell_with_pam_verdict, resume_cell_with_pam_verdict, CoshellPamEgressHook,
};
use aep_lattice_crypto::v2::{encode_canonical_aad, seal_v2, CartridgeKeyAad};
use aep_lattice_crypto::{
    generate_sign_keypair, kem_fingerprint, mldsa65_sign_detached, SignKeypair,
};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener};
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const BIN: &str = env!("CARGO_BIN_EXE_aep-coshell");
const NOW_BASE: i64 = 1_797_850_000;

fn now_unix_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(NOW_BASE)
}

fn compile_verdict_pam_wasm(verdict_code: i32) -> TestResult<Vec<u8>> {
    let wat_src = format!(
        r#"
(module
  (func (export "pam_fa_has_onnx_weights") (result i32) (i32.const 0))
  (func (export "pam_fa_has_wasi_io") (result i32) (i32.const 0))
  (func (export "pam_fa_edition_code") (result i32) (i32.const 29))
  (func (export "pam_fa_forensic_table_bytes") (result i32) (i32.const 4096))
  (func (export "pam_evaluate_verb") (param i32 i32) (result i32)
    (i32.const {verdict_code})
  )
)
"#
    );
    Ok(wat::parse_str(&wat_src)?)
}

fn mount_live_pam_dock(
    mint_sign: &SignKeypair,
    node_did: &str,
    verdict_code: i32,
    issued_at: i64,
    expires_at: i64,
) -> TestResult<Arc<Mutex<CartridgeDock>>> {
    let wasm = compile_verdict_pam_wasm(verdict_code)?;
    let adapter =
        WasmtimePamCartridge::from_wasm_bytes(FA_PAM_SKU, &wasm, WasmtimePamLimits::default())?;
    let forensic = vec![0x77u8; REQUIRED_FORENSIC_TABLE_BYTES];
    let forensic_sha = hex::encode(Sha256::digest(&forensic));
    let auth = VendingBiscuitAuthority {
        lease_id: String::from("lease-coshell-01"),
        licence_id: String::from("lic-coshell-01"),
        node_did: node_did.to_string(),
        cartridge_id: String::from(FA_PAM_SKU),
        epoch_id: 1,
        seat_slot: 1,
        max_active_nodes: 4,
        forensic_table_sha256: forensic_sha,
        issued_at,
        expires_at,
        digest_salt: 0,
        holder_attenuation_pk_hex: None,
        facts: vec![String::from("licence(\"lic-coshell-01\")")],
        checks: vec![format!("check if time($t), $t <= {expires_at}")],
    };
    let canon = vending_biscuit_authority_canonical_bytes(&auth);
    let sig = mldsa65_sign_detached(&canon, mint_sign)?;
    let token = VendingBiscuitToken {
        format: String::from(VENDING_BISCUIT_FORMAT_V2),
        authority: auth,
        canonical_payload_sha256: hex::encode(Sha256::digest(&canon)),
        authority_sig_hex: hex::encode(sig),
        blocks: Vec::new(),
    };
    let biscuit_b64 = B64_URL.encode(serde_json::to_vec(&token)?);
    let mint_pk_hex = hex::encode(&mint_sign.public);
    let verified = verify_vending_biscuit_v2_offline(
        &biscuit_b64,
        std::slice::from_ref(&mint_pk_hex),
        node_did,
        FA_PAM_SKU,
        issued_at + 10,
        None,
        PAM_ENTITLEMENT_REQUIRED_CODE,
    )?;
    let mut dock = CartridgeDock::new(node_did)
        .with_fa_commercial_skus()
        .with_trusted_issuer(mint_pk_hex);
    dock.mount_pam_vending_v2(biscuit_b64, verified, Box::new(adapter));
    Ok(Arc::new(Mutex::new(dock)))
}

struct FixedResolver(SocketAddr);
impl Resolver for FixedResolver {
    fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<SocketAddr>, String> {
        Ok(vec![self.0])
    }
}

#[test]
fn live_wasmtime_pam_gates_coshell_freeze_resume_and_caw_egress() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let state_dir = tmp.path().join("coshell-state");
    let ws_dir = tmp.path().join("workspace");
    std::fs::create_dir_all(&ws_dir)?;
    std::fs::write(ws_dir.join("notes.txt"), b"hello aep 2.9")?;

    let approver = generate_sign_keypair();
    let ocap_issuer = generate_sign_keypair();
    let mgr = CellManager::new(&state_dir).with_verifying_keys(
        hex::encode(&approver.public),
        hex::encode(&ocap_issuer.public),
    );
    let _cell = mgr.spawn(SpawnOptions {
        cell_id: String::from("cell-pam-01"),
        agent_id: String::from("agent-pam-01"),
        caw_profile: String::from("default"),
        workspace: ws_dir,
        workspace_lane: None,
        caw_data_dir: None,
        caw_vars: Vec::new(),
    })?;

    let mint_sign = generate_sign_keypair();
    let node_did = "did:aep:node-coshell-pam";
    let diff_sha = "ab".repeat(32);

    // 1. Unlicensed empty dock refuses freeze with aep.pam.entitlement_required.
    let empty_dock = Arc::new(Mutex::new(
        CartridgeDock::new(node_did).with_fa_commercial_skus(),
    ));
    let unlic_err = freeze_cell_with_pam_verdict(
        &mgr,
        &empty_dock,
        "cell-pam-01",
        "cp-1",
        "did:aep:agent-pam-01",
        "shell:exec",
        "escalate check",
        &diff_sha,
        300,
        NOW_BASE + 10,
    )
    .err()
    .ok_or("expected unlicensed freeze refusal")?;
    assert!(unlic_err
        .to_string()
        .contains(PAM_ENTITLEMENT_REQUIRED_CODE));

    // 2. Licensed Wasmtime PAM (verdict=1 allow) admits freeze and resume cleanly.
    let allow_dock = mount_live_pam_dock(&mint_sign, node_did, 1, NOW_BASE, NOW_BASE + 86_400)?;
    let frozen = freeze_cell_with_pam_verdict(
        &mgr,
        &allow_dock,
        "cell-pam-01",
        "cp-1",
        "did:aep:agent-pam-01",
        "shell:exec",
        "escalate check",
        &diff_sha,
        300,
        NOW_BASE + 30,
    )?;
    assert_eq!(frozen.pam_response.verdict, "allow");

    let approval_sig = hex::encode(mldsa65_sign_detached(
        &approval_transcript(
            "cell-pam-01",
            "cp-1",
            &diff_sha,
            frozen.checkpoint.expires_at_unix,
        ),
        &approver,
    )?);
    let lease_exp = (NOW_BASE + 3600) as u64;
    let ocap_lease = SignedOcapLease {
        lease_id: String::from("ocap-pam-0001"),
        signature_hex: hex::encode(mldsa65_sign_detached(
            &ocap_lease_transcript("cell-pam-01", "cp-1", "ocap-pam-0001", lease_exp),
            &ocap_issuer,
        )?),
        expires_at_unix: lease_exp,
    };

    let resumed = resume_cell_with_pam_verdict(
        &mgr,
        &allow_dock,
        "cell-pam-01",
        "cp-1",
        "did:aep:agent-pam-01",
        &approval_sig,
        &diff_sha,
        &ocap_lease,
        NOW_BASE + 40,
    )?;
    assert_eq!(resumed.pam_response.verdict, "allow");

    // 3. Freeze again and invoke resume with a DENY Wasmtime PAM cartridge -> auto-rollback + error.
    let frozen2 = freeze_cell_with_pam_verdict(
        &mgr,
        &allow_dock,
        "cell-pam-01",
        "cp-2",
        "did:aep:agent-pam-01",
        "shell:exec",
        "escalate check 2",
        &diff_sha,
        300,
        NOW_BASE + 50,
    )?;
    let approval_sig2 = hex::encode(mldsa65_sign_detached(
        &approval_transcript(
            "cell-pam-01",
            "cp-2",
            &diff_sha,
            frozen2.checkpoint.expires_at_unix,
        ),
        &approver,
    )?);
    let ocap_lease2 = SignedOcapLease {
        lease_id: String::from("ocap-pam-0002"),
        signature_hex: hex::encode(mldsa65_sign_detached(
            &ocap_lease_transcript("cell-pam-01", "cp-2", "ocap-pam-0002", lease_exp),
            &ocap_issuer,
        )?),
        expires_at_unix: lease_exp,
    };
    let deny_dock = mount_live_pam_dock(&mint_sign, node_did, 0, NOW_BASE, NOW_BASE + 86_400)?;
    let deny_err = resume_cell_with_pam_verdict(
        &mgr,
        &deny_dock,
        "cell-pam-01",
        "cp-2",
        "did:aep:agent-pam-01",
        &approval_sig2,
        &diff_sha,
        &ocap_lease2,
        NOW_BASE + 60,
    )
    .err()
    .ok_or("expected PAM deny resume refusal")?;
    assert!(deny_err.to_string().contains("refused resume"));

    // 4. Live CoshellPamEgressHook mounted into real aep_caw_egress::EgressProxy.
    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let up_addr = upstream.local_addr()?;
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&upstream_hits);
    let _up_thread = std::thread::spawn(move || {
        for stream in upstream.incoming().flatten() {
            hits_clone.fetch_add(1, Ordering::SeqCst);
            let mut s = stream;
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf);
            let _ =
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            let _ = s.shutdown(Shutdown::Both);
        }
    });

    let route = PlanRoute {
        name: String::from("api"),
        scheme: Scheme::Http,
        host: String::from("api.allowed.test"),
        port: up_addr.port(),
        allow: true,
    };

    let ask_egress = |sock: &std::path::Path| -> TestResult<String> {
        let mut client = UnixStream::connect(sock)?;
        let req = format!(
            "GET http://api.allowed.test:{}/v1 HTTP/1.1\r\nHost: api.allowed.test\r\n\r\n",
            up_addr.port()
        );
        client.write_all(req.as_bytes())?;
        client.shutdown(Shutdown::Write)?;
        let mut out = String::new();
        let _ = client.read_to_string(&mut out);
        Ok(out)
    };

    // 4A. Entitled Wasmtime PAM allow -> forwards to upstream (hits: 0 -> 1).
    let sock_allow = tmp.path().join("egress-allow.sock");
    let hook_allow = Arc::new(
        CoshellPamEgressHook::new(
            Arc::clone(&allow_dock),
            "cell-pam-01",
            "did:aep:agent-pam-01",
            "aa".repeat(32),
        )
        .with_fixed_clock(NOW_BASE + 100),
    );
    let mut cfg_allow = ProxyConfig::new(vec![route.clone()])
        .with_pam_verdict_hook(hook_allow as Arc<dyn PamEgressHook>);
    cfg_allow.resolver = Arc::new(FixedResolver(up_addr));
    cfg_allow.address_policy.allow_loopback = true;
    cfg_allow.idle_timeout = Duration::from_secs(2);
    let proxy_allow = EgressProxy::start(&sock_allow, cfg_allow)?;
    let reply_allow = ask_egress(&sock_allow)?;
    assert!(reply_allow.starts_with("HTTP/1.1 200 OK"), "{reply_allow}");
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);
    let _ = proxy_allow.finish();

    // 4B. PAM deny verdict -> HTTP 403 pam-denied with 0 additional upstream hits.
    let sock_deny = tmp.path().join("egress-deny.sock");
    let hook_deny = Arc::new(
        CoshellPamEgressHook::new(
            Arc::clone(&deny_dock),
            "cell-pam-01",
            "did:aep:agent-pam-01",
            "aa".repeat(32),
        )
        .with_fixed_clock(NOW_BASE + 100),
    );
    let mut cfg_deny = ProxyConfig::new(vec![route.clone()])
        .with_pam_verdict_hook(hook_deny as Arc<dyn PamEgressHook>);
    cfg_deny.resolver = Arc::new(FixedResolver(up_addr));
    cfg_deny.address_policy.allow_loopback = true;
    cfg_deny.idle_timeout = Duration::from_secs(2);
    let proxy_deny = EgressProxy::start(&sock_deny, cfg_deny)?;
    let reply_deny = ask_egress(&sock_deny)?;
    assert!(
        reply_deny.starts_with("HTTP/1.1 403 Forbidden"),
        "{reply_deny}"
    );
    assert!(reply_deny.contains("pam-denied"), "{reply_deny}");
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);
    let _ = proxy_deny.finish();

    // 4C. Revoked / expired lease -> HTTP 403 carrying aep.pam.entitlement_required with 0 hits.
    if let Ok(mut g) = allow_dock.lock() {
        g.revoke_mounted_pam_lease();
    }
    let sock_rev = tmp.path().join("egress-rev.sock");
    let hook_rev = Arc::new(
        CoshellPamEgressHook::new(
            Arc::clone(&allow_dock),
            "cell-pam-01",
            "did:aep:agent-pam-01",
            "aa".repeat(32),
        )
        .with_fixed_clock(NOW_BASE + 100),
    );
    let mut cfg_rev =
        ProxyConfig::new(vec![route]).with_pam_verdict_hook(hook_rev as Arc<dyn PamEgressHook>);
    cfg_rev.resolver = Arc::new(FixedResolver(up_addr));
    cfg_rev.address_policy.allow_loopback = true;
    cfg_rev.idle_timeout = Duration::from_secs(2);
    let proxy_rev = EgressProxy::start(&sock_rev, cfg_rev)?;
    let reply_rev = ask_egress(&sock_rev)?;
    assert!(
        reply_rev.starts_with("HTTP/1.1 403 Forbidden"),
        "{reply_rev}"
    );
    assert!(
        reply_rev.contains(PAM_ENTITLEMENT_REQUIRED_CODE),
        "{reply_rev}"
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);
    let _ = proxy_rev.finish();

    Ok(())
}

struct MockCoshellMint {
    sign: SignKeypair,
    base_url: String,
    wasm: Vec<u8>,
    blob: Mutex<Vec<u8>>,
}

async fn handle_coshell_unlock(
    State(state): State<Arc<MockCoshellMint>>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    if body.get("activation_code").and_then(Value::as_str) != Some("AEP-COSHELL-CODE-01") {
        return (StatusCode::FORBIDDEN, Json(json!({ "ok": false })));
    }
    let node_did = body.get("node_did").and_then(Value::as_str).unwrap_or("");
    let cartridge_id = body
        .get("cartridge_id")
        .and_then(Value::as_str)
        .unwrap_or(FA_PAM_SKU);
    let Ok(kem_pub) = hex::decode(
        body.get("node_kem_public_hex")
            .and_then(Value::as_str)
            .unwrap_or(""),
    ) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "ok": false })));
    };
    let mck = [0x61u8; 32];
    let nonce_bytes = [0x14u8; 12];
    let plaintext_sha = hex::encode(Sha256::digest(&state.wasm));
    let cart_aad = encode_canonical_aad(&[
        b"aep-cart-v2",
        cartridge_id.as_bytes(),
        b"2.9.0",
        &1u64.to_be_bytes(),
        plaintext_sha.as_bytes(),
    ]);
    let aad_sha = hex::encode(Sha256::digest(&cart_aad));
    let Ok(cipher) = Aes256Gcm::new_from_slice(&mck) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false })),
        );
    };
    let Ok(ct) = cipher.encrypt(
        Nonce::from_slice(&nonce_bytes),
        Payload {
            msg: &state.wasm,
            aad: &cart_aad,
        },
    ) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false })),
        );
    };
    let header_bytes = serde_json::to_vec(&json!({
        "format": "aep-cart-v2",
        "cartridge_id": cartridge_id,
        "version": "2.9.0",
        "epoch_id": 1,
        "plaintext_sha256": plaintext_sha,
        "nonce_hex": hex::encode(nonce_bytes),
        "aad_sha256": aad_sha,
    }))
    .unwrap_or_default();
    let mut blob = Vec::with_capacity(12 + header_bytes.len() + ct.len());
    blob.extend_from_slice(CART_V2_MAGIC);
    blob.extend_from_slice(&(header_bytes.len() as u32).to_be_bytes());
    blob.extend_from_slice(&header_bytes);
    blob.extend_from_slice(&ct);
    let blob_sha = hex::encode(Sha256::digest(&blob));
    if let Ok(mut g) = state.blob.lock() {
        *g = blob;
    }

    let key_fp = kem_fingerprint(&kem_pub);
    let cap_aad = CartridgeKeyAad {
        cartridge_id,
        epoch_id: 1,
        node_did,
        licence_id: "lic-coshell-cli-01",
        key_fingerprint: &key_fp,
    }
    .to_canonical_bytes();
    let Ok(wrapped_mck) = seal_v2(&mck, &kem_pub, &state.sign, &cap_aad) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false })),
        );
    };
    let forensic = vec![0x99u8; REQUIRED_FORENSIC_TABLE_BYTES];
    let forensic_sha = hex::encode(Sha256::digest(&forensic));
    let now = now_unix_i64();
    let expires_at = now + 30 * 24 * 60 * 60;
    let auth = VendingBiscuitAuthority {
        lease_id: String::from("lease-coshell-cli-01"),
        licence_id: String::from("lic-coshell-cli-01"),
        node_did: node_did.to_string(),
        cartridge_id: cartridge_id.to_string(),
        epoch_id: 1,
        seat_slot: 1,
        max_active_nodes: 4,
        forensic_table_sha256: forensic_sha.clone(),
        issued_at: now - 30,
        expires_at,
        digest_salt: 0,
        holder_attenuation_pk_hex: None,
        facts: vec![String::from("licence(\"lic-coshell-cli-01\")")],
        checks: vec![format!("check if time($t), $t <= {expires_at}")],
    };
    let canon = vending_biscuit_authority_canonical_bytes(&auth);
    let Ok(sig) = mldsa65_sign_detached(&canon, &state.sign) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false })),
        );
    };
    let token = VendingBiscuitToken {
        format: String::from(VENDING_BISCUIT_FORMAT_V2),
        authority: auth,
        canonical_payload_sha256: hex::encode(Sha256::digest(&canon)),
        authority_sig_hex: hex::encode(sig),
        blocks: Vec::new(),
    };
    let biscuit_lease = B64_URL.encode(serde_json::to_vec(&token).unwrap_or_default());
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "licence_id": "lic-coshell-cli-01",
            "cartridge_id": cartridge_id,
            "version": "2.9.0",
            "epoch_id": 1,
            "seat_slot": 1,
            "active_nodes": 1,
            "max_active_nodes": 4,
            "wrapped_mck": wrapped_mck,
            "biscuit_lease": biscuit_lease,
            "lease_expires_at": expires_at,
            "forensic_table_b64": B64_STD.encode(&forensic),
            "forensic_table_sha256": forensic_sha,
            "r2_download_url": format!("{}/v1/r2/download", state.base_url),
            "r2_key": "cart0",
            "ciphertext_sha256": blob_sha,
            "mint_public_key_hex": hex::encode(&state.sign.public),
        })),
    )
}

async fn handle_coshell_seats(headers: HeaderMap) -> impl IntoResponse {
    if headers
        .get(HEADER_ACTIVATION_CODE)
        .and_then(|v| v.to_str().ok())
        != Some("AEP-COSHELL-CODE-01")
    {
        return (StatusCode::FORBIDDEN, Json(json!({ "ok": false })));
    }
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "licence_id": "lic-coshell-cli-01",
            "status": "active",
            "active_nodes": 1,
            "max_active_nodes": 4,
            "activations": []
        })),
    )
}

async fn handle_coshell_r2(State(state): State<Arc<MockCoshellMint>>) -> impl IntoResponse {
    let bytes = state.blob.lock().map(|g| g.clone()).unwrap_or_default();
    (StatusCode::OK, bytes)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn coshell_cli_headless_unlock_renew_seats_and_status() -> TestResult {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_url = format!("http://{addr}");
    let wasm = compile_verdict_pam_wasm(1)?;
    let state = Arc::new(MockCoshellMint {
        sign: generate_sign_keypair(),
        base_url: base_url.clone(),
        wasm,
        blob: Mutex::new(Vec::new()),
    });
    let mint_pk_hex = hex::encode(&state.sign.public);
    let app = Router::new()
        .route("/v1/unlock", post(handle_coshell_unlock))
        .route("/v1/seats", get(handle_coshell_seats))
        .route("/v1/r2/download", get(handle_coshell_r2))
        .with_state(Arc::clone(&state));
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tmp = tempfile::tempdir()?;
    let state_str = tmp.path().to_string_lossy().to_string();

    // 1. Pre-unlock status reports entitled=false + aep.pam.entitlement_required.
    let pre = Command::new(BIN)
        .args(["status", "--state", &state_str, "--cartridge"])
        .output()?;
    assert!(
        pre.status.success(),
        "pre stderr: {}",
        String::from_utf8_lossy(&pre.stderr)
    );
    let pre_json: Value = serde_json::from_slice(&pre.stdout)?;
    assert_eq!(pre_json["entitled"], json!(false));
    assert_eq!(pre_json["error_code"], json!(PAM_ENTITLEMENT_REQUIRED_CODE));

    // 2. aep-coshell unlock
    let unlock = Command::new(BIN)
        .args([
            "unlock",
            "--state",
            &state_str,
            "--api-url",
            &base_url,
            "--activation-code",
            "AEP-COSHELL-CODE-01",
            "--issuer-pubkey-hex",
            &mint_pk_hex,
            "--allow-loopback-http",
        ])
        .output()?;
    assert!(
        unlock.status.success(),
        "unlock stderr: {}",
        String::from_utf8_lossy(&unlock.stderr)
    );
    let unlock_json: Value = serde_json::from_slice(&unlock.stdout)?;
    assert_eq!(unlock_json["ok"], json!(true));
    assert_eq!(unlock_json["licence_id"], json!("lic-coshell-cli-01"));

    // 3. aep-coshell renew + seats + post-unlock status (entitled=true!)
    let renew = Command::new(BIN)
        .args([
            "renew",
            "--state",
            &state_str,
            "--api-url",
            &base_url,
            "--allow-loopback-http",
        ])
        .output()?;
    assert!(
        renew.status.success(),
        "renew stderr: {}",
        String::from_utf8_lossy(&renew.stderr)
    );

    let seats = Command::new(BIN)
        .args([
            "seats",
            "--state",
            &state_str,
            "--api-url",
            &base_url,
            "--allow-loopback-http",
        ])
        .output()?;
    assert!(
        seats.status.success(),
        "seats stderr: {}",
        String::from_utf8_lossy(&seats.stderr)
    );
    let seats_json: Value = serde_json::from_slice(&seats.stdout)?;
    assert_eq!(seats_json["active_nodes"], json!(1));

    let post = Command::new(BIN)
        .args(["status", "--state", &state_str, "--cartridge"])
        .output()?;
    assert!(post.status.success());
    let post_json: Value = serde_json::from_slice(&post.stdout)?;
    assert_eq!(post_json["entitled"], json!(true));
    assert_eq!(post_json["licence_id"], json!("lic-coshell-cli-01"));

    server.abort();
    Ok(())
}
