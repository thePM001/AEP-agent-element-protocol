//! End-to-end integration tests for headless `aep-base-node` CLI subcommands
//! (`unlock`, `renew`, `seats`, `status`) and live `DataDockState` Cartridge Dock
//! Wasmtime PAM invocation routes (`/v1/cartridges/status`, `/v1/cartridges/pam/invoke`)
//! operating without Baseplate.

#![forbid(unsafe_code)]

use aep_base_node::cartridge_runtime::LiveCartridgeRuntime;
use aep_base_node::data_dock::{build_router, DataDockConfig, DataDockState, DATA_KEY_HEADER};
use aep_base_node::{open_lattice_db, DockingRuntime};
use aep_cartridge_dock::{
    vending_biscuit_authority_canonical_bytes, vending_crl_canonical_bytes, DockPamRequest,
    PamDockVerb, RevocationEntry, SignedRevocationSnapshot, VendingBiscuitAuthority,
    VendingBiscuitToken, CART_V2_MAGIC, FA_PAM_SKU, HEADER_ACTIVATION_CODE,
    PAM_ENTITLEMENT_REQUIRED_CODE, REQUIRED_FORENSIC_TABLE_BYTES, VENDING_BISCUIT_FORMAT_V2,
};
use aep_lattice_crypto::v2::{encode_canonical_aad, seal_v2, CartridgeKeyAad};
use aep_lattice_crypto::{
    generate_sign_keypair, kem_fingerprint, mldsa65_sign_detached, SignKeypair,
};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tower::ServiceExt;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const BIN: &str = env!("CARGO_BIN_EXE_aep-base-node");
const TEST_DATA_KEY: &str = "k-headless-pam-dock-0123456789abcdef0123456789abcdef";

fn now_unix_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1_797_850_000)
}

fn compile_pam_wasm() -> TestResult<Vec<u8>> {
    let reply = r#"{"verdict":"allow","output":{"runtime":"headless-base-node","wasmtime":true}}"#;
    let escaped = reply.replace('\\', "\\\\").replace('"', "\\\"");
    let wat_src = format!(
        r#"
(module
  (memory (export "memory") 2 4)
  (data (i32.const 512) "{escaped}")
  (func (export "pam_fa_has_onnx_weights") (result i32) (i32.const 0))
  (func (export "pam_fa_has_wasi_io") (result i32) (i32.const 0))
  (func (export "pam_fa_edition_code") (result i32) (i32.const 29))
  (func (export "pam_fa_forensic_table_bytes") (result i32) (i32.const 4096))
  (func (export "pam_alloc") (param $len i32) (result i32) (i32.const 2048))
  (func (export "pam_invoke") (param $ptr i32) (param $len i32) (result i64)
    (i64.or (i64.shl (i64.const 512) (i64.const 32)) (i64.const {len}))
  )
)
"#,
        len = reply.len()
    );
    Ok(wat::parse_str(&wat_src)?)
}

struct MockMint {
    sign: SignKeypair,
    base_url: String,
    wasm: Vec<u8>,
    blob: Mutex<Vec<u8>>,
    crl_epoch: Mutex<u64>,
    revocations: Mutex<Vec<RevocationEntry>>,
}

async fn spawn_mock_mint(
    wasm: Vec<u8>,
) -> TestResult<(String, Arc<MockMint>, tokio::task::JoinHandle<()>)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_url = format!("http://{addr}");
    let state = Arc::new(MockMint {
        sign: generate_sign_keypair(),
        base_url: base_url.clone(),
        wasm,
        blob: Mutex::new(Vec::new()),
        crl_epoch: Mutex::new(1),
        revocations: Mutex::new(Vec::new()),
    });
    let app = Router::new()
        .route("/v1/unlock", post(handle_unlock))
        .route("/v1/seats", get(handle_seats))
        .route("/v1/r2/download", get(handle_r2))
        .route("/v1/revocations", get(handle_revocations))
        .with_state(Arc::clone(&state));
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((base_url, state, handle))
}

async fn handle_unlock(
    State(state): State<Arc<MockMint>>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let code = body
        .get("activation_code")
        .and_then(Value::as_str)
        .unwrap_or("");
    if code != "AEP-CLI-CODE-001" {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": "forbidden" })),
        );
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
    let mck = [0x33u8; 32];
    let nonce_bytes = [0x22u8; 12];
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
        licence_id: "lic-cli-001",
        key_fingerprint: &key_fp,
    }
    .to_canonical_bytes();
    let Ok(wrapped_mck) = seal_v2(&mck, &kem_pub, &state.sign, &cap_aad) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false })),
        );
    };
    let forensic = vec![0x5Au8; REQUIRED_FORENSIC_TABLE_BYTES];
    let forensic_sha = hex::encode(Sha256::digest(&forensic));
    let now = now_unix_i64();
    let expires_at = now + 30 * 24 * 60 * 60;
    let auth = VendingBiscuitAuthority {
        lease_id: String::from("lease-cli-001"),
        licence_id: String::from("lic-cli-001"),
        node_did: node_did.to_string(),
        cartridge_id: cartridge_id.to_string(),
        epoch_id: 1,
        seat_slot: 1,
        max_active_nodes: 4,
        forensic_table_sha256: forensic_sha.clone(),
        issued_at: now - 60,
        expires_at,
        digest_salt: 0,
        holder_attenuation_pk_hex: None,
        facts: vec![String::from("licence(\"lic-cli-001\")")],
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
            "licence_id": "lic-cli-001",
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

async fn handle_seats(headers: HeaderMap) -> impl IntoResponse {
    if headers
        .get(HEADER_ACTIVATION_CODE)
        .and_then(|v| v.to_str().ok())
        != Some("AEP-CLI-CODE-001")
    {
        return (StatusCode::FORBIDDEN, Json(json!({ "ok": false })));
    }
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "licence_id": "lic-cli-001",
            "status": "active",
            "active_nodes": 1,
            "max_active_nodes": 4,
            "activations": []
        })),
    )
}

async fn handle_r2(State(state): State<Arc<MockMint>>) -> impl IntoResponse {
    let bytes = state.blob.lock().map(|g| g.clone()).unwrap_or_default();
    (StatusCode::OK, bytes)
}

async fn handle_revocations(State(state): State<Arc<MockMint>>) -> impl IntoResponse {
    let epoch = state.crl_epoch.lock().map(|g| *g).unwrap_or(1);
    let revs = state
        .revocations
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    let mut snap = SignedRevocationSnapshot {
        ok: true,
        schema_id: String::from("gaplune.aep.fa.revocations.v1"),
        revocation_epoch: epoch,
        generated_at: now_unix_i64(),
        revocations: revs,
        crl_sha256: String::new(),
        mint_public_key_hex: hex::encode(&state.sign.public),
        signature_mldsa65_hex: String::new(),
    };
    let canon = vending_crl_canonical_bytes(&snap);
    snap.crl_sha256 = hex::encode(Sha256::digest(&canon));
    if let Ok(sig) = mldsa65_sign_detached(&canon, &state.sign) {
        snap.signature_mldsa65_hex = hex::encode(sig);
    }
    (StatusCode::OK, Json(json!(snap)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn headless_cli_unlock_renew_seats_status_and_live_data_dock_wasmtime_pam() -> TestResult {
    let wasm = compile_pam_wasm()?;
    let (base_url, state, server_handle) = spawn_mock_mint(wasm).await?;
    let mint_pk_hex = hex::encode(&state.sign.public);

    let tmp = tempfile::tempdir()?;
    let data_dir = tmp.path().join("aep-data");
    std::fs::create_dir_all(&data_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let data_dir_str = data_dir.to_string_lossy().to_string();

    // 1. Before unlock: aep-base-node status reports headless=true, baseplate_required=false, entitled=false.
    let status_pre = Command::new(BIN)
        .args(["status", "--data-dir", &data_dir_str])
        .output()?;
    assert!(
        status_pre.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&status_pre.stderr)
    );
    let status_pre_json: Value = serde_json::from_slice(&status_pre.stdout)?;
    assert_eq!(status_pre_json["headless"], json!(true));
    assert_eq!(status_pre_json["baseplate_required"], json!(false));

    // 2. Unlicensed Data Dock /v1/cartridges/pam/invoke returns HTTP 403 aep.pam.entitlement_required.
    std::fs::write(
        data_dir.join("lattice.yaml"),
        "actions:\n  root:ping:\n    category: system_event\n    parents: []\n    children: []\n    agent_permission: [\"*\"]\n",
    )?;
    let hub_ref = data_dir.join("gap").join("policies").join("reference");
    std::fs::create_dir_all(&hub_ref)?;
    std::fs::write(
        hub_ref.join("caw-test.gap"),
        "metadata:\n  wrap: caw\n  agent_permission:\n    - agent_id: AG-DOCK\n      action: root:ping\n",
    )?;
    let db_path = data_dir.join("aep-action-lattice.db");
    let conn = open_lattice_db(&db_path)?;
    let sock_base = data_dir.join("sockets").display().to_string();
    let dock_rt = Arc::new(DockingRuntime::with_data_dir(
        sock_base,
        conn,
        &[],
        &data_dir,
    )?);
    let dd_cfg = DataDockConfig {
        enabled: true,
        listen_host: String::from("127.0.0.1"),
        listen_port: 8413,
        api_key: Some(String::from(TEST_DATA_KEY)),
        key_source: aep_base_node::data_dock::KeySource::Env,
    };

    let unlic_cart = Arc::new(LiveCartridgeRuntime::load(&data_dir, now_unix_i64())?);
    let unlic_router = build_router(
        DataDockState::new(Arc::clone(&dock_rt), &dd_cfg, data_dir.clone(), false)
            .with_cartridge_runtime(unlic_cart),
    );
    let pam_req_body = serde_json::to_vec(&DockPamRequest {
        session_id: String::from("sess-dd-1"),
        agent_did: String::from("did:aep:agent-dd"),
        verb: PamDockVerb::OcapMintLease,
        policy_sha256: "cc".repeat(32),
        payload: json!({ "target": "egress" }),
    })?;
    let resp_unlic = unlic_router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/cartridges/pam/invoke")
                .header(DATA_KEY_HEADER, TEST_DATA_KEY)
                .header("content-type", "application/json")
                .body(Body::from(pam_req_body.clone()))?,
        )
        .await?;
    assert_eq!(resp_unlic.status(), StatusCode::FORBIDDEN);
    let body_unlic: Value =
        serde_json::from_slice(&axum::body::to_bytes(resp_unlic.into_body(), 1 << 20).await?)?;
    assert_eq!(body_unlic["error"], json!(PAM_ENTITLEMENT_REQUIRED_CODE));

    // 3. Subprocess CLI: aep-base-node unlock -> renew -> seats -> status!
    let unlock_out = Command::new(BIN)
        .args([
            "unlock",
            "--data-dir",
            &data_dir_str,
            "--api-url",
            &base_url,
            "--activation-code",
            "AEP-CLI-CODE-001",
            "--issuer-pubkey-hex",
            &mint_pk_hex,
            "--allow-loopback-http",
        ])
        .output()?;
    assert!(
        unlock_out.status.success(),
        "unlock stderr: {}",
        String::from_utf8_lossy(&unlock_out.stderr)
    );
    let unlock_json: Value = serde_json::from_slice(&unlock_out.stdout)?;
    assert_eq!(unlock_json["ok"], json!(true));
    assert_eq!(unlock_json["licence_id"], json!("lic-cli-001"));

    let renew_out = Command::new(BIN)
        .args([
            "renew",
            "--data-dir",
            &data_dir_str,
            "--api-url",
            &base_url,
            "--allow-loopback-http",
        ])
        .output()?;
    assert!(
        renew_out.status.success(),
        "renew stderr: {}",
        String::from_utf8_lossy(&renew_out.stderr)
    );

    let seats_out = Command::new(BIN)
        .args([
            "seats",
            "--data-dir",
            &data_dir_str,
            "--api-url",
            &base_url,
            "--allow-loopback-http",
        ])
        .output()?;
    assert!(
        seats_out.status.success(),
        "seats stderr: {}",
        String::from_utf8_lossy(&seats_out.stderr)
    );
    let seats_json: Value = serde_json::from_slice(&seats_out.stdout)?;
    assert_eq!(seats_json["active_nodes"], json!(1));

    // 4. Reload LiveCartridgeRuntime -> mounts decrypted Wasmtime PAM cartridge strictly in RAM
    //    and Data Dock POST /v1/cartridges/pam/invoke returns HTTP 200 live Wasmtime verdict!
    let live_cart = Arc::new(LiveCartridgeRuntime::load(&data_dir, now_unix_i64())?);
    let live_router = build_router(
        DataDockState::new(Arc::clone(&dock_rt), &dd_cfg, data_dir.clone(), false)
            .with_cartridge_runtime(Arc::clone(&live_cart)),
    );

    let resp_status = live_router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/cartridges/status")
                .header(DATA_KEY_HEADER, TEST_DATA_KEY)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp_status.status(), StatusCode::OK);
    let status_body: Value =
        serde_json::from_slice(&axum::body::to_bytes(resp_status.into_body(), 1 << 20).await?)?;
    assert_eq!(status_body["stored_pam_licence_id"], json!("lic-cli-001"));

    let resp_ok = live_router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/cartridges/pam/invoke")
                .header(DATA_KEY_HEADER, TEST_DATA_KEY)
                .header("content-type", "application/json")
                .body(Body::from(pam_req_body.clone()))?,
        )
        .await?;
    assert_eq!(resp_ok.status(), StatusCode::OK);
    let body_ok: Value =
        serde_json::from_slice(&axum::body::to_bytes(resp_ok.into_body(), 1 << 20).await?)?;
    assert_eq!(body_ok["ok"], json!(true));
    assert_eq!(body_ok["response"]["verdict"], json!("allow"));
    assert_eq!(body_ok["response"]["output"]["wasmtime"], json!(true));

    // 5. Revoking mounted PAM lease immediately switches Data Dock back to HTTP 403 aep.pam.entitlement_required.
    if let Ok(mut g) = live_cart.dock().lock() {
        g.revoke_mounted_pam_lease();
    }
    let resp_rev = live_router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/cartridges/pam/invoke")
                .header(DATA_KEY_HEADER, TEST_DATA_KEY)
                .header("content-type", "application/json")
                .body(Body::from(pam_req_body))?,
        )
        .await?;
    assert_eq!(resp_rev.status(), StatusCode::FORBIDDEN);
    let body_rev: Value =
        serde_json::from_slice(&axum::body::to_bytes(resp_rev.into_body(), 1 << 20).await?)?;
    assert_eq!(body_rev["error"], json!(PAM_ENTITLEMENT_REQUIRED_CODE));

    server_handle.abort();
    Ok(())
}
