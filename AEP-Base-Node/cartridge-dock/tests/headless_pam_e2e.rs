//! End-to-end and negative-control test suite for headless AEP 2.9 cartridge docking,
//! Wasmtime PAM execution without Baseplate, TLS-enforced Vending Mint HTTP client,
//! background 30-day lease auto-renewal (Stripe + x402 buyer spend firewall) and
//! atomic `O_NOFOLLOW` vault storage.

#![forbid(unsafe_code)]

use aep_cartridge_dock::{
    audit_pam_wasm_binary, validate_vending_url, vending_biscuit_authority_canonical_bytes,
    vending_crl_canonical_bytes, verify_vending_biscuit_v2_offline, CartridgeClientError,
    CartridgeDock, CartridgeRenewalScheduler, CartridgeVault, DockPamRequest, PamDockVerb,
    RenewalAuthMode, RenewalSchedulerConfig, RevocationEntry, SignedRevocationSnapshot,
    VendingBiscuitAuthority, VendingBiscuitToken, VendingMintClient, VendingMintClientConfig,
    WasmtimePamCartridge, WasmtimePamLimits, X402BuyerUnlockRequest, X402PaymentExecutor,
    X402RetryReply, X402SettledReply, ZeroizedSecretString, CART_V2_MAGIC, FA_PAM_SKU,
    HEADER_ACTIVATION_CODE, PAM_ENTITLEMENT_REQUIRED_CODE, REQUIRED_FORENSIC_TABLE_BYTES,
    VENDING_BISCUIT_FORMAT_V2,
};
use aep_economics::{
    EconomicsGapPolicy, MicroUsd, VelocityRule, X402BuyerPolicy, MAX_X402_V2_HEADER_BYTES,
    MAX_X402_V2_JSON_DEPTH,
};
use aep_lattice_crypto::v2::{
    encode_canonical_aad, seal_v2, CartridgeKeyAad, PQEncryptedCapsuleV2,
};
use aep_lattice_crypto::{
    generate_sign_keypair, kem_fingerprint, mldsa65_sign_detached, SignKeypair,
};
use aep_x402_airlock::buyer_firewall::RetryHttpReply;
use aep_x402_airlock::{
    AirlockError, BuyerFirewallConfig, BuyerSpendFsm, FirewallVerdict, InMemoryNonceLockStore,
    IsolatedPaymentSigner, NonceLockStore, PaymentRequiredEnvelope, PaymentResponseEnvelope,
    PaymentSignRequest, SecretSignBuffer, SignedPaymentPayload, X402V2Accept, X402V2Resource,
    HEADER_PAYMENT_REQUIRED, HEADER_PAYMENT_RESPONSE, HEADER_PAYMENT_SIGNATURE,
};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const BASE_NOW_UNIX: i64 = 1_797_850_000;
const THIRTY_DAYS_SECS: i64 = 30 * 24 * 60 * 60;

/// Pure sandboxed WAT module implementing the JSON linear-memory PAM ABI (`pam_alloc`, `pam_invoke`)
/// plus attestation exports (`pam_fa_has_onnx_weights`, `pam_fa_has_wasi_io`, `pam_fa_edition_code`,
/// `pam_fa_forensic_table_bytes`) with zero WASI imports.
fn compile_json_pam_wasm() -> TestResult<Vec<u8>> {
    let reply = r#"{"verdict":"allow","output":{"engine":"wasmtime-pam-test","isolated":true}}"#;
    let escaped = reply.replace('\\', "\\\\").replace('"', "\\\"");
    let wat_src = format!(
        r#"
(module
  (memory (export "memory") 2 4)
  (data (i32.const 1024) "{escaped}")
  (func (export "pam_fa_has_onnx_weights") (result i32) (i32.const 0))
  (func (export "pam_fa_has_wasi_io") (result i32) (i32.const 0))
  (func (export "pam_fa_edition_code") (result i32) (i32.const 29))
  (func (export "pam_fa_forensic_table_bytes") (result i32) (i32.const 4096))
  (func (export "pam_alloc") (param $len i32) (result i32)
    (i32.const 4096)
  )
  (func (export "pam_invoke") (param $ptr i32) (param $len i32) (result i64)
    (i64.or
      (i64.shl (i64.const 1024) (i64.const 32))
      (i64.const {len})
    )
  )
)
"#,
        len = reply.len()
    );
    Ok(wat::parse_str(&wat_src)?)
}

/// Pure sandboxed WAT module implementing compact numeric PAM ABI (`pam_evaluate_verb`).
fn compile_numeric_pam_wasm() -> TestResult<Vec<u8>> {
    let wat_src = r#"
(module
  (func (export "pam_fa_has_onnx_weights") (result i32) (i32.const 0))
  (func (export "pam_fa_has_wasi_io") (result i32) (i32.const 0))
  (func (export "pam_fa_edition_code") (result i32) (i32.const 29))
  (func (export "pam_fa_forensic_table_bytes") (result i32) (i32.const 4096))
  (func (export "pam_evaluate_verb") (param $verb i32) (param $plen i32) (result i32)
    ;; verb 5 (EscalateFreezeCheckpoint) -> 3 (freeze), verb 1 (OcapMintLease) -> 1 (allow), else 0 (deny)
    (if (result i32) (i32.eq (local.get $verb) (i32.const 5))
      (then (i32.const 3))
      (else
        (if (result i32) (i32.eq (local.get $verb) (i32.const 1))
          (then (i32.const 1))
          (else (i32.const 0))
        )
      )
    )
  )
)
"#;
    Ok(wat::parse_str(wat_src)?)
}

#[allow(clippy::too_many_arguments)]
fn pack_encrypted_cart_v2(
    cartridge_id: &str,
    version: &str,
    epoch_id: u64,
    wasm_bytes: &[u8],
    node_kem_public: &[u8],
    mint_sign: &SignKeypair,
    node_did: &str,
    licence_id: &str,
) -> TestResult<(Vec<u8>, PQEncryptedCapsuleV2, Vec<u8>)> {
    let mck = [0x42u8; 32];
    let nonce_bytes = [0x11u8; 12];
    let plaintext_sha256 = hex::encode(Sha256::digest(wasm_bytes));
    let cart_aad = encode_canonical_aad(&[
        b"aep-cart-v2",
        cartridge_id.as_bytes(),
        version.as_bytes(),
        &epoch_id.to_be_bytes(),
        plaintext_sha256.as_bytes(),
    ]);
    let aad_sha256 = hex::encode(Sha256::digest(&cart_aad));
    let cipher = Aes256Gcm::new_from_slice(&mck)?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: wasm_bytes,
                aad: &cart_aad,
            },
        )
        .map_err(|e| format!("aes-gcm encrypt failed: {e}"))?;

    let header = json!({
        "format": "aep-cart-v2",
        "cartridge_id": cartridge_id,
        "version": version,
        "epoch_id": epoch_id,
        "plaintext_sha256": plaintext_sha256,
        "nonce_hex": hex::encode(nonce_bytes),
        "aad_sha256": aad_sha256,
    });
    let header_bytes = serde_json::to_vec(&header)?;
    let mut blob = Vec::with_capacity(12 + header_bytes.len() + ciphertext.len());
    blob.extend_from_slice(CART_V2_MAGIC);
    blob.extend_from_slice(&(header_bytes.len() as u32).to_be_bytes());
    blob.extend_from_slice(&header_bytes);
    blob.extend_from_slice(&ciphertext);

    let key_fp = kem_fingerprint(node_kem_public);
    let capsule_aad = CartridgeKeyAad {
        cartridge_id,
        epoch_id,
        node_did,
        licence_id,
        key_fingerprint: &key_fp,
    }
    .to_canonical_bytes();
    let wrapped_mck = seal_v2(&mck, node_kem_public, mint_sign, &capsule_aad)?;
    let forensic_table = vec![0xA5u8; REQUIRED_FORENSIC_TABLE_BYTES];
    Ok((blob, wrapped_mck, forensic_table))
}

#[allow(clippy::too_many_arguments)]
fn mint_vending_biscuit_v2(
    mint_sign: &SignKeypair,
    lease_id: &str,
    licence_id: &str,
    node_did: &str,
    cartridge_id: &str,
    epoch_id: u64,
    seat_slot: u32,
    forensic_sha: &str,
    issued_at: i64,
    expires_at: i64,
) -> TestResult<String> {
    let authority = VendingBiscuitAuthority {
        lease_id: lease_id.to_string(),
        licence_id: licence_id.to_string(),
        node_did: node_did.to_string(),
        cartridge_id: cartridge_id.to_string(),
        epoch_id,
        seat_slot,
        max_active_nodes: 4,
        forensic_table_sha256: forensic_sha.to_string(),
        issued_at,
        expires_at,
        digest_salt: 0,
        holder_attenuation_pk_hex: None,
        facts: vec![
            format!("licence(\"{licence_id}\")"),
            format!("node_did(\"{node_did}\")"),
            format!("cartridge(\"{cartridge_id}\")"),
        ],
        checks: vec![format!("check if time($t), $t <= {expires_at}")],
    };
    let canon = vending_biscuit_authority_canonical_bytes(&authority);
    let sig = mldsa65_sign_detached(&canon, mint_sign)?;
    let token = VendingBiscuitToken {
        format: String::from(VENDING_BISCUIT_FORMAT_V2),
        authority,
        canonical_payload_sha256: hex::encode(Sha256::digest(&canon)),
        authority_sig_hex: hex::encode(sig),
        blocks: Vec::new(),
    };
    let raw = serde_json::to_vec(&token)?;
    Ok(B64_URL.encode(raw))
}

fn sign_crl_snapshot(
    mint_sign: &SignKeypair,
    epoch: u64,
    generated_at: i64,
    revocations: Vec<RevocationEntry>,
) -> TestResult<SignedRevocationSnapshot> {
    let mut snapshot = SignedRevocationSnapshot {
        ok: true,
        schema_id: String::from("gaplune.aep.fa.revocations.v1"),
        revocation_epoch: epoch,
        generated_at,
        revocations,
        crl_sha256: String::new(),
        mint_public_key_hex: hex::encode(&mint_sign.public),
        signature_mldsa65_hex: String::new(),
    };
    let canon = vending_crl_canonical_bytes(&snapshot);
    snapshot.crl_sha256 = hex::encode(Sha256::digest(&canon));
    snapshot.signature_mldsa65_hex = hex::encode(mldsa65_sign_detached(&canon, mint_sign)?);
    Ok(snapshot)
}

struct MockPaymentSigner {
    calls: AtomicU64,
}

impl MockPaymentSigner {
    fn new() -> Self {
        Self {
            calls: AtomicU64::new(0),
        }
    }

    fn call_count(&self) -> u64 {
        self.calls.load(Ordering::SeqCst)
    }
}

impl IsolatedPaymentSigner for MockPaymentSigner {
    fn is_isolated_outside_caw(&self) -> bool {
        true
    }

    fn sign_payment(&self, req: &PaymentSignRequest) -> Result<SignedPaymentPayload, AirlockError> {
        req.validate()?;
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(SignedPaymentPayload {
            payer_wallet: String::from("0x1111111111111111111111111111111111111111"),
            auth_nonce: req.auth_nonce.clone(),
            authorization_kind: String::from("transferWithAuthorization"),
            payload: json!({
                "signature": "0xdeadbeef",
                "authorization": {
                    "from": "0x1111111111111111111111111111111111111111",
                    "to": req.pay_to,
                    "value": req.amount_atomic,
                    "nonce": req.auth_nonce,
                    "validBefore": req.valid_before_unix,
                }
            }),
            raw_signature: SecretSignBuffer::new(vec![0xDE, 0xAD, 0xBE, 0xEF]),
        })
    }
}

struct MockVendingState {
    mint_sign: SignKeypair,
    base_url: String,
    pam_wasm: Vec<u8>,
    encrypted_blob: Mutex<Vec<u8>>,
    crl_epoch: Mutex<u64>,
    revocations: Mutex<Vec<RevocationEntry>>,
    x402_price_atomic: Mutex<u128>,
    x402_licence_rows: Mutex<Vec<String>>,
    revoked_seats: Mutex<Vec<String>>,
    issued_leases: AtomicU64,
    lease_now: Mutex<i64>,
    serve_raw_wasm_on_r2: Mutex<bool>,
}

async fn spawn_mock_vending_mint(
    pam_wasm: Vec<u8>,
    initial_now: i64,
) -> TestResult<(String, Arc<MockVendingState>, tokio::task::JoinHandle<()>)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_url = format!("http://{addr}");
    let state = Arc::new(MockVendingState {
        mint_sign: generate_sign_keypair(),
        base_url: base_url.clone(),
        pam_wasm,
        encrypted_blob: Mutex::new(Vec::new()),
        crl_epoch: Mutex::new(1),
        revocations: Mutex::new(Vec::new()),
        x402_price_atomic: Mutex::new(5_000_000), // $5.00 USDC
        x402_licence_rows: Mutex::new(Vec::new()),
        revoked_seats: Mutex::new(Vec::new()),
        issued_leases: AtomicU64::new(0),
        lease_now: Mutex::new(initial_now),
        serve_raw_wasm_on_r2: Mutex::new(false),
    });

    let app = Router::new()
        .route("/v1/unlock", post(mock_stripe_unlock))
        .route("/v1/x402/unlock", post(mock_x402_unlock))
        .route("/v1/seats", get(mock_list_seats))
        .route("/v1/seats/revoke", post(mock_revoke_seat))
        .route("/v1/r2/download", get(mock_r2_download))
        .route("/v1/revocations", get(mock_revocations))
        .with_state(Arc::clone(&state));

    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((base_url, state, handle))
}

fn build_unlock_payload(
    state: &MockVendingState,
    licence_id: &str,
    cartridge_id: &str,
    node_did: &str,
    node_kem_hex: &str,
) -> Result<Value, String> {
    let kem_pub = hex::decode(node_kem_hex).map_err(|e| format!("bad kem hex: {e}"))?;
    let seq = state.issued_leases.fetch_add(1, Ordering::SeqCst) + 1;
    let now = *state.lease_now.lock().map_err(|_| "lock poisoned")?;
    let expires_at = now + THIRTY_DAYS_SECS;
    let (blob, wrapped_mck, forensic) = pack_encrypted_cart_v2(
        cartridge_id,
        "2.9.0",
        seq,
        &state.pam_wasm,
        &kem_pub,
        &state.mint_sign,
        node_did,
        licence_id,
    )
    .map_err(|e| e.to_string())?;
    let blob_sha = hex::encode(Sha256::digest(&blob));
    let forensic_sha = hex::encode(Sha256::digest(&forensic));
    let lease_id = format!("lease-{licence_id}-{seq}");
    let biscuit_lease = mint_vending_biscuit_v2(
        &state.mint_sign,
        &lease_id,
        licence_id,
        node_did,
        cartridge_id,
        seq,
        1,
        &forensic_sha,
        now,
        expires_at,
    )
    .map_err(|e| e.to_string())?;
    if let Ok(mut guard) = state.encrypted_blob.lock() {
        *guard = blob;
    }
    Ok(json!({
        "ok": true,
        "licence_id": licence_id,
        "cartridge_id": cartridge_id,
        "version": "2.9.0",
        "epoch_id": seq,
        "seat_slot": 1,
        "active_nodes": 1,
        "max_active_nodes": 4,
        "wrapped_mck": wrapped_mck,
        "biscuit_lease": biscuit_lease,
        "lease_expires_at": expires_at,
        "forensic_table_b64": B64_STD.encode(&forensic),
        "forensic_table_sha256": forensic_sha,
        "r2_download_url": format!("{}/v1/r2/download?key={cartridge_id}", state.base_url),
        "r2_key": format!("cartridges/{cartridge_id}"),
        "ciphertext_sha256": blob_sha,
        "mint_public_key_hex": hex::encode(&state.mint_sign.public),
    }))
}

async fn mock_stripe_unlock(
    State(state): State<Arc<MockVendingState>>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let code = body
        .get("activation_code")
        .and_then(Value::as_str)
        .unwrap_or("");
    if code != "AEP-FA-STRIPE-VALID-001" {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": "invalid activation code" })),
        );
    }
    let cartridge_id = body
        .get("cartridge_id")
        .and_then(Value::as_str)
        .unwrap_or(FA_PAM_SKU);
    let node_did = body.get("node_did").and_then(Value::as_str).unwrap_or("");
    let kem_hex = body
        .get("node_kem_public_hex")
        .and_then(Value::as_str)
        .unwrap_or("");
    match build_unlock_payload(&state, "lic-stripe-001", cartridge_id, node_did, kem_hex) {
        Ok(payload) => (StatusCode::OK, Json(payload)),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": err })),
        ),
    }
}

async fn mock_x402_unlock(
    State(state): State<Arc<MockVendingState>>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let parsed: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
    let cartridge_id = parsed
        .get("cartridge_id")
        .and_then(Value::as_str)
        .unwrap_or(FA_PAM_SKU);
    let node_did = parsed.get("node_did").and_then(Value::as_str).unwrap_or("");
    let kem_hex = parsed
        .get("node_kem_public_hex")
        .and_then(Value::as_str)
        .unwrap_or("");
    let requested_licence = parsed
        .get("licence_id")
        .and_then(Value::as_str)
        .map(str::to_string);

    let price_atomic = state
        .x402_price_atomic
        .lock()
        .map(|g| *g)
        .unwrap_or(5_000_000);

    let has_sig = headers
        .get(HEADER_PAYMENT_SIGNATURE)
        .or_else(|| headers.get("payment-signature"))
        .is_some();

    if !has_sig {
        let mut extra = BTreeMap::new();
        extra.insert(
            String::from("facilitator"),
            json!("https://api.cdp.coinbase.com/platform/v2/x402"),
        );
        extra.insert(String::from("quote_id"), json!("q-fa-com-009-01"));
        let mut extensions = BTreeMap::new();
        extensions.insert(
            String::from("aep402"),
            json!({
                "quote_id": "q-fa-com-009-01",
                "sku_id": cartridge_id,
                "human_fallback_url": "https://api.fa.newlisbon.agency/pay/q-fa-com-009-01",
            }),
        );
        let challenge = PaymentRequiredEnvelope {
            x402_version: 2,
            error: String::from("payment required"),
            resource: X402V2Resource {
                url: String::from("https://api.fa.newlisbon.agency/v1/x402/unlock"),
                description: String::from("Unlock NLA PAM Cartridge"),
                mime_type: String::from("application/json"),
                service_name: Some(String::from("NLA Fa Vending Mint")),
                tags: Vec::new(),
                icon_url: None,
            },
            accepts: vec![X402V2Accept {
                scheme: String::from("exact"),
                network: String::from("eip155:8453"),
                amount: price_atomic.to_string(),
                asset: String::from("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
                pay_to: String::from("0x2222222222222222222222222222222222222222"),
                max_timeout_seconds: 300,
                extra,
            }],
            extensions,
        };
        let encoded = B64_STD.encode(serde_json::to_vec(&challenge).unwrap_or_default());
        let mut resp_headers = HeaderMap::new();
        if let Ok(val) = HeaderValue::from_str(&encoded) {
            resp_headers.insert(HEADER_PAYMENT_REQUIRED, val);
        }
        return (
            StatusCode::PAYMENT_REQUIRED,
            resp_headers,
            Json(json!({ "ok": false, "error": "payment_required" })),
        );
    }

    // Paid request: renew in place when licence_id already exists (0 duplicate licence rows!).
    let (licence_id, renewed_in_place) = match state.x402_licence_rows.lock() {
        Ok(mut rows) => {
            if let Some(existing) = requested_licence.filter(|id| rows.iter().any(|r| r == id)) {
                (existing, true)
            } else if let Some(first) = rows.first().cloned() {
                (first, true)
            } else {
                let new_id = String::from("lic-x402-001");
                rows.push(new_id.clone());
                (new_id, false)
            }
        }
        Err(_) => (String::from("lic-x402-001"), false),
    };

    let unlock = match build_unlock_payload(&state, &licence_id, cartridge_id, node_did, kem_hex) {
        Ok(u) => u,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                HeaderMap::new(),
                Json(json!({ "ok": false, "error": err })),
            );
        }
    };
    let tx_hash = format!(
        "0x{:064x}",
        state.issued_leases.load(Ordering::SeqCst) + 0x100
    );
    let pay_resp = PaymentResponseEnvelope {
        success: true,
        transaction: tx_hash.clone(),
        network: String::from("eip155:8453"),
        payer: String::from("0x1111111111111111111111111111111111111111"),
        error_reason: None,
        extensions: BTreeMap::new(),
    };
    let pay_resp_b64 = B64_STD.encode(serde_json::to_vec(&pay_resp).unwrap_or_default());
    let mut resp_headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&pay_resp_b64) {
        resp_headers.insert(HEADER_PAYMENT_RESPONSE, val);
    }

    (
        StatusCode::OK,
        resp_headers,
        Json(json!({
            "ok": true,
            "tx_hash": tx_hash,
            "auth_nonce": "0xnonce",
            "fsm_state": "settled",
            "verification_mode": "eip3009",
            "payment_response_b64": pay_resp_b64,
            "activation_code": "AEP-FA-X402-001",
            "renewed_in_place": renewed_in_place,
            "unlock": unlock,
        })),
    )
}

async fn mock_list_seats(
    State(state): State<Arc<MockVendingState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let code = headers
        .get(HEADER_ACTIVATION_CODE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if code != "AEP-FA-STRIPE-VALID-001" {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": "missing or invalid activation header" })),
        );
    }
    let revoked_count = state.revoked_seats.lock().map(|g| g.len()).unwrap_or(0);
    let active_nodes = if revoked_count > 0 { 0 } else { 1 };
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "licence_id": "lic-stripe-001",
            "status": "active",
            "active_nodes": active_nodes,
            "max_active_nodes": 4,
            "activations": [{
                "activation_id": "act-1",
                "licence_id": "lic-stripe-001",
                "node_did": "did:aep:node-headless-1",
                "node_kem_public_hex": "aa",
                "seat_slot": 1,
                "status": if active_nodes == 1 { "active" } else { "revoked" },
                "last_epoch": 1,
                "activated_at": BASE_NOW_UNIX,
                "last_seen_at": BASE_NOW_UNIX
            }]
        })),
    )
}

async fn mock_revoke_seat(
    State(state): State<Arc<MockVendingState>>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let node_did = body
        .get("node_did")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if let Ok(mut guard) = state.revoked_seats.lock() {
        guard.push(node_did.clone());
    }
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "licence_id": "lic-stripe-001",
            "node_did": node_did,
            "active_nodes": 0,
            "max_active_nodes": 4,
        })),
    )
}

async fn mock_r2_download(State(state): State<Arc<MockVendingState>>) -> impl IntoResponse {
    let serve_raw = state
        .serve_raw_wasm_on_r2
        .lock()
        .map(|g| *g)
        .unwrap_or(false);
    if serve_raw {
        return (StatusCode::OK, state.pam_wasm.clone());
    }
    let blob = state
        .encrypted_blob
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    (StatusCode::OK, blob)
}

async fn mock_revocations(State(state): State<Arc<MockVendingState>>) -> impl IntoResponse {
    let epoch = state.crl_epoch.lock().map(|g| *g).unwrap_or(1);
    let revs = state
        .revocations
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    let now = state.lease_now.lock().map(|g| *g).unwrap_or(BASE_NOW_UNIX);
    match sign_crl_snapshot(&state.mint_sign, epoch, now, revs) {
        Ok(snap) => (StatusCode::OK, Json(json!(snap))),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": err.to_string() })),
        ),
    }
}

#[test]
fn wasmtime_pam_sandbox_enforces_abi_zero_wasi_fuel_and_memory_limits() -> TestResult {
    // 1. JSON linear-memory ABI works with NaN canonicalization and attestation checks.
    let json_wasm = compile_json_pam_wasm()?;
    let audit = audit_pam_wasm_binary(&json_wasm)?;
    assert!(audit.has_json_abi);
    assert_eq!(audit.import_count, 0);

    let mint_sign = generate_sign_keypair();
    let dir = tempfile::tempdir()?;
    let vault = CartridgeVault::new(dir.path());
    let identity = vault.load_or_create_identity(Some("did:aep:node-wasm-test"))?;
    let kem_pub = hex::decode(identity.kem_public_hex())?;
    let (blob, wrapped_mck, forensic) = pack_encrypted_cart_v2(
        FA_PAM_SKU,
        "2.9.0",
        1,
        &json_wasm,
        &kem_pub,
        &mint_sign,
        &identity.node_did,
        "lic-wasm-01",
    )?;
    let kem = identity.kem_keypair();
    let adapter = WasmtimePamCartridge::from_encrypted_cart(
        FA_PAM_SKU,
        &blob,
        &wrapped_mck,
        &kem,
        &mint_sign.public,
        &identity.node_did,
        "lic-wasm-01",
        &forensic,
        WasmtimePamLimits::default(),
    )?;

    let forensic_sha = hex::encode(Sha256::digest(&forensic));
    let biscuit = mint_vending_biscuit_v2(
        &mint_sign,
        "lease-wasm-01",
        "lic-wasm-01",
        &identity.node_did,
        FA_PAM_SKU,
        1,
        1,
        &forensic_sha,
        BASE_NOW_UNIX,
        BASE_NOW_UNIX + THIRTY_DAYS_SECS,
    )?;
    let mint_pk_hex = hex::encode(&mint_sign.public);
    let verified = verify_vending_biscuit_v2_offline(
        &biscuit,
        std::slice::from_ref(&mint_pk_hex),
        &identity.node_did,
        FA_PAM_SKU,
        BASE_NOW_UNIX + 10,
        None,
        PAM_ENTITLEMENT_REQUIRED_CODE,
    )?;

    let mut dock = CartridgeDock::new(identity.node_did.clone())
        .with_fa_commercial_skus()
        .with_trusted_issuer(mint_pk_hex.clone());
    dock.mount_pam_vending_v2(biscuit.clone(), verified.clone(), Box::new(adapter));
    let req = DockPamRequest {
        session_id: String::from("sess-1"),
        agent_did: String::from("did:aep:agent-1"),
        verb: PamDockVerb::OcapMintLease,
        policy_sha256: "aa".repeat(32),
        payload: json!({ "resource": "https://api.example.com" }),
    };
    let resp = dock.invoke_pam(&req, BASE_NOW_UNIX + 60)?;
    assert_eq!(resp.verdict, "allow");
    assert_eq!(resp.sku_id, FA_PAM_SKU);
    assert_eq!(resp.output["nan_canonicalization"], json!(true));
    assert!(resp.output["wasmtime_fuel_consumed"].as_u64().unwrap_or(0) > 0);

    // Measure 200 live Wasmtime PAM invocations through the mounted CartridgeDock.
    let t0 = std::time::Instant::now();
    for _ in 0..200 {
        let r = dock.invoke_pam(&req, BASE_NOW_UNIX + 60)?;
        assert_eq!(r.verdict, "allow");
    }
    let elapsed_us = t0.elapsed().as_micros();
    println!("METRIC wasmtime_pam_200_invocations_us={elapsed_us}");

    // 2. Compact numeric ABI works cleanly.
    let num_wasm = compile_numeric_pam_wasm()?;
    let num_adapter =
        WasmtimePamCartridge::from_wasm_bytes(FA_PAM_SKU, &num_wasm, WasmtimePamLimits::default())?;
    dock.mount_pam_vending_v2(biscuit, verified, Box::new(num_adapter));
    let freeze_req = DockPamRequest {
        verb: PamDockVerb::EscalateFreezeCheckpoint,
        ..req.clone()
    };
    let freeze_resp = dock.invoke_pam(&freeze_req, BASE_NOW_UNIX + 60)?;
    assert_eq!(freeze_resp.verdict, "freeze");

    // 3. Refusal of WASI filesystem / sockets / host imports.
    let wasi_fs_wasm = wat::parse_str(
        r#"
(module
  (import "wasi:filesystem/types" "read" (func $r (param i32) (result i32)))
  (func (export "pam_evaluate_verb") (param i32 i32) (result i32) (call $r (i32.const 0)))
)
"#,
    )?;
    let err_fs = WasmtimePamCartridge::from_wasm_bytes(
        FA_PAM_SKU,
        &wasi_fs_wasm,
        WasmtimePamLimits::default(),
    )
    .err()
    .ok_or("expected wasi:filesystem refusal")?;
    assert!(err_fs.to_string().contains("forbidden WASI"));

    let wasi_sock_wasm = wat::parse_str(
        r#"
(module
  (import "wasi:sockets/tcp" "connect" (func $c (param i32) (result i32)))
  (func (export "pam_evaluate_verb") (param i32 i32) (result i32) (call $c (i32.const 0)))
)
"#,
    )?;
    assert!(WasmtimePamCartridge::from_wasm_bytes(
        FA_PAM_SKU,
        &wasi_sock_wasm,
        WasmtimePamLimits::default()
    )
    .is_err());

    // 4. Infinite-loop guest trapped deterministically by Wasmtime fuel ceiling.
    let spin_wasm = wat::parse_str(
        r#"
(module
  (func (export "pam_evaluate_verb") (param i32 i32) (result i32)
    (loop $inf (br $inf))
    (i32.const 1)
  )
)
"#,
    )?;
    let tiny_limits = WasmtimePamLimits {
        max_fuel: 2_000,
        ..WasmtimePamLimits::default()
    };
    let mut spin_adapter =
        WasmtimePamCartridge::from_wasm_bytes(FA_PAM_SKU, &spin_wasm, tiny_limits)?;
    let lease =
        aep_cartridge_dock::vending_token_to_docked_lease(&verify_vending_biscuit_v2_offline(
            &mint_vending_biscuit_v2(
                &mint_sign,
                "lease-spin",
                "lic-spin",
                &identity.node_did,
                FA_PAM_SKU,
                1,
                1,
                &forensic_sha,
                BASE_NOW_UNIX,
                BASE_NOW_UNIX + THIRTY_DAYS_SECS,
            )?,
            &[mint_pk_hex],
            &identity.node_did,
            FA_PAM_SKU,
            BASE_NOW_UNIX + 10,
            None,
            PAM_ENTITLEMENT_REQUIRED_CODE,
        )?);
    let spin_err =
        aep_cartridge_dock::DockedPamCartridge::invoke_pam(&mut spin_adapter, &lease, &req)
            .err()
            .ok_or("expected fuel trap")?;
    assert!(
        spin_err.to_ascii_lowercase().contains("fuel")
            || spin_err.to_ascii_lowercase().contains("trap"),
        "unexpected spin error: {spin_err}"
    );

    // 5. Excess memory growth refused by ResourceLimiter.
    let mem_wasm = wat::parse_str(
        r#"
(module
  (memory (export "memory") 1)
  (func (export "pam_evaluate_verb") (param i32 i32) (result i32)
    ;; attempt to grow by 1024 pages (64 MiB > 16 MiB cap) -> memory.grow returns -1
    (memory.grow (i32.const 1024))
  )
)
"#,
    )?;
    let mut mem_adapter =
        WasmtimePamCartridge::from_wasm_bytes(FA_PAM_SKU, &mem_wasm, WasmtimePamLimits::default())?;
    let mem_resp =
        aep_cartridge_dock::DockedPamCartridge::invoke_pam(&mut mem_adapter, &lease, &req)?;
    // memory.grow returned -1, mapped to "deny"
    assert_eq!(mem_resp.verdict, "deny");
    assert_eq!(mem_resp.output["verdict_code"], json!(-1));

    Ok(())
}

#[test]
fn vault_enforces_o_nofollow_mode_0600_and_tls_refuses_plaintext_remote() -> TestResult {
    // 1. TLS enforcement on non-loopback http://
    assert!(validate_vending_url("https://api.fa.newlisbon.agency", false).is_ok());
    assert!(matches!(
        validate_vending_url("http://api.fa.newlisbon.agency", false),
        Err(CartridgeClientError::TlsRequired { .. })
    ));
    assert!(matches!(
        validate_vending_url("http://api.fa.newlisbon.agency", true),
        Err(CartridgeClientError::TlsRequired { .. })
    ));
    assert!(validate_vending_url("http://127.0.0.1:8443", true).is_ok());
    assert!(matches!(
        validate_vending_url("http://127.0.0.1:8443", false),
        Err(CartridgeClientError::TlsRequired { .. })
    ));

    // 2. O_NOFOLLOW symlink refusal and mode 0600/0700 checks
    let dir = tempfile::tempdir()?;
    let vault = CartridgeVault::new(dir.path());
    let _id = vault.load_or_create_identity(Some("did:aep:node-vault-test"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let id_mode = std::fs::metadata(vault.identity_path())?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(id_mode, 0o600);
        let dir_mode = std::fs::metadata(vault.root_dir())?.permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);

        // Symlink attack on credentials.json must be refused on both write and read.
        let decoy = dir.path().join("decoy.txt");
        std::fs::write(&decoy, b"secret")?;
        std::os::unix::fs::symlink(&decoy, vault.credentials_path())?;
        assert!(vault.load_credentials().is_err());
        assert!(vault
            .save_credentials(&aep_cartridge_dock::StoredVendingCredentials {
                api_base_url: String::from("https://api.fa.newlisbon.agency"),
                activation_code: Some(ZeroizedSecretString::new("AEP-TEST")),
                trusted_issuer_public_keys_hex: Vec::new(),
            })
            .is_err());
    }

    // 3. Plaintext \0asm refused for on-disk persistence
    let raw_wasm = compile_json_pam_wasm()?;
    assert!(vault.save_encrypted_blob(FA_PAM_SKU, &raw_wasm).is_err());

    Ok(())
}

#[tokio::test]
async fn headless_stripe_x402_renewal_and_negative_controls_end_to_end() -> TestResult {
    let pam_wasm = compile_json_pam_wasm()?;
    let (base_url, state, server_handle) = spawn_mock_vending_mint(pam_wasm, BASE_NOW_UNIX).await?;
    let mint_pk_hex = hex::encode(&state.mint_sign.public);

    let dir = tempfile::tempdir()?;
    let vault = CartridgeVault::new(dir.path());
    let identity = Arc::new(vault.load_or_create_identity(Some("did:aep:node-headless-1"))?);
    let client = VendingMintClient::new(VendingMintClientConfig {
        base_url: base_url.clone(),
        allow_loopback_http: true,
        ..VendingMintClientConfig::default()
    })?;

    // Negative check: R2 plaintext \0asm download refused with aep.pam.entitlement_required.
    if let Ok(mut g) = state.serve_raw_wasm_on_r2.lock() {
        *g = true;
    }
    let raw_err = client
        .unlock_download_and_persist_stripe(
            &vault,
            &identity,
            "AEP-FA-STRIPE-VALID-001",
            FA_PAM_SKU,
            std::slice::from_ref(&mint_pk_hex),
            BASE_NOW_UNIX,
        )
        .await
        .err()
        .ok_or("expected plaintext wasm download refusal")?;
    assert_eq!(
        raw_err.entitlement_code(),
        Some(PAM_ENTITLEMENT_REQUIRED_CODE)
    );
    if let Ok(mut g) = state.serve_raw_wasm_on_r2.lock() {
        *g = false;
    }

    // 1. Headless Stripe unlock -> R2 encrypted download -> live Wasmtime PAM execution.
    let dock = Arc::new(Mutex::new(
        CartridgeDock::new(identity.node_did.clone())
            .with_fa_commercial_skus()
            .with_trusted_issuer(mint_pk_hex.clone()),
    ));
    let mut stripe_cfg = RenewalSchedulerConfig::for_pam(
        vec![mint_pk_hex.clone()],
        RenewalAuthMode::StripeActivationCode(ZeroizedSecretString::new("AEP-FA-STRIPE-VALID-001")),
    );
    stripe_cfg.poll_interval = Duration::from_secs(1);
    let stripe_scheduler = Arc::new(CartridgeRenewalScheduler::new(
        client.clone(),
        vault.clone(),
        Arc::clone(&identity),
        Arc::clone(&dock),
        stripe_cfg,
    ));

    let tick1 = stripe_scheduler.tick_once(BASE_NOW_UNIX + 10).await?;
    assert!(tick1.entitled);
    assert_eq!(tick1.action, "renewed_via_stripe");
    assert_eq!(tick1.licence_id.as_deref(), Some("lic-stripe-001"));

    // Invoke live Wasmtime PAM cartridge through the dock without Baseplate.
    let pam_req = DockPamRequest {
        session_id: String::from("sess-headless-1"),
        agent_did: String::from("did:aep:agent-1"),
        verb: PamDockVerb::OcapMintLease,
        policy_sha256: "bb".repeat(32),
        payload: json!({ "host": "api.github.com" }),
    };
    {
        let mut g = dock.lock().map_err(|_| "dock mutex poisoned")?;
        let resp = g.invoke_pam(&pam_req, BASE_NOW_UNIX + 100)?;
        assert_eq!(resp.verdict, "allow");
    }

    // Seats listing + seat revocation over header-only GET /v1/seats and POST /v1/seats/revoke.
    let seats_before = client.list_seats("AEP-FA-STRIPE-VALID-001").await?;
    assert_eq!(seats_before.active_nodes, 1);
    let revoked = client
        .revoke_seat(
            "AEP-FA-STRIPE-VALID-001",
            &identity.node_did,
            Some("rotate"),
        )
        .await?;
    assert_eq!(revoked.active_nodes, 0);
    let seats_after = client.list_seats("AEP-FA-STRIPE-VALID-001").await?;
    assert_eq!(seats_after.active_nodes, 0);

    // 2. Background 30-day Stripe auto-renewal on day 27 (within 5-day renewal window).
    let day27 = BASE_NOW_UNIX + 27 * 24 * 60 * 60;
    if let Ok(mut g) = state.lease_now.lock() {
        *g = day27;
    }
    let tick_renew = stripe_scheduler.tick_once(day27).await?;
    assert!(tick_renew.entitled);
    assert_eq!(tick_renew.action, "renewed_via_stripe");
    assert!(tick_renew.lease_expires_at.unwrap_or(0) > BASE_NOW_UNIX + THIRTY_DAYS_SECS);

    // 3. Negative Control #1A: Expired Biscuit lease (day 65 > renewed day 57) -> aep.pam.entitlement_required.
    let day65 = day27 + THIRTY_DAYS_SECS + 8 * 24 * 60 * 60;
    {
        let mut g = dock.lock().map_err(|_| "dock mutex poisoned")?;
        let exp_err = g
            .invoke_pam(&pam_req, day65)
            .err()
            .ok_or("expected expiry denial")?;
        assert_eq!(exp_err.code(), PAM_ENTITLEMENT_REQUIRED_CODE);
    }

    // 4. Negative Control #1B: DID-mismatched Biscuit lease -> aep.pam.entitlement_required.
    let stored = vault
        .load_bundle(FA_PAM_SKU)?
        .ok_or("missing stored bundle")?;
    let did_err = verify_vending_biscuit_v2_offline(
        &stored.biscuit_lease,
        std::slice::from_ref(&mint_pk_hex),
        "did:aep:other-node-did",
        FA_PAM_SKU,
        day27 + 60,
        None,
        PAM_ENTITLEMENT_REQUIRED_CODE,
    )
    .err()
    .ok_or("expected DID mismatch denial")?;
    assert_eq!(did_err.code(), PAM_ENTITLEMENT_REQUIRED_CODE);

    // 5. Negative Control #1C: Signed CRL revocation on epoch 2 -> deterministic aep.pam.entitlement_required.
    if let Ok(mut e) = state.crl_epoch.lock() {
        *e = 2;
    }
    if let Ok(mut revs) = state.revocations.lock() {
        revs.push(RevocationEntry {
            revocation_id: String::from("rev-001"),
            target_kind: String::from("licence"),
            target_id: String::from("lic-stripe-001"),
            licence_id: Some(String::from("lic-stripe-001")),
            reason: String::from("customer.subscription.deleted"),
            revoked_at: day27 + 120,
        });
    }
    let crl_err = stripe_scheduler
        .tick_once(day27 + 120)
        .await
        .err()
        .ok_or("expected CRL revocation refusal")?;
    assert_eq!(crl_err.code(), PAM_ENTITLEMENT_REQUIRED_CODE);
    {
        let mut g = dock.lock().map_err(|_| "dock mutex poisoned")?;
        let invoke_err = g
            .invoke_pam(&pam_req, day27 + 120)
            .err()
            .ok_or("expected revoked dock refusal")?;
        assert_eq!(invoke_err.code(), PAM_ENTITLEMENT_REQUIRED_CODE);
    }

    // CRL rollback protection: attempting to persist older epoch 1 after epoch 2 is refused.
    let stale_crl = sign_crl_snapshot(&state.mint_sign, 1, day27 + 120, Vec::new())?;
    assert!(vault
        .save_revocations(&stale_crl, std::slice::from_ref(&mint_pk_hex))
        .is_err());

    struct TestAirlockExecutor {
        firewall_config: BuyerFirewallConfig,
        lock_store: Arc<dyn NonceLockStore>,
        signer: Arc<dyn IsolatedPaymentSigner>,
    }

    impl TestAirlockExecutor {
        fn new(
            max_per_call_micro_usd: u128,
            rolling_24h_micro_usd: u128,
            lock_store: Arc<dyn NonceLockStore>,
            signer: Arc<dyn IsolatedPaymentSigner>,
        ) -> Self {
            let effective_rolling = rolling_24h_micro_usd.max(max_per_call_micro_usd);
            let buyer_policy = X402BuyerPolicy {
                max_per_call_micro_usd: MicroUsd::new(max_per_call_micro_usd),
                rolling_24h_micro_usd: MicroUsd::new(effective_rolling),
                human_fallback_above_micro_usd: MicroUsd::new(max_per_call_micro_usd),
                max_header_bytes: MAX_X402_V2_HEADER_BYTES,
                max_json_depth: MAX_X402_V2_JSON_DEPTH,
                reject_approval_only: true,
                require_signer_isolation: true,
                allowed_networks: vec![
                    String::from("eip155:8453"),
                    String::from("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"),
                ],
                allowed_assets: vec![
                    String::from("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
                    String::from("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"),
                ],
                allowed_facilitators: vec![
                    String::from("api.cdp.coinbase.com"),
                    String::from("api.fa.newlisbon.agency"),
                ],
                allowed_hosts: vec![String::from("api.fa.newlisbon.agency")],
                attach_agentmesh_kya: false,
                echo_bazaar_extension: true,
            };
            let economics_policy = EconomicsGapPolicy {
                deny_unknown_model: true,
                request_cap_micro_usd: MicroUsd::new(max_per_call_micro_usd),
                session_cap_micro_usd: MicroUsd::new(effective_rolling),
                agent_cap_micro_usd: MicroUsd::new(effective_rolling),
                workspace_cap_micro_usd: MicroUsd::new(effective_rolling),
                velocity: VelocityRule {
                    window_ms: 86_400_000,
                    max_spend_micro_usd: MicroUsd::new(effective_rolling),
                    max_calls: 64,
                },
                max_consecutive_governed_blocks: 3,
                governed_block_cooldown_ms: 60_000,
                x402_max_unsettled_micro_usd: MicroUsd::new(effective_rolling),
                strict_audit: true,
            };
            Self {
                firewall_config: BuyerFirewallConfig {
                    buyer_policy,
                    economics_policy,
                    require_bazaar_validation: false,
                },
                lock_store,
                signer,
            }
        }
    }

    impl X402PaymentExecutor for TestAirlockExecutor {
        fn settle_402_challenge(
            &self,
            req: &X402BuyerUnlockRequest,
            canonical_resource_url: &str,
            outbound_body: &[u8],
            payment_required_b64: &str,
            now_unix: i64,
            retry_sender: &(dyn Fn(&str) -> Result<X402RetryReply, String> + Send + Sync),
        ) -> Result<X402SettledReply, CartridgeClientError> {
            let mut fsm = BuyerSpendFsm::new(self.firewall_config.clone());
            let verdict = fsm
                .handle_402_challenge(
                    &req.agent_id,
                    &req.session_id,
                    "POST",
                    canonical_resource_url,
                    outbound_body,
                    payment_required_b64,
                    &req.auth_nonce,
                    now_unix,
                    None,
                    self.lock_store.as_ref(),
                    self.signer.as_ref(),
                    |proposal, buyer_walls| {
                        let closed: Vec<_> = buyer_walls.into_iter().filter(|w| w.closed).collect();
                        if !closed.is_empty() {
                            return Err(closed);
                        }
                        let receipt = hex::encode(Sha256::digest(
                            format!(
                                "test-admit:{}:{}:{}",
                                proposal.agent_id,
                                proposal.canonical_request_sha256,
                                proposal.proposed_micro_usd.raw()
                            )
                            .as_bytes(),
                        ));
                        Ok((now_unix, receipt))
                    },
                    |payment_signature_b64| {
                        let reply = retry_sender(payment_signature_b64)?;
                        Ok(RetryHttpReply {
                            status: reply.status,
                            content_type: reply.content_type,
                            body: reply.body,
                            payment_response_header: reply.payment_response_header,
                            extension_responses_header: reply.extension_responses_header,
                        })
                    },
                )
                .map_err(|e| CartridgeClientError::SpendFirewallDenied {
                    reason: e.to_string(),
                    human_fallback_url: None,
                })?;
            match verdict {
                FirewallVerdict::Settled {
                    status,
                    body,
                    settled_micro_usd,
                    auth_nonce,
                    ..
                } => Ok(X402SettledReply {
                    status,
                    body,
                    settled_micro_usd: settled_micro_usd.raw(),
                    auth_nonce,
                }),
                FirewallVerdict::HumanFallbackReturned {
                    human_fallback_url,
                    proposed_micro_usd,
                    max_per_call_micro_usd,
                    ..
                } => Err(CartridgeClientError::SpendFirewallDenied {
                    reason: format!(
                        "proposed {} micro-USD exceeds per-call cap {} micro-USD",
                        proposed_micro_usd.raw(),
                        max_per_call_micro_usd.raw()
                    ),
                    human_fallback_url: Some(human_fallback_url),
                }),
                FirewallVerdict::Denied { reason, .. }
                | FirewallVerdict::ReleasedDenied { reason, .. }
                | FirewallVerdict::UncertainReconcile { reason, .. } => {
                    Err(CartridgeClientError::SpendFirewallDenied {
                        reason,
                        human_fallback_url: None,
                    })
                }
            }
        }
    }

    // 6. Buyer-side x402 USDC autonomous unlock + in-place 30-day auto-renewal (0 duplicate rows)
    //    plus Negative Control #3 (spend-firewall cap refusal BEFORE signing -> 0 signer calls!).
    let dir_x402 = tempfile::tempdir()?;
    let vault_x402 = CartridgeVault::new(dir_x402.path());
    let id_x402 = Arc::new(vault_x402.load_or_create_identity(Some("did:aep:node-x402-buyer"))?);
    let dock_x402 = Arc::new(Mutex::new(
        CartridgeDock::new(id_x402.node_did.clone())
            .with_fa_commercial_skus()
            .with_trusted_issuer(mint_pk_hex.clone()),
    ));
    let signer = Arc::new(MockPaymentSigner::new());
    let lock_store: Arc<dyn NonceLockStore> = Arc::new(InMemoryNonceLockStore::default());

    // Reset mock CRL for clean x402 node & set price to $5.00 USDC (5,000,000 atomic)
    if let Ok(mut e) = state.crl_epoch.lock() {
        *e = 3;
    }
    if let Ok(mut revs) = state.revocations.lock() {
        revs.clear();
    }
    if let Ok(mut now_g) = state.lease_now.lock() {
        *now_g = BASE_NOW_UNIX;
    }

    // Negative Control #3: price ($5.00 = 5_000_000) exceeds per-call cap ($2.00 = 2_000_000)
    // MUST be refused by aep-x402-airlock BEFORE invoking signer (0 signer calls!).
    let tight_exec: Arc<dyn X402PaymentExecutor> = Arc::new(TestAirlockExecutor::new(
        2_000_000,
        10_000_000,
        Arc::clone(&lock_store),
        Arc::clone(&signer) as Arc<dyn IsolatedPaymentSigner>,
    ));
    let cap_err = client
        .unlock_or_renew_x402(
            &X402BuyerUnlockRequest {
                agent_id: id_x402.node_did.clone(),
                session_id: String::from("sess-over-cap"),
                cartridge_id: FA_PAM_SKU.to_string(),
                existing_licence_id: None,
                auth_nonce: String::from(
                    "0x1111111111111111111111111111111111111111111111111111111111111111",
                ),
                customer_email: None,
            },
            &id_x402,
            tight_exec,
            BASE_NOW_UNIX,
        )
        .await
        .err()
        .ok_or("expected per-call spend cap refusal")?;
    assert!(matches!(
        cap_err,
        CartridgeClientError::SpendFirewallDenied { .. }
    ));
    assert_eq!(
        signer.call_count(),
        0,
        "signer MUST NOT be invoked when spend cap is exceeded"
    );

    // Now configure an admissible $10.00 per-call / $25.00 rolling-24h cap for buyer auto-renewal.
    let ok_exec: Arc<dyn X402PaymentExecutor> = Arc::new(TestAirlockExecutor::new(
        10_000_000,
        25_000_000,
        Arc::clone(&lock_store),
        Arc::clone(&signer) as Arc<dyn IsolatedPaymentSigner>,
    ));
    let x402_sched = Arc::new(CartridgeRenewalScheduler::new(
        client.clone(),
        vault_x402.clone(),
        Arc::clone(&id_x402),
        Arc::clone(&dock_x402),
        RenewalSchedulerConfig::for_pam(
            vec![mint_pk_hex.clone()],
            RenewalAuthMode::X402BuyerAutoRenew {
                agent_id: id_x402.node_did.clone(),
                session_id: String::from("sess-x402-auto"),
                executor: ok_exec,
                customer_email: None,
            },
        ),
    ));

    // Initial x402 unlock via spend firewall -> 1 signer call, mounts live Wasmtime PAM.
    let x_tick1 = x402_sched.tick_once(BASE_NOW_UNIX + 10).await?;
    assert!(x_tick1.entitled);
    assert_eq!(x_tick1.action, "unlocked_via_x402");
    assert_eq!(x_tick1.licence_id.as_deref(), Some("lic-x402-001"));
    assert_eq!(signer.call_count(), 1);

    // Day 26 auto-renewal via x402 -> renews IN PLACE (same licence_id, 0 duplicate rows!).
    let day26 = BASE_NOW_UNIX + 26 * 24 * 60 * 60;
    if let Ok(mut g) = state.lease_now.lock() {
        *g = day26;
    }
    let x_tick2 = x402_sched.tick_once(day26).await?;
    assert!(x_tick2.entitled);
    assert_eq!(x_tick2.action, "renewed_in_place_via_x402");
    assert_eq!(x_tick2.licence_id.as_deref(), Some("lic-x402-001"));
    assert_eq!(signer.call_count(), 2);
    let x402_rows = state
        .x402_licence_rows
        .lock()
        .map(|g| g.len())
        .unwrap_or(99);
    assert_eq!(
        x402_rows, 1,
        "in-place x402 renewal MUST produce 0 duplicate licence rows"
    );

    // Verify mounted Wasmtime PAM executes cleanly after in-place x402 renewal!
    {
        let mut g = dock_x402.lock().map_err(|_| "dock mutex poisoned")?;
        let resp = g.invoke_pam(&pam_req, day26 + 30)?;
        assert_eq!(resp.verdict, "allow");
    }

    // Negative Control #3B: rolling 24h budget cap ($10.00 = 10_000_000) permits two $5.00
    // unlocks within 24h and strictly refuses a third $5.00 attempt BEFORE signing (0 signer calls).
    let rolling_lock: Arc<dyn NonceLockStore> = Arc::new(InMemoryNonceLockStore::default());
    let rolling_signer = Arc::new(MockPaymentSigner::new());
    let rolling_exec: Arc<dyn X402PaymentExecutor> = Arc::new(TestAirlockExecutor::new(
        10_000_000,
        10_000_000,
        Arc::clone(&rolling_lock),
        Arc::clone(&rolling_signer) as Arc<dyn IsolatedPaymentSigner>,
    ));
    for idx in 1u8..=2 {
        let nonce = format!("0x{}", format!("{idx:02x}").repeat(32));
        let _ = client
            .unlock_or_renew_x402(
                &X402BuyerUnlockRequest {
                    agent_id: id_x402.node_did.clone(),
                    session_id: String::from("sess-rolling-24h"),
                    cartridge_id: FA_PAM_SKU.to_string(),
                    existing_licence_id: Some(String::from("lic-x402-001")),
                    auth_nonce: nonce,
                    customer_email: None,
                },
                &id_x402,
                Arc::clone(&rolling_exec),
                day26 + i64::from(idx) * 10,
            )
            .await?;
    }
    assert_eq!(rolling_signer.call_count(), 2);
    let rolling_err = client
        .unlock_or_renew_x402(
            &X402BuyerUnlockRequest {
                agent_id: id_x402.node_did.clone(),
                session_id: String::from("sess-rolling-24h"),
                cartridge_id: FA_PAM_SKU.to_string(),
                existing_licence_id: Some(String::from("lic-x402-001")),
                auth_nonce: format!("0x{}", "03".repeat(32)),
                customer_email: None,
            },
            &id_x402,
            rolling_exec,
            day26 + 30,
        )
        .await
        .err()
        .ok_or("expected rolling 24h budget cap refusal")?;
    assert!(matches!(
        rolling_err,
        CartridgeClientError::SpendFirewallDenied { .. }
    ));
    assert_eq!(
        rolling_signer.call_count(),
        2,
        "rolling 24h cap must refuse third renewal BEFORE invoking signer"
    );

    // Verify bounded background spawn + graceful shutdown works cleanly.
    let (shutdown_tx, bg_handle) = {
        let (tx, rx) = tokio::sync::watch::channel(false);
        let h = Arc::clone(&x402_sched).spawn_background(rx);
        (tx, h)
    };
    tokio::time::sleep(Duration::from_millis(40)).await;
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), bg_handle).await?;

    server_handle.abort();
    Ok(())
}
