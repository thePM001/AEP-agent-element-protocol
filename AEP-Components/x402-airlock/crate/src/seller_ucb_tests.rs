use super::*;
use crate::buyer_firewall::InMemoryNonceLockStore;
use crate::codec::encode_payment_signature_header;
use aep_lattice_crypto::generate_sign_keypair;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

struct CountingVerifier {
    calls: AtomicUsize,
    deny: bool,
}

impl SellerSettlementVerifier for CountingVerifier {
    fn verify_and_settle(
        &self,
        request: &SellerSettlementRequest,
    ) -> Result<SellerSettlementReceipt, AirlockError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.deny {
            return Err(AirlockError::SignerDenied(String::from(
                "settlement rejected",
            )));
        }
        Ok(SellerSettlementReceipt {
            tx_hash: format!("0xtx_{}", request.auth_nonce),
            payer_wallet: request.payer_wallet.clone(),
            network: request.chain_id.clone(),
        })
    }
}

fn sample_route() -> SellerUcbRoutePricing {
    SellerUcbRoutePricing {
        route_path: String::from("/ucb/v1/paid-query"),
        resource: X402V2Resource {
            url: String::from("https://selfhost.example/ucb/v1/paid-query"),
            description: String::from("Self-hosted UCB monetized query"),
            mime_type: String::from("application/json"),
            service_name: Some(String::from("selfhost-ucb")),
            tags: vec![String::from("ucb"), String::from("self-hosted")],
            icon_url: None,
        },
        accept: X402V2Accept {
            scheme: String::from("exact"),
            network: String::from("eip155:8453"),
            amount: String::from("25000"),
            asset: String::from("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
            pay_to: String::from("0x111122223333444455556666777788889999aabb"),
            max_timeout_seconds: 300,
            extra: BTreeMap::new(),
        },
        bazaar: Some(BazaarExtension {
            route_template: String::from("/ucb/v1/paid-query"),
            info: json!({
                "input": { "type": "http", "method": "POST" },
                "output": { "type": "json" }
            }),
            schema: json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "required": ["input", "output"],
                "properties": {
                    "input": {
                        "type": "object",
                        "required": ["type", "method"],
                        "properties": {
                            "type": { "const": "http" },
                            "method": { "const": "POST" }
                        }
                    },
                    "output": {
                        "type": "object",
                        "required": ["type"],
                        "properties": { "type": { "const": "json" } }
                    }
                }
            }),
        }),
    }
}

fn sample_middleware() -> SellerUcbMiddleware {
    SellerUcbMiddleware::new(
        SellerUcbConfig {
            routes: vec![sample_route()],
            require_bazaar_validation: true,
            max_header_bytes: MAX_HEADER_BYTES,
            max_json_depth: MAX_JSON_DEPTH,
            refund_voucher_ttl_secs: REFUND_CLAIM_MAX_TTL_SECS,
            issuer_did: String::from("did:aep:selfhost-ucb-01"),
            issuer_spiffe_id: String::from("spiffe://selfhost.local/ucb/seller"),
        },
        generate_sign_keypair(),
    )
    .expect("middleware")
}

fn make_sig_header(nonce: &str, sig: &str) -> String {
    let route = sample_route();
    encode_payment_signature_header(&PaymentSignatureEnvelope {
        x402_version: X402_VERSION_V2,
        resource: route.resource,
        accepted: route.accept,
        payload: json!({
            "authorization": {
                "from": "0x222233334444555566667777888899990000ccdd",
                "nonce": nonce,
                "validBefore": 1_797_900_000i64
            },
            "signature": sig
        }),
        extensions: BTreeMap::new(),
    })
    .expect("encode sig")
}

#[test]
fn t01_t03_rejects_encoded_traversal_all_zero_sigs_and_ex_fx_hangars() {
    let mw = sample_middleware();
    let store = InMemoryNonceLockStore::new();
    let verifier = CountingVerifier {
        calls: AtomicUsize::new(0),
        deny: false,
    };
    for bad_uri in ["/ucb/v1/%252fpaid-query", "/ucb%2Fv1%2Fpaid-query"] {
        let out = mw
            .handle_request(
                &SellerUcbRequest {
                    method: String::from("POST"),
                    scheme: String::from("https"),
                    host: String::from("selfhost.example"),
                    raw_uri: String::from(bad_uri),
                    body: b"{}".to_vec(),
                    payment_signature_header: None,
                    now_unix: 1_797_800_000,
                },
                &store,
                &verifier,
                |_, _| Ok(b"never".to_vec()),
            )
            .expect("outcome");
        assert!(matches!(
            out,
            SellerUcbOutcome::BadRequest { status: 400, .. }
        ));
    }

    let zero_sig = make_sig_header("nonce-zero", &"0".repeat(130));
    let out_zero = mw
        .handle_request(
            &SellerUcbRequest {
                method: String::from("POST"),
                scheme: String::from("https"),
                host: String::from("selfhost.example"),
                raw_uri: String::from("/ucb/v1/paid-query"),
                body: b"{}".to_vec(),
                payment_signature_header: Some(zero_sig),
                now_unix: 1_797_800_000,
            },
            &store,
            &verifier,
            |_, _| Ok(b"never".to_vec()),
        )
        .expect("zero sig");
    assert!(matches!(
        out_zero,
        SellerUcbOutcome::BadRequest { status: 400, .. }
    ));
    assert_eq!(verifier.calls.load(Ordering::SeqCst), 0);

    for bad_namespace in ["reserved-internal-bay", "reserved-private-bay"] {
        let bad_cfg = SellerUcbConfig {
            routes: vec![sample_route()],
            require_bazaar_validation: true,
            max_header_bytes: MAX_HEADER_BYTES,
            max_json_depth: MAX_JSON_DEPTH,
            refund_voucher_ttl_secs: REFUND_CLAIM_MAX_TTL_SECS,
            issuer_did: format!("did:aep:{bad_namespace}-ucb"),
            issuer_spiffe_id: format!("spiffe://{bad_namespace}.local/ucb"),
        };
        assert!(matches!(
            bad_cfg.validate(),
            Err(AirlockError::AllowlistDenied(_))
        ));
    }
}

#[test]
fn negative_control_d_16_concurrent_replay_retries_execute_once() {
    let mw = Arc::new(sample_middleware());
    let store = Arc::new(InMemoryNonceLockStore::new());
    let verifier = Arc::new(CountingVerifier {
        calls: AtomicUsize::new(0),
        deny: false,
    });
    let exec_count = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(16));
    let sig_hdr = make_sig_header("shared-seller-nonce-16", "0xdeadbeef12345678");

    let mut handles = Vec::with_capacity(16);
    for _ in 0..16 {
        let mw_c = Arc::clone(&mw);
        let st_c = Arc::clone(&store);
        let vf_c = Arc::clone(&verifier);
        let ex_c = Arc::clone(&exec_count);
        let bar = Arc::clone(&barrier);
        let hdr = sig_hdr.clone();
        handles.push(std::thread::spawn(move || {
            bar.wait();
            mw_c.handle_request(
                &SellerUcbRequest {
                    method: String::from("POST"),
                    scheme: String::from("https"),
                    host: String::from("selfhost.example"),
                    raw_uri: String::from("/ucb/v1/paid-query?b=2&a=1"),
                    body: br#"{"q":"hello"}"#.to_vec(),
                    payment_signature_header: Some(hdr),
                    now_unix: 1_797_800_000,
                },
                st_c.as_ref(),
                vf_c.as_ref(),
                |_, _| {
                    ex_c.fetch_add(1, Ordering::SeqCst);
                    Ok(br#"{"result":"ok"}"#.to_vec())
                },
            )
            .expect("handle")
        }));
    }

    let mut fulfilled = 0usize;
    let mut conflicts = 0usize;
    for h in handles {
        match h.join().expect("join") {
            SellerUcbOutcome::Fulfilled { status: 200, .. } => fulfilled += 1,
            SellerUcbOutcome::ReplayConflict { status: 409, .. } => conflicts += 1,
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
    assert_eq!(fulfilled, 1);
    assert_eq!(conflicts, 15);
    assert_eq!(exec_count.load(Ordering::SeqCst), 1);
    assert_eq!(verifier.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn negative_control_e_post_settlement_abort_emits_verified_mldsa65_refund_claim() {
    let mw = sample_middleware();
    let store = InMemoryNonceLockStore::new();
    let verifier = CountingVerifier {
        calls: AtomicUsize::new(0),
        deny: false,
    };
    let sig_hdr = make_sig_header("nonce-refund-t12", "0xabcdef123456");

    let out = mw
        .handle_request(
            &SellerUcbRequest {
                method: String::from("POST"),
                scheme: String::from("https"),
                host: String::from("selfhost.example"),
                raw_uri: String::from("/ucb/v1/paid-query"),
                body: br#"{"q":"crash"}"#.to_vec(),
                payment_signature_header: Some(sig_hdr.clone()),
                now_unix: 1_797_800_000,
            },
            &store,
            &verifier,
            |_, _| Err(String::from("downstream tool execution aborted")),
        )
        .expect("abort outcome");

    let voucher = match out {
        SellerUcbOutcome::RefundClaimIssued {
            status: 503,
            voucher,
            ..
        } => voucher,
        other => panic!("expected RefundClaimIssued, got {other:?}"),
    };

    assert_eq!(voucher.signature_algorithm, "ML-DSA-65");
    assert_eq!(
        voucher.identity_mode,
        AGENTMESH_IDENTITY_MODE_LOCAL_ISSUANCE
    );
    assert_eq!(
        voucher.expires_at_unix - voucher.issued_at_unix,
        REFUND_CLAIM_MAX_TTL_SECS
    );
    verify_refund_claim_voucher(voucher.as_ref(), 1_797_800_010).expect("ML-DSA-65 voucher valid");

    let replay = mw
        .handle_request(
            &SellerUcbRequest {
                method: String::from("POST"),
                scheme: String::from("https"),
                host: String::from("selfhost.example"),
                raw_uri: String::from("/ucb/v1/paid-query"),
                body: br#"{"q":"crash"}"#.to_vec(),
                payment_signature_header: Some(sig_hdr),
                now_unix: 1_797_800_020,
            },
            &store,
            &verifier,
            |_, _| panic!("downstream must never execute twice on replay"),
        )
        .expect("replay");
    assert!(matches!(
        replay,
        SellerUcbOutcome::ReplayConflict {
            status: 409,
            existing_state: NonceLockState::RefundClaim,
            voucher_id: Some(ref vid),
            ..
        } if vid == &voucher.voucher_id
    ));
}
