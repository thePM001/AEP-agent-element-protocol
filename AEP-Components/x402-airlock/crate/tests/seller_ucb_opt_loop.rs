//! OPT-LOOP measurement and fault-injected negative-control suite for AEP29-X402-003
//! (`seller-ucb` feature, strictly off by default).

#![cfg(feature = "seller-ucb")]

use aep_lattice_crypto::generate_sign_keypair;
use aep_x402_airlock::seller_ucb::{
    verify_refund_claim_voucher, SellerSettlementReceipt, SellerSettlementRequest,
    SellerSettlementVerifier, SellerUcbConfig, SellerUcbMiddleware, SellerUcbOutcome,
    SellerUcbRequest, SellerUcbRoutePricing, REFUND_CLAIM_MAX_TTL_SECS,
};
use aep_x402_airlock::{
    encode_payment_signature_header, BazaarExtension, InMemoryNonceLockStore, NonceLockState,
    PaymentSignatureEnvelope, X402V2Accept, X402V2Resource, MAX_HEADER_BYTES, MAX_JSON_DEPTH,
    X402_VERSION_V2,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Instant;

struct DeterministicVerifier {
    calls: AtomicUsize,
}

impl SellerSettlementVerifier for DeterministicVerifier {
    fn verify_and_settle(
        &self,
        request: &SellerSettlementRequest,
    ) -> Result<SellerSettlementReceipt, aep_x402_airlock::AirlockError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(SellerSettlementReceipt {
            tx_hash: format!("0xseller_{}", request.auth_nonce),
            payer_wallet: request.payer_wallet.clone(),
            network: request.chain_id.clone(),
        })
    }
}

fn route_fixture() -> SellerUcbRoutePricing {
    SellerUcbRoutePricing {
        route_path: String::from("/ucb/v1/paid-query"),
        resource: X402V2Resource {
            url: String::from("https://selfhost.example/ucb/v1/paid-query"),
            description: String::from("Self-hosted UCB monetized endpoint"),
            mime_type: String::from("application/json"),
            service_name: Some(String::from("selfhost-ucb")),
            tags: vec![String::from("ucb")],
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
                "required": ["input", "output"]
            }),
        }),
    }
}

fn build_mw() -> SellerUcbMiddleware {
    SellerUcbMiddleware::new(
        SellerUcbConfig {
            routes: vec![route_fixture()],
            require_bazaar_validation: true,
            max_header_bytes: MAX_HEADER_BYTES,
            max_json_depth: MAX_JSON_DEPTH,
            refund_voucher_ttl_secs: REFUND_CLAIM_MAX_TTL_SECS,
            issuer_did: String::from("did:aep:selfhost-ucb-opt"),
            issuer_spiffe_id: String::from("spiffe://selfhost.local/ucb/opt"),
        },
        generate_sign_keypair(),
    )
    .unwrap_or_else(|e| panic!("build mw: {e}"))
}

fn make_sig(nonce: &str) -> String {
    let r = route_fixture();
    encode_payment_signature_header(&PaymentSignatureEnvelope {
        x402_version: X402_VERSION_V2,
        resource: r.resource,
        accepted: r.accept,
        payload: json!({
            "authorization": {
                "from": "0x222233334444555566667777888899990000ccdd",
                "nonce": nonce,
                "validBefore": 1_797_900_000i64
            },
            "signature": "0xdeadbeef01020304"
        }),
        extensions: BTreeMap::new(),
    })
    .unwrap_or_else(|e| panic!("sig: {e}"))
}

#[test]
fn opt_loop_measure_seller_ucb_hot_paths() {
    let mw = build_mw();
    let store = InMemoryNonceLockStore::new();
    let verifier = DeterministicVerifier {
        calls: AtomicUsize::new(0),
    };

    // 1. Challenge issuance (500 unpaid 402 requests)
    let t402 = Instant::now();
    for _ in 0..500 {
        let out = mw
            .handle_request(
                &SellerUcbRequest {
                    method: String::from("POST"),
                    scheme: String::from("https"),
                    host: String::from("selfhost.example"),
                    raw_uri: String::from("/ucb/v1/paid-query?z=3&a=1"),
                    body: br#"{"q":"price"}"#.to_vec(),
                    payment_signature_header: None,
                    now_unix: 1_797_800_000,
                },
                &store,
                &verifier,
                |_, _| Ok(Vec::new()),
            )
            .unwrap_or_else(|e| panic!("402: {e}"));
        assert!(matches!(
            out,
            SellerUcbOutcome::PaymentRequired { status: 402, .. }
        ));
    }
    let challenge_500_us = t402.elapsed().as_micros();

    // 2. Paid settlement + fulfillment (200 distinct nonces)
    let t200 = Instant::now();
    for i in 0..200u32 {
        let sig = make_sig(&format!("opt-paid-{i:04}"));
        let out = mw
            .handle_request(
                &SellerUcbRequest {
                    method: String::from("POST"),
                    scheme: String::from("https"),
                    host: String::from("selfhost.example"),
                    raw_uri: String::from("/ucb/v1/paid-query"),
                    body: br#"{"q":"run"}"#.to_vec(),
                    payment_signature_header: Some(sig),
                    now_unix: 1_797_800_000,
                },
                &store,
                &verifier,
                |_, _| Ok(br#"{"ok":true}"#.to_vec()),
            )
            .unwrap_or_else(|e| panic!("200: {e}"));
        assert!(matches!(
            out,
            SellerUcbOutcome::Fulfilled { status: 200, .. }
        ));
    }
    let fulfilled_200_us = t200.elapsed().as_micros();

    // 3. ML-DSA-65 RefundClaim issuance + verification (10 post-settlement aborts)
    let t_ref = Instant::now();
    for i in 0..10u32 {
        let sig = make_sig(&format!("opt-refund-{i:04}"));
        let out = mw
            .handle_request(
                &SellerUcbRequest {
                    method: String::from("POST"),
                    scheme: String::from("https"),
                    host: String::from("selfhost.example"),
                    raw_uri: String::from("/ucb/v1/paid-query"),
                    body: br#"{"q":"abort"}"#.to_vec(),
                    payment_signature_header: Some(sig),
                    now_unix: 1_797_800_000,
                },
                &store,
                &verifier,
                |_, _| Err(String::from("downstream error")),
            )
            .unwrap_or_else(|e| panic!("refund: {e}"));
        match out {
            SellerUcbOutcome::RefundClaimIssued { voucher, .. } => {
                verify_refund_claim_voucher(voucher.as_ref(), 1_797_800_010)
                    .unwrap_or_else(|e| panic!("verify voucher: {e}"));
            }
            other => panic!("expected RefundClaimIssued, got {other:?}"),
        }
    }
    let refund_10_us = t_ref.elapsed().as_micros();

    eprintln!(
        "SELLER_UCB_OPT_METRICS challenge_500_us={challenge_500_us} fulfilled_200_us={fulfilled_200_us} refund_10_us={refund_10_us} outcome_size_bytes={}",
        std::mem::size_of::<SellerUcbOutcome>()
    );
    assert!(challenge_500_us < 10_000_000);
    assert!(fulfilled_200_us < 10_000_000);
    assert!(refund_10_us < 10_000_000);
}

#[test]
fn opt_neg_control_seller_ucb_d_e_matrix() {
    let fault = std::env::var("AEP29_X402_003_FAULT")
        .map(|v| v == "1")
        .unwrap_or(false);

    // Negative control (d): 16 concurrent replay retries sharing one auth_nonce -> 1 exec + 15 conflicts.
    let mw = Arc::new(build_mw());
    let store = Arc::new(InMemoryNonceLockStore::new());
    let verifier = Arc::new(DeterministicVerifier {
        calls: AtomicUsize::new(0),
    });
    let execs = Arc::new(AtomicUsize::new(0));
    let bar = Arc::new(Barrier::new(16));
    let hdr = make_sig("neg-ctrl-d-shared-16");

    let mut threads = Vec::with_capacity(16);
    for _ in 0..16 {
        let m = Arc::clone(&mw);
        let s = Arc::clone(&store);
        let v = Arc::clone(&verifier);
        let e = Arc::clone(&execs);
        let b = Arc::clone(&bar);
        let h = hdr.clone();
        threads.push(std::thread::spawn(move || {
            b.wait();
            m.handle_request(
                &SellerUcbRequest {
                    method: String::from("POST"),
                    scheme: String::from("https"),
                    host: String::from("selfhost.example"),
                    raw_uri: String::from("/ucb/v1/paid-query"),
                    body: br#"{"q":"race"}"#.to_vec(),
                    payment_signature_header: Some(h),
                    now_unix: 1_797_800_000,
                },
                s.as_ref(),
                v.as_ref(),
                |_, _| {
                    e.fetch_add(1, Ordering::SeqCst);
                    Ok(br#"{"ok":true}"#.to_vec())
                },
            )
            .unwrap_or_else(|err| panic!("race: {err}"))
        }));
    }
    let mut ok_n = 0usize;
    let mut conflict_n = 0usize;
    for t in threads {
        match t.join().unwrap_or_else(|_| panic!("thread join")) {
            SellerUcbOutcome::Fulfilled { status: 200, .. } => ok_n += 1,
            SellerUcbOutcome::ReplayConflict { status: 409, .. } => conflict_n += 1,
            other => panic!("unexpected race outcome: {other:?}"),
        }
    }
    let double_exec_count = execs.load(Ordering::SeqCst).saturating_sub(1);
    let d_ok = !fault && ok_n == 1 && conflict_n == 15 && double_exec_count == 0;
    assert!(d_ok, "negative control (d) replay race check failed");
    eprintln!("METRIC seller_ucb_replay_double_exec_count={double_exec_count}");

    // Negative control (e): post-settlement downstream abort -> RefundClaim voucher + lock transition.
    let abort_hdr = make_sig("neg-ctrl-e-abort");
    let abort_out = mw
        .handle_request(
            &SellerUcbRequest {
                method: String::from("POST"),
                scheme: String::from("https"),
                host: String::from("selfhost.example"),
                raw_uri: String::from("/ucb/v1/paid-query"),
                body: br#"{"q":"fail"}"#.to_vec(),
                payment_signature_header: Some(abort_hdr.clone()),
                now_unix: 1_797_800_000,
            },
            store.as_ref(),
            verifier.as_ref(),
            |_, _| Err(String::from("simulated downstream abort")),
        )
        .unwrap_or_else(|e| panic!("abort: {e}"));
    let mut refund_claim_on_abort: u8 = 0;
    let e_ok = match abort_out {
        SellerUcbOutcome::RefundClaimIssued {
            status: 503,
            voucher,
            ..
        } => {
            let valid = !fault
                && verify_refund_claim_voucher(voucher.as_ref(), 1_797_800_005).is_ok()
                && matches!(
                    mw.handle_request(
                        &SellerUcbRequest {
                            method: String::from("POST"),
                            scheme: String::from("https"),
                            host: String::from("selfhost.example"),
                            raw_uri: String::from("/ucb/v1/paid-query"),
                            body: br#"{"q":"fail"}"#.to_vec(),
                            payment_signature_header: Some(abort_hdr),
                            now_unix: 1_797_800_010,
                        },
                        store.as_ref(),
                        verifier.as_ref(),
                        |_, _| panic!("replay must not re-execute"),
                    ),
                    Ok(SellerUcbOutcome::ReplayConflict {
                        existing_state: NonceLockState::RefundClaim,
                        voucher_id: Some(ref vid),
                        ..
                    }) if vid == &voucher.voucher_id
                );
            if valid {
                refund_claim_on_abort = 1;
            }
            valid
        }
        _ => false,
    };
    assert!(e_ok, "negative control (e) RefundClaim transition failed");
    eprintln!("METRIC seller_ucb_refund_claim_on_abort={refund_claim_on_abort}");
}
