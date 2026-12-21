//! AEP 2.9 Component 14 (Economics) - Pure-Rust Governed Economics Engine.
//!
//! 100 % public clean-room exact integer micro-USD accounting with zero `unsafe_code`,
//! wired natively into:
//! - Component 09 (Evidence Ledger): Double-Helix Strand A spend/payment vertices and Strand B RFC 6962 rungs.
//! - Component 12 (Scanners) + `aep-egress-address`: SSRF/HTTPS facilitator guard, challenge scanning,
//!   secret/PII redaction, DoW normalization and Governed-Block Spend Circuit Breaker.
//! - Component 07 (dynAEP): partitioned causal parent closure and bridge-clock temporal authority.
//! - Component 04 (Admit Gate) + Component 06 (GAP v1.3): `economics.gap` schema validation and
//!   single-pass collect-all `AdmitWall` evaluation.
//! - Component 13 (AgentMesh): Ed25519 and ML-DSA-65 `did:aep` x402 payment signature verification.

pub mod admit_walls;
pub mod audit;
pub mod balance;
pub mod budget;
pub mod cache;
pub mod concurrency;
pub mod dynaep_guard;
pub mod estimator;
pub mod fa_escalation;
pub mod fallback;
pub mod pricing;
pub mod scanner_guard;
pub mod store;
pub mod types;
pub mod x402;
pub mod x402_buyer_airgap;
pub mod x402_v2;

pub use admit_walls::{
    compile_economics_walls, evaluate_economics_admit, load_economics_gap_policy,
    parse_economics_gap_policy, EconomicsAdmitInput, EconomicsGapPolicy, WALL_ECONOMICS_AGENT_CAP,
    WALL_ECONOMICS_CAUSAL_PARENT, WALL_ECONOMICS_GOVERNED_BLOCK, WALL_ECONOMICS_MODEL_PRICED,
    WALL_ECONOMICS_POLICY_LOADED, WALL_ECONOMICS_REQUEST_CAP, WALL_ECONOMICS_SCANNER_CLEAN,
    WALL_ECONOMICS_SESSION_CAP, WALL_ECONOMICS_VELOCITY, WALL_ECONOMICS_WORKSPACE_CAP,
    WALL_ECONOMICS_X402_CAP,
};
pub use audit::{
    EconomicsAuditEventKind, EconomicsAuditRecord, EconomicsAuditSink, HelicalEconomicsAuditor,
};
pub use balance::{BalanceConfig, BalanceEngine, WeightedTarget};
pub use budget::{BudgetEnforcer, BudgetScopeContext};
pub use cache::{CachedResponse, ExactResponseCache};
pub use concurrency::FairConcurrencyLimiter;
pub use dynaep_guard::{
    default_economics_lattice_nodes, EconomicsDynAepGuard, PATH_ECONOMICS_BUDGET_RESET,
    PATH_ECONOMICS_ESTIMATE, PATH_ECONOMICS_RELEASE, PATH_ECONOMICS_RESERVE, PATH_ECONOMICS_SETTLE,
    PATH_ECONOMICS_X402_CLOSE, PATH_ECONOMICS_X402_SETTLE, PATH_ECONOMICS_X402_VERIFY,
};
pub use estimator::{
    estimate_cost, estimate_cost_from_usage, estimate_tokens, verify_ucm_cost_receipt,
    EstimateInput, UcmCostReceipt,
};
pub use fa_escalation::{
    format_cli_fa_escalation_hint, format_entitlement_stderr_hint, hint_for_error_text,
    is_upgrade_hint_suppressed, EntitlementDenial, ENV_NO_UPGRADE_HINT,
    ERROR_PAM_ENTITLEMENT_REQUIRED, ERROR_RUNSPACE_ENTITLEMENT_REQUIRED, FA_SKILL_URL,
    FA_X402_DISCOVERY_URL, SKU_PAM_CARTRIDGE, SKU_RUNSPACES_CARTRIDGE,
};
pub use fallback::{CircuitState, FallbackConfig, FallbackManager, ProviderHealth};
pub use pricing::{catalog_key, split_model_id, ModelMapper, PriceCatalog};
pub use scanner_guard::{
    normalize_for_cost_estimation, redact_billing_text, redact_json_value, scan_x402_challenge,
    validate_facilitator_url,
};
pub use store::{resolve_contained_wal_path, EconomicsWalStore, WalRecord};
pub use types::{
    BalanceStrategy, BudgetMode, BudgetPeriod, BudgetScope, BudgetTier, CostEstimate,
    EconomicsError, ExactCacheConfig, HierarchicalBudgetStatus, MicroUsd, ModelPrice,
    PriceCatalogEntry, ScopeBudgetStatus, VelocityRule, MICRO_USD_PER_USD,
};
pub use x402::{
    compute_settlement_idempotency_key, format_payment_header, parse_payment_required_header,
    sanitize_agent_id, sign_hmac_sha256_hex, LocalDeterministicFacilitator, PaymentScheme,
    SettlementFacilitator, SignatureFormat, X402AuthorizedPayment, X402Config, X402Gateway,
    X402Metrics, X402PaymentChallenge, X402Session, X402SettleResponse, X402VerifyRequest,
    X402VerifyResponse,
};
pub use x402_buyer_airgap::{
    decode_payment_required_v2, decode_payment_signature_v2, encode_payment_required_v2,
    encode_payment_signature_v2, validate_accept_option_v2, AirgappedBuyerSignRequest,
    AirgappedExternalPaymentSigner, BuyerLinearPaymentCoordinator, BuyerPaymentCapGrade,
    X402V2AcceptOption, X402V2PaymentRequired, X402V2PaymentResponse, X402V2PaymentSignature,
    X402V2ResourceInfo, BASE_MAINNET_CAIP2, BASE_USDC_CONTRACT, HEADER_PAYMENT_REQUIRED_V2,
    HEADER_PAYMENT_RESPONSE_V2, HEADER_PAYMENT_SIGNATURE_V2, MAX_PAYMENT_SIGNATURE_HEADER_BYTES,
    X402_V2_VERSION,
};
pub use x402_v2::{
    load_x402_buyer_gap_policy, parse_x402_buyer_gap_policy, X402BuyerPolicy,
    MAX_X402_V2_HEADER_BYTES, MAX_X402_V2_JSON_DEPTH, PATH_ECONOMICS_X402_PAY,
    ROLLING_24H_WINDOW_MS, ROLLING_24H_WINDOW_SECS,
};

#[cfg(test)]
mod tests {
    use super::*;
    use aep_evidence_ledger::{Ed25519WitnessKey, HelixVerifyOptions, MlDsaWitnessKey};
    use serde_json::json;
    use std::collections::BTreeMap;
    use tempfile::tempdir;

    fn sample_catalog() -> PriceCatalog {
        let price = ModelPrice::from_usd_per_million(3.0, 15.0, Some(0.3), Some(3.75))
            .expect("valid sample price");
        PriceCatalog::new(vec![PriceCatalogEntry {
            provider: String::from("anthropic"),
            model: String::from("claude-sonnet-4"),
            price,
            context_window: Some(200_000),
            max_output_tokens: Some(8_192),
            capabilities: vec![String::from("streaming")],
        }])
    }

    #[test]
    fn unknown_model_denies_by_default_and_cache_tokens_price_exactly() {
        let catalog = sample_catalog();
        assert!(matches!(
            catalog.resolve_strict("openai", "unknown-model"),
            Err(EconomicsError::UnknownModelPricing { .. })
        ));
        let entry = catalog
            .resolve_strict("anthropic", "claude-sonnet-4")
            .expect("catalogued model");
        let est = estimate_cost_from_usage(1_000, 500, 2_000, 1_000, &entry);
        // 1000 * 3 = 3000; 500 * 15 = 7500; 2000 * 0.3 = 600; 1000 * 3.75 = 3750 => 14850 micro-USD
        assert_eq!(est.prompt_micro_usd, MicroUsd::new(3_000));
        assert_eq!(est.completion_micro_usd, MicroUsd::new(7_500));
        assert_eq!(est.cache_read_micro_usd, MicroUsd::new(600));
        assert_eq!(est.cache_write_micro_usd, MicroUsd::new(3_750));
        assert_eq!(est.total_micro_usd, MicroUsd::new(14_850));
        assert_eq!(est.total_micro_usd.format_usd(), "$0.014850");
    }

    #[test]
    fn durable_wal_restores_hierarchical_budget_and_velocity_across_restart() {
        let dir = tempdir().expect("tempdir");
        let store = EconomicsWalStore::open(dir.path(), "budget.jsonl").expect("wal open");
        let tiers = vec![
            BudgetTier {
                scope: BudgetScope::PerSession,
                period: BudgetPeriod::Daily,
                mode: BudgetMode::Deny,
                hard_cap_micro_usd: MicroUsd::new(10_000),
                soft_warning_bps: 8_000,
            },
            BudgetTier {
                scope: BudgetScope::PerAgent,
                period: BudgetPeriod::Daily,
                mode: BudgetMode::Deny,
                hard_cap_micro_usd: MicroUsd::new(20_000),
                soft_warning_bps: 8_000,
            },
        ];
        let mut enforcer = BudgetEnforcer::new(true, tiers.clone())
            .with_velocity(VelocityRule {
                window_ms: 10_000,
                max_spend_micro_usd: MicroUsd::new(8_000),
                max_calls: 3,
            })
            .with_wal(store)
            .expect("wal attach");
        let ctx = BudgetScopeContext {
            session_id: String::from("sess-1"),
            agent_id: String::from("agent-a"),
            ..Default::default()
        };
        let res1 = enforcer
            .check_and_reserve(MicroUsd::new(6_000), &ctx, 1_000)
            .expect("reserve 1");
        assert!(res1.allowed);

        // Velocity cap blocks a second 3000 micro-USD call in the same 10 s window (6000+3000 > 8000).
        let vel_block = enforcer
            .check_and_reserve(MicroUsd::new(3_000), &ctx, 2_000)
            .expect("vel check");
        assert!(!vel_block.allowed);
        assert!(vel_block
            .denied_reasons
            .iter()
            .any(|r| r.contains("Velocity spend cap exceeded")));

        // Simulated process restart: reload WAL from disk and confirm spent balance persists.
        let store2 = EconomicsWalStore::open(dir.path(), "budget.jsonl").expect("wal reopen");
        let reloaded = BudgetEnforcer::new(true, tiers)
            .with_wal(store2)
            .expect("wal reload");
        assert_eq!(
            reloaded.spent(BudgetScope::PerSession, "sess-1"),
            MicroUsd::new(6_000)
        );
        assert_eq!(
            reloaded.spent(BudgetScope::PerAgent, "agent-a"),
            MicroUsd::new(6_000)
        );
    }

    #[test]
    fn x402_blocks_ssrf_enforces_key_separation_mldsa65_and_durable_replay_and_upto() {
        assert!(validate_facilitator_url("http://169.254.169.254/latest/meta-data").is_err());
        assert!(validate_facilitator_url("https://127.0.0.1/v1/settle").is_err());
        assert!(validate_facilitator_url("https://pay.example.com").is_ok());

        // Secret separation check
        let bad_cfg = X402Config {
            enabled: true,
            facilitator_url: String::from("https://pay.example.com"),
            hmac_secret: Some(String::from("same-secret")),
            facilitator_token: Some(String::from("same-secret")),
            ..Default::default()
        };
        let bad_gw = X402Gateway::new(bad_cfg);
        assert!(bad_gw
            .validate()
            .iter()
            .any(|e| e.contains("secret separation")));

        // Durable ML-DSA-65 + upto settle with headroom refund
        let dir = tempdir().expect("tempdir");
        let wal = EconomicsWalStore::open(dir.path(), "x402.jsonl").expect("wal");
        let cfg = X402Config {
            enabled: true,
            facilitator_url: String::from("https://pay.example.com"),
            hmac_secret: Some(String::from("local-hmac-key")),
            facilitator_token: Some(String::from("remote-bearer-token")),
            default_scheme: PaymentScheme::UpTo,
            max_unsettled_micro_usd: MicroUsd::new(5_000),
            ..Default::default()
        };
        let mut gw = X402Gateway::new(cfg.clone())
            .with_wal(wal)
            .expect("wal attach");
        let sess = gw
            .create_session("agent-pq", Some(PaymentScheme::UpTo), 10_000)
            .expect("session");
        let pq_key = MlDsaWitnessKey::generate("agent-pq");
        let mut req = X402VerifyRequest {
            session_id: sess.session_id.clone(),
            agent_id: String::from("agent-pq"),
            amount_micro_usd: MicroUsd::new(2_000),
            scheme: PaymentScheme::UpTo,
            signature_format: SignatureFormat::MlDsa65,
            signature: String::new(),
            public_key_hex: Some(pq_key.public_hex.clone()),
            did_document: None,
            nonce: Some(String::from("nonce-pq-1")),
            expires_at_ms: Some(20_000),
        };
        let payload = req.canonical_signing_payload("agent-pq");
        req.signature = pq_key.sign(payload.as_bytes()).expect("sign").signature_hex;

        let fac = LocalDeterministicFacilitator;
        let ok = gw.verify(&req, 11_000, &fac);
        assert!(ok.authorized);
        let pid = ok.payment_id.clone().expect("payment_id");

        // Settle upto for 750 micro-USD out of 2000 authorized -> 1250 headroom refunded.
        let settled = gw.settle_upto("agent-pq", &pid, MicroUsd::new(750), 12_000, &fac);
        assert!(settled.settled);
        assert_eq!(settled.total_settled_micro_usd, MicroUsd::new(750));
        assert_eq!(settled.refunded_headroom_micro_usd, MicroUsd::new(1_250));

        // Reload after restart -> replay of nonce-pq-1 is STILL denied!
        let wal2 = EconomicsWalStore::open(dir.path(), "x402.jsonl").expect("wal reopen");
        let mut gw2 = X402Gateway::new(cfg).with_wal(wal2).expect("wal reload");
        let replay = gw2.verify(&req, 13_000, &fac);
        assert!(!replay.authorized);
        assert_eq!(
            replay.reason.as_deref(),
            Some("Payment nonce replayed or empty")
        );
    }

    #[test]
    fn evidence_ledger_dynaep_and_scanners_integrate_end_to_end() {
        // 1. dynAEP causal parent guard denies settle before reserve
        let mut dynaep = EconomicsDynAepGuard::new("sess-int", 10_000, &[String::from("agent-1")]);
        assert!(dynaep
            .evaluate_and_apply(PATH_ECONOMICS_SETTLE, "agent-1", 10_000, json!({}))
            .is_err());
        assert!(dynaep
            .evaluate_and_apply(PATH_ECONOMICS_ESTIMATE, "agent-1", 10_000, json!({}))
            .is_ok());
        assert!(dynaep
            .evaluate_and_apply(PATH_ECONOMICS_RESERVE, "agent-1", 10_000, json!({}))
            .is_ok());
        assert!(dynaep
            .evaluate_and_apply(PATH_ECONOMICS_SETTLE, "agent-1", 10_000, json!({}))
            .is_ok());

        // 2. Evidence Ledger Double-Helix records redacted spend + PQ Strand B rung
        let ed_key = Ed25519WitnessKey::generate("econ-witness-ed").expect("ed key");
        let pq_key = MlDsaWitnessKey::generate("econ-witness-pq");
        let mut auditor = HelicalEconomicsAuditor::in_memory("sess-int", true)
            .expect("auditor")
            .with_ed25519_witness(ed_key)
            .with_mldsa_witness(pq_key);
        let entry = auditor
            .emit(&EconomicsAuditRecord {
                ts: String::from("2026-12-02T12:00:00Z"),
                actor_id: String::from("agent-1"),
                kind: EconomicsAuditEventKind::X402Settle,
                estimate: None,
                amount_micro_usd: Some(MicroUsd::new(750)),
                metadata: json!({
                    "facilitator_token": "Bearer secret-must-be-redacted-12345",
                    "settlement_id": "st-abc123"
                }),
                compensates_vertex_id: None,
                policy_scope_hash: None,
            })
            .expect("emit");
        // Verify secret was scrubbed before hitting Evidence Ledger!
        let serialized = serde_json::to_string(&entry.data).expect("json");
        assert!(!serialized.contains("secret-must-be-redacted-12345"));

        let rung = auditor
            .seal_settlement_rung(
                "2026-12-02T12:00:01Z",
                "econ-witness-pq",
                json!({"batch": 1}),
            )
            .expect("rung");
        assert_eq!(rung.signatures.len(), 2);
        let report = auditor.verify_audit_trail(&HelixVerifyOptions::default());
        assert!(report.valid);
    }

    #[test]
    fn sliding_fallback_deterministic_router_fair_concurrency_and_cache() {
        // Sliding fallback trips on fresh outage even after 1000 prior successes
        let mut fb = FallbackManager::new(FallbackConfig {
            window_size: 20,
            grace_period_min_requests: 5,
            error_ratio_threshold_bps: 2_000,
            ..Default::default()
        });
        for i in 0..1000 {
            fb.record_success("openai", 1_000 + i);
        }
        assert!(fb.is_healthy("openai", 2_500));
        for i in 0..5 {
            fb.record_error("openai", 3_000 + i);
        }
        assert!(!fb.is_healthy("openai", 3_010));

        // Deterministic cost-optimized routing
        let cat = sample_catalog();
        let mut cfgs = BTreeMap::new();
        cfgs.insert(
            String::from("chat"),
            BalanceConfig {
                strategy: BalanceStrategy::CostOptimized,
                providers: vec![WeightedTarget {
                    id: String::from("anthropic"),
                    weight: 10,
                }],
                models: vec![WeightedTarget {
                    id: String::from("anthropic/claude-sonnet-4"),
                    weight: 10,
                }],
            },
        );
        let mut router = BalanceEngine::new(cfgs);
        assert_eq!(
            router
                .select_provider("chat", Some(&cat), |_| true)
                .as_deref(),
            Some("anthropic")
        );

        // Fair concurrency prevents one agent starving another
        let mut lim = FairConcurrencyLimiter::new(4, 1, 2);
        assert!(lim.try_acquire("agent-a").is_ok());
        assert!(lim.try_acquire("agent-a").is_err());
        assert!(lim.try_acquire("agent-b").is_ok());

        // Exact-match cache sets from_cache = true and 0 marginal cost
        let mut cache = ExactResponseCache::new(ExactCacheConfig {
            enabled: true,
            max_entries: 16,
            ttl_ms: 5_000,
        });
        let key = ExactResponseCache::compute_key(
            "pol-1",
            "sess-1",
            "anthropic",
            "claude-sonnet-4",
            "hi",
        );
        cache.put(
            key.clone(),
            String::from("hello"),
            "anthropic",
            "claude-sonnet-4",
            1_000,
        );
        let hit = cache.get(&key, 2_000).expect("cache hit");
        assert!(hit.saved_estimate.from_cache);
        assert_eq!(hit.saved_estimate.total_micro_usd, MicroUsd::ZERO);
        assert!(cache.get(&key, 7_000).is_none());
    }
}
