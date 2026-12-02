//! Algebraic property proofs (`proptest`) for AEP 2.9 Component 14 (Economics).
//!
//! Proves exact integer conservation, non-underflow release, reservation-to-settlement
//! exactness, zero floating-point drift and monotone sliding-window eviction.

use aep_economics::{
    estimate_cost_from_usage, BudgetEnforcer, BudgetMode, BudgetPeriod, BudgetScope,
    BudgetScopeContext, BudgetTier, MicroUsd, ModelPrice, PriceCatalogEntry, VelocityRule,
};
use proptest::prelude::*;

proptest! {
    #[test]
    fn micro_usd_reserve_release_settle_conserves_exact_integer_balance(
        cap in 1_000u64..1_000_000u64,
        reserve_a in 1u64..500u64,
        actual_a in 0u64..500u64,
        reserve_b in 1u64..400u64,
    ) {
        let tiers = vec![BudgetTier {
            scope: BudgetScope::PerSession,
            period: BudgetPeriod::Daily,
            mode: BudgetMode::Deny,
            hard_cap_micro_usd: MicroUsd::new(cap as u128),
            soft_warning_bps: 8_000,
        }];
        let mut enforcer = BudgetEnforcer::new(true, tiers);
        let ctx = BudgetScopeContext {
            session_id: String::from("prop-sess"),
            agent_id: String::from("prop-agent"),
            ..Default::default()
        };

        let s1 = enforcer
            .check_and_reserve(MicroUsd::new(reserve_a as u128), &ctx, 1_000)
            .expect("reserve_a");
        prop_assert!(s1.allowed);
        prop_assert_eq!(enforcer.spent(BudgetScope::PerSession, "prop-sess").raw(), reserve_a as u128);

        enforcer
            .settle_actual(MicroUsd::new(reserve_a as u128), MicroUsd::new(actual_a as u128), &ctx, 1_100)
            .expect("settle_a");
        prop_assert_eq!(enforcer.spent(BudgetScope::PerSession, "prop-sess").raw(), actual_a as u128);

        let s2 = enforcer
            .check_and_reserve(MicroUsd::new(reserve_b as u128), &ctx, 1_200)
            .expect("reserve_b");
        prop_assert!(s2.allowed);
        enforcer
            .release(MicroUsd::new(reserve_b as u128), &ctx, 1_300)
            .expect("release_b");
        prop_assert_eq!(enforcer.spent(BudgetScope::PerSession, "prop-sess").raw(), actual_a as u128);

        // Excess release never underflows below zero
        enforcer
            .release(MicroUsd::new(cap as u128 * 10), &ctx, 1_400)
            .expect("excess release");
        prop_assert_eq!(enforcer.spent(BudgetScope::PerSession, "prop-sess"), MicroUsd::ZERO);
    }

    #[test]
    fn exact_cost_estimate_is_monotone_and_additive(
        in_toks in 0u64..100_000u64,
        out_toks in 0u64..100_000u64,
        cr_toks in 0u64..100_000u64,
        cw_toks in 0u64..100_000u64,
        p_rate in 0u64..50_000_000u64,
        c_rate in 0u64..100_000_000u64,
    ) {
        let entry = PriceCatalogEntry {
            provider: String::from("test"),
            model: String::from("m1"),
            price: ModelPrice {
                prompt_per_million_micro_usd: p_rate as u128,
                completion_per_million_micro_usd: c_rate as u128,
                cache_read_per_million_micro_usd: Some((p_rate / 10) as u128),
                cache_write_per_million_micro_usd: Some(p_rate as u128),
            },
            context_window: None,
            max_output_tokens: None,
            capabilities: Vec::new(),
        };
        let est = estimate_cost_from_usage(in_toks, out_toks, cr_toks, cw_toks, &entry);
        let sum = est
            .prompt_micro_usd
            .saturating_add(est.completion_micro_usd)
            .saturating_add(est.cache_read_micro_usd)
            .saturating_add(est.cache_write_micro_usd);
        prop_assert_eq!(est.total_micro_usd, sum);

        // Monotonicity: adding input tokens never lowers total cost
        let est_more = estimate_cost_from_usage(in_toks + 1, out_toks, cr_toks, cw_toks, &entry);
        prop_assert!(est_more.total_micro_usd >= est.total_micro_usd);
    }

    #[test]
    fn velocity_window_evicts_expired_spend_monotonically(
        first_spend in 500u64..1_000u64,
        second_spend in 500u64..1_000u64,
    ) {
        let cap = 100_000u128;
        let tiers = vec![BudgetTier {
            scope: BudgetScope::PerAgent,
            period: BudgetPeriod::Daily,
            mode: BudgetMode::Deny,
            hard_cap_micro_usd: MicroUsd::new(cap),
            soft_warning_bps: 0,
        }];
        let mut enforcer = BudgetEnforcer::new(true, tiers).with_velocity(VelocityRule {
            window_ms: 10_000,
            max_spend_micro_usd: MicroUsd::new(1_000),
            max_calls: 10,
        });
        let ctx = BudgetScopeContext {
            agent_id: String::from("vel-agent"),
            ..Default::default()
        };

        let r1 = enforcer
            .check_and_reserve(MicroUsd::new(first_spend as u128), &ctx, 1_000)
            .expect("r1");
        prop_assert!(r1.allowed);

        // Within window (t=5_000): combined > 1000 denies when sum exceeds 1000
        let within = enforcer.check_all(MicroUsd::new(second_spend as u128), &ctx, 5_000);
        if (first_spend as u128) + (second_spend as u128) > 1_000 {
            prop_assert!(!within.allowed);
        }

        // After window expires (t=12_000 > 1_000 + 10_000): second_spend <= 1000 is allowed
        let after = enforcer.check_all(MicroUsd::new(second_spend as u128), &ctx, 12_000);
        prop_assert!(after.allowed);
    }
}
