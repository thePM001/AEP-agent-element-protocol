//! Concrete `aep_live_entry::X402WallProvider` compiling all 11 `WALL_ECONOMICS_*` walls
//! plus 6 `WALL_X402_BUYER_*` walls and running `aep-scanners` over `PAYMENT-REQUIRED`
//! descriptions and outbound bodies inside `LiveEntry.extra_walls` for `economics:x402:pay`.

use crate::buyer_firewall::{compile_x402_buyer_walls, X402BuyerAdmitInput};
use crate::uri::canonicalize_request_path_cow;
use aep_economics::{
    compile_economics_walls, scan_x402_challenge, BudgetEnforcer, BudgetScopeContext,
    EconomicsAdmitInput, EconomicsGapPolicy, MicroUsd, X402BuyerPolicy,
};
use aep_kernel_types::AdmitWall;
use aep_live_entry::X402WallProvider;
use serde_json::Value;
use std::sync::Mutex;

/// Thread-safe Economics + buyer-side x402 v2 firewall wall provider attached to `LiveEntry`.
#[derive(Debug)]
pub struct X402BuyerGateState {
    pub economics_policy: EconomicsGapPolicy,
    pub buyer_policy: X402BuyerPolicy,
    budget: Mutex<BudgetEnforcer>,
}

impl X402BuyerGateState {
    pub fn new(economics_policy: EconomicsGapPolicy, buyer_policy: X402BuyerPolicy) -> Self {
        let budget = economics_policy.build_budget_enforcer();
        Self {
            economics_policy,
            buyer_policy,
            budget: Mutex::new(budget),
        }
    }
}

fn parse_micro_usd(val: Option<&Value>) -> MicroUsd {
    match val {
        Some(Value::Number(n)) => n
            .as_u64()
            .map(|v| MicroUsd::new(u128::from(v)))
            .unwrap_or(MicroUsd::ZERO),
        Some(Value::String(s)) => s
            .trim()
            .parse::<u128>()
            .map(MicroUsd::new)
            .unwrap_or(MicroUsd::ZERO),
        _ => MicroUsd::ZERO,
    }
}

fn payload_str<'a>(payload: &'a Value, key: &str) -> &'a str {
    payload
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
}

impl X402WallProvider for X402BuyerGateState {
    fn compile_x402_pay_walls(&self, event: &Value, agent_id: &str, now_ms: i64) -> Vec<AdmitWall> {
        let payload = event.get("payload").unwrap_or(&Value::Null);
        let proposed = parse_micro_usd(payload.get("proposed_micro_usd"));
        let unsettled = payload
            .get("x402_proposed_unsettled_micro_usd")
            .map(|v| parse_micro_usd(Some(v)))
            .or(Some(proposed));
        let session_id = payload_str(payload, "session_id");
        let workspace_id = payload_str(payload, "workspace_id");
        let request_id = payload_str(payload, "request_id");

        let mut scanner_clean = payload
            .get("scanner_clean")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let mut scanner_reason = payload
            .get("scanner_reason")
            .and_then(Value::as_str)
            .map(str::to_string);
        if scanner_clean {
            for (label, key) in [
                (
                    "PAYMENT-REQUIRED description",
                    "payment_required_description",
                ),
                ("PAYMENT-REQUIRED error", "payment_required_error"),
                ("outbound body", "outbound_body"),
            ] {
                let text = payload_str(payload, key);
                if !text.is_empty() {
                    if let Err(err) = scan_x402_challenge(text) {
                        scanner_clean = false;
                        scanner_reason = Some(format!("{label}: {err}"));
                        break;
                    }
                }
            }
        }

        let causal_parent_satisfied = payload
            .get("causal_parent_satisfied")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let causal_reason = payload
            .get("causal_reason")
            .and_then(Value::as_str)
            .map(str::to_string);

        let resource_url = payload_str(payload, "resource_url").to_string();
        let uri_canonical_ok = if !resource_url.is_empty() {
            let path_part = resource_url
                .split("://")
                .nth(1)
                .and_then(|rest| rest.find('/').map(|idx| &rest[idx..]))
                .unwrap_or("/");
            canonicalize_request_path_cow(path_part).is_ok()
        } else {
            false
        };

        let reported_rolling = parse_micro_usd(payload.get("rolling_24h_spent_micro_usd"));
        let tracked_rolling = self
            .budget
            .lock()
            .map(|b| b.rolling_24h_spent(agent_id, now_ms))
            .unwrap_or(MicroUsd::ZERO);
        let effective_rolling = tracked_rolling.max(reported_rolling);

        let econ_input = EconomicsAdmitInput {
            model_priced: payload
                .get("model_priced")
                .and_then(Value::as_bool)
                .unwrap_or(true),
            proposed_micro_usd: proposed,
            x402_proposed_unsettled_micro_usd: unsettled,
            scanner_clean,
            scanner_reason,
            causal_parent_satisfied,
            causal_reason,
            scope_ctx: BudgetScopeContext {
                request_id: request_id.to_string(),
                session_id: session_id.to_string(),
                agent_id: agent_id.to_string(),
                user_id: String::new(),
                workspace_id: workspace_id.to_string(),
                wrap_id: String::new(),
            },
            now_ms,
        };

        let buyer_input = X402BuyerAdmitInput {
            proposed_micro_usd: proposed,
            rolling_24h_spent_micro_usd: effective_rolling,
            network: payload_str(payload, "network").to_string(),
            asset: payload_str(payload, "asset").to_string(),
            facilitator_url: payload_str(payload, "facilitator_url").to_string(),
            resource_url,
            authorization_kind: {
                let k = payload_str(payload, "authorization_kind");
                if k.is_empty() {
                    String::from("exact")
                } else {
                    k.to_string()
                }
            },
            signer_isolated_outside_caw: payload
                .get("signer_isolated_outside_caw")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            header_bytes: payload
                .get("header_bytes")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(0),
            json_depth: payload
                .get("json_depth")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(0),
            x402_version: payload
                .get("x402_version")
                .and_then(Value::as_u64)
                .and_then(|v| u8::try_from(v).ok())
                .unwrap_or(0),
            uri_canonical_ok,
            bazaar_valid: payload
                .get("bazaar_valid")
                .and_then(Value::as_bool)
                .unwrap_or(true),
        };

        let mut walls = Vec::with_capacity(17);
        if let Ok(budget) = self.budget.lock() {
            walls.extend(compile_economics_walls(
                Some(&self.economics_policy),
                &budget,
                &econ_input,
            ));
        } else {
            let empty_budget = BudgetEnforcer::new(true, Vec::new());
            walls.extend(compile_economics_walls(None, &empty_budget, &econ_input));
        }
        walls.extend(compile_x402_buyer_walls(
            Some(&self.buyer_policy),
            &buyer_input,
        ));
        walls
    }

    fn record_x402_rolling_spend(&self, agent_id: &str, amount_micro_usd: u128, now_ms: i64) {
        if let Ok(mut budget) = self.budget.lock() {
            budget.record_rolling_24h_spend(agent_id, MicroUsd::new(amount_micro_usd), now_ms);
        }
    }
}
