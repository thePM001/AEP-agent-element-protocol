//! GAP v1.3 (`aep-gap`) policy loader and Kernel Admit (`aep-admit`) collect-all wall compiler
//! for Component 14 (Economics).
//!
//! Parses `AEP-Policy-System/reference/economics.gap`, validates it against the full
//! Draft 2020-12 GAP v1.3 schema via `aep-gap` and compiles every economic constraint
//! into pure collect-all `AdmitWall`s judged in one pass alongside `aep-admit-budget-window`.

use crate::budget::{BudgetEnforcer, BudgetScopeContext};
use crate::types::{
    BudgetMode, BudgetPeriod, BudgetScope, BudgetTier, EconomicsError, MicroUsd, VelocityRule,
};
use aep_admit::admit_collect_all::admit_collect_all_strict;
use aep_gap::schema::validate_instruction_v13;
use aep_kernel_types::{AdmitResult, AdmitWall};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::Path;

pub const WALL_ECONOMICS_POLICY_LOADED: &str = "policy:economics:loaded";
pub const WALL_ECONOMICS_MODEL_PRICED: &str = "policy:economics:model_priced";
pub const WALL_ECONOMICS_REQUEST_CAP: &str = "policy:economics:request_cap";
pub const WALL_ECONOMICS_SESSION_CAP: &str = "policy:economics:session_cap";
pub const WALL_ECONOMICS_AGENT_CAP: &str = "policy:economics:agent_cap";
pub const WALL_ECONOMICS_WORKSPACE_CAP: &str = "policy:economics:workspace_cap";
pub const WALL_ECONOMICS_VELOCITY: &str = "policy:economics:velocity";
pub const WALL_ECONOMICS_GOVERNED_BLOCK: &str = "policy:economics:governed_block_guard";
pub const WALL_ECONOMICS_X402_CAP: &str = "policy:economics:x402_cap";
pub const WALL_ECONOMICS_SCANNER_CLEAN: &str = "policy:economics:scanner_clean";
pub const WALL_ECONOMICS_CAUSAL_PARENT: &str = "policy:economics:causal_parent";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EconomicsGapPolicy {
    pub deny_unknown_model: bool,
    pub request_cap_micro_usd: MicroUsd,
    pub session_cap_micro_usd: MicroUsd,
    pub agent_cap_micro_usd: MicroUsd,
    pub workspace_cap_micro_usd: MicroUsd,
    pub velocity: VelocityRule,
    pub max_consecutive_governed_blocks: u32,
    pub governed_block_cooldown_ms: i64,
    pub x402_max_unsettled_micro_usd: MicroUsd,
    pub strict_audit: bool,
}

impl EconomicsGapPolicy {
    /// Convert parsed GAP v1.3 economics policy into a live hierarchical `BudgetEnforcer`.
    pub fn build_budget_enforcer(&self) -> BudgetEnforcer {
        let tiers = vec![
            BudgetTier {
                scope: BudgetScope::PerRequest,
                period: BudgetPeriod::PerRequest,
                mode: BudgetMode::Deny,
                hard_cap_micro_usd: self.request_cap_micro_usd,
                soft_warning_bps: 8_000,
            },
            BudgetTier {
                scope: BudgetScope::PerSession,
                period: BudgetPeriod::Daily,
                mode: BudgetMode::Deny,
                hard_cap_micro_usd: self.session_cap_micro_usd,
                soft_warning_bps: 8_000,
            },
            BudgetTier {
                scope: BudgetScope::PerAgent,
                period: BudgetPeriod::Daily,
                mode: BudgetMode::Deny,
                hard_cap_micro_usd: self.agent_cap_micro_usd,
                soft_warning_bps: 8_000,
            },
            BudgetTier {
                scope: BudgetScope::PerWorkspace,
                period: BudgetPeriod::Monthly,
                mode: BudgetMode::Deny,
                hard_cap_micro_usd: self.workspace_cap_micro_usd,
                soft_warning_bps: 8_000,
            },
        ];
        BudgetEnforcer::new(true, tiers)
            .with_velocity(self.velocity.clone())
            .with_governed_block_guard(
                self.max_consecutive_governed_blocks,
                self.governed_block_cooldown_ms,
            )
    }
}

fn u64_field(obj: &Value, key: &str) -> Result<u64, EconomicsError> {
    obj.get(key)
        .and_then(Value::as_u64)
        .filter(|&v| v > 0)
        .ok_or_else(|| {
            EconomicsError::PolicyInvalid(format!(
                "extensions.aep.economics.{key} must be a positive integer"
            ))
        })
}

/// Parse and validate a GAP v1.3 `economics.gap` JSON/GAP document via `aep-gap` (DENY on miss).
pub fn parse_economics_gap_policy(raw_source: &str) -> Result<EconomicsGapPolicy, EconomicsError> {
    let doc: Value = serde_json::from_str(raw_source).map_err(|e| {
        EconomicsError::PolicyInvalid(format!("invalid JSON in economics.gap: {e}"))
    })?;
    if let Err(errs) = validate_instruction_v13(&doc) {
        return Err(EconomicsError::PolicyInvalid(format!(
            "economics.gap failed GAP v1.3 schema validation: {}",
            errs.join("; ")
        )));
    }
    let econ = doc
        .get("extensions")
        .and_then(|e| e.get("aep"))
        .and_then(|a| a.get("economics"))
        .filter(|v| v.is_object())
        .ok_or_else(|| {
            EconomicsError::PolicyInvalid(String::from(
                "economics.gap missing extensions.aep.economics object",
            ))
        })?;

    let deny_unknown_model = econ
        .get("deny_unknown_model")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let strict_audit = econ
        .get("strict_audit")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let caps = econ
        .get("caps_micro_usd")
        .filter(|v| v.is_object())
        .ok_or_else(|| {
            EconomicsError::PolicyInvalid(String::from(
                "extensions.aep.economics.caps_micro_usd must be an object",
            ))
        })?;
    let vel = econ
        .get("velocity")
        .filter(|v| v.is_object())
        .ok_or_else(|| {
            EconomicsError::PolicyInvalid(String::from(
                "extensions.aep.economics.velocity must be an object",
            ))
        })?;
    let guard = econ
        .get("governed_block_guard")
        .filter(|v| v.is_object())
        .ok_or_else(|| {
            EconomicsError::PolicyInvalid(String::from(
                "extensions.aep.economics.governed_block_guard must be an object",
            ))
        })?;

    Ok(EconomicsGapPolicy {
        deny_unknown_model,
        request_cap_micro_usd: MicroUsd::new(u64_field(caps, "per_request")? as u128),
        session_cap_micro_usd: MicroUsd::new(u64_field(caps, "per_session")? as u128),
        agent_cap_micro_usd: MicroUsd::new(u64_field(caps, "per_agent")? as u128),
        workspace_cap_micro_usd: MicroUsd::new(u64_field(caps, "per_workspace")? as u128),
        velocity: VelocityRule {
            window_ms: u64_field(vel, "window_ms")?,
            max_spend_micro_usd: MicroUsd::new(u64_field(vel, "max_spend_micro_usd")? as u128),
            max_calls: u64_field(vel, "max_calls")?,
        },
        max_consecutive_governed_blocks: u32::try_from(u64_field(guard, "max_consecutive_blocks")?)
            .map_err(|_| {
                EconomicsError::PolicyInvalid(String::from("max_consecutive_blocks overflow"))
            })?,
        governed_block_cooldown_ms: i64::try_from(u64_field(guard, "cooldown_ms")?)
            .map_err(|_| EconomicsError::PolicyInvalid(String::from("cooldown_ms overflow")))?,
        x402_max_unsettled_micro_usd: MicroUsd::new(
            u64_field(econ, "x402_max_unsettled_micro_usd")? as u128,
        ),
        strict_audit,
    })
}

pub fn load_economics_gap_policy(path: &Path) -> Result<EconomicsGapPolicy, EconomicsError> {
    let raw = fs::read_to_string(path).map_err(|e| {
        EconomicsError::PolicyInvalid(format!("read '{}' failed: {e}", path.display()))
    })?;
    parse_economics_gap_policy(&raw)
}

/// Snapshot input for pure single-pass collect-all economics Admit wall compilation.
#[derive(Debug, Clone)]
pub struct EconomicsAdmitInput {
    pub model_priced: bool,
    pub proposed_micro_usd: MicroUsd,
    pub x402_proposed_unsettled_micro_usd: Option<MicroUsd>,
    pub scanner_clean: bool,
    pub scanner_reason: Option<String>,
    pub causal_parent_satisfied: bool,
    pub causal_reason: Option<String>,
    pub scope_ctx: BudgetScopeContext,
    pub now_ms: i64,
}

/// Compile every economics rule into pure collect-all `AdmitWall`s and judge them
/// in one pass via `admit_collect_all_strict`. Never short-circuits on the first failure.
pub fn compile_economics_walls(
    policy: Option<&EconomicsGapPolicy>,
    budget: &BudgetEnforcer,
    input: &EconomicsAdmitInput,
) -> Vec<AdmitWall> {
    let Some(pol) = policy else {
        return vec![AdmitWall::close(
            WALL_ECONOMICS_POLICY_LOADED,
            "economics.gap policy missing or invalid (DENY on miss)",
        )];
    };

    let mut walls = Vec::with_capacity(11);
    walls.push(AdmitWall::open(WALL_ECONOMICS_POLICY_LOADED));

    if pol.deny_unknown_model && !input.model_priced {
        walls.push(AdmitWall::close(
            WALL_ECONOMICS_MODEL_PRICED,
            "requested model absent from price catalog (DENY on miss)",
        ));
    } else {
        walls.push(AdmitWall::open(WALL_ECONOMICS_MODEL_PRICED));
    }

    let check = budget.check_all(input.proposed_micro_usd, &input.scope_ctx, input.now_ms);
    let tier_wall = |scope: BudgetScope, wall_id: &str| {
        if let Some(t) = check.tiers.iter().find(|s| s.scope == scope) {
            if t.allowed {
                AdmitWall::open(wall_id)
            } else {
                AdmitWall::close(
                    wall_id,
                    t.reason.as_deref().unwrap_or("budget tier exceeded"),
                )
            }
        } else {
            AdmitWall::open(wall_id)
        }
    };
    walls.push(tier_wall(
        BudgetScope::PerRequest,
        WALL_ECONOMICS_REQUEST_CAP,
    ));
    walls.push(tier_wall(
        BudgetScope::PerSession,
        WALL_ECONOMICS_SESSION_CAP,
    ));
    walls.push(tier_wall(BudgetScope::PerAgent, WALL_ECONOMICS_AGENT_CAP));
    walls.push(tier_wall(
        BudgetScope::PerWorkspace,
        WALL_ECONOMICS_WORKSPACE_CAP,
    ));

    if let Some(vel_err) = check
        .denied_reasons
        .iter()
        .find(|r| r.starts_with("Velocity "))
    {
        walls.push(AdmitWall::close(WALL_ECONOMICS_VELOCITY, vel_err.clone()));
    } else {
        walls.push(AdmitWall::open(WALL_ECONOMICS_VELOCITY));
    }

    if let Some(gb_err) = check
        .denied_reasons
        .iter()
        .find(|r| r.starts_with("Governed-block "))
    {
        walls.push(AdmitWall::close(
            WALL_ECONOMICS_GOVERNED_BLOCK,
            gb_err.clone(),
        ));
    } else {
        walls.push(AdmitWall::open(WALL_ECONOMICS_GOVERNED_BLOCK));
    }

    if let Some(x402_unsettled) = input.x402_proposed_unsettled_micro_usd {
        if x402_unsettled > pol.x402_max_unsettled_micro_usd {
            walls.push(AdmitWall::close(
                WALL_ECONOMICS_X402_CAP,
                format!(
                    "x402 unsettled {} exceeds policy cap {}",
                    x402_unsettled, pol.x402_max_unsettled_micro_usd
                ),
            ));
        } else {
            walls.push(AdmitWall::open(WALL_ECONOMICS_X402_CAP));
        }
    } else {
        walls.push(AdmitWall::open(WALL_ECONOMICS_X402_CAP));
    }

    if input.scanner_clean {
        walls.push(AdmitWall::open(WALL_ECONOMICS_SCANNER_CLEAN));
    } else {
        walls.push(AdmitWall::close(
            WALL_ECONOMICS_SCANNER_CLEAN,
            input
                .scanner_reason
                .as_deref()
                .unwrap_or("scanner/egress gate denied economic payload"),
        ));
    }

    if input.causal_parent_satisfied {
        walls.push(AdmitWall::open(WALL_ECONOMICS_CAUSAL_PARENT));
    } else {
        walls.push(AdmitWall::close(
            WALL_ECONOMICS_CAUSAL_PARENT,
            input
                .causal_reason
                .as_deref()
                .unwrap_or("dynAEP causal parent not satisfied"),
        ));
    }

    walls
}

pub fn evaluate_economics_admit(
    policy: Option<&EconomicsGapPolicy>,
    budget: &BudgetEnforcer,
    input: &EconomicsAdmitInput,
) -> AdmitResult {
    let walls = compile_economics_walls(policy, budget, input);
    admit_collect_all_strict(&walls)
}
