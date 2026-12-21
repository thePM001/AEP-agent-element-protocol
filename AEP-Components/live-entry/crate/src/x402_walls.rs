//! Pure dependency-inverted x402 v2 and Economics Admit wall hook for `LiveEntry`.
//!
//! Keeping this trait pure inside `aep-live-entry` preserves both `wasm32-wasip2` buildability
//! (zero C dependencies) and the Admit/Lattice-Memory isolation invariant enforced by
//! `aep-base-node::memory_dependency`. Host runtimes (`aep-x402-airlock`, `aep-base-node`,
//! `aep-coshell`) inject a concrete [`X402WallProvider`] compiling all 11 `WALL_ECONOMICS_*`
//! walls plus 6 `WALL_X402_BUYER_*` walls into `LiveEntry.extra_walls` for `economics:x402:pay`
//! while preserving the single `admit_with_extra` call and 15 `CORE_WALL_IDS` unchanged.

use aep_envelope::AdmitWall;
use serde_json::Value;

/// Action path governed by the 11 Economics + 6 x402 buyer walls inside `LiveEntry`.
pub const X402_PAY_ACTION_PATH: &str = "economics:x402:pay";

/// Economics policy-loaded wall ID checked for pre-compiled wall deduplication.
pub const WALL_ECONOMICS_POLICY_LOADED_ID: &str = "policy:economics:policy_loaded";

/// Buyer per-call cap wall ID checked for pre-compiled wall deduplication.
pub const WALL_X402_BUYER_PER_CALL_CAP_ID: &str = "policy:x402_buyer:per_call_cap";

/// Pure provider boundary injected by host runtimes into `LiveEntry` for `economics:x402:pay`.
pub trait X402WallProvider: Send + Sync {
    /// Compile the 11 `WALL_ECONOMICS_*` walls plus 6 `WALL_X402_BUYER_*` walls for one event.
    fn compile_x402_pay_walls(&self, event: &Value, agent_id: &str, now_ms: i64) -> Vec<AdmitWall>;

    /// Record settled buyer-side x402 micro-USD spend into the rolling 86,400 s bucket.
    fn record_x402_rolling_spend(&self, agent_id: &str, amount_micro_usd: u128, now_ms: i64);
}

/// True when `extra_walls` already carries compiled Economics and x402 buyer walls.
pub fn has_compiled_x402_walls(extra_walls: &[AdmitWall]) -> bool {
    let has_econ = extra_walls
        .iter()
        .any(|w| w.id == WALL_ECONOMICS_POLICY_LOADED_ID);
    let has_buyer = extra_walls
        .iter()
        .any(|w| w.id == WALL_X402_BUYER_PER_CALL_CAP_ID);
    has_econ && has_buyer
}

/// Delegate wall compilation to the attached [`X402WallProvider`] or DENY on miss when absent.
pub fn compile_x402_pay_extra_walls(
    provider: Option<&dyn X402WallProvider>,
    event: &Value,
    agent_id: &str,
    now_ms: i64,
) -> Vec<AdmitWall> {
    match provider {
        Some(p) => p.compile_x402_pay_walls(event, agent_id, now_ms),
        None => vec![
            AdmitWall::close(
                WALL_ECONOMICS_POLICY_LOADED_ID,
                "economics policy provider not configured on LiveEntry (DENY on miss)",
            ),
            AdmitWall::close(
                WALL_X402_BUYER_PER_CALL_CAP_ID,
                "x402 buyer firewall provider not configured on LiveEntry (DENY on miss)",
            ),
        ],
    }
}
