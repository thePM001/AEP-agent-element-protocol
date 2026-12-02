//! AEP 2.9 evaluation chain, a derived ledger over the one live admit result.
//! This crate never decides live traffic. The one live admit closer is
//! aep_envelope::admit_with_extra and it returns the admit result. The fifteen
//! chain rows are observations that are projected onto that one result.
//! Live admit is collect-all AND. Ledger is a derived view. No skip.
//! Step 2 is gap_capability. Agent permission is GAP dimension Conjunction.

use aep_kernel_types::{AdmitResult, AdmitWall};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const CHAIN_STEP_COUNT: usize = 15;

/// The one live admit closer. This crate only derives a ledger over its result.
pub const LIVE_ADMIT_CLOSER: &str = "aep_envelope::admit_with_extra";

pub const STEP_NAMES: [&str; CHAIN_STEP_COUNT] = [
    "task_scope",
    "session_state",
    "gap_capability",
    "system_rate_limit",
    "session_rate_limit",
    "intent_drift",
    "escalation",
    "covenant_evaluation",
    "rego_check",
    "capability_trust",
    "budget_limit",
    "gate_check",
    "cross_agent_verification",
    "knowledge_validation",
    "content_scanners",
];

/// Primary Unified Validation Envelope core wall IDs projected onto each step (0..14).
pub const STEP_PRIMARY_WALLS: [&[&str]; CHAIN_STEP_COUNT] = [
    &["dag.membership", "dag.parents"],
    &[
        "scene.membership",
        "channel.dock",
        "time.authority",
        "causal.sequence",
    ],
    &["gap.agent_permission"],
    &["rego.output_ceiling"],
    &["rate.session"],
    &["forecast.anomaly"],
    &["ledger.unavailable"],
    &["covenant.tools"],
    &["rego.restricted", "rego.forbidden_seq"],
    &["capability.trust"],
    &["budget.window"],
    &["gate.check"],
    &["verification.counterparty"],
    &["gap.writing"],
    &["scanner.bundle"],
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wall {
    pub step: usize,
    pub name: String,
    pub open: bool,
    pub reason: String,
}

fn empty_admit() -> AdmitResult {
    AdmitResult::new(Vec::new(), Vec::new())
}

fn derived_true() -> bool {
    true
}

/// Derived ledger over the one admit result. This surface states that it is derived
/// and it reads the allow flag from the admit result instead of deciding traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeetResult {
    /// Read from the one admit result. This crate does not compute the verdict.
    pub allow: bool,
    pub closed: Vec<Wall>,
    pub open_walls: Vec<Wall>,
    pub ledger: Vec<Wall>,
    /// The one admit result that the ledger is derived from.
    #[serde(default = "empty_admit")]
    pub admit: AdmitResult,
    /// True because this surface is a derived ledger, not a live meet.
    #[serde(default = "derived_true")]
    pub derived: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EvaluationChainError {
    #[error("chain requires exactly {expected} walls, got {got}")]
    WrongLen { expected: usize, got: usize },
    #[error("wall steps must be 0 through 14 with no gaps")]
    StepGap,
}

pub fn closed_set_key(closed: &[Wall]) -> String {
    let mut names: Vec<String> = closed.iter().map(|w| w.name.clone()).collect();
    names.sort();
    names.join("|")
}

/// Map any Unified Validation Envelope core wall or extra dock wall ID onto its canonical
/// 15-row evaluation-chain step index (0..14). Unrecognized extra walls map to step 11
/// (`gate_check`) so no closed wall is ever dropped from the derived ledger.
pub fn step_for_wall_id(wall_id: &str) -> usize {
    match wall_id {
        "dag.membership" | "dag.parents" | "action.path" | "payload.json" => 0,
        "scene.membership" | "channel.dock" | "time.authority" | "causal.sequence" => 1,
        "gap.agent_permission" | "gap:agent_permission" | "hub.agent_permission" => 2,
        "rego.output_ceiling" => 3,
        "rate.session" => 4,
        "forecast.anomaly" => 5,
        "covenant.tools" => 7,
        "rego.restricted" | "rego.forbidden_seq" => 8,
        "gap.writing" => 13,
        "scanner.bundle" => 14,
        other if other.starts_with("dag.") || other.starts_with("task.") => 0,
        other
            if other.starts_with("scene.")
                || other.starts_with("channel.")
                || other.starts_with("time.")
                || other.starts_with("temporal:")
                || other.starts_with("temporal.")
                || other.starts_with("causal.")
                || other.starts_with("dock.")
                || other.starts_with("frame.") =>
        {
            1
        }
        other if other.starts_with("hub.") || other.starts_with("gap:agent") => 2,
        other if other.starts_with("gateway.") => 3,
        other if other.starts_with("rate.") => 4,
        other if other.starts_with("forecast.") || other.starts_with("intent.") => 5,
        other if other.starts_with("escalation.") || other.starts_with("ledger.") => 6,
        other if other.starts_with("covenant.") => 7,
        other
            if other.starts_with("rego.")
                || other.starts_with("lattice:")
                || other.starts_with("policy.") =>
        {
            8
        }
        other
            if other.starts_with("capability.")
                || other.starts_with("identity.")
                || other.starts_with("agentmesh.") =>
        {
            9
        }
        other if other.starts_with("budget.") || other.starts_with("budget:") => 10,
        other if other.starts_with("verification.") || other.starts_with("counterparty.") => 12,
        other
            if other.starts_with("writing:")
                || other.starts_with("ucm.")
                || other.starts_with("knowledge.") =>
        {
            13
        }
        other if other.starts_with("scanner.") || other.starts_with("scanner:") => 14,
        _ => 11,
    }
}

/// Project a real `AdmitResult` from `aep_envelope::admit_with_extra` onto the derived
/// 15-row `MeetResult` ledger. Never recomputes `allow`; reads `result.allow` directly and
/// preserves every closed wall ID and reason across the 15 named rows.
pub fn project_from_admit(result: &AdmitResult) -> MeetResult {
    let mut step_closed_reasons: [Vec<String>; CHAIN_STEP_COUNT] =
        std::array::from_fn(|_| Vec::new());
    let mut step_open_ids: [Vec<String>; CHAIN_STEP_COUNT] = std::array::from_fn(|_| Vec::new());

    for w in &result.closed {
        let idx = step_for_wall_id(&w.id);
        let detail = if w.reason.is_empty() {
            w.id.clone()
        } else {
            format!("{}: {}", w.id, w.reason)
        };
        step_closed_reasons[idx].push(detail);
    }
    for w in &result.open {
        let idx = step_for_wall_id(&w.id);
        step_open_ids[idx].push(w.id.clone());
    }

    let mut ledger = Vec::with_capacity(CHAIN_STEP_COUNT);
    let mut closed = Vec::new();
    let mut open_walls = Vec::new();

    for step in 0..CHAIN_STEP_COUNT {
        let row = if !step_closed_reasons[step].is_empty() {
            step_closed_reasons[step].sort();
            step_closed_reasons[step].dedup();
            Wall {
                step,
                name: String::from(STEP_NAMES[step]),
                open: false,
                reason: step_closed_reasons[step].join("; "),
            }
        } else {
            let reason = if step_open_ids[step].is_empty() {
                String::from("ok")
            } else {
                step_open_ids[step].sort();
                step_open_ids[step].dedup();
                format!("open ({})", step_open_ids[step].join(", "))
            };
            Wall {
                step,
                name: String::from(STEP_NAMES[step]),
                open: true,
                reason,
            }
        };
        if row.open {
            open_walls.push(row.clone());
        } else {
            closed.push(row.clone());
        }
        ledger.push(row);
    }
    closed.sort_by(|a, b| a.name.cmp(&b.name));
    open_walls.sort_by(|a, b| a.name.cmp(&b.name));

    MeetResult {
        allow: result.allow,
        closed,
        open_walls,
        ledger,
        admit: result.clone(),
        derived: true,
    }
}

/// Project the fifteen chain rows onto the one admit result shape, so the allow
/// rule has its one definition site in the kernel type crate.
fn derived_admit(rows: &[Wall]) -> AdmitResult {
    let mut closed = Vec::new();
    let mut open_rows = Vec::new();
    for w in rows {
        let row = AdmitWall {
            id: format!("chain.{}", w.name),
            family: String::from("evaluation-chain"),
            closed: !w.open,
            reason: w.reason.clone(),
        };
        if row.closed {
            closed.push(row);
        } else {
            open_rows.push(row);
        }
    }
    AdmitResult::new(closed, open_rows)
}

/// Derived ledger over the one admit result. The rows are validated here and the
/// allow flag is read from the admit result, so this function decides nothing.
pub fn meet(mut walls: Vec<Wall>) -> Result<MeetResult, EvaluationChainError> {
    if walls.len() != CHAIN_STEP_COUNT {
        return Err(EvaluationChainError::WrongLen {
            expected: CHAIN_STEP_COUNT,
            got: walls.len(),
        });
    }
    walls.sort_by_key(|w| w.step);
    for (i, w) in walls.iter().enumerate() {
        if w.step != i {
            return Err(EvaluationChainError::StepGap);
        }
    }
    Ok(meet_ordered(walls))
}

/// Ledger over walls already known to hold steps 0 to CHAIN_STEP_COUNT - 1 in
/// order. meet checks that shape for outside input; the helpers below build it.
fn meet_ordered(walls: Vec<Wall>) -> MeetResult {
    let mut closed = Vec::new();
    let mut open_walls = Vec::new();
    for w in &walls {
        if w.open {
            open_walls.push(w.clone());
        } else {
            closed.push(w.clone());
        }
    }
    closed.sort_by(|a, b| a.name.cmp(&b.name));
    open_walls.sort_by(|a, b| a.name.cmp(&b.name));
    let admit = derived_admit(&walls);
    MeetResult {
        allow: admit.allow,
        closed,
        open_walls,
        ledger: walls,
        admit,
        derived: true,
    }
}

pub fn meet_named(open: [bool; CHAIN_STEP_COUNT], reasons: [&str; CHAIN_STEP_COUNT]) -> MeetResult {
    let mut walls = Vec::with_capacity(CHAIN_STEP_COUNT);
    let mut i = 0usize;
    while i < CHAIN_STEP_COUNT {
        walls.push(Wall {
            step: i,
            name: String::from(STEP_NAMES[i]),
            open: open[i],
            reason: String::from(reasons[i]),
        });
        i += 1;
    }
    meet_ordered(walls)
}

// Ledger helper. Not live evaluation. Live path is Admit collect-all then Apply.
pub fn ledger_from_open_flags(
    open: [bool; CHAIN_STEP_COUNT],
    reasons: [&str; CHAIN_STEP_COUNT],
) -> MeetResult {
    meet_named(open, reasons)
}

/// Ledger helper used by the Rust SDK. Fail indexes still produce a full 15-row ledger.
pub fn run_meet_ledger(names: &[&str], fail_at: &[usize]) -> MeetResult {
    let mut open = [true; CHAIN_STEP_COUNT];
    let mut reasons = ["ok"; CHAIN_STEP_COUNT];
    let mut i = 0usize;
    while i < fail_at.len() {
        let s = fail_at[i];
        if s < CHAIN_STEP_COUNT {
            open[s] = false;
            reasons[s] = "wall closed";
        }
        i += 1;
    }
    let mut walls = Vec::with_capacity(CHAIN_STEP_COUNT);
    let mut step = 0usize;
    while step < CHAIN_STEP_COUNT {
        let name = names.get(step).copied().unwrap_or(STEP_NAMES[step]);
        walls.push(Wall {
            step,
            name: String::from(name),
            open: open[step],
            reason: String::from(reasons[step]),
        });
        step += 1;
    }
    meet_ordered(walls)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_open() -> [bool; CHAIN_STEP_COUNT] {
        [true; CHAIN_STEP_COUNT]
    }
    fn reasons_ok() -> [&'static str; CHAIN_STEP_COUNT] {
        ["ok"; CHAIN_STEP_COUNT]
    }

    #[test]
    fn allow_when_all_open() {
        let r = meet_named(all_open(), reasons_ok());
        assert!(r.allow);
        assert!(r.closed.is_empty());
        assert_eq!(r.ledger.len(), CHAIN_STEP_COUNT);
    }

    #[test]
    fn two_closed_walls_both_listed() {
        let mut open = all_open();
        open[1] = false;
        open[8] = false;
        let mut reasons = reasons_ok();
        reasons[1] = "session closed";
        reasons[8] = "rego closed";
        let r = meet_named(open, reasons);
        assert!(!r.allow);
        assert_eq!(r.closed.len(), 2);
        assert_eq!(r.ledger.len(), CHAIN_STEP_COUNT);
        let key = closed_set_key(&r.closed);
        assert!(key.contains("rego_check"));
        assert!(key.contains("session_state"));
    }

    #[test]
    fn order_does_not_change_binary_or_closed_set() {
        let mut a = Vec::new();
        let mut step = 0usize;
        while step < CHAIN_STEP_COUNT {
            let open = step != 3 && step != 14;
            a.push(Wall {
                step,
                name: String::from(STEP_NAMES[step]),
                open,
                reason: String::from(if open { "ok" } else { "closed" }),
            });
            step += 1;
        }
        let mut b = a.clone();
        b.reverse();
        let ra_res = meet(a);
        assert!(ra_res.is_ok());
        let rb_res = meet(b);
        assert!(rb_res.is_ok());
        let (Ok(ra), Ok(rb)) = (ra_res, rb_res) else {
            return;
        };
        assert_eq!(ra.allow, rb.allow);
        assert_eq!(closed_set_key(&ra.closed), closed_set_key(&rb.closed));
        assert_eq!(ra.ledger.len(), CHAIN_STEP_COUNT);
        assert_eq!(rb.ledger.len(), CHAIN_STEP_COUNT);
    }

    #[test]
    fn wrong_len_is_error() {
        let res = meet(vec![]);
        assert!(res.is_err());
        if let Err(err) = res {
            assert!(err.to_string().contains("exactly 15"));
        }
    }

    #[test]
    fn no_skip_rows_in_ledger() {
        let r = run_meet_ledger(&STEP_NAMES, &[0]);
        assert!(!r.allow);
        assert_eq!(r.ledger.len(), 15);
        for row in &r.ledger {
            assert_ne!(row.reason.as_str(), "skip");
            assert_ne!(row.reason.as_str(), "prior reject");
        }
    }

    #[test]
    fn derived_ledger_keeps_all_rows() {
        let names = ["a"; 15];
        let r = run_meet_ledger(&names, &[3, 8]);
        assert!(!r.allow);
        assert_eq!(r.ledger.len(), 15);
        let mut closed = 0usize;
        for row in &r.ledger {
            if !row.open {
                closed += 1;
            }
            assert_ne!(row.reason.as_str(), "skip");
            assert_ne!(row.reason.as_str(), "prior reject");
        }
        assert_eq!(closed, 2);
    }

    #[test]
    fn derived_ledger_reads_the_one_admit_result() {
        let mut open = all_open();
        open[4] = false;
        let mut reasons = reasons_ok();
        reasons[4] = "rate closed";
        let r = meet_named(open, reasons);
        assert!(r.derived);
        assert_eq!(r.allow, r.admit.allow);
        assert_eq!(r.closed.len(), 1);
        assert_eq!(r.admit.closed.len(), 1);
    }

    #[test]
    fn project_from_admit_preserves_allow_and_every_closed_wall() {
        let walls = vec![
            AdmitWall::verdict("dag.membership", "dag", true, "node exists"),
            AdmitWall::verdict("rate.session", "rate", false, "session rate exceeded"),
            AdmitWall::verdict("scanner.bundle", "scanner", false, "needle secret"),
            AdmitWall::verdict("custom.extra_wall", "dock", false, "extra denied"),
        ];
        let admit_res = AdmitResult::from_walls(&walls);
        let projected = project_from_admit(&admit_res);
        assert!(projected.derived);
        assert_eq!(projected.allow, admit_res.allow);
        assert!(!projected.allow);
        assert_eq!(projected.ledger.len(), CHAIN_STEP_COUNT);
        assert_eq!(projected.admit, admit_res);
        assert!(!projected.ledger[4].open);
        assert!(projected.ledger[4].reason.contains("rate.session"));
        assert!(!projected.ledger[14].open);
        assert!(projected.ledger[14].reason.contains("scanner.bundle"));
        assert!(!projected.ledger[11].open);
        assert!(projected.ledger[11].reason.contains("custom.extra_wall"));
    }

    #[test]
    fn chain_does_not_compute_allow_locally() {
        let src = include_str!("lib.rs");
        let needle = ["allow: closed", ".is_empty()"].concat();
        assert!(!src.contains(&needle));
        assert!(src.contains(LIVE_ADMIT_CLOSER));
    }

    #[test]
    fn step_two_is_gap_capability() {
        assert_eq!(STEP_NAMES[2], "gap_capability");
        assert_eq!(STEP_NAMES.len(), 15);
    }
}
