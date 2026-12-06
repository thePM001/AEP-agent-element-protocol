//! Thin WebAssembly component (`aep:envelope@2.9.0`) delegating directly to the native
//! `aep-envelope`, `aep-evaluation-chain` and `aep-kernel-types` crates.

#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code, unused_imports))]

use aep_envelope::{admit as envelope_admit, EnvelopeAction, Snapshot};
use aep_evaluation_chain::project_from_admit;
use aep_kernel_types::{from_closed, AdmitResult, AdmitWall, ClosedWall};
use serde::Serialize;

/// Pure Rust representation of one collected wall outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CoreWallOutcome {
    pub id: String,
    pub closed: bool,
    pub reason: String,
    pub wall_class: String,
}

/// Pure Rust representation of a collected Unified Validation Envelope verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CoreCollectedEnvelope {
    pub allow: bool,
    pub action_path: String,
    pub bridge_ts_ms: i64,
    pub walls: Vec<CoreWallOutcome>,
    pub closed_ids: Vec<String>,
    pub closed_set_key: String,
    pub deny_report_json: Option<String>,
    pub evaluation_chain_json: String,
}

fn result_to_collected(
    action_path: String,
    bridge_ts_ms: i64,
    res: &AdmitResult,
) -> CoreCollectedEnvelope {
    let mut walls = Vec::with_capacity(res.closed.len() + res.open.len());
    let mut closed_kernel = Vec::with_capacity(res.closed.len());
    for w in &res.closed {
        let cw = ClosedWall::new(w.id.clone(), w.reason.clone());
        walls.push(CoreWallOutcome {
            id: cw.id.clone(),
            closed: true,
            reason: cw.reason.clone(),
            wall_class: cw.class.clone(),
        });
        closed_kernel.push(cw);
    }
    for w in &res.open {
        let cw = ClosedWall::new(w.id.clone(), String::new());
        walls.push(CoreWallOutcome {
            id: w.id.clone(),
            closed: false,
            reason: String::new(),
            wall_class: cw.class,
        });
    }
    let closed_ids = res.closed_ids();
    let closed_set_key = res.closed_set_key();
    let deny_report_json = if res.allow {
        None
    } else {
        serde_json::to_string(&from_closed(&closed_kernel)).ok()
    };
    let chain = project_from_admit(res);
    let evaluation_chain_json = serde_json::to_string(&chain).unwrap_or_else(|_| "{}".to_string());
    CoreCollectedEnvelope {
        allow: res.allow,
        action_path,
        bridge_ts_ms,
        walls,
        closed_ids,
        closed_set_key,
        deny_report_json,
        evaluation_chain_json,
    }
}

/// Pure core collection helper shared by the `wasm32-wasip2` Component Model export and tests.
pub fn collect_envelope_json(
    proposal_json: &str,
    context_json: &str,
    host_now_ms: Option<i64>,
) -> CoreCollectedEnvelope {
    let action: EnvelopeAction = match serde_json::from_str(proposal_json) {
        Ok(a) => a,
        Err(err) => {
            let res = AdmitResult::from_walls(&[AdmitWall::close(
                "envelope.malformed_proposal",
                format!("proposal JSON parse error: {err}"),
            )]);
            return result_to_collected(String::new(), host_now_ms.unwrap_or(0), &res);
        }
    };
    let mut snapshot: Snapshot = match serde_json::from_str(context_json) {
        Ok(s) => s,
        Err(err) => {
            let res = AdmitResult::from_walls(&[AdmitWall::close(
                "envelope.malformed_context",
                format!("context JSON parse error: {err}"),
            )]);
            return result_to_collected(action.action_path.clone(), host_now_ms.unwrap_or(0), &res);
        }
    };
    if snapshot.bridge_ts_ms == 0 {
        if let Some(now_ms) = host_now_ms {
            if now_ms > 0 {
                snapshot.bridge_ts_ms = now_ms;
            }
        }
    }
    let res = envelope_admit(&action, &snapshot);
    result_to_collected(action.action_path, snapshot.bridge_ts_ms, &res)
}

#[cfg(target_arch = "wasm32")]
mod component {
    use super::*;

    // SAFETY: Generated strictly by `wit-bindgen` for the WebAssembly Component Model ABI.
    // No hand-written `unsafe` code exists anywhere in this crate.
    #[allow(unsafe_code, clippy::undocumented_unsafe_blocks, clippy::all)]
    mod bindings {
        wit_bindgen::generate!({
            world: "envelope",
            path: "../../wit/envelope",
            generate_all,
        });
    }

    use bindings::aep::host::clock;
    use bindings::exports::aep::envelope::collector::{CollectedEnvelope, Guest, WallOutcome};

    struct EnvelopeComponent;

    impl Guest for EnvelopeComponent {
        fn collect(proposal_json: String, context_json: String) -> CollectedEnvelope {
            let now_ms = clock::now_ms();
            let host_now = (now_ms > 0).then_some(now_ms);
            let out = collect_envelope_json(&proposal_json, &context_json, host_now);
            CollectedEnvelope {
                allow: out.allow,
                action_path: out.action_path,
                bridge_ts_ms: out.bridge_ts_ms,
                walls: out
                    .walls
                    .into_iter()
                    .map(|w| WallOutcome {
                        id: w.id,
                        closed: w.closed,
                        reason: w.reason,
                        wall_class: w.wall_class,
                    })
                    .collect(),
                closed_ids: out.closed_ids,
                closed_set_key: out.closed_set_key,
                deny_report_json: out.deny_report_json,
                evaluation_chain_json: out.evaluation_chain_json,
            }
        }
    }

    #[allow(unsafe_code, clippy::undocumented_unsafe_blocks, clippy::all)]
    mod export_impl {
        use super::{bindings, EnvelopeComponent};
        bindings::export!(EnvelopeComponent with_types_in bindings);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_proposal_returns_deny_value() {
        let out = collect_envelope_json("{bad", "{}", Some(1_700_000_000_000));
        assert!(!out.allow);
        assert_eq!(out.closed_ids, vec!["envelope.malformed_proposal"]);
        assert!(out.deny_report_json.is_some());
    }

    #[test]
    fn malformed_context_returns_deny_value() {
        let proposal = serde_json::json!({
            "action_path": "dock.entry",
            "agent_id": "agent-a",
            "session_id": "sess-1"
        })
        .to_string();
        let out = collect_envelope_json(&proposal, "{bad", Some(1_700_000_000_000));
        assert!(!out.allow);
        assert_eq!(out.closed_ids, vec!["envelope.malformed_context"]);
        assert!(out.deny_report_json.is_some());
    }
}
