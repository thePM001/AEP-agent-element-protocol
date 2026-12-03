//! Thin WebAssembly component (`aep:admit@2.9.0`) delegating directly to the native
//! `aep-admit`, `aep-envelope` and `aep-kernel-types` crates.

#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code, unused_imports))]

use aep_admit::{admit_collect_all, admit_collect_all_strict, compile_writing_walls, AdmitWall};
use aep_envelope::{admit as envelope_admit, EnvelopeAction, Snapshot};
use aep_kernel_types::{from_closed, AdmitResult, ClosedWall};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct EnvelopeRequest {
    action: EnvelopeAction,
    snapshot: Snapshot,
}

/// Pure core evaluation helper shared by the `wasm32-wasip2` Component Model export and unit tests.
pub fn evaluate_envelope_json(
    envelope_json: &str,
    host_now_ms: Option<i64>,
    writing_policy_override: Option<&str>,
) -> AdmitResult {
    let mut parsed: EnvelopeRequest = match serde_json::from_str(envelope_json) {
        Ok(req) => req,
        Err(err) => {
            return AdmitResult::from_walls(&[AdmitWall::close(
                "admit.malformed_envelope",
                format!("envelope JSON parse error: {err}"),
            )]);
        }
    };
    if parsed.snapshot.bridge_ts_ms == 0 {
        if let Some(now_ms) = host_now_ms {
            if now_ms > 0 {
                parsed.snapshot.bridge_ts_ms = now_ms;
            }
        }
    }
    if let Some(policy_text) = writing_policy_override {
        if !aep_admit::compile_writing_walls::writing_source_compiles_for(policy_text) {
            return AdmitResult::from_walls(&[AdmitWall::close(
                "writing.gap",
                "host writing.gap policy failed strict compilation",
            )]);
        }
    }
    envelope_admit(&parsed.action, &parsed.snapshot)
}

#[cfg(target_arch = "wasm32")]
mod component {
    use super::*;

    // SAFETY: Generated strictly by `wit-bindgen` for the WebAssembly Component Model ABI.
    // No hand-written `unsafe` code exists anywhere in this crate.
    #[allow(unsafe_code, clippy::undocumented_unsafe_blocks, clippy::all)]
    mod bindings {
        wit_bindgen::generate!({
            world: "admit",
            path: "../../wit/admit",
            generate_all,
        });
    }

    use bindings::aep::host::{clock, policy_source};
    use bindings::exports::aep::admit::gate::{
        ClosedWall as WitClosedWall, Guest, Verdict, WallInput,
    };

    fn result_to_verdict(res: &AdmitResult) -> Verdict {
        let closed_kernel: Vec<ClosedWall> = res
            .closed
            .iter()
            .map(|w| ClosedWall::new(w.id.clone(), w.reason.clone()))
            .collect();
        let closed_walls: Vec<WitClosedWall> = closed_kernel
            .iter()
            .map(|cw| WitClosedWall {
                id: cw.id.clone(),
                reason: cw.reason.clone(),
                wall_class: cw.class.clone(),
            })
            .collect();
        let closed_ids = res.closed_ids();
        let closed_set_key = res.closed_set_key();
        let deny_report_json = if res.allow {
            None
        } else {
            let report = from_closed(&closed_kernel);
            serde_json::to_string(&report).ok()
        };
        Verdict {
            allow: res.allow,
            closed_walls,
            closed_ids,
            closed_set_key,
            deny_report_json,
        }
    }

    struct AdmitComponent;

    impl Guest for AdmitComponent {
        fn judge(envelope_json: String) -> Verdict {
            let now_ms = clock::now_ms();
            let host_now = (now_ms > 0).then_some(now_ms);
            let policy = policy_source::get_policy("writing.gap");
            let res = evaluate_envelope_json(&envelope_json, host_now, policy.as_deref());
            result_to_verdict(&res)
        }

        fn collect_all(walls: Vec<WallInput>, strict: bool) -> Verdict {
            let converted: Vec<AdmitWall> = walls
                .into_iter()
                .map(|w| {
                    if w.closed {
                        AdmitWall::close(w.id, w.reason)
                    } else {
                        AdmitWall::open(w.id)
                    }
                })
                .collect();
            let res = if strict {
                admit_collect_all_strict(&converted)
            } else {
                admit_collect_all(&converted)
            };
            result_to_verdict(&res)
        }

        fn check_writing(text: String) -> Verdict {
            if let Some(policy_text) = policy_source::get_policy("writing.gap") {
                if !aep_admit::compile_writing_walls::writing_source_compiles_for(&policy_text) {
                    let res = AdmitResult::from_walls(&[AdmitWall::close(
                        "writing.gap",
                        "host writing.gap policy failed strict compilation",
                    )]);
                    return result_to_verdict(&res);
                }
            }
            let walls = compile_writing_walls(&text);
            let res = admit_collect_all(&walls);
            result_to_verdict(&res)
        }
    }

    #[allow(unsafe_code, clippy::undocumented_unsafe_blocks, clippy::all)]
    mod export_impl {
        use super::{bindings, AdmitComponent};
        bindings::export!(AdmitComponent with_types_in bindings);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_envelope_denies_without_panic() {
        let res = evaluate_envelope_json("{not valid json", None, None);
        assert!(!res.allow);
        assert_eq!(res.closed_ids(), vec!["admit.malformed_envelope"]);
        let closed: Vec<ClosedWall> = res
            .closed
            .iter()
            .map(|w| ClosedWall::new(w.id.clone(), w.reason.clone()))
            .collect();
        let report = from_closed(&closed);
        assert!(!report.closed.is_empty());
    }
}
