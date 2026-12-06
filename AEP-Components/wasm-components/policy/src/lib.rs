//! Thin WebAssembly component (`aep:policy@2.9.0`) delegating directly to the pure native
//! `gap-schema-profile-v13` and `aep-dynaep` (without SQLite) crates. Imports zero host interfaces.

#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code, unused_imports))]

use aep_dynaep::{admit as dynaep_admit, apply_admit, plan_apply, LatticeEvent, Snapshot};
use aep_kernel_types::{from_closed, ClosedWall};
use gap_schema_profile_v13::{permissions_from_doc, read_gap_documents, validate_schema_v13};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Pure Rust representation of a parsed and validated GAP v1.3 profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CoreGapProfile {
    pub valid: bool,
    pub error: Option<String>,
    pub document_count: u32,
    pub permission_count: u32,
    pub canonical_json: Option<String>,
}

/// Pure Rust representation of a dynAEP causal-admit evaluation verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CoreDynaepVerdict {
    pub allow: bool,
    pub closed_ids: Vec<String>,
    pub closed_reasons: Vec<String>,
    pub deny_report_json: Option<String>,
    pub events_checked: u32,
}

#[derive(Debug, Deserialize)]
struct DynaepCheckRequest {
    snapshot: Snapshot,
    #[serde(default)]
    events: Vec<LatticeEvent>,
}

/// Parse and validate one or more GAP v1.3 documents without filesystem or host access.
pub fn load_gap_profile(text: &str) -> CoreGapProfile {
    let mut docs = Vec::new();
    let mut err = String::new();
    read_gap_documents(text, &mut docs, &mut err);
    if !err.is_empty() {
        return CoreGapProfile {
            valid: false,
            error: Some(err),
            document_count: 0,
            permission_count: 0,
            canonical_json: None,
        };
    }
    if docs.is_empty() {
        return CoreGapProfile {
            valid: false,
            error: Some("empty GAP document".to_string()),
            document_count: 0,
            permission_count: 0,
            canonical_json: None,
        };
    }
    let mut permission_count: usize = 0;
    for (idx, doc) in docs.iter().enumerate() {
        let mut verr = String::new();
        validate_schema_v13(doc, &mut verr);
        if !verr.is_empty() {
            return CoreGapProfile {
                valid: false,
                error: Some(format!("document {idx}: {verr}")),
                document_count: docs.len() as u32,
                permission_count: 0,
                canonical_json: None,
            };
        }
        let mut perms = Vec::new();
        permissions_from_doc(doc, &mut perms);
        permission_count = permission_count.saturating_add(perms.len());
    }
    let canonical_json = serde_json::to_string(&Value::Array(docs.clone())).ok();
    CoreGapProfile {
        valid: true,
        error: None,
        document_count: docs.len() as u32,
        permission_count: permission_count as u32,
        canonical_json,
    }
}

/// Evaluate a JSON payload `{"snapshot": ..., "events": [...]}` through dynAEP collect-all admit.
/// On allow, applies the event to the working snapshot before evaluating the next event.
/// On first deny (or malformed JSON), returns `allow = false` as a structured value.
pub fn check_dynaep_events(events_json: &str) -> CoreDynaepVerdict {
    let req: DynaepCheckRequest = match serde_json::from_str(events_json) {
        Ok(r) => r,
        Err(err) => {
            let cw = ClosedWall::new(
                "dynaep.malformed_request",
                format!("dynaep request JSON parse error: {err}"),
            );
            let deny_report_json =
                serde_json::to_string(&from_closed(std::slice::from_ref(&cw))).ok();
            return CoreDynaepVerdict {
                allow: false,
                closed_ids: vec![cw.id],
                closed_reasons: vec![cw.reason],
                deny_report_json,
                events_checked: 0,
            };
        }
    };

    let mut snap = req.snapshot;
    let mut checked: u32 = 0;
    for ev in &req.events {
        checked = checked.saturating_add(1);
        let res = dynaep_admit(ev, &snap);
        if !res.allow {
            let closed_kernel: Vec<ClosedWall> = res
                .closed
                .iter()
                .map(|w| ClosedWall::new(w.id.clone(), w.reason.clone()))
                .collect();
            let closed_ids = res.closed_ids();
            let closed_reasons: Vec<String> = res.closed.iter().map(|w| w.reason.clone()).collect();
            let deny_report_json = serde_json::to_string(&from_closed(&closed_kernel)).ok();
            return CoreDynaepVerdict {
                allow: false,
                closed_ids,
                closed_reasons,
                deny_report_json,
                events_checked: checked,
            };
        }
        let plan = plan_apply(&res);
        apply_admit(&mut snap, ev, &plan);
    }

    CoreDynaepVerdict {
        allow: true,
        closed_ids: Vec::new(),
        closed_reasons: Vec::new(),
        deny_report_json: None,
        events_checked: checked,
    }
}

#[cfg(target_arch = "wasm32")]
mod component {
    use super::*;

    // SAFETY: Generated strictly by `wit-bindgen` for the WebAssembly Component Model ABI.
    // No hand-written `unsafe` code exists anywhere in this crate.
    #[allow(unsafe_code, clippy::undocumented_unsafe_blocks, clippy::all)]
    mod bindings {
        wit_bindgen::generate!({
            world: "policy",
            path: "../../wit/policy",
            generate_all,
        });
    }

    use bindings::exports::aep::policy::evaluator::{DynaepVerdict, GapProfile, Guest};

    struct PolicyComponent;

    impl Guest for PolicyComponent {
        fn load_gap(text: String) -> GapProfile {
            let out = load_gap_profile(&text);
            GapProfile {
                valid: out.valid,
                error: out.error,
                document_count: out.document_count,
                permission_count: out.permission_count,
                canonical_json: out.canonical_json,
            }
        }

        fn dynaep_check(events_json: String) -> DynaepVerdict {
            let out = check_dynaep_events(&events_json);
            DynaepVerdict {
                allow: out.allow,
                closed_ids: out.closed_ids,
                closed_reasons: out.closed_reasons,
                deny_report_json: out.deny_report_json,
                events_checked: out.events_checked,
            }
        }
    }

    #[allow(unsafe_code, clippy::undocumented_unsafe_blocks, clippy::all)]
    mod export_impl {
        use super::{bindings, PolicyComponent};
        bindings::export!(PolicyComponent with_types_in bindings);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_gap_text_fails_validation_as_value() {
        let out = load_gap_profile("");
        assert!(!out.valid);
        assert!(out.error.is_some());
    }

    #[test]
    fn malformed_dynaep_request_denies_without_panic() {
        let out = check_dynaep_events("{bad");
        assert!(!out.allow);
        assert_eq!(out.closed_ids, vec!["dynaep.malformed_request"]);
        assert!(out.deny_report_json.is_some());
    }
}
