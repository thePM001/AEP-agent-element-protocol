//! Official Odoo ERP Base Nodelet starter pack (`com.aep.starter.odoo`).
//!
//! Egress: operator-configured public ERP HTTPS host (SSRF loopback/private IPs refused).
//! Read-state verbs: `search_partners`, `read_invoice`.
//! Write-state verb: `create_draft_order` (reversible draft; refused with JSON-RPC `-32004` in `read` state).
//! Approval-state non-reversible verb: `dispatch_external_trigger` (emails, webhooks or external
//! ERP notifications; strictly gated behind explicit outbox staging and operator promotion).

#![deny(unsafe_code)]

use aep_starter_sdk::{
    dispatch_starter_call, evaluate_action_code, StarterCallOutcome, StarterCallRequest,
    StarterPackSpec, StarterVerbSpec, WorkflowState,
};

/// Reversibility classification for Odoo ERP actions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OdooSideEffectClass {
    ReadOnly,
    ReversibleDraft,
    NonReversibleExternalTrigger,
}

/// Capability metadata declaring whether a verb requires explicit outbox staging.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OdooVerbCapability {
    pub verb: &'static str,
    pub side_effect_class: OdooSideEffectClass,
    pub requires_outbox_staging: bool,
}

/// Operator-signed outbox promotion ticket authorizing dispatch of a staged non-reversible trigger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OdooOutboxApproval<'a> {
    pub outbox_entry_id: &'a str,
    pub operator_promotion_seal: &'a str,
    pub staged_payload_digest: &'a str,
}

pub const ODOO_VERB_CAPABILITIES: &[OdooVerbCapability] = &[
    OdooVerbCapability {
        verb: "search_partners",
        side_effect_class: OdooSideEffectClass::ReadOnly,
        requires_outbox_staging: false,
    },
    OdooVerbCapability {
        verb: "read_invoice",
        side_effect_class: OdooSideEffectClass::ReadOnly,
        requires_outbox_staging: false,
    },
    OdooVerbCapability {
        verb: "create_draft_order",
        side_effect_class: OdooSideEffectClass::ReversibleDraft,
        requires_outbox_staging: false,
    },
    OdooVerbCapability {
        verb: "dispatch_external_trigger",
        side_effect_class: OdooSideEffectClass::NonReversibleExternalTrigger,
        requires_outbox_staging: true,
    },
];

pub const ODOO_SPEC: StarterPackSpec = StarterPackSpec {
    namespace: "com.aep.starter.odoo",
    default_egress_host: "erp.example.com",
    operator_configured_host: true,
    verbs: &[
        StarterVerbSpec {
            name: "search_partners",
            required_state: WorkflowState::Read,
            action_code: 411,
        },
        StarterVerbSpec {
            name: "read_invoice",
            required_state: WorkflowState::Read,
            action_code: 412,
        },
        StarterVerbSpec {
            name: "create_draft_order",
            required_state: WorkflowState::Write,
            action_code: 413,
        },
        StarterVerbSpec {
            name: "dispatch_external_trigger",
            required_state: WorkflowState::Approve,
            action_code: 414,
        },
    ],
};

/// Look up capability metadata and outbox-staging requirement for an Odoo verb.
pub fn verb_capability(verb: &str) -> Option<OdooVerbCapability> {
    ODOO_VERB_CAPABILITIES
        .iter()
        .copied()
        .find(|c| c.verb == verb)
}

fn payload_requests_external_side_effect(payload: &str) -> bool {
    let lower = payload.to_ascii_lowercase();
    lower.contains("send_email=true")
        || lower.contains("trigger_webhook=true")
        || lower.contains("webhook_url=")
        || lower.contains("notify_external=true")
        || lower.contains("auto_confirm=true")
}

pub fn dispatch_odoo(req: &StarterCallRequest<'_>) -> StarterCallOutcome {
    dispatch_odoo_with_outbox(req, None)
}

/// Dispatch an Odoo ERP call while gating non-reversible external triggers (emails, webhooks or
/// external ERP notifications) behind explicit outbox staging and operator promotion.
pub fn dispatch_odoo_with_outbox(
    req: &StarterCallRequest<'_>,
    outbox_approval: Option<&OdooOutboxApproval<'_>>,
) -> StarterCallOutcome {
    dispatch_starter_call(&ODOO_SPEC, req, |call| match call.verb {
        "search_partners" => Ok((
            "odoo_partners",
            format!("res.partner search_read query={}", call.payload),
        )),
        "read_invoice" => {
            if call.payload.is_empty() || !call.payload.starts_with("INV/") {
                return Err("odoo read_invoice requires INV/<ref> identifier");
            }
            Ok((
                "odoo_invoice",
                format!("account.move read ref={}", call.payload),
            ))
        }
        "create_draft_order" => {
            if !call.payload.contains("partner_id=") {
                return Err("odoo create_draft_order requires partner_id=<id>");
            }
            if payload_requests_external_side_effect(call.payload) {
                return Err(
                    "non-reversible external trigger blocked on create_draft_order: stage via outbox and operator promotion",
                );
            }
            Ok((
                "odoo_draft_sale_order",
                format!("sale.order create draft {}", call.payload),
            ))
        }
        "dispatch_external_trigger" => {
            if call.payload.trim().is_empty() {
                return Err("odoo dispatch_external_trigger requires non-empty staged payload");
            }
            let Some(approval) = outbox_approval else {
                return Err(
                    "non-reversible external trigger denied: requires explicit outbox staging and operator promotion",
                );
            };
            if approval.outbox_entry_id.trim().is_empty()
                || approval.operator_promotion_seal.trim().is_empty()
                || approval.staged_payload_digest.trim().len() < 16
            {
                return Err(
                    "non-reversible external trigger denied: incomplete outbox staging approval",
                );
            }
            Ok((
                "odoo_outbox_dispatched",
                format!(
                    "outbox.dispatch entry={} payload_len={}",
                    approval.outbox_entry_id.trim(),
                    call.payload.len()
                ),
            ))
        }
        _ => Err("unknown odoo verb"),
    })
}

#[expect(unsafe_code, reason = "WASM C ABI evaluate entrypoint export")]
#[no_mangle]
pub extern "C" fn evaluate(code: i32) -> i32 {
    evaluate_action_code(&ODOO_SPEC, code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aep_starter_sdk::ERR_VERB_NOT_PROJECTED;

    #[test]
    fn odoo_blocks_write_in_read_state_and_refuses_ssrf_erp_host() {
        let inv = StarterCallRequest {
            state: WorkflowState::Read,
            verb: "read_invoice",
            egress_host: "erp.customer-corp.example",
            tenant: "customer",
            payload: "INV/2026/0042",
        };
        let ok = dispatch_odoo(&inv);
        assert!(ok.admitted);
        assert!(ok.error_code.is_none());
        assert!(ok.json_body.contains("\"__aep_inert_data\":true"));

        let draft_in_read = StarterCallRequest {
            state: WorkflowState::Read,
            verb: "create_draft_order",
            egress_host: "erp.customer-corp.example",
            tenant: "customer",
            payload: "partner_id=42",
        };
        let draft_denied = dispatch_odoo(&draft_in_read);
        assert!(!draft_denied.admitted);
        assert_eq!(draft_denied.error_code, Some(ERR_VERB_NOT_PROJECTED));

        let ssrf = StarterCallRequest {
            egress_host: "10.0.0.15",
            ..inv
        };
        let ssrf_out = dispatch_odoo(&ssrf);
        assert!(!ssrf_out.admitted);
        assert_eq!(ssrf_out.error_code, Some(ERR_VERB_NOT_PROJECTED));
        assert_eq!(evaluate(411), 1);
        assert_eq!(evaluate(414), 1);
        assert_eq!(evaluate(0), 0);
    }

    #[test]
    fn odoo_gates_non_reversible_external_triggers_behind_outbox_staging() {
        let cap = verb_capability("dispatch_external_trigger");
        assert_eq!(
            cap,
            Some(OdooVerbCapability {
                verb: "dispatch_external_trigger",
                side_effect_class: OdooSideEffectClass::NonReversibleExternalTrigger,
                requires_outbox_staging: true,
            })
        );

        // Attempting to smuggle send_email or webhook on reversible draft verb is refused.
        let smuggled_email = StarterCallRequest {
            state: WorkflowState::Write,
            verb: "create_draft_order",
            egress_host: "erp.customer-corp.example",
            tenant: "customer",
            payload: "partner_id=42&send_email=true",
        };
        assert!(!dispatch_odoo(&smuggled_email).admitted);

        // Unapproved non-reversible external trigger is refused deterministically.
        let trigger = StarterCallRequest {
            state: WorkflowState::Approve,
            verb: "dispatch_external_trigger",
            egress_host: "erp.customer-corp.example",
            tenant: "customer",
            payload: "action=send_invoice_email&invoice=INV/2026/0042",
        };
        let unapproved = dispatch_odoo(&trigger);
        assert!(!unapproved.admitted);
        assert!(unapproved.json_body.contains("outbox staging"));

        // Incomplete outbox approval is refused.
        let bad_approval = OdooOutboxApproval {
            outbox_entry_id: "outbox-001",
            operator_promotion_seal: "",
            staged_payload_digest: "0123456789abcdef",
        };
        assert!(!dispatch_odoo_with_outbox(&trigger, Some(&bad_approval)).admitted);

        // Explicitly staged + operator-promoted non-reversible trigger succeeds.
        let ok_approval = OdooOutboxApproval {
            outbox_entry_id: "outbox-001",
            operator_promotion_seal: "op-seal-verified-1",
            staged_payload_digest: "0123456789abcdef0123456789abcdef",
        };
        let admitted = dispatch_odoo_with_outbox(&trigger, Some(&ok_approval));
        assert!(admitted.admitted);
        assert!(admitted.json_body.contains("odoo_outbox_dispatched"));
    }
}
