//! Official Odoo ERP Base Nodelet starter pack (`com.aep.starter.odoo`).
//!
//! Egress: operator-configured public ERP HTTPS host (SSRF loopback/private IPs refused).
//! Read-state verbs: `search_partners`, `read_invoice`.
//! Write-state verb: `create_draft_order` (refused with JSON-RPC `-32004` in `read` state).

#![deny(unsafe_code)]

use aep_starter_sdk::{
    dispatch_starter_call, evaluate_action_code, StarterCallOutcome, StarterCallRequest,
    StarterPackSpec, StarterVerbSpec, WorkflowState,
};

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
    ],
};

pub fn dispatch_odoo(req: &StarterCallRequest<'_>) -> StarterCallOutcome {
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
            Ok((
                "odoo_draft_sale_order",
                format!("sale.order create draft {}", call.payload),
            ))
        }
        _ => Err("unknown odoo verb"),
    })
}

#[allow(unsafe_code)]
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
        assert!(ok.json_body.contains("\"__aep_inert_data\":true"));

        let draft_in_read = StarterCallRequest {
            state: WorkflowState::Read,
            verb: "create_draft_order",
            egress_host: "erp.customer-corp.example",
            tenant: "customer",
            payload: "partner_id=42",
        };
        assert_eq!(
            dispatch_odoo(&draft_in_read).error_code,
            Some(ERR_VERB_NOT_PROJECTED)
        );

        let ssrf = StarterCallRequest {
            egress_host: "10.0.0.15",
            ..inv
        };
        assert!(!dispatch_odoo(&ssrf).admitted);
        assert_eq!(evaluate(411), 1);
    }
}
