//! Official Stripe Billing Base Nodelet starter pack (`com.aep.starter.stripe`).
//!
//! Pinned egress: `api.stripe.com`.
//! Read-state verbs: `list_invoices`, `get_customer`.
//! Write-state verb: `create_payment_link` (refused with JSON-RPC `-32004` in `read` state).

#![deny(unsafe_code)]

use aep_starter_sdk::{
    dispatch_starter_call, evaluate_action_code, StarterCallOutcome, StarterCallRequest,
    StarterPackSpec, StarterVerbSpec, WorkflowState,
};

pub const STRIPE_SPEC: StarterPackSpec = StarterPackSpec {
    namespace: "com.aep.starter.stripe",
    default_egress_host: "api.stripe.com",
    operator_configured_host: false,
    verbs: &[
        StarterVerbSpec {
            name: "list_invoices",
            required_state: WorkflowState::Read,
            action_code: 441,
        },
        StarterVerbSpec {
            name: "get_customer",
            required_state: WorkflowState::Read,
            action_code: 442,
        },
        StarterVerbSpec {
            name: "create_payment_link",
            required_state: WorkflowState::Write,
            action_code: 443,
        },
    ],
};

pub fn dispatch_stripe(req: &StarterCallRequest<'_>) -> StarterCallOutcome {
    dispatch_starter_call(&STRIPE_SPEC, req, |call| match call.verb {
        "list_invoices" => Ok((
            "stripe_invoices",
            format!("GET /v1/invoices tenant={}", call.tenant),
        )),
        "get_customer" => {
            if !call.payload.starts_with("cus_") {
                return Err("stripe get_customer requires cus_<id> identifier");
            }
            Ok((
                "stripe_customer",
                format!("GET /v1/customers/{}", call.payload),
            ))
        }
        "create_payment_link" => {
            if !call.payload.starts_with("price_") {
                return Err("stripe create_payment_link requires price_<id> identifier");
            }
            Ok((
                "stripe_payment_link",
                format!("POST /v1/payment_links line_item={}", call.payload),
            ))
        }
        _ => Err("unknown stripe verb"),
    })
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn evaluate(code: i32) -> i32 {
    evaluate_action_code(&STRIPE_SPEC, code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aep_starter_sdk::ERR_VERB_NOT_PROJECTED;

    #[test]
    fn stripe_blocks_payment_link_in_read_state_and_enforces_cus_prefix() {
        let cust = StarterCallRequest {
            state: WorkflowState::Read,
            verb: "get_customer",
            egress_host: "api.stripe.com",
            tenant: "acme",
            payload: "cus_12345",
        };
        let ok = dispatch_stripe(&cust);
        assert!(ok.admitted);
        assert!(ok.json_body.contains("\"__aep_inert_data\":true"));

        let link_read = StarterCallRequest {
            state: WorkflowState::Read,
            verb: "create_payment_link",
            egress_host: "api.stripe.com",
            tenant: "acme",
            payload: "price_pro_monthly",
        };
        assert_eq!(
            dispatch_stripe(&link_read).error_code,
            Some(ERR_VERB_NOT_PROJECTED)
        );
        assert!(
            dispatch_stripe(&StarterCallRequest {
                state: WorkflowState::Write,
                ..link_read
            })
            .admitted
        );
        assert_eq!(evaluate(441), 1);
    }
}
