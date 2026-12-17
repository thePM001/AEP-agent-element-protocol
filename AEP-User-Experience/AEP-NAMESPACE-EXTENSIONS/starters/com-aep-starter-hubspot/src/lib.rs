//! Official HubSpot CRM Base Nodelet starter pack (`com.aep.starter.hubspot`).
//!
//! Pinned egress: `api.hubapi.com`.
//! Read-state verbs: `list_contacts`, `get_deal`.
//! Write-state verb: `create_contact_note` (refused with JSON-RPC `-32004` in `read` state).

#![deny(unsafe_code)]

use aep_starter_sdk::{
    dispatch_starter_call, evaluate_action_code, StarterCallOutcome, StarterCallRequest,
    StarterPackSpec, StarterVerbSpec, WorkflowState,
};

pub const HUBSPOT_SPEC: StarterPackSpec = StarterPackSpec {
    namespace: "com.aep.starter.hubspot",
    default_egress_host: "api.hubapi.com",
    operator_configured_host: false,
    verbs: &[
        StarterVerbSpec {
            name: "list_contacts",
            required_state: WorkflowState::Read,
            action_code: 401,
        },
        StarterVerbSpec {
            name: "get_deal",
            required_state: WorkflowState::Read,
            action_code: 402,
        },
        StarterVerbSpec {
            name: "create_contact_note",
            required_state: WorkflowState::Write,
            action_code: 403,
        },
    ],
};

pub fn dispatch_hubspot(req: &StarterCallRequest<'_>) -> StarterCallOutcome {
    dispatch_starter_call(&HUBSPOT_SPEC, req, |call| match call.verb {
        "list_contacts" => Ok((
            "hubspot_contacts",
            format!(
                "GET /crm/v3/objects/contacts tenant={} filter={}",
                call.tenant, call.payload
            ),
        )),
        "get_deal" => {
            if call.payload.is_empty() || !call.payload.bytes().all(|b| b.is_ascii_digit()) {
                return Err("hubspot get_deal requires numeric deal_id payload");
            }
            Ok((
                "hubspot_deal",
                format!("GET /crm/v3/objects/deals/{}", call.payload),
            ))
        }
        "create_contact_note" => {
            if call.payload.trim().is_empty() || call.payload.len() > 1024 {
                return Err("hubspot create_contact_note requires 1..=1024 byte note body");
            }
            Ok((
                "hubspot_note",
                format!("POST /crm/v3/objects/notes len={}", call.payload.len()),
            ))
        }
        _ => Err("unknown hubspot verb"),
    })
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn evaluate(code: i32) -> i32 {
    evaluate_action_code(&HUBSPOT_SPEC, code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aep_starter_sdk::ERR_VERB_NOT_PROJECTED;

    #[test]
    fn hubspot_separates_read_and_write_states_and_pins_egress() {
        let read_deal = StarterCallRequest {
            state: WorkflowState::Read,
            verb: "get_deal",
            egress_host: "api.hubapi.com",
            tenant: "acme",
            payload: "90421",
        };
        let ok = dispatch_hubspot(&read_deal);
        assert!(ok.admitted);
        assert!(ok.json_body.contains("\"__aep_inert_data\":true"));

        let blocked_note = StarterCallRequest {
            state: WorkflowState::Read,
            verb: "create_contact_note",
            egress_host: "api.hubapi.com",
            tenant: "acme",
            payload: "Follow-up call scheduled",
        };
        let denied = dispatch_hubspot(&blocked_note);
        assert!(!denied.admitted);
        assert_eq!(denied.error_code, Some(ERR_VERB_NOT_PROJECTED));

        let allowed_note = StarterCallRequest {
            state: WorkflowState::Write,
            ..blocked_note
        };
        assert!(dispatch_hubspot(&allowed_note).admitted);
        assert_eq!(evaluate(401), 1);
        assert_eq!(evaluate(999), 0);
    }
}
