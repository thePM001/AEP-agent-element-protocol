//! Official Slack Base Nodelet starter pack (`com.aep.starter.slack`).
//!
//! Pinned egress: `slack.com`.
//! Read-state verbs: `list_channels`, `read_thread`.
//! Write-state verb: `post_message` (refused with JSON-RPC `-32004` in `read` state).

#![deny(unsafe_code)]

use aep_starter_sdk::{
    dispatch_starter_call, evaluate_action_code, StarterCallOutcome, StarterCallRequest,
    StarterPackSpec, StarterVerbSpec, WorkflowState,
};

pub const SLACK_SPEC: StarterPackSpec = StarterPackSpec {
    namespace: "com.aep.starter.slack",
    default_egress_host: "slack.com",
    operator_configured_host: false,
    verbs: &[
        StarterVerbSpec {
            name: "list_channels",
            required_state: WorkflowState::Read,
            action_code: 421,
        },
        StarterVerbSpec {
            name: "read_thread",
            required_state: WorkflowState::Read,
            action_code: 422,
        },
        StarterVerbSpec {
            name: "post_message",
            required_state: WorkflowState::Write,
            action_code: 423,
        },
    ],
};

pub fn dispatch_slack(req: &StarterCallRequest<'_>) -> StarterCallOutcome {
    dispatch_starter_call(&SLACK_SPEC, req, |call| match call.verb {
        "list_channels" => Ok((
            "slack_channels",
            format!("conversations.list tenant={}", call.tenant),
        )),
        "read_thread" => {
            if !call.payload.starts_with('C') || call.payload.len() < 4 {
                return Err("slack read_thread requires channel ID starting with C");
            }
            Ok((
                "slack_thread",
                format!("conversations.replies channel={}", call.payload),
            ))
        }
        "post_message" => {
            if call.payload.trim().is_empty() || call.payload.len() > 2000 {
                return Err("slack post_message requires 1..=2000 byte message text");
            }
            Ok((
                "slack_post",
                format!("chat.postMessage bytes={}", call.payload.len()),
            ))
        }
        _ => Err("unknown slack verb"),
    })
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn evaluate(code: i32) -> i32 {
    evaluate_action_code(&SLACK_SPEC, code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aep_starter_sdk::ERR_VERB_NOT_PROJECTED;

    #[test]
    fn slack_enforces_read_vs_write_and_inert_wrapping() {
        let ch = StarterCallRequest {
            state: WorkflowState::Read,
            verb: "list_channels",
            egress_host: "slack.com",
            tenant: "acme",
            payload: "",
        };
        let ok = dispatch_slack(&ch);
        assert!(ok.admitted);
        assert!(ok.json_body.contains("\"__aep_inert_data\":true"));

        let post_read = StarterCallRequest {
            state: WorkflowState::Read,
            verb: "post_message",
            egress_host: "slack.com",
            tenant: "acme",
            payload: "Status update",
        };
        assert_eq!(
            dispatch_slack(&post_read).error_code,
            Some(ERR_VERB_NOT_PROJECTED)
        );
        assert!(
            dispatch_slack(&StarterCallRequest {
                state: WorkflowState::Write,
                ..post_read
            })
            .admitted
        );
        assert_eq!(evaluate(421), 1);
    }
}
