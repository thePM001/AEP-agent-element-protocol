//! Official GitHub Base Nodelet starter pack (`com.aep.starter.github`).
//!
//! Pinned egress: `api.github.com`.
//! Read-state verbs: `list_issues`, `get_pull_request`.
//! Write-state verb: `create_issue_comment` (refused with JSON-RPC `-32004` in `read` state).

#![deny(unsafe_code)]

use aep_starter_sdk::{
    dispatch_starter_call, evaluate_action_code, StarterCallOutcome, StarterCallRequest,
    StarterPackSpec, StarterVerbSpec, WorkflowState,
};

pub const GITHUB_SPEC: StarterPackSpec = StarterPackSpec {
    namespace: "com.aep.starter.github",
    default_egress_host: "api.github.com",
    operator_configured_host: false,
    verbs: &[
        StarterVerbSpec {
            name: "list_issues",
            required_state: WorkflowState::Read,
            action_code: 431,
        },
        StarterVerbSpec {
            name: "get_pull_request",
            required_state: WorkflowState::Read,
            action_code: 432,
        },
        StarterVerbSpec {
            name: "create_issue_comment",
            required_state: WorkflowState::Write,
            action_code: 433,
        },
    ],
};

pub fn dispatch_github(req: &StarterCallRequest<'_>) -> StarterCallOutcome {
    dispatch_starter_call(&GITHUB_SPEC, req, |call| match call.verb {
        "list_issues" => {
            if !call.payload.contains('/') {
                return Err("github list_issues requires owner/repo payload");
            }
            Ok((
                "github_issues",
                format!("GET /repos/{}/issues", call.payload),
            ))
        }
        "get_pull_request" => {
            if !call.payload.contains('#') {
                return Err("github get_pull_request requires owner/repo#<num>");
            }
            Ok((
                "github_pull_request",
                format!("GET pull_request {}", call.payload),
            ))
        }
        "create_issue_comment" => {
            if call.payload.trim().is_empty() || call.payload.len() > 2048 {
                return Err("github create_issue_comment requires 1..=2048 byte body");
            }
            Ok((
                "github_comment",
                format!("POST issue comment len={}", call.payload.len()),
            ))
        }
        _ => Err("unknown github verb"),
    })
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn evaluate(code: i32) -> i32 {
    evaluate_action_code(&GITHUB_SPEC, code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aep_starter_sdk::ERR_VERB_NOT_PROJECTED;

    #[test]
    fn github_enforces_state_projection_and_egress_pinning() {
        let issues = StarterCallRequest {
            state: WorkflowState::Read,
            verb: "list_issues",
            egress_host: "api.github.com",
            tenant: "acme",
            payload: "org/repo",
        };
        let ok = dispatch_github(&issues);
        assert!(ok.admitted);
        assert!(ok.json_body.contains("\"__aep_inert_data\":true"));

        let comment_read = StarterCallRequest {
            state: WorkflowState::Read,
            verb: "create_issue_comment",
            egress_host: "api.github.com",
            tenant: "acme",
            payload: "Looks good",
        };
        assert_eq!(
            dispatch_github(&comment_read).error_code,
            Some(ERR_VERB_NOT_PROJECTED)
        );
        assert!(
            dispatch_github(&StarterCallRequest {
                state: WorkflowState::Write,
                ..comment_read
            })
            .admitted
        );
        assert_eq!(evaluate(431), 1);
    }
}
