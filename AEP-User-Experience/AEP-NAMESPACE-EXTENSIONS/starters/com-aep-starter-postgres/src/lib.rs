//! Official Postgres Base Nodelet starter pack (`com.aep.starter.postgres`).
//!
//! Egress: operator-configured public DB host (SSRF loopback/private IPs refused).
//! Read-state verb: `query_readonly` (strictly SELECT-only, zero DML/DDL, zero multi-statement `;`).
//! Approval-state verb: `execute_parameterized` (requires explicit `approve` state and `$1` binding).

#![deny(unsafe_code)]

use aep_starter_sdk::{
    dispatch_starter_call, evaluate_action_code, StarterCallOutcome, StarterCallRequest,
    StarterPackSpec, StarterVerbSpec, WorkflowState,
};

pub const POSTGRES_SPEC: StarterPackSpec = StarterPackSpec {
    namespace: "com.aep.starter.postgres",
    default_egress_host: "db.example.com",
    operator_configured_host: true,
    verbs: &[
        StarterVerbSpec {
            name: "query_readonly",
            required_state: WorkflowState::Read,
            action_code: 451,
        },
        StarterVerbSpec {
            name: "execute_parameterized",
            required_state: WorkflowState::Approve,
            action_code: 452,
        },
    ],
};

fn contains_mutation_keyword(sql_upper: &str) -> bool {
    let tokens: Vec<&str> = sql_upper
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .collect();
    tokens.iter().any(|t| {
        matches!(
            *t,
            "INSERT"
                | "UPDATE"
                | "DELETE"
                | "DROP"
                | "ALTER"
                | "TRUNCATE"
                | "GRANT"
                | "REVOKE"
                | "COPY"
        )
    })
}

pub fn dispatch_postgres(req: &StarterCallRequest<'_>) -> StarterCallOutcome {
    dispatch_starter_call(&POSTGRES_SPEC, req, |call| match call.verb {
        "query_readonly" => {
            let trimmed = call.payload.trim();
            let upper = trimmed.to_ascii_uppercase();
            if !upper.starts_with("SELECT ")
                || trimmed.contains(';')
                || contains_mutation_keyword(&upper)
            {
                return Err("postgres query_readonly permits single SELECT statements only");
            }
            Ok((
                "postgres_rows",
                format!("READONLY SQL len={} tenant={}", trimmed.len(), call.tenant),
            ))
        }
        "execute_parameterized" => {
            let trimmed = call.payload.trim();
            if trimmed.contains(';') || !trimmed.contains("$1") {
                return Err("postgres execute_parameterized requires single statement with $1 bind parameter");
            }
            Ok((
                "postgres_command_tag",
                format!(
                    "PARAMETERIZED SQL len={} tenant={}",
                    trimmed.len(),
                    call.tenant
                ),
            ))
        }
        _ => Err("unknown postgres verb"),
    })
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn evaluate(code: i32) -> i32 {
    evaluate_action_code(&POSTGRES_SPEC, code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aep_starter_sdk::ERR_VERB_NOT_PROJECTED;

    #[test]
    fn postgres_enforces_select_only_read_and_approve_state_for_writes() {
        let sel = StarterCallRequest {
            state: WorkflowState::Read,
            verb: "query_readonly",
            egress_host: "db.acme.example",
            tenant: "acme",
            payload: "SELECT id, name FROM accounts LIMIT 10",
        };
        let ok = dispatch_postgres(&sel);
        assert!(ok.admitted);
        assert!(ok.json_body.contains("\"__aep_inert_data\":true"));

        let drop_attempt = StarterCallRequest {
            payload: "SELECT 1; DROP TABLE accounts",
            ..sel
        };
        assert!(!dispatch_postgres(&drop_attempt).admitted);

        let write_in_read = StarterCallRequest {
            state: WorkflowState::Read,
            verb: "execute_parameterized",
            egress_host: "db.acme.example",
            tenant: "acme",
            payload: "UPDATE accounts SET status = $1 WHERE id = $2",
        };
        assert_eq!(
            dispatch_postgres(&write_in_read).error_code,
            Some(ERR_VERB_NOT_PROJECTED)
        );

        let write_approved = StarterCallRequest {
            state: WorkflowState::Approve,
            ..write_in_read
        };
        assert!(dispatch_postgres(&write_approved).admitted);
        assert_eq!(evaluate(451), 1);
    }
}
