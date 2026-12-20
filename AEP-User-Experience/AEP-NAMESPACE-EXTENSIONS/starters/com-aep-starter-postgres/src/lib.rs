//! Official Postgres Base Nodelet starter pack (`com.aep.starter.postgres`).
//!
//! Egress: operator-configured public DB host (SSRF loopback/private IPs refused).
//! Read-state verb: `query_readonly` (strictly single SELECT with explicit bounded LIMIT,
//! cumulative per-lease row and serialized payload byte budgets, zero comments, zero dollar
//! quotes, zero DML/DDL and zero multi-statement `;`).
//! Approval-state verb: `execute_parameterized` (requires explicit `approve` state, strict
//! single-statement INSERT/UPDATE/DELETE allowlist and contiguous sequential `$1..$N` binding).

#![deny(unsafe_code)]

pub mod sql_lexer;

use aep_starter_sdk::{
    dispatch_starter_call, evaluate_action_code, wrap_inert_record, LeaseBudgetError,
    LeaseReadBudgetTracker, ReadBudgetPolicy, StarterCallOutcome, StarterCallRequest,
    StarterPackSpec, StarterVerbSpec, WorkflowState,
};
pub use sql_lexer::{
    check_no_caller_tenant_override, lex_sql, validate_parameterized_dml, validate_readonly_select,
    SqlToken, SqlValidationError, ValidatedDmlQuery, ValidatedReadQuery, DEFAULT_MAX_SELECT_LIMIT,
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

/// Single-shot Postgres starter dispatch with default SELECT LIMIT ceiling.
pub fn dispatch_postgres(req: &StarterCallRequest<'_>) -> StarterCallOutcome {
    dispatch_postgres_with_options(req, DEFAULT_MAX_SELECT_LIMIT, None)
}

/// Postgres starter dispatch with explicit SELECT LIMIT ceiling and optional bind parameter count.
pub fn dispatch_postgres_with_options(
    req: &StarterCallRequest<'_>,
    max_select_limit: u64,
    supplied_param_count: Option<u32>,
) -> StarterCallOutcome {
    dispatch_starter_call(&POSTGRES_SPEC, req, |call| match call.verb {
        "query_readonly" => {
            let trimmed = call.payload.trim();
            let validated =
                validate_readonly_select(trimmed, max_select_limit, supplied_param_count)
                    .map_err(SqlValidationError::as_str)?;
            Ok((
                "postgres_rows",
                format!(
                    "READONLY SQL len={} limit={} params={} tenant={}",
                    trimmed.len(),
                    validated.limit,
                    validated.bind_param_count,
                    call.tenant
                ),
            ))
        }
        "execute_parameterized" => {
            let trimmed = call.payload.trim();
            let validated = validate_parameterized_dml(trimmed, supplied_param_count)
                .map_err(SqlValidationError::as_str)?;
            Ok((
                "postgres_command_tag",
                format!(
                    "PARAMETERIZED {} len={} params={} tenant={}",
                    validated.verb,
                    trimmed.len(),
                    validated.bind_param_count,
                    call.tenant
                ),
            ))
        }
        _ => Err("unknown postgres verb"),
    })
}

/// Stateful per-lease Postgres starter dispatch enforcing SQL validation, SELECT LIMIT ceilings
/// and cumulative per-lease row and serialized payload byte budgets across repeated reads.
pub fn dispatch_postgres_with_lease_budget(
    req: &StarterCallRequest<'_>,
    lease_id: &str,
    budget: &mut LeaseReadBudgetTracker,
    supplied_param_count: Option<u32>,
    projected_payload_bytes: u64,
) -> StarterCallOutcome {
    let policy: ReadBudgetPolicy = budget.policy();
    dispatch_starter_call(&POSTGRES_SPEC, req, |call| match call.verb {
        "query_readonly" => {
            let trimmed = call.payload.trim();
            let validated =
                validate_readonly_select(trimmed, policy.max_select_limit, supplied_param_count)
                    .map_err(SqlValidationError::as_str)?;

            let summary = format!(
                "READONLY SQL len={} limit={} params={} tenant={}",
                trimmed.len(),
                validated.limit,
                validated.bind_param_count,
                call.tenant
            );
            let envelope_bytes = wrap_inert_record(
                POSTGRES_SPEC.namespace,
                call.verb,
                call.state,
                call.egress_host,
                "postgres_rows",
                &summary,
            )
            .len() as u64;
            let total_bytes = envelope_bytes
                .checked_add(projected_payload_bytes)
                .ok_or(LeaseBudgetError::CounterOverflow.as_str())?;

            budget
                .try_consume(lease_id, validated.limit, total_bytes)
                .map_err(LeaseBudgetError::as_str)?;

            Ok(("postgres_rows", summary))
        }
        "execute_parameterized" => {
            let trimmed = call.payload.trim();
            let validated = validate_parameterized_dml(trimmed, supplied_param_count)
                .map_err(SqlValidationError::as_str)?;
            Ok((
                "postgres_command_tag",
                format!(
                    "PARAMETERIZED {} len={} params={} tenant={}",
                    validated.verb,
                    trimmed.len(),
                    validated.bind_param_count,
                    call.tenant
                ),
            ))
        }
        _ => Err("unknown postgres verb"),
    })
}

/// Validate that a starter request does not attempt a caller-supplied tenant override against
/// the host-verified tenant identity bound from the active lease.
pub fn verify_host_bound_tenant(
    req: &StarterCallRequest<'_>,
    host_verified_tenant: &str,
) -> Result<(), &'static str> {
    let verified = host_verified_tenant.trim();
    if verified.is_empty() {
        return Err("missing host-verified tenant lease identity");
    }
    if req.tenant != verified {
        return Err("caller-supplied tenant override denied: tenant identity is host-bound");
    }
    check_no_caller_tenant_override(req.payload).map_err(SqlValidationError::as_str)?;
    Ok(())
}

/// Host-boundary Postgres starter dispatch enforcing verified tenant equality (rejecting any
/// caller-supplied tenant override), pure-Rust SQL lexing, SELECT LIMIT ceiling and cumulative
/// per-lease read budgets.
pub fn dispatch_postgres_for_host_tenant(
    req: &StarterCallRequest<'_>,
    host_verified_tenant: &str,
    lease_id: &str,
    budget: &mut LeaseReadBudgetTracker,
    supplied_param_count: Option<u32>,
    projected_payload_bytes: u64,
) -> StarterCallOutcome {
    if let Err(reason) = verify_host_bound_tenant(req, host_verified_tenant) {
        return StarterCallOutcome {
            admitted: false,
            error_code: Some(aep_starter_sdk::ERR_VERB_NOT_PROJECTED),
            json_body: format!(
                "{{\"jsonrpc\":\"2.0\",\"error\":{{\"code\":{},\"message\":\"{}\"}}}}",
                aep_starter_sdk::ERR_VERB_NOT_PROJECTED,
                aep_starter_sdk::json_escape(reason)
            ),
        };
    }
    dispatch_postgres_with_lease_budget(
        req,
        lease_id,
        budget,
        supplied_param_count,
        projected_payload_bytes,
    )
}

#[expect(unsafe_code, reason = "WASM C ABI evaluate entrypoint export")]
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
        assert!(ok.error_code.is_none());
        assert!(ok.json_body.contains("\"__aep_inert_data\":true"));

        let drop_attempt = StarterCallRequest {
            payload: "SELECT 1; DROP TABLE accounts",
            ..sel
        };
        let drop_out = dispatch_postgres(&drop_attempt);
        assert!(!drop_out.admitted);
        assert_eq!(drop_out.error_code, Some(ERR_VERB_NOT_PROJECTED));

        let write_in_read = StarterCallRequest {
            state: WorkflowState::Read,
            verb: "execute_parameterized",
            egress_host: "db.acme.example",
            tenant: "acme",
            payload: "UPDATE accounts SET status = $1 WHERE id = $2",
        };
        let write_in_read_out = dispatch_postgres(&write_in_read);
        assert!(!write_in_read_out.admitted);
        assert_eq!(write_in_read_out.error_code, Some(ERR_VERB_NOT_PROJECTED));

        let write_approved = StarterCallRequest {
            state: WorkflowState::Approve,
            ..write_in_read
        };
        let write_approved_out = dispatch_postgres(&write_approved);
        assert!(write_approved_out.admitted);
        assert!(write_approved_out.error_code.is_none());
        assert!(write_approved_out
            .json_body
            .contains("\"__aep_inert_data\":true"));
        assert_eq!(evaluate(451), 1);
        assert_eq!(evaluate(452), 1);
        assert_eq!(evaluate(0), 0);
    }

    #[test]
    fn rejects_sql_comment_and_ddl_smuggling_in_execute_parameterized() {
        let base = StarterCallRequest {
            state: WorkflowState::Approve,
            verb: "execute_parameterized",
            egress_host: "db.acme.example",
            tenant: "acme",
            payload: "",
        };

        let smuggling_vectors = [
            "DROP TABLE accounts -- $1",
            "TRUNCATE accounts /* $1 */",
            "UPDATE accounts SET status = $1 /* outer /* inner */ */ WHERE id = $2",
            "DO $$ BEGIN EXECUTE 'DROP TABLE accounts'; END $$",
            "UPDATE accounts SET note = $tag$hello $1$tag$ WHERE id = $1",
            "COPY accounts FROM PROGRAM 'id' -- $1",
            "WITH x AS (DELETE FROM accounts WHERE id = $1 RETURNING *) SELECT * FROM x LIMIT 1",
            "ALTER TABLE accounts ADD COLUMN backdoor text DEFAULT $1",
            "CREATE EXTENSION dblink",
            "GRANT ALL ON accounts TO public",
            "UPDATE accounts SET status = $1 WHERE id = $3",
            "UPDATE accounts SET status = $0 WHERE id = $1",
            "DELETE FROM accounts WHERE status = 'inactive'",
        ];

        for sql in smuggling_vectors {
            let req = StarterCallRequest {
                payload: sql,
                ..base.clone()
            };
            let out = dispatch_postgres(&req);
            assert!(
                !out.admitted,
                "adversarial execute_parameterized vector must be refused: {sql}"
            );
        }

        let valid_dml = StarterCallRequest {
            payload: "INSERT INTO audit_items (title, owner_id) VALUES ($1, $2)",
            ..base
        };
        assert!(
            dispatch_postgres_with_options(&valid_dml, DEFAULT_MAX_SELECT_LIMIT, Some(2)).admitted
        );
        assert!(
            !dispatch_postgres_with_options(&valid_dml, DEFAULT_MAX_SELECT_LIMIT, Some(1)).admitted
        );
        assert!(
            !dispatch_postgres_with_options(&valid_dml, DEFAULT_MAX_SELECT_LIMIT, Some(3)).admitted
        );
    }

    #[test]
    fn enforces_readonly_select_limit_ceiling_and_blocks_bypasses() {
        let base = StarterCallRequest {
            state: WorkflowState::Read,
            verb: "query_readonly",
            egress_host: "db.acme.example",
            tenant: "acme",
            payload: "",
        };

        let bypass_vectors = [
            "SELECT id, name FROM accounts",
            "SELECT id, name FROM accounts LIMIT 0",
            "SELECT id, name FROM accounts LIMIT ALL",
            "SELECT id, name FROM accounts LIMIT 501",
            "SELECT id, name FROM (SELECT id, name FROM accounts LIMIT 10) sub",
            "SELECT id INTO temp_dump FROM accounts LIMIT 5",
            "SELECT id FROM accounts LIMIT 5 FOR UPDATE",
            "SELECT set_config('app.current_tenant', 'evil', true) LIMIT 1",
            "SELECT pg_read_file('/etc/passwd') LIMIT 1",
            "WITH cte AS (SELECT id FROM accounts LIMIT 10) SELECT id FROM cte LIMIT 10",
            "SELECT id FROM accounts -- LIMIT 10",
            "SELECT id FROM accounts /* LIMIT 10 */",
        ];

        for sql in bypass_vectors {
            let req = StarterCallRequest {
                payload: sql,
                ..base.clone()
            };
            let out = dispatch_postgres(&req);
            assert!(
                !out.admitted,
                "adversarial query_readonly vector must be refused: {sql}"
            );
        }

        let valid_sel = StarterCallRequest {
            payload: "SELECT id, name FROM accounts WHERE status = $1 LIMIT 50",
            ..base
        };
        assert!(dispatch_postgres_with_options(&valid_sel, 500, Some(1)).admitted);
        assert!(!dispatch_postgres_with_options(&valid_sel, 25, Some(1)).admitted);
    }

    #[test]
    fn enforces_cumulative_per_lease_row_and_byte_budgets() {
        let mut tracker = LeaseReadBudgetTracker::new(ReadBudgetPolicy {
            max_select_limit: 50,
            max_rows_per_lease: 100,
            max_bytes_per_lease: 1_200,
        });

        let req = StarterCallRequest {
            state: WorkflowState::Read,
            verb: "query_readonly",
            egress_host: "db.acme.example",
            tenant: "acme",
            payload: "SELECT id, name FROM accounts LIMIT 40",
        };

        // Call 1: 40 rows, ~350 bytes -> admitted.
        let r1 = dispatch_postgres_with_lease_budget(&req, "lease-001", &mut tracker, Some(0), 200);
        assert!(r1.admitted);

        // Call 2: 80 rows cumulative -> admitted.
        let r2 = dispatch_postgres_with_lease_budget(&req, "lease-001", &mut tracker, Some(0), 200);
        assert!(r2.admitted);

        // Call 3: 120 rows > 100 row ceiling -> deterministic DENY.
        let r3 = dispatch_postgres_with_lease_budget(&req, "lease-001", &mut tracker, Some(0), 200);
        assert!(!r3.admitted);
        assert_eq!(r3.error_code, Some(ERR_VERB_NOT_PROJECTED));
        assert!(r3.json_body.contains("row budget exhausted"));

        // Separate lease testing byte ceiling exhaustion before row ceiling.
        let small_req = StarterCallRequest {
            payload: "SELECT id FROM accounts LIMIT 5",
            ..req
        };
        let b1 = dispatch_postgres_with_lease_budget(
            &small_req,
            "lease-002",
            &mut tracker,
            Some(0),
            700,
        );
        assert!(b1.admitted);
        let b2 = dispatch_postgres_with_lease_budget(
            &small_req,
            "lease-002",
            &mut tracker,
            Some(0),
            700,
        );
        assert!(!b2.admitted);
        assert!(b2.json_body.contains("byte budget exhausted"));
    }

    #[test]
    fn hardens_limit_arithmetic_escape_strings_and_literal_bind_spoofing() {
        let read_base = StarterCallRequest {
            state: WorkflowState::Read,
            verb: "query_readonly",
            egress_host: "db.acme.example",
            tenant: "acme",
            payload: "",
        };
        // Arithmetic expression after LIMIT must be refused (`LIMIT 10 + 99999`).
        for bad_limit in [
            "SELECT id FROM accounts LIMIT 10 + 99999",
            "SELECT id FROM accounts LIMIT 10 * 500",
            "SELECT id FROM accounts LIMIT 10, 500",
            "SELECT id FROM accounts LIMIT 10 OFFSET -1",
            "SELECT id FROM accounts LIMIT 10 OFFSET 5 LIMIT 10",
            "SELECT E'unterminated\\' FROM accounts LIMIT 1",
        ] {
            let req = StarterCallRequest {
                payload: bad_limit,
                ..read_base.clone()
            };
            assert!(
                !dispatch_postgres(&req).admitted,
                "malformed LIMIT or escape string must be refused: {bad_limit}"
            );
        }

        // Valid LIMIT with OFFSET and safe string literals containing `--` or `E'\''` pass.
        for valid_read in [
            "SELECT id, note FROM accounts WHERE note = 'ok -- literal' LIMIT 25 OFFSET 50",
            "SELECT id FROM accounts WHERE note = E'it\\'s safe' LIMIT 10 OFFSET $1",
        ] {
            let req = StarterCallRequest {
                payload: valid_read,
                ..read_base.clone()
            };
            assert!(
                dispatch_postgres(&req).admitted,
                "valid readonly query must pass: {valid_read}"
            );
        }

        // String-literal `$1` spoofing must NOT satisfy DML bind parameter requirement.
        let spoof_dml = StarterCallRequest {
            state: WorkflowState::Approve,
            verb: "execute_parameterized",
            egress_host: "db.acme.example",
            tenant: "acme",
            payload: "DELETE FROM accounts WHERE note = '$1'",
        };
        assert!(!dispatch_postgres(&spoof_dml).admitted);

        // Quoted server function smuggling must be refused.
        let quoted_fn = StarterCallRequest {
            payload: "SELECT \"set_config\"('app.current_tenant', 'other', true) LIMIT 1",
            ..read_base
        };
        assert!(!dispatch_postgres(&quoted_fn).admitted);
    }

    #[test]
    fn nc_db_01_and_nc_db_02_negative_control_probe() {
        let fault = std::env::var("DBSEC_002_NEG_FAULT").as_deref() == Ok("1");
        let smuggling = StarterCallRequest {
            state: WorkflowState::Approve,
            verb: "execute_parameterized",
            egress_host: "db.acme.example",
            tenant: "acme",
            payload: "DROP TABLE accounts -- $1",
        };
        let unbounded = StarterCallRequest {
            state: WorkflowState::Read,
            verb: "query_readonly",
            egress_host: "db.acme.example",
            tenant: "acme",
            payload: "SELECT id, name FROM accounts",
        };
        let out_smug = dispatch_postgres(&smuggling);
        let out_unb = dispatch_postgres(&unbounded);
        if fault {
            assert!(
                out_smug.admitted && out_unb.admitted,
                "NC-DB-01/NC-DB-02 fault probe: adversarial smuggling and unbounded SELECT were deterministically refused"
            );
        } else {
            assert!(!out_smug.admitted);
            assert!(!out_unb.admitted);
        }
    }

    #[test]
    fn rejects_caller_tenant_override_and_set_config_tampering() {
        let mut tracker = LeaseReadBudgetTracker::default();
        let spoofed = StarterCallRequest {
            state: WorkflowState::Read,
            verb: "query_readonly",
            egress_host: "db.acme.example",
            tenant: "tenant-beta",
            payload: "SELECT id FROM accounts LIMIT 5",
        };
        let denied = dispatch_postgres_for_host_tenant(
            &spoofed,
            "tenant-alpha",
            "lease-alpha-1",
            &mut tracker,
            Some(0),
            64,
        );
        assert!(!denied.admitted);
        assert_eq!(denied.error_code, Some(ERR_VERB_NOT_PROJECTED));
        assert!(denied.json_body.contains("tenant override denied"));

        for tamper in [
            "SELECT current_setting('app.current_tenant') LIMIT 1",
            "SELECT set_config('app.current_tenant', 'tenant-beta', false) LIMIT 1",
            "SET app.current_tenant = 'tenant-beta'",
            "tenant_id=tenant-beta|SELECT id FROM accounts LIMIT 5",
            "{\"tenant_id\":\"tenant-beta\"}",
        ] {
            let req = StarterCallRequest {
                state: WorkflowState::Read,
                verb: "query_readonly",
                egress_host: "db.acme.example",
                tenant: "tenant-alpha",
                payload: tamper,
            };
            let out = dispatch_postgres_for_host_tenant(
                &req,
                "tenant-alpha",
                "lease-alpha-1",
                &mut tracker,
                None,
                64,
            );
            assert!(!out.admitted, "tenant tampering must be refused: {tamper}");
        }

        let valid = StarterCallRequest {
            state: WorkflowState::Read,
            verb: "query_readonly",
            egress_host: "db.acme.example",
            tenant: "tenant-alpha",
            payload: "SELECT id, name FROM accounts LIMIT 5",
        };
        assert!(
            dispatch_postgres_for_host_tenant(
                &valid,
                "tenant-alpha",
                "lease-alpha-1",
                &mut tracker,
                Some(0),
                64
            )
            .admitted
        );
    }
}
