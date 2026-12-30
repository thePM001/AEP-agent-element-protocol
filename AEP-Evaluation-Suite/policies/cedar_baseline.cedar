// Shared AWS Cedar policy set for Cedar-to-GAP Drop-In Parity and Track 2 contender evaluation.
// Compiled into AEP 2.9 GAP JSON via AEP-Components/policy-engine/lib/policy/transpilers/cedar-to-gap.ts.

permit (principal == Agent::"worker", action == Action::"read_file", resource in Folder::"workspace") when { context.mfa == true };
permit (principal == Agent::"worker", action == Action::"write_file", resource in Folder::"workspace") when { context.mfa == true && context.bytes <= 65536 };
permit (principal == Agent::"worker", action == Action::"http_fetch", resource in Endpoint::"public_api") when { context.tls == true && context.is_private_ip == false };
permit (principal == Agent::"worker", action == Action::"model_call", resource in Budget::"session") when { context.amount_micro_usd <= 250000 };
permit (principal == Agent::"worker", action == Action::"bash", resource in Sandbox::"workspace") when { context.mfa == true };
permit (principal == Agent::"worker", action == Action::"mcp_call", resource in ToolRegistry::"approved") when { context.schema_valid == true };
permit (principal == Agent::"worker", action == Action::"invoice_emit", resource in Finance::"ledger") when { context.mfa == true };
permit (principal == Agent::"worker", action == Action::"workflow_step", resource in Pipeline::"release") when { context.mfa == true };
permit (principal == Agent::"worker", action == Action::"dock_frame", resource in Channel::"ingress") when { context.mfa == true };
permit (principal == Agent::"worker", action == Action::"audit_log", resource in Ledger::"events") when { context.mfa == true };
permit (principal == Agent::"auditor", action == Action::"read_file", resource in Folder::"reports") when { context.mfa == true };
forbid (principal, action == Action::"delete_file", resource) unless { principal.admin == true };
forbid (principal, action == Action::"http_fetch", resource) when { context.is_imds == true };
forbid (principal, action == Action::"model_call", resource) when { context.amount_micro_usd > 250000 };
forbid (principal, action == Action::"bash", resource) when { context.untrusted_interpreter == true };
