address:
  domain: aep.policy.tickets
  id: ticket-close-is-coding-close.v1
pattern:
  guard: "true"
  constraints:
    - "hard: aep28-ticket-close-is-coding-close"
    - "hard: aep28-no-coding-completion-claim"
    - "hard: aep28-crate-gates-are-acceptance"
    - "hard: aep28-ticket-close-is-coding-close-gate"
  invariants:
    - expr: "aep28_ticket_close_is_coding_close"
      lang: gapdsl
      severity: hard
      description: "A ticket with status closed is coding close. There is no second close story."
    - expr: "aep28_no_coding_completion_claim"
      lang: gapdsl
      severity: hard
      description: "MUST NOT write a coding-completion claim or claim that ticket close differs from coding close."
    - expr: "aep28_crate_gates_are_acceptance"
      lang: gapdsl
      severity: hard
      description: "The policy scan gate coding-completion and project-completion-bac MAY run as crate acceptance on the same product ticket."
    - expr: "aep28_ticket_close_is_coding_close_gate"
      lang: gapdsl
      severity: hard
      description: "Enforcement is the policy scan deliver and gate aep-ticket-close-is-coding-close."
action:
  type: template
  content: "Enforce single ticket-close and coding-close semantics."
weight: 1.0
composition:
  type: atomic
metadata:
  provenance: "aep.policy-system"
  version: "1.0.0"
  stability: stable
  aep_version: "2.9.0"
  wrap: governance
  agent_permission:
    - "*"
extensions:
  aep:
    severity: critical
    gate: aep-ticket-close-is-coding-close
    description: "Ticket status closed is coding close. Agents MUST NOT write a separate coding-completion claim."
