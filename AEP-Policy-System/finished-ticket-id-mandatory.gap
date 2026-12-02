address:
  domain: aep.policy.tickets
  id: finished-ticket-id-mandatory.v1
pattern:
  guard: "true"
  constraints:
    - "hard: aep28-finished-ticket-id-mandatory"
    - "hard: aep28-finished-ticket-id-no-bury"
    - "hard: aep28-finished-ticket-id-coding-close"
    - "hard: aep28-finished-ticket-id-gate"
  invariants:
    - expr: "aep28_finished_ticket_id_mandatory"
      lang: gapdsl
      severity: hard
      description: "A finish or close report MUST contain the dedicated sentence The finished ticket is {ID}. Any real ticket title is legal."
    - expr: "aep28_finished_ticket_id_no_bury"
      lang: gapdsl
      severity: hard
      description: "Locator form alone is Deny. Do not bury the title in a url."
    - expr: "aep28_finished_ticket_id_coding_close"
      lang: gapdsl
      severity: hard
      description: "Ticket close is coding close. The dedicated sentence is the close report naming."
    - expr: "aep28_finished_ticket_id_gate"
      lang: gapdsl
      severity: hard
      description: "Enforcement is the policy scan deliver and gate aep-finished-ticket-id-mandatory."
action:
  type: template
  content: "Require the dedicated finished ticket sentence in every operator finish or close report."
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
    gate: aep-finished-ticket-id-mandatory
    description: "If work on a ticket is finished the operator report MUST contain the dedicated sentence The finished ticket is {ID}. Locator form alone is Deny."
