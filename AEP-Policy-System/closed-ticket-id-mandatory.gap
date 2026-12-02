address:
  domain: aep.policy.tickets
  id: closed-ticket-id-mandatory.v1
pattern:
  guard: "true"
  constraints:
    - "hard: aep28-closed-ticket-id-mandatory"
    - "hard: aep28-closed-ticket-id-coding-close"
    - "hard: aep28-closed-ticket-id-public-dump"
    - "hard: aep28-closed-ticket-id-gate"
  invariants:
    - expr: "aep28_closed_ticket_id_mandatory"
      lang: gapdsl
      severity: hard
      description: "A close report MUST name the closed ticket title. Do not write the closed ticket or ticket close is coding close without that title."
    - expr: "aep28_closed_ticket_id_coding_close"
      lang: gapdsl
      severity: hard
      description: "Ticket close is coding close. Naming the real ticket title is the close report. There is no second close story."
    - expr: "aep28_closed_ticket_id_public_dump"
      lang: gapdsl
      severity: hard
      description: "Operator reports MUST name the title. Public X posts MUST NOT dump ticket titles."
    - expr: "aep28_closed_ticket_id_gate"
      lang: gapdsl
      severity: hard
      description: "Enforcement is the policy scan deliver and gate aep-closed-ticket-id-mandatory."
action:
  type: template
  content: "Require the real closed ticket title in every operator ticket close report."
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
    gate: aep-closed-ticket-id-mandatory
    description: "If a ticket is closed the operator close report MUST name that ticket title. Any real ticket title is legal. Omitting the title is Deny."
