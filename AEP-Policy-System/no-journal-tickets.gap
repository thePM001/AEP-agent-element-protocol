address:
  domain: aep.policy.tickets
  id: no-journal-tickets.v1
pattern:
  guard: "true"
  constraints:
    - "hard: aep28-no-journal-only-tickets"
    - "hard: aep28-no-not-a-product-hole-tickets"
    - "hard: aep28-bac-on-same-ticket"
    - "hard: aep28-no-journal-tickets-gate"
  invariants:
    - expr: "aep28_no_journal_only_tickets"
      lang: gapdsl
      severity: hard
      description: "MUST NOT file a ticket whose task is only to run coding-completion or project-completion-bac journals after other tickets land. BAC belongs as acceptance on the product ticket."
    - expr: "aep28_no_not_a_product_hole_tickets"
      lang: gapdsl
      severity: hard
      description: "MUST NOT file a ticket whose notes say it is not a product hole. If there is no product hole, there is no ticket."
    - expr: "aep28_bac_on_same_ticket"
      lang: gapdsl
      severity: hard
      description: "A product ticket MAY require the policy scan gate coding-completion and project-completion-bac as acceptance on that same ticket."
    - expr: "aep28_no_journal_tickets_gate"
      lang: gapdsl
      severity: hard
      description: "Enforcement is the policy scan gate aep-no-journal-tickets plus write-content on governed ticket files. Open or backlog journal-only tickets are Deny."
action:
  type: template
  content: "Require every AEP ticket to name a concrete product hole and reject journal-only tickets."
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
    gate: aep-no-journal-tickets
    description: "AEP tickets must name a product hole. A ticket whose only job is coding-completion or project-completion-bac journals after other work is Deny."
