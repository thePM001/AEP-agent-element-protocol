address:
  domain: dev.aep.ux
  id: governed-routine.v1

pattern: |
  Operator-declared plain-English background routine scheduled on Base Node Pulse.
  Every scheduled run executes inside a CAW cell writing strictly into an EDE draft
  bounded by a signed Intent Ledger record and an Economics micro-USD ceiling.

action:
  type: structured
  schema: UxGovernedRoutine
  structured_generation: true
  content: |
    Compile operator routine prompt into a scheduled GAP task bound to one Workspace
    and enforce CAW plus EDE isolation plus per-run Economics spend cap with DENY on miss.

weight: 1.0

composition:
  type: atomic

metadata:
  provenance: "aep.2.9.ux"
  version: "1.0.0"
  stability: stable
  agent_permission:
    - agent_id: routine-runner
      action: routine_execute
    - agent_id: routine-runner
      action: ede_draft_write
  wrap: ux-routine
  action_path_prefix: ux.routine
  aspect: objective
  scanners: [secrets, injection, temporal]

types:
  UxGovernedRoutine:
    format: json
    fields:
      routine_id: string
      workspace_id: string
      prompt: string
      schedule_cron: string
      budget_micro_usd: integer
      require_caw_ede: boolean

extensions:
  aep:
    subprotocols:
      ux_routine:
        validator: admit
        actions: [routine_register, routine_execute, routine_pause]

---
kind: aep.ux.routine_policy
name: governed-routine-default
enforcement_tier: gvisor
require_intent_signature: true
require_caw_isolation: true
require_ede_draft_output: true
on_budget_exceeded: deny
on_missing_permission: deny
