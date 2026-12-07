address:
  domain: dev.aep.ux
  id: skill-quarantine.v1

pattern: |
  Any new GAP skill or routine template or wasm_extension Policy Wall authored by an
  agent enters quarantine with status proposed. Execution hits DENY on miss until the
  operator inspects the diff and signs Keep on the Intent Ledger pinning its SHA-256.

action:
  type: structured
  schema: UxQuarantineDecision
  structured_generation: false
  content: |
    Hold every agent-authored GAP skill or WASM wall in quarantine until operator Keep
    signs its SHA-256 digest and force re-quarantine on any subsequent byte change.

weight: 1.0

composition:
  type: atomic

metadata:
  provenance: "aep.2.9.ux"
  version: "1.0.0"
  stability: stable
  agent_permission:
    - agent_id: coding-agent
      action: skill_propose
    - agent_id: operator
      action: skill_keep
    - agent_id: operator
      action: skill_reject
  wrap: ux-quarantine
  action_path_prefix: ux.quarantine
  aspect: objective
  scanners: [secrets, injection]

types:
  UxQuarantineDecision:
    format: json
    fields:
      proposal_id: string
      artifact_kind: string
      sha256_digest: string
      decision: string

extensions:
  aep:
    subprotocols:
      ux_quarantine:
        validator: admit
        actions: [skill_propose, skill_keep, skill_reject]

---
kind: aep.ux.quarantine_policy
name: strict-skill-quarantine
default_execution_decision: deny
promote_requires_operator_intent_signature: true
digest_mismatch_action: re_quarantine_and_deny
reject_action: purge_and_record_evidence
