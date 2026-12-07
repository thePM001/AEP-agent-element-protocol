address:
  domain: dev.aep.ux
  id: checkpoint-rollback.v1

pattern: |
  Deterministic operator undo of admitted workspace mutations along hash-chained EDE
  draft and Evidence Ledger sequence boundaries without altering prior ledger history.

action:
  type: structured
  schema: UxCheckpointRollback
  structured_generation: false
  content: |
    Verify Evidence Ledger chain continuity and workspace tree lineage before restoring
    pre-mutation bytes and appending a signed ROLLBACK attestation entry.

weight: 1.0

composition:
  type: atomic

metadata:
  provenance: "aep.2.9.ux"
  version: "1.0.0"
  stability: stable
  agent_permission:
    - agent_id: operator
      action: workspace_rollback
  wrap: ux-recovery
  action_path_prefix: ux.recovery
  aspect: objective
  scanners: [secrets]

types:
  UxCheckpointRollback:
    format: json
    fields:
      workspace_id: string
      target_ledger_seq: integer
      expected_tree_digest: string

extensions:
  aep:
    subprotocols:
      ux_recovery:
        validator: recovery
        actions: [checkpoint_create, workspace_rollback]

---
kind: aep.ux.rollback_policy
name: verifiable-checkpoint-undo
require_ledger_chain_valid: true
refuse_on_unverified_host_drift: true
append_rollback_evidence_receipt: true
rewrite_prior_ledger_entries: false
