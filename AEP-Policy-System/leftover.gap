address:
  domain: aep.policy.leftover
  id: leftover-not-admit.v1
pattern:
  guard: "true"
  constraints:
    - "hard: leftover-yaml-and-rego-not-live-admit"
    - "hard: collect-all-loads-only-reference-gap"
  invariants:
    - expr: "leftover_yaml_and_rego_not_live_admit"
      lang: gapdsl
      severity: hard
      description: "Leftover yaml and rego files sit beside live GAP reference docs and are not live Admit skins."
    - expr: "collect_all_loads_only_reference_gap"
      lang: gapdsl
      severity: hard
      description: "Collect-all loads only GAP reference docs under AEP-Policy-System/reference. Operators use the reference GAP files from GAP-285-P6."
action:
  type: template
  content: "Leftover yaml and rego files are not live Admit skins."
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
    schema_id: gap.aep.leftover-not-admit.v1
    ticket: GAP-285-P10
    live_admit: false
    description: "Leftover yaml and rego files sit beside live GAP reference docs and are not live Admit skins. Collect-all loads only GAP reference docs under AEP-Policy-System/reference. Operators use the reference GAP files from GAP-285-P6."
    leftover_files:
      - aep-builder.policy.yaml
      - coding-agent.policy.yaml
      - content-safety.policy.yaml
      - covenant-only.policy.yaml
      - full-governance.policy.yaml
      - multi-agent.policy.yaml
      - network-egress-no-smtp.policy.yaml
      - readonly-auditor.policy.yaml
      - strict-production.policy.yaml
      - aep-memory-policy.rego
      - aep-policy.rego
    p6_reference_gaps:
      - AEP-Policy-System/reference/writing.gap
      - AEP-Policy-System/reference/security.gap
      - AEP-Policy-System/reference/governance.gap
      - AEP-Policy-System/reference/deployment.gap
      - AEP-Policy-System/reference/network-egress-no-smtp.gap
      - AEP-Policy-System/reference/hipaa.gap
      - AEP-Policy-System/reference/gdpr.gap
      - AEP-Policy-System/reference/eu-ai-act.gap
      - AEP-Policy-System/reference/iso-42001.gap
      - AEP-Policy-System/reference/nist-ai-rmf.gap
      - AEP-Policy-System/reference/soc2-type2.gap
