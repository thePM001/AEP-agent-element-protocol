address:
  domain: dev.aep.workspace
  id: default-policy.v1
pattern: |
  Default workspace policy extending AEP base admission rules without weakening
  any upstream writing, security or sandbox isolation boundary.
action:
  type: guard
  decision: deny_on_miss
weight: 1.0
composition:
  type: atomic
metadata:
  version: "1.0.0"
  stability: stable
  wrap: caw
