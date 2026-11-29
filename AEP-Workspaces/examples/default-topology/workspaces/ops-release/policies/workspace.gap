address:
  domain: dev.aep.workspace
  id: ops-release-policy.v1
pattern: |
  Workspace ops-release extends base AEP admission policies without weakening any
  upstream writing, security or sandbox boundary.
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
