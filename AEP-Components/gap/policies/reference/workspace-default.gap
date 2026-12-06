address:
  domain: dev.aep.workspace
  id: workspace-default.v1

pattern: |
  Default declarative AEP Workspaces topology and workspace definition. Organizes
  repositories into isolated workspaces and lanes paired atomically with aep-ede
  drafts and aep-caw gVisor sandboxes.

action:
  type: structured
  schema: AepWorkspaceSchema
  structured_generation: true
  content: |
    Validate workspace topology and lane bindings strictly. Unknown keys, missing
    CAW profiles or unverified promote attempts return DENY.

weight: 1.0

composition:
  type: atomic

metadata:
  provenance: "aep.2.9.seed"
  version: "1.0.0"
  stability: stable
  wrap: caw
  action_path_prefix: workspace
  aspect: objective
  scanners: [secrets, injection]

types:
  AepWorkspaceSchema:
    format: json
    fields:
      schema_id: string
      workspace_id: string

extensions:
  aep:
    subprotocols:
      workspace:
        validator: workspace
        actions: [init, check, open, exec, diff, scan, verify, promote, close]

---
kind: aep.workspace.topology
schema_id: aep.workspace.topology.v1
base_node_data: /var/lib/aep
dock_socket: /var/lib/aep/sockets/validation
ede_operator_conf: /etc/aep-ede/operator.conf
caw_config: /var/lib/aep/caw-framework/caw.toml
ledger_dir: /var/lib/aep/workspaces
workspaces:
  - workspaces/default/workspace.gap

---
kind: aep.workspace.definition
schema_id: aep.workspace.v1
workspace_id: default
role: Generic application workspace paired with EDE drafts and gVisor CAW sandboxes.
repositories:
  - owner/example-app
lanes:
  dev:
    caw_profile: ede-draft
    allowed_ede_verbs:
      - ede.seed
      - ede.refresh
      - ede.scan
      - ede.expire
    require_clean_scan: true
    require_green_verify: true
    verify_commands:
      - "cargo test --offline"
    toolset_vars:
      RUST_TOOLCHAIN: "/usr/local/rust"
    time_limit_secs: 600
  review:
    caw_profile: coding-agent
    allowed_ede_verbs:
      - ede.seed
      - ede.refresh
      - ede.scan
      - ede.promote
      - ede.expire
    require_clean_scan: true
    require_green_verify: true
    verify_commands:
      - "cargo test --offline"
    toolset_vars: {}
    time_limit_secs: 600
  release:
    caw_profile: restricted
    allowed_ede_verbs:
      - ede.scan
      - ede.promote
      - ede.stage
      - ede.expire
    require_clean_scan: true
    require_green_verify: true
    verify_commands: []
    toolset_vars: {}
    time_limit_secs: 300
policies:
  - workspaces/default/policies/workspace.gap
wrap_coverage: workspaces/default/wrap-coverage.yaml
quotas:
  max_active_drafts: 4
  draft_quota_bytes: 8589934592
machine_requirements:
  min_free_disk_gb: 2
  min_ram_gb: 1
  min_cpu_cores: 1
does_not:
  - mount .git or agent signing keys inside a CAW sandbox
  - read control parameters from caller environment variables
