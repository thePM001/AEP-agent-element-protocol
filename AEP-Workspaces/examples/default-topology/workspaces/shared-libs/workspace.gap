kind: aep.workspace.definition
schema_id: aep.workspace.v1
workspace_id: shared-libs
role: Shared libraries and protocol crates with strict verification before promote.
repositories:
  - owner/shared-libs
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
    toolset_vars: {}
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
  - workspaces/shared-libs/policies/workspace.gap
wrap_coverage: workspaces/shared-libs/wrap-coverage.yaml
quotas:
  max_active_drafts: 4
  draft_quota_bytes: 8589934592
does_not:
  - mount .git or agent signing keys inside a CAW sandbox
  - read control parameters from caller environment variables
