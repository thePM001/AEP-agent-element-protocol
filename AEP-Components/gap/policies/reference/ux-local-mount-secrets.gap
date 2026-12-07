address:
  domain: dev.aep.ux
  id: local-mount-secrets.v1

pattern: |
  Attach existing Linux or Windows host directories to an AEP Workspace read-only or
  read-write without writing dotfiles into the user folder while sealing API keys
  behind opaque capability handles substituted strictly at the Base Node host boundary.

action:
  type: structured
  schema: UxMountAndSecretGrant
  structured_generation: false
  content: |
    Enforce UCB path containment blocking symlink and parent escapes with DENY on miss
    and substitute cap:secret handles strictly inside host Model Gateway and UCB egress.

weight: 1.0

composition:
  type: atomic

metadata:
  provenance: "aep.2.9.ux"
  version: "1.0.0"
  stability: stable
  agent_permission:
    - agent_id: operator
      action: mount_attach
    - agent_id: operator
      action: mount_detach
    - agent_id: gateway-egress
      action: secret_handle_resolve
  wrap: ux-mounts
  action_path_prefix: ux.mounts
  aspect: objective
  scanners: [secrets]

types:
  UxMountAndSecretGrant:
    format: json
    fields:
      workspace_id: string
      host_path: string
      mode: string
      secret_handles: array

extensions:
  aep:
    subprotocols:
      ux_mounts:
        validator: ucb
        actions: [mount_attach, mount_detach, secret_handle_resolve]

---
kind: aep.ux.mount_and_secret_policy
name: non-destructive-mounts-and-opaque-secrets
inject_hidden_dotfiles: false
block_symlink_escape: true
block_parent_traversal: true
secret_handle_prefix: "cap:secret:"
expose_raw_secret_to_agent_prompt: false
