address:
  domain: dev.aep.ux
  id: mobile-companion-pair.v1

pattern: |
  Single-use 120 s local QR pairing challenge over Potomitan or Tailscale minting a
  scoped AgentMesh mTLS device credential for remote operator approvals with zero
  third-party cloud relay server.

action:
  type: structured
  schema: UxMobilePairGrant
  structured_generation: false
  content: |
    Issue a short-lived pairing nonce and mint a scoped LocalX509 or Ed25519DID mobile
    credential restricted to Allow Deny Keep Reject and Pause actions with instant revoke.

weight: 1.0

composition:
  type: atomic

metadata:
  provenance: "aep.2.9.ux"
  version: "1.0.0"
  stability: stable
  agent_permission:
    - agent_id: operator
      action: mobile_pair_mint
    - agent_id: operator
      action: mobile_pair_revoke
    - agent_id: mobile-companion
      action: approval_submit
  wrap: ux-mobile-pair
  action_path_prefix: ux.mobile
  aspect: objective
  scanners: [secrets]

types:
  UxMobilePairGrant:
    format: json
    fields:
      device_label: string
      issuance_kind: string
      challenge_ttl_secs: integer
      allowed_actions: array

extensions:
  aep:
    subprotocols:
      ux_mobile:
        validator: agentmesh
        actions: [mobile_pair_mint, mobile_pair_revoke, approval_submit]

---
kind: aep.ux.mobile_pair_policy
name: zero-relay-mobile-pairing
challenge_ttl_secs: 120
single_use_challenge: true
allow_cloud_relay: false
transport: [potomitan, tailscale]
scoped_mobile_actions: [allow, deny, keep, reject, pause]
