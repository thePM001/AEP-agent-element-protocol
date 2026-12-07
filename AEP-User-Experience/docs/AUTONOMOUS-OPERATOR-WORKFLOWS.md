# AEP 2.9 Autonomous Operator Workflows

This guide documents the five governed autonomous operator workflow primitives shipped in AEP 2.9, their five canonical GAP v1.3 reference policies, their Rust runtime crates and the Base Node Agent Control Hub HTTP API.

## Architecture overview

Every autonomous operator workflow runs under compiled GAP v1.3 policies with `DENY on miss` admission, deterministic cryptographic accountability in the Intent Ledger and Evidence Ledger and zero third-party cloud relays.

```mermaid
flowchart TB
  GAP["Five canonical GAP v1.3 policies\nAEP-Components/gap/policies/reference/ux-*.gap"]
  HUB["Base Node Agent Control Hub\nAEP-Base-Node/AEP-Agent-Control-Hub"]
  R["Routines Scheduler\naep-routines\n/v1/routines"]
  Q["Skill Quarantine Gate\naep-skill-quarantine\n/v1/quarantine"]
  U["Checkpoint Rollback\naep-recovery\n/v1/rollback/:seq"]
  M["UCB Mounts & Secret Handles\naep-ucb-perimeter-v1 + aep-model-gateway\n/v1/mounts"]
  P["Mobile Companion QR Pairing\naep-agentmesh-local-issuance\n/v1/pair/mobile"]
  LED["Intent Ledger & Evidence Ledger\nSigned append-only receipts"]

  GAP --> HUB
  HUB --> R
  HUB --> Q
  HUB --> U
  HUB --> M
  HUB --> P
  R --> LED
  Q --> LED
  U --> LED
  M --> LED
  P --> LED
```

## Canonical GAP v1.3 policies

All five workflow primitives are governed by compiled GAP v1.3 policy documents under `AEP-Components/gap/policies/reference/`. Each document validates against `gap-schema-profile-v13` in both `AEP-Components/gap/lib/gap-compile.mjs` and the Rust `aep-gap` crate.

| Policy file | Runtime kind | Enforced invariant |
|-------------|--------------|--------------------|
| `AEP-Components/gap/policies/reference/ux-governed-routine.gap` | `aep.ux.routine_policy` | Requires signed Intent approval, Base Node Pulse cadence, CAW plus EDE isolation and integer `MicroUsd` hard spend ceilings |
| `AEP-Components/gap/policies/reference/ux-skill-quarantine.gap` | `aep.ux.quarantine_policy` | Holds agent-authored GAP skills and WASM Policy Walls under `DENY on miss` until SHA-256 pinned operator `Keep` approval |
| `AEP-Components/gap/policies/reference/ux-checkpoint-rollback.gap` | `aep.ux.rollback_policy` | Restores exact pre-mutation workspace bytes while preserving append-only Evidence Ledger continuity |
| `AEP-Components/gap/policies/reference/ux-local-mount-secrets.gap` | `aep.ux.mount_and_secret_policy` | Enforces dotfile-free RO and RW mounts with traversal plus symlink escape denial and opaque `cap:secret:` handle brokering |
| `AEP-Components/gap/policies/reference/ux-mobile-companion-pair.gap` | `aep.ux.mobile_pair_policy` | Enforces 120 s single-use QR pairing, Potomitan or Tailscale direct transport, local issuance scoped mTLS credentials and instant revocation |

Compile and validate all five policies offline from the repository root:

```bash
node AEP-Components/gap/lib/gap-compile.mjs --compile-ux-policies
cargo test -p aep-gap --offline
```

## 1. Intent-backed Pulse routines

Crate: [`AEP-Components/routines/`](../../AEP-Components/routines/README.md) (`aep-routines`).

Operators declare recurring workflows in plain English (`every 5 minutes`, `hourly`, `daily at 09:30`, `weekdays at 08:00`) or 5-field cron expressions. The compiler (`compile_plain_english_schedule`) normalizes each schedule into deterministic cron fields and `PULSE_MS` (1000 ms) tick intervals.

Every routine requires a valid Ed25519 operator Intent approval signature before activation or execution. When Base Node Pulse triggers a routine, the scheduler enforces mandatory CAW cell and EDE draft isolation context and checks exact integer `MicroUsd` Economics Envelope spend ceilings. Over-budget runs or missing Intent approvals return `DENY` and append a signed receipt to the Evidence Ledger (`HelicalLedger`).

## 2. Cryptographic GAP skill and WASM quarantine

Crate: [`AEP-Components/skill-quarantine/`](../../AEP-Components/skill-quarantine/README.md) (`aep-skill-quarantine`).

Any agent-authored GAP skill or WASM Policy Wall proposal enters quarantine locked to its canonical SHA-256 byte digest. Before operator approval, admission checks hit `DENY on miss`.

An operator inspects the quarantined payload and either signs an Ed25519 `Keep` decision pinned to the exact SHA-256 digest to activate the artifact or invokes `Reject` to purge its bytes permanently. If a single byte changes after `Keep` approval, the runtime detects the digest mismatch, refuses execution and automatically re-quarantines the artifact.

## 3. Deterministic verifiable checkpoint undo

Crate: [`AEP-Components/recovery/`](../../AEP-Components/recovery/README.md) (`aep-recovery`).

`CheckpointManager` scans workspace trees deterministically into sorted SHA-256 file manifests and links every checkpoint to the Evidence Ledger chain. Calling `POST /v1/rollback/:seq` verifies Evidence Ledger continuity, validates snapshot manifest integrity and checks for unrecorded host drift before restoring exact pre-mutation bytes and removing files created after the checkpoint.

Prior ledger entries remain untouched. Every rollback appends a new signed `ROLLBACK` receipt recording the target sequence and restored manifest digest. Unknown sequence numbers, tampered snapshots or drifted files return `DENY`.

## 4. Dotfile-free UCB local folder mounts and opaque secret handles

Crates: [`AEP-Base-Node/AEP-Docks/ucb/`](../../AEP-Base-Node/AEP-Docks/ucb/README.md) (`aep-ucb-perimeter-v1`) and [`AEP-Components/model-gateway/`](../../AEP-Components/model-gateway/README.md) (`aep-model-gateway`).

`MountRegistry` attaches host directories in `RO` or `RW` mode without writing hidden agent dotfiles inside the mounted host folder. Path resolution normalizes both POSIX and Windows separators, rejects parent-directory traversal (`..`), blocks hidden dotfile creation inside mounted roots and refuses symlink escapes outside the canonical mount root.

`SecretHandleBroker` seals raw credentials into zeroized host-owned memory behind opaque `cap:secret:<id>` handles. `aep-model-gateway` scrubs raw secret bytes from prompts and logs so model providers never see secret material, resolving `cap:secret:` handles only inside governed host egress calls.

## 5. Zero-relay AgentMesh local issuance mobile QR pairing

Crate: [`AEP-Components/agentmesh-local-issuance/`](../../AEP-Components/agentmesh-local-issuance/README.md) (`aep-agentmesh-local-issuance`).

`MobilePairingManager` mints single-use QR pairing challenges with a hard 120 s expiry bound strictly to direct `Potomitan` or `Tailscale` mesh endpoints. Any cloud relay or public relay URL is refused immediately.

Completing a valid QR challenge issues a scoped local issuance X.509 mTLS certificate via `aep-agentmesh` limited to explicit operator actions (Allow, Deny, Keep, Reject and Pause). Revoking a paired device immediately denies subsequent requests with zero grace window.

## Base Node Agent Control Hub HTTP API

The native Base Node Hub router in [`AEP-Base-Node/AEP-Agent-Control-Hub/README.md`](../../AEP-Base-Node/AEP-Agent-Control-Hub/README.md) (`aep-agent-control-hub::http::build_hub_router`, gated to non-wasm32 targets so `wasm32-wasip2` Hub builds remain free of native HTTP and TLS dependencies) exposes all five primitives under `/v1/*`. The full machine-readable contract lives in `AEP-User-Experience/docs/PUBLIC-API.gap`.

| Route | Method | Primitive | Purpose |
|-------|--------|-----------|---------|
| `/v1/routines` | `GET`, `POST` | Routines | List governed routines or register an Intent-signed routine |
| `/v1/routines/:id` | `PUT`, `DELETE` | Routines | Update schedule or spend cap; remove a routine |
| `/v1/routines/:id/run` | `POST` | Routines | Trigger immediate governed Pulse execution |
| `/v1/routines/:id/pause` | `POST` | Routines | Pause or resume a routine |
| `/v1/quarantine` | `GET`, `POST` | Skill Quarantine | List quarantined items or submit a GAP skill or WASM proposal |
| `/v1/quarantine/:id/keep` | `POST` | Skill Quarantine | Record SHA-256 pinned Ed25519 operator `Keep` approval |
| `/v1/quarantine/:id/reject` | `POST` | Skill Quarantine | Reject and purge quarantined bytes |
| `/v1/quarantine/:id/admit` | `POST` | Skill Quarantine | Evaluate runtime admission under `DENY on miss` |
| `/v1/rollback` | `GET` | Checkpoint Undo | List verifiable workspace checkpoints |
| `/v1/rollback/checkpoints` | `POST` | Checkpoint Undo | Record a deterministic workspace checkpoint |
| `/v1/rollback/:seq` | `POST` | Checkpoint Undo | Restore exact pre-mutation bytes and append a signed `ROLLBACK` receipt |
| `/v1/mounts` | `GET`, `POST` | Local Mounts | List or attach dotfile-free `RO` or `RW` host folder mounts |
| `/v1/mounts/:id` | `DELETE` | Local Mounts | Detach a host folder mount |
| `/v1/mounts/secrets` | `GET`, `POST` | Opaque Secrets | List opaque `cap:secret:` handle metadata or seal a host secret |
| `/v1/pair/mobile` | `GET`, `POST` | Mobile Pairing | List paired mobile devices or issue a 120 s zero-relay QR challenge |
| `/v1/pair/mobile/complete` | `POST` | Mobile Pairing | Exchange a valid QR challenge for a scoped local issuance mTLS certificate |
| `/v1/pair/mobile/:id` | `DELETE` | Mobile Pairing | Instantly revoke a paired mobile device |

## Threat model traceability and offline verification

All six threat scenarios covering canonical policy tampering, routine spend exhaustion, quarantine bypass, rollback history integrity, mount traversal plus secret leakage and mobile relay or revocation bypass are traced to automated checks in [`THREAT_MODEL.md`](../../THREAT_MODEL.md) (rows `AD-14` through `AD-19`).

Run the focused Rust and JavaScript verification suites offline from the repository root:

```bash
cargo test --offline \
  -p aep-gap \
  -p aep-routines \
  -p aep-skill-quarantine \
  -p aep-recovery \
  -p aep-ucb-perimeter-v1 \
  -p aep-model-gateway \
  -p aep-agentmesh-local-issuance \
  -p aep-agent-control-hub

node AEP-Components/gap/lib/gap-compile.mjs --compile-ux-policies
node AEP-Components/gap/lib/gap-compile.mjs --validate AEP-User-Experience/docs/PUBLIC-API.gap
node aep-check.mjs
```
