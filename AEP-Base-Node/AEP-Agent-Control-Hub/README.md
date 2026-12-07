# Agent Control Hub

This folder belongs to component 01 (AEP Base Node) and the README of the whole component is `AEP-Base-Node/README.md`. The Hub is where the agent permissions written in GAP (06) become kernel state for the Admit Gate (04).

This crate is a Base Node kernel extension that the daemon loads, while the GAP profile language lives in AEP-Components/gap. This crate binds those instructions into kernel-owned session, mount and agent-permission state.

CAW is the execution companion: the Rust CAW in `AEP-CAWs-RustGvisor` runs agent commands inside gVisor. The Hub does not compile CAW. They meet at GAP files under AEP-Components/gap/policies/reference that start with caw- and end in .gap with kind aep.caw.profile.

## Crate

The workspace crate is AEP-Base-Node/AEP-Agent-Control-Hub/crate (package aep-agent-control-hub). DockingRuntime keeps the loaded hub and the health JSON reports hub_loaded, hub_sessions, hub_mounts and hub_permissions.

Load path is AEP_GAP_ROOT or AEP-Components/gap. This is not a compiler re-export and not a YAML mount-profile tree.

## Autonomous operator workflow HTTP API

On native (non-`wasm32`) targets, `aep-agent-control-hub::http` exposes the Axum router (`build_hub_router` and `HubRuntimeState`) governing all five AEP 2.9 autonomous operator workflow primitives:

| Prefix | Crate | Endpoints |
|--------|-------|-----------|
| `/v1/routines` | `aep-routines` | `/v1/routines` plus `/:id` plus `/:id/run` plus `/:id/pause` |
| `/v1/quarantine` | `aep-skill-quarantine` | `/v1/quarantine` plus `/:id/keep` plus `/:id/reject` plus `/:id/admit` |
| `/v1/rollback` | `aep-recovery` | `/v1/rollback` plus `/checkpoints` plus `POST /v1/rollback/:seq` |
| `/v1/mounts` | `aep-ucb-perimeter-v1` | `/v1/mounts` plus `/:id` plus `/secrets` |
| `/v1/pair/mobile` | `aep-agentmesh-local-issuance` | `/v1/pair/mobile` plus `/complete` plus `/:id` |

`wasm32-wasip2` Hub builds omit native HTTP and TLS dependencies while keeping GAP profile binding intact. See [`AEP-User-Experience/docs/AUTONOMOUS-OPERATOR-WORKFLOWS.md`](../../AEP-User-Experience/docs/AUTONOMOUS-OPERATOR-WORKFLOWS.md) for the complete architecture and API reference.

## Layout

| Path | Role |
|------|------|
| `crate/` | The Rust crate `aep-agent-control-hub` with the session, mount, agent permission state and native `/v1/*` workflow HTTP router |

## Run and test

```bash
cargo test -p aep-agent-control-hub
```
