# AEP User Experience

This folder serves all 20 main components: it contains the harness, the operator documents and two example runs. The tables below state for each document the component it serves, by the numbers of the component map in `AEP-Components/component-map.json`.

Operator-facing tooling: harness, agent skill, validation shortcuts and the wrap example.

## Harness

Path: `AEP-User-Experience/harness/`

```bash
npm run check
node AEP-User-Experience/aep-base-node-preflight.mjs
node AEP-User-Experience/harness/harness/aep-validate.js --src=./src --config=.
```

The harness scripts are ES modules. Their tests sit in `AEP-User-Experience/harness/tests/` and run with `npm test`. The test `script-coverage.test.ts` fails when a script file outside `AEP-Components` is missing from the typecheck or from the type aware lint.

Slash commands: `.claude/commands/aep-preflight.md`, `aep-validate.md`, `aep-register.md`, `aep-base-node.md`

## Root shortcuts

From repo root:

```bash
npm run validate
node AEP-User-Experience/aep-validate.js
node AEP-User-Experience/aep-base-node-preflight.mjs
```

## Examples

Path: `AEP-User-Experience/examples/minimal-wrap/`

A single documented run that prints the allow decision, the sealed payload roundtrip, the compiled pulse and the deny report.

Path: `AEP-User-Experience/examples/end-to-end-run/`

A single documented run that walks every layer twice. The refuse path runs first and every layer fails closed. The pass path runs second and the same layers allow, with a ledger row at the end. The transcript of the run is committed beside the note.

Path: [AEP-User-Experience/examples/weight-reprogram-mini-demo/](examples/weight-reprogram-mini-demo/README.md)

An offline zero-GPU synthetic Safetensors example exercising all five Mini Weightspace Re-Programming verbs (probe, propose, evaluate, commit and rollback) with real CPU linear-projection evaluation and verified 0-bit-drift rollback.

## AEP Workspaces

Path: [`AEP-Workspaces/`](../AEP-Workspaces/README.md)

Default generic multi-repository workspace organization for AEP 2.9 teams, harmonizing Base Node docks, GAP policies, `aep-ede` drafts and `aep-caw` gVisor sandboxes under one CLI (`aep-workspace`).

```bash
aep-workspace init ./my-workspaces --template multi-workspace
aep-workspace --root ./my-workspaces check
bash AEP-Workspaces/proof/workspace-e2e.sh
```

See [`docs/AEP-WORKSPACES-DEPLOYMENT-GUIDE.md`](docs/AEP-WORKSPACES-DEPLOYMENT-GUIDE.md) for optimum lane design, `verify_commands` authoring and step-by-step host deployment.

## AEP Namespace Extensions

Path: [`AEP-NAMESPACE-EXTENSIONS/`](AEP-NAMESPACE-EXTENSIONS/README.md)

Signed ML-DSA-65 WebAssembly extension loader (`aep-extension-loader`) and reference UCB schema validator wall executing inside bounded `aep-wasm-sandbox` memory and fuel limits.

## AEP FA Connectors

Path: [`AEP-FA-CONNECTORS/`](AEP-FA-CONNECTORS/README.md)

Unified Rust (`aep-runspace-sdk`) and TypeScript (`@aep/sdk`) `openRunspace` connectors to NLA Fa with dual HTTP/MCP and cartridge-dock transports.

## Autonomous Operator Workflows

Guide: [`docs/AUTONOMOUS-OPERATOR-WORKFLOWS.md`](docs/AUTONOMOUS-OPERATOR-WORKFLOWS.md)

Complete architecture and Base Node Hub `/v1/*` API documentation for the five AEP 2.9 autonomous operator workflow primitives: canonical GAP v1.3 workflow policies, Intent-backed Pulse routines (`aep-routines`), cryptographic skill and WASM quarantine (`aep-skill-quarantine`), deterministic verifiable checkpoint rollback (`aep-recovery`), dotfile-free UCB local mounts with opaque `cap:secret:` handles and zero-relay AgentMesh local issuance mobile QR pairing (`aep-agentmesh-local-issuance`).

## Mini Weightspace Re-Programming

Guide: [docs/MINI-WEIGHTSPACE-REPROGRAMMING-GUIDE.md](docs/MINI-WEIGHTSPACE-REPROGRAMMING-GUIDE.md)

Complete operator guide for clean-room CPU Safetensors weight editing governed by user-configurable GAP v1.3 bounds, three classical CPU operators, three-role Base Node Admit governance, deterministic holdout plus refusal-canary evaluation, read-only gVisor CAW probing, the standalone aep-weight-mini CLI and the zero-GPU example at [examples/weight-reprogram-mini-demo/README.md](examples/weight-reprogram-mini-demo/README.md).

## Legacy 2.9 harness

Retained at repo root for reference only.

## Harness by component

| Path | Serves | Topic |
|------|--------|-------|
| [`harness/README.md`](harness/README.md) | 01 AEP Base Node | Boot registration of an agent session |
| `harness/harness/aep-validate.js` | 07 dynAEP | Validation of the element registry, the scene and the theme |
| `harness/harness/aep-temporal-validate.js` | 07 dynAEP | Validation of timestamps |
| `harness/harness/aep-safety-guard.js` | 04 Admit Gate | Immutable safety rules |
| `harness/harness/aep-economics.ts` | 14 Economics | Cost wiring example |
| [`harness/TEMPORAL-AUTHORITY.md`](harness/TEMPORAL-AUTHORITY.md) | 07 dynAEP and 10 Base Node Pulse | Who owns which clock |
| `aep-base-node-preflight.mjs` | 01 AEP Base Node | Health, docks and registry before a session |

## Documents by component

| Document | Serves | Topic |
|----------|--------|-------|
| [`docs/AEP-2.9-SECURE-DEPLOYMENT-GUIDE.md`](docs/AEP-2.9-SECURE-DEPLOYMENT-GUIDE.md) | 01 AEP Base Node with 02, 08, 11 and 13 | Secure deployment of the whole stack |
| [`docs/AUTONOMOUS-OPERATOR-WORKFLOWS.md`](docs/AUTONOMOUS-OPERATOR-WORKFLOWS.md) | 01, 02, 05, 06, 09, 10, 13, 14, 16 and 17 | Governed Pulse routines, skill quarantine, checkpoint undo, UCB mounts with opaque secret handles and zero-relay mobile QR pairing |
| [docs/MINI-WEIGHTSPACE-REPROGRAMMING-GUIDE.md](docs/MINI-WEIGHTSPACE-REPROGRAMMING-GUIDE.md) | 01, 04, 06, 09, 10, 11, 12 and 17 | Clean-room CPU Safetensors weight editing under user GAP v1.3 bounds, three-role governance, local evaluator, CAW probe profile and zero-GPU example |
| [`docs/AEP-WORKSPACES-DEPLOYMENT-GUIDE.md`](docs/AEP-WORKSPACES-DEPLOYMENT-GUIDE.md) | 01, 06, 11, 19 and 20 | Default generic AEP Workspaces usage, lane design and host deployment |
| [`docs/DATA-DOCK.md`](docs/DATA-DOCK.md) | 01 AEP Base Node | The HTTP JSON surface for admitted records |
| [`docs/ERROR-CATALOG.md`](docs/ERROR-CATALOG.md) | 04 Admit Gate | The public deny dialect with every refusal reason |
| [`docs/WHAT-IS-COMPILED.md`](docs/WHAT-IS-COMPILED.md) | 10 Base Node Pulse | Which kernel values are compiled constants |
| [`docs/FOREIGN-ATTACH.md`](docs/FOREIGN-ATTACH.md) | 02 UCB | How to attach an external system with a task manifest |
| [`docs/UCB-ATTACH-NOTES.md`](docs/UCB-ATTACH-NOTES.md) | 02 UCB | The public attach record with limits and waits |
| [`docs/SUBPROTOCOLS.md`](docs/SUBPROTOCOLS.md) | 07 dynAEP | Custom sub-lattices inside the hyperlattice |
| [`docs/LATTICE-MEMORY.md`](docs/LATTICE-MEMORY.md) | 15 Lattice Memory | Backends and the rule that memory never admits |
| [`docs/CODEX-INSTALL.md`](docs/CODEX-INSTALL.md) | 11 CAWs | Setup of a coding agent under AEP |
| `docs/PUBLIC-API.gap` | 06 GAP | The public interface of the tree as a GAP document |
| [`docs/compliance/COMPLIANCE.md`](docs/compliance/COMPLIANCE.md) | 06 GAP | The compliance modules |
