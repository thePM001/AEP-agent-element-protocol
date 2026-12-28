# 05 / Graph Engine

Status: normative. Stability: stable. Readiness: Verified Rust + TypeScript + TLA+ (86 % vs plan, verified 01.12.2026).

## What it is

Graph Engine is the workflow state machine and runner of AEP. A workflow is a graph of nodes (action, decision, wait, parallel, join plus loop) and the engine moves a run from node to node. Before any node runs or ticks its local vector clock, the engine consults its admit gate (default DENY on miss). After every allowed node it writes a SHA-256 hash-chained checkpoint to its checkpoint store (InMemoryCheckpointStore or LatticeMemoryCheckpointStore on domain graph), so a run paused at a wait node or stopped after a failure resumes from the verified chain tip.

## Place among the 20

A workflow author hands a graph to `GraphEngine` or `createGovernedGraphEngine`. Before each node the engine asks its admit function, wired via `createBaseNodeAdmitGate` to Admit Gate (04) and Base Node (01). It projects the live scene graph owned by dynAEP (07) read-only through `createDynAepLatticeAdapter`, evaluates decision branches through GAP (06) via `createGapPolicyEvaluator`, emits structured audit records to Evidence Ledger (09) via `createEvidenceLedgerSink`, binds Session / KillSwitch, RecoveryEngine and TaskDecompositionManager via `createGovernanceHooks` and persists hash-chained checkpoints in Lattice Memory (15) under domain `graph`.

## What ships in 2.9

- Dual TypeScript (`lib/graph/`) and Rust workspace crate (`crate/`, package `aep-graph-engine`) implementations with verified SHA-256 topology and checkpoint digest parity.
- Six node kinds: action, decision, wait, parallel, join plus loop.
- Strict DENY on miss for unconfigured admit gates, unconfigured action executors, unconfigured wait gates and unconfigured decision evaluators or unmapped branches.
- Tarjan SCC plus bounded Johnson elementary cycle detection catching both disjoint and shared-node secondary cycles, rejecting unbounded non-loop cycles while permitting bounded loop cycles with maxIterations, exitTarget plus maxSteps.
- Bounded parallel frontier execution (maxConcurrency), all, any plus quorum join barriers, branch failure policies (fail_fast, collect_all) plus conflict-checked variable merges (strict_no_conflict, namespace_by_branch plus last_write_deterministic_id).
- SHA-256 hash-chained checkpoints (`GENESIS_CHECKPOINT_DIGEST`, `computeGraphDigest`, `computeCheckpointDigest`, `verifyCheckpointChain`) with state-restoring `resume()` across restarts and tamper / topology-drift detection.
- First-party adapters (`lib/adapters/`) for Base Node Admit, GAP Policy, dynAEP ActionLattice + HyperLattice read-only projection, Evidence Ledger and sibling governance hooks (`session`, `recovery`, `decomposition`).
- Live refuse-then-pass multi-branch and checkpoint-resume verification stage in `AEP-User-Experience/examples/end-to-end-run/src/main.rs`.
- Formal TLA+ safety and liveness specification documented in docs/GRAPH-ENGINE-TLA-MODEL.md, checked by TLC with CHECK_DEADLOCK TRUE and zero invariant violations across AdmitBeforeExecute, VectorClockMonotonicAfterAllow, JoinBarrierSoundness, CheckpointChainIntegrity plus LoopAndStepBoundedness.

## Layout

| Path | Role |
|------|------|
| `lib/graph/engine.ts` | TypeScript workflow runner, parallel frontier scheduler, cycle analyzer and `resume()` |
| `lib/graph/scheduler.ts` | Join barrier evaluation, branch variable diffing, conflict-checked merge and bounded concurrency |
| `lib/graph/types.ts` | Node, execution context, parallel/join/loop policy and hash-chained checkpoint types |
| `lib/graph/checkpoint-store.ts` | Canonical SHA-256 digest functions, chain verifier, in-memory store and `LatticeMemoryCheckpointStore` |
| `lib/graph/index.ts` | Public TypeScript exports and `createGovernedGraphEngine()` factory |
| `lib/adapters/base-node-admit.ts` | Admit Gate (04) and Base Node (01) dock socket adapter |
| `lib/adapters/gap-policy.ts` | GAP Policy Engine and Covenant decision branch adapter |
| `lib/adapters/dynaep-lattice.ts` | dynAEP ActionLattice / LatticeFilter and read-only HyperLattice projection adapter |
| `lib/adapters/evidence-ledger.ts` | Evidence Ledger (09) structured audit sink adapter |
| `lib/adapters/governance-hooks.ts` | Session / KillSwitch, RecoveryEngine and TaskDecompositionManager hooks |
| `crate/` | Rust workspace crate `aep-graph-engine` (library + CLI `validate`, `digest`, `run`, `verify-checkpoints`) |
| `tests/engine.test.ts` | Core DENY-on-miss, clock monotonicity, cycle detection and loop bound tests |
| `tests/parallel.test.ts` | Bounded parallel fan-out, `all`/`any`/`quorum` joins and merge conflict tests |
| `tests/resume.test.ts` | Hash-chained checkpoint integrity, wait-node resume and tamper detection tests |
| `tests/adapters.test.ts` | Base Node, GAP Policy, dynAEP and Evidence Ledger adapter tests |
| `tests/siblings-integration.test.ts` | Session kill-switch, recovery violation and decomposition scope hook tests |
| `tests/golden-parity.test.ts` | Cross-language Rust and TypeScript SHA-256 digest parity verification |
| `tests/checkpoint-memory.test.mjs` | Paginated Lattice Memory checkpoint persistence tests |
| `docs/GRAPH-ENGINE-TLA-MODEL.md` | Formal TLA+ safety and liveness model verified with TLC |

## Interfaces

- TypeScript: GraphEngine, createGraphEngine, createGovernedGraphEngine, computeGraphDigest, computeCheckpointDigest, verifyCheckpointChain, InMemoryCheckpointStore, LatticeMemoryCheckpointStore plus adapters in lib/adapters/.
- Rust crate (aep-graph-engine): GraphEngine, GraphSpec, validate_graph, detect_cycles, compute_graph_digest, compute_checkpoint_digest, verify_checkpoint_chain, DenyAllAdmitGate, LatticeMemoryCheckpointStore, InMemoryCheckpointStore plus CLI binary aep-graph-engine.
- Component id `graph-engine` with manifest `AEP-Base-Node/AEP-Registry/components/graph-engine.json`.

## Gate before a node runs

Both execute and resume must pass an admit gate before any node runs; the gate defaults to DENY on miss (DenyAllAdmitGate in Rust, default deny function in TypeScript). Local vector clock entries tick strictly after allow. Base Node (01) remains the sole live kernel evaluator for drift, age, sequence and replay; dynAEP (07) remains the owner of the live graph state.

## Limits

- Graph Engine owns no live graph state; live scene graph state remains owned by dynAEP (07).
- Local vector clock entries are per-run step counters and do not replace Base Node (01) kernel checks for drift, age, sequence or replay.
- Graph Engine does not replace Admit Gate (04); every node runs only after Admit allows.
- Raw `.tla` placement under `AEP-Components/tla/` awaits operator policy allowlist for TLA+ module delimiter lines; the TLC-verified specification and configuration ship in `AEP-Components/graph-engine/docs/GRAPH-ENGINE-TLA-MODEL.md`.

## Run and test

```bash
npx vitest run AEP-Components/graph-engine AEP-Components/decomposition AEP-Components/session AEP-Components/recovery
cargo test -p aep-graph-engine
cargo test -p aep-end-to-end-run
```

## Related documents

- AEP-Components/vgraph-ir/README.md for Visual GAP (gap.aep.vgraph.v1) static topologies lowering into Graph Engine schedules
- `AEP-Components/graph-engine/lib/graph/README.md` for module notes
- `AEP-Components/dynAEP/README.md` for the owner of the live graph
- `AEP-Components/tla/README.md` for the TLA+ verification suite
- `AEP-Components/README.md` for the rule on graph state
