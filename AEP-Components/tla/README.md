# 18 / TLA+

Status: normative. Stability: evolving. Fifteen formal TLA+ models, 33 negative mutants, paired fixed and buggy vacuity configs, live Rust trace conformance, `aep-tla-verify`, conformance suite `CC-01` through `CC-37` and trust-anchored counterparty verification ship and run in CI.

## What it is

TLA+ is a language for formal specifications. A model states the allowed states and steps of a system and a model checker searches every reachable state for a violated invariant, a violated temporal property or a state with no next step. AEP writes its central kernel and governance rules as TLA+ models, so the rules exist once more in a form a machine can check exhaustively and cross-check against live Rust execution traces.

## Place among the 20

The models describe rules of other components: the conjunction of the Admit Gate (04), the kernel order of the AEP Base Node (01) with the Base Node Pulse (10), the bounded pulse queue and signer-share fairness of Base Node Pulse (10), the complete wrap of dynAEP (07), the time checks of the dock path, the book of last applied answers, the multi-branch safety and checkpoint chain of the Graph Engine (05), the lifecycle and tree-digest binding of EDEs (20), the execution gate of Rust CAWs (11) and sliding-window budget bounds of Admit (04). The checker runs in CI (`tla-model-check` and `rust-workspace`) and conformance (`CC-37`).

## What ships in 2.9

Fifteen models ship in the registry (`5` raw `.tla` modules at the crate root and `10` literate `.tla.md` modules under `specs/`), each with a sibling `.cfg` file. Every configuration switches `CHECK_DEADLOCK TRUE` on, names its safety invariants and temporal liveness properties and every specification states weak fairness (`WF_vars`).

| Model | Path | Safety invariants | Liveness under weak fairness |
|-------|------|-------------------|------------------------------|
| `AdmitConjunction` | `AdmitConjunction.tla` | Frame allowed iff every wall holds, denied when one wall closes and decided only after reading all walls | Every arrived frame is decided and gate returns idle |
| `DockPulse` | `DockPulse.tla` | Seal, freeze, wait, collect order holds; Apply needs collected allow and refused pulse never applies | Every sealed pulse ends in Apply or refuse and returns idle |
| `WrapComplete` | `WrapComplete.tla` | Wrap succeeds iff scene, action paths, written policy and dock channels are all present | Every wrap request is decided and returns idle |
| `TemporalBounds` | `TemporalBounds.tla` | Allowed frame carries valid stamp at most 50 ms ahead and at most 5000 ms behind kernel clock with causal parents | Every arrived frame is decided and returns idle |
| `LastApplied` | `LastApplied.tla` | Answer book is bounded, holds each settled digest once and held digests leave only into the book | Every held digest gets an answer |
| `GraphEngine` | `specs/GraphEngine.tla.md` | Admit before execute, monotonic vector clock after allow, join barrier quorum, hash-chained checkpoints and loop/step bounds | Every run reaches done or denied and returns idle |
| `PulseQueueBounds` | `specs/PulseQueueBounds.tla.md` | Total queue cap, per-signer share divisor cap, no duplicate queued digests and owner tracking | Every queued digest releases on beat and queue empties |
| `EdeLifecycle` | `specs/EdeLifecycle.tla.md` | Promotion requires ALLOW scan and verify on exact current tree digest, single-use promotion and no edit after promote | Every seeded draft settles and harness returns idle |
| `CawKernelGate` | `specs/CawKernelGate.tla.md` | Sandbox starts strictly when kernel dock is alive and admits, hub grant holds, toolset digest matches and egress route allows | Every gated request decides and gate returns idle |
| `BudgetWindow` | `specs/BudgetWindow.tla.md` | Multi-step admitted volume and novelty never breach window caps | Every proposal decides and window returns idle |
| `UnifiedValidationEnvelope` | `specs/UnifiedValidationEnvelope.tla.md` | Sliding-window session rate, output ceiling, monotonic sequence, finite forecast and 15-row chain parity | Every proposal decides and envelope returns idle |
| `UcbAirlock` | `specs/UcbAirlock.tla.md` | Paper 005 S1 perimeter before Admit, S2 reversible tail journal, S3 Admit-gated audited egress, S4 isolated manifest staging and S5 replay idempotency | Every ingest or egress request decides and airlock returns idle |
| `WorkspaceOrchestrator` | `specs/WorkspaceOrchestrator.tla.md` | Single-lock ordering, active draft quota cap, path-glob non-overlap, atomic CAW rollback, pause-beats-resume dominance, corrupt-control DENY on miss and monotonic ledger sequence | Active drafts always drain and workspace returns idle |

What a passing run proves and what it does not:

- TLC checks each of the 15 models exhaustively for the finite instance named in its `.cfg`, reporting generated states, distinct states and search depth.
- `CHECK_DEADLOCK TRUE` is enforced on every configuration and comment-stripped fairness plus `.cfg`-to-`.tla` symbol checks reject vacuous configs.
- Thirty-three negative mutants (`tests/model_check.rs`) break one safety, liveness or deadlock rule each across all 15 models and must fail for their exact violation class (tlc-safety, tlc-liveness or tlc-deadlock).
- Paired passing `*_Fixed.cfg` and failing `*_Buggy.cfg` vacuity configurations (`WorkspaceOrchestrator` and `EdeLifecycle`) plus `Models:` header path validation verify that invariants catch real races and remain aligned with live source paths.
- Rust constant pinning (`tests/models.rs`), live Rust-to-TLA+ trace conformance (`tests/trace_conformance.rs`) and `proptest` suites in `aep-admit` and `aep-envelope` keep the models aligned with live Rust behaviour.
- The models remain finite abstractions of the kernel rules. The Rust kernel remains normative.

## The checker

- `aep-tla-verify` validates module shape, comment-stripped fairness, symbol declarations and config walls on every `.tla` and literate `.tla.md` model under every profile.
- Audit records hash the combined `.tla` plus `.cfg` bytes with SHA-256, record parsed TLC state metrics (states_generated, distinct_states, depth and duration_ms), honor `--audit-path` / `AEP_TLA_AUDIT_PATH` and emit state-count tables via `--summary-md` / `AEP_TLA_SUMMARY_MD`.
- Optional GAP policy sibling verification (`metadata.tla_plus`) is ignored under `off`, warns on missing sibling under `warn` and denies on missing sibling or path traversal under `strict`.
- Optional Apalache plus Z3 symbolic solving is selected via `--solver` or `AEP_TLA_SOLVER` (tlc, apalache or both).
- `.github/workflows/baseline.yml` installs SHA-256 pinned `tla2tools.jar` v1.8.0 and runs both `cargo test -p aep-tla-verify --all-targets` and `AEP_TLA_PROFILE=strict aep-tla-verify --summary-md "$GITHUB_STEP_SUMMARY" AEP-Components/tla`.
- The conformance battery (`AEP-Components/conformance/`, including live `CC-08` rate-limit checks, `CC-37` TLA+ gate and `dock-deny` vectors) and trust-anchored replay-safe counterparty verification (`AEP-Components/verification/` plus Rust ML-DSA-65 parity in `aep-agentmesh::handshake`) belong to this component.

## Layout

| Path | Role |
|------|------|
| `AdmitConjunction.tla`, `DockPulse.tla`, `WrapComplete.tla`, `TemporalBounds.tla`, `LastApplied.tla` | Core kernel `.tla` models with sibling `.cfg` files |
| `specs/*.tla.md`, `specs/*.cfg` | Literate TLA+ models (GraphEngine, PulseQueueBounds, EdeLifecycle, CawKernelGate, BudgetWindow, UnifiedValidationEnvelope, UcbAirlock and WorkspaceOrchestrator) |
| `src/lib.rs`, `src/tlc.rs`, `src/apalache.rs`, `src/gap.rs` | Shape and symbol walls, TLC runner with state metrics, optional Apalache/Z3 solver and GAP `metadata.tla_plus` sibling resolver |
| `tests/` | Registry and constant pinning (`models.rs`), CLI (`cli.rs`), 15-model plus 33-mutant TLC suite (`model_check.rs`) and live Rust trace conformance (`trace_conformance.rs`) |
| `TLA-PLUS.md` | Public documentation page for the kit |
| `AEP-Components/verification/` | Trust-anchored, replay-safe counterparty handshake proofs (TypeScript Ed25519 plus Rust ML-DSA-65 parity in `aep-agentmesh::handshake`) |
| `AEP-Components/conformance/` | Public-tier conformance suite (`CC-01` through `CC-37`), live `CC-08` rate-limit verification, hostile corpus and language-neutral vectors including `dock-deny` |

## Interfaces

- Program: `aep-tla-verify [--audit-path PATH] [--summary-md PATH] [--solver tlc|apalache|both] <model.tla | model.tla.md | policy.gap | folder>...`
- Environment: `AEP_TLA_PROFILE` (off / warn / strict; empty means off), `AEP_TLA_SOLVER` (tlc / apalache / both), AEP_TLA_AUDIT_PATH and AEP_TLA_SUMMARY_MD.
- Conformance: `./AEP-Components/conformance/runner/run.sh` with `AEP-Components/conformance/tests/manifest.json`.

## Limits

- A model checks the finite instance written in its configuration. The Rust kernel remains normative.
- A passed model never replaces a GAP (06) policy. GAP is the one form for writing Admit.
- Public Docker images install neither TLC nor Apalache. Without TLC the checker verifies module shape, config walls and symbol declarations only.

## Run and test

```bash
cargo test -p aep-tla-verify --all-targets
cargo test -p aep-admit --test proptest_admit
cargo test -p aep-envelope --test proptest_envelope
cargo test -p aep-agentmesh handshake
cargo build -p aep-tla-verify --bin aep-tla-verify
AEP_TLA_PROFILE=strict ./rust/target/debug/aep-tla-verify AEP-Components/tla
./AEP-Components/conformance/runner/run.sh
```

## Related documents

- `AEP-Components/tla/TLA-PLUS.md` for the public kit page
- `AEP-Components/conformance/README.md` for the conformance battery
- `AEP-Components/verification/README.md` for counterparty handshake proofs
- `AEP-Components/graph-engine/docs/GRAPH-ENGINE-TLA-MODEL.md` for the Graph Engine TLA+ design record
