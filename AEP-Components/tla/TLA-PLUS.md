# TLA+

AEP 2.9 ships ten named MODULE models (five raw `.tla` modules and five literate `specs/*.tla.md` modules) and the `aep-tla-verify` checker.
This page is the public documentation for that kit.

## What the models check

TLC checks each of the ten models exhaustively for the finite instance its configuration names. Every configuration switches `CHECK_DEADLOCK TRUE` on and every specification states weak fairness on its steps. A passing run proves the safety invariants, the liveness properties under that fairness and freedom from deadlock of the model. Rust constant pins, live trace conformance tests and `proptest` suites align the models with the Rust kernel, which remains normative.

## Models

- `AdmitConjunction` (`AEP-Components/tla/AdmitConjunction.tla`): frame allowed iff every wall holds and decided only after every wall is read.
- `DockPulse` (`AEP-Components/tla/DockPulse.tla`): kernel order seal, freeze, wait, collect every Admit, then Apply on allow or refuse on deny.
- `WrapComplete` (`AEP-Components/tla/WrapComplete.tla`): wrap succeeds iff scene, action paths, written policy and dock channels are all present.
- `TemporalBounds` (`AEP-Components/tla/TemporalBounds.tla`): valid stamp within `MAX_DRIFT_MS` (50 ms) ahead and `MAX_AGE_MS` (5000 ms) behind kernel clock with causal parents.
- `LastApplied` (`AEP-Components/tla/LastApplied.tla`): bounded last-applied answer book holding each settled digest once.
- `GraphEngine` (`AEP-Components/tla/specs/GraphEngine.tla.md`): admit-before-execute, monotonic vector clocks, join barrier quorum, hash-chained checkpoints and loop/step bounds.
- `PulseQueueBounds` (`AEP-Components/tla/specs/PulseQueueBounds.tla.md`): pulse queue capacity, per-signer share divisor (`QUEUE_SIGNER_SHARE_DIVISOR`), replay digest refusal and beat release.
- `EdeLifecycle` (`AEP-Components/tla/specs/EdeLifecycle.tla.md`): EDE seed, edit, scan, verify and single-use tree-digest-bound promotion.
- `CawKernelGate` (`AEP-Components/tla/specs/CawKernelGate.tla.md`): Rust CAW sandbox gating on live kernel dock admit, hub grant, pinned toolset digest and allowed egress route.
- `BudgetWindow` (`AEP-Components/tla/specs/BudgetWindow.tla.md`): sliding-window volume and novelty budget bounds.

## Checker

The crate `aep-tla-verify` lives at `AEP-Components/tla`, where `AEP_TLA_PROFILE` accepts `off`, `warn` or `strict` (empty means `off`) and `AEP_TLA_SOLVER` accepts `tlc`, `apalache` or `both`.
Shape, comment-stripped fairness, symbol declarations and config walls run under every profile.
Audit rows record the combined `.tla` plus `.cfg` SHA-256 digest and parsed TLC state metrics.
Optional GAP policy `metadata.tla_plus` sibling verification is ignored on `off`, warns on missing sibling under `warn` and denies under `strict`.
Eighteen negative mutants each break one rule and must fail TLC for their exact violation class.
CI (`.github/workflows/baseline.yml`) installs SHA-256 pinned `tla2tools.jar` v1.8.0 and runs all 10 models, 18 mutants and strict `aep-tla-verify`.
Public Docker installs neither TLC nor Apalache and GAP remains the one form for writing Admit.

## Run

```bash
cargo test -p aep-tla-verify --all-targets
AEP_TLA_PROFILE=strict ./rust/target/debug/aep-tla-verify AEP-Components/tla
```
