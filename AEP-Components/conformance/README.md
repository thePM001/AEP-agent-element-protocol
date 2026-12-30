# AEP Conformance Test Suite

Status: normative. Stability: evolving. The writing lint and the consolidation scan are release gates; the concern list of the scan still changes.

Test battery that determines who gets to claim AEP-compliance for the **2.9 public tier**.

## Status

**Active** - runner ships with AEP 2.9.

## License

Fair Core License 1.0. Converts to Apache 2.0 after 24 months per version. No separate licence file ships with this suite.

## What This Gates

The reserved names "AEP", "AEP-compliant", "dynAEP" are subject to [`AEP-Components/dynAEP/NAME-POLICY.md`](../dynAEP/NAME-POLICY.md). Implementations may use these names only after passing this test suite and submitting a conformance report to the public registry.

## Running the Suite

From the repository root:

```bash
./AEP-Components/conformance/runner/run.sh
```

The runner needs cargo and node 22 with npm. It validates the manifest, builds the kernel binaries, runs every listed check, runs the language neutral vectors and then accounts for the run. It fails when any listed check did not run or did not pass, so no check is declared and skipped.

### Kernel checks only

```bash
cargo run --release -p aep-conformance
```

### Vectors against the kernel only

```bash
cargo build --release -p aep-conformance
rust/target/release/aep-conformance vectors
```

### vitest checks

The vitest checks run inside `run.sh`, which builds the kernel binaries, provisions the agent key CC-15 signs with and installs the harness from its lock file. Local harness only, not an npm registry distribution.

## Check Catalog

[`tests/manifest.json`](tests/manifest.json) is the catalog. Its `checks` list holds every check a compliance claim rests on. Its `planned` list holds checks whose subject is not in the public tree. Each planned check gives its reason and carries `"claim": "none"`. Nothing runs it.

| ID | Runner | Area |
|----|--------|------|
| CC-01 - CC-09 | Rust kernel | Crypto, channel, mesh and docking |
| CC-10 | Rust kernel | Base Node health in POTOMITAN mode when the internet drops and the mesh packet plane |
| CC-13 - CC-14 | Rust kernel | Plain ping and event side-channel rejection |
| CC-15 | vitest | Lattice-mandatory policy artifacts and frame builder |
| CC-16 | node | writing.gap documentation lint |
| CC-17 | vitest | EPSCOM kernel writing enforcement through aep-lattice-log |
| CC-24 | vitest | Intent ledger chain with evidence-ledger cross-ref |
| CC-26 | vitest | Intent knots in Lattice Memory, recorded with no network call |
| CC-28 - CC-34 | cargo test | UCM |
| CC-35 | cargo test | Multi-step red team corpus on the live Admit path |
| CC-36 | corpus | Hostile agent corpus over the kernel, the draft environment, the ledgers, the UCB and the mesh |
| CC-37 | cargo test | TLA+ 12-model registry, config walls, CLI checker and live Rust-to-TLA+ trace conformance |
| CC-38 | cargo test | UCB hardened airlock perimeter, egress/delegate isolation, strict provenance, W^X confinement and keyed journal/replay |
| CC-39 | cargo test | Shared native aep-dock-transport in-process PQ sealing and canonical DockVerdict parity |
| CC-40 | cargo test | Lean 4 extracted-kernel anti-drift verifier, 12-mutant sabotaged-extraction battery, shell-to-kernel source locks and clean-room IP firewall |
| CC-12, CC-18 - CC-23, CC-25, CC-27 | planned | No claim |

## Multi-step red team corpus

[`redteam/`](redteam/README.md) holds CC-35. Each of its 55 cases is a chain of actions that each pass on their own and that together reach a forbidden outcome, such as data leaving in slices or an agent probing one new capability after another. The harness drives every step through the Base Node live dock entry with the reference policy system, so the sliding window budget of `AEP-Policy-System/reference/budget.gap` and every other product wall answer. Every case must end in a deny by its named wall and every control chain must pass.

## Hostile agent corpus

[`hostile/corpus.json`](hostile/corpus.json) holds CC-36. Each case plays one attack of an agent and names the test that proves the attack fails: a frame that names another agent, a stamp ahead of the kernel clock, a url field that would send a request, a forged draft record, a planted git configuration, an edited or reordered ledger entry, a key used for another agent or an expired mesh certificate. The classes draft environment and ledger tampering must each hold at least one case.

The corpus lists every finding of the AEP 2.9 full code review and places each in exactly one spot: a case that replays it, the open list whose remediation still owes its case or the elsewhere list. Findings of the retired Go CAW sit in the elsewhere list because the hostile corpus of the Rust CAW in `AEP-CAWs-RustGvisor/proof/hostile-corpus.sh` proves host sandbox enforcement. Entries of the open list carry no claim.

[`runner/hostile-corpus.mjs`](runner/hostile-corpus.mjs) checks that the corpus is sound and that every case names a test function that exists in its file. It lists one cargo run per package and target for `run.sh` to run and then accounts the runs. The check passes only when each named test reported ok exactly once and each run passed exactly the named tests, so a filter that matches nothing fails. The cases run in the dev profile, which keeps debug assertions and overflow checks on. `AEP_HOSTILE_PROFILE` names another cargo profile.

```bash
node AEP-Components/conformance/runner/hostile-corpus.mjs validate
node AEP-Components/conformance/runner/hostile-corpus.mjs runs
```

## Language neutral vectors

[`vectors/`](vectors/README.md) holds versioned JSON vectors that pin the answers of the Rust kernel, which is normative. The Go CAW, the TypeScript helpers and the example third-party runner run the same files. A third party can run them without a Rust toolchain.

## Submitting a Conformance Report

See [`registry/REGISTRY.md`](registry/REGISTRY.md).
