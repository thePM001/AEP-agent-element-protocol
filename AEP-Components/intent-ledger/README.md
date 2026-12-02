# 16 / Intent Ledger

Status: normative. Stability: stable. Pure-Rust crate and CLI `aep-intent-ledger` plus TypeScript parity engine enforce public non-hyperbolic Dual-Galois geometric verification (Complete-Lattice Morpho-Logic, Bounded-Window FCA, Ultrametric Path Containment, Tropical Dependency Distance and Betti-0 Connectedness). Readiness: Active - Hardening (92 % vs plan, estimated by Gemini 4 Neon on 02.12.2026).

## What it is

Intent Ledger is the tamper-evident provenance register and geometric verifier for coding actions. A coding agent declares what it intends to change and which paths or components the change covers. Before and when the change lands as a commit, Intent Ledger captures live Git refs and diffs, verifies the actual changed paths against the declared intent using 100 % public non-hyperbolic discrete mathematics and appends a canonical-JSON hash-chained (and optionally Ed25519-signed) `SolidifyRecord`.

## Place among the 20

Coding agents inside CAWs (11) propose, verify diffs and solidify through `aep-intent-ledger` or the TypeScript API. Validation of actions remains the Admit Gate (04) with GAP (06) policies. Solidify records cross-link sessions of the Evidence Ledger (09), record searchable `intent` domain knots in Lattice Memory (15) and share Ed25519 trust-anchor discipline with AgentMesh (13).

## What ships in 2.9

- Zero-unsafe pure-Rust crate and standalone CLI `aep-intent-ledger` (`AEP-Components/intent-ledger/crate/`):
  - **Public Complete-Lattice Morpho-Logic** (`morpho.rs`, Matheron/Serra/Bloch-Lang): exact dilation $\delta_B(I)$ (permitted blast-radius envelope), erosion $\varepsilon_B(I)$ (strict interior core), closing $\phi_B(I)$, opening $\gamma_B(I)$, exact boundary breach $C \setminus \delta_B(I)$ and integer morphological drift distance $d_B(I, C)$.
  - **Bounded-Window Formal Concept Analysis** (`fca.rs`, Ganter & Wille): exact Galois derivation $(\cdot^\uparrow, \cdot^\downarrow)$ over a rolling window ($W \le 256$), deterministic NextClosure concept lattice and missing-artifact implication closures ($C \Rightarrow C^{\downarrow\uparrow} \setminus C$).
  - **Ultrametric Path Tree and Containment** (`path_metric.rs`): DENY on miss for parent traversal, NUL bytes, drive prefixes, outside absolute paths and symlink escapes, plus exact $2^{-\text{lca\_depth}}$ ultrametric tree distance.
  - **Tropical $(\min, +)$ Dependency Distance and Betti-0 Connectedness** (`topology.rs`): integer shortest dependency paths and $\beta_0$ split-cluster commit detection.
  - **Signed Canonical Hash Chain and Live Git Capture** (`chain.rs`, `git.rs`): recursive sorted-key SHA-256 hashing, atomic locked writes, Ed25519 record signing/verification against pinned anchors and read-only Git HEAD/diff capture.
  - **Standalone CLI** (`main.rs`): `propose`, `verify-diff`, `solidify`, `verify-chain`, `explain`, `list`, `fca-report` and `knot`.
- Exact TypeScript/ESM parity engine (`lib/geometry.mjs`, `lib/ledger.mjs`, `lib/explain.mjs`) and geometric `IntentDriftDetector` (`AEP-Components/intent/lib/detector.ts`) sharing cross-language golden conformance vectors (`AEP-Components/conformance/vectors/v1/intent-ledger-geometry.json`) and Rust `proptest` algebraic proofs (`crate/tests/algebraic_props.rs`).

## Layout

| Path | Role |
|------|------|
| `crate/src/path_metric.rs` | Canonical path containment (DENY on miss) and exact ultrametric tree metric |
| `crate/src/topology.rs` | Tropical min-plus dependency graph and Betti-0 connectedness |
| `crate/src/morpho.rs` | Public Complete-Lattice Morpho-Logic engine (dilation, erosion, closing, opening, breach, distance) |
| `crate/src/fca.rs` | Bounded-window Formal Concept Analysis (Galois derivation, NextClosure, missing implications) |
| `crate/src/chain.rs` | Canonical-JSON hash chain, Ed25519 signatures, atomic locked store and Evidence Ledger cross-link |
| `crate/src/git.rs` | Safe read-only Git HEAD, branch, dirty and diff capture |
| `crate/src/main.rs` | Standalone `aep-intent-ledger` Rust CLI |
| `lib/geometry.mjs` | TypeScript/ESM Dual-Galois geometry parity module |
| `lib/ledger.mjs` | Canonical hash chain, Ed25519 signatures, atomic snapshots and FCA context builder |
| `lib/explain.mjs` | `explainIntentRich` joining chain, policy lattice, evidence sessions, knots and geometry |
| `lib/evidence-link.mjs` | Evidence Ledger session summary and reference builder |
| `lib/intent-knots.mjs` | Record and search of `intent` domain knots in Lattice Memory |
| `AEP-Components/intent/` | Geometric `IntentDriftDetector` |

## Interfaces

Storage:

| Path | Format |
|------|--------|
| `$AEP_DATA/intent-provenance.jsonl` | Canonical hash-chained (and optionally Ed25519-signed) `SolidifyRecord` lines |
| `$AEP_DATA/intents/<intent_id>/` | `intent-declaration.json`, `blast-radius.json`, `git-refs-propose.json` and `solidify-latest.json` |

CLI (`aep-intent-ledger`):

```bash
aep-intent-ledger propose --data-dir <dir> --intent-id INT-001 --statement "..." --paths AEP-Components/intent-ledger
aep-intent-ledger verify-diff --data-dir <dir> --intent-id INT-001 --repo-root .
aep-intent-ledger solidify --data-dir <dir> --intent-id INT-001 --repo-root . [--session-id <id>]
aep-intent-ledger verify-chain --data-dir <dir> [--anchors-json <anchors.json> --require-signatures]
aep-intent-ledger explain --data-dir <dir> --intent-id INT-001
aep-intent-ledger list --data-dir <dir> --limit 20
aep-intent-ledger fca-report --data-dir <dir> --window 256
aep-intent-ledger knot --data-dir <dir> --intent-id INT-001 --phase solidify
```

Schemas: `AEP-Base-Node/AEP-Registry/schemas/solidify-record-v1.json` and `AEP-Base-Node/AEP-Registry/schemas/intent-knot-v1.json`.

## Limits

- Intent Ledger is a derived provenance and geometric verification layer; runtime action admission belongs to Base Node (01) and Admit Gate (04).
- Formal Concept Analysis runs over a bounded rolling window (`DEFAULT_FCA_WINDOW = 256`, `DEFAULT_FCA_MAX_CONCEPTS = 256`) to guarantee deterministic sub-millisecond evaluation without exponential lattice blowup.
- Default component dependency topology ships compiled-in AEP 2.9 edges; external multi-repo topologies require passing custom edges via the library API.

## Run and test

```bash
cargo test -p aep-intent-ledger -p aep-conformance -p aep-end-to-end-run
cargo clippy -p aep-intent-ledger --all-targets
npx vitest run AEP-Components/intent-ledger AEP-Components/intent
```

## Related documents

- [Root README](../../README.md)
- [Intent drift detector](../intent/README.md)
- [Evidence Ledger](../evidence-ledger/README.md)
- [Lattice Memory](../lattice-memory/README.md)
