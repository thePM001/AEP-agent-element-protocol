# GAP canonical serializer kernel

This folder belongs to component 06 (GAP) and the README of the whole component is AEP-Components/gap/README.md.

The pure zero-unsafe crate gap-canon-kernel is byte-pinned from GAP-OPEN-SOURCE packages/gap-canon-kernel and isolates the typed GAP Policy AST, deterministic total-order canonicalizer canonicalize_ast, zero-serde_json canonical byte serializer encode_canonical, strict decoder decode_canonical, meet-semilattice policy composer compose_policies and Visual GAP canonical topology helpers. It contains zero serde_json, zero jsonschema, zero yaml_rust2, zero HashMap and zero external normal dependencies. It pairs with the extracted Lean 4 determinism, injectivity and monotonicity proofs in AEP-Components/lean/Aep29/GapCanon/.

| Path | Role |
|------|------|
| crate/ | The byte-pinned pure Rust crate gap-canon-kernel and determinism test suite |

Run its tests from the repository root with cargo test -p gap-canon-kernel --all-targets (zero external normal dependencies).
