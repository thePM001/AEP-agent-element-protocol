# Admit kernel

This folder belongs to component 04 (Admit Gate) and the README of the whole component is AEP-Components/admit/README.md.

The pure zero-unsafe crate aep-admit-kernel isolates the 15-wall collect-all meet combinator with a closed WallId enum, a tagged WallOutcome enum plus canonical sorted reason merging. It contains zero serde_json, zero HashMap, zero f64 and zero OnceLock. It pairs with the extracted Lean 4 proofs in AEP-Components/lean/Aep29/AdmitKernel/.

| Path | Role |
|------|------|
| crate/ | The pure Rust crate aep-admit-kernel and differential parity test suite |

Run its tests from the repository root with cargo test -p aep-admit-kernel --all-targets (zero external dependencies).
