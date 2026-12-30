# UCB Airlock journal kernel

This folder belongs to component 02 (UCB) and the README of the whole component is AEP-Base-Node/AEP-Docks/ucb/README.md.

The pure zero-unsafe crate aep-ucb-journal-kernel isolates hash-chained UCB diff-journal append, chain verification, tail-only named rollback and truncated-prefix crash recovery over pre-canonicalized payload_bytes with an abstract deterministic JournalMac trait. It carries zero external normal dependencies, zero serde_json values and zero silent unwrap_or_default digest fallbacks. Outer crates aep-ucb-perimeter-v1 and aep-ucb delegate directly to this kernel while preserving RFC 4231 HMAC-SHA256 parity. It pairs with the extracted Lean 4 proofs in AEP-Components/lean/Aep29/UcbSheaf/.

| Path | Role |
|------|------|
| src/lib.rs | Pure byte-payload journal chaining, tail rollback and prefix recovery kernel |
| tests/atomicity.rs | Offline rollback atomicity, prefix recovery and RFC 4231 parity tests |

Run the kernel test suite from the repository root with cargo test -p aep-ucb-journal-kernel --all-targets.
