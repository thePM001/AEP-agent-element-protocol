# Dispatch gate kernel

This folder belongs to component 01 (AEP Base Node) and the README of the whole component is AEP-Base-Node/README.md.

The pure zero-unsafe crate aep-dispatch-gate-kernel isolates the pre-execution write-ahead dispatch and CAW launch typestate kernel. It defines private-field sealed structs ProposedFrame, AdmittedFrame, CommittedLatticeEvidence, DockDispatchCap and CawLaunchCap alongside pure state-transition functions requiring allow == true before evidence commit and a matching (event_id, payload_digest) commit receipt before capability minting. It contains zero SQLite, zero tokio, zero dyn FnMut callbacks and zero external normal dependencies. It pairs with the extracted Lean 4 trace-induction proofs in AEP-Components/lean/Aep29/DispatchGate/.

| Path | Role |
|------|------|
| crate/ | The pure Rust crate aep-dispatch-gate-kernel, offline compile-fail forgery lock tests and single-gate source checks |

Run its tests from the repository root with cargo test -p aep-dispatch-gate-kernel --all-targets (zero external normal dependencies).
