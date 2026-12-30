# Lean 4 Kernel Verification Workspace

Clean-room Apache-2.0 sibling Lean 4 Lake workspace, SHA-256 pinned Charon and Aeneas extraction toolchain and pure-Rust aep-lean-verify verifier CLI for AEP 2.9 extracted pure-Rust kernels.

## Verified Kernel Boundaries and Theorem Inventory

All 47 theorems compile with zero sorry placeholders and strictly standard Lean 4 core axioms (propext, Quot.sound and Classical.choice) audited by AepKernels/AxiomAudit.lean and bound by SHA-256 digests in extraction-manifest.toml:

| Boundary | Rust Kernel | Lean Proof Module | Theorems | Core Guarantees |
|----------|-------------|-------------------|----------|-----------------|
| smoke | AEP-Components/lean/src/smoke_kernel.rs | AepKernels/Smoke/Proofs.lean | 4 | Harness totality, commutativity and DENY on miss |
| admit | AEP-Components/admit-kernel/crate/src/lib.rs | Aep29/AdmitKernel/Proofs.lean | 5 | 15-wall totality, List.Perm commutativity, canonical sorted reasons and DENY on miss |
| dispatch | AEP-Components/dispatch-gate-kernel/crate/src/lib.rs | Aep29/DispatchGate/Proofs.lean | 6 | Trace-inductive write-ahead lattice-log commit invariant for DockDispatchCap and CawLaunchCap |
| gapc | AEP-Components/gap-canon-kernel/crate/src/lib.rs | Aep29/GapCanon/Proofs.lean | 11 | Bit-identical canonical byte determinism, round-trip injectivity and monotonic meet composition |
| ucb-sheaf | AEP-Base-Node/AEP-Docks/ucb/journal-kernel/src/lib.rs | Aep29/UcbSheaf/UcbProofs.lean | 12 | Tail-only rollback exact state restoration, non-tail refusal and truncated-prefix crash recovery atomicity |
| ucb-sheaf | AEP-Components/admit/crate/src/sheaf_gluing.rs | Aep29/UcbSheaf/SheafProofs.lean | 9 | Cellular sheaf gluing soundness and deterministic refusal on disagreeing overlaps, cyclic 3-cell obstructions or missing stalks |

## Workspace Contents

- lean-toolchain: pinned Lean 4 release (leanprover/lean4:v4.38.0-rc2).
- lakefile.lean: strict Lake workspace configuration disabling autoImplicit for libraries Aep29 and AepKernels.
- toolchain-pins.toml: SHA-256 digests and exact commits for Lean 4, Charon, Aeneas and the Aeneas Lean library archive.
- extraction-manifest.toml: SHA-256 binding across all six Rust kernel sources, extracted Lean 4 modules, deductive proof modules and 47 audited theorem names.
- Dockerfile: reproducible Linux container builder pinning Lean 4, Charon and Aeneas by SHA-256 digest.
- scripts/extract-kernels.sh: automated toolchain check, SHA-256 verified tool installation, Charon plus Aeneas extraction and manifest verification script.
- src/main.rs, src/lib.rs, src/manifest.rs, src/scanner.rs and src/lake_exec.rs: aep-lean-verify CLI supporting boundary filtering and full-workspace auditing.
- tests/verifier_gate.rs: boundary verification, subprocess Lake/Lean axiom checks and per-boundary fault probes.
- tests/mutants.rs: 12-mutant sabotaged-extraction refusal battery (3 mutants per boundary), static aep-source-check shell-to-kernel boundary locks and clean-room IP firewall verification wired into conformance check CC-40.

## Usage

Run the workspace test suite, 12-mutant battery, shell-to-kernel source locks and CLI verifier from the repository root:

```bash
cargo test -p aep-lean-verify --all-targets
cargo build -p aep-lean-verify --bin aep-lean-verify
./rust/target/debug/aep-lean-verify --all AEP-Components/lean
./rust/target/debug/aep-lean-verify --boundary ucb-sheaf --metrics AEP-Components/lean
AEP_LEAN_PROFILE=strict ./rust/target/debug/aep-lean-verify --all AEP-Components/lean
bash AEP-Components/lean/scripts/extract-kernels.sh --verify-manifest
```

## Security Guarantees

- Enforces forbid(unsafe_code) plus zero unwrap and zero expect calls across all verified kernel crates and the verifier CLI.
- Permits only propext, Quot.sound and Classical.choice while rejecting sorryAx, Lean.ofReduceBool, Lean.trustCompiler and any custom axiom declaration.
- Rejects 12 of 12 sabotaged kernel mutants (3 per boundary) and locks outer production shells to verified kernels via syn-based aep-source-check AST inspection in conformance check CC-40 and GitHub Actions job lean-kernel-verify.
- Refuses parent-directory traversal and symlink escapes out of the repository root when auditing manifest paths.
