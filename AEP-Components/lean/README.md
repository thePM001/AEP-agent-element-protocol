# Lean 4 Kernel Verification Workspace

Clean-room Apache-2.0 sibling Lean 4 Lake workspace, SHA-256 pinned Lean 4 v4.38.0-rc2 plus Charon and Aeneas toolchain definitions and pure-Rust aep-lean-verify strict verifier CLI for AEP 2.9 pure-Rust security kernels.

## Provenance Classification (Tier E1 vs Tier E2)

Every verified kernel entry in extraction-manifest.toml declares its exact extraction provenance tier:

- Tier E1 (Aeneas automated extraction): Rust MIR translated directly via pinned Charon and Aeneas into Aeneas-imported Lean 4 output diffed by scripts/extract-kernels.sh --extract.
- Tier E2 (executable Lean 4 specification plus compiled differential oracle): All six current AEP 2.9 kernel specifications (Smoke, AdmitKernel, DispatchGate, GapCanon, UcbJournal and AdmitSheaf) are executable Lean 4 specifications compiling live under Lean 4 v4.38.0-rc2 with live #print axioms auditing, leanchecker replay and bit-for-bit compiled native differential testing (aep-diff-oracle across 12,000 golden and pseudo-random vectors, 2,000 per kernel) against the pure-Rust crates.

## Verified Kernel Boundaries and Theorem Inventory

All 47 theorems across 13 .lean modules compile live under Lean 4 v4.38.0-rc2 with zero sorry placeholders and strictly standard Lean 4 core axioms (propext, Quot.sound and Classical.choice) audited live by #print axioms and bound by SHA-256 digests in extraction-manifest.toml:

| Boundary | Tier | Rust Kernel | Lean Proof Module | Theorems | Core Guarantees |
|----------|------|-------------|-------------------|----------|-----------------|
| smoke | E2 | AEP-Components/lean/src/smoke_kernel.rs | AepKernels/Smoke/Proofs.lean | 4 | Harness totality, commutativity and DENY on miss |
| admit | E2 | AEP-Components/admit-kernel/crate/src/lib.rs | Aep29/AdmitKernel/Proofs.lean | 5 | 15-wall totality, List.Perm commutativity, canonical sorted reasons and DENY on miss |
| dispatch | E2 | AEP-Components/dispatch-gate-kernel/crate/src/lib.rs | Aep29/DispatchGate/Proofs.lean | 6 | Trace-inductive write-ahead lattice-log commit invariant for DockDispatchCap and CawLaunchCap |
| gapc | E2 | AEP-Components/gap-canon-kernel/crate/src/lib.rs | Aep29/GapCanon/Proofs.lean | 11 | Bit-identical canonical byte determinism, round-trip injectivity and monotonic meet composition |
| ucb-sheaf | E2 | AEP-Base-Node/AEP-Docks/ucb/journal-kernel/src/lib.rs | Aep29/UcbSheaf/UcbProofs.lean | 12 | Tail-only rollback exact state restoration, non-tail refusal and truncated-prefix crash recovery atomicity |
| ucb-sheaf | E2 | AEP-Components/admit/crate/src/sheaf_gluing.rs | Aep29/UcbSheaf/SheafProofs.lean | 9 | Cellular sheaf gluing soundness and deterministic refusal on disagreeing overlaps, cyclic 3-cell obstructions or missing stalks |

## Workspace Contents

- lean-toolchain: pinned Lean 4 release (leanprover/lean4:v4.38.0-rc2).
- lakefile.lean: strict Lake workspace configuration disabling autoImplicit for libraries Aep29 and AepKernels plus the native executable target aep-diff-oracle.
- toolchain-pins.toml: SHA-256 digests and exact commits for Lean 4, Charon, Aeneas and the Aeneas Lean library archive.
- extraction-manifest.toml: SHA-256 binding across all six Rust kernel sources, explicit Tier E2 executable Lean 4 specification modules, deductive proof modules and 47 live-audited theorem names.
- Dockerfile: reproducible Linux container builder pinning Lean 4, Charon and Aeneas by SHA-256 digest.
- scripts/extract-kernels.sh: automated toolchain check, SHA-256 verified tool installation, Tier E1 Charon plus Aeneas extraction diffing, compiled oracle build and manifest verification script.
- AepKernels/DiffOracle.lean and tests/differential_oracle.rs: compiled native Lean 4 differential oracle executing 12,000 bit-identical vectors against all six pure-Rust kernels.
- src/main.rs, src/lib.rs, src/manifest.rs, src/scanner.rs and src/lake_exec.rs: strict-only aep-lean-verify CLI requiring live lake build and live #print axioms with zero VerifyProfile::Off or Warn silent passes.
- tests/verifier_gate.rs: live pinned Lean 4 subprocess verification, axiom auditing and per-boundary fault probes with zero mock shell scripts.
- tests/mutants.rs: 12 live semantic logic mutants across all four boundaries (3 per boundary with refreshed manifest hashes rejected exclusively by live lake build), static aep-source-check shell-to-kernel boundary locks, strict CI workflow checks and clean-room IP firewall verification wired into conformance check CC-40.

## Usage

Run the strict workspace test suite, 12 live semantic mutants, 12,000-vector compiled differential oracle, shell-to-kernel source locks and CLI verifier from the repository root:

```bash
AEP_LEAN_PROFILE=strict cargo test -p aep-lean-verify --all-targets
cargo build -p aep-lean-verify --bin aep-lean-verify
AEP_LEAN_PROFILE=strict ./rust/target/debug/aep-lean-verify --all --require-lake AEP-Components/lean
AEP_LEAN_PROFILE=strict ./rust/target/debug/aep-lean-verify --boundary ucb-sheaf --require-lake --metrics AEP-Components/lean
bash AEP-Components/lean/scripts/extract-kernels.sh --check-pins
```

## Security Guarantees

- Enforces forbid(unsafe_code) plus zero unwrap and zero expect calls across all verified kernel crates and the verifier CLI.
- Requires live Lean 4 v4.38.0-rc2 compilation plus live #print axioms confirmation before setting any *_proved counter to 1, permitting only propext, Quot.sound and Classical.choice while rejecting sorryAx, Lean.ofReduceBool, Lean.trustCompiler and any custom axiom declaration.
- Rejects 12 of 12 live semantic logic mutants (3 per boundary with refreshed manifest hashes) strictly via live lake build proof failure, verifies 12,000/12,000 bit-identical Rust-to-Lean differential vectors and locks outer production shells to verified kernels via syn-based aep-source-check AST inspection in conformance check CC-40 and unconditional strict GitHub Actions job lean-kernel-verify.
- Refuses parent-directory traversal and symlink escapes out of the repository root when auditing manifest paths.
- Verifies SHA-256 toolchain digest parity across baseline.yml, Dockerfile and toolchain-pins.toml on every strict test run.
