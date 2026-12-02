# AEP 2.9 Public Claims Verification Table

Every public capability statement for AEP 2.9 maps to either a shipped conformance check (`CC-NN`), a running named test (`path::name`) or an explicit `Planned` boundary. The check `node AEP-User-Experience/harness/check-public-claims.mjs` (also run as a section of `node aep-check.mjs`) verifies every `Shipped` row against the live tree and confirms every `Planned` row states its scope openly.

| ID | Component | Public claim | Status | Verification |
| --- | --- | --- | --- | --- |
| CL-01 | 01 / AEP Base Node | Base Node enforces sealed-capsule docking, rate limits and local governance admission before action execution. | Shipped | `CC-07`, `CC-08`, `CC-13`, `CC-14` |
| CL-02 | 01 / AEP Base Node | Offline and peerless resilience runs without external coordination via Potomitan fallback detection. | Shipped | `CC-04`, `CC-05`, `CC-10` |
| CL-03 | 01 / AEP Base Node | Multi-node peer federation and distributed quorum coordination across remote Base Nodes. | Planned | Planned outside the single-node 2.9 reference deployment; `multi-base-node-core` remains optional experimental. |
| CL-04 | 02 / UCB | Universal Connect Bridge confines external payloads, verifies ML-DSA provenance and seals capsules through shared native dock transport. | Shipped | `CC-38`, `CC-39` |
| CL-05 | 03 / Unified Validation Envelope | Unified Validation Envelope evaluates 15 named walls in one collect-all pass with replay rejection and shared vectors. | Shipped | `CC-09`, `CC-35` |
| CL-06 | 04 / Admit Gate | Admit Gate denies on miss, enforces mandatory regulation frames and blocks multi-step budget bypass attacks. | Shipped | `CC-09`, `CC-15`, `CC-35` |
| CL-07 | 05 / Graph Engine | Graph Engine executes workflow nodes with DENY-on-miss guards and deterministic state transitions. | Shipped | `AEP-Components/graph-engine/crate/src/lib.rs::default_engine_denies_on_miss_and_does_not_tick_clock` |
| CL-08 | 06 / GAP | GAP v1.3 policies validate against Draft 2020-12 JSON Schema and pure-Rust gapdsl evaluation across shipped reference policies. | Shipped | `AEP-Components/gap/crate/tests/golden_conformance.rs::every_shipped_gap_policy_passes_v13_schema_and_gapdsl_check` |
| CL-09 | 06 / GAP | Layer 1 token-level constrained decoding and autonomous LRT or MLE policy self-generation. | Planned | Planned for future model-runtime integration; 2.9 enforces GAP at Admit and policy compilation boundaries. |
| CL-10 | 07 / dynAEP | Dynamic lattice membership closes unknown paths and evaluates hyperlattice sublattices deterministically. | Shipped | `AEP-Components/dynAEP/crate/src/lib.rs::unknown_path_closes_membership` |
| CL-11 | 08 / Lattice Channels | Lattice Channels seal and open post-quantum ML-KEM and ML-DSA encrypted capsules with contract gating. | Shipped | `CC-01`, `CC-02`, `CC-15` |
| CL-12 | 09 / Lattice Memory | Lattice Memory records intent knots and hash-chained runtime entries through the `aep-lattice-memory` program. | Shipped | `CC-24`, `CC-26` |
| CL-13 | 10 / Base Node Pulse | Base Node Pulse freezes dual-clock timing during the hold window and clamps configured bounds. | Shipped | `AEP-Components/base-node-pulse/crate/src/lib.rs::dual_clock_freeze_isolates_hold_from_wall_clock_and_clamps_bounds` |
| CL-14 | 11 / CAW | Rust CAW enforces least-privilege read and write mount plans and executes agent commands inside gVisor without root. | Shipped | `CC-36`, `AEP-CAWs-RustGvisor/aep-caw-policy/tests/plan.rs::an_allow_of_the_read_operations_is_a_read_only_mount` |
| CL-15 | 12 / Scanners | Unified Scanners run shared differential rule tables across Rust and JavaScript and enforce writing-wall policies. | Shipped | `CC-16`, `CC-17`, `AEP-Components/scanners/crate/tests/differential_corpus.rs::rust_matches_shared_differential_corpus_and_redacts_sensitive_hits` |
| CL-16 | 13 / AgentMesh | AgentMesh binds SPIFFE identities to mTLS certificates and verifies routing parity across peers. | Shipped | `CC-03`, `CC-06` |
| CL-17 | 14 / EDE | Ephemeral Draft Environment stages host changes provisionally, rolls back failed checks and requires operator confirmation. | Shipped | `AEP-Components/ede/crate/tests/stage.rs::a_checked_stage_is_provisional_and_only_the_operator_confirms_it` |
| CL-18 | 15 / Model Gateway | Model Gateway enforces golden conformance vectors and routes healthy providers with deterministic fallback. | Shipped | `AEP-Components/model-gateway/crate/src/lib.rs::golden_conformance_vectors_pass_in_rust` |
| CL-19 | 16 / Economics | Economics ledger tracks exact integer micro-USD reserve, release and settlement balances without floating-point drift. | Shipped | `AEP-Components/economics/crate/tests/economics_props.rs::micro_usd_reserve_release_settle_conserves_exact_integer_balance` |
| CL-20 | 17 / UCM | Universal Computation Module evaluates deterministic formulas, signs tamper-evident receipts and rejects unverified computed claims at Admit. | Shipped | `CC-28`, `CC-29`, `CC-30`, `CC-31`, `CC-32`, `CC-33`, `CC-34` |
| CL-21 | 18 / TLA+ | Formal TLA+ safety models verify protocol invariants under TLC with live Rust-to-TLA+ trace conformance. | Shipped | `CC-37` |
| CL-22 | 19 / AEP Workspaces | AEP Workspaces validates workspace templates and refuses unknown keys or duplicate repository declarations. | Shipped | `AEP-Workspaces/crate/tests/workspaces.rs::unknown_key_and_duplicate_repo_are_denied` |
| CL-23 | 20 / Evidence and Intent Ledgers | Evidence and Intent Ledgers solidify cross-referenced hash chains and verify ledger integrity against tampering. | Shipped | `CC-24`, `CC-36` |
| CL-24 | Container and Release Supply Chain | Container builds pin base images by SHA-256 digest, drop Linux capabilities and publish CycloneDX SBOM plus Sigstore and SLSA release provenance. | Shipped | `AEP-User-Experience/harness/tests/repo-checks.test.ts::"validates the public claims table"` |
