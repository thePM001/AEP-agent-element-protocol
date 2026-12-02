# 09 / Evidence Ledger

Status: normative. Stability: stable. Zero-unsafe pure-Rust crate and CLI `aep-evidence-ledger` plus TypeScript parity engine implement a Coupled Double-Helix Dual-DAG (`EntryDAG` braided with `VerificationDAG` over 5-axis finite product-poset coordinates), RFC 6962 domain-separated Merkle inclusion and append-only consistency proofs, native ML-DSA-65 and Ed25519 witness attestations and a read-only Base Node SQLite `lattice_log` anchor bridge. Readiness: Active - Hardening (92 % vs plan, estimated by Gemini 4 Neon on 02.12.2026).

## What it is

Evidence Ledger is the cryptographic audit and independent attestation layer for governed agent sessions. Strand A (`EntryDAG`, $G_E$) records immutable multi-parent causal evidence vertices hashed canonically across all fields. Strand B (`VerificationDAG`, $G_V$) records independent verification rungs (`merkle_checkpoint`, `pq_attestation`, `base_node_anchor`, `tsa_witness` and `rollback_audit`) with RFC 6962 roots, append-only consistency proofs and cryptographic witness signatures. Forward rungs ($G_E \to G_V$) seal Strand A frontiers and backward rungs ($G_V \to G_E$) embed `anchor_verif_id` into subsequent Strand A entries, locking both DAGs into a strictly acyclic double helix indexed by five deterministic product-poset coordinates (`causal_depth`, `helical_turn`, `verif_quorum`, `actor_vector` and `policy_scope_hash`).

## Place among the 20

Model Gateway (17) and Graph Engine (05) emit session entries; Intent Ledger (16) cross-links sessions by reference; Base Node (01) remains the sole kernel runtime ledger (`aep-action-lattice.db`) and Evidence Ledger anchors session frontiers to it via a strictly read-only SQLite bridge. Third-party auditors verify exported `ProofBundle` artifacts and OTLP governance telemetry spans.

## What ships in 2.9

- Zero-unsafe pure-Rust workspace crate and standalone CLI `aep-evidence-ledger` (`AEP-Components/evidence-ledger/crate/`):
  - **Coupled Double-Helix Dual-DAG** (`helix.rs`): Strand A `EntryDAG` + Strand B `VerificationDAG`, 5-axis product-poset coordinates, Kahn topological union acyclicity check, bounded unverified pitch enforcement (`DENY on miss`) and same-actor equivocation detection.
  - **RFC 6962 Domain-Separated Merkle Engine** (`merkle.rs`): `0x00` leaf / `0x01` internal node prefixes, largest-power-of-two splitting with zero odd-tail duplication, inclusion proofs and Section 2.1.4.2 append-only consistency proofs.
  - **Native Post-Quantum and Ed25519 Attestations** (`crypto.rs`): in-process ML-DSA-65 (FIPS 204 via `aep-lattice-crypto`) and Ed25519 (`ring`) witness signatures with pinned trust-anchor verification.
  - **Advisory-Locked Atomic Store** (`store.rs`): strict DENY-on-miss JSONL loading rejecting corrupt lines, `.` / `..` dot segments and symlink escapes.
  - **Read-Only Base Node Bridge, Durable Rollback, Offline Merge and Verified TSA** (`bridge.rs`, `rollback.rs`, `offline.rs`, `tsa.rs`).
  - **Standalone CLI** (`main.rs`): `append`, `seal-rung`, `verify-chain`, `verify-helix`, `merkle-proof`, `consistency-proof`, `anchor-base-node`, `offline-merge`, `export-bundle`, `verify-bundle` and `inspect`.
- Hardened TypeScript parity engine (`lib/ledger/helix.ts`, `lib/ledger/merkle.ts`, `lib/ledger/ledger.ts`, `lib/ledger/offline.ts`, `lib/ledger/timestamp.ts`, `lib/rollback/manager.ts`) keeping backward-compatible `EvidenceLedger` APIs while closing corrupt-line skipping, unbound metadata (`entrySeal`), dot-segment containment, durable rollback persistence and strict TSA verification.
- Upgraded `ProofBundle` (`AEP-Components/proof-bundle/`) with `verifyWithHelix` (RFC 6962 root, consistency proof, helical acyclicity and PQ witness checks) and hardened `AEPTelemetryExporter` (`AEP-Components/telemetry/`) with SHA-256 64-bit OTLP span IDs, Strand B rung spans, optional full entry-type export and SSRF-checked OTLP HTTP POST delivery.
- Cross-language golden conformance vectors (`AEP-Components/conformance/vectors/v1/evidence-ledger-helix.json`), Rust `proptest` algebraic proofs (`crate/tests/helical_props.rs`), TLC-verified TLA+ safety and liveness model (`docs/EVIDENCE-LEDGER-TLA-MODEL.md`) and live Layer 16 refuse-then-pass stage in `AEP-User-Experience/examples/end-to-end-run`.

## Layout

| Path | Role |
|------|------|
| `crate/src/helix.rs` | Coupled Double-Helix Dual-DAG (`EntryDAG` + `VerificationDAG`), 5-axis product-poset coordinates, acyclicity and equivocation |
| `crate/src/merkle.rs` | RFC 6962 domain-separated Merkle tree, inclusion proofs and append-only consistency proofs |
| `crate/src/crypto.rs` | Native pure-Rust ML-DSA-65 (FIPS 204) and Ed25519 witness signing and verification |
| `crate/src/store.rs` | Advisory-locked atomic JSONL store with strict DENY-on-miss parsing and symlink containment |
| `crate/src/bridge.rs` | Read-only Base Node SQLite `action_lattice_events` anchor bridge |
| `crate/src/rollback.rs` | Disk-backed durable rollback compensation journal coupled to Strand A and Strand B |
| `crate/src/offline.rs` | Persistent offline branch store with 2-parent `offline:merge` reconciliation |
| `crate/src/tsa.rs` | Trust-anchored signed TSA receipt verifier and Strand B `tsa_witness` sealing |
| `crate/src/main.rs` | Standalone `aep-evidence-ledger` Rust CLI |
| `lib/ledger/helix.ts` | TypeScript Coupled Double-Helix Dual-DAG parity engine |
| `lib/ledger/merkle.ts` | `Rfc6962MerkleTree` (inclusion and consistency proofs) plus legacy-compatible `MerkleTree` |
| `lib/ledger/ledger.ts` | Hardened `EvidenceLedger` with full-field `entrySeal`, strict `verify()` and `entriesStrict()` |
| `lib/ledger/offline.ts` | Durable `OfflineLedger` with `mergeIntoHelix` |
| `lib/ledger/timestamp.ts` | `TimestampQueue` with `strictTsa` and `verifySignedTsaReceipt` |
| `lib/rollback/manager.ts` | Durable `RollbackManager` with `rollbackInHelix` |
| `docs/EVIDENCE-LEDGER-TLA-MODEL.md` | TLC-verified formal TLA+ safety and liveness specification |
| `AEP-Components/proof-bundle/` | Helical and legacy ProofBundle builder and strict verifier |
| `AEP-Components/telemetry/` | OTLP span exporter with Strand B rungs and SSRF-checked HTTP transport |

## Interfaces

- Rust (`aep-evidence-ledger`): `HelicalLedger`, `HelicalLedgerStore`, `rfc6962_compute_root`, `generate_inclusion_proof`, `verify_inclusion_proof`, `generate_consistency_proof`, `verify_consistency_proof`, `MlDsaWitnessKey`, `Ed25519WitnessKey`, `anchor_ledger_to_base_node`, `DurableRollbackJournal`, `PersistentOfflineBranch`, `verify_tsa_receipt` and `seal_tsa_witness`.
- TypeScript: `HelicalEvidenceLedger`, `Rfc6962MerkleTree`, `EvidenceLedger`, `MerkleTree`, `RollbackManager`, `TimestampQueue`, `OfflineLedger`, `verifySignedTsaReceipt`, `sealTsaWitnessInHelix`, `generateQuantumKeyPair`, `quantumSign` and `quantumVerify`.
- Schema: `AEP-Base-Node/AEP-Registry/schemas/evidence-helix-v1.json`.
- Component id `evidence-ledger` with manifest `AEP-Base-Node/AEP-Registry/components/evidence-ledger.json`.

## Limits

- Base Node's SQLite lattice log (`AEP-Base-Node/AEP-Crate/src/lattice_log.rs` over `aep-action-lattice.db`) remains the single kernel runtime ledger; Evidence Ledger anchors to it in strictly read-only mode.
- Legacy `MerkleTree` and `EvidenceLedger.entries()` retain backward-compatible behavior for existing callers; new callers should use `HelicalEvidenceLedger`, `Rfc6962MerkleTree` and `entriesStrict()`.
- Raw `.tla` placement under `AEP-Components/tla/` awaits operator policy allowlisting for TLA+ module delimiter lines; the TLC-verified specification ships in `docs/EVIDENCE-LEDGER-TLA-MODEL.md`.

## Run and test

```bash
cargo test -p aep-evidence-ledger -p aep-conformance -p aep-end-to-end-run
RUSTFLAGS="-D warnings" cargo clippy -p aep-evidence-ledger --all-targets
npx vitest run AEP-Components/evidence-ledger AEP-Components/proof-bundle AEP-Components/telemetry
```

## Related documents

- [Merkle RFC 6962 format](lib/ledger/merkle/README.md)
- [TLA+ safety and liveness model](docs/EVIDENCE-LEDGER-TLA-MODEL.md)
- [Proof Bundles](../proof-bundle/README.md) and [Telemetry Export](../telemetry/README.md)
- [Intent Ledger](../intent-ledger/README.md) and [AEP Components map](../README.md)
