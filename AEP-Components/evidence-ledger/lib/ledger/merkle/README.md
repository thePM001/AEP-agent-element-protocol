# AEP RFC 6962 Merkle Audit Records

Extends the AEP 2.9 Coupled Double-Helix Dual-DAG Evidence Ledger with RFC 6962 domain-separated Merkle inclusion and append-only consistency proofs.

## Architecture

Every Strand A `EntryVertex` is hashed with domain separation:
- Empty tree: `SHA-256("")`
- Leaf nodes: `SHA-256(0x00 || leaf_utf8_bytes)`
- Branch nodes: `SHA-256(0x01 || left_32_bytes || right_32_bytes)` split at the largest power of two strictly smaller than the subtree size (zero odd-tail duplication)

## Inclusion and Consistency Proofs

- **Inclusion proof (`merkle-proof`):** proves membership of any leaf at index `i` against a Strand B `merkle_root`.
- **Append-only consistency proof (`consistency-proof`):** proves via RFC 6962 Section 2.1.4.2 that an earlier audited prefix (`old_size`, `old_root`) is an unmodified prefix of a newer frontier (`new_size`, `new_root`).

## Verification CLI

```bash
aep-evidence-ledger verify-helix --dir <dir> --session-id <session>
aep-evidence-ledger merkle-proof --dir <dir> --session-id <session> --index 0
aep-evidence-ledger consistency-proof --dir <dir> --session-id <session> --old-size 2
```

Part of the AEP 2.9 release line.
