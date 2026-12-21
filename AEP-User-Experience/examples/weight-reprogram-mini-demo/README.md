# AEP 2.9 Mini Weightspace Re-Programming Zero-GPU Demo

Runnable offline example walking the full five-verb governed lifecycle (probe, propose, evaluate, commit and rollback) on a synthetic Safetensors checkpoint with zero GPU and zero network access.

## What this example verifies

1. Constructs a local Safetensors checkpoint with an editable layer and frozen embedding weights.
2. Validates an untrusted activation probe under weight_proposer permissions and seals a ProbeReceipt into Evidence Ledger.
3. Applies rank-1 subtract_direction editing bounded by user-configured GAP v1.3 norms and stages an uncompressed rollback journal.
4. Evaluates real CPU matrix-vector projections across target failure channels, holdout channels and safety refusal canaries under weight_verifier permissions.
5. Atomically commits the staged checkpoint under weight_committer permissions, rolls back to exact base SHA-256 bytes (0 bit drift) and verifies the full Evidence Ledger hash chain.
