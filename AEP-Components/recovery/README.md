# Recovery Engine

Status: normative. Stability: stable.

Violation detection and governed recovery attempts.

- **Component ID:** `recovery`
- **Path:** `recovery/`
- **Manifest:** `AEP-Base-Node/AEP-Registry/components/recovery.json`

Runtime TypeScript code lives in `lib/` and the native Rust deterministic verifiable checkpoint undo crate (`aep-recovery`) lives in `crate/`.

## Deterministic verifiable checkpoint rollback (`aep-recovery`)

`aep-recovery` implements `CheckpointManager` governed by `AEP-Components/gap/policies/reference/ux-checkpoint-rollback.gap` and wired into Base Node Hub `POST /v1/rollback/:seq`:

- Captures sorted SHA-256 workspace manifests linked to the Evidence Ledger (`HelicalLedger`).
- Verifies Evidence Ledger chain continuity, snapshot integrity and unrecorded host drift before restoring exact pre-mutation bytes.
- Preserves append-only ledger history by recording a new signed `ROLLBACK` receipt on every undo.

See [`AEP-User-Experience/docs/AUTONOMOUS-OPERATOR-WORKFLOWS.md`](../../AEP-User-Experience/docs/AUTONOMOUS-OPERATOR-WORKFLOWS.md) for the full guide.

```bash
cargo test -p aep-recovery --offline
```
