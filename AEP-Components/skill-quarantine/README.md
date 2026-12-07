# AEP Skill Quarantine (`AEP-Components/skill-quarantine`)

Cryptographic GAP skill, routine template and `wasm_extension` Policy Wall quarantine gate for AEP 2.9 governed by `AEP-Components/gap/policies/reference/ux-skill-quarantine.gap`.

## What it provides

- Quarantines every agent-authored GAP skill, routine template or WASM Policy Wall in status `proposed` locked by its `sha256:` digest.
- Enforces `DENY on miss` on every execution check until an operator signs a `Keep` approval pinning the exact SHA-256 digest.
- Immediately re-quarantines and denies any previously kept artifact if even a single byte changes.
- Purges rejected bytes and logs a signed denial record in the Evidence Ledger (`HelicalLedger`).

## Run and test

```bash
cargo test -p aep-skill-quarantine --offline
```

See [`AEP-User-Experience/docs/AUTONOMOUS-OPERATOR-WORKFLOWS.md`](../../AEP-User-Experience/docs/AUTONOMOUS-OPERATOR-WORKFLOWS.md) for the full architecture and Base Node Hub `/v1/quarantine` API guide.
