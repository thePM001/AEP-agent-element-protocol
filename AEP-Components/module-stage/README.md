# Module Stage

This folder belongs to component 01 (AEP Base Node) and the README of the whole component is `AEP-Base-Node/README.md`.

The crate `aep-module-stage` stages candidate WASM cartridge modules inside an isolated `.staging/` directory, replays each candidate deterministically against Data Dock port 8413 history, requires ML-DSA-65 owner approval and purges archived temporary grants during recovery snapshot restores.

| Path | Role |
|------|------|
| `crate/` | The Rust crate `aep-module-stage` |

Verify this crate from the repository root with `cargo test -p aep-module-stage`.
