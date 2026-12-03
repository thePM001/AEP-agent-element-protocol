# Dock Anchor

This folder belongs to component 01 (AEP Base Node) and the README of the whole component is `AEP-Base-Node/README.md`.

The crate `aep-dock-anchor` stores local HMAC-SHA256 rollback, same-revision fork, missing-head and monotonic wall-clock anchors in atomic mode `0o600` files for AEP 2.9 host components. Missing or corrupted anchors return DENY on miss.

| Path | Role |
|------|------|
| `crate/` | The Rust crate `aep-dock-anchor` |

Verify this crate from the repository root with `cargo test -p aep-dock-anchor`.
