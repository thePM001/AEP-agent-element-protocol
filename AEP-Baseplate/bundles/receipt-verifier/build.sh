#!/usr/bin/env bash
# Compiles bundles/receipt-verifier into a WASI component fixture for signed .nlab packaging.
# Requires target wasm32-unknown-unknown on the stable Rust toolchain.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
OUT_FIXTURE="${1:-$ROOT/crates/baseplate-core/tests/fixtures/receipt-verifier.component.wasm}"

cargo build --release \
  --manifest-path "$ROOT/bundles/receipt-verifier/Cargo.toml" \
  --target wasm32-unknown-unknown \
  --target-dir "$TARGET_DIR/bundles-receipt-verifier"

cargo run --quiet --release \
  --manifest-path "$ROOT/Cargo.toml" \
  -p baseplate-componentize -- \
  "$TARGET_DIR/bundles-receipt-verifier/wasm32-unknown-unknown/release/baseplate_receipt_verifier.wasm" \
  "$ROOT/wit" \
  "$OUT_FIXTURE"

sha256sum "$OUT_FIXTURE"
