#!/usr/bin/env bash
# Compiles bundles/aep into a WASI component fixture (aep.component.wasm) for signed .nlab packaging.
# Requires target wasm32-unknown-unknown on the stable Rust toolchain.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
OUT_FIXTURE="${1:-$ROOT/crates/baseplate-core/tests/fixtures/aep.component.wasm}"

cargo build --release \
  --manifest-path "$ROOT/bundles/aep/Cargo.toml" \
  --target wasm32-unknown-unknown \
  --target-dir "$TARGET_DIR/bundles-aep"

cargo run --quiet --release \
  --manifest-path "$ROOT/Cargo.toml" \
  -p baseplate-componentize -- \
  "$TARGET_DIR/bundles-aep/wasm32-unknown-unknown/release/baseplate_aep_bundle.wasm" \
  "$ROOT/wit" \
  "$OUT_FIXTURE"

sha256sum "$OUT_FIXTURE"
