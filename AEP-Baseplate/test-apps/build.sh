#!/usr/bin/env bash
# Builds the test app hello as a component into the core test fixtures.
# Needs the target wasm32-unknown-unknown of the stable toolchain.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
target="${CARGO_TARGET_DIR:-$root/target}"
cargo +stable build --release --manifest-path "$root/test-apps/hello/Cargo.toml" \
  --target wasm32-unknown-unknown --target-dir "$target/test-apps"
cargo run --quiet --release -p baseplate-componentize -- \
  "$target/test-apps/wasm32-unknown-unknown/release/baseplate_hello.wasm" \
  "$root/wit" \
  "$root/crates/baseplate-core/tests/fixtures/hello.component.wasm"
