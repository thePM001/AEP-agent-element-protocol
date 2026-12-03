#!/usr/bin/env bash
set -euo pipefail

# Build the admit and ucm WebAssembly components (when not already present) and run the
# byte-for-byte native-vs-Wasmtime differential verification suite over the Admit
# conformance vectors, Unified Validation Envelope v1 vectors, Writing v2 vectors
# and full UCM conformance + receipt suites.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$REPO_ROOT"

BASE_TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/rust/target}"
TARGET_DIR="${CARGO_WASM_DIFF_TARGET_DIR:-$BASE_TARGET_DIR/wasm-diff}"
export CARGO_TARGET_DIR="$TARGET_DIR"

cargo build --offline --locked --target wasm32-wasip2 --release -p aep-wasm-admit -p aep-wasm-ucm
cargo build --offline --locked -p aep-wasm-differential --bin aep-wasm-differential

ADMIT_WASM="$TARGET_DIR/wasm32-wasip2/release/aep_wasm_admit.wasm"
UCM_WASM="$TARGET_DIR/wasm32-wasip2/release/aep_wasm_ucm.wasm"

"$TARGET_DIR/debug/aep-wasm-differential" run \
  --admit "$ADMIT_WASM" \
  --ucm "$UCM_WASM" \
  --repo-root "$REPO_ROOT"
