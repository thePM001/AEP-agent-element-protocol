#!/usr/bin/env bash
set -euo pipefail

# Build the three browser-verifiable WebAssembly components (lattice, ucm and
# evidence-ledger), transpile each with `jco` into browser/dist/, emit real
# ML-DSA-65 + RFC 6962 sample fixtures and run the offline network-off test.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$REPO_ROOT"

BASE_TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/rust/target}"
TARGET_DIR="${CARGO_WASM_BROWSER_TARGET_DIR:-$BASE_TARGET_DIR/wasm-browser}"
export CARGO_TARGET_DIR="$TARGET_DIR"

JCO_CMD="${JCO_BIN:-}"
if [[ -z "$JCO_CMD" ]] && command -v jco >/dev/null 2>&1; then
  JCO_CMD="$(command -v jco)"
elif [[ -z "$JCO_CMD" ]] && [[ -x "$REPO_ROOT/node_modules/.bin/jco" ]]; then
  JCO_CMD="$REPO_ROOT/node_modules/.bin/jco"
elif [[ -z "$JCO_CMD" ]] && [[ -x "${HOME:-}/.local/node_modules/.bin/jco" ]]; then
  JCO_CMD="${HOME}/.local/node_modules/.bin/jco"
fi

if [[ -z "$JCO_CMD" ]]; then
  echo "error: jco not found (set JCO_BIN or install @bytecodealliance/jco)" >&2
  exit 1
fi

cargo build --offline --locked --target wasm32-wasip2 --release \
  -p aep-wasm-lattice \
  -p aep-wasm-ucm \
  -p aep-wasm-evidence-ledger
cargo build --offline --locked -p aep-wasm-differential --bin aep-wasm-differential

WASM_DIR="$TARGET_DIR/wasm32-wasip2/release"
DIST_DIR="$REPO_ROOT/AEP-Components/wasm-components/browser/dist"
rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR"

node "$JCO_CMD" transpile "$WASM_DIR/aep_wasm_lattice.wasm" \
  -o "$DIST_DIR/lattice" --instantiation async --no-wasi-shim --no-typescript -q
node "$JCO_CMD" transpile "$WASM_DIR/aep_wasm_ucm.wasm" \
  -o "$DIST_DIR/ucm" --instantiation async --no-wasi-shim --no-typescript -q
node "$JCO_CMD" transpile "$WASM_DIR/aep_wasm_evidence_ledger.wasm" \
  -o "$DIST_DIR/evidence-ledger" --instantiation async --no-wasi-shim --no-typescript -q

# Remove generated declaration stubs so TypeScript checks only source files.
find "$DIST_DIR" -name "*.d.ts" -delete
find "$DIST_DIR" -type d -name "interfaces" -empty -delete

"$TARGET_DIR/debug/aep-wasm-differential" emit-browser-fixtures \
  --out "$DIST_DIR/fixtures.json"

node "$REPO_ROOT/AEP-Components/wasm-components/browser/verify-offline.mjs" --require-dist
