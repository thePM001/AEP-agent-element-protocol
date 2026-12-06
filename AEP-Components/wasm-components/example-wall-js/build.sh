#!/usr/bin/env bash
set -euo pipefail

# Build the example JavaScript custom Admit wall into a WebAssembly component
# implementing aep:extension-wall@2.9.0 using `jco componentize`.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WIT_DIR="$(cd "$SCRIPT_DIR/../../wit/extension-wall" && pwd)"
OUT_FILE="${1:-$SCRIPT_DIR/example_wall_js.wasm}"

JCO_CMD="${JCO_BIN:-}"
if [[ -z "$JCO_CMD" ]] && command -v jco >/dev/null 2>&1; then
  JCO_CMD="$(command -v jco)"
elif [[ -z "$JCO_CMD" ]] && [[ -x "${HOME:-}/.local/node_modules/.bin/jco" ]]; then
  JCO_CMD="${HOME}/.local/node_modules/.bin/jco"
fi

if [[ -z "$JCO_CMD" ]]; then
  echo "error: jco not found on PATH or JCO_BIN; install @bytecodealliance/jco and @bytecodealliance/componentize-js" >&2
  exit 1
fi

mkdir -p "$(dirname "$OUT_FILE")"
node "$JCO_CMD" componentize "$SCRIPT_DIR/wall.js" \
  --wit "$WIT_DIR" \
  --world-name extension-wall \
  --disable all \
  -o "$OUT_FILE"
