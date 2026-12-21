#!/usr/bin/env bash
# Build, componentize and sign weight-reprogram-mini.nlab for unmodified NLA Baseplate.
# Usage: bash build-nlab.sh [--key <publisher.key>] [--out-dir <dir>]
set -euo pipefail

BUNDLE_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$BUNDLE_DIR/../../.." && pwd)"
BASEPLATE_DIR="$REPO_ROOT/AEP-Baseplate"
TARGET_DIR="${CARGO_TARGET_DIR:-$BASEPLATE_DIR/target}"
OUT_DIR="$BUNDLE_DIR/dist"
USER_KEY=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --key) USER_KEY="${2:-}"; shift 2 ;;
    --out-dir) OUT_DIR="${2:-}"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

mkdir -p "$OUT_DIR"

cargo build --offline --release \
  --manifest-path "$BUNDLE_DIR/Cargo.toml" \
  --target wasm32-unknown-unknown \
  --target-dir "$TARGET_DIR/nlab-weight-reprogram-mini"

COMPONENT_WASM="$TARGET_DIR/nlab-weight-reprogram-mini/weight-reprogram-mini.component.wasm"

cargo run --offline --quiet --release \
  --manifest-path "$BASEPLATE_DIR/Cargo.toml" \
  -p baseplate-componentize -- \
  "$TARGET_DIR/nlab-weight-reprogram-mini/wasm32-unknown-unknown/release/baseplate_weight_reprogram_mini.wasm" \
  "$BASEPLATE_DIR/wit" \
  "$COMPONENT_WASM"

cargo build --offline --release \
  --manifest-path "$BASEPLATE_DIR/Cargo.toml" \
  -p baseplate-cli

BASEPLATE_BIN="$TARGET_DIR/release/baseplate"
TMP_KEY_DIR=""
cleanup() {
  if [[ -n "$TMP_KEY_DIR" && -d "$TMP_KEY_DIR" ]]; then
    rm -rf "$TMP_KEY_DIR"
  fi
}
trap cleanup EXIT

SIGN_KEY="$USER_KEY"
if [[ -z "$SIGN_KEY" ]]; then
  TMP_KEY_DIR="$(mktemp -d)"
  "$BASEPLATE_BIN" keygen "$TMP_KEY_DIR/weight-reprogram-mini"
  SIGN_KEY="$TMP_KEY_DIR/weight-reprogram-mini.key"
  cp "$TMP_KEY_DIR/weight-reprogram-mini.pub" "$OUT_DIR/weight-reprogram-mini.pub"
fi

"$BASEPLATE_BIN" pack \
  --manifest "$BUNDLE_DIR/manifest.toml" \
  --component "$COMPONENT_WASM" \
  --key "$SIGN_KEY" \
  --out "$OUT_DIR/weight-reprogram-mini.nlab"

(cd "$OUT_DIR" && sha256sum weight-reprogram-mini.nlab weight-reprogram-mini.pub > SHA256SUMS 2>/dev/null || sha256sum weight-reprogram-mini.nlab > SHA256SUMS)
echo "Built drop-in NLA Baseplate bundle: $OUT_DIR/weight-reprogram-mini.nlab"
