#!/usr/bin/env bash
# Instant ML-DSA-65 packer for weight-reprogram-mini.nlab using the shipped WASI component.
# Requires zero Rust compilation when baseplate CLI is already installed.
# Usage: bash pack-nlab.sh [--baseplate <bin>] [--key <publisher.key>] [--out-dir <dir>]
set -euo pipefail

BUNDLE_DIR="$(cd "$(dirname "$0")" && pwd)"
BASEPLATE_BIN="${BASEPLATE_BIN:-$(command -v baseplate || true)}"
OUT_DIR="$BUNDLE_DIR/dist"
USER_KEY=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --baseplate) BASEPLATE_BIN="${2:-}"; shift 2 ;;
    --key) USER_KEY="${2:-}"; shift 2 ;;
    --out-dir) OUT_DIR="${2:-}"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$BASEPLATE_BIN" || ! -x "$BASEPLATE_BIN" ]]; then
  echo "baseplate binary not found; pass --baseplate <path> or install NLA Baseplate first" >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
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
  --component "$BUNDLE_DIR/weight-reprogram-mini.component.wasm" \
  --key "$SIGN_KEY" \
  --out "$OUT_DIR/weight-reprogram-mini.nlab"

(cd "$OUT_DIR" && sha256sum weight-reprogram-mini.nlab weight-reprogram-mini.pub > SHA256SUMS 2>/dev/null || sha256sum weight-reprogram-mini.nlab > SHA256SUMS)
echo "Packed drop-in NLA Baseplate bundle: $OUT_DIR/weight-reprogram-mini.nlab"
