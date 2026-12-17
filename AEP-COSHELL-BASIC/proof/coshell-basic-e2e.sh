#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "[coshell-e2e] building aep-coshell..."
cargo build --offline --manifest-path "$ROOT_DIR/Cargo.toml" -p aep-coshell --quiet
if [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "$CARGO_TARGET_DIR/debug/aep-coshell" ]; then
  BIN="$CARGO_TARGET_DIR/debug/aep-coshell"
elif [ -x "$ROOT_DIR/rust/target/debug/aep-coshell" ]; then
  BIN="$ROOT_DIR/rust/target/debug/aep-coshell"
else
  BIN="$ROOT_DIR/target/debug/aep-coshell"
fi

STATE_DIR="$TMP_DIR/state"
WS_CLEAN="$TMP_DIR/ws-clean"
WS_DIRTY="$TMP_DIR/ws-dirty"
mkdir -p "$WS_CLEAN" "$WS_DIRTY/.git"
printf 'clean artifact payload\n' > "$WS_CLEAN/report.txt"

echo "[coshell-e2e] 1. doctor check..."
"$BIN" doctor --state "$STATE_DIR" | grep -q '"scanner_rules_loaded": true'

echo "[coshell-e2e] 2. workspace boundary refuses .git..."
if "$BIN" spawn --state "$STATE_DIR" --cell bad-cell --agent coder-1 --profile restricted --workspace "$WS_DIRTY" 2>/dev/null; then
  echo "FAIL: workspace containing .git was unexpectedly admitted" >&2
  exit 1
fi

echo "[coshell-e2e] 3. spawn clean cell..."
"$BIN" spawn --state "$STATE_DIR" --cell cell-e2e --agent coder-1 --profile restricted --workspace "$WS_CLEAN" --lane dev | grep -q '"phase": "active"'

echo "[coshell-e2e] 4. status check..."
"$BIN" status --state "$STATE_DIR" --cell cell-e2e | grep -q '"cell_id": "cell-e2e"'

echo "[coshell-e2e] 5. dynAEP parent closure refuses deliver before exec..."
if "$BIN" deliver --state "$STATE_DIR" --cell cell-e2e --artifact report.txt --to "$TMP_DIR/out.txt" 2>/dev/null; then
  echo "FAIL: deliver before exec was unexpectedly admitted" >&2
  exit 1
fi

echo "[coshell-e2e] 6. terminate cell cleanly..."
"$BIN" terminate --state "$STATE_DIR" --cell cell-e2e | grep -q '"phase": "terminated"'

echo "[coshell-e2e] 7. verify SHA-256 hash-chained audit log..."
"$BIN" audit-verify --state "$STATE_DIR" --cell cell-e2e | grep -Eq '"verified_entries":[[:space:]]*3'

echo "[coshell-e2e] PASS: all COSHELL Basic e2e checks succeeded"
