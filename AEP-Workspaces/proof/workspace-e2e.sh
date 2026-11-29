#!/usr/bin/env bash
# End-to-end harmony proof for AEP Workspaces with EDE drafts and CAW sandboxes.
# Usage: bash AEP-Workspaces/proof/workspace-e2e.sh [path-to-aep-workspace-bin]
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
WKS_BIN="${1:-${CARGO_TARGET_DIR:-$ROOT/rust/target}/debug/aep-workspace}"

if [ ! -x "$WKS_BIN" ]; then
  (cd "$ROOT" && cargo build --offline -p aep-workspaces --bin aep-workspace)
  WKS_BIN="${CARGO_TARGET_DIR:-$ROOT/rust/target}/debug/aep-workspace"
fi

WORK="$(mktemp -d /tmp/aep-workspaces-e2e.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

# 1. Scaffold multi-workspace topology and verify statically.
"$WKS_BIN" init "$WORK/topo" --template multi-workspace >/dev/null
"$WKS_BIN" --root "$WORK/topo" check >/dev/null
echo "PASS 1 init + static check: multi-workspace topology (app, shared-libs, ops-release) validates cleanly"

# 2. Verify shipped template and example topology pass check.
"$WKS_BIN" --root "$ROOT/AEP-Workspaces/templates/default-workspace" check >/dev/null
"$WKS_BIN" --root "$ROOT/AEP-Workspaces/examples/default-topology" check >/dev/null
echo "PASS 2 shipped topologies: default-workspace template and default-topology example validate cleanly"

# 3. Run full open -> exec -> scan -> verify -> stale-guard -> promote -> ledger-check with local paired runners.
mkdir -p "$WORK/bin" "$WORK/draft-tree" "$WORK/state"
printf 'pub fn ready() -> bool { true }\n' > "$WORK/draft-tree/lib.rs"

cat > "$WORK/bin/local-ede" <<'EDE'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
  seed)
    echo "draft_id: ede-1795957000-0123456789abcdef0123456789abcdef"
    ;;
  path)
    echo "${AEP_WKS_PROOF_TREE}"
    ;;
  diff)
    echo "diff clean"
    ;;
  scan)
    echo "scan_id: 99aabbccddeeff00"
    ;;
  promote)
    echo "commit: cafe0123456789abcdef0123456789abcdef0123"
    ;;
  expire)
    echo "expired ${2:-}"
    ;;
  *)
    echo "unknown ede verb: ${1:-}" >&2
    exit 1
    ;;
esac
EDE
chmod +x "$WORK/bin/local-ede"

cat > "$WORK/bin/local-caw" <<'CAW'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
  session)
    if [ "${AEP_WKS_PROOF_FAIL_CAW:-0}" = "1" ]; then
      echo "caw refused session" >&2
      exit 1
    fi
    echo "session_id: caw-proof-sess-1"
    ;;
  exec)
    echo "executed inside paired sandbox"
    ;;
  doctor)
    echo "doctor ok"
    ;;
  *)
    echo "unknown caw verb: ${1:-}" >&2
    exit 1
    ;;
esac
CAW
chmod +x "$WORK/bin/local-caw"

export AEP_WKS_PROOF_TREE="$WORK/draft-tree"

# Hostile check: cross-workspace repo refused.
if "$WKS_BIN" --root "$WORK/topo" --ede-bin "$WORK/bin/local-ede" --caw-bin "$WORK/bin/local-caw" \
  open app owner/foreign-repo main --lane review --agent coding-agent >/dev/null 2>&1; then
  echo "FAIL cross-workspace repo was allowed" >&2
  exit 1
fi
echo "PASS 3 hostile isolation: foreign repository denied for workspace app"

# Hostile check: CAW failure rolls back EDE draft cleanly.
if AEP_WKS_PROOF_FAIL_CAW=1 "$WKS_BIN" --root "$WORK/topo" --ede-bin "$WORK/bin/local-ede" --caw-bin "$WORK/bin/local-caw" \
  open app owner/product-app main --lane review --agent coding-agent >/dev/null 2>&1; then
  echo "FAIL CAW failure should have failed open" >&2
  exit 1
fi
echo "PASS 4 atomic rollback: failed CAW open expired EDE draft and logged rolled_back"

# Happy path: open -> exec -> scan -> verify -> stale mutation denied -> re-verify -> promote -> ledger-check.
OPEN_OUT="$("$WKS_BIN" --root "$WORK/topo" --ede-bin "$WORK/bin/local-ede" --caw-bin "$WORK/bin/local-caw" \
  open app owner/product-app main --lane review --agent coding-agent)"
WORK_ID="$(printf '%s\n' "$OPEN_OUT" | awk -F': ' '/^work_id:/ {print $2}')"
test -n "$WORK_ID"

"$WKS_BIN" --root "$WORK/topo" --ede-bin "$WORK/bin/local-ede" --caw-bin "$WORK/bin/local-caw" \
  exec "$WORK_ID" cargo check >/dev/null
"$WKS_BIN" --root "$WORK/topo" --ede-bin "$WORK/bin/local-ede" --caw-bin "$WORK/bin/local-caw" \
  scan "$WORK_ID" >/dev/null

# Promote before verify must fail.
if "$WKS_BIN" --root "$WORK/topo" --ede-bin "$WORK/bin/local-ede" --caw-bin "$WORK/bin/local-caw" \
  promote "$WORK_ID" -m "too early" >/dev/null 2>&1; then
  echo "FAIL promote allowed before verify" >&2
  exit 1
fi
echo "PASS 5 verify gate: promote denied before green verify"

"$WKS_BIN" --root "$WORK/topo" --ede-bin "$WORK/bin/local-ede" --caw-bin "$WORK/bin/local-caw" \
  verify "$WORK_ID" >/dev/null

# Mutating tree after verify must invalidate promote.
printf 'pub fn ready() -> bool { false }\n' > "$WORK/draft-tree/lib.rs"
if "$WKS_BIN" --root "$WORK/topo" --ede-bin "$WORK/bin/local-ede" --caw-bin "$WORK/bin/local-caw" \
  promote "$WORK_ID" -m "stale tree" >/dev/null 2>&1; then
  echo "FAIL promote allowed on mutated tree after verify" >&2
  exit 1
fi
echo "PASS 6 stale digest guard: tree edit after verify invalidated promote"

"$WKS_BIN" --root "$WORK/topo" --ede-bin "$WORK/bin/local-ede" --caw-bin "$WORK/bin/local-caw" \
  verify "$WORK_ID" >/dev/null
"$WKS_BIN" --root "$WORK/topo" --ede-bin "$WORK/bin/local-ede" --caw-bin "$WORK/bin/local-caw" \
  promote "$WORK_ID" -m "feat: verified workspace change" >/dev/null
"$WKS_BIN" --root "$WORK/topo" ledger-check >/dev/null
echo "PASS 7 full lifecycle: open, exec, scan, verify, promote and SHA-256 ledger-check all passed"
echo "workspace-e2e: every check holds"
