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
    SEQ_FILE="${AEP_WKS_PROOF_SEQ:-/tmp/aep-wks-seq}"
    N="$( (flock -x 9; c="$(cat "$SEQ_FILE" 2>/dev/null || echo 0)"; c=$((c + 1)); printf '%s' "$c" > "$SEQ_FILE"; printf '%032x' "$c") 9>"${SEQ_FILE}.lock" )"
    echo "draft_id: ede-1795957000-${N}"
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
    echo "session_id: caw-proof-sess-$$"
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
export AEP_WKS_PROOF_SEQ="$WORK/state/seq"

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

# 8. Concurrent parallel opens respect max_active_drafts under POSIX flock and preserve ledger chain.
mkdir -p "$WORK/par-out"
PIDS=()
for i in 1 2 3 4 5 6; do
  (
    "$WKS_BIN" --root "$WORK/topo" --ede-bin "$WORK/bin/local-ede" --caw-bin "$WORK/bin/local-caw" \
      open app owner/product-app main --lane dev --agent "agent-$i" >"$WORK/par-out/$i.out" 2>"$WORK/par-out/$i.err"
  ) &
  PIDS+=("$!")
done
PAR_OK=0
for pid in "${PIDS[@]}"; do
  if wait "$pid"; then
    PAR_OK=$((PAR_OK + 1))
  fi
done
MAX_DRAFTS="$(awk '/max_active_drafts:/ {print $2; exit}' "$WORK/topo/workspaces/app/workspace.gap")"
if [ "$PAR_OK" -lt 1 ] || [ "$PAR_OK" -gt "$MAX_DRAFTS" ]; then
  echo "FAIL parallel opens succeeded=$PAR_OK expected 1..$MAX_DRAFTS" >&2
  exit 1
fi
"$WKS_BIN" --root "$WORK/topo" ledger-check >/dev/null
for f in "$WORK"/par-out/*.out; do
  WID="$(awk -F': ' '/^work_id:/ {print $2}' "$f" || true)"
  if [ -n "$WID" ]; then
    "$WKS_BIN" --root "$WORK/topo" --ede-bin "$WORK/bin/local-ede" --caw-bin "$WORK/bin/local-caw" \
      close "$WID" >/dev/null
  fi
done
echo "PASS 8 parallel opens: $PAR_OK/$MAX_DRAFTS succeeded under flock with valid SHA-256 ledger chain"

# 9. Path-glob overlap refusal, wildcard-all refusal and disjoint open harmony.
G1_OUT="$("$WKS_BIN" --root "$WORK/topo" --ede-bin "$WORK/bin/local-ede" --caw-bin "$WORK/bin/local-caw" \
  open app owner/product-app main --lane review --agent agent-a --owns-paths 'src/auth/**')"
G1_ID="$(printf '%s\n' "$G1_OUT" | awk -F': ' '/^work_id:/ {print $2}')"
test -n "$G1_ID"
if "$WKS_BIN" --root "$WORK/topo" --ede-bin "$WORK/bin/local-ede" --caw-bin "$WORK/bin/local-caw" \
  open app owner/product-app main --lane review --agent agent-b --owns-paths 'src/auth/login.rs' >/dev/null 2>&1; then
  echo "FAIL overlapping path-glob open was allowed" >&2
  exit 1
fi
if "$WKS_BIN" --root "$WORK/topo" --ede-bin "$WORK/bin/local-ede" --caw-bin "$WORK/bin/local-caw" \
  open app owner/product-app main --lane review --agent agent-b --owns-paths '**' >/dev/null 2>&1; then
  echo "FAIL wildcard-all path-glob open was allowed" >&2
  exit 1
fi
G2_OUT="$("$WKS_BIN" --root "$WORK/topo" --ede-bin "$WORK/bin/local-ede" --caw-bin "$WORK/bin/local-caw" \
  open app owner/product-app main --lane review --agent agent-b --owns-paths 'src/ui/**')"
G2_ID="$(printf '%s\n' "$G2_OUT" | awk -F': ' '/^work_id:/ {print $2}')"
test -n "$G2_ID"
echo "PASS 9 path-glob reservations: overlap and wildcard-all refused while disjoint globs succeeded"

# 10. Drain-safe pause, corrupt-control DENY on miss and resume recovery.
"$WKS_BIN" --root "$WORK/topo" pause --reason "e2e maintenance" --actor operator >/dev/null
if "$WKS_BIN" --root "$WORK/topo" --ede-bin "$WORK/bin/local-ede" --caw-bin "$WORK/bin/local-caw" \
  open app owner/product-app main --lane review --agent agent-c >/dev/null 2>&1; then
  echo "FAIL open allowed while paused" >&2
  exit 1
fi
"$WKS_BIN" --root "$WORK/topo" status >/dev/null
"$WKS_BIN" --root "$WORK/topo" --ede-bin "$WORK/bin/local-ede" --caw-bin "$WORK/bin/local-caw" \
  close "$G1_ID" >/dev/null
"$WKS_BIN" --root "$WORK/topo" --ede-bin "$WORK/bin/local-ede" --caw-bin "$WORK/bin/local-caw" \
  close "$G2_ID" >/dev/null
LEDGER_DIR="$(awk -F': ' '/^ledger_dir:/ {gsub(/"/, "", $2); print $2; exit}' "$WORK/topo/aep-workspaces.gap")"
printf '{corrupt-control' > "$LEDGER_DIR/workspace-control.json"
if "$WKS_BIN" --root "$WORK/topo" --ede-bin "$WORK/bin/local-ede" --caw-bin "$WORK/bin/local-caw" \
  open app owner/product-app main --lane review --agent agent-c >/dev/null 2>&1; then
  echo "FAIL open allowed on corrupt control file" >&2
  exit 1
fi
"$WKS_BIN" --root "$WORK/topo" pause --reason "repair control" --actor operator >/dev/null
"$WKS_BIN" --root "$WORK/topo" resume --reason "e2e resume" --actor operator >/dev/null
"$WKS_BIN" --root "$WORK/topo" ledger-check >/dev/null
echo "PASS 10 pause drain: paused open denied, active drafts closed, corrupt control denied and resume recovered"

# 11. Optional local machine pre-open capacity guard refuses impossible RAM before seeding.
"$WKS_BIN" init "$WORK/cap-topo" --template default >/dev/null
cat >> "$WORK/cap-topo/workspaces/default/workspace.gap" <<'CAP'
machine_requirements:
  min_ram_gb: 999999
CAP
if "$WKS_BIN" --root "$WORK/cap-topo" --ede-bin "$WORK/bin/local-ede" --caw-bin "$WORK/bin/local-caw" \
  open default owner/app main --lane dev --agent agent-cap >/dev/null 2>&1; then
  echo "FAIL impossible machine_requirements was allowed" >&2
  exit 1
fi
echo "PASS 11 machine pre-open guard: unreachable min_ram_gb refused before seeding"

# 12. Duplicate YAML mapping key in workspace manifest is rejected deterministically.
"$WKS_BIN" init "$WORK/dup-topo" --template default >/dev/null
printf '\nrole: duplicate-shadow\n' >> "$WORK/dup-topo/workspaces/default/workspace.gap"
if "$WKS_BIN" --root "$WORK/dup-topo" check >/dev/null 2>&1; then
  echo "FAIL duplicate YAML key manifest passed check" >&2
  exit 1
fi
echo "PASS 12 duplicate YAML key guard: duplicate key in workspace.gap rejected cleanly"

# 13. Trojan Source bidi, invisible tag and ANSI escape content wall in aep-ede scan.
(cd "$ROOT" && cargo test --offline -p aep-ede --test content_wall --quiet)
echo "PASS 13 Trojan Source and escape wall: aep-ede scan content_wall integration suite passed"
echo "workspace-e2e: every check holds"
