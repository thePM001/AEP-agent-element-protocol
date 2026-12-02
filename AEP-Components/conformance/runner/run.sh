#!/usr/bin/env bash
# AEP 2.9 public-tier conformance runner.
# Usage: AEP-Components/conformance/runner/run.sh [repo-root]
#
# Runs every check the manifest lists and fails unless each one ran and passed.
# Checks in the manifest planned list run nowhere and carry no compliance claim.
# Needs cargo and node 22 with npm. The language neutral vectors also run
# here: once against the Rust kernel, which is normative, once through the
# TypeScript helpers and once through the example third-party runner, which
# needs no Rust toolchain.
set -euo pipefail

ROOT="${1:-$(cd "$(dirname "$0")/../../.." && pwd)}"
CONF="$ROOT/AEP-Components/conformance"
MANIFEST="$CONF/tests/manifest.json"
HARNESS="$CONF/harness"
CHECK="$CONF/runner/manifest-check.mjs"
cd "$ROOT"

REPORTS="$(mktemp -d)"
trap 'rm -rf "$REPORTS"' EXIT
: > "$REPORTS/ran.txt"

echo "== AEP 2.9 conformance runner =="
echo "Root: $ROOT"
echo

echo "-- Manifest --"
node "$CHECK" validate "$MANIFEST"
echo "manifest ok"
echo

# The checks run on the release build. AEP_CONFORMANCE_PROFILE may name another cargo
# profile that inherits release, such as release-quick of .cargo/config.toml, which the
# quick check of a draft uses to reuse earlier compile work. The full check and GitHub
# leave it unset and test the release build itself.
PROFILE="${AEP_CONFORMANCE_PROFILE:-release}"
echo "-- Build release binaries (profile $PROFILE) --"
cargo build --profile "$PROFILE" -p aep-base-node -p aep-conformance -p aep-lattice-memory -p aep-ucb
TARGET_DIR="$(cargo metadata --format-version 1 --no-deps \
  | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).target_directory))')"
BIN_DIR="$PROFILE"
if [ "$PROFILE" = "dev" ]; then
  BIN_DIR="debug"
fi
BIN="$TARGET_DIR/$BIN_DIR"
export AEP_LATTICE_LOG_BIN="$BIN/aep-lattice-log"
export AEP_LATTICE_MEMORY_CLI="$BIN/aep-lattice-memory"
echo

echo "-- Kernel checks (aep-conformance) --"
"$BIN/aep-conformance" > "$REPORTS/rust-report.json"
echo

echo "-- cargo test checks --"
while IFS=$'\t' read -r ids args; do
  [ -n "$ids" ] || continue
  echo "$ids: cargo test --profile $PROFILE $args"
  # The manifest holds the argument list, one word per argument.
  read -r -a argv <<< "$args"
  cargo test --profile "$PROFILE" "${argv[@]}"
  echo "$ids" >> "$REPORTS/ran.txt"
done < <(node "$CHECK" cargo-tests "$MANIFEST")
echo

echo "-- node checks --"
while IFS=$'\t' read -r ids file; do
  [ -n "$ids" ] || continue
  echo "$ids: node $file"
  node "$ROOT/$file" "$ROOT"
  echo "$ids" >> "$REPORTS/ran.txt"
done < <(node "$CHECK" node-checks "$MANIFEST")
echo

echo "-- Hostile agent corpus --"
# Each case names one test that replays the attack of a finding. The runner lists one
# cargo run per package and target, each run leaves its output and exit status in the
# report folder and the account step fails unless every case ran its one test to a pass.
# The cases run in the dev profile, which keeps debug assertions and overflow checks on.
# AEP_HOSTILE_PROFILE names another cargo profile.
HOSTILE="$CONF/runner/hostile-corpus.mjs"
HPROF=()
if [ -n "${AEP_HOSTILE_PROFILE:-}" ]; then
  HPROF=(--profile "$AEP_HOSTILE_PROFILE")
fi
while IFS=$'\t' read -r n pkg target tests; do
  [ -n "$n" ] || continue
  read -r -a names <<< "$tests"
  if [ "$target" = "--lib --bins" ]; then
    # A lib test that starts a program of its package needs that program built.
    cargo build -p "$pkg" "${HPROF[@]}" --bins
    target="--lib"
  fi
  echo "run $n: cargo test -p $pkg $target"
  set +e
  cargo test -p "$pkg" "${HPROF[@]}" "$target" -- --exact --test-threads=1 "${names[@]}" \
    > "$REPORTS/hostile-$n.out" 2>&1
  echo "$?" > "$REPORTS/hostile-$n.code"
  set -e
done < <(node "$HOSTILE" runs "$ROOT")
if node "$HOSTILE" account "$ROOT" "$REPORTS"; then
  echo "CC-36" >> "$REPORTS/ran.txt"
else
  for f in "$REPORTS"/hostile-*.out; do
    echo "== $f"
    tail -n 40 "$f"
  done
fi
echo

echo "-- Kernel fixtures for the vitest checks --"
# The operator provision step mints the sign key of the agent the CC-15 frame
# builder signs as. HOME and AEP_DATA stay inside the report folder.
FIXTURES="$REPORTS/fixtures"
mkdir -p "$FIXTURES"
chmod 700 "$FIXTURES"
HOME="$FIXTURES" AEP_DATA="$FIXTURES" "$BIN/aep-base-node" \
  --lattice-db "$FIXTURES/action-lattice.db" \
  --provision-agent-sign-key --agent-id AG-CONF-15 > "$FIXTURES/provision-AG-CONF-15.txt"
export AEP_CONFORMANCE_FIXTURES="$FIXTURES"
echo "provisioned AG-CONF-15 in $FIXTURES"
echo

echo "-- vitest checks and TypeScript vectors --"
if [ ! -x "$HARNESS/node_modules/.bin/vitest" ]; then
  echo "Installing the local harness from its lock file (not a registry distribution)..."
  npm ci --prefix "$HARNESS" --no-audit --no-fund
fi
"$HARNESS/node_modules/.bin/vitest" run --config "$HARNESS/vitest.config.mjs" \
  --reporter=default --reporter=json --outputFile.json="$REPORTS/vitest-report.json"
echo

echo "-- Vectors against the Rust kernel (normative v2 + v1) --"
"$BIN/aep-conformance" vectors "$CONF/vectors/v2" > "$REPORTS/vectors-rust-v2.json"
"$BIN/aep-conformance" vectors "$CONF/vectors/v1" > "$REPORTS/vectors-rust.json"
echo

echo "-- Vectors through the example third-party runner (no Rust, v2 + v1) --"
node "$CONF/vectors/examples/third-party-runner/run-vectors.mjs" \
  --vectors "$CONF/vectors/v2" \
  --require dock-socket,dock-request,dock-answer,dock-deny,mesh-mode
node "$CONF/vectors/examples/third-party-runner/run-vectors.mjs" \
  --vectors "$CONF/vectors/v1" \
  --require dock-socket,dock-request,dock-answer,dock-deny,mesh-mode
echo

echo "-- Accounting --"
node "$CHECK" account "$MANIFEST" "$REPORTS"
echo
echo "== All conformance checks passed =="
