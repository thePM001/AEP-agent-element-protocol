#!/usr/bin/env bash
set -euo pipefail

# Build every Tier 1 AEP 2.9 kernel crate and both WebAssembly components
# (aep:admit@2.9.0 and aep:ucm@2.9.0) for wasm32-wasip2, then validate
# component structure and strict import allowlists.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$REPO_ROOT"

# Isolate Cargo lock and build artifacts under a dedicated wasm-build target dir.
BASE_TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/rust/target}"
TARGET_DIR="${CARGO_WASM_BUILD_TARGET_DIR:-$BASE_TARGET_DIR/wasm-build}"
export CARGO_TARGET_DIR="$TARGET_DIR"

# 1. Verify shared host WIT definitions stay byte-identical across packages.
HOST_WIT="$REPO_ROOT/AEP-Components/wit/host/host.wit"
cmp -s "$HOST_WIT" "$REPO_ROOT/AEP-Components/wit/admit/deps/aep-host/host.wit" || {
  echo "error: wit/admit/deps/aep-host/host.wit drifted from wit/host/host.wit" >&2
  exit 1
}
cmp -s "$HOST_WIT" "$REPO_ROOT/AEP-Components/wit/ucm/deps/aep-host/host.wit" || {
  echo "error: wit/ucm/deps/aep-host/host.wit drifted from wit/host/host.wit" >&2
  exit 1
}

# 2. Build all Tier 1 pure crates for wasm32-wasip2 (default features).
TIER1_PLAIN=(
  aep-kernel-types
  aep-live-entry
  aep-one-live-evaluation
  aep-wall-set-backpressure
  aep-potomitan
  aep-agent-control-hub
  multi-base-node-core
  aep-ucb-perimeter-v1
  aep-dock-request-poison
  aep-dock-post-beat-collect
  aep-egress-address
  aep-envelope-walls
  aep-evaluation-chain
  aep-unbound-field-close
  aep-admit
  aep-admit-live-dock
  aep-admit-writing-walls
  aep-admit-channel-order-walls
  aep-admit-temporal-bounds
  aep-admit-budget-window
  aep-policy-system-admit
  aep-permissions
  aep-graph-engine
  gap-schema-profile-v13
  aep-policy-leftover-skins
  aep-gap
  aep-lattice-channel
  aep-base-node-pulse
  aep-caw-policy
  aep-caw-egress
  aep-tla-verify
  aep-ucm-core
  aep-ucm-receipt
  aep-ucm-lookup
  aep-covenant
  aep-lattice-memory-core
)

PLAIN_ARGS=()
for crate in "${TIER1_PLAIN[@]}"; do
  PLAIN_ARGS+=(-p "$crate")
done
cargo check --offline --locked --target wasm32-wasip2 --lib "${PLAIN_ARGS[@]}"

# 3. Build feature-gated Tier 1 crates without CLI / SQLite features for wasm32-wasip2.
TIER1_NO_DEFAULT=(
  aep-envelope
  aep-lattice-crypto
  aep-scanners
  aep-dynaep
)
for crate in "${TIER1_NO_DEFAULT[@]}"; do
  cargo check --offline --locked --target wasm32-wasip2 --lib --no-default-features -p "$crate"
done

# 4. Build admit and ucm WebAssembly components.
cargo build --offline --locked --target wasm32-wasip2 --release -p aep-wasm-admit -p aep-wasm-ucm

ADMIT_WASM="$TARGET_DIR/wasm32-wasip2/release/aep_wasm_admit.wasm"
UCM_WASM="$TARGET_DIR/wasm32-wasip2/release/aep_wasm_ucm.wasm"
test -f "$ADMIT_WASM"
test -f "$UCM_WASM"

# 5. Validate component binaries, WIT exports and strict import allowlists.
cargo build --offline --locked -p aep-wasm-differential --bin aep-wasm-differential
"$TARGET_DIR/debug/aep-wasm-differential" validate \
  --admit "$ADMIT_WASM" \
  --ucm "$UCM_WASM"
