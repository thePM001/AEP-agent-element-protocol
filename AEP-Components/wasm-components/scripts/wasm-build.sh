#!/usr/bin/env bash
set -euo pipefail

# Build every Tier 1 AEP 2.9 kernel crate and all five WebAssembly components
# (aep:admit, aep:envelope, aep:policy, aep:ucm and aep:lattice @2.9.0) for
# wasm32-wasip2, verify aep-base-node --features wasm-kernel compiles and
# validate component structure plus strict import allowlists.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$REPO_ROOT"

# Isolate Cargo lock and build artifacts under a dedicated wasm-build target dir.
BASE_TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/rust/target}"
TARGET_DIR="${CARGO_WASM_BUILD_TARGET_DIR:-$BASE_TARGET_DIR/wasm-build}"
export CARGO_TARGET_DIR="$TARGET_DIR"

# 1. Verify shared host WIT definitions stay byte-identical across packages.
HOST_WIT="$REPO_ROOT/AEP-Components/wit/host/host.wit"
for pkg in admit envelope ucm lattice; do
  cmp -s "$HOST_WIT" "$REPO_ROOT/AEP-Components/wit/$pkg/deps/aep-host/host.wit" || {
    echo "error: wit/$pkg/deps/aep-host/host.wit drifted from wit/host/host.wit" >&2
    exit 1
  }
done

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
  aep-evidence-ledger
  aep-lattice-crypto
  aep-scanners
  aep-dynaep
)
for crate in "${TIER1_NO_DEFAULT[@]}"; do
  cargo check --offline --locked --target wasm32-wasip2 --lib --no-default-features -p "$crate"
done

# 4. Build all WebAssembly kernel, Evidence Ledger and Rust extension wall components.
cargo build --offline --locked --target wasm32-wasip2 --release \
  -p aep-wasm-admit \
  -p aep-wasm-envelope \
  -p aep-wasm-policy \
  -p aep-wasm-ucm \
  -p aep-wasm-lattice \
  -p aep-wasm-evidence-ledger \
  -p aep-wasm-example-wall-rust

ADMIT_WASM="$TARGET_DIR/wasm32-wasip2/release/aep_wasm_admit.wasm"
ENVELOPE_WASM="$TARGET_DIR/wasm32-wasip2/release/aep_wasm_envelope.wasm"
POLICY_WASM="$TARGET_DIR/wasm32-wasip2/release/aep_wasm_policy.wasm"
UCM_WASM="$TARGET_DIR/wasm32-wasip2/release/aep_wasm_ucm.wasm"
LATTICE_WASM="$TARGET_DIR/wasm32-wasip2/release/aep_wasm_lattice.wasm"
EVIDENCE_WASM="$TARGET_DIR/wasm32-wasip2/release/aep_wasm_evidence_ledger.wasm"
EXT_RUST_WASM="$TARGET_DIR/wasm32-wasip2/release/aep_wasm_example_wall_rust.wasm"
for f in "$ADMIT_WASM" "$ENVELOPE_WASM" "$POLICY_WASM" "$UCM_WASM" "$LATTICE_WASM" "$EVIDENCE_WASM" "$EXT_RUST_WASM"; do
  test -f "$f"
done

# 5. Verify Base Node compiles cleanly with optional feature wasm-kernel.
cargo check --offline --locked -p aep-base-node --features wasm-kernel

# 6. Validate all component binaries, WIT exports and strict import allowlists.
cargo build --offline --locked -p aep-wasm-differential --bin aep-wasm-differential
"$TARGET_DIR/debug/aep-wasm-differential" validate \
  --admit "$ADMIT_WASM" \
  --envelope "$ENVELOPE_WASM" \
  --policy "$POLICY_WASM" \
  --ucm "$UCM_WASM" \
  --lattice "$LATTICE_WASM" \
  --evidence-ledger "$EVIDENCE_WASM"
