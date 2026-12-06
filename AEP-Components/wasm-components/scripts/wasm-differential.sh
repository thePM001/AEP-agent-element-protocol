#!/usr/bin/env bash
set -euo pipefail

# Build all five AEP 2.9 WebAssembly kernel components and run:
# 1. Byte-for-byte native-vs-Wasmtime differential verification across Admit,
#    Envelope, Policy (GAP v1.3 + dynAEP), UCM and Lattice components.
# 2. Base Node --features wasm-kernel signed/digest-pinned loading, refusal
#    proofs (tampered, unsigned, looping, trapping, extra import), host-only
#    signer isolation and full Admit conformance differential tests.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$REPO_ROOT"

BASE_TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/rust/target}"
TARGET_DIR="${CARGO_WASM_DIFF_TARGET_DIR:-$BASE_TARGET_DIR/wasm-diff}"
export CARGO_TARGET_DIR="$TARGET_DIR"

cargo build --offline --locked --target wasm32-wasip2 --release \
  -p aep-wasm-admit \
  -p aep-wasm-envelope \
  -p aep-wasm-policy \
  -p aep-wasm-ucm \
  -p aep-wasm-lattice \
  -p aep-wasm-evidence-ledger \
  -p aep-wasm-example-wall-rust
cargo build --offline --locked -p aep-wasm-differential --bin aep-wasm-differential

WASM_DIR="$TARGET_DIR/wasm32-wasip2/release"
ADMIT_WASM="$WASM_DIR/aep_wasm_admit.wasm"
ENVELOPE_WASM="$WASM_DIR/aep_wasm_envelope.wasm"
POLICY_WASM="$WASM_DIR/aep_wasm_policy.wasm"
UCM_WASM="$WASM_DIR/aep_wasm_ucm.wasm"
LATTICE_WASM="$WASM_DIR/aep_wasm_lattice.wasm"
EVIDENCE_WASM="$WASM_DIR/aep_wasm_evidence_ledger.wasm"

"$TARGET_DIR/debug/aep-wasm-differential" run \
  --admit "$ADMIT_WASM" \
  --envelope "$ENVELOPE_WASM" \
  --policy "$POLICY_WASM" \
  --ucm "$UCM_WASM" \
  --lattice "$LATTICE_WASM" \
  --evidence-ledger "$EVIDENCE_WASM" \
  --repo-root "$REPO_ROOT"

AEP_WASM_COMPONENTS_DIR="$WASM_DIR" \
  cargo test --offline --locked -p aep-base-node --features wasm-kernel --test wasm_kernel --test wasm_extension_walls

# Verify offline browser demo page and, when jco is available, transpile and run
# the full network-off browser verification suite.
node "$REPO_ROOT/AEP-Components/wasm-components/browser/verify-offline.mjs" --check-static
if [[ -n "${JCO_BIN:-}" ]] || command -v jco >/dev/null 2>&1 || [[ -x "$REPO_ROOT/node_modules/.bin/jco" ]] || [[ -x "${HOME:-}/.local/node_modules/.bin/jco" ]]; then
  CARGO_WASM_BROWSER_TARGET_DIR="$TARGET_DIR" \
    bash "$REPO_ROOT/AEP-Components/wasm-components/scripts/wasm-browser-build.sh"
fi
