#!/usr/bin/env bash
# Zero-cost single-command runner for AEP-Evaluation-Suite (Track 2, Cedar Parity, Track 3, Track 4).
# Usage:
#   bash AEP-Evaluation-Suite/scripts/run-gauntlet.sh [--verify-bundle] [--skip-build]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SUITE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${SUITE_DIR}/.." && pwd)"
VERIFY_BUNDLE=0
SKIP_BUILD=0
OUT_BUNDLE="${SUITE_DIR}/results/gauntlet-bundle.json"

for arg in "$@"; do
  case "${arg}" in
    --verify-bundle) VERIFY_BUNDLE=1 ;;
    --skip-build) SKIP_BUILD=1 ;;
    --out=*) OUT_BUNDLE="${arg#--out=}" ;;
    *)
      printf 'unknown argument: %s\n' "${arg}" >&2
      exit 2
      ;;
  esac
done

chmod +x "${SCRIPT_DIR}/contender-pretool-hook.sh"

cd "${REPO_ROOT}"

# Build all required real AEP 2.9 production binaries when missing.
REQUIRED_BINS=(
  aep-base-node
  aep-coshell
  aep-caw
  aep-scanners
  aep-economics
  aep-ucm
  aep-ucb
  aep-ucb-validate
  aep-lattice-memory
  aep-dynaep
  aep-evidence-ledger
  aep-gap
  aep-tla-verify
  aep-admit
)

NEED_AEP_BUILD=0
for b in "${REQUIRED_BINS[@]}"; do
  if [ ! -x "${REPO_ROOT}/rust/target/release/${b}" ]; then
    NEED_AEP_BUILD=1
    break
  fi
done

if [ "${SKIP_BUILD}" -eq 0 ] && [ "${NEED_AEP_BUILD}" -eq 1 ]; then
  cargo build --release --offline \
    -p aep-base-node --bin aep-base-node \
    -p aep-coshell --bin aep-coshell \
    -p aep-caw --bin aep-caw \
    -p aep-scanners --bin aep-scanners \
    -p aep-economics --bin aep-economics \
    -p aep-ucm --bin aep-ucm \
    -p aep-ucb --bin aep-ucb --bin aep-ucb-validate \
    -p aep-lattice-memory --bin aep-lattice-memory \
    -p aep-dynaep --bin aep-dynaep \
    -p aep-evidence-ledger --bin aep-evidence-ledger \
    -p aep-gap --bin aep-gap \
    -p aep-tla-verify --bin aep-tla-verify \
    -p aep-admit --bin aep-admit
fi

if [ ! -f "${SUITE_DIR}/Cargo.lock" ] && [ -f "${REPO_ROOT}/Cargo.lock" ]; then
  cp "${REPO_ROOT}/Cargo.lock" "${SUITE_DIR}/Cargo.lock"
fi

if [ "${SKIP_BUILD}" -eq 0 ]; then
  CARGO_TARGET_DIR="${REPO_ROOT}/rust/target" \
    cargo build --release --offline --manifest-path "${SUITE_DIR}/Cargo.toml"
fi

RUNNER="${REPO_ROOT}/rust/target/release/aep-evaluation-suite"
if [ "${VERIFY_BUNDLE}" -eq 1 ]; then
  CARGO_TARGET_DIR="${REPO_ROOT}/rust/target" \
    cargo test --release --offline --manifest-path "${SUITE_DIR}/Cargo.toml"
  "${RUNNER}" verify-bundle --bundle "${OUT_BUNDLE}" --repo-root "${REPO_ROOT}"
else
  "${RUNNER}" run-gauntlet --repo-root "${REPO_ROOT}" --out "${OUT_BUNDLE}"
fi
