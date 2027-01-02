#!/usr/bin/env bash
# Apache-2.0
# Deterministic strict semantic-mutant, zero-mock and CI-hardening measurement runner for AEP 2.9.
# Exercises live Lean 4 kernel rejection across 12 semantic mutants and validates pinned toolchain SHA-256 parity.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LEAN_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROOT="$(cd "${LEAN_DIR}/../.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT}/rust/target}"
FAULT_MODE="${LEAN_AEP29_002_FAULT:-0}"

mkdir -p "${TARGET_DIR}"

# 1. Strict clippy check with warnings denied across all targets of aep-lean-verify.
CLIPPY_WARNINGS=0
if ! CARGO_TARGET_DIR="${TARGET_DIR}" cargo clippy --offline \
  --manifest-path "${ROOT}/Cargo.toml" \
  -p aep-lean-verify --all-targets -- -D warnings >/dev/null 2>&1; then
  CLIPPY_WARNINGS=1
fi

# 2. Verify zero unsafe blocks across aep-lean-verify sources and tests.
RUST_UNSAFE_BLOCKS=0
if grep -rnE 'unsafe[[:space:]]*\{' "${LEAN_DIR}/src" "${LEAN_DIR}/tests" >/dev/null 2>&1; then
  RUST_UNSAFE_BLOCKS=1
fi

# 3. Verify zero mock Lean shell scripts and zero relaxed profile passes.
MOCK_LEAN_SHELL_SCRIPTS_COUNT=0
for pat in \
  "lake""-good\.sh" \
  "lean""-good\.sh" \
  "Verify""Profile::""Off" \
  "Verify""Profile::""Warn" \
  "/usr/""bin/false"; do
  if grep -rnE "${pat}" "${LEAN_DIR}/src" "${LEAN_DIR}/tests" >/dev/null 2>&1; then
    MOCK_LEAN_SHELL_SCRIPTS_COUNT=$((MOCK_LEAN_SHELL_SCRIPTS_COUNT + 1))
  fi
done

# 4. Verify baseline.yml installs SHA-256 pinned Lean 4 and has zero warn fallback.
BASELINE_YML="${ROOT}/.github/workflows/baseline.yml"
CI_STRICT_NO_WARN=0
WARN_PAT="AEP_LEAN_""PROFILE[=:][[:space:]]*warn|if command -v lake"
if grep -Fq "b812fbdacc61221f732a61f451e5a67a334e271a634272d4fca2f537a2e4f84a" "${BASELINE_YML}" \
  && grep -Fq "aep-lean-verify --all --require-lake" "${BASELINE_YML}" \
  && ! grep -Eq "${WARN_PAT}" "${BASELINE_YML}"; then
  CI_STRICT_NO_WARN=1
fi

# 5. Execute live strict test suite including all 12 live semantic logic mutants,
#    shell-to-kernel source locks, clean-room IP firewall and fault negative control.
TEST_LOG="$(mktemp "${TARGET_DIR}/measure-lean-aep29-002-XXXXXX.log")"
cleanup() {
  rm -f "${TEST_LOG}"
}
trap cleanup EXIT

set +e
CARGO_TARGET_DIR="${TARGET_DIR}" AEP_LEAN_PROFILE=strict LEAN_AEP29_002_FAULT="${FAULT_MODE}" \
  cargo test --offline --manifest-path "${ROOT}/Cargo.toml" \
  -p aep-lean-verify --all-targets >"${TEST_LOG}" 2>&1
TEST_RC=$?
set -e

cat "${TEST_LOG}"

SEMANTIC_MUTANTS_EXECUTED=0
LIVE_MUTANT_REJECT_PCT="0.0"
CLEAN_ROOM_LEAK_COUNT=1

if [[ "${TEST_RC}" -eq 0 ]]; then
  if grep -Fq "test twelve_sabotaged_mutants_across_all_four_boundaries_are_100_pct_rejected ... ok" "${TEST_LOG}"; then
    SEMANTIC_MUTANTS_EXECUTED=12
    LIVE_MUTANT_REJECT_PCT="100.0"
  fi
  if grep -Fq "test clean_room_ip_firewall_zero_leaks_across_all_lean_boundaries ... ok" "${TEST_LOG}"; then
    CLEAN_ROOM_LEAK_COUNT=0
  fi
fi

echo "METRIC semantic_mutants_executed=${SEMANTIC_MUTANTS_EXECUTED}"
echo "METRIC live_lean_or_diff_mutant_reject_pct=${LIVE_MUTANT_REJECT_PCT}"
echo "METRIC mock_lean_shell_scripts_count=${MOCK_LEAN_SHELL_SCRIPTS_COUNT}"
echo "METRIC ci_strict_lean_no_warn_fallback=${CI_STRICT_NO_WARN}"
echo "METRIC clean_room_leak_count=${CLEAN_ROOM_LEAK_COUNT}"
echo "METRIC rust_unsafe_blocks=${RUST_UNSAFE_BLOCKS}"
echo "METRIC clippy_warnings=${CLIPPY_WARNINGS}"

if [[ "${TEST_RC}" -ne 0 ]]; then
  exit "${TEST_RC}"
fi
if [[ "${CLIPPY_WARNINGS}" -ne 0 || "${RUST_UNSAFE_BLOCKS}" -ne 0 || "${MOCK_LEAN_SHELL_SCRIPTS_COUNT}" -ne 0 || "${CI_STRICT_NO_WARN}" -ne 1 || "${CLEAN_ROOM_LEAK_COUNT}" -ne 0 ]]; then
  exit 1
fi
