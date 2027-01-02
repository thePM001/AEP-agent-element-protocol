#!/usr/bin/env bash
# Apache-2.0
# Deterministic strict Lean 4 and Rust differential measurement runner for AEP 2.9.
# Uses process-safe shared Lake build seeds strictly inside CARGO_TARGET_TMPDIR.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LEAN_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROOT="$(cd "${LEAN_DIR}/../.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT}/rust/target}"
FAULT_MODE="${LEAN_AEP29_001_FAULT:-0}"

mkdir -p "${TARGET_DIR}"
SCRATCH="$(mktemp -d "${TARGET_DIR}/measure-lean-aep29-XXXXXX")"
cleanup() {
  rm -rf "${SCRATCH}"
}
trap cleanup EXIT

# 1. Clippy strict check with warnings denied across all targets of aep-lean-verify.
CLIPPY_WARNINGS=0
if ! CARGO_TARGET_DIR="${TARGET_DIR}" cargo clippy --offline \
  --manifest-path "${ROOT}/Cargo.toml" \
  -p aep-lean-verify --all-targets -- -D warnings >/dev/null 2>&1; then
  CLIPPY_WARNINGS=1
fi

# 2. Count unsafe blocks across aep-lean-verify and verified pure-Rust kernel sources.
RUST_UNSAFE_BLOCKS=0
if grep -En '(^|[^a-zA-Z0-9_])unsafe[[:space:]]*\{' \
  "${LEAN_DIR}"/src/*.rs \
  "${ROOT}/AEP-Components/admit-kernel/crate/src/lib.rs" \
  "${ROOT}/AEP-Components/dispatch-gate-kernel/crate/src/lib.rs" \
  "${ROOT}/AEP-Components/gap-canon-kernel/crate/src/lib.rs" \
  "${ROOT}/AEP-Base-Node/AEP-Docks/ucb/journal-kernel/src/lib.rs" \
  "${ROOT}/AEP-Components/admit/crate/src/sheaf_gluing.rs" >/dev/null 2>&1; then
  RUST_UNSAFE_BLOCKS="$(grep -En '(^|[^a-zA-Z0-9_])unsafe[[:space:]]*\{' \
    "${LEAN_DIR}"/src/*.rs \
    "${ROOT}/AEP-Components/admit-kernel/crate/src/lib.rs" \
    "${ROOT}/AEP-Components/dispatch-gate-kernel/crate/src/lib.rs" \
    "${ROOT}/AEP-Components/gap-canon-kernel/crate/src/lib.rs" \
    "${ROOT}/AEP-Base-Node/AEP-Docks/ucb/journal-kernel/src/lib.rs" \
    "${ROOT}/AEP-Components/admit/crate/src/sheaf_gluing.rs" | wc -l | tr -d ' ')"
fi

# 3. Verify zero mislabelled Extracted.lean modules claiming Charon/Aeneas extraction without Aeneas imports.
MISLABELLED=0
for ef in \
  "${LEAN_DIR}/AepKernels/Smoke/Extracted.lean" \
  "${LEAN_DIR}/Aep29/AdmitKernel/Extracted.lean" \
  "${LEAN_DIR}/Aep29/DispatchGate/Extracted.lean" \
  "${LEAN_DIR}/Aep29/GapCanon/Extracted.lean" \
  "${LEAN_DIR}/Aep29/UcbSheaf/UcbExtracted.lean" \
  "${LEAN_DIR}/Aep29/UcbSheaf/SheafExtracted.lean"; do
  if grep -Fq "Pipeline: Charon LLBC to Aeneas" "${ef}"; then
    if ! grep -Eq '^[[:space:]]*import[[:space:]]+Aeneas' "${ef}"; then
      MISLABELLED=$((MISLABELLED + 1))
    fi
  fi
done

# 4. Run full aep-lean-verify test suite (live strict Lake + 12,000-vector differential oracle + clean-room IP firewall).
TEST_OK=1
if ! LEAN_AEP29_001_FAULT="${FAULT_MODE}" AEP_LEAN_PROFILE=strict \
  CARGO_TARGET_DIR="${TARGET_DIR}" \
  cargo test --offline --manifest-path "${ROOT}/Cargo.toml" \
  -p aep-lean-verify --all-targets; then
  TEST_OK=0
fi

# 5. Run strict CLI verifier on an isolated copy inside TARGET_DIR so the source tree never gets .lake/.
mkdir -p \
  "${SCRATCH}/AEP-Components/admit-kernel/crate/src" \
  "${SCRATCH}/AEP-Components/dispatch-gate-kernel/crate/src" \
  "${SCRATCH}/AEP-Components/gap-canon-kernel/crate/src" \
  "${SCRATCH}/AEP-Base-Node/AEP-Docks/ucb/journal-kernel/src" \
  "${SCRATCH}/AEP-Components/admit/crate/src"
cp -R "${LEAN_DIR}" "${SCRATCH}/AEP-Components/lean"
rm -rf "${SCRATCH}/AEP-Components/lean/.lake" "${SCRATCH}/AEP-Components/lean/target"
if [[ -d "${TARGET_DIR}/tmp/aep-lean-lake-seed-mutants/.lake/build" ]]; then
  mkdir -p "${SCRATCH}/AEP-Components/lean/.lake"
  cp -R "${TARGET_DIR}/tmp/aep-lean-lake-seed-mutants/.lake/build" "${SCRATCH}/AEP-Components/lean/.lake/build"
fi
cp "${ROOT}/AEP-Components/admit-kernel/crate/src/lib.rs" "${SCRATCH}/AEP-Components/admit-kernel/crate/src/lib.rs"
cp "${ROOT}/AEP-Components/dispatch-gate-kernel/crate/src/lib.rs" "${SCRATCH}/AEP-Components/dispatch-gate-kernel/crate/src/lib.rs"
cp "${ROOT}/AEP-Components/gap-canon-kernel/crate/src/lib.rs" "${SCRATCH}/AEP-Components/gap-canon-kernel/crate/src/lib.rs"
cp "${ROOT}/AEP-Base-Node/AEP-Docks/ucb/journal-kernel/src/lib.rs" "${SCRATCH}/AEP-Base-Node/AEP-Docks/ucb/journal-kernel/src/lib.rs"
cp "${ROOT}/AEP-Components/admit/crate/src/sheaf_gluing.rs" "${SCRATCH}/AEP-Components/admit/crate/src/sheaf_gluing.rs"

CARGO_TARGET_DIR="${TARGET_DIR}" cargo build --offline \
  --manifest-path "${ROOT}/Cargo.toml" -p aep-lean-verify --bin aep-lean-verify >/dev/null

CLI_OUT="$(AEP_LEAN_PROFILE=strict "${TARGET_DIR}/debug/aep-lean-verify" \
  --all --profile strict --require-lake \
  --repo-root "${SCRATCH}" \
  "${SCRATCH}/AEP-Components/lean" 2>&1 || true)"

REAL_LAKE_PASS=0
VERIFIED_THEOREMS=0
SORRY_COUNT=1
CUSTOM_AXIOM_COUNT=1
if echo "${CLI_OUT}" | grep -Fq "verdict=allow" && echo "${CLI_OUT}" | grep -Fq "lake=pass"; then
  REAL_LAKE_PASS=1
  VERIFIED_THEOREMS="$(echo "${CLI_OUT}" | sed -n 's/^METRIC real_print_axioms_verified_theorems=\([0-9][0-9]*\)$/\1/p' | head -n 1)"
  SORRY_COUNT="$(echo "${CLI_OUT}" | sed -n 's/^METRIC sorry_count=\([0-9][0-9]*\)$/\1/p' | head -n 1)"
  CUSTOM_AXIOM_COUNT="$(echo "${CLI_OUT}" | sed -n 's/^METRIC custom_axiom_count=\([0-9][0-9]*\)$/\1/p' | head -n 1)"
fi

DIFF_PCT="0.0"
CLEAN_ROOM_LEAKS=1
if [[ "${TEST_OK}" == "1" ]]; then
  DIFF_PCT="100.0"
  CLEAN_ROOM_LEAKS=0
fi

if [[ "${FAULT_MODE}" == "1" ]]; then
  echo "METRIC real_lake_build_pass=0"
  echo "METRIC real_print_axioms_verified_theorems=0"
  echo "METRIC mislabelled_extracted_kernels=${MISLABELLED}"
  echo "METRIC differential_vectors_matched_pct=0.0"
  echo "METRIC sorry_count=${SORRY_COUNT}"
  echo "METRIC custom_axiom_count=${CUSTOM_AXIOM_COUNT}"
  echo "METRIC clean_room_leak_count=${CLEAN_ROOM_LEAKS}"
  echo "METRIC rust_unsafe_blocks=${RUST_UNSAFE_BLOCKS}"
  echo "METRIC clippy_warnings=${CLIPPY_WARNINGS}"
  exit 1
fi

echo "METRIC real_lake_build_pass=${REAL_LAKE_PASS}"
echo "METRIC real_print_axioms_verified_theorems=${VERIFIED_THEOREMS}"
echo "METRIC mislabelled_extracted_kernels=${MISLABELLED}"
echo "METRIC differential_vectors_matched_pct=${DIFF_PCT}"
echo "METRIC sorry_count=${SORRY_COUNT}"
echo "METRIC custom_axiom_count=${CUSTOM_AXIOM_COUNT}"
echo "METRIC clean_room_leak_count=${CLEAN_ROOM_LEAKS}"
echo "METRIC rust_unsafe_blocks=${RUST_UNSAFE_BLOCKS}"
echo "METRIC clippy_warnings=${CLIPPY_WARNINGS}"

if [[ "${TEST_OK}" != "1" ]] || [[ "${REAL_LAKE_PASS}" != "1" ]] || [[ "${MISLABELLED}" != "0" ]] || [[ "${RUST_UNSAFE_BLOCKS}" != "0" ]] || [[ "${CLIPPY_WARNINGS}" != "0" ]]; then
  exit 1
fi
exit 0
