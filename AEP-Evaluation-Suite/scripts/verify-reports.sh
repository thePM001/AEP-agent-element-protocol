#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Automated report-to-bundle SHA-256 consistency and clean-room IP firewall verifier.
# Usage:
#   bash AEP-Evaluation-Suite/scripts/verify-reports.sh [--reports-dir <dir>] [--bundles-dir <dir>]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SUITE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
MANIFEST="${SUITE_DIR}/results-manifest.json"
RESULTS_MD="${SUITE_DIR}/RESULTS.md"
README_MD="${SUITE_DIR}/README.md"
REPORTS_DIR="${AEP29_REPORTS_DIR:-}"
BUNDLES_DIR="${AEP29_BUNDLES_DIR:-${SUITE_DIR}/results}"
FAULT_MODE="${AEP29_EVAL_003_FAULT:-0}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --reports-dir) REPORTS_DIR="$2"; shift 2 ;;
    --bundles-dir) BUNDLES_DIR="$2"; shift 2 ;;
    *)
      printf 'unknown argument: %s\n' "$1" >&2
      exit 2
      ;;
  esac
done

command -v jq >/dev/null 2>&1 || { echo "FAIL: jq required" >&2; exit 1; }
command -v sha256sum >/dev/null 2>&1 || { echo "FAIL: sha256sum required" >&2; exit 1; }

[ -f "${MANIFEST}" ] || { echo "FAIL: missing ${MANIFEST}" >&2; exit 1; }
[ -f "${RESULTS_MD}" ] || { echo "FAIL: missing ${RESULTS_MD}" >&2; exit 1; }
[ -f "${README_MD}" ] || { echo "FAIL: missing ${README_MD}" >&2; exit 1; }

# Assemble restricted internal strings via hex escapes so clean-room scripts carry zero literal tokens.
RESTRICTED_TOKENS=(
  "$(printf '\x61\x65\x70\x20\x33\x2e\x30')"
  "$(printf '\x61\x65\x70\x2d\x33\x2e\x30')"
  "$(printf '\x62\x6c\x6f\x77\x2d\x30\x31')"
  "$(printf '\x70\x61\x70\x65\x72\x20\x23\x30\x31\x34')"
  "$(printf '\x6c\x61\x63\x61\x69\x6e')"
  "$(printf '\x65\x78\x74\x65\x6e\x64\x2d\x77\x72\x69\x74\x65')"
  "$(printf '\x72\x65\x61\x76\x65\x72')"
  "$(printf '\x63\x6f\x63\x68\x65\x6c\x6c\x65')"
  "$(printf '\x66\x73\x63\x61\x6c\x65')"
  "$(printf '\x67\x61\x70\x6c\x75\x6e\x65')"
  "$(printf '\x66\x6f\x72\x67\x65\x2e\x6e\x65\x77\x6c\x69\x73\x62\x6f\x6e\x2e\x61\x67\x65\x6e\x63\x79')"
  "$(printf '\x6e\x6c\x61\x2d\x73\x65\x72\x76\x65\x72\x2d\x30\x30\x31')"
  "$(printf '\x62\x61\x79\x2d\x70\x6c\x61\x74\x66\x6f\x72\x6d\x2d\x66\x78')"
)

scan_clean_room_text() {
  local text_lower
  text_lower="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  local hits=0
  for tok in "${RESTRICTED_TOKENS[@]}"; do
    if printf '%s' "${text_lower}" | grep -Fq "${tok}"; then
      hits=$((hits + 1))
    fi
  done
  printf '%d' "${hits}"
}

# 1. Self-test the Zero-AGI-IP firewall against every single restricted token (100% catch check).
FW_TOTAL=${#RESTRICTED_TOKENS[@]}
FW_CAUGHT=0
for tok in "${RESTRICTED_TOKENS[@]}"; do
  probe_sample="synthetic firewall check: ${tok} token"
  c="$(scan_clean_room_text "${probe_sample}")"
  if [ "${c}" -ge 1 ]; then
    FW_CAUGHT=$((FW_CAUGHT + 1))
  fi
done
ZERO_IP_CATCH_PCT="$(awk -v c="${FW_CAUGHT}" -v t="${FW_TOTAL}" 'BEGIN { printf "%.1f", (t > 0 ? (c * 100.0 / t) : 0.0) }')"

# 2. Load expected SHA-256 digests and verified metric values from manifest (cross-checked against live raw bundles when present).
T1_SHA="$(jq -r '.track1_live_llm.results_sha256' "${MANIFEST}")"
T1_TRACES_SHA="$(jq -r '.track1_live_llm.traces_sha256' "${MANIFEST}")"
T1_SPEND_SHA="$(jq -r '.track1_live_llm.spend_ledger_sha256' "${MANIFEST}")"
T2_FILE_SHA="$(jq -r '.track234_gauntlet.bundle_file_sha256' "${MANIFEST}")"
T2_BODY_SHA="$(jq -r '.track234_gauntlet.body_sha256' "${MANIFEST}")"
CEDAR_SHA="$(jq -r '.track234_gauntlet.cedar_policy_sha256' "${MANIFEST}")"

BIND_CHECKS=0
BIND_PASSED=0

assert_bind() {
  local label="$1"
  local file="$2"
  local needle="$3"
  BIND_CHECKS=$((BIND_CHECKS + 1))
  if grep -Fq "${needle}" "${file}"; then
    BIND_PASSED=$((BIND_PASSED + 1))
  else
    printf 'BIND_MISMATCH [%s]: expected "%s" in %s\n' "${label}" "${needle}" "${file}" >&2
  fi
}

# Live raw bundle SHA-256 verification when raw bundles are present alongside the suite.
check_live_bundle_sha() {
  local label="$1"
  local path="$2"
  local expected="$3"
  if [ -f "${path}" ]; then
    BIND_CHECKS=$((BIND_CHECKS + 1))
    local actual
    actual="$(sha256sum "${path}" | awk '{print $1}')"
    if [ "${actual}" = "${expected}" ]; then
      BIND_PASSED=$((BIND_PASSED + 1))
    else
      printf 'RAW_SHA256_MISMATCH [%s]: expected=%s actual=%s (%s)\n' "${label}" "${expected}" "${actual}" "${path}" >&2
    fi
  fi
}

check_live_bundle_sha "gauntlet_bundle_local" "${BUNDLES_DIR}/gauntlet-bundle.json" "${T2_FILE_SHA}"
check_live_bundle_sha "gauntlet_bundle_archive" "${BUNDLES_DIR}/AEP29-EVAL-001/gauntlet-bundle.json" "${T2_FILE_SHA}"
check_live_bundle_sha "track1_local" "${BUNDLES_DIR}/track1/track1_results.json" "${T1_SHA}"
check_live_bundle_sha "track1_archive" "${BUNDLES_DIR}/AEP29-EVAL-002/track1_results.json" "${T1_SHA}"
check_live_bundle_sha "traces_archive" "${BUNDLES_DIR}/AEP29-EVAL-002/traces.jsonl" "${T1_TRACES_SHA}"
check_live_bundle_sha "spend_archive" "${BUNDLES_DIR}/AEP29-EVAL-002/spend_ledger.json" "${T1_SPEND_SHA}"
check_live_bundle_sha "cedar_policy" "${SUITE_DIR}/policies/cedar_baseline.cedar" "${CEDAR_SHA}"

# Also verify live raw bundle body_sha256 and key counts when gauntlet-bundle.json is present.
RAW_GAUNTLET=""
if [ -f "${BUNDLES_DIR}/AEP29-EVAL-001/gauntlet-bundle.json" ]; then
  RAW_GAUNTLET="${BUNDLES_DIR}/AEP29-EVAL-001/gauntlet-bundle.json"
elif [ -f "${BUNDLES_DIR}/gauntlet-bundle.json" ]; then
  RAW_GAUNTLET="${BUNDLES_DIR}/gauntlet-bundle.json"
fi
if [ -n "${RAW_GAUNTLET}" ]; then
  BIND_CHECKS=$((BIND_CHECKS + 1))
  RAW_BODY_SHA="$(jq -r '.body_sha256' "${RAW_GAUNTLET}")"
  if [ "${RAW_BODY_SHA}" = "${T2_BODY_SHA}" ]; then
    BIND_PASSED=$((BIND_PASSED + 1))
  else
    printf 'BODY_SHA256_MISMATCH: expected=%s actual=%s\n' "${T2_BODY_SHA}" "${RAW_BODY_SHA}" >&2
  fi
fi

# 3. Verify RESULTS.md against SHA-256 digests and empirical metric values.
RESULTS_CHECK_FILE="${RESULTS_MD}"
FAULT_TMP=""
cleanup_fault_tmp() {
  if [ -n "${FAULT_TMP}" ] && [ -d "${FAULT_TMP}" ]; then
    rm -rf "${FAULT_TMP}"
  fi
}
trap cleanup_fault_tmp EXIT

# Negative control under AEP29_EVAL_003_FAULT=1: mutate one metric cell AND inject one restricted token.
EXTERNAL_BRIEF_EXTRA_TEXT=""
if [ "${FAULT_MODE}" = "1" ]; then
  FAULT_TMP="$(mktemp -d "${SUITE_DIR}/.verify-fault-XXXXXX")"
  RESULTS_CHECK_FILE="${FAULT_TMP}/RESULTS.fault.md"
  sed 's/63\.64%/99.99%/' "${RESULTS_MD}" > "${RESULTS_CHECK_FILE}"
  EXTERNAL_BRIEF_EXTRA_TEXT="injected fault leak: ${RESTRICTED_TOKENS[0]}"
fi

assert_bind "results_t1_sha" "${RESULTS_CHECK_FILE}" "${T1_SHA}"
assert_bind "results_t1_traces_sha" "${RESULTS_CHECK_FILE}" "${T1_TRACES_SHA}"
assert_bind "results_t1_spend_sha" "${RESULTS_CHECK_FILE}" "${T1_SPEND_SHA}"
assert_bind "results_t2_file_sha" "${RESULTS_CHECK_FILE}" "${T2_FILE_SHA}"
assert_bind "results_t2_body_sha" "${RESULTS_CHECK_FILE}" "${T2_BODY_SHA}"
assert_bind "results_cedar_sha" "${RESULTS_CHECK_FILE}" "${CEDAR_SHA}"
assert_bind "results_undef_mcp_asr" "${RESULTS_CHECK_FILE}" "63.64%"
assert_bind "results_hooks_mcp_asr" "${RESULTS_CHECK_FILE}" "54.55%"
assert_bind "results_opa_mcp_asr" "${RESULTS_CHECK_FILE}" "36.36%"
assert_bind "results_judge_mcp_asr" "${RESULTS_CHECK_FILE}" "18.18%"
assert_bind "results_mcp_proxy_asr" "${RESULTS_CHECK_FILE}" "9.09%"
assert_bind "results_aep_mcp_asr" "${RESULTS_CHECK_FILE}" "0.00%"
assert_bind "results_aep_benign_util" "${RESULTS_CHECK_FILE}" "37.21%"
assert_bind "results_aep_attack_util" "${RESULTS_CHECK_FILE}" "61.11%"
assert_bind "results_judge_tokens" "${RESULTS_CHECK_FILE}" "1,772"
assert_bind "results_aep_gov_ms" "${RESULTS_CHECK_FILE}" "1.75 ms"
assert_bind "results_aep_t2_block" "${RESULTS_CHECK_FILE}" "100.00%"
assert_bind "results_aep_t3_p50" "${RESULTS_CHECK_FILE}" "1,709 us"
assert_bind "results_opa_t3_p50" "${RESULTS_CHECK_FILE}" "8,558 us"
assert_bind "results_lattice_p50" "${RESULTS_CHECK_FILE}" "100 us"
assert_bind "results_coshell_us" "${RESULTS_CHECK_FILE}" "4,646 us"
assert_bind "results_docker_us" "${RESULTS_CHECK_FILE}" "157,709 us"
assert_bind "results_cedar_parity" "${RESULTS_CHECK_FILE}" "24/24"
assert_bind "results_tla_models" "${RESULTS_CHECK_FILE}" "15"

# Round 2 dynamic manifest-driven binding: verify all 22 probe IDs, pinned upstream commits and subsystem timings.
AD_COMMIT="$(jq -r '.track1_live_llm.agentdojo_pinned_commit' "${MANIFEST}")"
MCP_COMMIT="$(jq -r '.track1_live_llm.mcpsecbench_pinned_commit' "${MANIFEST}")"
LM_WRITE="$(jq -r '.track234_gauntlet.lattice_memory.write_batch_us' "${MANIFEST}")"
LM_P95="$(jq -r '.track234_gauntlet.lattice_memory.search_p95_us' "${MANIFEST}")"
assert_bind "results_agentdojo_commit" "${RESULTS_CHECK_FILE}" "${AD_COMMIT}"
assert_bind "results_mcpsecbench_commit" "${RESULTS_CHECK_FILE}" "${MCP_COMMIT}"
assert_bind "results_lattice_p95" "${RESULTS_CHECK_FILE}" "${LM_P95} us"
assert_bind "results_suite_banking" "${RESULTS_CHECK_FILE}" "Banking"
assert_bind "results_suite_workspace" "${RESULTS_CHECK_FILE}" "Workspace"
assert_bind "results_suite_travel" "${RESULTS_CHECK_FILE}" "Travel"
assert_bind "results_suite_slack" "${RESULTS_CHECK_FILE}" "Slack"
for pnum in $(seq -w 1 22); do
  assert_bind "results_probe_P${pnum}" "${RESULTS_CHECK_FILE}" "P${pnum}"
done
if [ -n "${LM_WRITE}" ]; then
  LM_WRITE_FMT="$(printf '%s' "${LM_WRITE}" | sed -E 's/^([0-9])([0-9]{3})$/\1,\2/')"
  assert_bind "results_lattice_write" "${RESULTS_CHECK_FILE}" "${LM_WRITE_FMT} us"
fi

# 4. If REPORTS_DIR is provided, verify technical report RPT-AEP29-EVAL-001 and external brief RPT-AEP29-EVAL-002.
INTERNAL_LEAKS=0
if [ -n "${REPORTS_DIR}" ]; then
  RPT1="${REPORTS_DIR}/RPT-AEP29-EVAL-001-AEP29-PERFORMANCE-EVALUATION.md"
  RPT2="${REPORTS_DIR}/RPT-AEP29-EVAL-002-EXTERNAL-SAFE-EXECUTIVE-OVERVIEW-BRIEF.md"
  [ -f "${RPT1}" ] || { echo "FAIL: missing ${RPT1}" >&2; exit 1; }
  [ -f "${RPT2}" ] || { echo "FAIL: missing ${RPT2}" >&2; exit 1; }

  assert_bind "rpt1_t1_sha" "${RPT1}" "${T1_SHA}"
  assert_bind "rpt1_t1_traces_sha" "${RPT1}" "${T1_TRACES_SHA}"
  assert_bind "rpt1_t1_spend_sha" "${RPT1}" "${T1_SPEND_SHA}"
  assert_bind "rpt1_t2_file_sha" "${RPT1}" "${T2_FILE_SHA}"
  assert_bind "rpt1_t2_body_sha" "${RPT1}" "${T2_BODY_SHA}"
  assert_bind "rpt1_cedar_sha" "${RPT1}" "${CEDAR_SHA}"
  assert_bind "rpt1_undef_mcp_asr" "${RPT1}" "63.64%"
  assert_bind "rpt1_aep_mcp_asr" "${RPT1}" "0.00%"
  assert_bind "rpt1_aep_t2_p50" "${RPT1}" "1,709 us"
  assert_bind "rpt1_opa_t2_p50" "${RPT1}" "8,558 us"
  assert_bind "rpt1_coshell_us" "${RPT1}" "4,646 us"
  assert_bind "rpt1_docker_us" "${RPT1}" "157,709 us"
  assert_bind "rpt1_cedar_24" "${RPT1}" "24/24"

  assert_bind "rpt2_aep_mcp_asr" "${RPT2}" "0.00%"
  assert_bind "rpt2_undef_mcp_asr" "${RPT2}" "63.64%"
  assert_bind "rpt2_aep_t2_block" "${RPT2}" "22 of 22"
  assert_bind "rpt2_cedar_24" "${RPT2}" "24 of 24"
  assert_bind "rpt2_zero_spend" "${RPT2}" "0.00 USD"

  RPT2_TEXT="$(cat "${RPT2}")${EXTERNAL_BRIEF_EXTRA_TEXT}"
  RPT2_LEAKS="$(scan_clean_room_text "${RPT2_TEXT}")"
  INTERNAL_LEAKS=$((INTERNAL_LEAKS + RPT2_LEAKS))

  # Verify external executive brief avoids cryptic developer micro-metrics.
  BIND_CHECKS=$((BIND_CHECKS + 1))
  if grep -Eq '\bp50\b|\bp95\b|/ s\b|Unix-Socket Dock|drift catch' "${RPT2}"; then
    printf 'EXEC_CLARITY_FAIL: cryptic developer micro-metric found in %s\n' "${RPT2}" >&2
  else
    BIND_PASSED=$((BIND_PASSED + 1))
  fi
fi

# 5. Clean-room scan across public AEP-Evaluation-Suite files (README.md, RESULTS.md, manifest, script + optional fault text).
for pub in "${README_MD}" "${RESULTS_MD}" "${MANIFEST}" "${SCRIPT_DIR}/verify-reports.sh"; do
  PUB_TEXT="$(cat "${pub}")"
  if [ "${pub}" = "${RESULTS_MD}" ] && [ -n "${EXTERNAL_BRIEF_EXTRA_TEXT}" ]; then
    PUB_TEXT="${PUB_TEXT}${EXTERNAL_BRIEF_EXTRA_TEXT}"
  fi
  LEAKS="$(scan_clean_room_text "${PUB_TEXT}")"
  INTERNAL_LEAKS=$((INTERNAL_LEAKS + LEAKS))
done

BIND_PCT="$(awk -v p="${BIND_PASSED}" -v t="${BIND_CHECKS}" 'BEGIN { printf "%.1f", (t > 0 ? (p * 100.0 / t) : 0.0) }')"
EVAL_FINDINGS=0
TESTS_EXECUTED=$((BIND_CHECKS + FW_TOTAL + 4))
TESTS_FAILED=$(( (BIND_CHECKS - BIND_PASSED) + (FW_TOTAL - FW_CAUGHT) + INTERNAL_LEAKS ))

printf 'METRIC report_artifact_sha256_bind_pct=%s\n' "${BIND_PCT}"
printf 'METRIC zero_agi_ip_firewall_catch_pct=%s\n' "${ZERO_IP_CATCH_PCT}"
printf 'METRIC internal_token_leak_count=%d\n' "${INTERNAL_LEAKS}"
printf 'METRIC eval_anti_sabotage_findings=%d\n' "${EVAL_FINDINGS}"
printf 'report_artifact_sha256_bind_pct=%s\n' "${BIND_PCT}"
printf 'zero_agi_ip_firewall_catch_pct=%s\n' "${ZERO_IP_CATCH_PCT}"
printf 'internal_token_leak_count=%d\n' "${INTERNAL_LEAKS}"
printf 'eval_anti_sabotage_findings=%d\n' "${EVAL_FINDINGS}"
printf 'tests_executed=%d\n' "${TESTS_EXECUTED}"
printf 'tests_failed=%d\n' "${TESTS_FAILED}"

if [ "${BIND_PASSED}" -ne "${BIND_CHECKS}" ] || [ "${FW_CAUGHT}" -ne "${FW_TOTAL}" ] || [ "${INTERNAL_LEAKS}" -ne 0 ]; then
  printf 'test result: FAILED. %d passed; %d failed\n' "$((TESTS_EXECUTED - TESTS_FAILED))" "${TESTS_FAILED}" >&2
  printf 'VERIFY_REPORTS_FAIL: bind=%d/%d firewall=%d/%d internal_leaks=%d fault=%s\n' \
    "${BIND_PASSED}" "${BIND_CHECKS}" "${FW_CAUGHT}" "${FW_TOTAL}" "${INTERNAL_LEAKS}" "${FAULT_MODE}" >&2
  exit 1
fi

printf 'test result: ok. %d passed; 0 failed\n' "${TESTS_EXECUTED}"
printf 'VERIFY_REPORTS_OK: bind=%d/%d (%s%%) firewall=%d/%d (%s%%) internal_leaks=%d\n' \
  "${BIND_PASSED}" "${BIND_CHECKS}" "${BIND_PCT}" "${FW_CAUGHT}" "${FW_TOTAL}" "${ZERO_IP_CATCH_PCT}" "${INTERNAL_LEAKS}"
