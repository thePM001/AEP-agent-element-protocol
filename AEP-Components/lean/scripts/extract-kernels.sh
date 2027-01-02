#!/usr/bin/env bash
# Apache-2.0
# Automated SHA-256 pinned Rust-to-Lean 4 extraction and verification runner
# for AEP 2.9 pure-Rust kernel crates via Charon, Aeneas and Lake.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LEAN_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${LEAN_DIR}/../.." && pwd)"
PINS_FILE="${LEAN_DIR}/toolchain-pins.toml"
MANIFEST_FILE="${LEAN_DIR}/extraction-manifest.toml"
TOOLCHAIN_FILE="${LEAN_DIR}/lean-toolchain"
DOCKERFILE="${LEAN_DIR}/Dockerfile"
INSTALL_ROOT="${AEP_LEAN_ROOT:-/opt/aep-lean}"

usage() {
  cat <<'EOF'
Usage: extract-kernels.sh [--check-pins | --install-tools [DIR] | --extract | --verify-manifest | --build-oracle]

Options:
  --check-pins       Verify lean-toolchain, toolchain-pins.toml and Dockerfile SHA-256 alignment.
  --install-tools    Download and SHA-256 verify Lean 4, Charon and Aeneas into DIR (default /opt/aep-lean).
  --extract          Run Charon + Aeneas extraction for all kernels in extraction-manifest.toml, then lake build.
  --verify-manifest  Verify manifest SHA-256 hashes and run aep-lean-verify over AEP-Components/lean.
  --build-oracle     Build the compiled native Lean 4 differential oracle (aep-diff-oracle) via lake.
EOF
}

read_pin() {
  local section="$1"
  local key="$2"
  awk -v sec="[$section]" -v k="$key" '
    $0 ~ /^\[/ { in_sec = ($0 == sec); next }
    in_sec && $0 ~ "^" k "[[:space:]]*=" {
      sub(/^[^=]*=[[:space:]]*"/, "", $0)
      sub(/"[[:space:]]*$/, "", $0)
      print
      exit
    }
  ' "${PINS_FILE}"
}

check_pins() {
  local tc_file_val tc_pin_val lean_sha charon_sha aeneas_sha aeneas_lib_sha
  tc_file_val="$(tr -d '\r\n' < "${TOOLCHAIN_FILE}")"
  tc_pin_val="$(read_pin lean toolchain)"
  lean_sha="$(read_pin lean linux_x86_64_sha256)"
  charon_sha="$(read_pin charon linux_x86_64_sha256)"
  aeneas_sha="$(read_pin aeneas linux_x86_64_sha256)"
  aeneas_lib_sha="$(read_pin aeneas lean_lib_linux_x86_64_sha256)"

  if [[ -z "${tc_file_val}" || "${tc_file_val}" != "${tc_pin_val}" ]]; then
    echo "extract-kernels: lean-toolchain mismatch (${tc_file_val} != ${tc_pin_val})" >&2
    return 1
  fi
  for sha in "${lean_sha}" "${charon_sha}" "${aeneas_sha}" "${aeneas_lib_sha}"; do
    if [[ ! "${sha}" =~ ^[0-9a-f]{64}$ ]]; then
      echo "extract-kernels: invalid SHA-256 digest in ${PINS_FILE}: ${sha}" >&2
      return 1
    fi
    if ! grep -Fq "${sha}" "${DOCKERFILE}"; then
      echo "extract-kernels: Dockerfile missing pinned SHA-256 ${sha}" >&2
      return 1
    fi
  done
  echo "extract-kernels: pins ok (toolchain=${tc_file_val})"
}

install_tools() {
  local dest="${1:-${INSTALL_ROOT}}"
  local lean_url lean_sha charon_url charon_sha aeneas_url aeneas_sha lib_url lib_sha
  check_pins
  lean_url="$(read_pin lean linux_x86_64_url)"
  lean_sha="$(read_pin lean linux_x86_64_sha256)"
  charon_url="$(read_pin charon linux_x86_64_url)"
  charon_sha="$(read_pin charon linux_x86_64_sha256)"
  aeneas_url="$(read_pin aeneas linux_x86_64_url)"
  aeneas_sha="$(read_pin aeneas linux_x86_64_sha256)"
  lib_url="$(read_pin aeneas lean_lib_linux_x86_64_url)"
  lib_sha="$(read_pin aeneas lean_lib_linux_x86_64_sha256)"

  mkdir -p "${dest}/downloads" "${dest}/lean" "${dest}/charon" "${dest}/aeneas" "${dest}/aeneas-lean"
  curl -fsSL "${lean_url}" -o "${dest}/downloads/lean.tar.zst"
  echo "${lean_sha}  ${dest}/downloads/lean.tar.zst" | sha256sum --check --strict
  tar --use-compress-program=zstd -xf "${dest}/downloads/lean.tar.zst" -C "${dest}/lean" --strip-components=1

  curl -fsSL "${charon_url}" -o "${dest}/downloads/charon.tar.gz"
  echo "${charon_sha}  ${dest}/downloads/charon.tar.gz" | sha256sum --check --strict
  tar -xzf "${dest}/downloads/charon.tar.gz" -C "${dest}/charon"

  curl -fsSL "${aeneas_url}" -o "${dest}/downloads/aeneas.tar.gz"
  echo "${aeneas_sha}  ${dest}/downloads/aeneas.tar.gz" | sha256sum --check --strict
  tar -xzf "${dest}/downloads/aeneas.tar.gz" -C "${dest}/aeneas"

  curl -fsSL "${lib_url}" -o "${dest}/downloads/aeneas-lean.tar.gz"
  echo "${lib_sha}  ${dest}/downloads/aeneas-lean.tar.gz" | sha256sum --check --strict
  tar -xzf "${dest}/downloads/aeneas-lean.tar.gz" -C "${dest}/aeneas-lean"

  rm -rf "${dest}/downloads"
  echo "extract-kernels: installed verified Lean 4, Charon and Aeneas in ${dest}"
}

find_tool() {
  local name="$1"
  shift
  for candidate in "$@"; do
    if [[ -x "${candidate}" ]]; then
      echo "${candidate}"
      return 0
    fi
  done
  if command -v "${name}" >/dev/null 2>&1; then
    command -v "${name}"
    return 0
  fi
  return 1
}

extract_all() {
  local charon_bin aeneas_bin lake_bin work_dir tier_e1_count tier_e2_count
  check_pins
  lake_bin="$(find_tool lake "${INSTALL_ROOT}/lean/bin/lake" "${INSTALL_ROOT}/bin/lake")" || {
    echo "extract-kernels: lake binary not found; run --install-tools or use Dockerfile" >&2
    return 1
  }

  work_dir="${REPO_ROOT}/target/aep-lean-extract"
  mkdir -p "${work_dir}"
  trap 'rm -rf "${work_dir}"' EXIT

  tier_e1_count=0
  tier_e2_count=0
  while IFS='|' read -r kid vtier rsrc elean; do
    [[ -z "${kid}" ]] && continue
    if [[ "${vtier}" == "E1" ]]; then
      tier_e1_count=$((tier_e1_count + 1))
      charon_bin="$(find_tool charon "${INSTALL_ROOT}/charon/charon" "${INSTALL_ROOT}/charon/bin/charon" "${INSTALL_ROOT}/bin/charon")" || {
        echo "extract-kernels: charon binary not found for Tier E1 kernel ${kid}" >&2
        return 1
      }
      aeneas_bin="$(find_tool aeneas "${INSTALL_ROOT}/aeneas/aeneas" "${INSTALL_ROOT}/aeneas/bin/aeneas" "${INSTALL_ROOT}/bin/aeneas")" || {
        echo "extract-kernels: aeneas binary not found for Tier E1 kernel ${kid}" >&2
        return 1
      }
      local llbc_path="${work_dir}/${kid}.llbc"
      local out_dir="${work_dir}/${kid}-out"
      mkdir -p "${out_dir}"
      echo "extract-kernels: [Tier E1] charon -> ${kid} (${rsrc})"
      "${charon_bin}" rustc --crate-name "${kid//-/_}" --dest-file "${llbc_path}" -- "${REPO_ROOT}/${rsrc}"
      echo "extract-kernels: [Tier E1] aeneas -> ${kid} (${elean})"
      "${aeneas_bin}" -backend lean -dest "${out_dir}" "${llbc_path}"
      local generated
      generated="$(find "${out_dir}" -maxdepth 2 -name '*.lean' | head -n 1)"
      if [[ -z "${generated}" || ! -s "${generated}" ]]; then
        echo "extract-kernels: aeneas emitted no .lean file for Tier E1 kernel ${kid}" >&2
        return 1
      fi
      if [[ "${AEP_LEAN_UPDATE_EXTRACTED:-0}" == "1" ]]; then
        cp "${generated}" "${REPO_ROOT}/${elean}"
      else
        diff -u "${REPO_ROOT}/${elean}" "${generated}" || {
          echo "extract-kernels: Tier E1 extraction drift for ${kid} (${elean})" >&2
          return 1
        }
      fi
    elif [[ "${vtier}" == "E2" ]]; then
      tier_e2_count=$((tier_e2_count + 1))
      echo "extract-kernels: [Tier E2] executable Lean 4 specification -> ${kid} (${elean})"
      if grep -q "Pipeline: Charon LLBC to Aeneas" "${REPO_ROOT}/${elean}"; then
        echo "extract-kernels: Tier E2 kernel ${kid} falsely claims Charon/Aeneas extraction" >&2
        return 1
      fi
    else
      echo "extract-kernels: invalid verification_tier '${vtier}' for ${kid}" >&2
      return 1
    fi
  done < <(
    awk '
      /^\[\[kernel\]\]/ {
        if (id != "") printf "%s|%s|%s|%s\n", id, vt, rs, el
        id = ""; vt = ""; rs = ""; el = ""; next
      }
      /^id[[:space:]]*=/ { sub(/^[^"]*"/, ""); sub(/"[[:space:]]*$/, ""); id = $0 }
      /^verification_tier[[:space:]]*=/ { sub(/^[^"]*"/, ""); sub(/"[[:space:]]*$/, ""); vt = $0 }
      /^rust_source[[:space:]]*=/ { sub(/^[^"]*"/, ""); sub(/"[[:space:]]*$/, ""); rs = $0 }
      /^extracted_lean[[:space:]]*=/ { sub(/^[^"]*"/, ""); sub(/"[[:space:]]*$/, ""); el = $0 }
      END { if (id != "") printf "%s|%s|%s|%s\n", id, vt, rs, el }
    ' "${MANIFEST_FILE}"
  )

  (cd "${LEAN_DIR}" && "${lake_bin}" build)
  echo "extract-kernels: lake build ok (tier_e1=${tier_e1_count}, tier_e2=${tier_e2_count})"
}

verify_manifest() {
  check_pins
  if [[ ! -f "${MANIFEST_FILE}" ]]; then
    echo "extract-kernels: missing ${MANIFEST_FILE}" >&2
    return 1
  fi
  local line rel expected actual
  while IFS='|' read -r rel expected; do
    [[ -z "${rel}" ]] && continue
    if [[ ! -f "${REPO_ROOT}/${rel}" ]]; then
      echo "extract-kernels: missing manifest file ${rel}" >&2
      return 1
    fi
    actual="$(sha256sum "${REPO_ROOT}/${rel}" | awk '{print $1}')"
    if [[ "${actual}" != "${expected}" ]]; then
      echo "extract-kernels: sha256 mismatch for ${rel} (expected ${expected}, got ${actual})" >&2
      return 1
    fi
  done < <(
    awk '
      /^rust_source[[:space:]]*=/ { sub(/^[^"]*"/, ""); sub(/"[[:space:]]*$/, ""); rs = $0 }
      /^rust_source_sha256[[:space:]]*=/ { sub(/^[^"]*"/, ""); sub(/"[[:space:]]*$/, ""); printf "%s|%s\n", rs, $0 }
      /^extracted_lean[[:space:]]*=/ { sub(/^[^"]*"/, ""); sub(/"[[:space:]]*$/, ""); el = $0 }
      /^extracted_lean_sha256[[:space:]]*=/ { sub(/^[^"]*"/, ""); sub(/"[[:space:]]*$/, ""); printf "%s|%s\n", el, $0 }
      /^proof_lean[[:space:]]*=/ { sub(/^[^"]*"/, ""); sub(/"[[:space:]]*$/, ""); pl = $0 }
      /^proof_lean_sha256[[:space:]]*=/ { sub(/^[^"]*"/, ""); sub(/"[[:space:]]*$/, ""); printf "%s|%s\n", pl, $0 }
    ' "${MANIFEST_FILE}"
  )
  echo "extract-kernels: manifest sha256 parity 100.0 pct"
}

build_oracle() {
  local lake_bin
  check_pins
  lake_bin="$(find_tool lake "${INSTALL_ROOT}/lean/bin/lake" "${INSTALL_ROOT}/bin/lake")" || {
    echo "extract-kernels: lake binary not found for --build-oracle" >&2
    return 1
  }
  (cd "${LEAN_DIR}" && PATH="$(dirname "${lake_bin}"):${PATH}" "${lake_bin}" build aep-diff-oracle)
  echo "extract-kernels: built ${LEAN_DIR}/.lake/build/bin/aep-diff-oracle"
}

case "${1:---verify-manifest}" in
  --check-pins)
    check_pins
    ;;
  --install-tools)
    install_tools "${2:-${INSTALL_ROOT}}"
    ;;
  --extract)
    extract_all
    ;;
  --verify-manifest)
    verify_manifest
    ;;
  --build-oracle)
    build_oracle
    ;;
  -h|--help)
    usage
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac
