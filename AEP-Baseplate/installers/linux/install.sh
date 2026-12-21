#!/bin/sh
# @PAD: aep-baseplate-linux-installer-v2
# Clean-machine POSIX sh Linux installer for NLA Baseplate: self-fetching SHA-256 verified binary,
# systemd user service, Desktop + applications shortcuts, .nlab MIME association and wall verification.
set -eu

PREFIX="${BASEPLATE_PREFIX:-${HOME}/.local/bin}"
BIN_SRC="${1:-}"
RELEASE_BASE_URL="${BASEPLATE_RELEASE_BASE_URL:-https://aep.newlisbon.agency/baseplate}"
RELEASE_DIR="${BASEPLATE_RELEASE_DIR:-}"
ARCHIVE_NAME="${BASEPLATE_ARCHIVE_NAME:-aep-baseplate-linux-x86_64.tar.gz}"
CHECKSUMS_NAME="${BASEPLATE_CHECKSUMS_NAME:-SHA256SUMS}"
MIN_WALLS="${BASEPLATE_VERIFY_WALLS:-15}"

mkdir -p "${PREFIX}"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/aep-baseplate-install.XXXXXX")"
trap 'rm -rf "${WORK}"' EXIT

verify_and_extract_archive() {
  bp_archive_path="$1"
  bp_sums_path="$2"

  [ -f "${bp_archive_path}" ] || { echo "DENY on miss: missing archive ${bp_archive_path}" >&2; exit 1; }
  [ -f "${bp_sums_path}" ] || { echo "DENY on miss: missing checksum manifest ${bp_sums_path}" >&2; exit 1; }

  bp_expected_line="$(grep -E "[[:space:]](\./|\*)?${ARCHIVE_NAME}$" "${bp_sums_path}" | head -n 1 || true)"
  if [ -z "${bp_expected_line}" ]; then
    echo "DENY on miss: no SHA-256 entry for ${ARCHIVE_NAME} in ${bp_sums_path}" >&2
    exit 1
  fi

  bp_expected_hash="$(printf '%s\n' "${bp_expected_line}" | awk '{print $1}')"
  if ! printf '%s' "${bp_expected_hash}" | grep -qE '^[0-9a-f]{64}$'; then
    echo "DENY on miss: malformed SHA-256 digest in ${bp_sums_path}" >&2
    exit 1
  fi

  bp_actual_hash="$(sha256sum "${bp_archive_path}" | awk '{print $1}')"
  if [ "${bp_actual_hash}" != "${bp_expected_hash}" ]; then
    echo "DENY on miss: SHA-256 mismatch for ${ARCHIVE_NAME} (expected ${bp_expected_hash}, got ${bp_actual_hash})" >&2
    exit 1
  fi

  mkdir -p "${WORK}/extract"
  tar -xzf "${bp_archive_path}" -C "${WORK}/extract"
  bp_candidate="${WORK}/extract/baseplate"
  if [ ! -f "${bp_candidate}" ]; then
    bp_candidate="$(find "${WORK}/extract" -maxdepth 3 -type f -name baseplate | head -n 1 || true)"
  fi
  if [ -z "${bp_candidate}" ] || [ ! -f "${bp_candidate}" ]; then
    echo "DENY on miss: archive ${ARCHIVE_NAME} does not contain a baseplate binary" >&2
    exit 1
  fi
  install -m 0755 "${bp_candidate}" "${PREFIX}/baseplate"
}

if [ -n "${BIN_SRC}" ]; then
  if [ ! -x "${BIN_SRC}" ]; then
    echo "DENY on miss: local binary not executable at ${BIN_SRC}" >&2
    exit 1
  fi
  install -m 0755 "${BIN_SRC}" "${PREFIX}/baseplate"
elif [ -n "${RELEASE_DIR}" ]; then
  verify_and_extract_archive "${RELEASE_DIR}/${ARCHIVE_NAME}" "${RELEASE_DIR}/${CHECKSUMS_NAME}"
elif [ ! -x "${PREFIX}/baseplate" ] || [ "${BASEPLATE_FORCE_DOWNLOAD:-0}" = "1" ]; then
  case "${RELEASE_BASE_URL}" in
    https://*) ;;
    http://127.0.0.1:*|http://localhost:*)
      if [ "${BASEPLATE_ALLOW_LOOPBACK_HTTP:-0}" != "1" ]; then
        echo "DENY on miss: refusing non-TLS URL ${RELEASE_BASE_URL}" >&2
        exit 1
      fi
      ;;
    *)
      echo "DENY on miss: refusing non-TLS release URL ${RELEASE_BASE_URL}" >&2
      exit 1
      ;;
  esac
  command -v curl >/dev/null 2>&1 || { echo "DENY on miss: curl is required for release download" >&2; exit 1; }
  curl -fsSL --proto '=https' --tlsv1.2 "${RELEASE_BASE_URL}/${CHECKSUMS_NAME}" -o "${WORK}/${CHECKSUMS_NAME}" 2>/dev/null \
    || { [ "${BASEPLATE_ALLOW_LOOPBACK_HTTP:-0}" = "1" ] && curl -fsSL "${RELEASE_BASE_URL}/${CHECKSUMS_NAME}" -o "${WORK}/${CHECKSUMS_NAME}"; }
  curl -fsSL --proto '=https' --tlsv1.2 "${RELEASE_BASE_URL}/${ARCHIVE_NAME}" -o "${WORK}/${ARCHIVE_NAME}" 2>/dev/null \
    || { [ "${BASEPLATE_ALLOW_LOOPBACK_HTTP:-0}" = "1" ] && curl -fsSL "${RELEASE_BASE_URL}/${ARCHIVE_NAME}" -o "${WORK}/${ARCHIVE_NAME}"; }
  verify_and_extract_archive "${WORK}/${ARCHIVE_NAME}" "${WORK}/${CHECKSUMS_NAME}"
fi

BIN="${PREFIX}/baseplate"
if [ ! -x "${BIN}" ]; then
  echo "DENY on miss: baseplate binary missing at ${BIN}" >&2
  exit 1
fi

# 1. Install systemd user service (aep-baseplate.service)
"${BIN}" service install --platform linux --binary "${BIN}" --user-home "${HOME}"

# 2. Register .nlab MIME association (application/x-aep-baseplate-bundle)
"${BIN}" associate --platform linux --shell-bin "${BIN}" --user-home "${HOME}"

# 3. Create Desktop and Applications shortcuts (aep-baseplate-baseplate.desktop)
"${BIN}" shortcuts sync --platform linux --shell-bin "${BIN}" --user-home "${HOME}"

# 4. Verify armed default Validation Walls on the local Base Node
"${BIN}" verify --walls "${MIN_WALLS}"

if [ "${BASEPLATE_SKIP_SYSTEMCTL:-0}" != "1" ]; then
  if command -v update-mime-database >/dev/null 2>&1; then
    update-mime-database "${HOME}/.local/share/mime" >/dev/null 2>&1 || true
  fi
  if command -v systemctl >/dev/null 2>&1; then
    systemctl --user daemon-reload >/dev/null 2>&1 || true
    systemctl --user enable --now aep-baseplate.service >/dev/null 2>&1 || true
  fi
fi

echo "NLA Baseplate installed and verified at ${BIN}"
