#!/usr/bin/env bash
# @PAD: aep-baseplate-build-linux-release-v1
# Builds a bit-for-bit reproducible Linux x86_64 release archive and SHA256SUMS manifest
# for NLA Baseplate from a compiled binary.
set -euo pipefail

BIN_PATH="${1:-}"
OUT_DIR="${2:-}"
ARCHIVE_NAME="${BASEPLATE_ARCHIVE_NAME:-aep-baseplate-linux-x86_64.tar.gz}"

if [ -z "${BIN_PATH}" ] || [ -z "${OUT_DIR}" ]; then
  echo "Usage: $0 <path-to-baseplate-binary> <output-dir>" >&2
  exit 1
fi
if [ ! -x "${BIN_PATH}" ]; then
  echo "DENY on miss: baseplate binary not executable at ${BIN_PATH}" >&2
  exit 1
fi

mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"
STAGE="$(mktemp -d "${TMPDIR:-/tmp}/aep-baseplate-release.XXXXXX")"
trap 'rm -rf "${STAGE}"' EXIT

install -m 0755 "${BIN_PATH}" "${STAGE}/baseplate"
touch -d '@0' "${STAGE}/baseplate"

ARCHIVE_PATH="${OUT_DIR}/${ARCHIVE_NAME}"
(
  cd "${STAGE}"
  tar --sort=name --mtime='@0' --owner=0 --group=0 --numeric-owner -cf - baseplate | gzip -n -9 > "${ARCHIVE_PATH}"
)

ARCHIVE_SHA="$(sha256sum "${ARCHIVE_PATH}" | awk '{print $1}')"
printf '%s  %s\n' "${ARCHIVE_SHA}" "${ARCHIVE_NAME}" > "${OUT_DIR}/SHA256SUMS"
printf 'reproducible_archive=%s sha256=%s\n' "${ARCHIVE_PATH}" "${ARCHIVE_SHA}"
