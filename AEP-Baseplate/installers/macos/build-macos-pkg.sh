#!/usr/bin/env bash
# Build the macOS NLA Baseplate .pkg installer on macOS.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
STAGE="${ROOT}/target/macos-pkg"
APP_BUNDLE="${STAGE}/payload/Applications/NLA Baseplate.app"

rm -rf "${STAGE}"
mkdir -p "${APP_BUNDLE}/Contents/MacOS" "${APP_BUNDLE}/Contents/Resources" "${STAGE}/scripts"

cp "${ROOT}/installers/macos/Info.plist" "${APP_BUNDLE}/Contents/Info.plist"
cp "${ROOT}/installers/macos/scripts/postinstall" "${STAGE}/scripts/postinstall"
chmod 0755 "${STAGE}/scripts/postinstall"

if [ -x "${ROOT}/target/release/baseplate" ]; then
  cp "${ROOT}/target/release/baseplate" "${APP_BUNDLE}/Contents/MacOS/baseplate"
fi
if [ -x "${ROOT}/shell/target/release/baseplate-shell" ]; then
  cp "${ROOT}/shell/target/release/baseplate-shell" "${APP_BUNDLE}/Contents/MacOS/baseplate-shell"
fi

pkgbuild \
  --root "${STAGE}/payload" \
  --scripts "${STAGE}/scripts" \
  --identifier "agency.newlisbon.baseplate" \
  --version "0.1.0" \
  "${STAGE}/baseplate-app.pkg"

productbuild \
  --distribution "${ROOT}/installers/macos/distribution.xml" \
  --package-path "${STAGE}" \
  "${STAGE}/AEP-Baseplate-0.1.0.pkg"

echo "Built ${STAGE}/AEP-Baseplate-0.1.0.pkg"
