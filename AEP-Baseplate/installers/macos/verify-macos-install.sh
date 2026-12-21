#!/usr/bin/env bash
# Clean-machine macOS verification harness for BASEPLATE-030.
set -euo pipefail

APP_PATH="/Applications/NLA Baseplate.app"
PLIST_PATH="${HOME}/Library/LaunchAgents/agency.newlisbon.baseplate.plist"
DESKTOP_LINK="${HOME}/Desktop/NLA Baseplate.app"

[ -d "${APP_PATH}" ] || { echo "Missing ${APP_PATH}" >&2; exit 1; }
[ -f "${APP_PATH}/Contents/Info.plist" ] || { echo "Missing Info.plist" >&2; exit 1; }
grep -q "agency.newlisbon.nlab" "${APP_PATH}/Contents/Info.plist" || { echo "Missing .nlab UTI" >&2; exit 1; }
[ -f "${PLIST_PATH}" ] || { echo "Missing LaunchAgent ${PLIST_PATH}" >&2; exit 1; }
[ -e "${DESKTOP_LINK}" ] || { echo "Missing Desktop shortcut ${DESKTOP_LINK}" >&2; exit 1; }

echo "BASEPLATE-030 MACOS VERIFY PASS"
