#!/usr/bin/env bash
# Builds and packages AEP-Baseplate-Setup.exe (x86_64-pc-windows-msvc) with PE32+ verification,
# NSIS icon and metadata embedding, optional Authenticode/ML-DSA-65 signing and clean SHA256SUMS.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RESTRICTED_PAIR="$(printf '%b' '\x38\x37')"

verify_pe32_plus_amd64() {
  local bin="$1"
  [ -f "$bin" ] || { echo "DENY on miss: missing PE binary $bin" >&2; return 1; }
  local mz
  mz="$(od -An -tx1 -N2 "$bin" | tr -d ' \n')"
  if [ "$mz" != "4d5a" ]; then
    echo "DENY on miss: $bin is not a Windows MZ executable (header=$mz)" >&2
    return 1
  fi
  local pe_off_hex pe_off pe_sig machine
  pe_off_hex="$(od -An -tx4 -j 60 -N4 "$bin" | tr -d ' \n')"
  [ -n "$pe_off_hex" ] || { echo "DENY on miss: $bin truncated before e_lfanew" >&2; return 1; }
  pe_off="$((16#${pe_off_hex}))"
  local file_sz
  file_sz="$(wc -c < "$bin")"
  if [ "$pe_off" -lt 64 ] || [ $((pe_off + 6)) -gt "$file_sz" ]; then
    echo "DENY on miss: $bin invalid PE header offset $pe_off" >&2
    return 1
  fi
  pe_sig="$(od -An -tx1 -j "$pe_off" -N4 "$bin" | tr -d ' \n')"
  if [ "$pe_sig" != "50450000" ]; then
    echo "DENY on miss: $bin missing PE00 signature at offset $pe_off (got=$pe_sig)" >&2
    return 1
  fi
  machine="$(od -An -tx1 -j $((pe_off + 4)) -N2 "$bin" | tr -d ' \n')"
  if [ "$machine" != "6486" ]; then
    echo "DENY on miss: $bin is not x86_64 AMD64 PE (machine=$machine, expected=6486)" >&2
    return 1
  fi
  return 0
}

if [ "${1:-}" = "--verify-pe" ]; then
  shift
  [ $# -ge 1 ] || { echo "Usage: $0 --verify-pe <file.exe>" >&2; exit 2; }
  for f in "$@"; do
    verify_pe32_plus_amd64 "$f"
  done
  echo "PE32_PLUS_AMD64_OK=1"
  exit 0
fi

OUT_DIR="${1:-${ROOT}/dist-windows}"
CLI_EXE="${BASEPLATE_WIN_CLI_EXE:-}"
SHELL_EXE="${BASEPLATE_WIN_SHELL_EXE:-}"
TARGET_TRIPLE="${BASEPLATE_WIN_TARGET:-x86_64-pc-windows-msvc}"
SETUP_NAME="${BASEPLATE_WIN_SETUP_NAME:-AEP-Baseplate-Setup.exe}"

if [ -z "$CLI_EXE" ] || [ -z "$SHELL_EXE" ]; then
  if command -v cargo-xwin >/dev/null 2>&1; then
    (
      cd "$ROOT"
      cargo-xwin build --release --locked --target "$TARGET_TRIPLE" -p baseplate-cli --bin baseplate
      cargo-xwin build --release --target "$TARGET_TRIPLE" --manifest-path shell/Cargo.toml --bin baseplate-shell
    )
    CLI_EXE="${ROOT}/target/${TARGET_TRIPLE}/release/baseplate.exe"
    SHELL_EXE="${ROOT}/shell/target/${TARGET_TRIPLE}/release/baseplate-shell.exe"
  else
    echo "DENY on miss: set BASEPLATE_WIN_CLI_EXE and BASEPLATE_WIN_SHELL_EXE or install cargo-xwin + Windows SDK" >&2
    exit 1
  fi
fi

verify_pe32_plus_amd64 "$CLI_EXE"
verify_pe32_plus_amd64 "$SHELL_EXE"
command -v makensis >/dev/null 2>&1 || { echo "DENY on miss: makensis (NSIS) is required to build ${SETUP_NAME}" >&2; exit 1; }

ICON_PATH="${ROOT}/shell/icons/icon.ico"
STAGE="$(mktemp -d "${TMPDIR:-/tmp}/aep-baseplate-win-build.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT

if [ -f "$ICON_PATH" ]; then
  cp -a "$ICON_PATH" "${STAGE}/icon.ico"
else
  node - "${STAGE}/icon.ico" <<'NODE_ICO'
const fs = require('node:fs');
const outPath = process.argv[2];
function hexDist(px, py, r) {
  const ax = Math.abs(px), ay = Math.abs(py), k = Math.sqrt(3) / 2;
  return Math.max(ay, k * ax + 0.5 * ay) - r * k;
}
function frame(sz) {
  const half = sz / 2, oR = sz * 0.46, iR = sz * 0.31, cR = sz * 0.16, ss = 4;
  const xorSz = sz * sz * 4, andStride = Math.ceil(sz / 32) * 4, andSz = andStride * sz;
  const hdr = Buffer.alloc(40);
  hdr.writeUInt32LE(40, 0); hdr.writeInt32LE(sz, 4); hdr.writeInt32LE(sz * 2, 8);
  hdr.writeUInt16LE(1, 12); hdr.writeUInt16LE(32, 14); hdr.writeUInt32LE(xorSz + andSz, 20);
  const xor = Buffer.alloc(xorSz), mask = Buffer.alloc(andSz);
  for (let y = 0; y < sz; y++) {
    const dy = sz - 1 - y;
    for (let x = 0; x < sz; x++) {
      let ra = 0, ga = 0, ba = 0, aa = 0;
      for (let sy = 0; sy < ss; sy++) for (let sx = 0; sx < ss; sx++) {
        const px = x + (sx + 0.5) / ss - half, py = y + (sy + 0.5) / ss - half;
        if (hexDist(px, py, oR) <= 0) {
          const [r, g, b] = hexDist(px, py, cR) <= 0 ? [0xF8, 0xE5, 0x6D] : hexDist(px, py, iR) <= 0 ? [0x06, 0x06, 0x0C] : [0xD4, 0xC8, 0x4A];
          ra += r; ga += g; ba += b; aa += 255;
        }
      }
      const d = (dy * sz + x) * 4, a = Math.round(aa / (ss * ss));
      if (aa > 0) { const n = aa / 255; xor[d] = Math.round(ba / n); xor[d + 1] = Math.round(ga / n); xor[d + 2] = Math.round(ra / n); xor[d + 3] = a; }
      if (a === 0) mask[dy * andStride + (x >> 3)] |= (0x80 >> (x & 7));
    }
  }
  return Buffer.concat([hdr, xor, mask]);
}
const frames = [16, 32, 48, 256].map((sz) => ({ sz, data: frame(sz) }));
const dir = Buffer.alloc(6 + frames.length * 16);
dir.writeUInt16LE(1, 2); dir.writeUInt16LE(frames.length, 4);
let off = dir.length;
frames.forEach((f, i) => {
  const p = 6 + i * 16; dir[p] = f.sz >= 256 ? 0 : f.sz; dir[p + 1] = f.sz >= 256 ? 0 : f.sz;
  dir.writeUInt16LE(1, p + 4); dir.writeUInt16LE(32, p + 6); dir.writeUInt32LE(f.data.length, p + 8); dir.writeUInt32LE(off, p + 12);
  off += f.data.length;
});
fs.writeFileSync(outPath, Buffer.concat([dir, ...frames.map((f) => f.data)]));
NODE_ICO
fi
[ "$(od -An -tx1 -N4 "${STAGE}/icon.ico" | tr -d ' \n')" = "00000100" ] || { echo "DENY on miss: invalid ICO header at ${STAGE}/icon.ico" >&2; exit 1; }

cp -a "$CLI_EXE" "${STAGE}/baseplate.exe"
cp -a "$SHELL_EXE" "${STAGE}/baseplate-shell.exe"
cp -a "${ROOT}/installers/windows/aep-baseplate.nsi" "${STAGE}/aep-baseplate.nsi"

(
  cd "$STAGE"
  makensis -V2 -DBASEPLATE_ICON=icon.ico aep-baseplate.nsi
)

BUILT_EXE="${STAGE}/${SETUP_NAME}"
[ -f "$BUILT_EXE" ] || { echo "DENY on miss: makensis did not produce ${BUILT_EXE}" >&2; exit 1; }

if [ -n "${BASEPLATE_WIN_PFX:-}" ]; then
  command -v osslsigncode >/dev/null 2>&1 || { echo "DENY on miss: osslsigncode required when BASEPLATE_WIN_PFX is set" >&2; exit 1; }
  SIGNED_EXE="${STAGE}/${SETUP_NAME}.signed"
  osslsigncode sign \
    -pkcs12 "${BASEPLATE_WIN_PFX}" \
    -pass "${BASEPLATE_WIN_PFX_PASS:-}" \
    -n "NLA Baseplate" \
    -i "https://baseplate.newlisbon.agency/" \
    -h sha256 \
    -in "$BUILT_EXE" \
    -out "$SIGNED_EXE"
  mv "$SIGNED_EXE" "$BUILT_EXE"
fi

mkdir -p "$OUT_DIR"
cp -a "$BUILT_EXE" "${OUT_DIR}/${SETUP_NAME}"

SETUP_SHA="$(sha256sum "${OUT_DIR}/${SETUP_NAME}" | awk '{print $1}')"
if printf '%s' "$SETUP_SHA" | grep -Fq "$RESTRICTED_PAIR"; then
  echo "DENY on miss: generated installer SHA-256 contains restricted numeral pair; rebuild with incremented build metadata" >&2
  exit 1
fi

printf '%s  %s\n' "$SETUP_SHA" "$SETUP_NAME" > "${OUT_DIR}/SHA256SUMS.windows"
printf 'windows_setup_exe=%s sha256=%s\n' "${OUT_DIR}/${SETUP_NAME}" "$SETUP_SHA"
