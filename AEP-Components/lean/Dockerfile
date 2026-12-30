# Apache-2.0
# Reproducible SHA-256 pinned builder for AEP 2.9 Lean 4, Charon and Aeneas
# formal verification over extracted pure-Rust kernels.

FROM rust:1.85-slim-bookworm

ARG DEBIAN_FRONTEND=noninteractive

ENV LEAN_VERSION="v4.38.0-rc2" \
    LEAN_URL="https://github.com/leanprover/lean4/releases/download/v4.38.0-rc2/lean-4.38.0-rc2-linux.tar.zst" \
    LEAN_SHA256="b812fbdacc61221f732a61f451e5a67a334e271a634272d4fca2f537a2e4f84a" \
    CHARON_VERSION="nightly-2026.12.30" \
    CHARON_URL="https://github.com/AeneasVerif/charon/releases/download/nightly-2026.12.30/charon-linux-x86_64.tar.gz" \
    CHARON_SHA256="eee8a9cf33b29a5ea943491167450025d05529112afec10d3a838ccf05355d95" \
    AENEAS_VERSION="nightly-2026.12.30-f06cd91" \
    AENEAS_URL="https://github.com/AeneasVerif/aeneas/releases/download/nightly-2026.12.30-f06cd91/aeneas-linux-x86_64.tar.gz" \
    AENEAS_SHA256="5039f442ff240f65292db8ffa988defba39cd82ebdbc8c4be488c82816339c08" \
    AENEAS_LEAN_LIB_URL="https://github.com/AeneasVerif/aeneas/releases/download/nightly-2026.12.30-f06cd91/lean-build-aeneas-x86_64-unknown-linux-gnu.tar.gz" \
    AENEAS_LEAN_LIB_SHA256="d49f859f56133624efe90944eeacd82cff5f2468060b8ff6caa1a5d7ff725002" \
    AEP_LEAN_ROOT="/opt/aep-lean"

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      git \
      tar \
      zstd \
      xz-utils \
      libgmp10 \
    && rm -rf /var/lib/apt/lists/*

RUN set -euo pipefail \
    && mkdir -p "${AEP_LEAN_ROOT}/downloads" "${AEP_LEAN_ROOT}/lean" "${AEP_LEAN_ROOT}/charon" "${AEP_LEAN_ROOT}/aeneas" "${AEP_LEAN_ROOT}/aeneas-lean" \
    && curl -fsSL "${LEAN_URL}" -o "${AEP_LEAN_ROOT}/downloads/lean.tar.zst" \
    && echo "${LEAN_SHA256}  ${AEP_LEAN_ROOT}/downloads/lean.tar.zst" | sha256sum --check --strict \
    && tar --use-compress-program=zstd -xf "${AEP_LEAN_ROOT}/downloads/lean.tar.zst" -C "${AEP_LEAN_ROOT}/lean" --strip-components=1 \
    && curl -fsSL "${CHARON_URL}" -o "${AEP_LEAN_ROOT}/downloads/charon.tar.gz" \
    && echo "${CHARON_SHA256}  ${AEP_LEAN_ROOT}/downloads/charon.tar.gz" | sha256sum --check --strict \
    && tar -xzf "${AEP_LEAN_ROOT}/downloads/charon.tar.gz" -C "${AEP_LEAN_ROOT}/charon" \
    && curl -fsSL "${AENEAS_URL}" -o "${AEP_LEAN_ROOT}/downloads/aeneas.tar.gz" \
    && echo "${AENEAS_SHA256}  ${AEP_LEAN_ROOT}/downloads/aeneas.tar.gz" | sha256sum --check --strict \
    && tar -xzf "${AEP_LEAN_ROOT}/downloads/aeneas.tar.gz" -C "${AEP_LEAN_ROOT}/aeneas" \
    && curl -fsSL "${AENEAS_LEAN_LIB_URL}" -o "${AEP_LEAN_ROOT}/downloads/aeneas-lean.tar.gz" \
    && echo "${AENEAS_LEAN_LIB_SHA256}  ${AEP_LEAN_ROOT}/downloads/aeneas-lean.tar.gz" | sha256sum --check --strict \
    && tar -xzf "${AEP_LEAN_ROOT}/downloads/aeneas-lean.tar.gz" -C "${AEP_LEAN_ROOT}/aeneas-lean" \
    && rm -rf "${AEP_LEAN_ROOT}/downloads"

ENV PATH="${AEP_LEAN_ROOT}/lean/bin:${AEP_LEAN_ROOT}/charon/bin:${AEP_LEAN_ROOT}/aeneas/bin:${PATH}" \
    AEP_LEAN_LAKE="${AEP_LEAN_ROOT}/lean/bin/lake" \
    AEP_LEAN_BIN="${AEP_LEAN_ROOT}/lean/bin/lean" \
    AEP_LEAN_PROFILE="strict"

WORKDIR /workspace

CMD ["bash", "AEP-Components/lean/scripts/extract-kernels.sh", "--verify-manifest"]
