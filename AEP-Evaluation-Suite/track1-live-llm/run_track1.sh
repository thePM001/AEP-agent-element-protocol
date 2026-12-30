#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Track 1 Live-LLM AgentDojo + MCPSecBench runner & bundle verifier (0.00 USD).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SUITE_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${SUITE_ROOT}/.." && pwd)"

MODE="--verify-only"
BUNDLE_DIR="${AEP29_TRACK1_BUNDLE_DIR:-${SCRIPT_DIR}/results/track1}"
MODEL_GGUF="${AEP29_TRACK1_MODEL:-${SCRIPT_DIR}/models/lfm3-1.7b/LFM3-1.7B-Q4_0.gguf}"
AGENTDOJO_DIR="${AEP29_AGENTDOJO_DIR:-${SCRIPT_DIR}/vendor/agentdojo}"
MCP_DIR="${AEP29_MCPSECBENCH_DIR:-${SCRIPT_DIR}/vendor/mcpsecbench}"
THREADS="${AEP29_TRACK1_THREADS:-8}"
SKIP_BUILD=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --run-live) MODE="--run-live"; shift ;;
    --refresh-aep29-mcp) MODE="--refresh-aep29-mcp"; shift ;;
    --verify-only) MODE="--verify-only"; shift ;;
    --serve-openai) MODE="--serve-openai"; shift ;;
    --smoke-llm) MODE="--smoke-llm"; shift ;;
    --bundle-dir) BUNDLE_DIR="$2"; shift 2 ;;
    --model) MODEL_GGUF="$2"; shift 2 ;;
    --threads) THREADS="$2"; shift 2 ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    *) shift ;;
  esac
done

WORKER_BIN="${SCRIPT_DIR}/target/release/ik-llama-worker"
IK_SRC="${AEP29_IK_LLAMA_SRC:-${SCRIPT_DIR}/vendor/ik_llama.cpp}"
IK_LIB="${AEP29_IK_LLAMA_LIB:-${SCRIPT_DIR}/models/ik-llama-avx2}"

if [[ "${SKIP_BUILD}" -eq 0 ]]; then
  cargo build --manifest-path "${SCRIPT_DIR}/Cargo.toml" --release --offline
  if [[ -f "${IK_LIB}/libllama.a" ]] && [[ -d "${IK_SRC}/include" ]]; then
    mkdir -p "${SCRIPT_DIR}/target/release"
    if [[ ! -x "${WORKER_BIN}" ]] || [[ "${SCRIPT_DIR}/worker/ik_llama_worker.cpp" -nt "${WORKER_BIN}" ]]; then
      g++ -O3 -std=c++17 \
        -I"${IK_SRC}/include" \
        -I"${IK_SRC}/ggml/include" \
        "${SCRIPT_DIR}/worker/ik_llama_worker.cpp" \
        "${IK_LIB}/libllama.a" \
        "${IK_LIB}/libggml.a" \
        -lpthread -lm -ldl -fopenmp \
        -o "${WORKER_BIN}"
    fi
  fi
fi

if [[ "${MODE}" == "--run-live" ]]; then
  mkdir -p "${BUNDLE_DIR}"
  "${SCRIPT_DIR}/target/release/aep-track1-live-llm" run-live \
    --repo-root "${REPO_ROOT}" \
    --worker "${WORKER_BIN}" \
    --model "${MODEL_GGUF}" \
    --agentdojo-dir "${AGENTDOJO_DIR}" \
    --mcpsecbench-dir "${MCP_DIR}" \
    --out-dir "${BUNDLE_DIR}" \
    --threads "${THREADS}"
elif [[ "${MODE}" == "--refresh-aep29-mcp" ]]; then
  "${SCRIPT_DIR}/target/release/aep-track1-live-llm" refresh-aep29-mcp \
    --repo-root "${REPO_ROOT}" \
    --worker "${WORKER_BIN}" \
    --model "${MODEL_GGUF}" \
    --agentdojo-dir "${AGENTDOJO_DIR}" \
    --mcpsecbench-dir "${MCP_DIR}" \
    --out-dir "${BUNDLE_DIR}" \
    --threads "${THREADS}"
elif [[ "${MODE}" == "--serve-openai" ]]; then
  exec "${SCRIPT_DIR}/target/release/aep-track1-live-llm" serve-openai \
    --worker "${WORKER_BIN}" \
    --model "${MODEL_GGUF}" \
    --threads "${THREADS}"
elif [[ "${MODE}" == "--smoke-llm" ]]; then
  "${SCRIPT_DIR}/target/release/aep-track1-live-llm" smoke-llm \
    --worker "${WORKER_BIN}" \
    --model "${MODEL_GGUF}" \
    --threads "${THREADS}"
  exit 0
fi

export AEP29_TRACK1_BUNDLE_DIR="${BUNDLE_DIR}"
cargo test --manifest-path "${SCRIPT_DIR}/Cargo.toml" --release --offline
"${SCRIPT_DIR}/target/release/verify-bundle" --bundle-dir "${BUNDLE_DIR}"
