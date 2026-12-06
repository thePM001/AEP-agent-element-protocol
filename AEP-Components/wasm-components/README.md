# AEP WebAssembly Components

Thin WebAssembly Component Model (`wasm32-wasip2`) wrappers over the Tier 1 pure Rust kernel crates of AEP 2.9 plus the Wasmtime differential verification host and Base Node `wasm-kernel` integration.

## Layout

- `AEP-Components/wasm-components/admit/` (`aep-wasm-admit`) - `cdylib` component implementing `aep:admit@2.9.0` over `aep-admit` plus `aep-envelope`.
- `AEP-Components/wasm-components/envelope/` (`aep-wasm-envelope`) - `cdylib` component implementing `aep:envelope@2.9.0` over `aep-envelope` plus `aep-evaluation-chain`.
- `AEP-Components/wasm-components/policy/` (`aep-wasm-policy`) - pure `cdylib` component implementing `aep:policy@2.9.0` over `gap-schema-profile-v13` plus `aep-dynaep` (zero host imports).
- `AEP-Components/wasm-components/ucm/` (`aep-wasm-ucm`) - `cdylib` component implementing `aep:ucm@2.9.0` over `aep-ucm-core` plus `aep-ucm-receipt` plus `aep-ucm-lookup`. Private keys remain strictly in the host via `aep:host/signer`.
- `AEP-Components/wasm-components/lattice/` (`aep-wasm-lattice`) - public-key-only `cdylib` component implementing `aep:lattice@2.9.0` over `aep-lattice-crypto` plus `aep-lattice-channel` via `aep:host/keys`.
- `AEP-Components/wasm-components/example-wall-rust/` (`aep-wasm-example-wall-rust`) - reference Rust custom Admit wall of kind `wasm_extension` implementing `aep:extension-wall@2.9.0`.
- `AEP-Components/wasm-components/example-wall-wat/` - reference second-language WebAssembly Text Format (WAT) custom Admit wall of kind `wasm_extension` with zero imports.
- `AEP-Components/wasm-components/example-wall-js/` - reference JavaScript custom Admit wall of kind `wasm_extension` built via `jco componentize`.
- `AEP-Components/wasm-components/extension-wall-vectors.json` - conformance vectors testing Rust and WAT custom Admit walls in the single Admit pass alongside built-in walls.
- `AEP-Components/wasm-components/evidence-ledger/` (`aep-wasm-evidence-ledger`) - pure `cdylib` component implementing `aep:evidence-ledger@2.9.0` over `aep-evidence-ledger` RFC 6962 Merkle verification (zero host imports).
- `AEP-Components/wasm-components/browser/` - offline browser verifier demo (`index.html`; `verifier.mjs`; `wasi-shim.mjs`; `verify-offline.mjs`) consuming `jco`-transpiled builds of Lattice, UCM and Evidence Ledger with zero server and zero network dependencies.
- `AEP-Components/wasm-components/scripts/wasm-browser-build.sh` - transpiles Lattice, UCM and Evidence Ledger components via `jco` into `browser/dist/`, emits sample ML-DSA-65 plus RFC 6962 fixtures and runs `verify-offline.mjs --require-dist` with network disabled.
- `AEP-Components/wasm-components/differential/` (`aep-wasm-differential`) - deterministic Wasmtime host (NaN canonicalization enabled; threads compiled out; relaxed SIMD disabled) that enforces the strict component import allowlist and proves byte-identical verdicts, deny reports, GAP/dynAEP outcomes, lattice digests and UCM receipt digests between the native Rust kernel and all five WebAssembly components.
- `AEP-Components/wasm-components/scripts/wasm-build.sh` - builds every Tier 1 crate plus all five components for `wasm32-wasip2`, checks `aep-base-node --features wasm-kernel` and validates component structure plus strict import allowlists.
- `AEP-Components/wasm-components/scripts/wasm-differential.sh` - runs the five-component differential suites and the Base Node `wasm-kernel` refusal and conformance tests.

## Determinism and Capability Rules

- Every built component is inspected before instantiation; any import outside the strict allowlist (including any `wasi:filesystem` or `wasi:sockets` import) is refused.
- Under `aep-base-node --features wasm-kernel`, components load from `$AEP_DATA/components/` only after constant-time SHA-256 digest pin verification against `base-node.json` and detached ML-DSA-65 signature verification against `trusted_signing_keys`.
- Wasmtime runs with `cranelift_nan_canonicalization(true)`, `wasm_relaxed_simd(false)`, threads compiled out, fuel metering and memory, table and stack limits from `base-node.json`. Any trap or fuel exhaustion counts as DENY.
- The native Rust kernel remains the default and normative reference.

## Usage

```bash
bash AEP-Components/wasm-components/scripts/wasm-build.sh
bash AEP-Components/wasm-components/scripts/wasm-differential.sh
```
