# AEP WebAssembly Components

Thin WebAssembly Component Model (`wasm32-wasip2`) wrappers over the Tier 1 pure Rust kernel crates of AEP 2.9 plus the Wasmtime differential verification host.

## Layout

- `AEP-Components/wasm-components/admit/` (`aep-wasm-admit`) - `cdylib` component implementing `aep:admit@2.9.0` over `aep-admit` plus `aep-envelope`.
- `AEP-Components/wasm-components/ucm/` (`aep-wasm-ucm`) - `cdylib` component implementing `aep:ucm@2.9.0` over `aep-ucm-core` plus `aep-ucm-receipt` plus `aep-ucm-lookup`. Private keys stay in the host via `aep:host/signer`.
- `AEP-Components/wasm-components/differential/` (`aep-wasm-differential`) - deterministic Wasmtime host (NaN canonicalization enabled; threads compiled out; relaxed SIMD disabled) that enforces the strict component import allowlist. It proves byte-identical verdicts plus deny reports plus receipt digests between the native Rust kernel and the WebAssembly components.
- `AEP-Components/wasm-components/scripts/wasm-build.sh` - builds every Tier 1 crate plus both components for `wasm32-wasip2` and verifies component structure plus strict import allowlists.
- `AEP-Components/wasm-components/scripts/wasm-differential.sh` - runs the Admit plus Envelope plus Writing plus UCM differential suites natively and inside Wasmtime.

## Determinism and Capability Rules

- Every built component is inspected before instantiation; any import outside the strict allowlist (including any `wasi:filesystem` or `wasi:sockets` import) is refused.
- Wasmtime runs with `cranelift_nan_canonicalization(true)` plus `wasm_relaxed_simd(false)` plus threads compiled out so verdicts and UCM receipt digests match byte for byte across CPUs.
- The native Rust kernel remains the default and normative reference.

## Usage

```bash
bash AEP-Components/wasm-components/scripts/wasm-build.sh
bash AEP-Components/wasm-components/scripts/wasm-differential.sh
```
