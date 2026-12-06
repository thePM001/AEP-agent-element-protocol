# AEP WIT Interfaces

WebAssembly Interface Types (WIT) packages defining the pure Component Model boundaries for AEP 2.9 kernel logic (`wasm32-wasip2`).

## Packages

- `AEP-Components/wit/host/host.wit` (`aep:host@2.9.0`) - shared host capability imports (`clock`; `policy-source`; `signer`; read-only `tzdb`; public-only `keys`). Private keys remain strictly in the host.
- `AEP-Components/wit/admit/world.wit` (`aep:admit@2.9.0`) - collect-all Admit Gate and Unified Validation Envelope evaluation (`judge`; `collect-all`; `check-writing`).
- `AEP-Components/wit/envelope/world.wit` (`aep:envelope@2.9.0`) - Unified Validation Envelope wall collection and 15-row evaluation-chain projection (`collect`).
- `AEP-Components/wit/policy/world.wit` (`aep:policy@2.9.0`) - pure GAP v1.3 profile parsing/validation and dynAEP causal-admit checks (`load-gap`; `dynaep-check`) with zero host imports.
- `AEP-Components/wit/ucm/world.wit` (`aep:ucm@2.9.0`) - Universal Computation Module exact evaluation, receipt verification, explain and System-1 catalog lookup (`eval`; `verify`; `explain`; `lookup`).
- `AEP-Components/wit/lattice/world.wit` (`aep:lattice@2.9.0`) - public-key-only PQ capsule verification, Lattice Channel frame verification, canonical frame digests and detached ML-DSA-65 verification (`verify-capsule`; `verify-frame`; `frame-digest`; `verify-detached`).
- `AEP-Components/wit/extension-wall/world.wit` (`aep:extension-wall@2.9.0`) - builder-supplied custom Admit wall contract for registry entries of kind `wasm_extension` (`evaluate`) with zero host imports.
- `AEP-Components/wit/evidence-ledger/world.wit` (`aep:evidence-ledger@2.9.0`) - pure RFC 6962 Evidence Ledger Merkle root, inclusion proof and consistency proof verifier (`compute-root`; `verify-inclusion`; `verify-consistency`; `verify-bundle`) with zero host imports.

## Capability Rules

- Kernel components import zero `wasi:filesystem` and zero `wasi:sockets` interfaces.
- Private signing keys never cross into a WebAssembly component; receipt signing is requested from the host via `aep:host/signer` and verification keys come strictly as public keys from `aep:host/keys`.
- A deny is returned as a structured value; a component trap or fuel exhaustion is treated as DENY by the host.
- Vendored copies under `wit/{admit,envelope,ucm,lattice}/deps/aep-host/host.wit` remain byte-equal to `wit/host/host.wit` and are checked by `aep-check.mjs` and `wasm-build.sh`.
