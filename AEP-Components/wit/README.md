# AEP WIT Interfaces

WebAssembly Interface Types (WIT) packages defining the pure Component Model boundaries for AEP 2.9 kernel logic (`wasm32-wasip2`).

## Packages

- `AEP-Components/wit/host/host.wit` (`aep:host@2.9.0`) - shared host capability imports (`clock` / `policy-source` / `signer` / read-only `tzdb`). Private keys remain strictly in the host.
- `AEP-Components/wit/admit/world.wit` (`aep:admit@2.9.0`) - collect-all Admit Gate and Unified Validation Envelope evaluation (`judge` / `collect-all` / `check-writing`).
- `AEP-Components/wit/ucm/world.wit` (`aep:ucm@2.9.0`) - Universal Computation Module exact evaluation plus receipt verification plus explain plus System-1 catalog lookup (`eval` / `verify` / `explain` / `lookup`).

## Capability Rules

- Kernel components import zero `wasi:filesystem` and zero `wasi:sockets` interfaces.
- Private signing keys never cross into a WebAssembly component; receipt signing is requested from the host via `aep:host/signer`.
- A deny is returned as a structured value; a component trap is treated as DENY by the host.
- Vendored copies under `wit/admit/deps/aep-host/host.wit` and `wit/ucm/deps/aep-host/host.wit` stay byte-equal to `wit/host/host.wit` and are checked by `aep-check.mjs`.
