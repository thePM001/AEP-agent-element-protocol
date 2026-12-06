# AEP-NAMESPACE-EXTENSIONS

Unified signed WebAssembly extension contract shared across AEP 2.9 Base Node and AEP 3.0 AX Runspaces.

## Directory layout

```text
AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/
├── README.md
├── aep-extension-loader/          # Signed wasm_extension manifest validator and loader
│   ├── Cargo.toml
│   └── src/lib.rs
└── examples/
    └── ucb-schema-validator/      # Reference deterministic typed UCB schema validator wall
        ├── Cargo.toml
        ├── extension.gaplune
        └── src/lib.rs
```

## Security boundary

Every extension under `AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/` executes inside `aep-wasm-sandbox` (`AEP-Components/wasm/crate`) with bounded linear memory pages plus bounded Wasmtime fuel plus wall-clock epoch interruption. Extensions require an `extension.gaplune` manifest carrying a SHA-256 binary pin and a FIPS 204 ML-DSA-65 detached signature from a registered trusted signer. Unsigned or untrusted or tampered or fuel-exhausting modules hit deterministic DENY on miss.

`AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/` carries zero proprietary AEP 3.0 Runspaces engine code.

## Reference extension

`examples/ucb-schema-validator` compiles to `wasm32-unknown-unknown` with zero external dependencies and exposes:

- `evaluate(verb_code: i32) -> i32` returning `1` for safe zero-shell UCB verb codes (`100` through `103`) and `0` otherwise.
- `reset_envelope()` plus `push_envelope_byte(byte: i32) -> i32` plus `validate_envelope() -> i32` validating bounded `ucb:v1;verb=<name>;scope=<scope>` envelopes.
