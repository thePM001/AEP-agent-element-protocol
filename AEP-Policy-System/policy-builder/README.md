# Policy Builder

**Policy Builder is a distinct AEP 2.9 component** (Capability 13). Invariant detection from data, Rego rule generation, AI-authored custom WebAssembly Admit wall generation (`wasm_extension`), coverage tracking and spectral impact projection.

- **Implementation:** `policy-builder/lib/`
- **Registry:** `AEP-Base-Node/AEP-Registry/components/policy-builder.json`
- **Depends on:** `schema-builder/` (MLE + spectral analysis)
- **Runtime hook:** `AgentGateway.validatePolicyProposal()`

## Modules

| File | Role |
|------|------|
| `policy-builder.ts` | Orchestrator (`buildPolicy`, `buildWasmWalls`, `buildWasmWallFromSpec`) |
| `invariant-detector.ts` | Domain invariant extraction |
| `rego-generator.ts` | Rego rule proposals from invariants |
| `wasm-wall-generator.ts` | AI-authored `aep:extension-wall@2.9.0` component source, `kind: "wasm_extension"` registry manifest and conformance fixture generation |

## AI-authored custom Admit walls

Operators describe custom policy walls in plain language or GAP invariants rather than hand-writing Rust, WAT or WebAssembly. The Policy Builder (`PolicyBuilder.buildWasmWalls` and `PolicyBuilder.buildWasmWallFromSpec`) generates deterministic, injection-safe `aep:extension-wall@2.9.0` component sources, Base Node `wasm_extension` registry manifests with clamped fuel and memory caps and allow/deny conformance fixtures ready for `jco componentize` and Base Node loading.

## Integration status

The gateway exposes validation APIs and NLA Baseplate exposes custom `wasm_extension` policy wall creation in the Base Node policy wall editor.