# 17 / Model Gateway

Status: normative. Stability: stable. Readiness: Active - Hardening (88 % vs plan, verified 01.12.2026).

## What it is

Model Gateway is the governed routing and proxy component for model calls across Anthropic, OpenAI, Ollama and custom OpenAI-compatible endpoints. Every inference request passes pre-call schema validation, Session and KillSwitch guards, GAP policy and Covenant evaluation, collect-all Admit walls, normalized input scanning, economics budget and latency routing, hardened provider dispatch through the Base Node inference dock, collect-all streaming validation with sliding holdback and redacted SHA-256 abort receipts, budgeted soft-violation recovery, exact spend settlement, OTEL telemetry and Evidence Ledger recording.

## Place among the 20

An application, local agent or CAW sandbox hands a model call to `createGovernedModelGateway` (TypeScript) or `aep-model-gateway serve` (Rust local OpenAI/Anthropic-compatible proxy daemon). Before dispatch the gateway consults Admit Gate (04) and Base Node (01), evaluates GAP (06) policies and Covenants, runs Scanners (12) on input and output, wires `AEP-Components/streaming/` with holdback buffering, invokes Economics (14) for budget caps, latency routing and multi-provider fallback and writes redacted audit receipts to Evidence Ledger (09). Outbound provider traffic crosses the Base Node `inference_engine` dock via `AEP-Components/lattice-gated-fetch/` with route-bounded timeouts up to 120 s and SSRF pinning.

## What ships in 2.9

- Dual TypeScript (`lib/`) and pure-Rust workspace crate (`crate/`, binary `aep-model-gateway`) implementations verified against shared cross-language golden conformance vectors (`vectors/model-gateway-vectors.json`).
- Pre-call enforcement of `ModelRequestSchema`, `Session` / `KillSwitch`, `policy.model_gateway` flags and model allowlists (policy dominating caller scan flags), `PolicyEvaluator` capabilities and approval gates (DENY on miss), `CovenantSpec` and collect-all Base Node Admit walls (`lib/adapters/`).
- Wired `AEPStreamValidator` and `StreamMiddleware` (`AEP-Components/streaming/`) running collect-all across all six stream walls with NFKC normalization, sliding `holdbackChars` anti-leak buffering, upstream `AbortController` cancellation, redacted SHA-256 abort receipts and OTEL telemetry across every stream outcome.
- Shared hardened HTTP/SSE core (`lib/providers/http-utils.ts`) across Anthropic, OpenAI, Ollama and Custom adapters enforcing URL scheme, userinfo, TLS, `AEP_ALLOWED_PROVIDER_HOSTS` allowlisting regardless of credential source, protected auth/transport-control header stripping, caller metadata propagation, external `AbortSignal` forwarding and real stream token usage capture.
- Route-bounded outbound inference timeouts up to 120 s in `AEP-Components/lattice-gated-fetch` and Base Node `docking/outbound.rs` (preserving 8 s defaults for generic HTTP routes).
- Budgeted multi-attempt recovery honoring `enabled` and `maxAttempts`, exact spend settlement on governed output blocks without penalizing healthy providers, repaired `BalanceEngine` `"balanced-latency"` and `"model-latency"` selection, automatic healthy multi-provider fallback via `ModelMapper` and `FallbackManager` and governed parallel dispatch (`race`, `hedged` and `consensus` in `lib/router.ts`).
- Local OpenAI (`/v1/chat/completions`) and Anthropic (`/v1/messages`) HTTP proxy daemon plus CLI (`aep-model-gateway serve`, `check-policy`, `route`, `probe`, `conformance`) with UCB `inference-config.json` SSRF-checked loading.
- Live Layer 10 refuse-then-pass verification stage in `AEP-User-Experience/examples/end-to-end-run/src/main.rs`.
- Formal TLA+ safety and liveness model in `docs/MODEL-GATEWAY-TLA-MODEL.md` verified by `aep-tla-verify` under `AEP_TLA_PROFILE=strict` (`CHECK_DEADLOCK TRUE`, zero violations across six invariants and two liveness properties).

## Layout

| Path | Role |
|------|------|
| `lib/index.ts` | Public exports and batteries-included `createGovernedModelGateway()` factory |
| `lib/gateway.ts` | Governed gateway call and stream evaluation chain |
| `lib/router.ts` | Multi-provider latency/fallback candidate resolution and parallel dispatch (`race`, `hedged`, `consensus`) |
| `lib/registry.ts` | Provider adapter registry |
| `lib/types.ts` | Request, response, streaming, parallel and policy schemas |
| `lib/adapters/` | First-party Base Node Admit, GAP Policy/Covenant and Session/KillSwitch adapters |
| `lib/providers/` | Shared hardened `http-utils.ts` plus Anthropic, OpenAI, Ollama and Custom adapters |
| `crate/` | Pure-Rust workspace crate `aep-model-gateway` (library, CLI and local proxy daemon) |
| `vectors/` | Shared cross-language golden conformance vectors (TS and Rust parity) |
| `docs/MODEL-GATEWAY-TLA-MODEL.md` | TLC-verified TLA+ safety and liveness specification |
| `tests/` | Vitest suites for gateway, policy/Admit, streaming wiring, providers, routing/parallel, economics and golden conformance |
| `AEP-Components/streaming/` | Collect-all stream validator and sliding-holdback middleware |

## Interfaces

- TypeScript: `createGovernedModelGateway`, `GovernedModelGateway`, `ProviderRegistry`, `createBaseNodeModelAdmitGate`, `createModelPolicyGate`, `createModelSessionGuard`, `dispatchParallel` and provider adapters in `lib/index.ts`.
- Rust (`aep-model-gateway`): `ModelGatewayEngine`, `evaluate_pre_call`, `StreamGuardState`, `LatencyRouter`, `BudgetLedger`, `load_ucb_inference_config`, `build_proxy_router`, `run_conformance_vectors` and CLI binary `aep-model-gateway`.
- Component id `model-gateway` with manifest `AEP-Base-Node/AEP-Registry/components/model-gateway.json`.

## Limits

- The gateway governs calls routed through it or its local proxy daemon. A process bypassing the proxy directly is stopped by the network rules of the CAWs (11) and Base Node egress walls.
- Gateway verdicts complement kernel verdicts; host and tool actions of an agent still pass the Admit Gate (04).
- Provider keys come from the deployment environment or policy `api_key_env`; the tree ships none.
- Raw `.tla` placement under `AEP-Components/tla/` awaits operator policy allowlisting for TLA+ module delimiter lines; the TLC-verified specification ships in `docs/MODEL-GATEWAY-TLA-MODEL.md`.

## Run and test

```bash
npx vitest run AEP-Components/model-gateway AEP-Components/streaming AEP-Components/economics
cargo test -p aep-model-gateway -p aep-lattice-gated-fetch -p aep-end-to-end-run
```

## Related documents

- `AEP-Components/economics/README.md` for cost, budget and latency routing hooks
- `AEP-Components/streaming/README.md` for collect-all stream validation and holdback middleware
- `AEP-Components/scanners/README.md` for the scanner pipeline
- `AEP-Components/model-gateway/docs/MODEL-GATEWAY-TLA-MODEL.md` for the TLC-verified TLA+ specification
