# 14 / Economics

Status: normative. Stability: stable. Readiness: Active - Hardening (92 % vs plan, estimated by Gemini 4 Neon on 02.12.2026).

## What it is

Economics is the governed cost control and x402 nanopayment engine of AEP 2.9. It computes exact integer micro-USD cost estimates (including cached prompt tokens) before model calls, enforces durable hierarchical and sliding-window velocity budgets with unknown-model DENY on miss, hardens HTTP 402 payments with replay protection and asymmetric signatures and integrates directly with Evidence Ledger (09), Scanners (12), dynAEP (07), Admit Gate (04), GAP (06), AgentMesh (13) and Model Gateway (17).

## Place among the 20

- **Model Gateway (17):** Rust `aep-model-gateway` and TypeScript `GovernedModelGateway` delegate micro-USD accounting, reservations, governed-block charges and routing to Economics.
- **Evidence Ledger (09):** `HelicalEconomicsAuditor` / `EvidenceLedgerEconomicsAuditor` records canonical secret-redacted Strand A spend and x402 payment vertices with exact `CostRecord` and `TokenUsage`, seals Strand B RFC 6962 + ML-DSA-65/Ed25519 verification rungs and enforces strict audit DENY on miss.
- **Scanners (12) and Egress Address:** Every x402 `facilitator_url` and HTTP 402 challenge header passes HTTPS-only, CIDR SSRF and content-scanner checks before network I/O; upstream error bodies and audit payloads scrub secrets and PII; token estimation runs multi-pass normalization against Denial-of-Wallet prompt inflation and repeated scanner-blocked replies trip the Governed-Block Spend Circuit Breaker.
- **dynAEP (07) and Admit Gate / GAP (04 and 06):** Canonical `economics:*` paths register in `AEP-Components/dynAEP/registries/aep-lattice.yaml` enforcing partitioned causal parents (`estimate -> reserve -> settle|release`, `x402:verify -> x402:settle|close`) and bridge-clock temporal authority; `AEP-Policy-System/reference/economics.gap` validates under `aep-gap` v1.3 and compiles into pure collect-all `AdmitWall`s beside `aep-admit-budget-window`.

## What ships in 2.9

- Zero-unsafe pure-Rust workspace crate `aep-economics` (`AEP-Components/economics/crate/`) and standalone `aep-economics` CLI (`estimate`, `check-policy`, `check-facilitator`, `x402-parse-402`, `check-budget`, `route`, `health`).
- Exact integer `u128` micro-USD accounting with `cache_read` and `cache_write` token pricing, `max_output_tokens` ceiling enforcement, strict unknown-model DENY on miss and optional signed UCM billing receipt verification.
- Advisory-locked durable WAL persistence (`store.rs` and `lib/store.ts`) for hierarchical budgets (`per-request`, `per-session`, `per-agent`, `per-user`, `per-workspace`, `per-wrap`), sliding-window velocity caps, governed-block cooldowns and x402 sessions/nonces surviving restarts.
- Hardened x402 engine (`x402.rs` and `lib/x402.ts`) with HTTP 402 header codec, distinct `exact`, `upto` (with headroom refund) and `batch-settlement` (enforcing `settlement_cache_seconds` and deterministic idempotency keys), native Ed25519 and ML-DSA-65 signatures bound to AgentMesh `did:aep`, strict secret separation and SSRF protection.
- Sliding-window circuit breaker `FallbackManager`, deterministic smooth weighted round-robin and `cost-optimized` / `cost-latency-pareto` `BalanceEngine` (EWMA and p95 latency), per-agent fair bounded `ConcurrencyLimiter` with `AbortSignal` cancellation and policy-scoped exact-match SHA-256 `ExactResponseCache`.
- Cross-language golden conformance vectors (`AEP-Components/conformance/vectors/v1/economics-governance.json`), Rust `proptest` algebraic conservation proofs, TLC-verified `EconomicsGovernance.tla.md` safety specification and live Layer 20 refuse-then-pass verification in `end-to-end-run`.

## Layout

| Path | Role |
|------|------|
| `crate/` | Pure-Rust `aep-economics` library and standalone CLI |
| `crate/tests/economics_props.rs` | Algebraic `proptest` integer conservation and monotonicity proofs |
| `lib/types.ts` | Core TypeScript types, hierarchical budget and cache configs |
| `lib/pricing.ts` | Validated price catalog with strict unknown-model resolution |
| `lib/cost-estimator.ts` | Scanners-normalized token and exact cache-aware cost estimation |
| `lib/budget.ts` | Durable WAL hierarchical, velocity and governed-block budget enforcer |
| `lib/store.ts` | Advisory-locked path-contained JSONL WAL with DENY-on-miss parsing |
| `lib/scanner-guard.ts` | Component 12 Scanners + egress-address SSRF, challenge scan and redaction |
| `lib/audit-ledger.ts` | Component 09 Evidence Ledger canonical spend/payment audit sink |
| `lib/dynaep-guard.ts` | Component 07 dynAEP causal parent and bridge-clock temporal guard |
| `lib/concurrency.ts` | Per-agent fair bounded concurrency limiter with `AbortSignal` |
| `lib/fallback.ts` | Bounded sliding-window circuit breaker |
| `lib/balance.ts` | Deterministic cost and latency router (EWMA, p95, pareto) |
| `lib/cache.ts` | Policy-scoped exact-match canonical SHA-256 response-cost cache |
| `lib/model-mapping.ts` | Canonical model alias resolution |
| `lib/x402.ts` | Hardened HTTP 402 nanopayment protocol |
| `lib/gateway-integration.ts` | Model Gateway hooks wired to budget, audit, dynAEP and cache |
| `docs/ECONOMICS-TLA-MODEL.md` | Formal TLA+ safety invariants overview |
| `tests/` | Vitest unit, integration and golden conformance suites |

## Interfaces

- **Rust crate (`aep-economics`):** Exports `MicroUsd`, `PricingCatalog`, `CostEstimator`, `BudgetEnforcer`, `EconomicsWalStore`, `X402Engine`, `HelicalEconomicsAuditor`, `ScannerGuard`, `DynAepEconomicsGuard`, `compile_economics_admit_walls`, `FallbackManager`, `BalanceEngine`, `ConcurrencyLimiter` and `ExactResponseCache`.
- **Standalone CLI (`aep-economics`):** Exposes `estimate`, `check-policy`, `check-facilitator`, `x402-parse-402`, `check-budget`, `route` and `health` returning deterministic JSON on stdout and non-zero exit codes on DENY.
- **TypeScript library (`AEP-Components/economics/lib/index.ts`):** Exports `PricingCatalog`, `CostEstimator`, `BudgetEnforcer`, `EconomicsWalStore`, `X402Engine`, `EvidenceLedgerEconomicsAuditor`, `ScannerGuard`, `DynAepEconomicsGuard`, `FallbackManager`, `BalanceEngine`, `ConcurrencyLimiter`, `ExactResponseCache`, `ModelMapper` and `ModelGatewayEconomicsHooks`.
- **Lattice and GAP policy contracts:** Registers `economics:estimate`, `economics:reserve`, `economics:settle`, `economics:release`, `economics:x402:verify`, `economics:x402:settle`, `economics:x402:close` and `economics:budget:reset` in `AEP-Components/dynAEP/registries/aep-lattice.yaml`, governed by `AEP-Policy-System/reference/economics.gap` and `AEP-Base-Node/AEP-Registry/schemas/economics-policy-v1.json`.

## Limits

- Exact-match response caching (`ExactResponseCache`) applies strictly to deterministic zero-temperature (`temperature === 0`) requests within identical policy, model, system-prompt and caller scope; non-deterministic or cross-tenant calls bypass the cache.
- Heuristic token estimation uses scanner-normalized multi-pass byte and word counters when a provider tokenizer is absent; operators requiring exact token counts bind a UCM signed billing receipt or provider usage callback.
- On-chain x402 facilitator HTTP settlement requires an explicitly allowlisted HTTPS endpoint that clears `egress-address` SSRF checks and rejects private, loopback, link-local and metadata CIDRs.
- Durable JSONL WAL storage serializes single-host writers via advisory file locks; multi-host fleet coordination requires an external Base Node or distributed ledger store.

## Run and test

```bash
cargo test -p aep-economics -p aep-model-gateway -p aep-conformance -p aep-end-to-end-run
npx vitest run AEP-Components/economics AEP-Components/model-gateway
```

## Related documents

- `AEP-Policy-System/reference/economics.gap` for the GAP v1.3 reference economics policy
- `AEP-Base-Node/AEP-Registry/schemas/economics-policy-v1.json` for the policy extension schema
- `AEP-Components/tla/specs/EconomicsGovernance.tla.md` for the TLC-verified formal safety specification
- `AEP-Components/model-gateway/README.md` for the primary inference caller
- `AEP-Components/admit-budget-window/README.md` for the kernel volume/sensitivity/novelty budget wall
