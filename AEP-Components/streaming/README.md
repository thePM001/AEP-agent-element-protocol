# Streaming Validation

Status: normative. Stability: stable.

Collect-all stream validator and sliding-holdback middleware wired directly into `GovernedModelGateway` (`AEP-Components/model-gateway/`).

- **Component ID:** `streaming`
- **Path:** `AEP-Components/streaming/`
- **Manifest:** `AEP-Base-Node/AEP-Registry/components/streaming.json`

## What ships in 2.9

- `AEPStreamValidator` (`lib/validator.ts`): evaluates all six stream walls (covenant forbid rules, protected elements, z-band bounds, structural orphan rules, normalized severity-aware policy forbidden patterns with DENY on miss for invalid regexes and full hard scanner findings) in one collect-all pass.
- `StreamMiddleware` (`lib/middleware.ts`): wraps any `ReadableStream<string>` with optional `holdbackChars` sliding lookahead buffering to prevent cross-chunk secret prefix leakage, cancels upstream on abort and emits redacted SHA-256 abort receipts (`accumulated: "[REDACTED]"`) to `EvidenceLedger`.

## Run and test

```bash
npx vitest run AEP-Components/streaming AEP-Components/model-gateway/tests/streaming-wiring.test.ts
```
