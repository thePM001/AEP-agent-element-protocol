# AEP Routines (`AEP-Components/routines`)

Intent-backed Base Node Pulse routine scheduler core for AEP 2.9 autonomous operator workflows governed by `AEP-Components/gap/policies/reference/ux-governed-routine.gap`.

## What it provides

- Plain-English schedule compiler (`compile_plain_english_schedule`) producing deterministic cron expressions and `PULSE_MS` (1000 ms) tick intervals.
- Signed Intent Ledger operator approval verification (`DENY on miss`) before routine activation or execution.
- Hard Economics Envelope (`MicroUsd`) spend ceilings that refuse execution and record a signed `DENY` receipt in the Evidence Ledger (`HelicalLedger`) on budget exhaustion.
- Mandatory CAW cell and EDE draft isolation context on every admitted run.
- CRUD, pause, resume and run-now primitives wired into the native Base Node Hub `/v1/routines` router while keeping `wasm32-wasip2` Hub builds free of native runtime dependencies.

## Run and test

```bash
cargo test -p aep-routines --offline
```

See [`AEP-User-Experience/docs/AUTONOMOUS-OPERATOR-WORKFLOWS.md`](../../AEP-User-Experience/docs/AUTONOMOUS-OPERATOR-WORKFLOWS.md) for the full architecture and Base Node Hub `/v1/routines` API guide.
