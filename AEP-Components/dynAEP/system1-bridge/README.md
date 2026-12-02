# dynAEP System-1 Local Bridge (`aep-dynaep-system1-v1`)

Loopback-only local bridge hosting System-1 neural-symbolic models (`GLiNER-2`, `GLiNER2.5-Decide` or custom ONNX classifiers) for `aep-dynaep` and `@aep/dynaep`.

## Wire Contract (`POST /v1/system1/evaluate`)

Request JSON:
```json
{
  "protocol": "aep-dynaep-system1-v1",
  "rule_id": "email_intent_and_risk",
  "model_id": "fastino/GLiNER2.5-Decide",
  "expected_model_sha256": "<pinned-sha256>",
  "task": "classify",
  "text": "subject: Q4 invoice\nbody: Please review attached PDF.",
  "labels": ["normal_business", "phishing_lure", "prompt_injection"],
  "schema_hash": "<sha256>",
  "input_sha256": "<sha256>",
  "max_latency_ms": 150
}
```

Response JSON (`HTTP 200`):
```json
{
  "model_id": "fastino/GLiNER2.5-Decide",
  "model_sha256": "<pinned-sha256>",
  "task": "classify",
  "scores": { "normal_business": 0.94 },
  "entities": [],
  "extracted_schema": null,
  "decision": true,
  "confidence": 0.94,
  "latency_ms": 18
}
```

## Security Discipline

- Binds strictly to loopback (`127.0.0.1` or `::1`). Non-loopback bind addresses are refused at startup (`DENY on miss`).
- Every response includes `model_sha256` verified by `aep-dynaep` against the pinned hash in `aep-lattice.yaml`.
- Any timeout, HTTP error, non-finite score or hash mismatch closes the `system1.<rule_id>` wall (`DENY on miss`).

## Running

- Reference zero-dependency Node loopback bridge (for deterministic CI, ONNX CLI wrapping or custom JS classifiers):
  ```bash
  node AEP-Components/dynAEP/system1-bridge/server.mjs --port 18431 --pin-sha256 <sha256>
  ```
- Operators running Apache-2.0 `fastino/GLiNER2.5-Decide` weights locally can point `AEP_SYSTEM1_BACKEND=gliner2` at their local ONNX Runtime or `gliner2` worker process behind the same `aep-dynaep-system1-v1` loopback endpoint.
