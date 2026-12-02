# Telemetry Export

Status: normative. Stability: stable. Exports Evidence Ledger entries and Strand B Verification DAG rungs (`exportVerificationRung`) as OTLP spans with SHA-256 128-bit trace IDs, SHA-256 64-bit span IDs, optional full entry-type export and SSRF-checked OTLP HTTP POST delivery via `egress-address`.

- **Component ID:** `telemetry`
- **Path:** `telemetry/`
- **Manifest:** `AEP-Base-Node/AEP-Registry/components/telemetry.json`

Runtime code lives in `lib/`.
