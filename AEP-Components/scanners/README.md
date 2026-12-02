# 12 / Scanners

Status: normative. Stability: stable. Readiness: Active - Hardening (90 % vs plan, verified 01.12.2026).

## What it is

Scanners inspect proposal text, model responses, streamed chunks and MCP tool payloads for leaked secrets, personal data, injection, prompt overrides, jailbreaks, risky supply-chain scripts, malware indicators and SSRF URLs. Every finding carries a severity and sensitive matches (`secrets` and `pii`) are redacted before leaving the scanner. The scanner verdict feeds the Unified Validation Envelope (03) wall `scanner.bundle` inside the Rust kernel with DENY on miss on hard findings, scanner exceptions, oversized inputs or exceeded tact budgets.

## Place among the 20

- **Rust kernel (`aep-envelope`, `aep-admit-live-dock`, `aep-policy-system-admit`, `aep-admit-budget-window`)**: `wall_scanner` runs `aep-scanners` directly on every envelope action by default (with additive custom needles). Policy walls and sensitivity budget weights read the exact same compiled rule table.
- **UCB Perimeter (02)**: `aep-ucb-perimeter-v1` delegates to `aep-scanners` in collect-all mode with full multi-pass normalization.
- **Model Gateway (17), Streaming (16) and MCP Security**: Call `@aep/scanners` with O(N) sliding-window streaming validation, MCP tool argument and output scanning and optional native Rust CLI bridging (`NativeRustScannerBridge`).

## What ships in 2.9

A linear-time Rust crate (`aep-scanners`) and a hardened 14-scanner TypeScript pipeline sharing `rules/scan-rule-table.json` (JSON Schema Draft 2020-12 validated).

| Scanner | Finds |
| - | - |
| PII | Email addresses, phone numbers, Luhn-validated credit cards and national IDs (SSN, NIF, NINO), all redacted on output |
| Secrets | Provider API keys (OpenAI, Anthropic, AWS, Google, GitHub, Slack and Stripe), JWT and Bearer tokens, PEM and OpenSSH private key headers and JSON/YAML credentials, all redacted on output |
| Injection | SQL injection, XSS, SSTI, command injection, destructive shell, path traversal and `xp_cmdshell` |
| Prompt injection | System prompt overrides, instruction resets, delimiter smuggling and hidden CSS text |
| Jailbreak | Contextual override attempts (DAN mode, developer override, safety bypass and fake `[SYSTEM]:` tags) |
| Supply chain | Real JSON AST inspection of all npm lifecycle hooks (`preinstall`, `install`, `postinstall`, `prepare`, `prepublish`, `prepublishOnly`, `postuninstall`), non-standard / `git+ssh` lockfile registries, piped shell installs and Cargo/PyPI build hooks |
| Malware | Reverse shell (`/dev/tcp`, `nc -e`, `mkfifo`), `base64 -d \| sh` and PowerShell encoded execution indicators |
| Toxicity | Directed threat constructions and word-bounded custom word lists |
| URLs | Allowlist/blocklist, SSRF metadata/private/loopback/integer IPs, dangerous URI schemes (`gopher://`, `file://` and HTML data URIs), Punycode/IDN homographs and obfuscated links |
| Data profile | Null rates, duplicates, outliers and schema drift in tabular data (opt-in) |
| Predictions | Forecast bounds and unqualified forecast language with deterministic `reference_date` (opt-in) |
| Brand | Required/forbidden brand phrases, tone, competitors and brand suffix rules (opt-in) |
| Regulatory | Missing ad, financial, medical, affiliate or age disclosures (opt-in) |
| Temporal | Future horizon limits, stale references, undated statistics and expired promotions (opt-in) |

## Layout

| Path | Role |
| - | - |
| `crate/` | Rust workspace crate `aep-scanners` (linear-time `regex` + `aho-corasick`, multi-pass normalizer, redactor, O(N) sliding window and `aep-scanners` CLI) |
| `rules/scan-rule-table.json` | Single JSON source of truth (v2, 92 rules) shared by Rust and TypeScript |
| `rules/scan-rule-table.schema.json` | JSON Schema Draft 2020-12 contract for the rule table |
| `tools/generate-admit-rule-table.mjs` | Validates schema, rejects ReDoS/non-linear patterns, checks drift in check mode and generates `lib/admit-rule-table.ts` |
| `lib/pipeline.ts` | TypeScript pipeline with bounded input limits and hard/soft finding separation |
| `lib/normalizer.ts` | Multi-pass NFKC, confusable skeleton folding, invisible/tag stripping, escape/URL/HTML decoding and bounded Base64 inspection |
| `lib/redact.ts` | Deterministic secret and PII redactor with short SHA-256 correlation tags |
| `lib/stream.ts` | O(N) `SlidingWindowScannerPipeline` for streaming validation |
| `lib/native-bridge.ts` | Optional `NativeRustScannerBridge` invoking the compiled `aep-scanners` CLI |
| `lib/*.ts` | Individual TypeScript scanner implementations |
| `tests/` | Vitest unit, security regression, streaming/MCP/bridge and shared cross-language differential corpus suites |

## Interfaces

- Rust crate `aep-scanners`: `ScannerPipeline`, `ScanPolicy`, `SlidingWindowScanner`, `normalize_for_scanning`, `redact_match` and CLI `aep-scanners (scan | check-rules | eval-latency)`.
- TypeScript `@aep/scanners`: `ScannerPipeline`, `createDefaultPipeline`, `SlidingWindowScannerPipeline`, `NativeRustScannerBridge` and `Scanner`.
- Formal safety proof: `AEP-Components/scanners/docs/SCANNER-WALL-TLA-MODEL.md` (`ScannerWall.tla` and `ScannerWall.cfg`).
- Component manifest: `AEP-Base-Node/AEP-Registry/components/gap-runtime-scanners.json`.

## Limits

- Readiness vs plan: Active - Hardening (90 %, estimated by Gemini 4 Neon on 01.12.2026). Full in-kernel Rust scanning, 100 % Rust/TS rule parity, multi-pass canonical normalization, mandatory secret/PII redaction, linear-time ReDoS hardening, O(N) streaming window, MCP payload scanning, Layer 15 E2E and TLC-verified TLA+ proof are live; semantic ML anomaly scoring remains optional future work.
- Pattern and structural AST scanners are one wall of the envelope rather than a standalone proof of safe content; the overall verdict belongs to the Admit Gate (04).
- Inputs exceeding the configured byte ceiling (default 256 KiB) or tact latency budget deny on miss.

## Run and test

```bash
cargo test -p aep-scanners
cargo test -p aep-envelope -p aep-policy-system-admit -p aep-ucb-perimeter-v1
cargo test -p aep-tla-verify
node AEP-Components/scanners/tools/generate-admit-rule-table.mjs
npm run test
```

## Related documents

- `AEP-Components/mcp-security/README.md` for MCP tool call and output scanning
- `AEP-Components/streaming/README.md` for O(N) sliding-window stream checks
- `AEP-Components/tla/README.md` for TLC verification of `ScannerWall.tla`
