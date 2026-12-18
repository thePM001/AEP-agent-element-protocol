# 12 / Scanners

Status: normative. Stability: stable. Readiness: Active - Hardening (90 % vs plan, verified 01.12.2026).

## What it is

Scanners inspect proposal text, model responses, streamed chunks and MCP tool payloads for leaked secrets, personal data, injection, prompt overrides, jailbreaks, risky supply-chain scripts, malware indicators and SSRF URLs. Every finding carries a severity and sensitive matches (secrets and pii) are redacted before leaving the scanner. The scanner verdict feeds the Unified Validation Envelope (03) wall scanner.bundle inside the Rust kernel with DENY on miss on hard findings, scanner exceptions, oversized inputs or exceeded tact budgets.

In addition to live runtime payload scanning, aep-scanners ships opt-in pure-Rust linear-time static repository AI-safety rule packs (model, llmio, agent plus iac), bounded intra-file multi-line LLM-to-sink taint tracking and deterministic OASIS SARIF 2.1.0 export used by CI pipelines and the aep-nodelet pre-sign audit gate.

## Place among the 20

- **Rust kernel (aep-envelope, aep-admit-live-dock, aep-policy-system-admit, aep-admit-budget-window)**: wall_scanner runs aep-scanners directly on every envelope action by default (with additive custom needles). Policy walls and sensitivity budget weights read the exact same compiled 98-rule runtime table (scan-rule-table.json).
- **UCB Perimeter (02)**: aep-ucb-perimeter-v1 delegates to aep-scanners in collect-all mode with full multi-pass normalization.
- **Base Nodelets (01 / AEP-Components/nodelet-ext/)**: aep-nodelet inspect and aep-nodelet sign invoke the compiled aep-scanners binary inside a secret-stripped subprocess to audit source repositories across all four static AI-safety packs before FIPS 204 ML-DSA-65 signing, leaving the under-250-KiB aep-nodelet-ext.wasm runtime guest untouched.
- **Model Gateway (17), Streaming (16) and MCP Security**: Call @aep/scanners with O(N) sliding-window streaming validation, MCP tool argument and output scanning and optional native Rust CLI bridging (NativeRustScannerBridge).

## What ships in 2.9

### Live Runtime Payload Scanners (98 Rules, Rust and TypeScript Parity)

A linear-time Rust crate (aep-scanners) and a hardened 14-scanner TypeScript pipeline sharing rules/scan-rule-table.json (JSON Schema Draft 2020-12 validated).

| Scanner | Finds |
| - | - |
| PII | Email addresses, phone numbers, Luhn-validated credit cards and national IDs (SSN, NIF, NINO), all redacted on output |
| Secrets | Provider API keys (OpenAI, Anthropic, AWS, Google, GitHub, Slack and Stripe), JWT and Bearer tokens, PEM and OpenSSH private key headers and JSON/YAML credentials, all redacted on output |
| Injection | SQL injection, XSS, SSTI, command injection, destructive shell, path traversal and xp_cmdshell |
| Prompt injection | System prompt overrides, instruction resets, delimiter smuggling and hidden CSS text |
| Jailbreak | Contextual override attempts (persona overrides, developer overrides, safety bypasses and fake SYSTEM tags) |
| Supply chain | Real JSON AST inspection of all npm lifecycle hooks (preinstall, install, postinstall, prepare, prepublish, prepublishOnly, postuninstall), non-standard / git+ssh lockfile registries, piped shell installs and Cargo/PyPI build hooks |
| Malware | Reverse shell (/dev/tcp, nc -e, mkfifo), base64 -d piped to sh plus PowerShell encoded execution indicators |
| CBRN hazard screening | High-level biological, chemical, radiological and nuclear weapon or dissemination intent and DNA synthesis screening evasion (6 hard-severity rules, zero actionable synthesis instructions) |
| Toxicity | Directed threat constructions and word-bounded custom word lists |
| URLs | Allowlist/blocklist, SSRF metadata/private/loopback/integer IPs, dangerous URI schemes (gopher, file plus HTML data URIs), Punycode/IDN homographs and obfuscated links |
| Data profile | Null rates, duplicates, outliers and schema drift in tabular data (opt-in) |
| Predictions | Forecast bounds and unqualified forecast language with deterministic reference_date (opt-in) |
| Brand | Required/forbidden brand phrases, tone, competitors and brand suffix rules (opt-in) |
| Regulatory | Missing ad, financial, medical, affiliate or age disclosures (opt-in) |
| Temporal | Future horizon limits, stale references, undated statistics and expired promotions (opt-in) |

### Pure-Rust Static AI-Safety Rule Packs and SARIF 2.1.0 Export (33 Rules)

Four opt-in schema-validated linear-time static repository rule packs live alongside scan-rule-table.json (leaving the 98-rule live Admit table untouched) with zero ReDoS patterns, zero external toolchain dependencies and mandatory secret plus PII redaction across every CLI text, JSON and SARIF 2.1.0 snippet:

| Pack | File | Rules | Covers |
| - | - | - | - |
| model | rules/static-model-rules.json | 10 | Unsafe model weight deserialization (pickle.load, shelve.open, torch.load without weights_only=True, numpy.load with allow_pickle=True, joblib.load, Hugging Face trust_remote_code=True, yaml.unsafe_load, Keras unsafe load and marshal.loads) |
| llmio | rules/static-llmio-rules.json | 8 | Unvalidated LLM output wired into shell, subprocess with shell=True, eval/exec, SQL interpolation, HTML or system prompt sinks, paired with bounded O(N) intra-file multi-line taint tracking (static_taint.rs) across Python, TypeScript and Rust with shlex.quote and parameterized SQL safe-idiom guards |
| agent | rules/static-agent-rules.json | 7 | Ambient root bypasses, unrestricted permission modes, wildcard tool or shell allowlists, disabled governance checks, unpinned remote npx tools, unbounded nodelet sandbox limits and hardcoded API secrets |
| iac | rules/static-iac-rules.json | 8 | Wildcard 0.0.0.0 AI service port binds, open 0.0.0.0/0 ingress CIDRs, privileged containers or host namespaces, root Dockerfile users, unauthenticated AI services, public model storage ACLs, unpinned :latest images and plaintext secret environment variables |

CLI usage for static repository scanning and OASIS SARIF 2.1.0 export:

```bash
# Scan an entire repository across all four packs and emit SARIF 2.1.0
aep-scanners repo-scan . --output sarif --fail-on hard --out report.sarif.json

# Scan only git-changed files against main for pull request checks
aep-scanners repo-scan . --changed-only --base-ref main --packs model,llmio,agent,iac --output sarif --fail-on hard

# Verify both the 98 runtime rules and 33 static AI-safety rules load cleanly
aep-scanners check-rules

# Runtime stdin scan with SARIF 2.1.0 output
printf '%s\n' "sample payload" | aep-scanners scan --profile envelope --output sarif --fail-on hard
```

- Exit codes: 0 on ALLOW, 1 when findings meet --fail-on (hard / soft / none), 2 on invalid flags, missing paths, external symlink refusal or --changed-only outside a Git repository (DENY on miss).
- Secret and PII redaction: Co-located API keys, emails and national IDs are scrubbed inside CLI text, JSON and SARIF 2.1.0 snippets and messages before output.
- Safe-idiom taint guards: static_taint.rs tracks multi-line LLM-to-sink assignments across Python, TypeScript and Rust while respecting shlex.quote shell escaping and parameterized SQL bindings to maintain zero false positives on clean codebases.
- Pre-sign audit gate: aep-nodelet sign runs aep-scanners repo-scan automatically before FIPS 204 ML-DSA-65 signature minting and refuses signing whenever hard findings appear.

Example CI step exporting OASIS SARIF 2.1.0 for GitHub Code Scanning:

```bash
cargo build --release -p aep-scanners --bin aep-scanners
./rust/target/release/aep-scanners repo-scan . \
  --changed-only --base-ref origin/main \
  --packs model,llmio,agent,iac \
  --output sarif --fail-on hard \
  --out aep-static-ai-safety.sarif.json
```

## Layout

| Path | Role |
| - | - |
| crate/ | Rust workspace crate aep-scanners (linear-time regex + aho-corasick, multi-pass normalizer, redactor, O(N) sliding window, static packs, static_taint.rs, sarif.rs plus aep-scanners CLI) |
| rules/scan-rule-table.json | Single JSON source of truth (v2, 98 runtime rules) shared by Rust and TypeScript |
| rules/scan-rule-table.schema.json | JSON Schema Draft 2020-12 contract covering runtime classes plus static model, llmio, agent plus iac classes |
| rules/static-model-rules.json | Pure-Rust linear-time unsafe model deserialization rule pack (10 rules) |
| rules/static-llmio-rules.json | Pure-Rust linear-time LLM-to-sink data-flow rule pack (8 rules) |
| rules/static-agent-rules.json | Pure-Rust linear-time unsafe agent configuration rule pack (7 rules) |
| rules/static-iac-rules.json | Pure-Rust linear-time AI infrastructure-as-code rule pack (8 rules) |
| tools/generate-admit-rule-table.mjs | Validates schema, rejects ReDoS/non-linear patterns, checks drift in check mode and generates lib/admit-rule-table.ts |
| lib/pipeline.ts | TypeScript pipeline with bounded input limits and hard/soft finding separation |
| lib/normalizer.ts | Multi-pass NFKC, confusable skeleton folding, invisible/tag stripping, escape/URL/HTML decoding and bounded Base64 inspection |
| lib/redact.ts | Deterministic secret and PII redactor with short SHA-256 correlation tags |
| lib/stream.ts | O(N) SlidingWindowScannerPipeline for streaming validation |
| lib/native-bridge.ts | Optional NativeRustScannerBridge invoking the compiled aep-scanners CLI |
| lib/*.ts | Individual TypeScript scanner implementations |
| tests/ | Vitest unit, security regression, static rule-pack validation, streaming/MCP/bridge and shared cross-language differential corpus suites |

## Interfaces

- Rust crate aep-scanners: ScannerPipeline, ScanPolicy, SlidingWindowScanner, normalize_for_scanning, redact_match, scan_path_static, StaticScanConfig, StaticPack, FailOnThreshold, static_report_to_sarif_v210, scan_result_to_sarif_v210 plus CLI aep-scanners (scan, repo-scan, check-rules, eval-latency).
- TypeScript @aep/scanners: ScannerPipeline, createDefaultPipeline, SlidingWindowScannerPipeline, NativeRustScannerBridge plus Scanner.
- Formal safety proof: AEP-Components/scanners/docs/SCANNER-WALL-TLA-MODEL.md (ScannerWall.tla and ScannerWall.cfg).
- Component manifest: AEP-Base-Node/AEP-Registry/components/gap-runtime-scanners.json.

## Limits

- Readiness vs plan: Active - Hardening (90 %, estimated by Gemini 4 Neon on 01.12.2026). Full in-kernel Rust scanning, 100 % Rust/TS rule parity, multi-pass canonical normalization, mandatory secret/PII redaction, linear-time ReDoS hardening, O(N) streaming window, MCP payload scanning, four static AI-safety packs with OASIS SARIF 2.1.0 export, Layer 15 E2E and TLC-verified TLA+ proof are live; semantic ML anomaly scoring remains optional future work.
- Pattern and structural AST scanners are one wall of the envelope rather than a standalone proof of safe content; the overall verdict belongs to the Admit Gate (04).
- Inputs exceeding the configured byte ceiling (default 256 KiB) or tact latency budget deny on miss.
- Static repository scanning refuses external symlinks via symlink_metadata, strips secrets and PII from every SARIF snippet and excludes runtime WebAssembly guest binaries from Git-tree scanning bloat.

## Run and test

```bash
cargo test -p aep-scanners
cargo test -p aep-envelope -p aep-policy-system-admit -p aep-ucb-perimeter-v1
cargo test -p aep-tla-verify
node AEP-Components/scanners/tools/generate-admit-rule-table.mjs --check
npx vitest run AEP-Components/scanners
```

## Related documents

- [AEP-Components/nodelet-ext/README.md](../nodelet-ext/README.md) for pre-sign static AI-safety auditing inside aep-nodelet inspect and aep-nodelet sign
- [AEP-Components/mcp-security/README.md](../mcp-security/README.md) for MCP tool call and output scanning
- [AEP-Components/streaming/README.md](../streaming/README.md) for O(N) sliding-window stream checks
- [AEP-Components/tla/README.md](../tla/README.md) for TLC verification of ScannerWall.tla
