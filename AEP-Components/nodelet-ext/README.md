# Base Nodelets (aep-nodelet-ext)

Status: normative. Stability: stable.

## What it is

aep-nodelet-ext is the 100 % free Apache-2.0 external-safe AEP Base Nodelet providing a sideways Streamable-HTTP and stdio Model Context Protocol (MCP) replacement in pure safe Rust (forbid unsafe_code). It compiles natively and to an under-250-KiB wasm32-wasip2 leaf kernel with zero external crate dependencies, zero neural weights and zero paid Base Nodelet SKU.

When a parent AEP 2.9 Base Node already carries a docked Runspaces or PAM cartridge, aep-nodelet-ext composes automatically over the open-source HostBaseNode trait with zero separate nodelet paywall.

```mermaid
flowchart LR
  CLI[MCP Client or Agent] --> AIR[aep-nodelet-ext.wasm Guest < 250 KiB]
  AIR --> PROJ[Capability Projection & -32004 Guard]
  AIR --> SAN[Strict JSON & __aep_inert_data Sanitizer]
  AIR --> PUL[1000 ms Pulse Lock & RFC 6962 Ledger]
  AIR <--> WIT[WIT Host Boundary aep:nodelet-ext@0.1.0]
  WIT --> HOST[Wasmtime Host: TLS / PQC / Biscuit / Seccomp]
  WIT --> BN[Parent AEP 2.9 Base Node + Optional Docked Cartridges]
```

## Place among the 20

- **AEP Base Node (01)**: AEP-Components/nodelet-ext/ belongs to component 01 as a subordinate external airlock bound to its parent Base Node through offline Biscuit v2 capability leases and Merkle GAP policy digests (aep.gap_sync).
- **UCB (02), Admit Gate (04) and Base Node Pulse (10)**: Enforces 1000 ms pulse slots, deterministic el- Element ID binding, Admit-backed middleware walls and UCB seccomp W^X subprocess isolation via WIT host imports.
- **Evidence Ledger (09)**: Emits hash-chained RFC 6962 Merkle inclusion receipts backed by HostCrypto.
- **Scanners (12)**: Integrates the four pure-Rust static AI-safety rule packs (model, llmio, agent plus iac) and OASIS SARIF 2.1.0 output directly into aep-nodelet inspect and as a default DENY-on-miss pre-sign audit gate in aep-nodelet sign.
- **AEP Namespace Extensions**: Publishes and loads FIPS 204 ML-DSA-65 signed 3rd-party reverse-domain nodelet_extension WebAssembly packs under [AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/](../../AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/README.md).

## What ships in 2.9

### Core Sideways MCP Airlock Controls

- **Explicit host-vs-guest WIT split (wit/aep-nodelet-ext.wit)**: Heavy cryptography and OS sandboxing remain on the Wasmtime Rust host runtime (host-tls, host-pqc, host-biscuit, host-crypto, host-seccomp plus host-base-node), while the lean under-250-KiB wasm32-wasip2 guest handles JSON-RPC framing, pulse slots, capability projection, inert metadata sanitization, schema-drift pinning, anti-loop progression locking and RFC 6962 Merkle receipt assembly.
- **Dynamic capability projection and caching-client router**: tools/list intersects caller DID, tenant role, active workflow state and Biscuit v2 lease verbs to cut MCP schema overhead by over 80 %. Calling a stale cached verb in tools/call returns deterministic JSON-RPC error -32004 (aep.nodelet.verb_not_projected) carrying the active state ID and admissible verbs. Clients lacking notifications/tools/list_changed receive a constant two-tool meta-router surface (aep_list_active_verbs and aep_invoke_verb).
- **Structural taint isolation and inert metadata sanitization**: Strict RFC 8259 parsing rejects duplicate keys, deep nesting and malformed surrogates while stripping zero-width, bidi-override and Unicode Tag characters, preserving scrubbed C2PA and EU AI Act Art. 50 provenance and wrapping untrusted free text in __aep_inert_data envelopes. Tainted sessions require explicit Admit-approved DECL declassification bound to the exact payload SHA-256 before executing gated actions.
- **Anti-loop progression lock and RFC 6962 receipts**: Refuses repeated identical tool invocations on an unchanged state hash, enforces packet turn TTL bounds and appends RFC 6962 Merkle receipts for every handled frame.
- **Zero-rewrite legacy MCP quarantine (aep-nodelet wrap)**: Wraps unmodified stdio, Streamable-HTTP or container legacy MCP servers behind zero-host-filesystem, zero-standing-env and deny-by-default egress containment with SHA-256 catalog rug-pull pinning, inert output sanitization and drop-in mcpServers config rewriting.

### Step-by-Step Guide: Rust Authoring (aep-nodelet-macros)

aep-nodelet-macros provides zero-dependency procedural macros (aep_tool, aep_resource plus aep_prompt) paired with the nodelet_main macro so a governed Base Nodelet compiles with zero unsafe blocks:

```rust
#![forbid(unsafe_code)]
// Governed Base Nodelet compiling natively or to an under-250-KiB wasm32-wasip2 leaf kernel.
// Registers the canonical reverse-domain verb ext:com.example.hello:greet under state "ready".
use aep_nodelet_ext::nodelet_main;
use aep_nodelet_macros::aep_tool;

#[aep_tool(description = "Greet a caller safely", states = "ready")]
fn greet(name: String) -> String {
    format!("Hello, {name}!")
}

nodelet_main!("com.example.hello", tools: [greet_tool_registration()]);
```

For multi-tool services, combine tools, URI-template resources, prompts, reverse-domain sub-nodelet mounting, composable catalog transforms and ordered bidirectional Admit-backed middleware using the Nodelet builder. Every mounted sub-nodelet validates its reverse-domain prefix before binding so reserved prefixes and duplicate verb names fail deterministically at build time:

```rust
use aep_nodelet_ext::prelude::*;
use aep_nodelet_macros::{aep_prompt, aep_resource, aep_tool};

#[aep_tool(description = "Add two integers deterministically", states = "ready")]
fn add_numbers(a: i64, b: i64) -> String {
    format!("{}", a + b)
}

#[aep_resource(uri = "config://{key}", mime = "application/json")]
fn read_config(key: String) -> String {
    format!("{{\"key\":\"{key}\",\"governed\":true}}")
}

#[aep_prompt(description = "Generate a governed security summary prompt")]
fn summarize_topic(topic: String) -> String {
    format!("Summarize security posture for {topic}")
}

let host = ReferenceHost::default();
let sub = Nodelet::new("com.partner.sub").tool(add_numbers_tool_registration());
let rat_tf = ResourcesAsToolsTransform::new("com.acme.root", "read_res")?;

let mut composed = Nodelet::new("com.acme.root")
    .resource(read_config_resource_registration())
    .prompt(summarize_topic_prompt_registration())
    .mount("com.partner.sub", sub)?
    .transform(rat_tf)
    .middleware(AuthMiddleware::new().allow_caller("did:aep:nodelet-caller"))
    .middleware(RateLimitMiddleware::new(10, 1_000))
    .middleware(SanitizeMiddleware::new(true))
    .middleware(AdmitWallMiddleware::new(|_| Ok(())))
    .middleware(EgressFilterMiddleware::new(false).block_substring("SECRET_TOKEN"))
    .build(&host)?;
```

- **Providers**: LocalProvider registers in-process tools, resources and prompts; ExtensionProvider validates signed extension.gaplune manifests; ConnectorProvider and QuarantineMcpConnectorProvider pin remote or wrapped connector catalogs by SHA-256.
- **Transforms**: NamespaceTransform, VisibilityTransform, CapabilityProjectionTransform, ToolTransform plus ResourcesAsToolsTransform.
- **Middleware**: AuthMiddleware, RateLimitMiddleware, SanitizeMiddleware, AdmitWallMiddleware plus EgressFilterMiddleware.

### Step-by-Step Guide: Host-Side TypeScript SDK (@aep/nodelet)

@aep/nodelet (AEP-Components/nodelet-ext/packages/aep-nodelet-ts/) runs natively on Node, Deno or Bun over the typed Rust/WASM leaf kernel dock (StdioLeafKernelDock) with zero embedded JavaScript engine inside WebAssembly:

```ts
import {
  AdmitWallMiddleware,
  AuthMiddleware,
  RateLimitMiddleware,
  SanitizeMiddleware,
  createNodelet,
  emitDeclarativeGapManifest,
} from "@aep/nodelet";

const nodelet = createNodelet("com.example.hello")
  .tool("greet", (args) => "Hello, " + String(args["name"] ?? "world") + "!", {
    description: "Greet caller safely",
    states: ["ready"],
  })
  .resource("config://{key}", (params) => "config:" + (params["key"] ?? "") + "=governed", {
    name: "config",
  })
  .prompt("summary", (args) => "Audit " + (args["topic"] ?? "nodelet"), {
    arguments: ["topic"],
  })
  .middleware(new AuthMiddleware(["did:aep:dev-1"]))
  .middleware(new RateLimitMiddleware(10, 1_000))
  .middleware(new SanitizeMiddleware(true))
  .middleware(new AdmitWallMiddleware(() => ({ allow: true })))
  .build();

const response = nodelet.handleFrame({
  sessionId: "s1",
  callerDid: "did:aep:dev-1",
  tenantId: "acme",
  activeStateId: "ready",
  timestampMs: 1_000,
  frame: {
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name: "ext:com.example.hello:greet", arguments: { name: "Lisbon" } },
  },
});

const gapManifest = emitDeclarativeGapManifest({
  extensionId: "com-example-hello",
  namespace: "com.example.hello",
  verbs: ["greet"],
});
```

### Step-by-Step Guide: aep-nodelet Developer CLI

Build the CLI from the repository root with the standalone manifest under AEP-Components/nodelet-ext/aep-nodelet-cli/Cargo.toml (or use /usr/local/bin/aep-nodelet and /usr/local/bin/aep-scanners from the AEP 2.9 Docker image or tagged GitHub release tarballs). All ten subcommands:

| Command | Purpose | Key flags |
|---------|---------|-----------|
| aep-nodelet new | Scaffold a governed reverse-domain Rust or TypeScript Base Nodelet project with optional local checkout wiring | --namespace, --lang rust/ts, --out, --aep-repo |
| aep-nodelet dev | Validate a nodelet project and optionally poll/reload on source changes | --path, --reload, --max-cycles, --poll-ms |
| aep-nodelet inspect | Inspect a .wasm binary, extension.gaplune manifest or directory with static AI-safety audit | --source-dir, --output json/sarif, --sarif-out, --scanners-bin |
| aep-nodelet sign | Run default DENY-on-miss pre-sign static AI-safety audit then sign with FIPS 204 ML-DSA-65 | --manifest, --wasm, --out, --pubkey-out, --source-dir, --fail-on hard/soft/none, --sarif-out, --scanners-bin |
| aep-nodelet pack-nlab | Package a verified Base Nodelet into an ML-DSA-65 signed NLA Baseplate .nlab bundle after pre-sign SARIF auditing | --manifest, --wasm, --out, --egress, --port, --mcp-transport, --pubkey-out, --source-dir, --fail-on |
| aep-nodelet run | Serve a governed Base Nodelet or verified .wasm / .nlab artifact in bounded Wasmtime over stdio or Streamable-HTTP (with AgentMesh TLS) | --transport stdio/http, --namespace, --bind, --tls-dir, --wasm, --manifest, --nlab, --pubkey, --ready-file, --max-requests |
| aep-nodelet test-inject | Run adversarial prompt-injection and 3rd-party WASM negative-control probes | --namespace, --fault-mode |
| aep-nodelet wrap | Quarantine an unmodified legacy MCP server inside Linux namespace or aep-caw containment behind a persistent live stdio proxy (--serve) or probe mode | --name, --namespace, --command, --arg, --url, --container, --legacy-config, --allow-egress, --serve, --initial-state, --require-os-isolation, --caw-bin, --verify-catalog-per-call, --probe-session, --test-escape, --fault-mode, --auto |
| aep-nodelet init | One-command Linux auto-wrap wizard: discover mcpServers configs, write SHA-256 backups, infer HTTPS egress, rewrite atomically and rollback | --config, --home-dir, --backup-dir, --dry-run, --yes, --rollback, --client-transport |
| aep-nodelet service | Install, inspect or uninstall hardened non-root Linux systemd service units with automatic local AgentMesh TLS provisioning | install / status / uninstall, --name, --namespace, --bind, --user, --unit-dir, --tls-dir, --wasm, --manifest, --nlab, --pubkey, --binary, --dry-run, --purge-tls |

End-to-end CLI workflow:

```bash
# 1. Scaffold a Rust or TypeScript nodelet project (auto-detects local checkout or accepts --aep-repo . for offline builds)
aep-nodelet new text-tools --namespace com.acme.texttools --lang rust --out ./work --aep-repo .
aep-nodelet new text-tools-ts --namespace com.acme.texttoolsts --lang ts --out ./work --aep-repo .

# 2. Validate and watch during development
aep-nodelet dev --path ./work/text-tools --reload --max-cycles 2 --poll-ms 50

# 3. Inspect manifest, binary bounds and static AI-safety SARIF report
aep-nodelet inspect ./work/text-tools --output sarif --sarif-out ./work/audit.sarif.json

# 4. Run adversarial prompt-injection negative controls
aep-nodelet test-inject --namespace com.acme.texttools

# 5. Serve locally over stdio or Streamable-HTTP (default bind listens on loopback port 8910)
aep-nodelet run --transport stdio --namespace com.acme.texttools
aep-nodelet run --transport http --namespace com.acme.texttools --bind <bind-host>:8910

# 6. Quarantine an unmodified legacy MCP server and rewrite mcpServers config
aep-nodelet wrap \
  --name legacy-docs \
  --namespace com.acme.legacydocs \
  --command node --arg ./legacy-mcp.mjs \
  --allow-egress api.example.com \
  --out-config ./work/wrapped-mcp.json \
  --probe-session --test-escape

# 7. Auto-discover, back up and wrap local Linux mcpServers configs in one command (or roll back)
aep-nodelet init --dry-run
aep-nodelet init --yes
aep-nodelet init --rollback ~/.claude.json.aep-backup-<timestamp>-<sha8>.json
aep-nodelet wrap --auto --yes --config ./custom-mcp.json

# 8. Install a hardened non-root Linux systemd service with local AgentMesh TLS
aep-nodelet service install \
  --name crm-demo \
  --namespace com.acme.crm \
  --bind <bind-host>:8910 \
  --user aep \
  --unit-dir /etc/systemd/system \
  --tls-dir /var/lib/aep-nodelet/tls
aep-nodelet service status --name crm-demo --unit-dir /etc/systemd/system
aep-nodelet service uninstall --name crm-demo --unit-dir /etc/systemd/system --purge-tls
```

### Step-by-Step Guide: Publishing Signed 3rd-Party Extensions

Third-party builders publish plug-and-play native-compiled Rust, C or Zig WebAssembly packs under [AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/](../../AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/README.md) without forking core AEP crates:

1. **Choose a reverse-domain namespace**: 1 to 64 lowercase ASCII characters (a-z, 0-9, dot, hyphen or underscore), minimum three dot-separated segments, zero leading/trailing or consecutive dots. Reserved prefixes aep.core.* and agency.newlisbon.* hit deterministic DENY on miss. Exported tools resolve as ext:<reverse-domain>:<verb> (for example ext:com.acme.texttools:count_words).
2. **Compile to WebAssembly within strict sandbox ceilings**: Target wasm32-unknown-unknown in release profile and declare max_memory_pages <= 64 (4 MiB), max_fuel <= 1000000 plus timeout_ms <= 2000 inside extension.gaplune (schema_id gaplune.aep.extension.manifest.v1, kind nodelet_extension). See the reference package at [AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/examples/com-acme-text-tools/](../../AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/examples/com-acme-text-tools/README.md).
3. **Run pre-sign static AI-safety auditing and FIPS 204 ML-DSA-65 signing**:

```bash
cargo build --release --target wasm32-unknown-unknown \
  --manifest-path AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/examples/com-acme-text-tools/Cargo.toml

aep-nodelet sign \
  --manifest AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/examples/com-acme-text-tools/extension.gaplune \
  --wasm rust/target/wasm32-unknown-unknown/release/com_acme_text_tools.wasm \
  --pubkey-out ./signer.pub.hex \
  --sarif-out ./presign-audit.sarif.json
```

aep-nodelet sign invokes aep-scanners repo-scan across model, llmio, agent plus iac rule packs inside a secret-stripped subprocess before writing wasm_sha256 / signer_public_key_hex / signature_hex fields. Any finding meeting --fail-on (default hard) refuses signing cleanly with zero partial signature output.

### Legacy MCP Quarantine Walkthrough (aep-nodelet wrap)

Operators with existing unmodified MCP servers can place them behind aep-nodelet-ext with zero server code edits:

```bash
# Rewrite an existing mcpServers JSON file and verify escape containment
aep-nodelet wrap \
  --name legacy-repo-tools \
  --namespace com.acme.legacyrepo \
  --legacy-config ./mcp-servers.json \
  --allow-egress api.github.com \
  --client-transport stdio \
  --out-config ./mcp-servers.governed.json \
  --probe-session \
  --test-escape
```

The wrapper strips standing host environment secrets, isolates host filesystem access, pins the discovered tool catalog by SHA-256 to defeat mid-session rug-pull drift, projects only active workflow verbs through tools/list (or the two-tool meta-router for caching clients) and wraps returned tool text inside __aep_inert_data envelopes.

### Deploying via NLA Baseplate (.nlab) and Official Business-App Starter Packs

Linux users running NLA Baseplate can package any verified Base Nodelet or any of the six official Apache-2.0 starter packs (HubSpot, Odoo, Slack, GitHub, Stripe and Postgres under [AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/](../../AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/README.md)) into an ML-DSA-65 signed .nlab bundle after mandatory pre-sign SARIF 2.1.0 auditing:

```bash
# 1. Build a starter pack (for example HubSpot CRM) and pack it into a signed Baseplate .nlab bundle
cargo build --release --target wasm32-unknown-unknown \
  --manifest-path AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/starters/com-aep-starter-hubspot/Cargo.toml

aep-nodelet pack-nlab \
  --manifest AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/starters/com-aep-starter-hubspot/extension.gaplune \
  --wasm rust/target/wasm32-unknown-unknown/release/com_aep_starter_hubspot.wasm \
  --out ./hubspot.nlab \
  --pubkey-out ./publisher.pub \
  --egress api.hubapi.com \
  --port 8910 \
  --mcp-transport streamable_http

# 2. Trust, approve egress in plain words and run directly under NLA Baseplate (UI on port 8400)
baseplate trust ./publisher.pub
baseplate add ./hubspot.nlab --allow egress:api.hubapi.com --allow port:8910
baseplate serve
```

NLA Baseplate enforces SSRF-safe egress:<host> grants with DENY on miss and surfaces live Allow or Deny request rows on the port 8400 Control Canvas whenever an egress grant is revoked or escalated.

### Troubleshooting and Deterministic Refusal Codes

| Refusal condition | Deterministic signal | Operator action |
|-------------------|----------------------|-----------------|
| Caller invokes a verb outside active state projection | JSON-RPC -32004 (aep.nodelet.verb_not_projected) listing active state ID and admissible verbs | Refresh tools/list or call aep_list_active_verbs before retrying |
| Third-party namespace uses reserved aep.core.* or agency.newlisbon.* | NodeletNamespaceError / CLI validation exit 1 | Rename to a reverse-domain namespace you control with at least three segments |
| Pre-sign static AI-safety audit detects hard findings | aep-nodelet sign exits nonzero with zero signature_hex or signer.pub.hex written | Inspect --sarif-out findings, remediate unsafe sinks or configs then rerun sign |
| Wrapped legacy MCP tool schema drifts mid-session | JSON-RPC -32005 (aep.nodelet.catalog_rug_pull_detected) | Re-audit the upstream MCP server version before re-pinning the catalog digest |
| Third-party WASM exceeds sandbox ceilings | aep-extension-loader DENY on load | Keep max_memory_pages <= 64 (4 MiB), max_fuel <= 1000000 plus timeout_ms <= 2000 |

## Layout

| Path | Role |
|------|------|
| Cargo.toml | Standalone zero-external-dependency crate manifest for aep-nodelet-ext (wasm32-wasip2 and native) |
| wit/aep-nodelet-ext.wit | Explicit host-vs-guest WIT contract (aep:nodelet-ext@0.1.0) |
| src/airlock.rs | Sideways Streamable-HTTP and stdio MCP JSON-RPC airlock handler |
| src/projection.rs | Dynamic capability projection, -32004 stale-verb denial and two-tool meta-router |
| src/sanitizer.rs | Strict RFC 8259 parser, invisible-Unicode stripping, C2PA provenance and __aep_inert_data taint envelopes |
| src/pulse.rs | 1000 ms pulse slot binding, Element ID generation, state-hash progression lock and turn TTLs |
| src/ledger.rs | Hash-chained RFC 6962 Merkle inclusion receipt builder over HostCrypto |
| src/namespace.rs | Reverse-domain 3rd-party namespace validator and reserved-prefix squat refusal |
| src/providers.rs | LocalProvider, ExtensionProvider plus ConnectorProvider |
| src/transforms.rs | NamespaceTransform, VisibilityTransform, CapabilityProjectionTransform, ToolTransform plus ResourcesAsToolsTransform |
| src/middleware.rs | Ordered bidirectional Admit-backed middleware pipeline |
| src/quarantine.rs | QuarantineMcpConnectorProvider for unmodified legacy MCP server isolation |
| src/host.rs | Host traits (HostTls, HostPqc, HostBiscuit, HostCrypto, HostSeccomp, HostBaseNode) and ReferenceHost |
| aep-nodelet-macros/ | Zero-dependency Rust procedural macros (aep_tool, aep_resource, aep_prompt) |
| aep-nodelet-cli/ | aep-nodelet developer CLI (new, dev, inspect, sign, pack-nlab, run, test-inject, wrap, init, service) |
| packages/aep-nodelet-ts/ | Host-side @aep/nodelet TypeScript SDK and Vitest suite |
| examples/ | 10-line hello_world_nodelet.rs and performance evaluation example |
| tests/ | Composition and legacy MCP quarantine integration test suites |

## Interfaces

- **WIT package (aep:nodelet-ext@0.1.0)**:
  - Host imports: host-tls, host-pqc, host-biscuit, host-crypto, host-seccomp plus host-base-node.
  - Guest exports: attestation, namespace-validator, pulse-admit, capability-projection, metadata-sanitizer, evidence-ledger plus sideways-airlock.
- **Rust crates**: aep-nodelet-ext, aep-nodelet-macros plus aep-nodelet-cli.
- **TypeScript package**: @aep/nodelet (AEP-Components/nodelet-ext/packages/aep-nodelet-ts/src/index.ts).
- **Component registry**: AEP-Base-Node/AEP-Registry/catalog.json (id nodelet-ext) and AEP-Base-Node/AEP-Registry/components/nodelet-ext.json.

## Limits

- Runtime WebAssembly guest budget: aep-nodelet-ext.wasm (wasm32-wasip2 release build) remains strictly under 250 KiB with forbid(unsafe_code) and zero external crate dependencies.
- Static repository AI-safety scanning remains out of the runtime WASM guest binary and executes exclusively inside developer and CI tooling (aep-scanners and aep-nodelet-cli).
- Strict 3rd-party extension ceilings enforced by aep-extension-loader: max_memory_pages <= 64 (4 MiB), max_fuel <= 1000000 plus timeout_ms <= 2000.
- Reserved namespaces aep.core.* and agency.newlisbon.* deny on miss for all 3rd-party nodelets and mount() calls.

## Run and test

```bash
# Core nodelet and macros test suites
cargo test --manifest-path AEP-Components/nodelet-ext/Cargo.toml --workspace

# Build aep-scanners first (required by the pre-sign static audit gate) then run aep-nodelet-cli tests
cargo build -p aep-scanners --bin aep-scanners
cargo test --manifest-path AEP-Components/nodelet-ext/aep-nodelet-cli/Cargo.toml

# Build the < 250 KiB wasm32-wasip2 leaf kernel
cargo build --release --target wasm32-wasip2 \
  --manifest-path AEP-Components/nodelet-ext/Cargo.toml \
  --bin aep-nodelet-ext

# TypeScript @aep/nodelet SDK tests (export AEP_NODELET_EXT_BIN to also run the live StdioLeafKernelDock test)
cargo build --manifest-path AEP-Components/nodelet-ext/Cargo.toml --bin aep-nodelet-ext
AEP_NODELET_EXT_BIN=./rust/target/debug/aep-nodelet-ext npx vitest run AEP-Components/nodelet-ext/packages/aep-nodelet-ts

# Verify all six official starter packs compile, sign and load through aep-extension-loader
cargo test -p aep-extension-loader

# Build aep-scanners and run static AI-safety audit against reference 3rd-party extension
cargo build -p aep-scanners --bin aep-scanners
./rust/target/debug/aep-scanners repo-scan \
  AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/examples/com-acme-text-tools \
  --output sarif --fail-on hard
```

## Related documents

- [README.md](../../README.md) for the AEP 2.9 overview and Base Nodelets quickstart
- [AEP-Components/README.md](../README.md) for the AEP 2.9 component map
- [AEP-Components/scanners/README.md](../scanners/README.md) for the pure-Rust static AI-safety rule packs and SARIF 2.1.0 CLI
- [AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/README.md](../../AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/README.md) for signed 3rd-party extensions plus the six official business-app starter packs (HubSpot, Odoo, Slack, GitHub, Stripe plus Postgres)
- [AEP-Base-Node/README.md](../../AEP-Base-Node/README.md) for the parent AEP 2.9 Base Node kernel
- [AEP-Components/mcp-security/README.md](../mcp-security/README.md) for runtime MCP tool payload scanning
