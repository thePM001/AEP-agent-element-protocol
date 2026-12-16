# AEP-NAMESPACE-EXTENSIONS

Unified signed WebAssembly extension contract shared across AEP 2.9 Base Node, External Base Nodelets (aep-nodelet-ext) and AEP 3.0 AX Runspaces.

## Directory layout

```text
AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/
├── README.md
├── aep-extension-loader/          # Signed wasm_extension and nodelet_extension manifest validator and loader
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs
│       └── namespace.rs           # Reverse-domain 3rd-party namespace validator and reserved-prefix guard
└── examples/
    ├── ucb-schema-validator/      # Reference deterministic typed UCB schema validator wall (wasm_extension)
    │   ├── Cargo.toml
    │   ├── extension.gaplune
    │   └── src/lib.rs
    └── com-acme-text-tools/       # Reference 3rd-party signed reverse-domain nodelet_extension pack
        ├── Cargo.toml
        ├── README.md
        ├── extension.gaplune
        └── src/lib.rs
└── starters/                      # Six official Apache-2.0 zero-unsafe business-app starter packs
    ├── aep-starter-sdk/           # Shared zero-unsafe workflow-state (-32004), SSRF and inert-data SDK
    ├── com-aep-starter-hubspot/   # HubSpot CRM (api.hubapi.com)
    ├── com-aep-starter-odoo/      # Odoo ERP (operator-configured ERP host)
    ├── com-aep-starter-slack/     # Slack (slack.com)
    ├── com-aep-starter-github/    # GitHub (api.github.com)
    ├── com-aep-starter-stripe/    # Stripe Billing (api.stripe.com)
    └── com-aep-starter-postgres/  # Postgres (operator-configured DB host)
```

## Security boundary and sandbox ceilings

Every extension under AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/ executes inside aep-wasm-sandbox (AEP-Components/wasm/crate/) with strict deterministic bounds enforced by aep-extension-loader:

- **Native-compiled WebAssembly modules**: Strict in-process bounds apply to native-compiled Rust, C or Zig wasm32 modules (max_memory_pages <= 64 for a 4 MiB ceiling, max_fuel <= 1000000 plus timeout_ms <= 2000).
- **Signed GAPLUNE manifest**: Each extension folder requires an extension.gaplune manifest (schema_id gaplune.aep.extension.manifest.v1 with kind wasm_extension or nodelet_extension) carrying a wasm_sha256 binary pin and a FIPS 204 ML-DSA-65 detached signature from a registered trusted signer.
- **DENY on miss**: Unsigned, untrusted, tampered, over-budget or fuel-exhausting modules hit deterministic DENY on miss with zero private-key visibility and zero direct ledger write access.
- **Zero proprietary runtime code**: AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/ carries zero proprietary AEP 3.0 Runspaces engine code.

## Reverse-domain 3rd-party namespacing

Signed nodelet_extension packages follow the canonical reverse-domain namespace convention enforced by aep-extension-loader/src/namespace.rs and aep-nodelet-ext:

- **Syntax**: 1 to 64 lowercase ASCII characters (a-z, 0-9, dot, hyphen or underscore), minimum three dot-separated segments, zero leading/trailing or consecutive dots (for example com.acme.texttools).
- **Reserved prefixes**: Third-party extensions declaring aep.core.* or agency.newlisbon.* hit 100 % deterministic DENY on miss.
- **Canonical verb addressing**: Exported tools mount collision-free as ext:<reverse-domain>:<verb> (for example ext:com.acme.texttools:count_words and ext:com.acme.texttools:normalize_text).

## Pre-sign static AI-safety audit requirement

Before minting a FIPS 204 ML-DSA-65 signature for any nodelet_extension package, aep-nodelet sign invokes aep-scanners repo-scan across all four pure-Rust linear-time static AI-safety rule packs (model, llmio, agent plus iac) inside a secret-stripped subprocess:

```bash
# 1. Inspect manifest, WASM sandbox bounds and static AI-safety SARIF output
aep-nodelet inspect \
  AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/examples/com-acme-text-tools \
  --output sarif --sarif-out ./com-acme-audit.sarif.json

# 2. Build the release wasm32 module
cargo build --release --target wasm32-unknown-unknown \
  --manifest-path AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/examples/com-acme-text-tools/Cargo.toml

# 3. Run mandatory pre-sign audit and sign with FIPS 204 ML-DSA-65
aep-nodelet sign \
  --manifest AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/examples/com-acme-text-tools/extension.gaplune \
  --wasm rust/target/wasm32-unknown-unknown/release/com_acme_text_tools.wasm \
  --pubkey-out ./signer.pub.hex \
  --sarif-out ./presign.sarif.json
```

Any hard finding across unsafe model deserialization, LLM-to-sink flows, ambient-permission agent configs or AI IaC misconfigurations blocks signature minting deterministically with zero signature_hex or signer.pub.hex written.

## Reference extensions

### examples/ucb-schema-validator (wasm_extension)

Compiles to wasm32-unknown-unknown with zero external dependencies and exposes:

- evaluate(verb_code: i32) -> i32 returning 1 for safe zero-shell UCB verb codes (100 through 103) and 0 otherwise.
- reset_envelope() plus push_envelope_byte(byte: i32) -> i32 plus validate_envelope() -> i32 validating bounded ucb:v1;verb=<name>;scope=<scope> envelopes.

### examples/com-acme-text-tools (nodelet_extension)

Reference 3rd-party signed reverse-domain Base Nodelet extension pack ([README](examples/com-acme-text-tools/README.md)):

- **Namespace**: com.acme.texttools (ucb_domain: com.acme.texttools).
- **Canonical verbs**: ext:com.acme.texttools:count_words and ext:com.acme.texttools:normalize_text.
- **Sandbox ceilings**: max_memory_pages: 32 (2 MiB, within the 64-page / 4 MiB ceiling), max_fuel: 250000 (within the 1000000 ceiling) and timeout_ms: 500 (within the 2000 ms ceiling).

## Official business-app starter packs (starters/)

Six Apache-2.0 zero-unsafe reverse-domain starter packs ship pre-configured with read-versus-write workflow state projection (blocking unprojected write or approval verbs in read state with JSON-RPC -32004), strict SSRF egress allowlists, mandatory __aep_inert_data output wrapping and dual packaging for both extension.gaplune and NLA Baseplate .nlab bundles:

| Starter pack | Namespace | Default egress host | Read-state verbs | Write or approval verb |
|--------------|-----------|---------------------|------------------|------------------------|
| starters/com-aep-starter-hubspot | com.aep.starter.hubspot | api.hubapi.com | list_contacts, get_deal | create_contact_note (write) |
| starters/com-aep-starter-odoo | com.aep.starter.odoo | operator ERP host | search_partners, read_invoice | create_draft_order (write) |
| starters/com-aep-starter-slack | com.aep.starter.slack | slack.com | list_channels, read_thread | post_message (write) |
| starters/com-aep-starter-github | com.aep.starter.github | api.github.com | list_issues, get_pull_request | create_issue_comment (write) |
| starters/com-aep-starter-stripe | com.aep.starter.stripe | api.stripe.com | list_invoices, get_customer | create_payment_link (write) |
| starters/com-aep-starter-postgres | com.aep.starter.postgres | operator DB host | query_readonly (SELECT only) | execute_parameterized (approve) |

Every starter compiles to wasm32-unknown-unknown with forbid(unsafe_code), obeys max_memory_pages <= 64, max_fuel <= 1000000 plus timeout_ms <= 2000, passes aep-scanners repo-scan with 0 findings and packs into signed .nlab bundles via aep-nodelet pack-nlab.

## Related documents

- [AEP-Components/nodelet-ext/README.md](../../AEP-Components/nodelet-ext/README.md) for the complete Base Nodelets developer guide and aep-nodelet CLI reference
- [AEP-Components/scanners/README.md](../../AEP-Components/scanners/README.md) for the four static AI-safety rule packs and OASIS SARIF 2.1.0 CLI
- [AEP-Base-Node/AEP-Registry/components/community-extension-template.json](../../AEP-Base-Node/AEP-Registry/components/community-extension-template.json) for the community extension registry template
