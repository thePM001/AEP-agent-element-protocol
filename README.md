# AEP v 2.9 - Agent Element Protocol

**Total AI Output Control - Vertically integrated protocol for all agentic setups**

**Version 2.9**
**Author:** thePM_001 ([https://x.com/thePM_001](https://x.com/thePM_001))  
**Licence:** Apache-2.0  
**Public repository:** [https://github.com/thePM001/AEP-agent-element-protocol](https://github.com/thePM001/AEP-agent-element-protocol)

**AEP page on the NLA website:** https://aep.newlisbon.agency

**How to best explore the basics of AEP ? - Copy the repo URL into your LLM chat of choice that has internet search capability (Grok, Gemini, ChatGPT, Opus, etc.) and let the AI explain it to you.**

**[AEP secure deployment guide](AEP-User-Experience/docs/AEP-2.9-SECURE-DEPLOYMENT-GUIDE.md)** | **[Autonomous operator workflows guide](AEP-User-Experience/docs/AUTONOMOUS-OPERATOR-WORKFLOWS.md)** | **[Mini Weightspace Re-Programming guide](AEP-User-Experience/docs/MINI-WEIGHTSPACE-REPROGRAMMING-GUIDE.md)**

---

## What AEP does

### Total AI output control

AEP (Agent Element Protocol) is an advanced deterministic mechanism for total control of AI output. An agent does not get to run a tool, change a screen, fire a workflow, call an API, move money or change infrastructure until the Base Node, the local kernel, allows that output. Unapproved model output remains unapproved and does not become a live action, when it violates the policies encoded in your AEP policy hyperlattice.

### Every surface the agent can touch

The control mechanism sits in front of interfaces, workflows, REST APIs, event systems, infrastructure as code, smart contracts and agent commerce. The AI proposes work, AEP validates it and only compliant output executes.

## How one action is judged

Every action follows one path. The numbers are the numbers of the 20 main components in the next section.

```mermaid
flowchart LR
  P[Agent proposal] --> C[Sealed capsule on the Lattice Channels 08]
  X[External system] --> U[UCB 02]
  U --> C
  C --> D[Dock of the Base Node 01]
  D --> T[Base Node Pulse 10 freezes and waits 1000 ms]
  T --> E[Unified Validation Envelope 03]
  E --> A[Admit Gate 04 with Scanners 12 and GAP policy 06]
  A --> R[Ledger row then the allowed action]
```

1. An agent or a component writes a proposal: the action it wants and the data for it.
2. The proposal is sealed in a capsule, an encrypted and signed message, on the Lattice Channels (08).
3. A component of this tree sends the capsule straight to a dock, a socket of the Base Node (01). An external system hands its work to UCB (02), which checks the task contract and seals the capsule for it.
4. The dock verifies the seal, the age of the capsule and that the same bytes were not sent before. A plain message without a seal is refused and logged.
5. The Base Node Pulse (10) freezes the clock when the capsule arrives and keeps the capsule for 1000 ms.
6. The proposal enters the Unified Validation Envelope (03), which collects 15 walls. A wall is one named check with an open or closed result.
7. The Admit Gate (04) judges every wall in one pass, together with the result of the Scanners (12) and the written GAP policy (06). The order of the walls does not change the answer and a missing answer counts as deny.
8. A deny lists every closed wall with its reason. A retry must seal a new capsule.
9. On allow the Base Node first writes a row to its runtime ledger, the SQLite lattice log. It then applies the action. The CAW (11) runs each host command of an agent inside its own gVisor sandbox, see section 11.
10. The client asks for the result with the hash of its capsule on the same dock.

AEP 2.9 is a reference protocol library: a set of working components a builder attaches to a system. The Base Node is the kernel. Every other folder is a protocol component, a runtime installer or a document.

## Five foundational shells and integration layers

Before the 20 main protocol components, five overarching layers bind AEP 2.9 to desktop plus server WASM hosting, live agent sessions, policy hyperlattices, signed extensions and NLA Fa:

| Layer | What it is | Home folder | README |
|-------|------------|-------------|--------|
| NLA Baseplate | Local Apache-2.0 Wasmtime 48 runtime, ML-DSA-65 signed .nlab bundle host, plain-word DENY on miss capability gate, Base Nodelet host bridge, live Visual GAP capability topology projection (baseplate topology and /api/topology), Linux verified installer, Windows NSIS setup (Desktop icon and Start Menu shortcuts) and starter AEP 2.9 plus Receipt Verifier bundles | AEP-Baseplate/ | [README](AEP-Baseplate/README.md) |
| COSHELL Basic | Bounded Apache-2.0 agent session cell runner (`aep-coshell`) uniting gVisor CAW (11), Base Node dock admission (01), Scanners (12), dynAEP 2.0 (07) and AEP Workspaces (19) with hash-chained local audit logs | `AEP-COSHELL-BASIC/` | [README](AEP-COSHELL-BASIC/README.md) |
| Hyperlattice Wrap | Policy hyperlattice and custom sub-lattice wrap governing cross-component policy composition and runtime policy envelopes over dynAEP (07) and GAP (06) | `AEP-Components/hyperlattice/` | [README](AEP-Components/hyperlattice/README.md) |
| AEP Namespace Extensions | Unified ML-DSA-65 signed WebAssembly extension loader (`aep-extension-loader`) and reference UCB schema validator wall running inside bounded `aep-wasm-sandbox` memory and fuel limits | `AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/` | [README](AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/README.md) |
| AEP FA Connectors | Unified Rust (`aep-runspace-sdk`) and TypeScript (`@aep/sdk`) `openRunspace` connectors to NLA Fa over dual HTTP/MCP and `.aep-cart` v2 cartridge-dock transports | `AEP-User-Experience/AEP-FA-CONNECTORS/` | [README](AEP-User-Experience/AEP-FA-CONNECTORS/README.md) |

## 20 main components

The numbers and names follow the AEP page at https://aep.newlisbon.agency. The data file [`AEP-Components/component-map.json`](AEP-Components/component-map.json) lists every folder of each component.

```mermaid
flowchart TB
  subgraph ENTRY[Entry and transport]
    C02[02 UCB]
    C08[08 Lattice Channels]
    C13[13 AgentMesh]
  end
  subgraph KERNEL[Kernel]
    C01[01 AEP Base Node]
    C10[10 Base Node Pulse]
    C03[03 Unified Validation Envelope]
    C04[04 Admit Gate]
  end
  subgraph POLICY[Policy and content]
    C06[06 GAP]
    C07[07 dynAEP]
    C12[12 Scanners]
    C18[18 TLA+]
  end
  subgraph RUN[Execution]
    C05[05 Graph Engine]
    C11[11 CAWs]
    C17[17 Model Gateway]
    C14[14 Economics]
  end
  subgraph CODE[Coding governance]
    C19[19 AEP Workspaces]
    C20[20 EDEs]
  end
  subgraph RECORD[Record]
    C09[09 Evidence Ledger]
    C15[15 Lattice Memory]
    C16[16 Intent Ledger]
  end
  ENTRY --> KERNEL
  POLICY --> KERNEL
  KERNEL --> RUN
  CODE --> KERNEL
  CODE --> RUN
  KERNEL --> RECORD
  RUN --> RECORD
  CODE --> RECORD
```

Readiness scale (implementation vs plan - estimated by Gemini 4 Neon on 29.11.2026 and 30.11.2026):

- **Active - Hardening**: Live and wired in the default runtime; core architecture works while specific security or edge-case hardening items remain open.
- **Active - Partial**: Live for a core subset of the concept; major planned features or parity gaps remain open.
- **Standalone / Early**: Working library or CLI with tests; unwired from the default Base Node runtime and missing key planned enforcement.
- **Prototype / Unwired**: Early code or skeleton with zero production callers and major unbuilt capabilities vs plan.

| No | Component | Readiness | Vs plan | What it is | Home folder | README |
|----|-----------|-----------|---------|------------|-------------|--------|
| 01 | AEP Base Node | Active - Hardening | 80 % | The local governance kernel that opens every sealed capsule, judges it and applies only the allowed action | `AEP-Base-Node/` | [README](AEP-Base-Node/README.md) |
| 02 | UCB | Active - Hardening | 94 % | The Universal Connect Bridge, the airlock through which the work of an external system reaches the Base Node as a sealed capsule | `AEP-Base-Node/AEP-Docks/ucb/` | [README](AEP-Base-Node/AEP-Docks/ucb/README.md) |
| 03 | Unified Validation Envelope | Active - Hardening | 92 % | The single container in which every validation target of an action is checked in a single pass | `AEP-Components/envelope/` | [README](AEP-Components/envelope/README.md) |
| 04 | Admit Gate | Active - Hardening | 93 % | The pass in which every wall of an action is collected and judged together, with deny as the default | `AEP-Components/admit/` | [README](AEP-Components/admit/README.md) |
| 05 | Graph Engine | Active - Hardening | 86 % | The workflow runner behind every run, with parallel joins and hash-chained checkpoints after each node | `AEP-Components/graph-engine/` | [README](AEP-Components/graph-engine/README.md) |
| 06 | GAP | Active - Hardening | 92 % | Governed Agentic Programming, the instruction language of every policy and agent profile, with native Rust aep-gap Draft 2020-12 v1.3 validator, gapdsl evaluator, policy-engine bridge and Visual GAP (aep-vgraph-ir) MIMO-FSM capability topology compiler | AEP-Components/gap/ | [README](AEP-Components/gap/README.md) |
| 07 | dynAEP | Active - Hardening | 92 % | The runtime for time rules and causal event order, with the hyperlattice as its policy wrap | `AEP-Components/dynAEP/` | [README](AEP-Components/dynAEP/README.md) |
| 08 | Lattice Channels | Active - Hardening | 80 % | The encrypted transport on which every message travels to the Base Node as a sealed capsule | `AEP-Components/lattice-channels/` | [README](AEP-Components/lattice-channels/README.md) |
| 09 | Evidence Ledger | Active - Hardening | 92 % | Coupled Double-Helix Dual-DAG audit and attestation layer (EntryDAG + VerificationDAG), 5-axis product-poset coordinates, RFC 6962 Merkle consistency proofs, native ML-DSA-65 + Ed25519 witnesses and read-only Base Node anchor bridge | `AEP-Components/evidence-ledger/` | [README](AEP-Components/evidence-ledger/README.md) |
| 10 | Base Node Pulse | Active - Hardening | 95 % | Compiled 1000 ms discrete-time pulse with dual-clock freeze, clamped 50 ms / 5000 ms bounds, O(N log N) `_sequenceNumber` batch beat, poison-safe 1 Hz interval driver, event-driven collect and CLI binary | `AEP-Components/base-node-pulse/` | [README](AEP-Components/base-node-pulse/README.md) |
| 11 | CAWs | Active - Hardening | 70 % | The host sandboxes in which an agent process runs under the written policy. The Rust CAW runs each command in gVisor, on the host or in the Docker image | `AEP-CAWs-RustGvisor/` | [README](AEP-CAWs-RustGvisor/README.md) |
| 12 | Scanners | Active - Hardening | 90 % | The content scanners, which read the text of a proposal for secrets, personal data, injection and more | `AEP-Components/scanners/` | [README](AEP-Components/scanners/README.md) |
| 13 | AgentMesh | Active - Hardening | 92 % | Hardened local issuance X.509 CA, CRL revocation, SPIFFE Workload API UDS client, signed W3C `did:aep`, mTLS and trust-anchored TypeScript SDK in `AEP-Components/agentmesh/crate/` | `AEP-Components/agentmesh/` | [README](AEP-Components/agentmesh/README.md) |
| 14 | Economics | Active - Hardening | 92 % | Exact integer micro-USD accounting, durable hierarchical and velocity budgets, hardened x402 payments and native Evidence Ledger, Scanners, dynAEP and GAP Admit integration | `AEP-Components/economics/` | [README](AEP-Components/economics/README.md) |
| 15 | Lattice Memory | Active - Hardening | 93 % | Non-hyperbolic verdict and trajectory memory with sublinear 13-band Multi-Index Hashing, Bitset256 FCA concept closures, segmented logs, policy-scoped 16-shard ExactMemo, WIT `aep:memory@2.9.0` WASM core, `@aep/lattice-memory` TypeScript parity and Double-Helix Evidence Ledger anchoring | `AEP-Components/lattice-memory/` | [README](AEP-Components/lattice-memory/README.md) |
| 16 | Intent Ledger | Active - Hardening | 92 % | Append-only signed canonical provenance chain and public Dual-Galois geometric verifier (Morpho-Logic, Bounded FCA, Ultrametric, Tropical and Betti-0) in `AEP-Components/intent-ledger/` | `AEP-Components/intent-ledger/` | [README](AEP-Components/intent-ledger/README.md) |
| 17 | Model Gateway | Active - Hardening | 88 % | The governed route for model calls to several providers, with checks on the stream | `AEP-Components/model-gateway/` | [README](AEP-Components/model-gateway/README.md) |
| 18 | TLA+ | Active - Hardening | 90 % | The formal models of the kernel rules and the checker for their shape | `AEP-Components/tla/` | [README](AEP-Components/tla/README.md) |
| 19 | AEP Workspaces | Active - Partial | 70 % | The declarative multi-repository topology layer that pairs EDE drafts with isolated CAW sandboxes across dev, review and release lanes plus Visual GAP graph-check and graph-export verification | AEP-Workspaces/ | [README](AEP-Workspaces/README.md) |
| 20 | EDEs | Active - Hardening | 75 % | Enforced Draft Environments, in which a coding agent proven by its registered ML-DSA-65 key changes a repository only through a scanned draft whose git folder and sealed record remain outside the editable tree | `AEP-Components/ede/` | [README](AEP-Components/ede/README.md) |

## Quick start

### Docker (recommended)

```bash
cp .env.example .env
docker compose up -d --build
```

Lattice transport, the registry and conformance stay on the public path.

The image runs as the user `aep`, which is not root. A data volume of an earlier image that ran as root needs one `chown` to that user and the container prints the command. To run agent commands in the gVisor sandbox of the CAW (11) inside the image, add `docker-compose.caw.yml`. The gVisor pin covers amd64. On a host that restricts user namespaces through AppArmor, such as Ubuntu 23.10 and later, run `sudo bash AEP-CAWs-RustGvisor/proof/install-runsc.sh` once and add `-f docker-compose.caw-apparmor.yml` as well:

```bash
docker compose -f docker-compose.yml -f docker-compose.caw.yml up -d --build
```

### Coding agents (Claude Code, Cursor, Codex)

After Base Node activation, initialize governance using the **CLI baked into the Docker image**:

```bash
docker compose -f docker-compose.public.yml exec aep aep init codex
docker compose -f docker-compose.public.yml exec aep aep init claude-code
docker compose -f docker-compose.public.yml exec aep aep init cursor
```

### COSHELL Basic (`aep-coshell`)

AEP 2.9 ships **COSHELL Basic** ([`AEP-COSHELL-BASIC/`](AEP-COSHELL-BASIC/), [README](AEP-COSHELL-BASIC/README.md)), a bounded Apache-2.0 session cell runner that unites the Rust and gVisor CAW (11), AEP Base Node kernel dock admission (01) plus Scanners (12), embedded dynAEP 2.0 (07) and AEP Workspaces (19) into one single-shot CLI (spawn, exec, deliver, status, terminate, audit-verify and doctor) with SHA-256 hash-chained local audit logs. Adding `docker-compose.caw.yml` enables `COSHELL=1` alongside `CAW=1`. You can also test it from source:

```bash
cargo test -p aep-coshell
bash AEP-COSHELL-BASIC/proof/coshell-basic-e2e.sh
```

### Local development (source build)

```bash
# Rust workspace (artifacts in rust/target/)
cargo test --workspace
cargo build --release -p aep-base-node
./rust/target/release/aep-base-node --self-test

# Checks that block a merge
cargo fmt --all --check
RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets

# TypeScript and mjs components
npm ci
npm run typecheck
npm run lint
npm test

# Fresh Docker test stack (isolated volume, visual install wizard)
docker compose -f docker-compose.test-fresh.yml up -d --build
open http://$AEP_HOST:8524/install

# Root check and conformance battery
node aep-check.mjs
./AEP-Components/conformance/runner/run.sh
```

## 01 / AEP Base Node

**What it is:** The Base Node is the governance kernel of AEP. It runs on your own machine as one daemon and no action of an agent becomes live before it allows the action.

```mermaid
flowchart TB
  T1[Kernel zone: docks and the kernel pulse pass]
  T2[Wall set: every written wall judged together]
  T3[Dispatch: runtime ledger, registry and Apply]
  T4[Potomitan mesh crate below the node]
  T1 --> T2 --> T3 --> T4
```

**What ships in 2.9:** The daemon `aep-base-node` listens on four Unix socket docks named inference, validation, regulation and future. It verifies each sealed capsule, keeps it for one pulse, judges every wall in one pass, writes the runtime ledger and only then applies the action. The Data Dock serves admitted records as JSON on port 8413. The component registry, the Agent Control Hub and the Potomitan mesh crate live in the same folder. The Potomitan crate ships a packet plane with tests. The shipped daemon reads the mesh peer file and reports the mesh mode in its health answer. Mesh traffic from the daemon is planned. A multi base node mode exists as an optional experimental crate outside the default build.

**Readiness vs plan:** Active - Hardening (80 %, estimated by Gemini 4 Neon on 29.11.2026) - Live daemon with four docks, ML-KEM/ML-DSA, Hub and Data Dock; rate-limit order, TLS handshake timeout, Data Dock async offload, Potomitan packet authentication and multi-node federation remain open.

**Where it lives:** [AEP-Base-Node/](AEP-Base-Node/) with the crate in AEP-Base-Node/AEP-Crate/, plus AEP-Components/kernel-types/, AEP-Components/live-entry/ / AEP-Components/one-live-evaluation/ / AEP-Components/wall-set-backpressure/ plus [AEP-Components/nodelet-ext/](AEP-Components/nodelet-ext/README.md).

**Run and test:** `cargo build --release -p aep-base-node` / `./rust/target/release/aep-base-node --self-test` and `cargo test -p aep-base-node --lib`. The component README has the detail: [`AEP-Base-Node/README.md`](AEP-Base-Node/README.md).

## 02 / UCB

**What it is:** The Universal Connect Bridge (UCB) is the airlock for systems outside AEP, for example LangGraph, an MCP server, AutoGen, CrewAI or a custom HTTP agent. It lets such a system hand work to the Base Node without access to a dock socket.

```mermaid
flowchart LR
  EXT[External system] --> ING[UCB ingest on port 8412]
  ING --> MAN[Task manifest check]
  MAN --> VAL[Confined validator process]
  VAL --> CAP[Sealed capsule]
  CAP --> DOCK[Validation dock of the Base Node]
```

**What ships in 2.9:** The service `aep-ucb` listens on port 8412 with constant-time reloadable key authentication, optional client-certificate mTLS and fair rate/slot quotas. Every ingest needs a task manifest, the written contract of the external agent, staged under isolated `.staging/` leases until Admit completes. UCB invents none: without a manifest the ingest is refused. `UCB_PROVENANCE_STRICT=1` is on by default for signed ML-DSA-65 provenance (`=0` opts into legacy unsigned mode). Each ingest and egress check runs in a separate process confined by seccomp W^X and RLIMIT bounds using raw-byte collect-all scanning (`perimeter-v1`, plus opt-in `paper005-vsa`). UCB also ships model delegation with Draft 2020-12 JSON Schema validation and a `ProposerGrader` circuit breaker, atomic inverse-delta rollback over an O(1) node-keyed HMAC-SHA256 journal with persistent `ReplayIndex`, a pre-Admit gated egress proxy and an MCP adapter. Both UCB and the Base Node internal Unix-socket docks share the native `aep-dock-transport` crate for in-process PQ frame sealing and length-bounded transport. Components of this tree talk to the Base Node docks directly, so UCB is optional and `UCB=0` turns it off.

**Readiness vs plan:** Active - Hardening (94 %, estimated by Gemini 4 Neon on 02.12.2026) - Hardened airlock with strict egress header allowlist and pre-Admit UCB_EGRESS gating plus confined outbound/inbound scanning, delegate Draft 2020-12 JSON Schema, ProposerGrader circuit breaker and env allowlist, default UCB_PROVENANCE_STRICT=1 ML-DSA-65 provenance, live AgentMesh did:aep plus optional mTLS, constant-time reloadable auth and fair rate/slot quotas, raw-byte sandboxed collect-all validation with depth-32/4096-key caps and seccomp W^X plus RLIMIT confinement, isolated .staging/ manifest leases, O(1) node-keyed HMAC-SHA256 journal with persistent ReplayIndex and atomic inverse-delta rollback, shared native aep-dock-transport in-process PQ sealing, opt-in paper005-vsa profile, THREAT_MODEL UB-1 through UB-12, conformance CC-38/CC-39 and TLC-verified UcbAirlock.tla.md.

**Where it lives:** [`AEP-Base-Node/AEP-Docks/ucb/`](AEP-Base-Node/AEP-Docks/ucb/), the dock specs in `AEP-Base-Node/AEP-Docks/`, plus `AEP-Components/dock-line-reader/`, `AEP-Components/dock-post-beat-collect/`, `AEP-Components/dock-request-poison/` / `AEP-Components/dock-transport/` and `AEP-Components/egress-address/`.

**Run and test:** `cargo build --release -p aep-ucb` and `cargo test -p aep-ucb`. The component README has the detail: [`AEP-Base-Node/AEP-Docks/ucb/README.md`](AEP-Base-Node/AEP-Docks/ucb/README.md).

## 03 / Unified Validation Envelope

**What it is:** The envelope is the one container for everything the kernel checks about an action. All checks see the same frozen snapshot and run in a single pass, so no rule can depend on the order of another rule.

```mermaid
flowchart LR
  ACT[One action with agent, scene, time and channel] --> SNAP[One frozen snapshot]
  SNAP --> WALLS[15 walls evaluated in one pass]
  WALLS --> RES[One result with every closed wall]
```

**What ships in 2.9:** The crate `aep-envelope` evaluates 15 walls for each action: membership and parents in the action lattice, agent permission, writing, scene, time, channel dock, session rate, the scanner result, three policy walls, covenant tools, causal sequence and the anomaly forecast. A missing scene, timestamp or sequence number closes a wall. The crate `aep-evaluation-chain` derives a record of 15 named rows from the same evaluation for a later reader.

**Readiness vs plan:** Active - Hardening (92 %, estimated by Gemini 4 Neon on 01.12.2026) - Rust `aep-envelope` and zero-subprocess JavaScript `lib/admit.mjs` enforce all 15 walls with shared golden conformance vectors, sliding-window `rate.session`, live `rego.output_ceiling` with Base Node pulse resets, serde-true `gap.writing`, strict monotonic `causal.sequence`, non-finite `forecast.anomaly` closure, live `aep-evaluation-chain` 15-row projection, expanded CLI, JS-aware source gates, TLC-verified `UnifiedValidationEnvelope.tla.md` and an `end-to-end-run` stage.

**Where it lives:** [`AEP-Components/envelope/`](AEP-Components/envelope/), plus `AEP-Components/envelope-walls/` / `AEP-Components/evaluation-chain/` and `AEP-Components/unbound-field-close/`.

**Run and test:** `cargo test -p aep-envelope -p aep-evaluation-chain` and `npx vitest run AEP-Components/envelope`. The component README has the detail: [`AEP-Components/envelope/README.md`](AEP-Components/envelope/README.md).

## 04 / Admit Gate

**What it is:** Admit is the judgement itself. It collects every wall of an action and closes the action when any wall is closed. It never stops at the first closed wall, so one answer lists every failed rule.

```mermaid
flowchart LR
  W1[Envelope walls] --> ALL[Collect every wall]
  W2[Policy walls from GAP] --> ALL
  W3[Writing, time, channel and budget walls] --> ALL
  ALL --> Q{Any wall closed}
  Q -->|yes| DENY[Deny with every closed wall and its reason]
  Q -->|no| ALLOW[Allow, then ledger row and Apply]
```

**What ships in 2.9:** The crate `aep-admit` contains the one collect-all function for every caller. The writing rules, the agent permissions written in GAP, the time bounds, the channel order, the window budgets and the policy files of `AEP-Policy-System/reference/` compile into walls of the same pass. Covenants are the permit, forbid and require rules of an agent. They belong to this component together with the data permission system. An empty action lattice closes the membership wall, so nothing passes without written rules.

**Readiness vs plan:** Active - Hardening (93 %, estimated by Gemini 4 Neon on 01.12.2026) - Rust and JavaScript Admit Gate runs live with Base Node non-opt-in LRP binding, strict frame-wire mandatory channel enforcement, DENY-on-miss unknown invariants across all GAP and LRP frameworks, full 11-rule Rust/JS parity, partitioned causal/order walls, hardened Rust and TypeScript collect-all covenants, complete AEP-Registry coverage, golden conformance vectors, extended TLC-verified AdmitConjunction TLA+ proof and live end-to-end-run verification.

**Where it lives:** [`AEP-Components/admit/`](AEP-Components/admit/), plus `AEP-Components/admit-budget-window/`, `AEP-Components/admit-channel-order-walls/`, `AEP-Components/admit-live-dock/`, `AEP-Components/admit-temporal-bounds/`, `AEP-Components/admit-writing-walls/`, `AEP-Components/policy-system-admit/` / `AEP-Components/covenant/` and `AEP-Components/permissions/`.

**Run and test:** `cargo test -p aep-admit -p aep-admit-live-dock` and `npx vitest run AEP-Components/admit`. The component README has the detail: [`AEP-Components/admit/README.md`](AEP-Components/admit/README.md).

## 05 / Graph Engine

**What it is:** The Graph Engine is the workflow runner of AEP. It moves a run through the nodes of a workflow graph and saves a checkpoint after each node, so a stopped run resumes at the last checkpoint.

```mermaid
flowchart LR
  S[Start node] --> AG{Admit function allows}
  AG -->|no| STOP[Node does not run]
  AG -->|yes| RUNN[Run node: action, decision, wait, parallel or loop]
  RUNN --> CP[Checkpoint]
  CP --> NEXT[Next node]
```

**What ships in 2.9:** Dual Rust workspace crate (`aep-graph-engine`) and TypeScript `GraphEngine` with six node kinds (action, decision, wait, parallel, join and loop), strict DENY-on-miss node guards, Tarjan SCC cycle analysis, bounded parallel frontier and join barriers, SHA-256 hash-chained Lattice Memory checkpoints with state-restoring `resume()`, first-party Base Node Admit, GAP Policy, dynAEP, Evidence Ledger and sibling hooks, Layer 9 end-to-end-run verification and a TLC-verified TLA+ safety model.

**Readiness vs plan:** Active - Hardening (86 %, estimated by Gemini 4 Neon on 01.12.2026) - Rust aep-graph-engine workspace crate and TypeScript GraphEngine ship with DENY-on-miss node guards, bounded parallel frontier and join barriers, SHA-256 hash-chained Lattice Memory checkpoint resume, first-party Base Node Admit, GAP Policy, dynAEP, Evidence Ledger and sibling hooks, golden cross-language parity, Layer 9 end-to-end-run verification and a TLC-verified TLA+ safety model; raw .tla placement under AEP-Components/tla awaits operator delimiter policy allowlist.

**Where it lives:** [`AEP-Components/graph-engine/`](AEP-Components/graph-engine/), plus `AEP-Components/decomposition/` / `AEP-Components/session/` and `AEP-Components/recovery/`.

**Run and test:** `npx vitest run AEP-Components/graph-engine` and `cargo test -p aep-graph-engine`. The component README has the detail: [`AEP-Components/graph-engine/README.md`](AEP-Components/graph-engine/README.md).

## 06 / GAP

**What it is:** GAP (Governed Agentic Programming) is the instruction language of AEP. Policies, agent profiles, sandbox profiles and task manifests are all written as GAP instructions and GAP is the only form the Admit Gate loads.

```mermaid
flowchart LR
  GAPF[GAP files] --> REF[Reference policies]
  GAPF --> PROF[Sandbox profiles]
  GAPF --> TM[Task manifests]
  REF --> ADM[Walls of the Admit Gate 04]
  PROF --> COMP[gap-compile.mjs]
  COMP --> CAW[CAW sandbox settings 11]
  TM --> UCB[UCB ingest 02]
```

**What ships in 2.9:** The GAP meta-schema in version 1.3 with six composition types: atomic, sequence, conditional, loop, parallel and abstraction. The tree ships the native Rust `aep-gap` runtime crate (full Draft 2020-12 JSON Schema v1.3 validation, pure-std `gapdsl` parser, static type checker and deterministic evaluator, plus 6-type composition checks), live `aep-policy-system-admit` integration, normalized v1.3 policies across `AEP-Policy-System/`, a compiler from GAP profiles to CAW sandbox settings (`gap-compile.mjs`), Cedar and OPA Rego transpilers wired into `PolicyEvaluator` (`gap-bridge.ts`), cross-language golden conformance vectors, the Policy Builder and the Schema Builder. A runtime for Layer 1 constrained decoding and autonomous self-generation of policies through LRT and MLE remains planned.

**Readiness vs plan:** Active - Hardening (92 %, estimated by Gemini 4 Neon on 02.12.2026) - Native Rust `aep-gap` Draft 2020-12 v1.3 validator and `gapdsl` evaluator, `policy-system-admit` wiring, normalized top-level `.gap` policies, `policy-engine` Cedar/Rego/GAP bridge and Rust/JS golden conformance vectors are live; Layer 1 constrained decoding and autonomous LRT/MLE self-generation remain planned.

**Where it lives:** [`AEP-Components/gap/`](AEP-Components/gap/) (crate in `AEP-Components/gap/crate/`) and [`AEP-Policy-System/`](AEP-Policy-System/), plus `AEP-Components/gap-schema-profile-v13/` / `AEP-Components/policy-engine/` and `AEP-Components/policy-leftover-skins/`.

**Run and test:** `cargo test -p aep-gap -p gap-schema-profile-v13 -p aep-policy-system-admit` / `node AEP-Components/gap/lib/gap-compile.mjs --list-profiles` and `npx vitest run AEP-Components/gap AEP-Components/policy-engine`. The component README has the detail: [`AEP-Components/gap/README.md`](AEP-Components/gap/README.md).

## 07 / dynAEP

**What it is:** dynAEP (dynamic AEP) governs events at run time: which actions exist, what must happen before each action and how old an event may be. It serves use cases such as live interfaces, where events arrive all the time.

The hyperlattice wrap composes from the most permissive node to the most restrictive one and all applicable nodes must pass together:

```
SYSTEM (most permissive)
  |-- governance
  |-- deployment
  |-- writing
  |-- security
  |-- compliance modules
  |-- action-path nodes
SANDBOX (most restrictive)
```

```mermaid
flowchart LR
  EV[Event with an action path] --> TIME[Time checks: drift, future and staleness]
  TIME --> ORD[Causal order: parents completed first]
  ORD --> LAT[Action Lattice]
  LAT --> OUT[Delivered to interested agents]
```

**What ships in 2.9:** The Action Lattice, the one live graph of actions with their parents and constraints, in TypeScript with a Rust crate beside it. Events pass time checks and causal order checks. Observers bring in webhook, SSE and poll events. The hyperlattice is the wrap around one governed system: scene, action paths, written policy, compliance modules and dock channels are nodes and edges of one graph and all of them must pass together. A wrap coverage report lists which parts of a deployment sit inside the wrap. The 1000 ms kernel wait belongs to the Base Node Pulse (10) and is no dynAEP setting.

**Readiness vs plan:** Active - Hardening (92 %, estimated by Gemini 4 Neon on 02.12.2026) - Full dynAEP 2.0 Rust and TypeScript runtime with HLC plus IETF TIM clock tracking, MTL temporal windows, canonical sparse VectorClock DAG, SQLite WAL crash recovery, 8-modality dynAEP-TA-P v2 live UI safety, System-1 GLiNER-2 loopback guardrails, TLC-verified TLA+ model, golden conformance vectors and Layer 19 E2E.

**Where it lives:** [`AEP-Components/dynAEP/`](AEP-Components/dynAEP/), plus `AEP-Components/hyperlattice/` and `AEP-Components/wrap-coverage/`. The guide for a domain of your own is [`CUSTOM-SUBLATTICE.md`](AEP-Components/hyperlattice/CUSTOM-SUBLATTICE.md).

**Run and test:** `npx vitest run AEP-Components/dynAEP AEP-Components/hyperlattice` and `cargo test -p aep-dynaep`. The component README has the detail: [`AEP-Components/dynAEP/README.md`](AEP-Components/dynAEP/README.md).

## 08 / Lattice Channels

**What it is:** Lattice Channels are the only transport of AEP. Every message to the Base Node travels as a sealed capsule with post-quantum encryption and a signature.

```mermaid
flowchart TB
  subgraph BUILDER[Builder attach]
    APP[Native AEP component]
    UCB[UCB for external systems]
  end
  subgraph TRANSPORT[Lattice channels]
    LC[Sealed encrypted capsule]
  end
  subgraph KERNEL[Base Node kernel]
    DOCK[Dock opens the capsule]
    EVAL[Wait one second, then every check, then Apply]
    LEDGER[Runtime ledger row]
  end
  APP --> LC
  UCB --> LC
  LC --> DOCK
  DOCK --> EVAL
  EVAL --> LEDGER
```

**What ships in 2.9:** The crate `aep-lattice-channel` seals and opens capsules with ML-KEM-768 for the key exchange, AES-256-GCM for the content and ML-DSA-65 for the signature. A dock accepts sealed capsules only. A plain ping, event or register message is refused and logged as an attempt to bypass the seal. The same capsule bytes are never judged twice. JavaScript helpers seal capsules for clients and send outbound web requests of an agent through the Base Node.

**Readiness vs plan:** Active - Hardening (80 %, estimated by Gemini 4 Neon on 29.11.2026) - Pure-Rust ML-KEM/ML-DSA/AES-GCM v2 framing and DNS-pinned gated fetch are live; secret zeroization, no-proxy enforcement, encoded path normalization, JS TLS helper hardening and wasm-lattice wiring remain open.

**Where it lives:** [`AEP-Components/lattice-channels/`](AEP-Components/lattice-channels/), plus `AEP-Components/lattice-crypto/` and `AEP-Components/lattice-gated-fetch/`.

**Run and test:** `cargo test -p aep-lattice-channel -p aep-lattice-crypto` and `npx vitest run AEP-Components/lattice-channels`. The component README has the detail: [`AEP-Components/lattice-channels/README.md`](AEP-Components/lattice-channels/README.md).

## 09 / Evidence Ledger

**What it is:** Evidence Ledger is a Coupled Double-Helix Dual-DAG audit and attestation layer. Strand A (`EntryDAG`) records multi-parent causal evidence vertices hashed canonically across all fields, while Strand B (`VerificationDAG`) records independent verification rungs with RFC 6962 roots, append-only consistency proofs, native ML-DSA-65/Ed25519 witness signatures and read-only Base Node anchors. Forward rungs seal Strand A frontiers and backward rungs embed `anchor_verif_id` inside subsequent Strand A headers over a 5-axis product-poset coordinate lattice.

```mermaid
flowchart LR
  subgraph STRAND_A["Strand A: EntryDAG (G_E)"]
    E1["Entry 1 (causal_depth=1)"] --> E2A["Entry 2a (agent-a)"]
    E1 --> E2B["Entry 2b (agent-b)"]
    E2A --> E3["Entry 3 (join, turn=2)"]
    E2B --> E3
  end
  subgraph STRAND_B["Strand B: VerificationDAG (G_V)"]
    V1["Rung 1: RFC 6962 Root + ML-DSA-65"] --> V2["Rung 2: Consistency Proof + Ed25519 + Base Node Anchor"]
  end
  E2A -->|Forward rung| V1
  E2B -->|Forward rung| V1
  V1 -->|Backward anchor_verif_id| E3
  E3 -->|Forward rung| V2
  V2 --> PB["Signed ProofBundle + OTLP Spans"]
```

**What ships in 2.9:** Zero-unsafe pure-Rust workspace crate and CLI `aep-evidence-ledger` plus TypeScript parity implementing a Coupled Double-Helix Dual-DAG (`EntryDAG` braided with `VerificationDAG` over 5-axis product-poset coordinates), RFC 6962 domain-separated Merkle inclusion and append-only consistency proofs, native ML-DSA-65 and Ed25519 witness attestations, read-only Base Node SQLite `lattice_log` anchoring, durable rollback, persistent offline 2-parent merge, verified TSA receipts, hardened `ProofBundle` and SSRF-checked OTLP telemetry export, cross-language golden conformance vectors, Rust `proptest` algebraic proofs, TLC-verified TLA+ safety model and Layer 16 `end-to-end-run` verification. The runtime ledger of the kernel remains the SQLite lattice log of the Base Node (01).

**Readiness vs plan:** Active - Hardening (92 %, estimated by Gemini 4 Neon on 02.12.2026) - Pure-Rust `aep-evidence-ledger` crate and CLI plus TypeScript parity ship Coupled Double-Helix Dual-DAG, RFC 6962 inclusion and consistency proofs, native ML-DSA-65 and Ed25519 attestations, read-only Base Node anchor bridge, durable rollback and offline merge, hardened ProofBundle and SSRF-checked OTLP exporter, golden conformance, `proptest` proofs, TLC-verified TLA+ spec and live Layer 16 E2E proof.

**Where it lives:** [`AEP-Components/evidence-ledger/`](AEP-Components/evidence-ledger/), plus `AEP-Components/proof-bundle/` and `AEP-Components/telemetry/`.

**Run and test:** `cargo test -p aep-evidence-ledger -p aep-conformance -p aep-end-to-end-run` and `npx vitest run AEP-Components/evidence-ledger AEP-Components/proof-bundle AEP-Components/telemetry`. The component README has the detail: [`AEP-Components/evidence-ledger/README.md`](AEP-Components/evidence-ledger/README.md).

## 10 / Base Node Pulse

**What it is:** The pulse is the fixed interval of the kernel. The Base Node freezes the clock when a capsule arrives, keeps the capsule for 1000 ms and then runs every check against the frozen time.

```mermaid
flowchart LR
  ARR[Capsule arrives] --> FRZ[Clock frozen for this capsule]
  FRZ --> WAIT[Wait of 1000 ms]
  WAIT --> CHK[Every check against the frozen time]
  ARR --> REF{Stamp over 50 ms ahead or over 5000 ms old}
  REF -->|yes| OUT[Refused before the queue]
```

**What ships in 2.9:** The crate `aep-base-node-pulse` with the compiled constants: a hold of 1000 ms, an allowed clock drift of 50 ms and a maximum age of 5000 ms. A timestamp ahead of the Base Node clock by more than the drift is refused. A timestamp older than the age is refused too. The queue has room for 256 capsules and one signer may fill at most half of it. The wait is no environment variable and no configuration key. A builder who wants another wait rebuilds the Base Node.

**Readiness vs plan:** Active - Hardening (95 %, estimated by Gemini 4 Neon on 02.12.2026) - Compiled 1000 ms discrete-time velocity governor with dual-clock wall/monotonic freeze isolation, clamped 50 ms drift and 5000 ms age ceilings, O(1) signer-share accounting and O(N log N) canonical `_sequenceNumber` beat release, fixed-cadence 1 Hz interval driver with poison-safe `beat_lock` DENY on miss and event-driven collect wakeup, `LastApplied` `BookExact` monotonic TTL, reconciled `aep-dock-post-beat-collect` wire contract, standalone `aep-base-node-pulse` CLI binary, `proptest` proofs, expanded TLC `PulseQueueBounds` byte/share model plus mutants, golden conformance vectors and Layer 18 E2E proof.

**Where it lives:** The whole component lives in the one folder [`AEP-Components/base-node-pulse/`](AEP-Components/base-node-pulse/) and no other folder belongs to it.

**Run and test:** Run `cargo test -p aep-base-node-pulse` from the repository root. The component README has the detail: [`AEP-Components/base-node-pulse/README.md`](AEP-Components/base-node-pulse/README.md).

## 11 / CAWs

**What it is:** CAWs (Containerized Agentic Workflows) are the sandboxes on the host in which an agent process runs. A CAW confines the shell commands, files, network connections and processes of the agent under the written policy.

**What ships in 2.9:** The Rust CAW plus **COSHELL Basic** (`aep-coshell`). The program `aep-caw` runs every agent command inside gVisor (`runsc`, systrap platform) as a user that is not root, after the kernel dock of the Base Node admitted a sealed ping. Profiles, egress policies and toolsets are written in GAP (06). Every denied file, program or destination is an event in a hash chained audit log. COSHELL Basic wraps the Rust CAW with bounded session cell management, workspace boundary verification, embedded dynAEP 2.0 parent closure and SHA-256 hash-chained session audit logs. The Go CAW of earlier releases is retired. The CI job `caw-gvisor` proves the sandbox on a GitHub runner and `THREAT_MODEL.md` Layer 4 names the check behind every claim.

**Readiness vs plan:** Active - Hardening (70 %, estimated by Gemini 4 Neon on 29.11.2026) - Rootless Rust gVisor sandbox, pinned rootfs, DNS-pinned egress and hash-chained audit are live; full command authorization at the kernel dock, read-only egress socket mount, file masks, HTTP proxy hardening, memory/CPU rlimits and intercept/mcp-security wiring remain open.

**Where it lives:** [`AEP-CAWs-RustGvisor/`](AEP-CAWs-RustGvisor/) with the programs `aep-caw` and `aep-caw-init` and four crates, plus [`AEP-COSHELL-BASIC/`](AEP-COSHELL-BASIC/) for the **COSHELL Basic** bounded session cell runner (`aep-coshell`, [README](AEP-COSHELL-BASIC/README.md)), `AEP-Components/isolation/`, `AEP-Components/intercept/` / `AEP-Components/mcp-security/` and `AEP-Components/caw-cve-demo-trees/`.

**Run and test:** Install the pinned gVisor once with `sudo bash AEP-CAWs-RustGvisor/proof/install-runsc.sh`, then run `cargo test -p aep-caw-policy -p aep-caw-runtime -p aep-caw-egress -p aep-caw-dock -p aep-coshell` and `bash AEP-COSHELL-BASIC/proof/coshell-basic-e2e.sh`. The component READMEs have every command: [`AEP-CAWs-RustGvisor/README.md`](AEP-CAWs-RustGvisor/README.md) and [`AEP-COSHELL-BASIC/README.md`](AEP-COSHELL-BASIC/README.md).

## 12 / Scanners

**What it is:** The scanners read the content of a proposal or of a model answer and report findings such as a leaked secret or an injection attempt. Their result is one wall of the envelope (03).

```mermaid
flowchart LR
  TXT[Content of a proposal or a model answer] --> PIPE[Pipeline of 13 scanners]
  PIPE --> FIND[Findings with a severity]
  FIND --> WALL[Wall scanner.bundle in the envelope 03]
  WALL --> ADM[Admit Gate 04]
```

**What ships in 2.9:** A Rust workspace crate (aep-scanners) wired into the kernel envelope scanner.bundle wall, admit-live-dock / policy-system-admit and UCB perimeter-v1, paired with 14 hardened TypeScript scanners sharing one unified JSON rule table (scan-rule-table.json, 92 rules at 100 % parity). Multi-pass canonical normalization defeats URL, HTML, Unicode, homoglyph, invisible-character and Base64 evasions; matched secrets and PII are redacted by default; O(N) sliding-window scanning guards streams and MCP tool payloads; four opt-in pure-Rust static AI-safety rule packs (model, llmio, agent plus iac) plus OASIS SARIF 2.1.0 export power aep-scanners repo-scan and the pre-sign audit gate in aep-nodelet sign; and ScannerWall.tla is TLC-verified.

**Readiness vs plan:** Active - Hardening (90 %, estimated by Gemini 4 Neon on 01.12.2026) - Rust aep-scanners workspace crate is live in the kernel envelope scanner.bundle wall, admit-live-dock, policy-system-admit and UCB perimeter-v1; unified v2 rule table at 100 % Rust/TypeScript parity with multi-pass normalization, mandatory secret/PII redaction, READ 13 supply-chain/malware/SSRF rules, O(N) sliding-window streaming, MCP payload scanning, TLC-verified ScannerWall.tla model, differential corpus and Layer 15 end-to-end run.

**Where it lives:** [`AEP-Components/scanners/`](AEP-Components/scanners/) (Rust crate in `crate/`, shared rule table in `rules/`, TypeScript scanners in `lib/`, TLA+ model in `docs/`).

**Run and test:** Run `cargo test -p aep-scanners` and `npx vitest run AEP-Components/scanners` from the repository root. The component README has the detail: [`AEP-Components/scanners/README.md`](AEP-Components/scanners/README.md).

## 13 / AgentMesh

**What it is:** AgentMesh gives each agent an identity issued on the local node. The Base Node and the docks use it to know which agent signed a capsule.

**What ships in 2.9:** Pure-Rust crate and CLI `aep-agentmesh` (zero `unsafe_code`) providing local issuance X.509 certificates from a constrained (`pathlen=0`) dual-root rotating CA, signed RFC 5280 CRL revocation with live Base Node mTLS hot-reload, strict SPIFFE URI SAN and EKU peer binding, opt-in pure-Rust SPIFFE Workload API UDS client (`SPIFFE_ENDPOINT_SOCKET`, DENY on miss) and signed W3C `did:aep` documents wired to UCB. The TypeScript `@aep/identity` package adds trust-anchored verification, verifiable `CompactIdentity`, X.509/SPIFFE/DID/CRL parity and in-process `node:tls` Lattice transport.

**Readiness vs plan:** Active - Hardening (92 %, estimated by Gemini 4 Neon on 01.12.2026) - Zero-unsafe Rust CA with pathlen=0, dual-root rotation, atomic 0600 storage, key zeroization, live hot-reloading CRL revocation, strict SPIFFE SAN/EKU/DID mTLS binding, real Rust SPIFFE Workload API UDS client, signed W3C `did:aep` wired to real UCB keys, trust-anchored TypeScript `@aep/identity` plus AgentMesh SDK, in-process `node:tls` transport, standalone `aep-agentmesh` CLI, cross-language conformance vectors, Rust proptest state-machine proofs and live `end-to-end-run` stage.

**Where it lives:** [`AEP-Components/agentmesh/`](AEP-Components/agentmesh/), plus `AEP-Components/agentmesh-local-issuance/` and `AEP-Components/identity/`.

**Run and test:** `cargo test -p aep-agentmesh -p aep-agentmesh-local-issuance` and `npx vitest run AEP-Components/identity`. The component README has the detail: [`AEP-Components/agentmesh/README.md`](AEP-Components/agentmesh/README.md).

## 14 / Economics

**What it is:** Economics is the cost control of AEP. It estimates the cost of a model call before the call, enforces budget caps and handles x402 payments, the payments an agent makes in answer to an HTTP 402 reply.

**What ships in 2.9:** Zero-unsafe pure-Rust crate and CLI `aep-economics` (`AEP-Components/economics/crate/`) alongside TypeScript parity implementing exact integer micro-USD cost estimation with cached prompt token pricing, strict unknown-model DENY on miss, advisory-locked durable WAL hierarchical and sliding-window velocity budgets, a governed-block spend circuit breaker, hardened HTTP 402 x402 nanopayments with Ed25519 and ML-DSA-65 AgentMesh verification, Evidence Ledger (09) Double-Helix spend auditing, Scanners (12) and `egress-address` facilitator SSRF and secret redaction guards, dynAEP (07) causal and bridge-clock enforcement, GAP v1.3 collect-all Admit walls (`AEP-Policy-System/reference/economics.gap`), sliding-window fallback, deterministic cost/latency routing, fair bounded concurrency and policy-scoped exact-match caching. Both the Rust `aep-model-gateway` and TypeScript Model Gateway (17) call these hooks before and after model calls.

**Readiness vs plan:** Active - Hardening (92 %, estimated by Gemini 4 Neon on 02.12.2026) - Zero-unsafe pure-Rust aep-economics crate and CLI plus TypeScript parity ship exact integer micro-USD accounting with cache-token pricing, unknown-model DENY on miss, durable WAL hierarchical/velocity budgets, hardened HTTP 402 x402 with Ed25519/ML-DSA-65 AgentMesh verification and SSRF/redaction Scanners guards, Evidence Ledger Double-Helix audit, dynAEP causal/bridge-clock checks, GAP v1.3 collect-all Admit walls, sliding-window fallback, deterministic cost/latency routing, fair concurrency, exact-match cache, golden conformance, proptest proofs, TLC-verified EconomicsGovernance.tla.md and live Layer 20 E2E proof; live external price feed and payment facilitator network remain deployment-configured.

**Where it lives:** The whole component lives in the one folder [`AEP-Components/economics/`](AEP-Components/economics/) and no other folder belongs to it.

**Run and test:** Run `cargo test -p aep-economics -p aep-model-gateway` and `npx vitest run AEP-Components/economics` from the repository root. The component README has the detail: [`AEP-Components/economics/README.md`](AEP-Components/economics/README.md).

## 15 / Lattice Memory

**What it is:** Lattice Memory is the record of what the Admit Gate (04) judged. A recorded verdict is one record in an append-only log with a hash chain and accepted records form attractors with support counts. A stored shape never replaces a check: a proposal similar to an earlier allow still passes every wall of the Admit Gate.

**What ships in 2.9:** Zero-unsafe pure-Rust crates (`aep-lattice-memory-core` compiling to `wasm32-wasip2` under WIT `aep:memory@2.9.0` and `aep-lattice-memory`) plus strict TypeScript parity (`@aep/lattice-memory`) with zero database engine, zero floating-point similarity math and zero hyperbolic geometry. `aep-lattice-memory-core` computes bounded canonical JSON shape digests, 256 bit SimHashes, quantized int8 embeddings, 13-band round-stratified Multi-Index Hashing with 8-pivot discrete shells and Cauchy-Schwarz block bounds, `Bitset256` Ganter Formal Concept Analysis (FCA) concept closures, RFC 6962 Merkle proofs, dynAEP 2.0 `CausalStamp` labels and a 16-shard GAP-policy-scoped `ShardedExactMemo`. `aep-lattice-memory` adds full-chain prefix-tamper anchor verification, symlink containment, online segmented epoch rotation (`<domain>.lmmanifest` and `<domain>.lmseg.<epoch>`), persistent `serve-stdio` JSON-lines service, native Rust Intent Ledger (16) knot coupling and dual-signed (Ed25519 + ML-DSA-65) Coupled Double-Helix Evidence Ledger (09) anchoring.

**Readiness vs plan:** Active - Hardening (93 %, estimated by Gemini 4 Neon on 02.12.2026) - Zero-unsafe pure-Rust `aep-lattice-memory-core` (`wasm32-wasip2` and WIT `aep:memory@2.9.0`) and `aep-lattice-memory` plus strict TypeScript `@aep/lattice-memory` ship 13-band round-stratified Multi-Index Hashing, 8-pivot discrete shells and Cauchy-Schwarz int8 bounds passing all 5 `record_flat_cost_vs_n` scaling gates under 2.0x at 100000 attractors, `Bitset256` Ganter FCA concept closures, RFC 6962 Merkle proofs, full-chain prefix-tamper anchor verification, online segmented epoch retention, 16-shard GAP-policy-scoped `ExactMemo`, dynAEP 2.0 `CausalStamp` trajectory coupling, native Rust Intent Ledger knot linkage, dual-signed Ed25519/ML-DSA-65 Double-Helix Evidence Ledger anchoring, GAP v1.3 reference policy, cross-language conformance vectors, `proptest` proofs, TLC-verified `LatticeMemorySafety.tla.md` and live Layer 21 E2E proof; distributed cross-node attractor gossip remains deployment-scoped.

**Where it lives:** The whole component lives in the one folder [`AEP-Components/lattice-memory/`](AEP-Components/lattice-memory/). The Base Node side is `AEP-Base-Node/AEP-Crate/src/lattice_memory.rs` and the reference GAP policy is `AEP-Policy-System/reference/lattice-memory.gap`.

**Run and test:** Run `cargo test -p aep-lattice-memory-core -p aep-lattice-memory` and `npx vitest run AEP-Components/lattice-memory` from the repository root. The component README has the detail: [`AEP-Components/lattice-memory/README.md`](AEP-Components/lattice-memory/README.md).

## 16 / Intent Ledger

**What it is:** The Intent Ledger is the provenance record for code changes. A coding agent first declares what it intends to change and the ledger later links the commit to this declaration.

**What ships in 2.9:** Pure-Rust zero-unsafe crate and standalone CLI `aep-intent-ledger` plus TypeScript parity implementing a 100 % public non-hyperbolic Dual-Galois discrete geometry engine (Complete-Lattice Morpho-Logic dilation/erosion/closing/opening/breach/distance, Bounded-Window Formal Concept Analysis NextClosure concept lattice and missing-artifact implications, Ultrametric Path Containment with DENY on miss, Tropical min-plus dependency distance and Alexandrov Betti-0 split-commit detection), signed canonical-JSON solidify chains, safe read-only Git HEAD/diff capture, Evidence Ledger (09) cross-links, Lattice Memory (15) intent knots and geometric `IntentDriftDetector`.

**Readiness vs plan:** Active - Hardening (92 %, estimated by Gemini 4 Neon on 02.12.2026) - Zero-unsafe Rust crate and standalone `aep-intent-ledger` CLI with public non-hyperbolic Dual-Galois geometry (Complete-Lattice Morpho-Logic, Bounded-Window FCA, Ultrametric Path Containment, Tropical Dependency Distance and Betti-0 Connectedness), signed canonical-JSON hash chain, live Git diff capture, TypeScript parity, geometric `IntentDriftDetector`, cross-language golden conformance, Rust `proptest` algebraic proofs and Layer 14 `end-to-end-run` stage.

**Where it lives:** [`AEP-Components/intent-ledger/`](AEP-Components/intent-ledger/), plus `AEP-Components/intent/`.

**Run and test:** Run `npx vitest run AEP-Components/intent-ledger AEP-Components/intent` from the repository root. The component README has the detail: [`AEP-Components/intent-ledger/README.md`](AEP-Components/intent-ledger/README.md).

## 17 / Model Gateway

**What it is:** The Model Gateway is the one route for model calls. A call to any provider passes the policy first and the answer is checked while it streams.

```mermaid
flowchart LR
  REQ[Model request] --> POL[Policy and input scan]
  POL --> ECO[Budget and cost hooks of Economics 14]
  ECO --> AD[Provider adapter: Anthropic, OpenAI, Ollama or custom]
  AD --> OUT[Output scan and stream checks]
  OUT --> LED[Evidence Ledger 09]
```

**What ships in 2.9:** Dual TypeScript (`createGovernedModelGateway`, `GovernedModelGateway`) and pure-Rust (`aep-model-gateway` crate and local OpenAI/Anthropic-compatible HTTP proxy daemon) implementations with hardened Anthropic, OpenAI, Ollama and Custom adapters. Pre-call checks enforce `ModelRequestSchema`, `Session`/`KillSwitch`, GAP policy and Covenant evaluation and collect-all Base Node Admit walls. `AEP-Components/streaming/` wires collect-all stream validation with sliding holdback buffering, upstream abort cancellation, redacted SHA-256 abort receipts and OTEL telemetry. Economics hooks add budgeted recovery retries, exact spend settlement on governed blocks, lowest-latency selection, multi-provider fallback and governed parallel dispatch (`race`, `hedged`, `consensus`) over route-bounded 120 s Base Node inference dock timeouts. Verified by cross-language golden conformance vectors, Layer 10 of `end-to-end-run` and a TLC-verified `ModelGateway.tla` specification.

**Readiness vs plan:** Active - Hardening (88 %, estimated by Gemini 4 Neon on 01.12.2026) - Dual Rust and TypeScript runtime with local proxy daemon, pre-call Admit/Policy/KillSwitch gating, collect-all streaming holdback, hardened provider adapters, latency fallback, parallel dispatch, golden conformance, Layer 10 E2E proof and TLC-verified TLA+ safety model.

**Where it lives:** [`AEP-Components/model-gateway/`](AEP-Components/model-gateway/), plus `AEP-Components/streaming/`.

**Run and test:** Run `npx vitest run AEP-Components/model-gateway AEP-Components/streaming AEP-Components/economics` and `cargo test -p aep-model-gateway -p aep-lattice-gated-fetch -p aep-end-to-end-run` from the repository root. The component README has the detail: [`AEP-Components/model-gateway/README.md`](AEP-Components/model-gateway/README.md).

## 18 / TLA+

**What it is:** TLA+ is a language for formal models of a system. AEP writes the central kernel rules as TLA+ models, so a model checker can search every state of a rule for a violation.

**What ships in 2.9:** Ten models (five raw `.tla` modules: `AdmitConjunction`, `DockPulse`, `WrapComplete` / `TemporalBounds` and `LastApplied`, plus five literate `specs/*.tla.md` modules: `GraphEngine`, `PulseQueueBounds`, `EdeLifecycle` / `CawKernelGate` and `BudgetWindow`) and 18 negative mutants. Every configuration switches `CHECK_DEADLOCK TRUE` on, names safety invariants and liveness properties and states weak fairness. The checker `aep-tla-verify` validates module shape, comment-stripped fairness, symbol declarations, combined `.tla` plus `.cfg` SHA-256 digests, optional GAP `metadata.tla_plus` sibling links and TLC plus optional Apalache/Z3 under `warn` and `strict`. CI (`baseline.yml`) runs all 10 models, 18 mutants and strict `aep-tla-verify` on SHA-256 pinned `tla2tools.jar`, alongside Rust constant pinning, live trace conformance, `proptest` suites, conformance `CC-01` through `CC-37` (including live `CC-08` rate-limit verification and `dock-deny` vectors) and trust-anchored replay-safe counterparty verification with Rust ML-DSA-65 parity.

**Readiness vs plan:** Active - Hardening (90 %, estimated by Gemini 4 Neon on 01.12.2026) - Ten TLC-verified TLA+ models (five .tla and five literate specs/*.tla.md) and 18 negative mutants run in CI on SHA-256 pinned tla2tools.jar with strict CLI state-count summaries, combined .tla/.cfg digests, GAP metadata.tla_plus links, optional Apalache/Z3 solver, Rust constant pins, trace conformance, admit/envelope proptest suites, CC-37 conformance, live CC-08 rate-limit verification, dock-deny vectors and trust-anchored replay-safe verification handshakes with Rust ML-DSA-65 parity; full mechanized Rust-to-TLA+ refinement proofs and default CI Apalache execution remain open.

**Where it lives:** [`AEP-Components/tla/`](AEP-Components/tla/), plus `AEP-Components/verification/` and `AEP-Components/conformance/`.

**Run and test:** `cargo test -p aep-tla-verify`, `cargo test -p aep-tla-verify --test model_check` where TLC is installed and `./AEP-Components/conformance/runner/run.sh`. The component README has the detail: [`AEP-Components/tla/README.md`](AEP-Components/tla/README.md).

## 19 / AEP Workspaces

**What it is:** AEP Workspaces is the declarative multi-repository topology layer of AEP. It organizes single or multi-repository deployments into isolated workspaces and lanes (`dev`, `review`, `release`), pairing EDE drafts (20) outside the sandbox with isolated gVisor CAW sessions (11) mounted strictly on the editable draft tree.

```mermaid
flowchart LR
  GAPW[aep-workspaces.gap and workspace.gap] --> CLI[aep-workspace CLI]
  CLI --> OPEN[aep-workspace open]
  OPEN --> EDE20[EDE draft outside sandbox 20]
  OPEN --> CAW11[CAW gVisor session on draft tree 11]
  CAW11 --> VER[aep-workspace verify binds green tree digest]
  EDE20 --> PROM[aep-workspace scan and promote]
  VER --> PROM
  PROM --> LEDW[Hash-chained workspace-ledger.jsonl]
```

**What ships in 2.9:** The Rust library `aep-workspaces` and CLI `aep-workspace` (`init`, `check`, `check --live`, `list`, `open`, `exec`, `scan`, `verify`, `promote`, `expire` / `status` and `ledger-check`). Every control lives in operator-owned GAP manifests (`aep-workspaces.gap` and per-workspace `workspace.gap`) validated with DENY on miss parsing and exclusive mutable repository ownership. `aep-workspace open` atomically pairs an EDE draft with a CAW session, verifies zero `.git` exposure inside the sandbox mount and rolls back the draft automatically if CAW startup fails. Toolset variables come strictly from lane manifests. `aep-workspace verify` runs declared `verify_commands` inside gVisor and binds the green SHA-256 tree digest into the pairing record and `workspace-ledger.jsonl`, invalidating `promote` on any later edit. The tree ships [`AEP-Workspaces/templates/default-workspace/`](AEP-Workspaces/templates/default-workspace/), the 3-workspace reference topology [`AEP-Workspaces/examples/default-topology/`](AEP-Workspaces/examples/default-topology/), the host deployment guide [`AEP-User-Experience/docs/AEP-WORKSPACES-DEPLOYMENT-GUIDE.md`](AEP-User-Experience/docs/AEP-WORKSPACES-DEPLOYMENT-GUIDE.md) and the end-to-end proof [`AEP-Workspaces/proof/workspace-e2e.sh`](AEP-Workspaces/proof/workspace-e2e.sh).

**Readiness vs plan:** Active - Partial (70 %, estimated by Gemini 4 Neon on 30.11.2026) - Pure-Rust aep-workspace CLI, GAP manifest validation, atomic EDE plus CAW pairing, verified-tree digest binding, hash-chained ledger and e2e proof are live; default Docker image packaging, CI gVisor proof wiring, shell pipeline verification and multi-host orchestration remain open.

**Where it lives:** The whole component lives in the one folder [`AEP-Workspaces/`](AEP-Workspaces/) with the crate in `AEP-Workspaces/crate/`, templates, examples and proof script, plus the reference schema `AEP-Components/gap/policies/reference/workspace-default.gap`.

**Run and test:** `cargo test -p aep-workspaces` / `cargo build -p aep-workspaces --bin aep-workspace` and `bash AEP-Workspaces/proof/workspace-e2e.sh`. The component README has the detail: [`AEP-Workspaces/README.md`](AEP-Workspaces/README.md).

## 20 / EDEs

**What it is:** Enforced Draft Environments (EDEs) govern how a coding agent changes any repository. Every edit occurs inside a dedicated draft clone whose `.git` directory, sealed record and keys remain outside the editable working tree. Changes land only after a collect-all policy scan as one audited commit or pull request.

```mermaid
flowchart LR
  ID[ML-DSA-65 signed agent frame] --> SEED[aep-ede seed draft]
  SEED --> EDIT[Edit draft tree inside CAW 11]
  EDIT --> SCAN[aep-ede scan: Admit writing walls 04 and dynAEP 07]
  SCAN --> PROM[aep-ede promote: single commit or PR]
  PROM --> STAGE[Optional provisional host stage, check and confirm]
  PROM --> LEDE[Sealed record and hash-chained ledger]
```

**What ships in 2.9:** The Rust binary and library `aep-ede` running under a dedicated host EDE user (`aep-ede`) with operator controls held solely in `/etc/aep-ede` (`operator.conf`, GAP agent profiles, registered ML-DSA-65 public keys, forge tokens and `ede.key`). Every verb (`seed`, `path`, `diff`, `status`, `refresh`, `scan`, `promote`, `expire` / `sweep` and `ledger-check`) verifies the agent's signed frame, checks the GAP profile verb grant via `gap-schema-profile-v13` and enforces the EDE lifecycle wall of dynAEP (07). `scan` evaluates git tree blobs collect-all through the writing walls of Admit (04), binds the tree to a SHA-256 scan id and rejects symlinks, submodules and over-quota drafts. `promote` merges onto branch tips, rescans and lands the exact scanned tree with audit trailers on GitHub or any Git remote. Provisional host staging (`stage`, `stage-check`, `stage-revert` / `stage-confirm` and `stage-status`) applies deploy manifests with saved rollback snapshots and operator confirmation. `AEP-CAWs-RustGvisor/proof/ede-pairing.sh` proves pairing with CAWs (11).

**Readiness vs plan:** Active - Hardening (75 %, estimated by Gemini 4 Neon on 30.11.2026) - Pure-Rust aep-ede CLI, ML-DSA-65 signed frames, GAP profile grants, collect-all Admit writing scan, dynAEP lifecycle wall, GitHub/Git forges, provisional host staging and chained ledger are live; CI manifest and session binding in scan ids, live Base Node dock coupling and default Docker packaging remain open.

**Where it lives:** The whole component lives in the one folder [`AEP-Components/ede/`](AEP-Components/ede/) with the crate in `AEP-Components/ede/crate/` and identifier vectors in `AEP-Components/ede/identifier-vectors.rec`, plus the reference profile `AEP-Components/gap/policies/reference/ede-coding-agent.gap`.

**Run and test:** `cargo test -p aep-ede` and `cargo build --release -p aep-ede`. The component README has the detail: [`AEP-Components/ede/README.md`](AEP-Components/ede/README.md).

## Base Nodelets

**AEP Base Nodelets** ([AEP-Components/nodelet-ext/](AEP-Components/nodelet-ext/), [full developer guide](AEP-Components/nodelet-ext/README.md)) ship 100 % free under Apache-2.0 as a sideways Streamable-HTTP and stdio Model Context Protocol (MCP) airlock compiled from pure safe Rust (forbid unsafe_code) to native binaries and an under-250-KiB wasm32-wasip2 leaf kernel with zero paid Base Nodelet SKU. When a parent AEP 2.9 Base Node already carries a docked Runspaces or PAM cartridge, aep-nodelet-ext composes automatically over open-source traits with zero separate nodelet paywall.

Key external capabilities:

- **Dynamic capability projection and caching-client router**: tools/list intersects caller DID, tenant role, active workflow state and Biscuit v2 lease verbs to cut MCP schema overhead by over 80 %, returns deterministic JSON-RPC -32004 (aep.nodelet.verb_not_projected) on stale cached verbs and exposes a constant two-tool meta-router (aep_list_active_verbs and aep_invoke_verb) for clients lacking notifications/tools/list_changed.
- **FastMCP-style authoring in Rust and TypeScript**: Build governed nodelets in 10 lines of safe Rust with aep-nodelet-macros (aep_tool, aep_resource, aep_prompt plus nodelet_main) or with the host-side @aep/nodelet TypeScript SDK (AEP-Components/nodelet-ext/packages/aep-nodelet-ts/), compose sub-nodelets via reverse-domain mount() with ordered middleware and publish signed 3rd-party WebAssembly packs under [AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/](AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/README.md).
- **Zero-rewrite legacy MCP quarantine and one-command Linux auto-wrap (aep-nodelet init and wrap)**: Auto-discover local Linux mcpServers configs (Claude Code, Cursor, Codex and open bots), write SHA-256 verified backups, infer minimal HTTPS egress allowlists, isolate unmodified stdio, Streamable-HTTP or container legacy MCP servers behind Linux unprivileged namespace or aep-caw containment with a persistent live stdio proxy, SHA-256 catalog rug-pull pinning, atomic config rewriting and byte-exact rollback.
- **Native NLA Baseplate .nlab deployment and six official starter packs**: Package verified Base Nodelets into ML-DSA-65 signed NLA Baseplate .nlab bundles via aep-nodelet pack-nlab with plain-word SSRF-safe egress:<host> grants and Control Canvas Allow or Deny rows. Six Apache-2.0 zero-unsafe business-app starter packs (HubSpot, Odoo, Slack, GitHub, Stripe and Postgres under [AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/](AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/README.md)) ship pre-configured with read-versus-write state separation and __aep_inert_data output wrapping.
- **Standalone Linux systemd service, AgentMesh TLS, Docker and release archives**: Provision hardened non-root Linux systemd units with automatic local AgentMesh TLS enforcement for Streamable-HTTP deployments via aep-nodelet service install. Release aep-nodelet and aep-scanners binaries are baked into the AEP 2.9 Docker image ([Dockerfile](Dockerfile)) and packaged inside tagged GitHub release tarballs.
- **Pre-sign static AI-safety auditing and SARIF 2.1.0**: aep-scanners repo-scan checks repositories across four linear-time pure-Rust static AI-safety packs (model, llmio, agent plus iac) with OASIS SARIF 2.1.0 output plus secret and PII redaction. aep-nodelet sign and aep-nodelet pack-nlab run this audit automatically as a DENY-on-miss gate before FIPS 204 ML-DSA-65 signing.

Quick start:

```bash
# Build the CLI tools from source (or use /usr/local/bin/aep-nodelet and /usr/local/bin/aep-scanners in Docker)
cargo build -p aep-scanners --bin aep-scanners
cargo build --manifest-path AEP-Components/nodelet-ext/aep-nodelet-cli/Cargo.toml --bin aep-nodelet

# One-command Linux auto-wrap for existing Claude Code, Cursor, Codex or open-bot mcpServers configs
./rust/target/debug/aep-nodelet init --dry-run
./rust/target/debug/aep-nodelet init --yes

# Scaffold (auto-detects local checkout or pass --aep-repo . for offline builds), inspect and test
./rust/target/debug/aep-nodelet new hello-tools --namespace com.acme.hello --out ./work --aep-repo .
./rust/target/debug/aep-nodelet inspect ./work/hello-tools --output sarif
./rust/target/debug/aep-nodelet test-inject --namespace com.acme.hello

# Quarantine an unmodified legacy MCP server behind aep-nodelet-ext
./rust/target/debug/aep-nodelet wrap \
  --name legacy-mcp \
  --namespace com.acme.legacy \
  --command node --arg ./legacy-mcp-server.mjs \
  --allow-egress api.example.com \
  --test-escape

# Run pure-Rust static AI-safety repo scan with SARIF 2.1.0 export
./rust/target/debug/aep-scanners repo-scan . --output sarif --fail-on hard
```

See [AEP-Components/nodelet-ext/README.md](AEP-Components/nodelet-ext/README.md) for the complete Rust, TypeScript, CLI and signed 3rd-party extension developer guide.

## Autonomous operator workflows

AEP 2.9 ships five governed autonomous operator workflow primitives backed by five canonical compiled GAP v1.3 policies (`AEP-Components/gap/policies/reference/ux-*.gap`), Base Node Agent Control Hub `/v1/*` routes (`AEP-Base-Node/AEP-Agent-Control-Hub/crate/src/http.rs`), threat model rows `AD-14` through `AD-19` in [`THREAT_MODEL.md`](THREAT_MODEL.md) and the full guide in [`AEP-User-Experience/docs/AUTONOMOUS-OPERATOR-WORKFLOWS.md`](AEP-User-Experience/docs/AUTONOMOUS-OPERATOR-WORKFLOWS.md):

| Workflow primitive | GAP v1.3 policy | Crate and Hub routes | Documentation |
|--------------------|-----------------|----------------------|---------------|
| Intent-backed Pulse routines | `ux-governed-routine.gap` | `aep-routines` (`AEP-Components/routines/`), `/v1/routines*` | [README](AEP-Components/routines/README.md) |
| Cryptographic skill and WASM quarantine | `ux-skill-quarantine.gap` | `aep-skill-quarantine` (`AEP-Components/skill-quarantine/`), `/v1/quarantine*` | [README](AEP-Components/skill-quarantine/README.md) |
| Deterministic verifiable checkpoint undo | `ux-checkpoint-rollback.gap` | `aep-recovery` (`AEP-Components/recovery/`), `POST /v1/rollback/:seq` | [README](AEP-Components/recovery/README.md) |
| Dotfile-free UCB mounts and opaque `cap:secret:` handles | `ux-local-mount-secrets.gap` | `aep-ucb-perimeter-v1` plus `aep-model-gateway`, `/v1/mounts*` | [UCB README](AEP-Base-Node/AEP-Docks/ucb/README.md) |
| Zero-relay local issuance mobile QR pairing | `ux-mobile-companion-pair.gap` | `aep-agentmesh-local-issuance`, `/v1/pair/mobile*` | [Guide](AEP-User-Experience/docs/AUTONOMOUS-OPERATOR-WORKFLOWS.md) |

## Mini Weightspace Re-Programming

AEP 2.9 ships **Mini Weightspace Re-Programming** ([AEP-Components/weight-reprogram-mini/](AEP-Components/weight-reprogram-mini/), [component README](AEP-Components/weight-reprogram-mini/README.md), [operator guide](AEP-User-Experience/docs/MINI-WEIGHTSPACE-REPROGRAMMING-GUIDE.md)), a clean-room Apache-2.0 CPU component (forbid unsafe_code) enabling bounded, reversible edits to local F32, F16 and BF16 Safetensors checkpoints governed by user-configurable GAP v1.3 policies ([AEP-Policy-System/reference/weight-reprogram-mini.gap](AEP-Policy-System/reference/weight-reprogram-mini.gap)), claim CL-26 in [PUBLIC_CLAIMS.md](PUBLIC_CLAIMS.md) and threat model row AD-20 in [THREAT_MODEL.md](THREAT_MODEL.md).

All numeric ceilings (layer allowlists, frozen prefixes, modified element counts, relative Frobenius norm caps, operator gain ranges, sliding-window quotas and evaluation floors) live inside the user's GAP v1.3 policy with safe starter defaults and DENY on miss when any required bound is omitted or exceeded.

| Capability | Crate and artifacts | Governance invariant | Documentation |
|------------|---------------------|----------------------|---------------|
| Pure-Rust F32, F16 and BF16 Safetensors codec plus rollback journal | aep-weight-reprogram-mini, AEPWMRJ1 binary journal | Rejects symlinks, traversal and non-finite scalars; 0 bit drift verified across 100 apply and rollback cycles | [Component README](AEP-Components/weight-reprogram-mini/README.md) |
| Three classical CPU operators and activation probe validator | subtract_direction, scale_slice and sparse_patch | Enforces user GAP norm bounds and binds direction edits to a host-sealed ProbeReceipt | [Operator Guide](AEP-User-Experience/docs/MINI-WEIGHTSPACE-REPROGRAMMING-GUIDE.md) |
| Five-verb Base Node governance and three-role separation | aep-admit, aep-permissions, 1000 ms Pulse, aep-scanners and aep-evidence-ledger | Separates weight_proposer, weight_verifier and weight_committer with sliding-window quotas and hash-chained receipts | [Operator Guide](AEP-User-Experience/docs/MINI-WEIGHTSPACE-REPROGRAMMING-GUIDE.md) |
| Deterministic local evaluator, CAW profile, CLI and zero-GPU demo | aep-weight-mini CLI, caw-profile/read-only-probe.yaml and aep-weight-reprogram-mini-demo | Enforces target repair, holdout floor and 1.0 refusal-canary pass rate before atomic commit | [Demo README](AEP-User-Experience/examples/weight-reprogram-mini-demo/README.md) |
| Drop-in NLA Baseplate .nlab bundle (zero Baseplate edits) | nlab-bundle/weight-reprogram-mini.component.wasm plus manifest.toml and build-nlab.sh | Packs into an ML-DSA-65 signed .nlab bundle and installs into unmodified NLA Baseplate with folder-only grants and zero egress | [Bundle README](AEP-Components/weight-reprogram-mini/nlab-bundle/README.md) |

Quick start:

```bash
# Pack, ML-DSA-65 sign and add directly to unmodified NLA Baseplate
baseplate keygen ./weight-mini-publisher && baseplate trust add ./weight-mini-publisher.pub
baseplate pack --manifest AEP-Components/weight-reprogram-mini/nlab-bundle/manifest.toml \
  --component AEP-Components/weight-reprogram-mini/nlab-bundle/weight-reprogram-mini.component.wasm \
  --key ./weight-mini-publisher.key --out ./weight-reprogram-mini.nlab
baseplate add ./weight-reprogram-mini.nlab \
  --allow folder:checkpoints --allow folder:staging --allow port:18431
baseplate serve

# Run all 59 crate tests (including 100-cycle 0-bit-drift rollback and W1..W4 negative walls)
cargo test --offline -p aep-weight-reprogram-mini

# Run the offline zero-GPU synthetic Safetensors demo end-to-end
cargo run --offline -p aep-weight-reprogram-mini-demo

# Build the standalone six-subcommand CLI
cargo build --offline -p aep-weight-reprogram-mini --bin aep-weight-mini
```

See [AEP-User-Experience/docs/MINI-WEIGHTSPACE-REPROGRAMMING-GUIDE.md](AEP-User-Experience/docs/MINI-WEIGHTSPACE-REPROGRAMMING-GUIDE.md) for GAP policy tuning, drop-in Baseplate .nlab installation, local llama.cpp Safetensors workflows, CAW read-only probing and complete CLI usage.

## Visual GAP (MIMO-FSM capability graphs)

AEP 2.9 ships **Visual GAP** ([AEP-Components/vgraph-ir/](AEP-Components/vgraph-ir/), [IR README](AEP-Components/vgraph-ir/README.md) and [Studio README](AEP-User-Experience/vgraph-inspector/README.md)), the standalone open-source 2D visual programming system built on GAP (06) so biosecure humans and AI agents can author, verify, execute and inspect composed units using standard stable Rust Cargo, Node and any modern browser. Every unit renders as a circular multi-input multi-output unit with typed radial capability and data pins, smooth pin-to-pin wires, explicit host boundary grants and an enclosing AEP Execution Boundary governed by Validation Walls with boundary plugs.

| Capability | Crate and artifacts | Governance invariant | Documentation |
|------------|---------------------|----------------------|---------------|
| Visual GAP IR and static verifier | aep-vgraph-ir (forbid unsafe_code), byte-pinned to GAP-OPEN-SOURCE, schema gap.aep.vgraph.v1 | Expands acyclic macros, rejects pure Barrier plus mixed Stream-Barrier multigraph deadlocks (BarrierDeadlock) and >64-cycle truncation (CycleLimitExceeded), enforces transitive linear-capability non-cloning, mandatory spend caps (UncappedSpendConsumer), wasi:http/ plus wasi:filesystem/ plus wasi:sockets/ refusal, transitive taint declassification and macro-sensitive SHA-256 digests | [IR README](AEP-Components/vgraph-ir/README.md) |
| Live Graph Engine execution and GAP bridge | aep-graph-engine (validate-vgraph and run-vgraph) and aep-gap (check and vgraph-project) | Lowers verified .gap topologies directly into GraphSpec schedules and executes them with SHA-256 hash-chained checkpoints while aep-gap verifies Visual GAP files and projects classic GAP v1.3 compositions | [Graph Engine README](AEP-Components/graph-engine/README.md) |
| Workspace graph verification and promote gate | AEP-Workspaces (aep-workspace graph-check, graph-export and promote gating) | Unifies aep-workspaces.gap, workspace.gap, rootless gVisor CAW profiles, dynamic multi-workspace spend headroom and automatic Visual GAP static verification before promote | [Workspaces README](AEP-Workspaces/README.md) |
| NLA Baseplate canonical topology projection | AEP-Baseplate (baseplate topology and /api/topology) | Links canonical aep-vgraph-ir directly to project ML-DSA-65 signed .nlab bundles and explicit folder, port and egress grants into canonical gap.aep.vgraph.v1 topologies passing gap-vgraph check | [Baseplate README](AEP-Baseplate/README.md) |
| Offline zero-eval Visual GAP Studio | AEP-User-Experience/vgraph-inspector/ | Interactive offline browser SVG and Canvas 2D studio authoring units, radial pins, wires and dragged coordinates with Rust-parity static verification, bundled examples and canonical .gap export | [Studio README](AEP-User-Experience/vgraph-inspector/README.md) |

Quickstart from a clean checkout using standard Rust Cargo and Node:

    cargo build -p aep-graph-engine -p aep-gap
    cargo test -p aep-vgraph-ir -p aep-graph-engine -p aep-gap -p aep-workspaces
    cargo test --manifest-path AEP-Baseplate/Cargo.toml -p baseplate-core vgraph
    rust/target/debug/aep-graph-engine run-vgraph AEP-Components/vgraph-ir/examples/audit-pipeline.gap --allow-all
    rust/target/debug/aep-gap check AEP-Components/vgraph-ir/examples/bounded-stream-loop.gap
    node AEP-User-Experience/vgraph-inspector/test-inspector.mjs

## Shared parts

Four folders under `AEP-Components/` serve more than one component:

| Folder | Role |
|--------|------|
| [`AEP-Components/datasets/`](AEP-Components/datasets/) | A file based store of evaluation datasets with simple versions |
| [`AEP-Components/platform-core/`](AEP-Components/platform-core/) | Shared path helpers and the catalog of regulation modules |
| [`AEP-Components/source-check/`](AEP-Components/source-check/) | The one Rust source check of the workspace, parsing crates with `syn` to prove kernel rules |
| [`AEP-Components/ucm/`](AEP-Components/ucm/) | The Universal Computation Module, the exact calculation engine with signed receipts |

## Repository layout

| Directory | Role |
|-----------|------|
| [`AEP-Base-Node/`](AEP-Base-Node/) | Kernel: daemon, registry, Potomitan mesh, Agent Control Hub, `.aep-cart` v2 `cartridge-dock` and docks with UCB |
| [`AEP-Components/`](AEP-Components/) | Protocol components, EDEs (component 20) and the component map |
| [`AEP-CAWs-RustGvisor/`](AEP-CAWs-RustGvisor/) | Rust CAW host sandboxes running agent commands inside gVisor, component 11 |
| [`AEP-Workspaces/`](AEP-Workspaces/) | Declarative multi-repository workspaces and atomic EDE plus CAW orchestration, component 19 |
| [`AEP-COSHELL-BASIC/`](AEP-COSHELL-BASIC/) | Bounded Apache-2.0 agent session cell runner (`aep-coshell`) |
| [`AEP-Policy-System/`](AEP-Policy-System/) | GAP policies, presets, Policy Builder and Schema Builder |
| [`AEP-User-Experience/`](AEP-User-Experience/) | Harness, operator documents, examples, AEP-NAMESPACE-EXTENSIONS and AEP-FA-CONNECTORS |
| [`AEP-Research-Paper/`](https://github.com/thePM001/AEP-agent-element-protocol/blob/main/AEP-Research-Paper/) | DAL-AEP research paper assets (PDF + OTS proof) |
| [`docker/`](docker/) | Container entrypoint and runtime dependencies |
| [`rust/`](rust/) | Build output folder of the Rust workspace |

The root keeps the workspace files: `Cargo.toml`, `package.json`, `Dockerfile`, `docker-compose.yml`, `docker-compose.public.yml`, `docker-compose.test-fresh.yml`, `.env.example`, `aep-check.mjs`, `vitest.config.mjs`, `tsconfig.json`, `LICENSE`, `CHANGELOG.md` / `BIOSECURITY.md` and `THREAT_MODEL.md`. [`THREAT_MODEL.md`](THREAT_MODEL.md) is the engineering threat model of every layer and each mitigation in it cites the test or conformance check behind it. [`CHANGELOG.md`](CHANGELOG.md) lists the release history.

### Key services and ports

| Service | Default port | Notes |
|---------|--------------|-------|
| UCB | `8412` | **Optional.** Foreign attach only. Disable with `UCB=0`. See the [UCB README](AEP-Base-Node/AEP-Docks/ucb/README.md) |
| WASM sandbox | `wasm_sandbox` socket | Set `WASM_SANDBOX=1` in Docker |
| Base Node sockets | `/data/aep/sockets` | Inference, validation, future, regulation docks |

## Conformance and official run sequence

Public repository is https://github.com/thePM001/AEP-agent-element-protocol. GitHub is a public mirror. GitHub does not run CC-01 through CC-15.

Factory checks on the official tree:

```bash
cargo test -p aep-base-node --lib
./AEP-Components/conformance/runner/run.sh
docker compose up -d --build
```

Docker is the packaged run path. The conformance runner is the public-tier battery and public tier vendors run it before claiming AEP compliance.

Manifest: `AEP-Components/conformance/tests/manifest.json`. Every listed check runs on every run and the runner fails when one does not. Checks in the planned list make no compliance claim. The Rust kernel is normative and the language neutral vectors in `AEP-Components/conformance/vectors/v1` let an implementation in any language check itself without a Rust toolchain.

## Documentation index

| Doc | Topic |
|-----|-------|
| [`AEP-Base-Node/README.md`](AEP-Base-Node/README.md) | 01 AEP Base Node: kernel, docks, outbound request and operator guide |
| [`AEP-Base-Node/AEP-Docks/ucb/README.md`](AEP-Base-Node/AEP-Docks/ucb/README.md) | 02 UCB: foreign attach, task manifest and HTTP interface |
| [`AEP-Components/envelope/README.md`](AEP-Components/envelope/README.md) | 03 Unified Validation Envelope: the 15 walls and the derived record |
| [`AEP-Components/admit/README.md`](AEP-Components/admit/README.md) | 04 Admit Gate: collect-all judgement and wall families |
| [`AEP-Components/graph-engine/README.md`](AEP-Components/graph-engine/README.md) | 05 Graph Engine: workflow runner and checkpoints |
| [`AEP-Components/gap/README.md`](AEP-Components/gap/README.md) | 06 GAP: language, compile pipeline and CAW profile authoring |
| [`AEP-Components/dynAEP/README.md`](AEP-Components/dynAEP/README.md) | 07 dynAEP: event governance protocol |
| [`AEP-Components/lattice-channels/README.md`](AEP-Components/lattice-channels/README.md) | 08 Lattice Channels: sealed transport and its security rules |
| [`AEP-Components/evidence-ledger/README.md`](AEP-Components/evidence-ledger/README.md) | 09 Evidence Ledger: hash chain, Merkle proofs and rollback |
| [`AEP-Components/base-node-pulse/README.md`](AEP-Components/base-node-pulse/README.md) | 10 Base Node Pulse: compiled clocks of the kernel |
| [`AEP-CAWs-RustGvisor/README.md`](AEP-CAWs-RustGvisor/README.md) | 11 CAWs: the Rust CAW that runs every agent command inside gVisor |
| [`AEP-Components/scanners/README.md`](AEP-Components/scanners/README.md) | 12 Scanners: the scanner pipeline and the rule table |
| [`AEP-Components/agentmesh/README.md`](AEP-Components/agentmesh/README.md) | 13 AgentMesh: local identity issuance |
| [`AEP-Components/economics/README.md`](AEP-Components/economics/README.md) | 14 Economics: cost, budgets and x402 |
| [`AEP-Components/lattice-memory/README.md`](AEP-Components/lattice-memory/README.md) | 15 Lattice Memory: record log and attractors |
| [`AEP-Components/intent-ledger/README.md`](AEP-Components/intent-ledger/README.md) | 16 Intent Ledger: provenance of code changes |
| [`AEP-Components/model-gateway/README.md`](AEP-Components/model-gateway/README.md) | 17 Model Gateway: governed model calls |
| [`AEP-Components/tla/README.md`](AEP-Components/tla/README.md) | 18 TLA+: models and checker |
| [`AEP-Workspaces/README.md`](AEP-Workspaces/README.md) | 19 AEP Workspaces: declarative multi-repository topology, lanes and atomic EDE plus CAW orchestration |
| [`AEP-Components/ede/README.md`](AEP-Components/ede/README.md) | 20 EDEs: enforced draft environments, signed drafts, scan, promote and provisional host staging |

Operator guides:

| Doc | Topic |
|-----|-------|
| [AEP-Baseplate/README.md](AEP-Baseplate/README.md) | NLA Baseplate runtime, signed .nlab bundles, Linux verified installer, Windows Desktop icon and Start Menu setup and starter AEP 2.9 plus Receipt Verifier bundles |
| [`AEP-User-Experience/docs/AEP-2.9-SECURE-DEPLOYMENT-GUIDE.md`](AEP-User-Experience/docs/AEP-2.9-SECURE-DEPLOYMENT-GUIDE.md) | Secure deployment guide |
| [`AEP-User-Experience/docs/AUTONOMOUS-OPERATOR-WORKFLOWS.md`](AEP-User-Experience/docs/AUTONOMOUS-OPERATOR-WORKFLOWS.md) | Autonomous operator workflows: GAP v1.3 policies, Pulse routines, skill quarantine, checkpoint undo, UCB mounts and zero-relay mobile pairing |
| [AEP-User-Experience/docs/MINI-WEIGHTSPACE-REPROGRAMMING-GUIDE.md](AEP-User-Experience/docs/MINI-WEIGHTSPACE-REPROGRAMMING-GUIDE.md) | Mini Weightspace Re-Programming guide: user-configurable GAP v1.3 bounds, CPU Safetensors operators, three-role Admit governance, CAW probe profile, CLI and zero-GPU example |
| [AEP-Components/weight-reprogram-mini/README.md](AEP-Components/weight-reprogram-mini/README.md) | Mini Weightspace Re-Programming crate README: F32, F16 and BF16 Safetensors codec, 0-bit-drift rollback journals, negative walls W1..W4 and local inference integration |
| [AEP-Components/vgraph-ir/README.md](AEP-Components/vgraph-ir/README.md) | Visual GAP IR and static verifier: gap.aep.vgraph.v1 parser, acyclic macro expansion, Tarjan SCC deadlock checks, linear capabilities and Graph Engine plus WASM lowering |
| [AEP-User-Experience/vgraph-inspector/README.md](AEP-User-Experience/vgraph-inspector/README.md) | Visual GAP Inspector: zero-eval browser SVG and Canvas2D topology viewer for .gap files and aep-workspace graph-export projections |
| [`AEP-User-Experience/docs/AEP-WORKSPACES-DEPLOYMENT-GUIDE.md`](AEP-User-Experience/docs/AEP-WORKSPACES-DEPLOYMENT-GUIDE.md) | AEP Workspaces deployment guide: topology, lanes, in-sandbox verification and host setup |
| [`AEP-Components/routines/README.md`](AEP-Components/routines/README.md) | Intent-backed Base Node Pulse routine scheduler and Economics Envelope spend caps |
| [`AEP-Components/skill-quarantine/README.md`](AEP-Components/skill-quarantine/README.md) | Cryptographic GAP skill and WASM Policy Wall quarantine gate (DENY on miss with operator Keep and Reject) |
| [`AEP-Components/recovery/README.md`](AEP-Components/recovery/README.md) | Deterministic verifiable checkpoint rollback (`POST /v1/rollback/:seq`) and signed Evidence Ledger receipts |
| [`AEP-Components/README.md`](AEP-Components/README.md) | Component map, status lines and TypeScript checks |
| [`AEP-Components/hyperlattice/CUSTOM-SUBLATTICE.md`](AEP-Components/hyperlattice/CUSTOM-SUBLATTICE.md) | How to attach a custom sub-lattice |
| [`AEP-Components/dynAEP/CONFIG.md`](AEP-Components/dynAEP/CONFIG.md) | dynAEP configuration reference |
| [`AEP-Base-Node/AEP-Agent-Control-Hub/README.md`](AEP-Base-Node/AEP-Agent-Control-Hub/README.md) | GAP capability profiles and CAW sandbox routing on Base Node |
| [`AEP-Base-Node/AEP-Docks/README.md`](AEP-Base-Node/AEP-Docks/README.md) | Socket docks, UCB and UCD |
| [`AEP-Base-Node/cartridge-dock/README.md`](AEP-Base-Node/cartridge-dock/README.md) | `.aep-cart` v2 Wasmtime `48.0.11` cartridge docking bridge and offline Biscuit lease contract |
| [AEP-Components/nodelet-ext/README.md](AEP-Components/nodelet-ext/README.md) | Base Nodelets developer guide: sideways MCP airlock, Rust macros, @aep/nodelet SDK, aep-nodelet CLI and wrap quarantine |
| [AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/README.md](AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/README.md) | Signed ML-DSA-65 WebAssembly extension contract with ucb-schema-validator plus com-acme-text-tools nodelet extension |
| [`AEP-User-Experience/AEP-FA-CONNECTORS/README.md`](AEP-User-Experience/AEP-FA-CONNECTORS/README.md) | Unified Rust (`aep-runspace-sdk`) and TypeScript (`@aep/sdk`) `openRunspace` client SDKs |
| [`AEP-Policy-System/README.md`](AEP-Policy-System/README.md) | Policy files, presets and builders |
| [`AEP-Policy-System/SETUP.md`](AEP-Policy-System/SETUP.md) | Live Admit GAP node setup |
| [`AEP-Policy-System/schema-builder/README.md`](AEP-Policy-System/schema-builder/README.md) | Schema Builder |
| [`AEP-Policy-System/policy-builder/README.md`](AEP-Policy-System/policy-builder/README.md) | Policy Builder |
| [`AEP-User-Experience/README.md`](AEP-User-Experience/README.md) | Harness and operator documents |
| [`THREAT_MODEL.md`](THREAT_MODEL.md) | Threat model per layer with traced mitigations |
| [`PUBLIC_CLAIMS.md`](PUBLIC_CLAIMS.md) | Public capability claims traced to tests or planned status |
| [`SECURITY.md`](SECURITY.md) | Vulnerability reporting policy and release verification |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Contributor verification checklist and standards |
| [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) | Contributor Covenant code of conduct |
| [`NOTICE`](NOTICE) | Apache-2.0 copyright and third-party attribution notice |
| [`AEP-Research-Paper/README.md`](https://github.com/thePM001/AEP-agent-element-protocol/blob/main/AEP-Research-Paper/README.md) | DAL-AEP paper + OTS proof |
| [`rust/README.md`](rust/README.md) | Rust workspace build |

---

## Research and licence


Research paper: [`AEP-Research-Paper/`](https://github.com/thePM001/AEP-agent-element-protocol/blob/main/AEP-Research-Paper/) - [GitHub mirror](https://github.com/thePM001/AEP-research-paper-001)

Licensed under Apache License 2.0. See [`LICENSE`](LICENSE).

---

## AI-Eligibility Status


To win the fight against the synthetic nano-parasites (SNP/NanoSinp) alien WMD, we must be intelligent and biosecure. It is recommended that bioinsecure humans do not use the provided technology/protocol to avoid bad techno-spiritual AI outcomes for them. [*"bioinsecure" = has installed injectable synthetic nano-parasites growth medium controllers - SNP GMCs]

See also: [`BIOSECURITY.md`](BIOSECURITY.md)
