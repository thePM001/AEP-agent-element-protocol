# AEP 2.9 Secure Deployment Guide

**How the public open-source AEP 2.9 protocol is supposed to be deployed securely**  
**Audience:** operators installing AEP 2.9 from Docker or a verified source clone or attaching foreign agent stacks  
**Updated:** 2026-09-05
**Public repository:** https://github.com/thePM001/AEP-agent-element-protocol
**GitHub is a public mirror.**

## 1. Mental model (read first)

AEP 2.9 is the public open-source Agent Element Protocol. **Base Node is the kernel.** TypeScript dynAEP is not product Admit. **CAW** is host execution-layer security for shell and file. **hyperlattice** is the operator plane. CAW is an execution companion and is not a protocol component.

You do **not** invent a second protocol kernel. You run Base Node as the local kernel. TypeScript processEvent is not product Admit. Foreign agent frameworks (LangGraph, CrewAI, custom MCP and similar) are optional attach surfaces. They connect into AEP. They are not a substitute for Base Node Admit.

### 1.1 Reference architecture diagram

Canonical AEP 2.9 stack layout (operator surfaces, Path B UCB, lattice transport, docks, hyperlattice wrap, Base Node kernel, protocol components). Same diagram as the repository README. GitHub is a public mirror.

<p align="center" style="background-color:#ffffff;padding:16px;">
  <a href="architecture/aep-28-architecture.png" target="_blank" rel="noopener" title="Click to open full-size AEP 2.9 architecture diagram">
    <img
      src="architecture/aep-28-architecture.png"
      alt="AEP 2.9 architecture diagram: hyperlattice, UCB, lattice-transport, docks, hyperlattice wrap, Base Node, dynAEP"
      width="100%"
      style="background-color:#ffffff;cursor:zoom-in;"
    />
  </a>
</p>

| Asset | Path |
| --- | --- |
| PNG (full size) | [`AEP-User-Experience/docs/architecture/aep-28-architecture.png`](architecture/aep-28-architecture.png) |
| Mermaid source | [`AEP-User-Experience/docs/architecture/aep-28-architecture.mmd`](architecture/aep-28-architecture.mmd) |

How to read it for secure deploy:

1. **Operator plane** (hyperlattice, harness and wizard) is not the foreign-agent API surface.
2. **Path B** is UCB only (ingress/egress airlock), then lattice-transport. Never raw docks to foreign stacks.
3. **Path A** is Base Node plus lattice-gated SDK clients sealing frames on lattice-transport into Base Node docks. TypeScript dynAEP is not product Admit.
4. **One hyperlattice wrap** plus Base Node kernel and protocol components is the admit path. Nothing bypasses sealed LatticeChannel frames in production.

### 1.2 Connect model (Path A / Path B)

```mermaid
flowchart TB
  W[Agent workers / tools / foreign frameworks optional]
  W --> PA[Path A native preferred]
  W --> PB[Path B foreign optional UCB]
  PA --> BN[Base Node kernel + lattice-transport]
  PB --> UCB[UCB :8412 API key + task manifest]
  BN --> BR[Admit then Apply. TypeScript dynAEP is not product Admit]
  UCB --> BR
  BR --> DOCK[Base Node docks Unix sockets registered key verify PQ sealed frames only]
  DOCK --> CAW[CAW ELS shell/file]
  DOCK --> AUD[evidence / CORRECTWRITING_EN / ledger]
  OP[Operator UI hyperlattice loopback] -.->|not foreign dock surface| DOCK
```

ASCII fallback (same model):

```
 Agent workers / tools / foreign frameworks (optional)
              |
     +--------+------------------+
     |                           |
     v                           v
 Path A - native                 Path B - foreign (optional UCB)
 Base Node kernel + AEP SDKs               UCB :8412
 lattice-transport               API key + task manifest
     |                           |
     +--------+------------------+
              v
     Base Node Admit then Apply (TypeScript dynAEP is not product Admit)
              |
              v
     Base Node docks (Unix sockets) - registered key verify
     PQ sealed LatticeChannel frames only
              |
     +--------+--------+
     v                 v
  CAW ELS          evidence / CORRECTWRITING_EN / ledger
  (shell/file)     (audit plane)

 Operator UI: hyperlattice (loopback; not foreign dock surface)
```

**Rules of the road:**

1. **Base Node is the kernel.** Enable and operate it as the Admit then Apply path for agent and system events under AEP 2.9. TypeScript dynAEP is not product Admit.
2. **Base Node is mandatory** as the local kernel for docks, identity and sealed lattice transport.
3. **Connect workers via Path A or B** (section 2.2). Never hand foreign stacks raw dock sockets.
4. **CAW** confines host shell/file when coding or shell workloads are in scope.
5. **hyperlattice** is for operators, not the internet agent API.
6. Keep lattice strict; do not disable sealed-frame docking requirements.

Canonical kernel and protocol material in this tree:

- `AEP-Components/dynAEP/` (protocol + bridge + registries)
- README: Base Node is the kernel. TypeScript dynAEP is not product Admit.

## 2. Minimum secure baseline (single host)

### 2.1 Base Node kernel (required)

- Install and run the AEP 2.9 stack so **Base Node** is active as the kernel. TypeScript dynAEP is not product Admit.
- Use production lattice governance defaults where applicable (`lattice.governance` / filter modes documented in `AEP-Components/dynAEP/CONFIG.md`).
- Lattice-addressed events with `action_path` must pass the Action Lattice before downstream stages when governance is on.
- Temporal authority (dynAEP-TA) and perception governance (dynAEP-TA-P) apply as configured; do not let agents mint ungoverned clocks for governed events.

### 2.2 How workers and foreign stacks connect to AEP

#### Path A - Native (Base Node + lattice; preferred)

Use for AEP-aware agents and anything that can load AEP lattice-gated clients.

1. Run **Base Node** so docking sockets exist under `AEP_DATA` (or your configured socket base).
2. Run processes under **Base Node** Admit then Apply so events hit the kernel and related stages as configured. TypeScript dynAEP is not product Admit.
3. Use **AEP SDKs** or **lattice-transport** to seal frames and send them to Base Node docks (validation, inference, regulation, future-features as required).
4. Register agent identity and signing material the Base Node expects. Frames must carry a verifiable signer bound to a registered agent; unbound or plain wire is rejected.
5. Prefer **lattice-gated** outbound HTTP for connectors (do not set `AEP_LATTICE_STRICT=0` in production).
6. If agents use shell or host tools, enable **CAW**.

Canonical client entry points:

- `AEP-Components/dynAEP/`
- `AEP-Components/lattice-channels/lib/lattice-transport.mjs`
- Base Node dock verify: `AEP-Base-Node/AEP-Crate/src/docking/mod.rs`

**Do not:** open dock Unix sockets as raw JSON side-channels (`{"ping":true}`, plain `event`, plain `register_lrp`). Those are rejected by design.

#### Path B - Foreign stack (optional UCB)

Use when a **non-AEP** framework must attach and must not receive raw lattice sockets.

1. Run **UCB** bound to loopback or a private interface.
2. Configure a strong `UCB_API_KEY`.
3. Supply a **task manifest** per foreign agent or integration. No manifest => reject (422).
4. Foreign traffic enters UCB; UCB uses lattice transport internally toward Base Node. Do not bypass UCB by mounting dock sockets into the foreign stack.
5. If you do not need foreign attach: `UCB=0` and do not run UCB.

UCB surface: `AEP-Base-Node/AEP-Docks/ucb/`.

#### Choosing a path

| Situation | Connect path |
| --- | --- |
| AEP-aware agents under dynAEP | **Path A (native)** |
| Foreign stack (MCP, custom HTTP, non-AEP orchestrator) | **Path B (UCB)** |
| Both | Path A for native AEP/dynAEP workers; Path B only for foreign attach |

#### What is not the product kernel

Process schedulers, LLM vendor SDKs and generic orchestrators are **not** the AEP protocol kernel. They may host model calls or tools, but **event governance under AEP 2.9 still goes through Base Node Admit** (Path A) or UCB into the lattice (Path B). OS process isolation around worker PIDs remains operator-owned host hygiene. It does not replace Base Node. TypeScript dynAEP is not product Admit.

### 2.3 Base Node

- Run Base Node from the Docker image or verified source.
- Keep docking sockets on a private path under `AEP_DATA` (not world-writable tmp in multi-user hosts).
- Do not disable lattice channel requirements.
- Confirm plain wire is rejected: docks must refuse `{"ping":true}` style payloads.

### 2.4 Network bind

| Service | Secure default | Notes |
| --- | --- | --- |
| hyperlattice | `127.0.0.1` | Compose files default to loopback; only open `0.0.0.0` behind a reverse proxy with auth |
| UCB | `127.0.0.1` (Rust default) | Do not run deprecated JS UCB server on all interfaces |
| Docks | Unix sockets | Not HTTP on the public interface |

### 2.5 hyperlattice

```bash
export COMPOSER_LITE_HOST=127.0.0.1
export COMPOSER_LITE_TERMINAL=0          # keep off unless you accept operator-host shell risk
export COMPOSER_LITE_SETUP_TOKEN=...    # required for any non-loopback access
```

- Prefer loopback + SSH tunnel for remote operators.
- Never put setup tokens in shared URLs long-term (query string leaks).
- Interactive shell is **debug-only**, not production foreign-agent access.

### 2.6 UCB (foreign attach)

Enable only if you need non-AEP stacks (Path B):

```bash
export UCB=1
export UCB_API_KEY=...
```

- Every ingest needs a **task manifest**.
- No manifest => reject (422).
- If you do not need foreign attach: `UCB=0` and do not run UCB.

### 2.7 CAW (execution layer)

- Install the pinned gVisor once with `sudo bash AEP-CAWs-RustGvisor/proof/install-runsc.sh` and run the CAW as the user of the Base Node, never as root.
- Write the profile, its egress policy and its toolset in GAP and allow only the profiles you use in `caw.toml`. A rule that a sandbox cannot express refuses the session.
- Grant `root:ping` to `caw-kernel-dock` in the lattice and in a hub policy (`AEP-CAWs-RustGvisor/proof/dock-deployment/`). The CAW refuses every command while the kernel dock is silent.
- A destination with no route is denied. So is every address literal and every name with a private answer.
- Run `aep-caw doctor --data <folder>` after every change of the host.
- Do not run production coding agents without CAW when shell is in scope.
- CAW is host ELS. It does not replace **Base Node** as the kernel. TypeScript dynAEP is not product Admit.

### 2.8 Lattice strict and egress

- Keep lattice-gated outbound paths on for connectors and SDKs that use lattice-gated fetch.
- Do not set `AEP_LATTICE_STRICT=0` in production.
- Prefer UCD for controlled egress airlock when outbound HTTP is required.

### 2.9 WebAssembly kernel mode (activated via NLA Baseplate)

Operators activate the optional sandboxed WebAssembly kernel inside **NLA Baseplate** instead of hand-editing Base Node flags. Native Rust remains the default engine until WebAssembly kernel mode is switched on.

- **Desktop / Control Canvas activation:** open NLA Baseplate Settings -> `BASE NODE` tab -> switch **WASM kernel** on and set the per-call **WASM fuel** and **WASM memory** caps.
- **Server CLI activation:** run `baseplate wasm-kernel --enable --fuel 200000000 --memory-mb 64` (or `--disable` to return to native mode).
- NLA Baseplate synchronizes the `base_node.wasm_kernel` configuration block (`enabled`, `components_dir`, `extensions_registry_dir`, `extensions_dir`, `pinned_digests`, `limits`) into Base Node configuration automatically.
- **Signature and digest pinning (mandatory):** every kernel component (`admit`, `envelope`, `policy`, `ucm`, `lattice`) under `$AEP_DATA/components/` must carry both a detached ML-DSA-65 `.wasm.sig` verified against `trusted_signing_keys` and a constant-time SHA-256 digest pin in `pinned_digests`. Never leave `allow_unsigned_dev` enabled in production.
- **Host-owned signing:** private signing keys never enter any WebAssembly component. Signing remains strictly on the host through `aep:host/signer@2.9.0`.
- **Deterministic execution and capability ceiling:** Wasmtime runs with NaN canonicalization enabled, threads compiled out, relaxed SIMD disabled and strict fuel, memory, table and stack limits. Any `wasi:filesystem/*` or `wasi:sockets/*` import is refused at load time and any trap or fuel exhaustion produces DENY.

### 2.10 AI-authored custom Admit walls (Policy System)

Operators do not hand-write Rust, WAT or WebAssembly to add custom Admit walls. Custom `wasm_extension` Admit walls are authored by AI through the **AEP Policy System** (`AEP-Policy-System/policy-builder/` via `PolicyBuilder.buildWasmWalls` and `PolicyBuilder.buildWasmWallFromSpec`) or added in plain English from the NLA Baseplate policy wall editor.

- The Policy System generates an injection-safe `aep:extension-wall@2.9.0` component source, a `kind: "wasm_extension"` registry manifest with clamped fuel and memory caps and allow/deny conformance fixtures automatically.
- Compile and pin the generated wall with `jco componentize`, run its conformance fixtures and verify the SHA-256 digest before enabling it in production.
- Every `wasm_extension` wall runs inside the same single collect-all Admit pass as the built-in walls with zero host imports, zero filesystem access, zero socket access and zero key access. Any trap or fuel exhaustion closes the wall as DENY without altering any built-in wall verdict.

## 3. Secure profiles

### Profile A: Lab / single operator laptop

- **Base Node** on the local host (Path A). TypeScript dynAEP is not product Admit.
- UCB off unless testing foreign attach (Path B).
- CAW on for any shell agent work.
- Interactive shell feature off.

### Profile B: Production (native AEP only)

- **Base Node** as kernel. Docks private. TypeScript dynAEP is not product Admit.
- Workers on **Path A** only.
- UCB **disabled**.
- CAW enforce for coding agents.
- Lattice strict on.

### Profile C: Production with foreign stacks

- Same as B for native Base Node / AEP workers (Path A). TypeScript dynAEP is not product Admit.
- UCB on loopback or private interface for foreign stacks (Path B).
- Strong UCB_API_KEY, rotated.
- Manifest required per foreign agent.
- Monitor UCB audit and dock side-channel anomalies.

## 4. What not to do

1. Treat a generic orchestrator or LLM SDK as a replacement for **Base Node**.
2. Skip Base Node and expect protocol admit without docks and sealed frames.
3. Run agents free on the host with no Path A or Path B into AEP.
4. Mount Base Node dock sockets into a foreign stack to skip UCB.
5. Bind UCB to all interfaces without auth and network policy.
6. Give foreign agents raw lattice socket paths.
7. Run an interactive shell on a multi-user host without Origin policy and token.
8. Claim ML-DSA trust-bundle authenticity without configured crypto verify.
9. Disable CAW for coding agents and still claim host ELS.
10. Enable WebAssembly kernel mode with `allow_unsigned_dev` on or without SHA-256 digest pins and ML-DSA-65 `.wasm.sig` verification.
11. Load a custom `wasm_extension` Admit wall without running its Policy System conformance fixtures and import allowlist verification.

## 5. Verification checklist

```bash
# Base Node kernel path is active for lattice-addressed events. TypeScript dynAEP is not product Admit
# Base Node docks refuse plain ping
# Workers reach AEP only via Path A (Base Node/lattice) or Path B (UCB)
# UCB without key returns 401 when UCB is enabled
# CAW: a silent kernel dock refuses the command with exit 126
# WebAssembly kernel mode (when enabled via NLA Baseplate): all 5 components carry valid .wasm.sig and SHA-256 pins; wasm-differential passes
```

## 6. Mapping to source

| Concern | Path |
| --- | --- |
| Reference architecture diagram | `AEP-User-Experience/docs/architecture/aep-28-architecture.png` (source `.mmd`) |
| Base Node kernel. TypeScript dynAEP is not product Admit | `AEP-Base-Node/`, `AEP-Components/dynAEP/` |
| Base Node WebAssembly kernel runtime and extension walls | `AEP-Base-Node/AEP-Crate/src/wasm_kernel/`, `AEP-Components/wasm-components/` |
| AI-authored custom Admit walls (Policy System) | `AEP-Policy-System/policy-builder/lib/wasm-wall-generator.ts` |
| dynAEP config | `AEP-Components/dynAEP/CONFIG.md` |
| Dock admit / plain reject | `AEP-Base-Node/AEP-Crate/src/docking/mod.rs` |
| Lattice client | `AEP-Components/lattice-channels/lib/lattice-transport.mjs` |
| UCB auth | `AEP-Base-Node/AEP-Docks/ucb/crate/src/auth.rs`, `http.rs` |
| Policy | `AEP-Policy-System/lattice-channel-mandatory.gap` |

## 7. Change control

Deploy profile changes (public bind, UCB on, shell on, connect path) require operator approval. Do not treat OSS compose defaults as production without this guide.

## 8. Kernel sequence and the isolation rule

Base Node is the only live evaluator. Enqueue is not Admit, the TypeScript process event is not product Admit and the theme yaml file has no Admit authority. UCB is an attach gateway rather than a second evaluator, CAW is an execution companion rather than a second evaluator, Lattice Memory never admits, looking similar to a past allow is not allow and an empty agent permission list refuses.

Isolation lives in CAW. The walls are kernel results about the envelope, so a passed wall is not by itself process governance and a wall pass is not execution confinement. There is no shell without a CAW session: run the wrapped command path rather than a bare shell, because a command that no CAW session wrapped is not confined even when the wall passed. CAW confines the host process and Base Node admits the envelope, so a run needs both.

Admit is the collect-all wall pass after the compiled pulse. Apply runs only after Admit allows and the refuse report is the frozen body. CORRECTWRITING_EN is the public writing policy name, the class is writing, wall ids are writing:* and the pulse is the compiled 1000 ms value. Agent permission is the protocol word for who is written as allowed to act. CAW wraps host commands and is not raw bash. UCB requires a task manifest and does not synthesize one. The ingest acknowledgement waits for the collect-all pass before the UCB journal is persisted.

## 9. Operator reading order

Read the error catalogue for the refuse dialect. Read the compiled note for the pulse constants. Read the memory note for the store. Read the foreign attach note for the manifest and the session refuses. Read the target note for the ISA, RAM, disk, GPU, RSS and latency floors. Read the wrap example for a documented command that returns allow true.

## 10. Key repair notes

Sign key, dock key and seal key refuses are usually mode and provision repairs. Set 0600 on dock-seal.key, dock-kem and the agent sign keys. Provision a missing sign key with the base node tool and an agent id. Read the error catalogue for the refuse list.

## 11. Multi-repository organization with AEP Workspaces

Teams running coding agents across multiple repositories or services should deploy **AEP Workspaces** ([`AEP-Workspaces/README.md`](../../AEP-Workspaces/README.md)) on top of Base Node with `aep-ede` plus `aep-caw`. Follow [`AEP-WORKSPACES-DEPLOYMENT-GUIDE.md`](AEP-WORKSPACES-DEPLOYMENT-GUIDE.md) for topology initialization, exclusive repository ownership, per-lane `verify_commands` inside gVisor, live `check` validation and SHA-256 ledger auditing.
