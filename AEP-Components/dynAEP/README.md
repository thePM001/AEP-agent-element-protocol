# 07 / dynAEP

Status: normative. Stability: stable. Zero-unsafe pure-Rust crate and CLI `aep-dynaep` plus TypeScript parity runtime (`DynAEPBridge`) implement Action Lattice partial-order governance, Temporal Authority v2 (`BridgeClock`, Hybrid Logical Clocks, IETF TIM quality, Metric Temporal Logic windows and workflow temporal primitives), Lamport Vector Clock causal ordering with bounded reorder drain and durable SQLite WAL / JSONL 3-phase recovery, live interface and multimodal perception timing (`dynAEP-TA-P v2`) and monotonically restrictive System-1 model walls (`GLiNER-2` / `GLiNER2.5-Decide`). Readiness: Active - Hardening (92 % vs plan, verified by Gemini 4 Neon on 02.12.2026).

## What it is

dynAEP (dynamic AEP) is the engine for temporal governance, causal event-chain control, live interface perception timing and neuro-symbolic System-1 pre-validation. It knows which actions exist, what must have happened before each action, how old an event may be, how multi-agent event chains order causally and whether human-facing outputs stay safe under perceptual and accessibility limits. It serves systems in which events arrive continuously, such as live multi-agent interfaces.

## Place among the 20

Events come from agents, interfaces and external sources through observers. dynAEP validates them in one collect-all Admit meet across Action Lattice, GAP permission, Temporal Authority v2, Causal Engine, Live Perception v2 and System-1 walls, then routes them to interested agents. Crossings into the kernel travel on the Lattice Channels (08) to the AEP Base Node (01), where the Admit Gate (04) is the product verdict. Accepted causal chains export as Evidence Ledger (09) Strand A links. The Graph Engine (05) and the hyperlattice read projections of the live graph. Policy nodes are written in GAP (06).

## What ships in 2.9

- Zero-unsafe pure-Rust workspace crate and standalone CLI `aep-dynaep` (`AEP-Components/dynAEP/crate/`):
  - **Action Lattice and Full YAML Constraints** (`lib.rs`, `constraints.rs`, `ede.rs`): partial-order DAG with agent/session partitioning, `DENY on miss` on `required_field`, `threshold`, `authorization`, `regex`, `enum` and `custom` constraints, forbidden action pairs, sliding-window rate limits, linear-time segment glob matching and backward-compatible `ede-wall`.
  - **Temporal Authority v2** (`clock.rs`, `mtl.rs`, `workflow.rs`): monotonic `BridgeClock` with injectable `TimeSource`, Hybrid Logical Clocks (HLC), IETF TIM state machine (`LOCKED` / `HOLDOVER` / `FREEWHEEL`) with Welford variance and confidence classes `A-F`, independent `time.authority`, `time.future`, `time.stale` and `time.clock_quality` walls, Metric Temporal Logic (`within_ms_of_parent`, `cooldown_ms`, `valid_interval`, `not_concurrent_with`) and bridge-clock workflow primitives (`TemporalDeadline`, `TemporalTimeout`, `TemporalSleepResume`, 5-field `TemporalSchedule`).
  - **Causal Event-Chain Control and Durable Recovery** (`causal.rs`, `store.rs`, `recovery.rs`): sparse Lamport `VectorClock`, strict readiness and replay/regression rejection, canonical SHA-256 `event_id` DAG, bounded reorder buffer with deterministic HLC drain, concurrent write conflict resolution (`last_write_wins`, `optimistic_lock`, `deny_concurrent`), `SqliteCausalStore` (WAL) + atomic `FileCausalStore` (strict `DENY on miss` on corrupt lines and symlink escapes), 3-phase `BridgeRecoveryProtocol` and `EvidenceHelixLink` export.
  - **Live Interface and Multimodal Perception Timing (`dynAEP-TA-P v2`)** (`perception.rs`): 8 modalities (`ui_visual`, `av_sync`, `speech`, `haptic`, `notification`, `sensor`, `audio`, `spatial`) enforcing WCAG 2.2 flash `<= 3.0 Hz`, click-target shift cooldown `>= 300 ms`, active user-input grace window freeze (`>= 500 ms`), ITU-R BT.1359 AV sync, simultaneous cross-modality ceiling (`<= 3`), idempotent soft clamping and bounded EMA adaptive user profiles.
  - **Neuro-Symbolic System-1 Integration (`GLiNER-2` / `GLiNER2.5-Decide`)** (`system1.rs`, `system1-bridge/`): monotonically restrictive `system1.<rule_id>` walls, pinned `model_sha256`, deterministic `(model_sha256, schema_hash, input_sha256)` replay cache, loopback-only `LoopbackSystem1Client`, opt-in `--features onnx-gliner2` artifact verifier and reference loopback `system1-bridge/server.mjs`.
  - **Standalone CLI** (`main.rs`): `check-lattice`, `perception-check`, `system1-check`, `verify-chain`, `recover`, `ede-wall` and stdin event mode.
- TypeScript parity runtime (`bridge/index.ts`, `bridge/clock.ts`, `bridge/causal.ts`, `bridge/perception.ts`, `bridge/system1/index.ts`, `bridge/lattice/index.ts`, `bridge/hook-loader.ts`) with `DynAEPBridge`, wire-level `LATTICE_REGISTER`, rate-limited agent interests and webhook, SSE and poll observers.
- Hardened hyperlattice wrap (`AEP-Components/hyperlattice/`) and `AEP-Components/wrap-coverage/`.
- Formal verification and conformance: Rust `proptest` algebraic proofs (`crate/tests/dynaep_props.rs`), formal TLA+ safety and liveness model (`docs/DYNAEP-TEMPORAL-CAUSAL-TLA-MODEL.md`), cross-language golden conformance vectors (`AEP-Components/dynAEP/vectors/dynaep-temporal-causal.json`), JSON Schemas (`AEP-Base-Node/AEP-Registry/schemas/dynaep-event-v2.json` and `dynaep-system1-v1.json`) and live refuse-then-pass Layer 19 in `AEP-User-Experience/examples/end-to-end-run`.
- The page gives a threshold of 5000 ms for every event. In this tree `max_staleness_ms: 5000` is the value in the configuration reference and an operator can change it. The fixed age bound of 5000 ms in the kernel belongs to the Base Node Pulse (10).

## Layout

| Path | Role |
|------|------|
| `crate/src/` | Zero-unsafe Rust crate `aep-dynaep` (`lib`, `constraints`, `clock`, `mtl`, `workflow`, `causal`, `store`, `recovery`, `perception`, `system1`, `ede`, `main`) |
| `bridge/` | TypeScript parity runtime (`DynAEPBridge`, `ActionLattice`, `clock`, `causal`, `perception`, `system1`, `hook-loader`) |
| `system1-bridge/` | Reference loopback `aep-dynaep-system1-v1` bridge for `GLiNER-2` / `GLiNER2.5-Decide` |
| `observers/`, `hooks/` | Event sources (webhook, SSE, poll) and validation hook contracts |
| `registries/`, `policies/` | Lattice registry (`aep-lattice.yaml`) and Rego policies |
| `docs/DYNAEP-TEMPORAL-CAUSAL-TLA-MODEL.md` | Formal TLA+ safety and liveness specification |
| `vectors/` | Cross-language golden conformance vectors (`dynaep-temporal-causal.json`) |
| `dynaep-config.yaml` | Configuration file (no `pulse_ms` key) |
| `tests/` | TypeScript parity and observer suites |
| `SPEC.md`, `CONFIG.md`, `EVENT-TYPES.md`, `NAME-POLICY.md` | Protocol documents |
| `AEP-Components/hyperlattice/` | Hyperlattice view and custom sub-lattice guide |
| `AEP-Components/named-surfaces/` | Source check and sketch for named surfaces |
| `AEP-Components/wrap-coverage/` | Wrap coverage report |

## Interfaces

- Configuration: `dynaep-config.yaml`, described in `CONFIG.md`. It has no `pulse_ms` key.
- Event types: `EVENT-TYPES.md` and `AEP-Base-Node/AEP-Registry/schemas/dynaep-event-v2.json`.
- System-1 contract: `AEP-Base-Node/AEP-Registry/schemas/dynaep-system1-v1.json`.
- Registry: `registries/aep-lattice.yaml` lists actions, parents, constraints, MTL temporal rules and System-1 rules.
- Commands: `aep-dynaep (check-lattice | perception-check | system1-check | verify-chain | recover | ede-wall)` and `node AEP-Components/wrap-coverage/lib/wrap-coverage.mjs <inventory.yaml>`.

**dynAEP 1.0: Open-Source Real-Time Event Governance Protocol for AI**

**Version 1.0** - June 2026
**Author:** thePM_001
**License:** Apache-2.0

**Canonical source (AEP 2.9):** `AEP-Components/dynAEP/` in [https://github.com/thePM001/AEP-agent-element-protocol](https://github.com/thePM001/AEP-agent-element-protocol). There is no standalone mirror. The reserved-name conformance suite is at [https://github.com/thePM001/aep-conformance](https://github.com/thePM001/aep-conformance).

dynAEP 1.0 is an open-source protocol for governing real-time events in multi-agent AI systems. Events that carry an `action_path` and match an active lattice governance mode pass through the Action Lattice before downstream pipeline stages. The lattice validates partial-order dependencies, enforces constraints and routes matching events to interested agents. UI mutations, external events (webhooks, blockchain, email, sensors), agent actions and human-facing outputs share the same bridge architecture; lattice gating applies per `lattice.governance` and event shape (see §11).

## Kernel pulse is not a dynAEP setting

Base Node owns the kernel pulse. After a sealed capsule is opened the kernel freezes the clock at seal, waits 1000 ms, then runs every check together. TypeScript dynAEP remains a standalone component that does not own that wait.

`dynaep-config.yaml` has no `pulse_ms` key. `timekeeping.max_drift_ms` (default 50) is NTP drift between the TypeScript bridge clock and its time source. Clock corrections above 1000 ms in dynAEP-TA are LARGE_STEP NTP steps, not the kernel wait.

### How the wait can be changed in theory

Edit the compiled `PULSE_MS` constant in Base Node pulse code and rebuild the kernel. Keep freeze-at-seal. Do not set allowed kernel drift to the wait length. Keep age (5000 ms) longer than the wait. There is no dynAEP yaml key and no environment variable for this.

---

## Graph state owner is the Action Lattice

The dynamic engine owns the live graph state. The Action Lattice in TypeScript dynAEP is the one live graph, so the runtime graph state lives in this package and no second package owns a copy of it.

The other graph surfaces are projections. The hyperlattice under `AEP-Components/hyperlattice/` is the JavaScript view of the live graph. The graph engine under `AEP-Components/graph-engine/` is a workflow runner and a projection helper. The composer canvas reads the projection that `AEP-Components/hyperlattice/lib/graph-store.mjs` holds, so the canvas keeps a projection and not the live state.

---

## 1. What Is dynAEP 1.0

dynAEP (Dynamic Agent Element Protocol) is the fusion of deterministic event governance and real-time multi-agent coordination. It extends the original AEP (Agent Element Protocol) frontend governance model to cover ALL agent-system interactions, not just UI mutations.

**AEP** solves build-time structural governance: every UI element has a unique ID, exact spatial coordinates, defined behaviour and themed visuals. The AEP scene graph is a mathematically verified topological matrix that agents cannot hallucinate past.

**dynAEP 1.0** solves runtime event governance: lattice-addressed events (those with an `action_path` registered in `registries/aep-lattice.yaml`) are validated against the Action Lattice at arrival time when governance is enabled. The lattice defines which actions exist, what must happen before each action (partial order), what constraints each action carries (required fields, thresholds, authorization checks, custom validators) and which agents are granted each action. Lattice violations are rejected before temporal, structural or perception stages run. Typical AEP UI mutations (`AEP_MUTATE_*` without `action_path`) use structural validation instead.

**dynAEP-TA** provides temporal authority: the bridge owns the clock. Agents never generate timestamps. The bridge stamps every event with authoritative time, orders events causally via vector clocks, detects anomalies via TimesFM forecasting and persists all ordering state across restarts.

**dynAEP-TA-P** governs perceptual timing for human-facing outputs: speech pacing, haptic durations, notification cadence, sensor polling intervals and audio composition. Every time-dependent output passes through a perception registry with bounds derived from published research.

**Relationship to GAP:** dynAEP is related to GAP (Governed Agentic Programming), an open-source specification for agent instructions. GAP defines instruction-level governance for what agents are told to do. dynAEP provides real-time event governance for what agents actually do at runtime. They are complementary open protocols: GAP governs the instruction contract, dynAEP governs the execution contract. A GAP document specifies the agent's permitted instruction set; dynAEP's Action Lattice specifies the agent's permitted event set. Together they form a complete governance stack for agentic systems.

### What dynAEP 1.0 Proves

AEP proves you can build UIs deterministically.
dynAEP proves you can govern ALL agent events deterministically.
dynAEP-TA proves you can govern time deterministically.
dynAEP-TA-P proves you can govern human temporal perception deterministically.
The Action Lattice proves you can govern event ordering deterministically.

The existence of this protocol stack proves that AI hallucination is an engineering problem in any domain in which ground truth can be precompiled into a deterministic registry. Structure, behaviour, time, perception and event ordering are all governable by architecture.

---

## 2. The Protocol Stack

dynAEP 1.0 introduces the Action Lattice as the core governance layer. The stack has been reorganized to reflect the lattice's role as the central filter for lattice-addressed events under active governance modes.

```
LAYER PROTOCOL FUNCTION
------------------- ----------- --------------------------------------------
Agent-Tools MCP Agent connects to external data and tools
Agent-Agent (various) Agents coordinate across distributed systems
Agent-Event-Gov dynAEP v1.0 Action Lattice: partial-order event governance
 |-- Lattice Filter Validates action_path events at arrival time
 |-- Validation Hooks Pluggable validators (MLE, custom, etc.)
 |-- Observer Adapters Normalise external events into lattice events
 |-- Agent Interest Registry Agents declare what they watch
Agent-UI-Gov AEP Deterministic UI structure, behaviour and skin
Agent-UI-Live dynAEP AEP governance applied to live event streams
Agent-Time dynAEP-TA Temporal authority, causal ordering, durable state
Agent-Percept dynAEP-TA-P Perceptual temporal governance for outputs
```

The Action Lattice layer is new in dynAEP 1.0. It sits below the UI governance layers and above the transport layer. External webhooks, blockchain pollers, sensors and agent/system events that normalise to a `LatticeEvent` with `action_path` enter the lattice filter first (when `lattice.governance` is not `disabled` or `ui_only`). UI scene-graph mutations without `action_path` skip the lattice and proceed to temporal and AEP structural validation.

---

## 3. Architecture Overview

The dynAEP bridge sits between all event sources and all event consumers. Lattice-addressed events pass through the Action Lattice, which validates partial-order closure, evaluates constraints and records agent interest matches. The bridge uses a deterministic pipeline: lattice (when applicable), then temporal authority, then AEP structural validation, then perception governance.

```
 +---------------------+ +-------------------+ +----------------------+
 | EXTERNAL EVENTS | | AGENT BACKENDS | | SYSTEM EVENTS |
 | | | (LangGraph/ | | |
 | Webhook servers | | CrewAI/ADK/ | | Scheduled tasks |
 | Blockchain nodes | | OpenAI SDK/ | | Health checks |
 | Email (IMAP/SMTP) | | any AG-UI) | | Startup/shutdown |
 | IoT sensors | | | | Timer ticks |
 | SSE streams | | Agent actions | | |
 +----------+----------+ +--------+----------+ +----------+-----------+
 | | |
 | ObserverAdapter | AG-UI events | System events
 | (normalise to | (STATE_DELTA, |
 | LatticeEvent) | TOOL_CALL, CUSTOM) |
 v v v
 +=======================================================================+
 | dynAEP BRIDGE v1.0 |
 | |
 | +----------------------------------+ |
 | | ObserverAdapters (pluggable) | |
 | | - WebhookAdapter | |
 | | - SSEAdapter | |
 | | - PollAdapter | |
 | | - BlockchainAdapter | |
 | | - EmailAdapter | |
 | +------------+---------------------+ |
 | | LatticeEvent[] |
 | v |
 | +=================================================================+ |
 | | ACTION LATTICE FILTER | |
 | | | |
 | | 1. Lattice membership checks that the action path exists | |
 | | 2. Agent permission checks that the agent is granted the action | |
 | | 3. Partial order checks that all parent actions occurred | |
 | | 4. Constraint evaluation checks required fields, thresholds and authority | |
 | | 5. Custom hooks run the pluggable validators such as MLE | |
 | | 6. Agent interest lists the agents that watch this path | |
 | | 7. Next actions list the children that may follow | |
 | +=================================================================+ |
 | | |
 | | LatticeFilterResult |
 | v |
 | +----------------------------------+ |
 | | TEMPORAL AUTHORITY (dynAEP-TA) | |
 | | - BridgeClock stamp | |
 | | - Drift/staleness check | |
 | | - Causal ordering (vector | |
 | | clocks, reorder buffer) | |
 | | - Forecast (TimesFM) | |
 | | - Durable state persistence | |
 | +------------+---------------------+ |
 | | |
 | v |
 | +----------------------------------+ |
 | | STRUCTURAL VALIDATION (AEP) | |
 | | - Scene graph match | |
 | | - z-band check | |
 | | - Skin binding resolution | |
 | | - Rego policy evaluation | |
 | | - ID minting | |
 | +------------+---------------------+ |
 | | |
 | v |
 | +----------------------------------+ |
 | | PERCEPTION GOV (dynAEP-TA-P) | |
 | | - Temporal annotation validate | |
 | | - Perception bounds check | |
 | | - Adaptive user profile apply | |
 | | - Governed envelope produce | |
 | +------------+---------------------+ |
 | | |
 | | Validated + governed events |
 +===============+=======================================================+
 |
 v
 +------------------------------------------------------+
 | OUTPUT RENDERERS / EVENT CONSUMERS |
 | |
 | React/Vue/Svelte/Tauri frontends |
 | TTS engines (speech output) |
 | Haptic controllers |
 | Notification services |
 | Email senders |
 | Blockchain transaction broadcasters |
 | Sensor actuator controllers |
 +------------------------------------------------------+
```

The pipeline is strictly ordered for each event type. When an event has `action_path` and lattice governance applies, lattice validation runs first; lattice failures reject before temporal authority. Events without `action_path` (typical `AEP_MUTATE_*` UI deltas) begin at temporal validation. After temporal checks, structural AEP validation runs; after structural checks, perception governance runs. Template-instance fast-exit can skip the runtime pipeline for AOT-validated instances. Downstream renderers only see events that passed every applicable stage.

---

## 4. Action Lattice

The Action Lattice is the central governance mechanism in dynAEP 1.0. It is a partial-order DAG (directed acyclic graph) of every action that the system can perform. Each action is a node in the lattice with a unique path, a category, parent dependencies, child continuations, validation constraints and agent_permission grants.

### Lattice Node Anatomy

Every action in the lattice has these properties:

- **path**: dot-delimited identifier (e.g. `venue:trade:execute`)
- **category**: one of `external_event`, `system_event`, `agent_action`, `output`
- **parents**: list of action paths that must be satisfied before this action can fire
- **children**: list of action paths that may follow after this action
- **constraints**: validation gates applied at event arrival time
- **agent_permission**: GAP dimension grants. Agent A may X. Agent B may Y.

### Partial-Order Governance

The lattice enforces a happens-before relationship across all actions. An action cannot fire until ALL its parent actions have been satisfied. This prevents actions from executing out of sequence. For example, a trade cannot execute until risk assessment has passed. An email cannot send until review has approved it. A notification cannot fire until routing has determined recipients.

The bridge tracks satisfied actions in a set that grows as events pass through the filter. When an event arrives, the bridge computes the lower set (all ancestors) of the event's action path and checks every parent against the satisfied set. If any parent is missing, the event is rejected with a list of missing dependencies.

### Upper and Lower Sets

The lattice provides two traversal methods:

- **Upper set (forward closure)**: all nodes reachable by following children from a given node. Used to determine what can happen next and which agents are interested in downstream events.

- **Lower set (backward closure)**: all nodes reachable by following parents backward from a given node. Used to determine what must have already happened and what action chain led to this event.

### Example: aep-lattice.yaml

The lattice is defined in `registries/aep-lattice.yaml`. Here is a representative subset showing the key patterns:

```yaml
aep_version: "1.2"
dynaep_version: "1.0"
lattice_revision: 1

actions:
 # External events have no parents - they arrive from outside
 webhook:incoming:
 label: "Webhook received from external service"
 category: external_event
 parents: []
 children: [webhook:validate]
 constraints:
 - type: required_field
 field: signature
 description: "Webhook must carry a cryptographic signature"
 agent_permission: ["*"]

 blockchain:event:
 label: "Blockchain event detected (log, transfer, mint)"
 category: external_event
 parents: []
 children: [blockchain:event:verify]
 constraints:
 - type: required_field
 field: tx_hash
 agent_permission: ["*"]

 email:incoming:
 label: "Email received"
 category: external_event
 parents: []
 children: [email:classify]
 constraints:
 - type: required_field
 field: from
 agent_permission: ["*"]

 sensor:reading:
 label: "Sensor reading from IoT device"
 category: external_event
 parents: []
 children: [sensor:analyze]
 constraints:
 - type: threshold
 field: value
 condition: "within_range"
 description: "Reading must be within min/max supplied in payload"
 agent_permission: ["*"]
 # Payload at runtime must include bounds, e.g.:
 # { "value": 42.5, "min": 0, "max": 100 }
 # or { "value": 42.5, "range": { "min": 0, "max": 100 } }

 # System events form internal chains
 system:startup:
 label: "System boot or restart"
 category: system_event
 parents: []
 children: [system:health:check]
 constraints: []
 agent_permission: ["*"]

 system:health:check:
 label: "Run system health verification"
 category: system_event
 parents: [system:startup]
 children: [system:ready]
 constraints:
 - type: required_field
 field: services
 agent_permission: ["*"]

 system:ready:
 label: "System is ready for agent operations"
 category: system_event
 parents: [system:health:check]
 children: [agent:register]
 constraints: []
 agent_permission: ["*"]

 # Agent actions
 agent:register:
 label: "Register an agent with the system"
 category: agent_action
 parents: [system:ready]
 children: [agent:ready]
 constraints:
 - type: required_field
 field: capabilities
 - type: required_field
 field: agent_type
 agent_permission: ["*"]

 agent:trade:propose:
 label: "Agent proposes a trade"
 category: agent_action
 parents: [venue:price:analyze]
 children: [venue:trade:validate]
 constraints:
 - type: threshold
 field: amount
 condition: "> 0"
 agent_permission: ["*"]

 # Validation and routing
 action:route:
 label: "Route event to matched agents"
 category: system_event
 parents:
 - webhook:validate
 - blockchain:event:verify
 - email:classify
 - sensor:analyze
 - action:validate
 children: [output:notify]
 constraints:
 - type: required_field
 field: matched_agents
 agent_permission: ["*"]

 # Output actions terminate the chain
 output:notify:
 label: "Send notification to user"
 category: output
 parents: [action:route, venue:trade:execute]
 children: []
 constraints:
 - type: threshold
 field: urgency
 condition: "defined"
 agent_permission: ["*"]

 output:ui_mutation:
 label: "Mutate a UI element via scene graph"
 category: output
 parents: [action:route]
 children: []
 constraints:
 - type: required_field
 field: element_id
 - type: required_field
 field: mutation
 agent_permission: ["*"]
```

### Agent Permission

Who-may-do-what maps to the GAP dimension Conjunction, so agent A may do X while agent B may do Y.
Each node lists agent_permission grants. Empty grants refuse on miss for agent_action and output. A star grants any bound agent while an unbound grant matches an empty agent_id.

The agent_permission wall is checked on the same collect-all Admit as every other wall. If the bound agent is not granted the action, the event is rejected before Apply.

---

## 5. Event Types

dynAEP 1.0 introduces three new event types specific to lattice-based governance. These join the existing AEP mutation, query, reflection, temporal and perception event families.

### 5.1 LATTICE_EVENT

The canonical event shape that flows through the bridge. Every observer adapter normalises its native event into this shape.

```json
{
 "type": "CUSTOM",
 "dynaep_type": "LATTICE_EVENT",
 "source": "webhook:stripe",
 "action_path": "webhook:incoming",
 "payload": {
 "signature": "0x...",
 "event_type": "payment_intent.succeeded",
 "data": { "id": "pi_123", "amount": 2999 }
 },
 "bridge_timestamp": 1714300800000,
 "agent_id": null
}
```

Fields: `source` identifies the origin adapter, `action_path` selects the lattice node, `payload` carries the event data, `bridge_timestamp` is set by the bridge at ingest time, `agent_id` identifies the originating agent (if any).

### 5.2 LATTICE_FILTER_RESULT

The bridge emits a filter result for every LATTICE_EVENT. This is the structured verdict from the lattice filter.

```json
{
 "type": "CUSTOM",
 "dynaep_type": "LATTICE_FILTER_RESULT",
 "action_path": "webhook:incoming",
 "passed": true,
 "matched_node": "webhook:incoming",
 "constraints_passed": ["signature"],
 "constraints_failed": [],
 "partial_order_satisfied": true,
 "missing_parents": [],
 "agent_permission": true,
 "matched_interests": [
 {
 "agent_id": "payment-agent",
 "watch_paths": ["webhook:*"],
 "notify": "wake"
 }
 ],
 "next_actions": ["webhook:validate"],
 "duration_us": 42
}
```

If the filter fails at any step, `passed` is false and `constraints_failed` contains the reasons. TypeScript `DynAEPBridge.processEvent()` is not the reference action checker. After a sealed lattice frame, the Base Node kernel runs collect-all Admit then Apply (`aep-envelope` / `aep-live-entry`). Fifteen named rows are a derived ledger (`aep-evaluation-chain`). `LatticeFilter.filterAsync()` is leftover sequential filter, not evaluation. Custom constraints on leftover TypeScript LatticeFilter are not the Base Node reference meet.

### 5.3 LATTICE_REGISTER

Agents declare interest in lattice paths via `DynAEPBridge.registerAgentInterest()` (shipped). The wire-level `LATTICE_REGISTER` event shape below is spec-defined for forward compatibility.

```json
{
 "type": "CUSTOM",
 "dynaep_type": "LATTICE_REGISTER",
 "agent_id": "trader-alpha",
 "watch_paths": ["venue:*", "agent:trade:*"],
 "notify": "wake",
 "max_rate": "10/min",
 "constraints": { "min_confidence": 0.7 }
}
```

The `notify` field supports three modes: `wake` (immediately trigger the agent), `queue` (store for later retrieval), `log` (just record, no delivery). The `max_rate` field sets a rate limit per agent. The `constraints` field adds additional match filters beyond the action path glob.

**Runtime registration (shipped):** call `DynAEPBridge.registerAgentInterest(interest)` (or `deregisterAgentInterest(agentId)`). The bridge stores interests in the lattice filter for glob matching on subsequent `action_path` events.

**Event shape (spec / forward-compatible):** a `LATTICE_REGISTER` AG-UI event is defined in [EVENT-TYPES.md](EVENT-TYPES.md). When wired, it would pass through the lattice as `agent:interest:register` (parent: `agent:ready`). The TypeScript bridge does not yet dispatch `dynaep_type: LATTICE_REGISTER` in `processEvent()`; use the programmatic API above.

### 5.4 Existing Event Families

All existing event types from dynAEP v0.4 remain fully supported:

- **AEP_MUTATE_STRUCTURE / AEP_MUTATE_BEHAVIOUR / AEP_MUTATE_SKIN**: structure, behaviour and skin mutations against the AEP scene graph.
- **AEP_QUERY / AEP_QUERY_RESULT**: runtime queries against the scene graph.
- **DYNAEP_REJECTION**: structural validation failures.
- **AEP_RUNTIME_COORDINATES**: rendered coordinates from ResizeObserver/MutationObserver.
- **AEP_CLOCK_SYNC / AEP_TEMPORAL_STAMP / DYNAEP_TEMPORAL_REJECTION / DYNAEP_CAUSAL_VIOLATION**: temporal authority events.
- **AEP_TEMPORAL_FORECAST / AEP_TEMPORAL_ANOMALY**: TimesFM forecasting events.
- **AEP_TEMPORAL_RESET / AEP_TEMPORAL_RECOVERY / AEP_AGENT_REREGISTER / AEP_REREGISTER_RESULT**: durable state and recovery events.
- **AEP_PERCEPTION_GOVERNED / DYNAEP_PERCEPTION_REJECTION / AEP_PERCEPTION_PROFILE_UPDATE**: perception governance events.

Lattice gating applies only to events with `action_path` when governance is active (see §11). Standard UI mutations (`AEP_MUTATE_STRUCTURE`, `AEP_MUTATE_BEHAVIOUR`, `AEP_MUTATE_SKIN`) do not set `action_path` and are validated by the AEP structural pipeline (scene graph, z-band, Rego, scanners). To lattice-govern a UI output explicitly, route it through a lattice node such as `output:ui_mutation` with the appropriate `action_path` on the event.

---

## 6. Temporal Authority

dynAEP-TA temporal authority is unchanged from v0.4. The bridge clock remains the sole authoritative time source for the entire protocol stack.

### Bridge Clock

The BridgeClock synchronizes to an external reference and provides monotonically increasing timestamps. Sync hierarchy with automatic fallback:

The bridge prefers **PTP** (IEEE 1588) for microsecond precision in mission-critical industrial deployments, falls back to **NTP** as the default for millisecond precision via SNTP and uses the **System clock** as a last resort when network sync is unavailable, in which case it logs a warning.

The bridge re-syncs at configurable intervals (default: every 30 seconds). Clock health is available via the `dynaep_temporal_query` tool.

### Timestamp Validation

Every incoming event passes through temporal validation in the bridge, which takes the following steps in this order:

1. The bridge reads the timestamp the agent provided, which may be null when the agent sent none.
2. The bridge then stamps the event with its own authoritative time before any further check runs.
3. If `bridge_is_authority` is true (default), the event timestamp is overwritten. The original is preserved in metadata for audit.
4. Drift check: if the difference between agent time and bridge time exceeds `max_drift_ms` (default: 50 ms), the event is rejected.
5. Future check: if the agent timestamp is more than `max_future_ms` (default: 500 ms) ahead of bridge time, the event is rejected.
6. Staleness check: if the event is older than `max_staleness_ms` (default: 5000 ms), the event is rejected.

Three enforcement modes: `strict`, `permissive`, `log_only`.

### TIM Clock Quality Tracking (v0.4)

The ClockQualityTracker provides IETF TIM-compatible clock quality metadata with sync state machine (LOCKED, HOLDOVER, FREEWHEEL), confidence classes A through F and Welford's streaming variance for uncertainty estimation.

### Workflow Temporal Primitives (v0.4)

Four primitives use bridge-authoritative time instead of system clocks: TemporalDeadline, TemporalSchedule, TemporalSleepResume and TemporalTimeout. All primitives accept a `getNow` function for dependency injection.

### Bridge Recovery Protocol (v0.4)

Three-phase recovery for graceful bridge restarts: First stage announces recovery, Second stage agents re-register their sequence counters, Third stage replays the persisted reorder buffer. The protocol detects the storage backend automatically.

---

## 7. Causal Ordering

The CausalOrderingEngine enforces happens-before relationships across multi-agent event streams using Lamport vector clocks. This is unchanged from v0.4.

Every agent registered with the bridge receives a vector clock entry. Each event carries a per-agent sequence number (monotonically increasing). The engine then works through these steps for every event it receives:

1. It compares the incoming sequence numbers against the values it expects for each agent.
2. It delivers events that arrive in order immediately and advances the vector clock for them.
3. It buffers out-of-order events in a reorder buffer (configurable size, default: 64) and waits up to `max_reorder_wait_ms` (default: 200 ms) for missing predecessors.
4. It rejects events with clock regression, meaning a sequence number lower than the expected one.
5. It verifies that the declared causal dependencies of an event have already been delivered.
6. It detects concurrent mutations on the same element from different agents and applies conflict resolution (last-write-wins or optimistic locking).

The LatticeFilter and CausalOrderingEngine work together. The lattice filter validates the action-level partial order (what type of event can happen next). The causal engine validates the agent-level sequence order (what event from this agent can happen next). Both must pass for an event to be accepted.

### Durable Causal State (v0.4)

All causal ordering state persists across bridge restarts via configurable storage backends:

- **FileBasedCausalStore**: JSONL append log with periodic compaction.
- **SqliteCausalStore**: SQLite backend with WAL mode and transactions.
- **ExternalCausalStore**: adapter for external key-value stores (Redis, DynamoDB, Cloudflare KV).

---

## 8. Validation Hooks

Validation hooks are pluggable modules that inspect a LatticeEvent against a specific LatticeNode and produce a pass/fail verdict with a score and confidence. They are the extension point for custom validation logic beyond the built-in constraint types.

### Hook Interface

Every validation hook implements the `ValidationHook` interface defined in `hooks/interface.ts`:

```typescript
interface ValidationHook {
 name: string; // unique identifier (e.g. "mle-validator")
 version: string; // semver recommended

 validate(
 event: LatticeEvent,
 lattice: ActionLattice,
 node: LatticeNode,
 ): Promise<HookResult>;
}

interface HookResult {
 passed: boolean;
 score: number; // 0.0 (invalid) to 1.0 (perfect)
 confidence: number; // 0.0 (uncertain) to 1.0 (fully confident)
 adjustments?: Record<string, unknown>; // optional payload modifications
 details?: string; // human-readable explanation
}
```

### Hook Registry and Loader

The `HookRegistry` manages registered hooks keyed by name. Built-in hooks are registered at bridge init via `registerBuiltinHooks()` in `bridge/hook-loader.ts` (synced to `AEP-Components/dynAEP/bridge/hook-loader.ts`).

Config alias resolution (`lattice.hook` in YAML):

| Config value | Registry key |
|--------------|--------------|
| `mle` | `mle-validator` |
| `mle-validator` | `mle-validator` |
| `noop` | `noop` |

Custom constraints (`constraint.type === "custom"`) dispatch to the hook named by `lattice.hook` during **`filterAsync()`** only. The reference action checker is not TypeScript processEvent. Base Node kernel runs Admit collect-all then Apply after a sealed lattice frame. Fifteen named rows are a derived ledger.

### MLE Validation Hook

The MLE (Machine Learning Evaluation) hook is a reference implementation that uses attractor indexing to evaluate events against learned patterns. It computes a similarity score between the event's feature vector and stored attractors from the Lattice Memory (OPT-007). Events that score below the similarity threshold are flagged for additional review. The hook registers as `mle-validator` version `1.0.0`. It runs for lattice nodes that declare `type: custom` constraints when `lattice.hook` resolves to `mle` / `mle-validator`.

### Custom Hook Development

To create a custom hook:

1. Import `ValidationHook` and `HookResult` from `hooks/interface.ts`, the file with the hook contract.
2. Import `LatticeEvent`, `ActionLattice` and `LatticeNode` from the bridge lattice module, which defines the event and node types.
3. Export an object conforming to `ValidationHook`, with the name and the validate function the contract requires.
4. Register via `HookRegistry.register()` before bridge init or extend `registerBuiltinHooks()`.

Hooks may be synchronous or async. The bridge awaits each hook's `validate()` method inside `filterAsync()` and records results in `constraints_passed` / `constraints_failed` (e.g. `hook:mle-validator:0.92`).

---

## 9. Observer Adapters

Observer adapters normalize external event sources into the canonical LatticeEvent format. Every adapter implements the `ObserverAdapter` interface defined in `observers/interface.ts`:

```typescript
interface ObserverAdapter {
 name: string;
 start(): Promise<void>;
 stop(): Promise<void>;
 onEvent(callback: (event: LatticeEvent) => void): void;
}
```

### Built-in Adapters

**WebhookAdapter** (`observers/webhook/`): HTTP POST receiver with optional HMAC-SHA256 verification. Defaults: the IPv4 loopback host (`DEFAULT_WEBHOOK_HOST`), `port: 9000`, `endpoint: /events`, header `x-signature-256`. When HMAC is enabled and the lattice requires `required_field: signature`, the adapter injects the verified hex digest into `payload.signature` so lattice `required_field` checks pass.

**SSEAdapter** (`observers/sse/`): Server-Sent Events consumer with auto-reconnect.

**PollAdapter** (`observers/poll/`): REST poller with diff-based change detection.

**EmailAdapter**: not implemented; interface documented in `MIGRATION-v0.4-to-v1.0.md` for custom adapters.

### Adapter Lifecycle

1. Construct the adapter with its configuration, for example the port or the endpoint it reads from.
2. Call `onEvent` to register the callback that receives normalized events.
3. Call `start()` to begin consuming events and make sure the implementation of this call is idempotent.
4. Call `stop()` to tear down resources such as server sockets, timers and connections. An implementation must be idempotent and safe to call even if it was not started.

All adapters normalize their native event shape into a LatticeEvent with `source`, `action_path`, `payload`, `bridge_timestamp` and optional `agent_id`. The bridge then routes each event through the lattice filter.

---

## 10. Agent Interest Registration

Agents declare interest in lattice paths using glob patterns. When an event's action path matches a registered interest, the bridge routes the event to that agent.

### Registration Schema

```yaml
agent_id:
 type: string
 required: true
watch_paths:
 type: array
 items: string
 required: true
 description: "Glob patterns matching action paths, e.g. 'venue:*', 'email:incoming'"
notify:
 type: string
 enum: [wake, queue, log]
 required: true
 description: "wake=trigger agent, queue=store for later, log=just record"
max_rate:
 type: string
 required: false
 description: "Rate limit, e.g. '10/min', '1/sec'"
constraints:
 type: object
 required: false
 description: "Additional match filters (e.g. threshold values)"
```

### Glob Matching

The bridge supports three glob pattern levels:

- **Exact match**: `email:incoming` matches only that exact path.
- **Single-segment wildcard**: `venue:*` matches any single-level path under venue (e.g. `venue:price:update` does NOT match, `venue:price` matches).
- **Multi-segment wildcard**: `email:**` matches any path under email at any depth (e.g. `email:incoming`, `email:classify`, `email:draft_reply`).

### Notification Modes

- **wake**: the agent is immediately invoked with the event payload. Used for real-time responses (e.g. a trading agent waking on a price update).
- **queue**: the event is stored in a per-agent queue for later retrieval. Used for agents that poll on their own schedule.
- **log**: the event is recorded in the agent's activity log without delivery. Used for audit trails and analytics.

### Registration Flow

**Shipped API:** `DynAEPBridge.registerAgentInterest({ agent_id, watch_paths, notify, max_rate?, constraints? })`. Interests are stored in the lattice filter and evaluated on each passing `action_path` event (`matched_interests` in `LATTICE_FILTER_RESULT`).

**Spec event:** [EVENT-TYPES.md](EVENT-TYPES.md) defines `dynaep_type: LATTICE_REGISTER` for wire-level registration. The lattice node `agent:interest:register` requires parent `agent:ready`. The TypeScript bridge does not yet route `LATTICE_REGISTER` events through `processEvent()`; use the programmatic API until event dispatch is implemented.

**Note:** `lattice.agent_interest_enabled` is documented in [CONFIG.md](CONFIG.md) but is not yet read by `DynAEPBridge`; interest matching is always active once interests are registered.

---

## 11. Configuration

The complete configuration reference is at [CONFIG.md](CONFIG.md). This section covers only the lattice-specific additions in dynAEP 1.0.

The `dynaep-config.yaml` file governs all bridge behaviour. dynAEP 1.0 adds a `lattice` section:

```yaml
# ---------------------------------------------------------------------------
# LATTICE (New in dynAEP 1.0)
# ---------------------------------------------------------------------------

lattice:
 registry: "./registries/aep-lattice.yaml"
 governance: "filter_all" # filter_all | events_only | ui_only | disabled
 agent_interest_enabled: true
 hook: "mle" # validation hook: "mle" | "noop" | custom
```

The `governance` field controls which **lattice node categories** are filtered when an event has `action_path` (implemented by `governanceAppliesToCategory()` in `bridge/lattice/`):

| Mode | Lattice applies to | Typical use |
|------|-------------------|-------------|
| **filter_all** | `external_event`, `system_event`, `agent_action`, `output` | Production default |
| **events_only** | `external_event`, `system_event` only | Gradual rollout; agent/output lattice nodes skipped |
| **ui_only** | None (lattice skipped for all categories) | v0.4-style bridge; AEP structural validation only |
| **disabled** | None | Development / migration only |

**Important:** The bridge only invokes the lattice when `event.action_path` is set and the path exists in the registry. UI mutations without `action_path` never hit the lattice regardless of mode.

The `hook` field selects the validation hook (`mle` aliases to `mle-validator`). Custom hooks implement the [ValidationHook interface](hooks/interface.ts).

For the full configuration reference including temporal authority, causal ordering, perception, Rego policy and lattice memory, see [CONFIG.md](CONFIG.md). Also see [SPEC.md](SPEC.md), [EVENT-TYPES.md](EVENT-TYPES.md) and [MIGRATION-v0.4-to-v1.0.md](MIGRATION-v0.4-to-v1.0.md). Do not copy config YAML from the README into production; use the canonical CONFIG.md.

---

## 12. Related Protocols

- **AEP: Agent Element Protocol** - build-time structural governance for agent-created UIs. AEP provides the scene graph, registry and z-band topology that dynAEP validates against at runtime.

- **GAP: Governed Agentic Programming** - open-source specification for agent instructions. GAP defines instruction-level governance (what the agent is told to do). dynAEP provides event-level governance (what the agent actually does). GAP specifies the permitted instruction set; dynAEP's Action Lattice specifies the permitted event set. They are complementary open protocols that together form a complete governance stack.

- **AG-UI: Agent-User Interaction Protocol** - real-time event streaming between agent backends and frontend renderers. dynAEP extends AG-UI events with validated lattice events, temporal authority and perception governance.

- **MCP: Model Context Protocol** - agent-to-tool connectivity. dynAEP does not replace MCP. MCP handles tool discovery and invocation; dynAEP governs the events those tools produce and consume.

---

## 13. SDK Packages (AEP 2.9 layout)

### Standalone Rust crate

A builder can attach crate `aep-dynaep` at `AEP-Components/dynAEP/crate`. The crate is a Cargo workspace member. Collect-all Admit covers Action Lattice membership, parent closure, GAP dimension agent_permission, temporal authority and perception bounds. An empty lattice is a refusal. An empty action_path is a refusal. TypeScript sources remain the TypeScript form of this component. The Base Node crate remains.

```toml
[dependencies]
aep-dynaep = { path = "AEP-Components/dynAEP/crate" }
```

```bash
cargo test -p aep-dynaep --lib
```

**This component ships no SDK tree.** The protocol source of truth is `AEP-Components/dynAEP/` and the crate beside it. The reference action checker is the Base Node kernel Admit pass and there is no package registry distribution for this component.

### 13.1 Hyperlattice and Base Node integration

Plan execute persists full `policy_overrides.dynaep` (governance, observers, `validation_hook`, lattice registry path, SDK paths) into Base Node `config.dynaep`.

Runtime bridge bootstrap:

```javascript
import { buildBridgeConfigFromDynaep, listDynaepObserverSpecs } from
  "AEP-Components/hyperlattice/lib/dynaep-bridge-config.mjs";

const bridgeCfg = buildBridgeConfigFromDynaep(config.dynaep, repoRoot);
const observers = listDynaepObserverSpecs(config.dynaep);
// Pass bridgeCfg to DynAEPBridge constructor; start enabled ObserverAdapters.
```

See `AEP-Components/hyperlattice/lib/dynaep-context.mjs` and the public conformance runner at `AEP-Components/conformance/runner/run.sh`.

---

## 14. License

Licensed under the Apache License, Version 2.0. See [LICENSE](../../LICENSE) for the full text.

The names **AEP**, **Agent Element Protocol**, **AEP-compliant** and **dynAEP** are reserved. See [NAME-POLICY.md](NAME-POLICY.md) for permitted and prohibited uses. Apache 2.0 covers the code; the reserved-name policy covers the identifiers.

**Patent grant**: Apache 2.0 includes an explicit patent covenant from contributors.

---

## Summary

dynAEP 1.0 introduces the Action Lattice as the central governance mechanism for lattice-addressed events in multi-agent systems. The lattice defines every registered action, partial-order dependencies, per-action constraints and agent_permission grants. Combined with AEP structural validation for UI mutations, this extends governance from scene-graph-only (v0.4) to external events, agent actions and outputs that carry `action_path`.

dynAEP 1.0 governs the event lifecycle through a single bridge pipeline: pluggable observer adapters, optional lattice validation (`filterAsync` + hooks), temporal authority and causal ordering, AEP structural validation, perception governance for human-facing outputs and programmatic agent interest registration for selective routing.

The agent provides the semantic intelligence, the Action Lattice provides the event order, the bridge clock provides the temporal law, the perception registry provides the perceptual law and the durable store provides the persistence law. dynAEP 1.0 is the enforcement layer that connects them all through a single deterministic pipeline.

## Limits

- Readiness vs plan: Active - Partial (40 %, estimated by Gemini 4 Neon on 29.11.2026). The EDE lifecycle wall, hyperlattice boot check and wrap coverage are live, while the standalone CLI clock wiring, observers and planned bridge, clock, causal-store and forecast runtime classes remain open.
- dynAEP does not own the kernel wait, because the Base Node Pulse (10) compiles it into the kernel.
- The TypeScript event path is not the product verdict, which is the Admit Gate (04) in the AEP Base Node (01).
- dynAEP owns the live graph state. The hyperlattice and the Graph Engine (05) keep projections only.

## Run and test

```bash
npx vitest run AEP-Components/dynAEP AEP-Components/hyperlattice AEP-Components/wrap-coverage
cargo test -p aep-dynaep
```

## Related documents

- `AEP-Components/dynAEP/SPEC.md` and `AEP-Components/dynAEP/CONFIG.md`
- `AEP-Components/hyperlattice/README.md` and `AEP-Components/hyperlattice/CUSTOM-SUBLATTICE.md`
- `AEP-Components/wrap-coverage/README.md`
- `AEP-User-Experience/harness/TEMPORAL-AUTHORITY.md`
