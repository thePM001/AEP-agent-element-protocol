# 10 / Base Node Pulse

Status: normative. Stability: stable. All constants are compiled and pinned by crate tests, property tests, source gates, golden conformance vectors and TLC TLA+ proofs.

## What it is

Base Node Pulse is the fixed 1000 ms discrete-time validation interval of the kernel. When a sealed capsule arrives on a dock, Base Node captures a dual-clock temporal snapshot (UTC wall time for agent-stamp verification and monotonic elapsed time for hold duration), holds the capsule for 1000 ms of monotonic time and evaluates the matured batch against frozen snapshots in one serialized beat.

## Why the compiled 1000 ms interval exists

Base Node Pulse is a deterministic discrete-time control kernel and physical velocity governor:

- **Discrete-time determinism** - Quantizing admission onto a 1 Hz beat (seal, freeze, hold 1000 ms, collect every Admit wall, commit) converts concurrent arrivals into a discrete-time state machine verified exhaustively in TLA+ (`DockPulse.tla`, `PulseQueueBounds.tla.md`, `TemporalBounds.tla`, `LastApplied.tla`).
- **Velocity governance** - A compiled 1000 ms floor caps the kinetic rate of state transitions by construction, halting runaway agent retry loops, prompt-injection cascades and brute-force policy probing before budgets or host resources drain.
- **Proportional to LLM inference** - Frontier inference and tool generation take 2 s to 30+ s per turn, so 1000 ms to cryptographically verify, policy-check and commit an irreversible side effect sits inside the inference envelope.
- **Declarative governance boundaries** - High-frequency micro-iterations belong inside a confined CAW sandbox or EDE draft; crossing Base Node is reserved for real capability grants, Graph Engine multi-step DAG macro-capsules and finished-diff promotions.

## Place among the 20

AEP Base Node (01) hands each verified capsule from Lattice Channels (08) to the pulse queue. After the monotonic 1000 ms hold, the serialized 1 Hz beat drains the mature batch in canonical `(agent_id, _sequenceNumber, arrival_mono_ms, digest)` order into Unified Validation Envelope (03) and Admit Gate (04). Time walls of Admit measure against the frozen snapshot. dynAEP (07) does not own this wait.

## What ships in 2.9

- `PULSE_MS` of 1000 ms (owned by `aep-kernel-types` and re-exported by `aep-base-node-pulse`), the compiled monotonic wait after a capsule is opened.
- Dual-clock `FrozenSnapshot` (`bridge_ts_ms` wall clock + `arrival_mono_ms` monotonic clock) so NTP wall-clock steps never distort hold duration and never lock out NTP-synced signers.
- `MAX_DRIFT_MS` of 50 ms: an agent timestamp more than 50 ms ahead of the Base Node wall clock is refused at enqueue as `temporal:future_skew`.
- `MAX_AGE_MS` of 5000 ms: an agent timestamp older than 5000 ms is refused at enqueue as `temporal:stale_event`; a queued capsule held longer than 5000 ms ages out. Policy snapshots may tighten these bounds and are clamped to never exceed the compiled ceilings.
- Bounded queue of 256 capsules (`QUEUE_CAP_CAPSULES`) and 262144 bytes (`QUEUE_CAP_BYTES`), with per-signer half-share caps (`QUEUE_SIGNER_SHARE_CAPSULES` = 128, `QUEUE_SIGNER_SHARE_BYTES` = 131072) enforced in O(1).
- O(N log N) canonical beat release strictly standardized on `_sequenceNumber`, where unsequenced (`<= 0`) frames never head-of-line block sequenced (`>= 1`) frames.
- Serialized fixed-cadence 1 Hz beat driver (`tokio::time::interval`) with explicit `beat_lock` poison DENY on miss settlement, post-batch rate reset inside `beat_lock` and event-driven collect wakeup.
- Wire freshness bounds before opening: `MAX_FRAME_AGE_SECS` of 300 s and `MAX_FRAME_FUTURE_SKEW_SECS` of 60 s.
- Standalone `aep-base-node-pulse` CLI binary (`constants`, `check-window`, `simulate-beat`).
- Source gates (`tests/source_gate.rs`), `proptest` invariants, golden conformance vectors (`conformance/vectors/v1/base-node-pulse.json`) and TLC-verified `PulseQueueBounds.tla.md`.

## Layout

| Path | Role |
|------|------|
| `crate/src/lib.rs` | Compiled constants, dual-clock `FrozenSnapshot`, `clamp_temporal_bounds`, `check_stamp_window`, O(1)/O(N log N) `PulseQueue` and `proptest` suite |
| `crate/src/main.rs` | Program `aep-base-node-pulse` (`constants`, `check-window`, `simulate-beat`) |
| `crate/tests/source_gate.rs` | AST source gates enforcing single pulse ownership, clamped bounds, interval driver and poison safety |

## Interfaces

- Constants: `PULSE_MS` (re-exported from `aep-kernel-types`), `MAX_DRIFT_MS`, `MAX_AGE_MS`, `QUEUE_CAP_CAPSULES`, `QUEUE_CAP_BYTES`, `QUEUE_SIGNER_SHARE_DIVISOR`, `QUEUE_SIGNER_SHARE_CAPSULES`, `QUEUE_SIGNER_SHARE_BYTES`, `MAX_FRAME_AGE_SECS` and `MAX_FRAME_FUTURE_SKEW_SECS`.
- Functions: `clamp_temporal_bounds`, `freeze_temporal_snapshot`, `freeze_temporal_snapshot_dual`, `drift_against_freeze`, `age_against_freeze`, `hold_age_ms`, `check_stamp_window` and `fate_at`.
- Queue methods: `PulseQueue::enqueue`, `signer_load`, `has_due_at`, `next_due_in_ms`, `beat` and `beat_if_due`.
- No environment variable and no configuration key changes the wait. `dynaep-config.yaml` has no `pulse_ms` key.

## Compiled clocks and asymmetric window

The freeze records two clocks when the frame arrives: the kernel UTC wall clock (`bridge_ts_ms`) and the kernel monotonic clock (`arrival_mono_ms`). The timestamp an agent seals into its event is a claim compared against the kernel wall clock; it never replaces the freeze.

Because an agent writes its stamp before sealing and transit, an agreeing clock arrives in the past:

- Ahead of kernel wall clock by more than `MAX_DRIFT_MS` (50 ms): refused at enqueue as `temporal:future_skew`.
- Behind kernel wall clock by more than `MAX_AGE_MS` (5000 ms): refused at enqueue as `temporal:stale_event`.
- Non-integer, out-of-`i64`-range or non-positive explicit `timestamp`: refused at enqueue as `time.authority`.
- Refused frames take zero room in the queue.
- Monotonic hold elapsed (`hold_age_ms`) uses `arrival_mono_ms` strictly so NTP steps never shorten or extend the 1000 ms hold.

Wire `sent_at_unix` freshness sits beside pulse hold as `MAX_FRAME_AGE_SECS` (300 s) and `MAX_FRAME_FUTURE_SKEW_SECS` (60 s). `docking/freshness.rs` imports those constants directly with no local copies because wire freshness covers transit before open while pulse age covers hold after freeze.

TypeScript dynAEP remains a standalone component and does not own this wait. The 1000 ms NTP `LARGE_STEP` value in dynAEP timekeeping is a clock-sync cap separate from this kernel pulse.

## Discrete-time scaling and governance boundary

Scaling throughput in AEP follows the grain of the single-wrap kernel without replicating mutable Admit Gates across shared state or weakening `PULSE_MS = 1000`:

1. **Batch inside the beat** - One Base Node collects every capsule arriving during a 1000 ms window (capped at 256 capsules / 262144 bytes, half-share per signer) and evaluates the entire batch deterministically on the 1 Hz beat with O(N log N) ordering and zero race conditions.
2. **Cell-based shared-nothing Base Nodes** - Run one Base Node per tenant, repository or workspace. Disjoint wraps share zero budgets, nonces or causal parents and scale linearly with hard blast-radius isolation.
3. **Raise the abstraction boundary** - Keep exploratory file edits and rapid loops inside a confined CAW sandbox or EDE draft; cross Base Node for capability grants, Graph Engine multi-step DAG macro-capsules and finished-diff promotions.
4. **Drop junk before the capsule seals** - Enforce stateless domain schema checks and UCB task-contract checks before sealing so malformed payloads never consume cryptographic sealing or a Pulse queue slot.
5. **Sovereign handoffs** - Cross-domain workflows keep each Base Node sovereign over its own wrap and exchange signed capsules and receipts across boundaries.

## Rebuilding with a custom compiled wait (theory only)

A builder compiling a custom kernel edits `PULSE_MS` in `AEP-Components/kernel-types/crate/src/lib.rs` (re-exported by `AEP-Components/base-node-pulse/crate/src/lib.rs`) and rebuilds Base Node while keeping dual-clock freeze-at-seal intact. Keep `MAX_DRIFT_MS` distinct from `PULSE_MS` (source gates reject a 1000 ms drift bound), keep `MAX_AGE_MS` strictly above `PULSE_MS` and keep the 300 s wire window separate. Crate tests and golden conformance vectors pin `PULSE_MS == 1000`.

## Limits

- The pulse orders and holds; Admit Gate (04) judges.
- An agent timestamp is a claim verified against the kernel wall clock and never becomes the freeze.
- The pulse is distinct from dynAEP (07) NTP timekeeping.

## Run and test

```bash
cargo test -p aep-base-node-pulse -p aep-dock-post-beat-collect
cargo build -p aep-base-node-pulse
```

`tests/source_gate.rs` inspects the docking module, dynAEP, envelope, live-entry, admit-live-dock, admit-temporal-bounds and kernel-types through `aep-source-check` and fails when single pulse ownership, clamped bounds, interval beat serialization or poison safety regresses.

## Related documents

- `AEP-Base-Node/README.md` for the kernel pass around the pulse
- `AEP-Components/dock-post-beat-collect/README.md` for the collect protocol after the pulse
- `AEP-Components/tla/README.md` for `DockPulse`, `PulseQueueBounds`, `TemporalBounds` and `LastApplied`
