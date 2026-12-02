# 03 / Unified Validation Envelope

Status: reference. Stability: evolving. The Rust crate `aep-envelope` is the specification; `lib/admit.mjs` mirrors all 15 walls in JavaScript with shared golden conformance vectors.

## What it is

The Unified Validation Envelope is the single container for everything the kernel checks about one action. The action, the agent, the scene, the time and the channel travel in one record and every wall reads the same frozen snapshot. All walls are evaluated in one pass, so the result never depends on the order of the rules.

## Place among the 20

The AEP Base Node (01) fills the envelope after the Base Node Pulse (10) released the capsule. The envelope hands its walls to the Admit Gate (04), which judges them together with the walls from GAP (06) and the result of the Scanners (12). An open result returns to the Base Node, which applies the action and resets beat counters on the pulse.

## What ships in 2.9

- `admit(action, snapshot)` and `admit_with_extra(action, snapshot, extra)` in `aep-envelope` evaluate 15 walls: `dag.membership`, `dag.parents`, `gap.agent_permission`, `gap.writing`, `scene.membership`, `time.authority`, `channel.dock`, `rate.session`, `scanner.bundle`, `rego.restricted`, `rego.forbidden_seq`, `rego.output_ceiling`, `covenant.tools`, `causal.sequence` and `forecast.anomaly`.
- DENY on miss holds across every unbound or malformed input: missing scene, timestamp, channel or sequence number, empty lattice, negative or exact-replay (`<= last`) causal sequence, non-finite or negative forecast anomaly scores and thresholds, empty tool under non-empty `permit_tools` and JSON-deserialized `Snapshot` (`gap_scan_payload` defaults to `true`).
- `rate.session` enforces bounded sliding-window per-session and per-agent limits against frozen `bridge_ts_ms`, while `rego.output_ceiling` tracks configurable `max_simultaneous_outputs` with Base Node `pulse_beat_reset` window cleanup so healthy sessions never suffer monotonic lockouts.
- `gap.writing` scans both JSON object keys and values in collect-all mode (gating UCM receipt exemption on `trusted_ucm_receipts`), `scanner.bundle` collects all zero-width-normalized needle hits plus typed Component 12 findings and `admit_with_extra` preserves extra wall families with DENY-on-miss collision merging.
- `aep-evaluation-chain::project_from_admit` derives a live 15-row `MeetResult` ledger directly from `AdmitResult` inside Base Node without introducing a second combinator.
- `lib/admit.mjs` achieves full 15-wall JavaScript parity with zero subprocess spawning (reading the single compiled writing rule table via `AEP-Components/admit/lib/writing-rules.mjs`), verified against shared golden vectors in `vectors/envelope-v1.json`.
- `UnifiedValidationEnvelope.tla.md` in `AEP-Components/tla/specs/` proves rate, output ceiling, strict monotonic sequence, non-finite forecast, atomic apply and evaluation-chain projection invariants under TLC.

## Layout

| Path | Role |
|------|------|
| `crate/` | The crate `aep-envelope` with the 15 walls, lattice YAML/GAP loader, golden vector tests and CLI `aep-envelope` |
| `lib/admit.mjs` | The 15-wall JavaScript mirror of the Unified Validation Envelope (zero subprocesses) |
| `vectors/envelope-v1.json` | Shared cross-language golden conformance vectors verified by Cargo and Vitest |
| `tests/` | Vitest unit and golden conformance suites covering all 15 wall families |
| `AEP-Components/envelope-walls/` | Compiles the lattice policy file into walls |
| `AEP-Components/evaluation-chain/` | The derived 15-row `MeetResult` projection wired into Base Node |
| `AEP-Components/unbound-field-close/` | Source gate guarding Rust and JavaScript walls against open-on-miss regressions |

## Interfaces

- Rust: `admit`, `admit_with_extra`, `plan_apply`, `apply`, `apply_admit`, `pulse_beat_reset`, `load_lattice_file`, `snapshot_from_nodes` and `CORE_WALL_IDS`.
- JavaScript: `admit`, `admitWithExtra`, `planApply`, `applySnapshot`, `applyAdmit`, `pulseBeatReset`, `destDockFromOpenedFrame` and `CORE_WALL_IDS` in `lib/admit.mjs`.
- CLI program `aep-envelope`: `admit`, `validate-lattice <path>`, `inspect-walls`, `explain-deny` and `project-chain`.
- File formats: the action lattice as YAML or as a GAP document of kind `aep.lattice`.

## Evaluation chain

To attach: open a sealed capsule, freeze the clock at seal, then run every check together and only then carry out the allowed action. Fifteen named rows are a derived ledger projected directly from `AdmitResult` via `aep_evaluation_chain::project_from_admit`, written from the check rather than a second pass. All fifteen rows are judged together. If two fail, both are listed with wall ids, reasons and a prescribed repair for missing fields and writing. Grant lists stay off that repair and a retry must seal a new capsule because the order of the rows does not change yes or no and skip is not used.

The table below is that derived fifteen-row ledger.

| Step | Name | Description |
|------|------|-------------|
| 0 | Task scope | Action within subtask scope (`dag.membership`, `dag.parents`) |
| 1 | Session state | Session active and valid (`scene.membership`, `channel.dock`, `time.authority`, `causal.sequence`) |
| 2 | Who may act | Agent permission (`gap.agent_permission`) |
| 3 | System rate limit | Output ceiling and gateway bounds (`rego.output_ceiling`) |
| 4 | Session rate limit | Sliding-window per-session cap (`rate.session`) |
| 5 | Intent drift | Live anomaly forecast (`forecast.anomaly`) |
| 6 | Escalation | Higher authority and ledger availability (`ledger.unavailable`) |
| 7 | Covenant evaluation | Permit and forbid tool rules (`covenant.tools`) |
| 8 | Rego check | Restricted policy and forbidden sequences (`rego.restricted`, `rego.forbidden_seq`) |
| 9 | Capability | Written capabilities and identity trust |
| 10-14 | Budgets + gates + writing + scanners | Window budgets, extra dock walls, writing rules (`gap.writing`) and content scanners (`scanner.bundle`) |

## Limits

- The envelope decides nothing alone. The Admit Gate (04) is the judgement.
- It does not hold the capsule. The Base Node Pulse (10) does.
- The derived record of 15 rows is a read-only projection over `AdmitResult` and never replaces the runtime SQLite ledger of the Base Node (01).

## Run and test

```bash
cargo test -p aep-envelope -p aep-evaluation-chain -p aep-envelope-walls -p aep-unbound-field-close -p aep-tla-verify -p aep-end-to-end-run
npx vitest run AEP-Components/envelope AEP-Components/evaluation-chain
```

## Related documents

- `AEP-Components/evaluation-chain/README.md` for the derived 15-row projection
- `AEP-Components/admit/README.md` for the judgement
- `AEP-Components/tla/specs/UnifiedValidationEnvelope.tla.md` for the Unified Validation Envelope TLA+ model
- `AEP-Components/tla/README.md` for `AdmitConjunction` and the TLA+ verification kit
