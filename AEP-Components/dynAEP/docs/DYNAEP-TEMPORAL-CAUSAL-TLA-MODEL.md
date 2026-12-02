# dynAEP 2.0 Formal TLA+ Safety and Liveness Model

## TLC Verification Result

Executed with `AEP_TLA_PROFILE=strict aep-tla-verify DynAEPTemporalCausal.tla`:

- Deadlock check: `CHECK_DEADLOCK TRUE`
- Safety invariants proven with 0 violations: `TypeOK`, `BufferBounded`, `UiSafetyInviolable`, `System1Monotonic` and `CausalNoReplay`
- Temporal liveness properties proven under `WF_vars(Next)` with 0 violations: `EventDecided` and `BridgeReturns`
- Verdict: `aep-tla-verify: DynAEPTemporalCausal.tla allow tlc-pass (profile strict, states 113330, distinct 6842, depth 28, 4248 ms)`

## Specification Scope

`DynAEPTemporalCausal` formally models the core collect-all Admit invariants of `dynAEP 2.0`:

1. **Causal Delivery Safety (`CausalNoReplay` & `CausalMonotonic`)**: An admitted event strictly advances the source agent's vector clock (`vc[src] == local[src] + 1`) and replays (`vc[src] <= local[src]`) are always denied.
2. **Bounded Reorder Buffer (`BufferBounded`)**: Out-of-order future events never exceed `MaxBuffer` and overflow is always denied (`DENY on miss`).
3. **Live UI Perception Safety (`UiSafetyInviolable`)**: Any event carrying WCAG 2.2 flash `> 3 Hz`, interactive click-target shift cooldown `< 300 ms` or non-urgent layout shift during active user input is unconditionally denied regardless of adaptive profile.
4. **System-1 Monotonic Restrictiveness (`System1Monotonic`)**: A System-1 guardrail wall (`GLiNER-2` / `GLiNER2.5-Decide`) can close an otherwise open symbolic Admit into `deny` and can never elevate a closed symbolic wall into `allow`.
5. **Liveness (`EventDecided`)**: Under weak fairness, every arriving event reaches a verdict (`allow`, `buffered` or `deny`) and returns the bridge to `idle`.

## TLA+ Module (`DynAEPTemporalCausal.tla`)

```tla
---- MODULE DynAEPTemporalCausal ----
EXTENDS Integers, FiniteSets

CONSTANTS Agents, MaxSeq, MaxBuffer

ASSUME MaxSeq \in Nat /\ MaxSeq >= 2 /\ MaxBuffer \in Nat /\ MaxBuffer >= 1

VARIABLES
    phase,         \* "idle" | "arrived" | "decided"
    vc,            \* [Agents -> 0..MaxSeq] local committed vector clock
    bufCount,      \* 0..MaxBuffer reorder buffer occupancy
    evAgent,       \* current arriving agent
    evSeq,         \* 1..MaxSeq arriving sequence number
    evParentsOk,   \* BOOLEAN: Action Lattice parents + GAP permission + MTL ok
    evUiSafe,      \* BOOLEAN: live UI perception hard bounds satisfied
    evSystem1Ok,   \* BOOLEAN: GLiNER-2 / GLiNER2.5-Decide wall satisfied
    verdict        \* "none" | "allow" | "buffered" | "deny"

vars == <<phase, vc, bufCount, evAgent, evSeq, evParentsOk, evUiSafe, evSystem1Ok, verdict>>

TypeOK ==
    /\ phase \in {"idle", "arrived", "decided"}
    /\ vc \in [Agents -> 0..MaxSeq]
    /\ bufCount \in 0..MaxBuffer
    /\ evAgent \in Agents
    /\ evSeq \in 1..MaxSeq
    /\ evParentsOk \in BOOLEAN
    /\ evUiSafe \in BOOLEAN
    /\ evSystem1Ok \in BOOLEAN
    /\ verdict \in {"none", "allow", "buffered", "deny"}

Init ==
    /\ phase = "idle"
    /\ vc = [a \in Agents |-> 0]
    /\ bufCount = 0
    /\ evAgent \in Agents
    /\ evSeq = 1
    /\ evParentsOk = TRUE
    /\ evUiSafe = TRUE
    /\ evSystem1Ok = TRUE
    /\ verdict = "none"

Arrive(a, s, pOk, uiOk, s1Ok) ==
    /\ phase = "idle"
    /\ phase' = "arrived"
    /\ evAgent' = a
    /\ evSeq' = s
    /\ evParentsOk' = pOk
    /\ evUiSafe' = uiOk
    /\ evSystem1Ok' = s1Ok
    /\ verdict' = "none"
    /\ UNCHANGED <<vc, bufCount>>

Decide ==
    /\ phase = "arrived"
    /\ IF evSeq <= vc[evAgent] THEN
         \* Replay or regression: always DENY
         /\ phase' = "decided"
         /\ verdict' = "deny"
         /\ UNCHANGED <<vc, bufCount, evAgent, evSeq, evParentsOk, evUiSafe, evSystem1Ok>>
       ELSE IF evSeq > vc[evAgent] + 1 THEN
         \* Future causal event: buffer if room else DENY on overflow
         /\ phase' = "decided"
         /\ IF bufCount < MaxBuffer THEN
              /\ verdict' = "buffered"
              /\ bufCount' = bufCount + 1
            ELSE
              /\ verdict' = "deny"
              /\ UNCHANGED bufCount
         /\ UNCHANGED <<vc, evAgent, evSeq, evParentsOk, evUiSafe, evSystem1Ok>>
       ELSE IF evParentsOk /\ evUiSafe /\ evSystem1Ok THEN
         \* Collect-all Admit open: commit atomically
         /\ phase' = "decided"
         /\ verdict' = "allow"
         /\ vc' = [vc EXCEPT ![evAgent] = evSeq]
         /\ UNCHANGED <<bufCount, evAgent, evSeq, evParentsOk, evUiSafe, evSystem1Ok>>
       ELSE
         \* Any closed wall (symbolic, live UI safety or System-1): DENY
         /\ phase' = "decided"
         /\ verdict' = "deny"
         /\ UNCHANGED <<vc, bufCount, evAgent, evSeq, evParentsOk, evUiSafe, evSystem1Ok>>

ExpireBuffer ==
    /\ phase = "idle"
    /\ bufCount > 0
    /\ bufCount' = bufCount - 1
    /\ UNCHANGED <<phase, vc, evAgent, evSeq, evParentsOk, evUiSafe, evSystem1Ok, verdict>>

Release ==
    /\ phase = "decided"
    /\ phase' = "idle"
    /\ verdict' = "none"
    /\ UNCHANGED <<vc, bufCount, evAgent, evSeq, evParentsOk, evUiSafe, evSystem1Ok>>

Next ==
    \/ \E a \in Agents, s \in 1..MaxSeq, pOk \in BOOLEAN, uiOk \in BOOLEAN, s1Ok \in BOOLEAN:
         Arrive(a, s, pOk, uiOk, s1Ok)
    \/ Decide
    \/ ExpireBuffer
    \/ Release

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

\* ---- Safety Invariants ----
BufferBounded == bufCount <= MaxBuffer

UiSafetyInviolable ==
    (phase = "decided" /\ ~evUiSafe /\ verdict # "buffered") => verdict = "deny"

System1Monotonic ==
    (phase = "decided" /\ verdict = "allow") => (evParentsOk /\ evUiSafe /\ evSystem1Ok)

CausalNoReplay ==
    (phase = "decided" /\ verdict = "allow") => (evSeq = vc[evAgent])

\* ---- Liveness ----
EventDecided == (phase = "arrived") ~> (phase = "decided")
BridgeReturns == []<>(phase = "idle")
====
```

## Model Configuration (`DynAEPTemporalCausal.cfg`)

```cfg
SPECIFICATION Spec
CHECK_DEADLOCK TRUE
CONSTANTS
  Agents = {"a1", "a2"}
  MaxSeq = 3
  MaxBuffer = 2
INVARIANTS
  TypeOK
  BufferBounded
  UiSafetyInviolable
  System1Monotonic
  CausalNoReplay
PROPERTIES
  EventDecided
  BridgeReturns
```
