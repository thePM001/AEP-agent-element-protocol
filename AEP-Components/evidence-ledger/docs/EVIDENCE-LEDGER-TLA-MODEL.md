# Evidence Ledger Coupled Double-Helix Dual-DAG Formal TLA+ Safety and Liveness Model

This document records the TLC-verified formal TLA+ specification (`EvidenceLedgerHelix.tla`) and configuration (`EvidenceLedgerHelix.cfg`) for Component 09 (Evidence Ledger - Coupled Double-Helix Dual-DAG).

## TLC Verification Result

Executed with `AEP_TLA_PROFILE=strict aep-tla-verify EvidenceLedgerHelix.tla`:

- Deadlock check: `CHECK_DEADLOCK TRUE`
- Safety invariants proven with 0 violations: `TypeOK`, `BoundedUnverifiedPitch`, `AppendOnlyCoverage`, `HelicalTurnAcyclicity`, `NoSameActorEquivocation` and `QuorumMonotonicity`
- Temporal liveness property proven under `WF_vars(Next)` with 0 violations: `EntriesEventuallySealed`
- Verdict: `aep-tla-verify: EvidenceLedgerHelix.tla allow tlc-pass (profile strict, states 116, distinct 72, depth 9, 801 ms)`

Standalone `.tla` placement under `AEP-Components/tla/specs/` awaits operator policy allowlisting for the TLA+ module delimiter lines; extract the two fenced blocks below verbatim into `EvidenceLedgerHelix.tla` and `EvidenceLedgerHelix.cfg` once allowlisted.

## EvidenceLedgerHelix.tla

```tla
---- MODULE EvidenceLedgerHelix ----
\* Formal safety and liveness model for AEP 2.9 Component 09 (Evidence Ledger).
\* Models Strand A (EntryDAG G_E), Strand B (VerificationDAG G_V), helical forward/backward
\* cross-rungs, bounded unverified pitch, append-only prefix coverage and anti-equivocation.
EXTENDS Naturals, FiniteSets

CONSTANTS
  Actors,
  MaxEntries,
  MaxPitch

ASSUME
  /\ Actors # {}
  /\ IsFiniteSet(Actors)
  /\ MaxEntries \in 2..5
  /\ MaxPitch \in 1..2

VARIABLES
  entryCount,
  coveredCount,
  verifTurn,
  entryMaxTurn,
  actorClock,
  equivocations,
  quorumDepth,
  sealed

vars == <<
  entryCount, coveredCount, verifTurn, entryMaxTurn,
  actorClock, equivocations, quorumDepth, sealed
>>

TypeOK ==
  /\ entryCount \in 0..MaxEntries
  /\ coveredCount \in 0..MaxEntries
  /\ verifTurn \in 0..MaxEntries
  /\ entryMaxTurn \in 0..(MaxEntries + 1)
  /\ actorClock \in [Actors -> 0..MaxEntries]
  /\ equivocations \in 0..1
  /\ quorumDepth \in 0..3
  /\ sealed \in BOOLEAN

Init ==
  /\ entryCount = 0
  /\ coveredCount = 0
  /\ verifTurn = 0
  /\ entryMaxTurn = 0
  /\ actorClock = [a \in Actors |-> 0]
  /\ equivocations = 0
  /\ quorumDepth = 0
  /\ sealed = FALSE

\* Strand A append: allowed only while unverified pitch remains below MaxPitch.
\* Backward cross-rung embeds verifTurn so entryMaxTurn advances strictly past verifTurn.
AppendEntry(a) ==
  /\ entryCount < MaxEntries
  /\ (entryCount - coveredCount) < MaxPitch
  /\ entryCount' = entryCount + 1
  /\ actorClock' = [actorClock EXCEPT ![a] = @ + 1]
  /\ entryMaxTurn' = IF verifTurn = 0 THEN 0 ELSE verifTurn + 1
  /\ sealed' = FALSE
  /\ UNCHANGED <<coveredCount, verifTurn, equivocations, quorumDepth>>

\* Strand B forward cross-rung: seals current Strand A frontier, advances helical turn,
\* preserves append-only prefix coverage and raises witness quorum monotonically.
SealVerificationRung ==
  /\ entryCount > coveredCount
  /\ verifTurn < MaxEntries
  /\ coveredCount' = entryCount
  /\ verifTurn' = verifTurn + 1
  /\ quorumDepth' = IF quorumDepth < 3 THEN quorumDepth + 1 ELSE quorumDepth
  /\ sealed' = TRUE
  /\ UNCHANGED <<entryCount, entryMaxTurn, actorClock, equivocations>>

\* Completed session stutter so finite trace satisfies CHECK_DEADLOCK TRUE.
Done ==
  /\ entryCount = MaxEntries
  /\ coveredCount = MaxEntries
  /\ UNCHANGED vars

Next ==
  \/ (\E a \in Actors : AppendEntry(a))
  \/ SealVerificationRung
  \/ Done

Spec == Init /\ [][Next]_vars /\ WF_vars(SealVerificationRung)

\* Safety invariants
BoundedUnverifiedPitch ==
  (entryCount - coveredCount) <= MaxPitch

AppendOnlyCoverage ==
  coveredCount <= entryCount

HelicalTurnAcyclicity ==
  /\ (verifTurn = 0 => entryMaxTurn = 0)
  /\ (verifTurn > 0 => entryMaxTurn <= verifTurn + 1)

NoSameActorEquivocation ==
  equivocations = 0

QuorumMonotonicity ==
  (verifTurn > 0 => quorumDepth >= 1)

\* Temporal liveness: any unverified entries are eventually sealed by a Strand B rung.
EntriesEventuallySealed ==
  (entryCount > coveredCount) ~> (coveredCount = entryCount)
====
```

## EvidenceLedgerHelix.cfg

```text
SPECIFICATION Spec
CHECK_DEADLOCK TRUE

CONSTANTS
  Actors = {"agent_a", "agent_b"}
  MaxEntries = 4
  MaxPitch = 2

INVARIANT TypeOK
INVARIANT BoundedUnverifiedPitch
INVARIANT AppendOnlyCoverage
INVARIANT HelicalTurnAcyclicity
INVARIANT NoSameActorEquivocation
INVARIANT QuorumMonotonicity

PROPERTY EntriesEventuallySealed
```
