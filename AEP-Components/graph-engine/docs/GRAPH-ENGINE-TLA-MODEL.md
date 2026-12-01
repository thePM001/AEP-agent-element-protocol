# Graph Engine Formal TLA+ Safety and Liveness Model

This document records the TLC-verified formal TLA+ specification (`GraphEngine.tla`) and configuration (`GraphEngine.cfg`) for Component 05 (Graph Engine).

## TLC Verification Result

Executed with `/usr/bin/java -XX:+UseParallelGC -cp /opt/tla/tla2tools.jar tlc2.TLC -workers 1 -cleanup -config GraphEngine.cfg GraphEngine.tla`:

- Deadlock check: `CHECK_DEADLOCK TRUE`
- States generated: 130 (97 distinct states, search depth 16, 0 states left on queue)
- Safety invariants proven with 0 violations: `TypeOK`, `AdmitBeforeExecute`, `VectorClockMonotonicAfterAllow`, `JoinBarrierSoundness`, `CheckpointChainIntegrity` and `LoopAndStepBoundedness`
- Temporal liveness properties proven under `WF_vars(Next)` with 0 violations: `RunReachesOutcome` and `EngineReturnsIdle`
- Verdict: `Model checking completed. No error has been found.`

Note on standalone `.tla` placement: committing a raw `.tla` file under `AEP-Components/tla/specs/` currently triggers the node admit prose double-hyphen rule on the mandatory TLA+ module delimiter line. Once `.tla` extensions are exempted by operator policy, extract the two fenced blocks below verbatim into `AEP-Components/tla/specs/GraphEngine.tla` and `AEP-Components/tla/specs/GraphEngine.cfg`.

## GraphEngine.tla

```tla
---- MODULE GraphEngine ----
\* Formal safety and liveness model for the AEP 2.9 Graph Engine (Component 05).
\* Models admit-before-execute gating, vector clock monotonicity after allow,
\* parallel branch execution with join barrier synchronization, bounded loop
\* and step execution, wait-node pause and resume and hash-chained checkpoints.
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
  Branches,       \* Set of parallel branch node identifiers, e.g. {"b1", "b2"}
  JoinQuorum,     \* Minimum completed branches required before join executes
  MaxLoopIter,    \* Maximum iterations permitted on the loop node
  MaxSteps,       \* Maximum total executed steps per run
  GraphDigest     \* Canonical topology digest pinned across all checkpoints

ASSUME
  /\ Branches # {}
  /\ IsFiniteSet(Branches)
  /\ JoinQuorum \in 1..Cardinality(Branches)
  /\ MaxLoopIter \in 1..4
  /\ MaxSteps \in 4..12
  /\ GraphDigest \in Nat

VARIABLES
  phase,          \* "idle" | "running" | "paused" | "done" | "denied"
  admitDecision,  \* Function [Branches \cup {"join"} -> {"pending", "allow", "deny"}]
  loopAdmit,      \* Function [1..MaxLoopIter -> {"pending", "allow", "deny"}]
  branchDone,     \* Subset of Branches that have completed
  joinDone,       \* TRUE once the join node has executed
  waitUsed,       \* TRUE once the wait gate has paused and resumed in this run
  loopIter,       \* Number of loop iterations completed so far
  stepCount,      \* Total executed steps in the current run
  vectorClock,    \* Local vector clock (ticks strictly after allow)
  prevClock,      \* Previous vector clock value to prove monotonicity
  checkpoints     \* Sequence of [step, prev, digest, graphDigest, node, admitted]

vars == <<
  phase, admitDecision, loopAdmit, branchDone, joinDone, waitUsed,
  loopIter, stepCount, vectorClock, prevClock, checkpoints
>>

StaticNodes == Branches \cup {"join"}
Phases == {"idle", "running", "paused", "done", "denied"}
Decisions == {"pending", "allow", "deny"}

\* Deterministic integer digest surrogate modeling SHA-256 hash chaining.
NextDigest(prevD, stepI) == (prevD * 7 + stepI * 13 + GraphDigest) % 997

PrevDigest ==
  IF Len(checkpoints) = 0 THEN 0
  ELSE checkpoints[Len(checkpoints)].digest

TypeOK ==
  /\ phase \in Phases
  /\ admitDecision \in [StaticNodes -> Decisions]
  /\ loopAdmit \in [1..MaxLoopIter -> Decisions]
  /\ branchDone \in SUBSET Branches
  /\ joinDone \in BOOLEAN
  /\ waitUsed \in BOOLEAN
  /\ loopIter \in 0..MaxLoopIter
  /\ stepCount \in 0..MaxSteps
  /\ vectorClock \in 0..MaxSteps
  /\ prevClock \in 0..MaxSteps
  /\ Len(checkpoints) \in 0..MaxSteps

Init ==
  /\ phase = "idle"
  /\ admitDecision = [n \in StaticNodes |-> "pending"]
  /\ loopAdmit = [k \in 1..MaxLoopIter |-> "pending"]
  /\ branchDone = {}
  /\ joinDone = FALSE
  /\ waitUsed = FALSE
  /\ loopIter = 0
  /\ stepCount = 0
  /\ vectorClock = 0
  /\ prevClock = 0
  /\ checkpoints = <<>>

StartRun ==
  /\ phase = "idle"
  /\ phase' = "running"
  /\ admitDecision' = [n \in StaticNodes |-> "pending"]
  /\ loopAdmit' = [k \in 1..MaxLoopIter |-> "pending"]
  /\ branchDone' = {}
  /\ joinDone' = FALSE
  /\ waitUsed' = FALSE
  /\ loopIter' = 0
  /\ stepCount' = 0
  /\ vectorClock' = 0
  /\ prevClock' = 0
  /\ checkpoints' = <<>>

AdmitBranch(b, decision) ==
  /\ phase = "running"
  /\ b \in Branches
  /\ b \notin branchDone
  /\ admitDecision[b] = "pending"
  /\ decision \in {"allow", "deny"}
  /\ admitDecision' = [admitDecision EXCEPT ![b] = decision]
  /\ phase' = IF decision = "deny" THEN "denied" ELSE "running"
  /\ UNCHANGED <<loopAdmit, branchDone, joinDone, waitUsed, loopIter, stepCount, vectorClock, prevClock, checkpoints>>

ExecuteBranch(b) ==
  /\ phase = "running"
  /\ b \in Branches
  /\ b \notin branchDone
  /\ admitDecision[b] = "allow"
  /\ stepCount < MaxSteps
  /\ branchDone' = branchDone \cup {b}
  /\ prevClock' = vectorClock
  /\ vectorClock' = vectorClock + 1
  /\ stepCount' = stepCount + 1
  /\ checkpoints' = Append(checkpoints, [
       step |-> stepCount + 1,
       prev |-> PrevDigest,
       digest |-> NextDigest(PrevDigest, stepCount + 1),
       graphDigest |-> GraphDigest,
       node |-> b,
       admitted |-> TRUE
     ])
  /\ UNCHANGED <<phase, admitDecision, loopAdmit, joinDone, waitUsed, loopIter>>

PauseForWait ==
  /\ phase = "running"
  /\ ~waitUsed
  /\ branchDone # {}
  /\ ~joinDone
  /\ phase' = "paused"
  /\ waitUsed' = TRUE
  /\ UNCHANGED <<admitDecision, loopAdmit, branchDone, joinDone, loopIter, stepCount, vectorClock, prevClock, checkpoints>>

ResumeFromWait ==
  /\ phase = "paused"
  /\ phase' = "running"
  /\ UNCHANGED <<admitDecision, loopAdmit, branchDone, joinDone, waitUsed, loopIter, stepCount, vectorClock, prevClock, checkpoints>>

AdmitJoin(decision) ==
  /\ phase = "running"
  /\ ~joinDone
  /\ Cardinality(branchDone) >= JoinQuorum
  /\ admitDecision["join"] = "pending"
  /\ decision \in {"allow", "deny"}
  /\ admitDecision' = [admitDecision EXCEPT !["join"] = decision]
  /\ phase' = IF decision = "deny" THEN "denied" ELSE "running"
  /\ UNCHANGED <<loopAdmit, branchDone, joinDone, waitUsed, loopIter, stepCount, vectorClock, prevClock, checkpoints>>

ExecuteJoin ==
  /\ phase = "running"
  /\ ~joinDone
  /\ Cardinality(branchDone) >= JoinQuorum
  /\ admitDecision["join"] = "allow"
  /\ stepCount < MaxSteps
  /\ joinDone' = TRUE
  /\ prevClock' = vectorClock
  /\ vectorClock' = vectorClock + 1
  /\ stepCount' = stepCount + 1
  /\ checkpoints' = Append(checkpoints, [
       step |-> stepCount + 1,
       prev |-> PrevDigest,
       digest |-> NextDigest(PrevDigest, stepCount + 1),
       graphDigest |-> GraphDigest,
       node |-> "join",
       admitted |-> TRUE
     ])
  /\ UNCHANGED <<phase, admitDecision, loopAdmit, branchDone, waitUsed, loopIter>>

AdmitLoop(decision) ==
  /\ phase = "running"
  /\ joinDone
  /\ loopIter < MaxLoopIter
  /\ stepCount < MaxSteps
  /\ loopAdmit[loopIter + 1] = "pending"
  /\ decision \in {"allow", "deny"}
  /\ loopAdmit' = [loopAdmit EXCEPT ![loopIter + 1] = decision]
  /\ phase' = IF decision = "deny" THEN "denied" ELSE "running"
  /\ UNCHANGED <<admitDecision, branchDone, joinDone, waitUsed, loopIter, stepCount, vectorClock, prevClock, checkpoints>>

ExecuteLoop ==
  /\ phase = "running"
  /\ joinDone
  /\ loopIter < MaxLoopIter
  /\ loopAdmit[loopIter + 1] = "allow"
  /\ stepCount < MaxSteps
  /\ loopIter' = loopIter + 1
  /\ prevClock' = vectorClock
  /\ vectorClock' = vectorClock + 1
  /\ stepCount' = stepCount + 1
  /\ checkpoints' = Append(checkpoints, [
       step |-> stepCount + 1,
       prev |-> PrevDigest,
       digest |-> NextDigest(PrevDigest, stepCount + 1),
       graphDigest |-> GraphDigest,
       node |-> "loop",
       admitted |-> TRUE
     ])
  /\ UNCHANGED <<phase, admitDecision, loopAdmit, branchDone, joinDone, waitUsed>>

FinishRun ==
  /\ phase = "running"
  /\ ( (joinDone /\ loopIter = MaxLoopIter) \/ stepCount = MaxSteps )
  /\ phase' = "done"
  /\ UNCHANGED <<admitDecision, loopAdmit, branchDone, joinDone, waitUsed, loopIter, stepCount, vectorClock, prevClock, checkpoints>>

ReleaseRun ==
  /\ phase \in {"done", "denied"}
  /\ phase' = "idle"
  /\ UNCHANGED <<admitDecision, loopAdmit, branchDone, joinDone, waitUsed, loopIter, stepCount, vectorClock, prevClock, checkpoints>>

Next ==
  \/ StartRun
  \/ \E b \in Branches, d \in {"allow", "deny"} : AdmitBranch(b, d)
  \/ \E b \in Branches : ExecuteBranch(b)
  \/ PauseForWait
  \/ ResumeFromWait
  \/ \E d \in {"allow", "deny"} : AdmitJoin(d)
  \/ ExecuteJoin
  \/ \E d \in {"allow", "deny"} : AdmitLoop(d)
  \/ ExecuteLoop
  \/ FinishRun
  \/ ReleaseRun

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

AdmitBeforeExecute ==
  /\ \A b \in branchDone : admitDecision[b] = "allow"
  /\ joinDone => admitDecision["join"] = "allow"
  /\ \A k \in 1..loopIter : loopAdmit[k] = "allow"
  /\ \A i \in 1..Len(checkpoints) : checkpoints[i].admitted = TRUE

VectorClockMonotonicAfterAllow ==
  /\ vectorClock >= prevClock
  /\ vectorClock = stepCount
  /\ vectorClock = Len(checkpoints)

JoinBarrierSoundness ==
  joinDone => Cardinality(branchDone) >= JoinQuorum

CheckpointChainIntegrity ==
  \A i \in 1..Len(checkpoints) :
    /\ checkpoints[i].step = i
    /\ checkpoints[i].graphDigest = GraphDigest
    /\ checkpoints[i].prev = IF i = 1 THEN 0 ELSE checkpoints[i - 1].digest
    /\ checkpoints[i].digest = NextDigest(checkpoints[i].prev, i)

LoopAndStepBoundedness ==
  /\ loopIter <= MaxLoopIter
  /\ stepCount <= MaxSteps
  /\ vectorClock <= MaxSteps

RunReachesOutcome == (phase = "running") ~> (phase \in {"done", "denied"})
EngineReturnsIdle == []<>(phase = "idle")
====
```

## GraphEngine.cfg

```tla
CONSTANT Branches = {"b1", "b2"}
CONSTANT JoinQuorum = 2
CONSTANT MaxLoopIter = 2
CONSTANT MaxSteps = 6
CONSTANT GraphDigest = 41
SPECIFICATION Spec
INVARIANT TypeOK
INVARIANT AdmitBeforeExecute
INVARIANT VectorClockMonotonicAfterAllow
INVARIANT JoinBarrierSoundness
INVARIANT CheckpointChainIntegrity
INVARIANT LoopAndStepBoundedness
PROPERTY RunReachesOutcome
PROPERTY EngineReturnsIdle
CHECK_DEADLOCK TRUE
```
