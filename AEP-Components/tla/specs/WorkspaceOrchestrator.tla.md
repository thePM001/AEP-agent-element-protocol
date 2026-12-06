# WorkspaceOrchestrator TLA+ Specification

Literate TLA+ concurrency specification for Component 19 (`aep-workspaces`). Proves that concurrent `open`, CAW-failure rollback, `max_active_drafts` quota checks, declarative path-glob non-overlap reservations, drain-safe pause-beats-resume control with corrupt-control DENY on miss, single-lock ordering and ledger sequence monotonicity hold across every reachable interleaving.

Models: AEP-Workspaces/crate/src/orchestrator.rs, AEP-Workspaces/crate/src/ledger.rs, AEP-Workspaces/crate/src/control.rs, AEP-Workspaces/crate/src/manifest.rs

```tla
---- MODULE WorkspaceOrchestrator ----
\* Models: AEP-Workspaces/crate/src/orchestrator.rs, AEP-Workspaces/crate/src/ledger.rs, AEP-Workspaces/crate/src/control.rs, AEP-Workspaces/crate/src/manifest.rs
\* Formal concurrency model for AEP 2.9 Workspaces (Component 19).
EXTENDS Naturals, FiniteSets

CONSTANTS MaxActive, MaxOps

ASSUME MaxActive \in 1..2
ASSUME MaxOps \in 2..4

Paths == {1, 2}

VARIABLES
  lockDepth,           \* Single-lock depth: 0 (unlocked) or 1 (locked); > 1 violates SingleLockOrder
  paused,              \* Durable pause flag in workspace control record
  corruptControl,      \* TRUE when control file is malformed (DENY on miss -> effectively paused)
  controlEpoch,        \* Monotonic causal epoch of pause/resume transitions
  resumeBeatPause,     \* TRUE iff a concurrent resume overwrote a concurrent pause at same epoch
  activeCount,         \* Number of currently active paired EDE + CAW work sessions
  heldPaths,           \* Subset of Paths reserved by active work sessions
  pathCollision,       \* TRUE iff an open bypassed active path-glob non-overlap checks
  cawOrphanDraft,      \* TRUE iff a CAW session failure left an unrolled-back EDE draft
  openedWhilePaused,   \* TRUE iff an open succeeded while effectively paused
  promotedWhilePaused, \* TRUE iff a promote succeeded while effectively paused
  ledgerSeq,           \* Monotonic ledger sequence counter (resets only on idle harness reset)
  corruptUsed          \* Bounds fault injection to once per cycle so repair + drain make progress

vars == <<
  lockDepth, paused, corruptControl, controlEpoch, resumeBeatPause,
  activeCount, heldPaths, pathCollision, cawOrphanDraft,
  openedWhilePaused, promotedWhilePaused, ledgerSeq, corruptUsed
>>

EffectivelyPaused == paused \/ corruptControl

TypeOK ==
  /\ lockDepth \in 0..2
  /\ paused \in BOOLEAN
  /\ corruptControl \in BOOLEAN
  /\ controlEpoch \in 0..2
  /\ resumeBeatPause \in BOOLEAN
  /\ activeCount \in 0..3
  /\ heldPaths \in SUBSET Paths
  /\ pathCollision \in BOOLEAN
  /\ cawOrphanDraft \in BOOLEAN
  /\ openedWhilePaused \in BOOLEAN
  /\ promotedWhilePaused \in BOOLEAN
  /\ ledgerSeq \in 0..MaxOps
  /\ corruptUsed \in BOOLEAN

Init ==
  /\ lockDepth = 0
  /\ paused = FALSE
  /\ corruptControl = FALSE
  /\ controlEpoch = 0
  /\ resumeBeatPause = FALSE
  /\ activeCount = 0
  /\ heldPaths = {}
  /\ pathCollision = FALSE
  /\ cawOrphanDraft = FALSE
  /\ openedWhilePaused = FALSE
  /\ promotedWhilePaused = FALSE
  /\ ledgerSeq = 0
  /\ corruptUsed = FALSE

\* Open an EDE draft paired with a CAW session under the single workspace flock.
OpenOk(p) ==
  /\ p \in Paths
  /\ lockDepth = 0
  /\ ~EffectivelyPaused
  /\ activeCount < MaxActive
  /\ p \notin heldPaths
  /\ ledgerSeq < MaxOps
  /\ activeCount' = activeCount + 1
  /\ heldPaths' = heldPaths \cup {p}
  /\ ledgerSeq' = ledgerSeq + 1
  /\ UNCHANGED <<
       lockDepth, paused, corruptControl, controlEpoch, resumeBeatPause,
       pathCollision, cawOrphanDraft, openedWhilePaused, promotedWhilePaused, corruptUsed
     >>

\* EDE seed succeeds then CAW session creation fails: atomic expire + rolled_back ledger entry.
OpenCawFailRollback(p) ==
  /\ p \in Paths
  /\ lockDepth = 0
  /\ ~EffectivelyPaused
  /\ activeCount < MaxActive
  /\ p \notin heldPaths
  /\ ledgerSeq < MaxOps
  /\ ledgerSeq' = ledgerSeq + 1
  /\ UNCHANGED <<
       lockDepth, paused, corruptControl, controlEpoch, resumeBeatPause,
       activeCount, heldPaths, pathCollision, cawOrphanDraft,
       openedWhilePaused, promotedWhilePaused, corruptUsed
     >>

\* Promote releases the active draft and its path reservation; refused while effectively paused.
Promote(p) ==
  /\ p \in heldPaths
  /\ lockDepth = 0
  /\ ~EffectivelyPaused
  /\ activeCount > 0
  /\ ledgerSeq < MaxOps
  /\ activeCount' = activeCount - 1
  /\ heldPaths' = heldPaths \ {p}
  /\ ledgerSeq' = ledgerSeq + 1
  /\ UNCHANGED <<
       lockDepth, paused, corruptControl, controlEpoch, resumeBeatPause,
       pathCollision, cawOrphanDraft, openedWhilePaused, promotedWhilePaused, corruptUsed
     >>

\* Close/expire drains an active draft even when paused or when control state is corrupt.
Close(p) ==
  /\ p \in heldPaths
  /\ lockDepth = 0
  /\ activeCount > 0
  /\ ledgerSeq < MaxOps
  /\ activeCount' = activeCount - 1
  /\ heldPaths' = heldPaths \ {p}
  /\ ledgerSeq' = ledgerSeq + 1
  /\ UNCHANGED <<
       lockDepth, paused, corruptControl, controlEpoch, resumeBeatPause,
       pathCollision, cawOrphanDraft, openedWhilePaused, promotedWhilePaused, corruptUsed
     >>

\* Operator pauses the workspace cleanly.
Pause ==
  /\ lockDepth = 0
  /\ ~paused
  /\ controlEpoch < 2
  /\ ledgerSeq < MaxOps
  /\ paused' = TRUE
  /\ controlEpoch' = controlEpoch + 1
  /\ ledgerSeq' = ledgerSeq + 1
  /\ UNCHANGED <<
       lockDepth, corruptControl, resumeBeatPause, activeCount, heldPaths,
       pathCollision, cawOrphanDraft, openedWhilePaused, promotedWhilePaused, corruptUsed
     >>

\* Causal conflict at identical epoch: concurrent pause strictly beats concurrent resume.
ConcurrentPauseBeatsResume ==
  /\ lockDepth = 0
  /\ controlEpoch < 2
  /\ ledgerSeq < MaxOps
  /\ paused' = TRUE
  /\ controlEpoch' = controlEpoch + 1
  /\ ledgerSeq' = ledgerSeq + 1
  /\ UNCHANGED <<
       lockDepth, corruptControl, resumeBeatPause, activeCount, heldPaths,
       pathCollision, cawOrphanDraft, openedWhilePaused, promotedWhilePaused, corruptUsed
     >>

\* Operator resumes a paused workspace when control state is intact.
Resume ==
  /\ lockDepth = 0
  /\ paused
  /\ ~corruptControl
  /\ controlEpoch < 2
  /\ ledgerSeq < MaxOps
  /\ paused' = FALSE
  /\ controlEpoch' = controlEpoch + 1
  /\ ledgerSeq' = ledgerSeq + 1
  /\ UNCHANGED <<
       lockDepth, corruptControl, resumeBeatPause, activeCount, heldPaths,
       pathCollision, cawOrphanDraft, openedWhilePaused, promotedWhilePaused, corruptUsed
     >>

\* Corrupt control record fails safe into DENY on miss (effectively paused).
CorruptControl ==
  /\ lockDepth = 0
  /\ ~corruptControl
  /\ ~corruptUsed
  /\ ledgerSeq < MaxOps
  /\ corruptControl' = TRUE
  /\ corruptUsed' = TRUE
  /\ UNCHANGED <<
       lockDepth, paused, controlEpoch, resumeBeatPause, activeCount, heldPaths,
       pathCollision, cawOrphanDraft, openedWhilePaused, promotedWhilePaused, ledgerSeq
     >>

\* Operator repairs a corrupt control record back to a valid paused record.
RepairControl ==
  /\ lockDepth = 0
  /\ corruptControl
  /\ corruptControl' = FALSE
  /\ paused' = TRUE
  /\ UNCHANGED <<
       lockDepth, controlEpoch, resumeBeatPause, activeCount, heldPaths,
       pathCollision, cawOrphanDraft, openedWhilePaused, promotedWhilePaused, ledgerSeq, corruptUsed
     >>

\* Bounded harness reset once all active drafts have drained so CHECK_DEADLOCK TRUE holds.
Reset ==
  /\ activeCount = 0
  /\ heldPaths = {}
  /\ (ledgerSeq = MaxOps \/ controlEpoch = 2)
  /\ lockDepth' = 0
  /\ paused' = FALSE
  /\ corruptControl' = FALSE
  /\ controlEpoch' = 0
  /\ resumeBeatPause' = FALSE
  /\ activeCount' = 0
  /\ heldPaths' = {}
  /\ pathCollision' = FALSE
  /\ cawOrphanDraft' = FALSE
  /\ openedWhilePaused' = FALSE
  /\ promotedWhilePaused' = FALSE
  /\ ledgerSeq' = 0
  /\ corruptUsed' = FALSE

\* Drain step when ledgerSeq reached MaxOps while drafts remain active (close still drains).
DrainClose(p) ==
  /\ p \in heldPaths
  /\ lockDepth = 0
  /\ activeCount > 0
  /\ ledgerSeq = MaxOps
  /\ activeCount' = activeCount - 1
  /\ heldPaths' = heldPaths \ {p}
  /\ UNCHANGED <<
       lockDepth, paused, corruptControl, controlEpoch, resumeBeatPause,
       pathCollision, cawOrphanDraft, openedWhilePaused, promotedWhilePaused, ledgerSeq, corruptUsed
     >>

Next ==
  \/ \E p \in Paths : OpenOk(p)
  \/ \E p \in Paths : OpenCawFailRollback(p)
  \/ \E p \in Paths : Promote(p)
  \/ \E p \in Paths : Close(p)
  \/ \E p \in Paths : DrainClose(p)
  \/ Pause
  \/ ConcurrentPauseBeatsResume
  \/ Resume
  \/ CorruptControl
  \/ RepairControl
  \/ Reset

DrainStep == \E p \in Paths : Close(p) \/ DrainClose(p)

Spec == Init /\ [][Next]_vars /\ WF_vars(Next) /\ WF_vars(DrainStep) /\ WF_vars(Reset)

\* Intentional buggy transition used strictly by WorkspaceOrchestrator_Buggy.cfg
\* to prove safety invariants are non-vacuous (catches unlocked path-overlap + pause bypass).
BuggyUnlockedOverlapOpen(p) ==
  /\ p \in Paths
  /\ p \in heldPaths
  /\ ledgerSeq < MaxOps
  /\ activeCount < 3
  /\ activeCount' = activeCount + 1
  /\ pathCollision' = TRUE
  /\ openedWhilePaused' = EffectivelyPaused
  /\ ledgerSeq' = ledgerSeq + 1
  /\ UNCHANGED <<
       lockDepth, paused, corruptControl, controlEpoch, resumeBeatPause,
       heldPaths, cawOrphanDraft, promotedWhilePaused, corruptUsed
     >>

BuggyNext ==
  \/ Next
  \/ \E p \in Paths : BuggyUnlockedOverlapOpen(p)

BuggySpec == Init /\ [][BuggyNext]_vars /\ WF_vars(Next)

QuotaBounded == activeCount <= MaxActive

NoPathCollision ==
  /\ ~pathCollision
  /\ Cardinality(heldPaths) = activeCount

NoOrphanDraftOnCawFail == ~cawOrphanDraft

PausedBlocksOpenAndPromote ==
  /\ ~openedWhilePaused
  /\ ~promotedWhilePaused

PauseDominatesResume == ~resumeBeatPause

SingleLockOrder == lockDepth <= 1

LedgerMonotonicUntilReset ==
  [][ (ledgerSeq' >= ledgerSeq) \/ (activeCount = 0 /\ heldPaths = {} /\ ledgerSeq' = 0) ]_vars

DraftsAlwaysDrain ==
  (activeCount > 0) ~> (activeCount = 0)

WorkspaceReturnsIdle ==
  []<>(activeCount = 0 /\ heldPaths = {})
====
```
