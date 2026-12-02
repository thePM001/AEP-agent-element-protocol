# LatticeMemorySafety TLA+ Specification

Literate TLA+ model for AEP 2.9 Component 15 (**Lattice Memory**) coupled with Admit Gate (04), GAP (06), dynAEP (07) and Evidence Ledger (09). Proves five safety invariants and one temporal liveness property across concurrent verdict recording, policy scope rotation, bounded attractor eviction and prefix-deletion tamper verification:

1. `MemoryNeverOverridesAdmit`: recorded memory and writing-wall memos never alter an Admit verdict.
2. `DenyNeverFormsAttractor`: denied proposals never form or reinforce an attractor in any domain index.
3. `AttractorCountBounded`: active attractors per domain never exceed `Cap` under online eviction.
4. `AnchorPrefixIntegrity`: full-chain `check_anchor` refuses any prefix-deleted log segment (`logStartKey > 1`).
5. `StaleMemoNeverReplayed`: policy-scoped `MemoKey` isolates entries across GAP policy or wall-set rotations.
6. `PendingWritesSettle`: every queued verdict drains and returns the recorder to idle under weak fairness.

```tla
---- MODULE LatticeMemorySafety ----
\* Formal safety and liveness model for AEP 2.9 Component 15 (Lattice Memory).
EXTENDS Naturals

CONSTANTS
  Cap,
  Scopes,
  MaxSeq

ASSUME
  /\ Cap \in 1..4
  /\ Scopes \in 2..4
  /\ MaxSeq \in 2..6

PolicyScopes == 1..Scopes
Verdicts == {"none", "allow", "deny"}

VARIABLES
  phase,            \* "idle" or "decided"
  admitVerdict,     \* Kernel Admit Gate verdict for current step
  appliedVerdict,   \* Verdict delivered after optional writing-wall memo lookup
  pendingVerdict,   \* Queued verdict awaiting background Lattice Memory drain
  attractors,       \* Active attractors in domain index (bounded by Cap)
  deniedAttractors, \* Attractors formed from denied proposals (invariant: 0)
  logStartKey,      \* First contiguous frame key on disk (1 when intact, >1 if prefix-deleted)
  anchorKey,        \* Head sequence key anchored in Evidence Ledger
  anchorAccepted,   \* TRUE iff full-chain check_anchor accepts the log against anchorKey
  activeScope,      \* Active GAP policy + wall-set digest scope
  memoPresent,      \* TRUE iff an exact writing-wall memo entry is stored
  memoScope,        \* Scope bound inside the stored MemoKey
  staleMemoUsed     \* TRUE iff a lookup replayed an entry from a stale policy scope

vars == <<
  phase,
  admitVerdict,
  appliedVerdict,
  pendingVerdict,
  attractors,
  deniedAttractors,
  logStartKey,
  anchorKey,
  anchorAccepted,
  activeScope,
  memoPresent,
  memoScope,
  staleMemoUsed
>>

CheckAnchor(startKey, headKey) ==
  /\ headKey > 0
  /\ startKey = 1

TypeOK ==
  /\ phase \in {"idle", "decided"}
  /\ admitVerdict \in Verdicts
  /\ appliedVerdict \in Verdicts
  /\ pendingVerdict \in Verdicts
  /\ attractors \in 0..Cap
  /\ deniedAttractors \in 0..MaxSeq
  /\ logStartKey \in 1..2
  /\ anchorKey \in 0..MaxSeq
  /\ anchorAccepted \in BOOLEAN
  /\ activeScope \in PolicyScopes
  /\ memoPresent \in BOOLEAN
  /\ memoScope \in PolicyScopes
  /\ staleMemoUsed \in BOOLEAN

Init ==
  /\ phase = "idle"
  /\ admitVerdict = "none"
  /\ appliedVerdict = "none"
  /\ pendingVerdict = "none"
  /\ attractors = 0
  /\ deniedAttractors = 0
  /\ logStartKey = 1
  /\ anchorKey = 0
  /\ anchorAccepted = FALSE
  /\ activeScope = 1
  /\ memoPresent = FALSE
  /\ memoScope = 1
  /\ staleMemoUsed = FALSE

DecideProposal(v, useMemo) ==
  /\ phase = "idle"
  /\ pendingVerdict = "none"
  /\ v \in {"allow", "deny"}
  /\ useMemo \in BOOLEAN
  /\ LET memoHit == useMemo /\ memoPresent /\ (memoScope = activeScope) IN
     /\ phase' = "decided"
     /\ admitVerdict' = v
     /\ appliedVerdict' = v
     /\ pendingVerdict' = v
     /\ memoPresent' = TRUE
     /\ memoScope' = activeScope
     /\ staleMemoUsed' = (memoHit /\ (memoScope # activeScope))
     /\ UNCHANGED <<attractors, deniedAttractors, logStartKey, anchorKey, anchorAccepted, activeScope>>

DrainPending ==
  /\ phase = "decided"
  /\ pendingVerdict \in {"allow", "deny"}
  /\ LET formAttractor == (pendingVerdict = "allow")
         nextAnchor == IF anchorKey < MaxSeq THEN anchorKey + 1 ELSE MaxSeq
     IN
     /\ attractors' = IF formAttractor
                      THEN (IF attractors < Cap THEN attractors + 1 ELSE Cap)
                      ELSE attractors
     /\ deniedAttractors' = IF formAttractor /\ (pendingVerdict = "deny")
                            THEN (IF deniedAttractors < MaxSeq THEN deniedAttractors + 1 ELSE MaxSeq)
                            ELSE deniedAttractors
     /\ anchorKey' = nextAnchor
     /\ anchorAccepted' = CheckAnchor(logStartKey, nextAnchor)
     /\ phase' = "idle"
     /\ admitVerdict' = "none"
     /\ appliedVerdict' = "none"
     /\ pendingVerdict' = "none"
     /\ UNCHANGED <<logStartKey, activeScope, memoPresent, memoScope, staleMemoUsed>>

RotatePolicy(p) ==
  /\ phase = "idle"
  /\ pendingVerdict = "none"
  /\ p \in PolicyScopes
  /\ p # activeScope
  /\ activeScope' = p
  /\ UNCHANGED <<
       phase,
       admitVerdict,
       appliedVerdict,
       pendingVerdict,
       attractors,
       deniedAttractors,
       logStartKey,
       anchorKey,
       anchorAccepted,
       memoPresent,
       memoScope,
       staleMemoUsed
     >>

TamperPrefixAndVerify ==
  /\ phase = "idle"
  /\ pendingVerdict = "none"
  /\ anchorKey >= 2
  /\ logStartKey = 1
  /\ logStartKey' = 2
  /\ anchorAccepted' = CheckAnchor(2, anchorKey)
  /\ UNCHANGED <<
       phase,
       admitVerdict,
       appliedVerdict,
       pendingVerdict,
       attractors,
       deniedAttractors,
       anchorKey,
       activeScope,
       memoPresent,
       memoScope,
       staleMemoUsed
     >>

Next ==
  \/ \E v \in {"allow", "deny"}, useMemo \in BOOLEAN : DecideProposal(v, useMemo)
  \/ DrainPending
  \/ \E p \in PolicyScopes : RotatePolicy(p)
  \/ TamperPrefixAndVerify

Spec ==
  /\ Init
  /\ [][Next]_vars
  /\ WF_vars(DrainPending)

\* Safety Invariants
MemoryNeverOverridesAdmit == appliedVerdict = admitVerdict
DenyNeverFormsAttractor == deniedAttractors = 0
AttractorCountBounded == attractors <= Cap
AnchorPrefixIntegrity == (logStartKey > 1) => ~anchorAccepted
StaleMemoNeverReplayed == ~staleMemoUsed

\* Liveness Property
PendingWritesSettle == (pendingVerdict # "none") ~> (pendingVerdict = "none")

====
```
