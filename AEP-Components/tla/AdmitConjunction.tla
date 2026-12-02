---- MODULE AdmitConjunction ----
\* Admit is one collect-all pass. Each frame runs every named wall and is
\* admitted only when every wall holds, the signer is bound and mandatory
\* channel/LRP walls are included. Pure writing-memo replay is sound only on
\* byte-identical text. Budget charge commits only on allow.
EXTENDS FiniteSets
CONSTANTS Walls
ASSUME Walls # {} /\ IsFiniteSet(Walls)
VARIABLES phase, holds, checked, verdict, signerBound, mandatoryOk, memoExact, memoUsed, budgetCommitted
vars == <<phase, holds, checked, verdict, signerBound, mandatoryOk, memoExact, memoUsed, budgetCommitted>>
Phases == {"idle", "collect", "decided"}
Verdicts == {"none", "allow", "deny"}
TypeOK ==
  /\ phase \in Phases
  /\ holds \in SUBSET Walls
  /\ checked \in SUBSET Walls
  /\ verdict \in Verdicts
  /\ signerBound \in BOOLEAN
  /\ mandatoryOk \in BOOLEAN
  /\ memoExact \in BOOLEAN
  /\ memoUsed \in BOOLEAN
  /\ budgetCommitted \in BOOLEAN
Init ==
  /\ phase = "idle"
  /\ holds = {}
  /\ checked = {}
  /\ verdict = "none"
  /\ signerBound = FALSE
  /\ mandatoryOk = FALSE
  /\ memoExact = FALSE
  /\ memoUsed = FALSE
  /\ budgetCommitted = FALSE
\* A frame arrives with an arbitrary subset of open walls, signer binding state,
\* mandatory channel/LRP inclusion state and pure-memo byte-identity state.
Arrive(h, sb, mo, me) ==
  /\ phase = "idle"
  /\ holds' = h
  /\ checked' = {}
  /\ verdict' = "none"
  /\ signerBound' = sb
  /\ mandatoryOk' = mo
  /\ memoExact' = me
  /\ memoUsed' = me
  /\ budgetCommitted' = FALSE
  /\ phase' = "collect"
\* Collect all: a closed wall never stops the pass, every wall is read.
Check(w) ==
  /\ phase = "collect"
  /\ w \notin checked
  /\ checked' = checked \cup {w}
  /\ UNCHANGED <<phase, holds, verdict, signerBound, mandatoryOk, memoExact, memoUsed, budgetCommitted>>
Decide ==
  /\ phase = "collect"
  /\ checked = Walls
  /\ verdict' = IF holds = Walls /\ signerBound /\ mandatoryOk THEN "allow" ELSE "deny"
  /\ budgetCommitted' = (holds = Walls /\ signerBound /\ mandatoryOk)
  /\ phase' = "decided"
  /\ UNCHANGED <<holds, checked, signerBound, mandatoryOk, memoExact, memoUsed>>
Release ==
  /\ phase = "decided"
  /\ phase' = "idle"
  /\ verdict' = "none"
  /\ budgetCommitted' = FALSE
  /\ memoUsed' = FALSE
  /\ UNCHANGED <<holds, checked, signerBound, mandatoryOk, memoExact>>
Next ==
  \/ \E h \in SUBSET Walls, sb \in BOOLEAN, mo \in BOOLEAN, me \in BOOLEAN: Arrive(h, sb, mo, me)
  \/ \E w \in Walls: Check(w)
  \/ Decide
  \/ Release
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
\* Safety: allow is the conjunction of every wall, signer binding and mandatory inclusion.
AllowIsConjunction == verdict = "allow" => (holds = Walls /\ signerBound /\ mandatoryOk)
DenyHasClosedWall == verdict = "deny" => (holds # Walls \/ ~signerBound \/ ~mandatoryOk)
CollectAll == verdict # "none" => checked = Walls
SignerRequiredOnAllow == verdict = "allow" => signerBound
MandatoryIncludedOnAllow == verdict = "allow" => mandatoryOk
MemoReplaySound == memoUsed => memoExact
BudgetCommitOnlyOnAllow == budgetCommitted => verdict = "allow"
\* Liveness under weak fairness: every arrived frame is decided and the gate
\* always comes back for the next frame.
FrameDecided == (phase = "collect") ~> (verdict # "none")
GateReturns == []<>(phase = "idle")
====
