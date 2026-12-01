# BudgetWindow TLA+ Specification

Literate TLA+ module for sliding-window volume and novelty budget enforcement (`aep-admit-budget-window`). Proves that multi-step action accumulation never breaches configured volume or novelty ceilings and over-budget proposals are always denied.

```tla
---- MODULE BudgetWindow ----
\* Formal sliding-window budget gate model for aep-admit-budget-window.
EXTENDS Naturals

CONSTANTS
  CapVolume,
  CapNovelty

ASSUME
  /\ CapVolume \in 1..6
  /\ CapNovelty \in 1..3

VARIABLES
  phase,          \* "idle" | "proposed" | "decided"
  windowVol,      \* Accumulated admitted volume in active window
  windowNovelty,  \* Accumulated novel capability count in active window
  reqCost,        \* Volume cost of current proposal
  reqNovel,       \* TRUE iff current proposal introduces a novel capability
  verdict         \* "none" | "allow" | "deny"

vars == <<phase, windowVol, windowNovelty, reqCost, reqNovel, verdict>>

Costs == {1, 2}

TypeOK ==
  /\ phase \in {"idle", "proposed", "decided"}
  /\ windowVol \in 0..CapVolume
  /\ windowNovelty \in 0..CapNovelty
  /\ reqCost \in Costs
  /\ reqNovel \in BOOLEAN
  /\ verdict \in {"none", "allow", "deny"}

Init ==
  /\ phase = "idle"
  /\ windowVol = 0
  /\ windowNovelty = 0
  /\ reqCost = 1
  /\ reqNovel = FALSE
  /\ verdict = "none"

Propose(c, nov) ==
  /\ phase = "idle"
  /\ c \in Costs
  /\ nov \in BOOLEAN
  /\ phase' = "proposed"
  /\ reqCost' = c
  /\ reqNovel' = nov
  /\ verdict' = "none"
  /\ UNCHANGED <<windowVol, windowNovelty>>

FitsBudget ==
  /\ windowVol + reqCost <= CapVolume
  /\ (~reqNovel \/ (windowNovelty + 1 <= CapNovelty))

Decide ==
  /\ phase = "proposed"
  /\ phase' = "decided"
  /\ IF FitsBudget THEN
       /\ verdict' = "allow"
       /\ windowVol' = windowVol + reqCost
       /\ windowNovelty' = IF reqNovel THEN windowNovelty + 1 ELSE windowNovelty
     ELSE
       /\ verdict' = "deny"
       /\ UNCHANGED <<windowVol, windowNovelty>>
  /\ UNCHANGED <<reqCost, reqNovel>>

Release ==
  /\ phase = "decided"
  /\ phase' = "idle"
  /\ verdict' = "none"
  /\ UNCHANGED <<windowVol, windowNovelty, reqCost, reqNovel>>

WindowSlide ==
  /\ phase = "idle"
  /\ (windowVol > 0 \/ windowNovelty > 0)
  /\ windowVol' = 0
  /\ windowNovelty' = 0
  /\ UNCHANGED <<phase, reqCost, reqNovel, verdict>>

Next ==
  \/ \E c \in Costs, nov \in BOOLEAN : Propose(c, nov)
  \/ Decide
  \/ Release
  \/ WindowSlide

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

VolumeWithinCap == windowVol <= CapVolume
NoveltyWithinCap == windowNovelty <= CapNovelty

OverBudgetDenied ==
  (phase = "decided" /\ verdict = "allow") => (windowVol <= CapVolume /\ windowNovelty <= CapNovelty)

ProposalDecided == (phase = "proposed") ~> (phase = "decided")
WindowReturnsIdle == []<>(phase = "idle")
====
```
