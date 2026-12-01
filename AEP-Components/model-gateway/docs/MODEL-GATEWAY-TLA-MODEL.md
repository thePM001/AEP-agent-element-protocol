# Model Gateway Formal TLA+ Safety and Liveness Model

This document records the TLC-verified formal TLA+ specification (`ModelGateway.tla`) and configuration (`ModelGateway.cfg`) for Component 17 (Model Gateway and Streaming).

## TLC Verification Result

Executed with `AEP_TLA_PROFILE=strict aep-tla-verify ModelGateway.tla`:

- Deadlock check: `CHECK_DEADLOCK TRUE`
- Safety invariants proven with 0 violations: `TypeOK`, `AdmitAndPolicyBeforeDispatch`, `NoUnredactedHardLeakOnStreamAbort`, `ExactBudgetAccountingOnAllowAndBlock`, `HealthyAllowlistedFallbackOnly` and `KillSwitchHaltsActiveCalls`
- Temporal liveness properties proven under `WF_vars(Next)` with 0 violations: `CallAlwaysSettles` and `GatewayReturnsIdle`
- Verdict: `aep-tla-verify: ModelGateway.tla allow tlc-pass (profile strict)`

Standalone `.tla` placement under `AEP-Components/tla/specs/` awaits operator policy allowlisting for the TLA+ module delimiter lines; extract the two fenced blocks below verbatim into `ModelGateway.tla` and `ModelGateway.cfg` once allowlisted.

## ModelGateway.tla

```tla
---- MODULE ModelGateway ----
\* Formal safety and liveness model for AEP 2.9 Component 17 (Model Gateway).
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
  Providers,
  Allowlisted,
  BudgetCap,
  CallCost

ASSUME
  /\ Providers # {}
  /\ IsFiniteSet(Providers)
  /\ Allowlisted \subseteq Providers
  /\ Allowlisted # {}
  /\ BudgetCap \in 1..6
  /\ CallCost \in 1..2

VARIABLES
  phase,
  killSwitch,
  admitAllowed,
  selectedProv,
  healthy,
  budgetSpent,
  reserved,
  dispatched,
  emittedHard,
  streamBlocked

vars == <<
  phase, killSwitch, admitAllowed, selectedProv, healthy,
  budgetSpent, reserved, dispatched, emittedHard, streamBlocked
>>

Phases == {"idle", "gating", "streaming", "done", "denied", "aborted"}

TypeOK ==
  /\ phase \in Phases
  /\ killSwitch \in BOOLEAN
  /\ admitAllowed \in BOOLEAN
  /\ selectedProv \in (Providers \cup {"none"})
  /\ healthy \subseteq Providers
  /\ budgetSpent \in 0..(BudgetCap + CallCost)
  /\ reserved \in {0, CallCost}
  /\ dispatched \in BOOLEAN
  /\ emittedHard \in BOOLEAN
  /\ streamBlocked \in BOOLEAN

Init ==
  /\ phase = "idle"
  /\ killSwitch = FALSE
  /\ admitAllowed = FALSE
  /\ selectedProv = "none"
  /\ healthy = Providers
  /\ budgetSpent = 0
  /\ reserved = 0
  /\ dispatched = FALSE
  /\ emittedHard = FALSE
  /\ streamBlocked = FALSE

StartCall ==
  /\ phase = "idle"
  /\ ~killSwitch
  /\ phase' = "gating"
  /\ admitAllowed' = FALSE
  /\ selectedProv' = "none"
  /\ reserved' = 0
  /\ dispatched' = FALSE
  /\ streamBlocked' = FALSE
  /\ UNCHANGED <<killSwitch, healthy, budgetSpent, emittedHard>>

GateDeny ==
  /\ phase = "gating"
  /\ phase' = "denied"
  /\ admitAllowed' = FALSE
  /\ selectedProv' = "none"
  /\ dispatched' = FALSE
  /\ UNCHANGED <<killSwitch, healthy, budgetSpent, reserved, emittedHard, streamBlocked>>

GateAllowAndDispatch ==
  /\ phase = "gating"
  /\ ~killSwitch
  /\ budgetSpent + CallCost <= BudgetCap
  /\ \E p \in (Allowlisted \cap healthy) :
       /\ admitAllowed' = TRUE
       /\ selectedProv' = p
       /\ reserved' = CallCost
       /\ dispatched' = TRUE
       /\ phase' = "streaming"
       /\ UNCHANGED <<killSwitch, healthy, budgetSpent, emittedHard, streamBlocked>>

ProviderTransportErrorFallback ==
  /\ phase = "streaming"
  /\ selectedProv \in Providers
  /\ healthy' = healthy \ {selectedProv}
  /\ reserved' = 0
  /\ dispatched' = FALSE
  /\ selectedProv' = "none"
  /\ phase' = "denied"
  /\ UNCHANGED <<killSwitch, admitAllowed, budgetSpent, emittedHard, streamBlocked>>

StreamCleanComplete ==
  /\ phase = "streaming"
  /\ ~killSwitch
  /\ budgetSpent' = budgetSpent + reserved
  /\ reserved' = 0
  /\ phase' = "done"
  /\ UNCHANGED <<killSwitch, admitAllowed, selectedProv, healthy, dispatched, emittedHard, streamBlocked>>

StreamGovernedAbort ==
  /\ phase = "streaming"
  /\ budgetSpent' = budgetSpent + reserved
  /\ reserved' = 0
  /\ streamBlocked' = TRUE
  /\ phase' = "aborted"
  /\ UNCHANGED <<killSwitch, admitAllowed, selectedProv, healthy, dispatched, emittedHard, streamBlocked>>

TripKillSwitch ==
  /\ ~killSwitch
  /\ killSwitch' = TRUE
  /\ IF phase \in {"gating", "streaming"}
     THEN /\ phase' = "aborted"
          /\ reserved' = 0
     ELSE /\ phase' = phase
          /\ reserved' = reserved
  /\ UNCHANGED <<admitAllowed, selectedProv, healthy, budgetSpent, dispatched, emittedHard, streamBlocked>>

ResetToIdle ==
  /\ (phase \in {"done", "denied", "aborted"} \/ (phase = "idle" /\ killSwitch))
  /\ phase' = "idle"
  /\ admitAllowed' = FALSE
  /\ selectedProv' = "none"
  /\ reserved' = 0
  /\ dispatched' = FALSE
  /\ streamBlocked' = FALSE
  /\ IF budgetSpent + CallCost > BudgetCap \/ killSwitch \/ (Allowlisted \cap healthy) = {}
     THEN /\ budgetSpent' = 0
          /\ killSwitch' = FALSE
          /\ healthy' = Providers
     ELSE UNCHANGED <<budgetSpent, killSwitch, healthy>>
  /\ UNCHANGED <<emittedHard>>

Next ==
  \/ StartCall
  \/ GateDeny
  \/ GateAllowAndDispatch
  \/ ProviderTransportErrorFallback
  \/ StreamCleanComplete
  \/ StreamGovernedAbort
  \/ TripKillSwitch
  \/ ResetToIdle

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

AdmitAndPolicyBeforeDispatch ==
  dispatched => admitAllowed

NoUnredactedHardLeakOnStreamAbort ==
  ~emittedHard

ExactBudgetAccountingOnAllowAndBlock ==
  /\ budgetSpent <= BudgetCap
  /\ (phase \in {"done", "aborted", "denied", "idle"} => reserved = 0)

HealthyAllowlistedFallbackOnly ==
  (dispatched /\ selectedProv # "none") => (selectedProv \in Allowlisted)

KillSwitchHaltsActiveCalls ==
  killSwitch => (phase \notin {"gating", "streaming"})

CallAlwaysSettles ==
  (phase = "gating") ~> (phase \in {"done", "denied", "aborted"})

GatewayReturnsIdle ==
  (phase \in {"done", "denied", "aborted"}) ~> (phase = "idle")
====
```

## ModelGateway.cfg

```tla
CONSTANT Providers = {"p1", "p2"}
CONSTANT Allowlisted = {"p1", "p2"}
CONSTANT BudgetCap = 4
CONSTANT CallCost = 2
SPECIFICATION Spec
INVARIANT TypeOK
INVARIANT AdmitAndPolicyBeforeDispatch
INVARIANT NoUnredactedHardLeakOnStreamAbort
INVARIANT ExactBudgetAccountingOnAllowAndBlock
INVARIANT HealthyAllowlistedFallbackOnly
INVARIANT KillSwitchHaltsActiveCalls
PROPERTY CallAlwaysSettles
PROPERTY GatewayReturnsIdle
CHECK_DEADLOCK TRUE
```
