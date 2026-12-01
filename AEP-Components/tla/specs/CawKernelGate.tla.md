# CawKernelGate TLA+ Specification

Literate TLA+ module for Component 11 (`AEP-CAWs-RustGvisor` Rust CAW execution gate). Proves that `runsc` starts strictly when the Base Node kernel dock is reachable and admits the command, a hub grant exists, the pinned toolset digest matches and egress routing is permitted.

```tla
---- MODULE CawKernelGate ----
\* Formal execution gate model for AEP 2.9 Rust CAW (Component 11).
VARIABLES
  phase,          \* "idle" | "gated" | "running" | "refused" | "done"
  dockAlive,      \* Base Node kernel dock responds within timeout
  dockAdmit,      \* Kernel dock returned allow verdict
  hubGrant,       \* Agent Control Hub grant active for caw-kernel-dock
  toolsetPinned,  \* Mounted toolset SHA-256 matches session create pin
  egressAllowed,  \* Requested egress route matched pinned allowlist
  sandboxStarted  \* TRUE iff runsc was started for this command

vars == <<phase, dockAlive, dockAdmit, hubGrant, toolsetPinned, egressAllowed, sandboxStarted>>

Phases == {"idle", "gated", "running", "refused", "done"}

TypeOK ==
  /\ phase \in Phases
  /\ dockAlive \in BOOLEAN
  /\ dockAdmit \in BOOLEAN
  /\ hubGrant \in BOOLEAN
  /\ toolsetPinned \in BOOLEAN
  /\ egressAllowed \in BOOLEAN
  /\ sandboxStarted \in BOOLEAN

Init ==
  /\ phase = "idle"
  /\ dockAlive = FALSE
  /\ dockAdmit = FALSE
  /\ hubGrant = FALSE
  /\ toolsetPinned = FALSE
  /\ egressAllowed = FALSE
  /\ sandboxStarted = FALSE

Propose(alive, admit, grant, pinned, egress) ==
  /\ phase = "idle"
  /\ alive \in BOOLEAN
  /\ admit \in BOOLEAN
  /\ grant \in BOOLEAN
  /\ pinned \in BOOLEAN
  /\ egress \in BOOLEAN
  /\ phase' = "gated"
  /\ dockAlive' = alive
  /\ dockAdmit' = IF alive THEN admit ELSE FALSE
  /\ hubGrant' = grant
  /\ toolsetPinned' = pinned
  /\ egressAllowed' = egress
  /\ sandboxStarted' = FALSE

AllGatesHold ==
  /\ dockAlive
  /\ dockAdmit
  /\ hubGrant
  /\ toolsetPinned
  /\ egressAllowed

EvaluateGate ==
  /\ phase = "gated"
  /\ IF AllGatesHold THEN
       /\ phase' = "running"
       /\ sandboxStarted' = TRUE
     ELSE
       /\ phase' = "refused"
       /\ sandboxStarted' = FALSE
  /\ UNCHANGED <<dockAlive, dockAdmit, hubGrant, toolsetPinned, egressAllowed>>

Finish ==
  /\ phase \in {"running", "refused"}
  /\ phase' = "done"
  /\ UNCHANGED <<dockAlive, dockAdmit, hubGrant, toolsetPinned, egressAllowed, sandboxStarted>>

Release ==
  /\ phase = "done"
  /\ phase' = "idle"
  /\ dockAlive' = FALSE
  /\ dockAdmit' = FALSE
  /\ hubGrant' = FALSE
  /\ toolsetPinned' = FALSE
  /\ egressAllowed' = FALSE
  /\ sandboxStarted' = FALSE

Next ==
  \/ \E a, d, g, p, e \in BOOLEAN : Propose(a, d, g, p, e)
  \/ EvaluateGate
  \/ Finish
  \/ Release

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

SandboxRequiresFullGate ==
  sandboxStarted => AllGatesHold

SilentDockNeverRuns ==
  (~dockAlive) => (~sandboxStarted)

ToolsetTamperNeverRuns ==
  (~toolsetPinned) => (~sandboxStarted)

UnmatchedEgressNeverRuns ==
  (~egressAllowed) => (~sandboxStarted)

RefusedNeverStartsSandbox ==
  phase = "refused" => (~sandboxStarted)

RequestDecided == (phase = "gated") ~> (phase \in {"running", "refused"})
GateReturnsIdle == []<>(phase = "idle")
====
```
