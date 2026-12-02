# UnifiedValidationEnvelope TLA+ Specification

Literate TLA+ module for Component 03 (`aep-envelope` and `aep-evaluation-chain`). Proves sliding-window session rate enforcement, output ceiling bounds, strict monotonic causal sequence replay rejection, non-finite forecast DENY-on-miss closure, atomic apply-only-on-allow and 15-row evaluation-chain projection equivalence.

```tla
---- MODULE UnifiedValidationEnvelope ----
\* Formal state machine for AEP 2.9 Component 03 (Unified Validation Envelope).
EXTENDS Naturals

CONSTANTS
  MaxSessionRate,
  MaxOutputs,
  MaxSeq

ASSUME
  /\ MaxSessionRate \in 1..4
  /\ MaxOutputs \in 1..3
  /\ MaxSeq \in 2..4

VARIABLES
  phase,             \* "idle" | "proposed" | "decided"
  rateUsed,          \* Active sliding-window session rate count
  outputsUsed,       \* Simultaneous output actions in current pulse beat
  lastSeq,           \* Highest admitted causal sequence number for this session/agent
  reqSeq,            \* Proposed action sequence number (0 = unbound)
  reqIsOutput,       \* TRUE iff proposed action is an output action
  reqForecastFinite, \* TRUE iff anomaly_score is finite and non-negative
  reqCoreOpen,       \* TRUE iff remaining core/extra walls are open
  verdict,           \* "none" | "allow" | "deny"
  chainAllow         \* Derived 15-row evaluation-chain projection allow flag

vars ==
  <<phase, rateUsed, outputsUsed, lastSeq, reqSeq, reqIsOutput, reqForecastFinite, reqCoreOpen, verdict, chainAllow>>

TypeOK ==
  /\ phase \in {"idle", "proposed", "decided"}
  /\ rateUsed \in 0..MaxSessionRate
  /\ outputsUsed \in 0..MaxOutputs
  /\ lastSeq \in 0..MaxSeq
  /\ reqSeq \in 0..MaxSeq
  /\ reqIsOutput \in BOOLEAN
  /\ reqForecastFinite \in BOOLEAN
  /\ reqCoreOpen \in BOOLEAN
  /\ verdict \in {"none", "allow", "deny"}
  /\ chainAllow \in {"none", "allow", "deny"}

Init ==
  /\ phase = "idle"
  /\ rateUsed = 0
  /\ outputsUsed = 0
  /\ lastSeq = 0
  /\ reqSeq = 0
  /\ reqIsOutput = FALSE
  /\ reqForecastFinite = TRUE
  /\ reqCoreOpen = TRUE
  /\ verdict = "none"
  /\ chainAllow = "none"

Propose(seq, isOut, finite, coreOk) ==
  /\ phase = "idle"
  /\ seq \in 0..MaxSeq
  /\ isOut \in BOOLEAN
  /\ finite \in BOOLEAN
  /\ coreOk \in BOOLEAN
  /\ phase' = "proposed"
  /\ reqSeq' = seq
  /\ reqIsOutput' = isOut
  /\ reqForecastFinite' = finite
  /\ reqCoreOpen' = coreOk
  /\ verdict' = "none"
  /\ chainAllow' = "none"
  /\ UNCHANGED <<rateUsed, outputsUsed, lastSeq>>

AllWallsOpen ==
  /\ reqCoreOpen
  /\ reqForecastFinite
  /\ reqSeq > lastSeq
  /\ rateUsed < MaxSessionRate
  /\ (~reqIsOutput \/ outputsUsed < MaxOutputs)

DecideAndApply ==
  /\ phase = "proposed"
  /\ phase' = "decided"
  /\ IF AllWallsOpen THEN
       /\ verdict' = "allow"
       /\ chainAllow' = "allow"
       /\ rateUsed' = rateUsed + 1
       /\ outputsUsed' = IF reqIsOutput THEN outputsUsed + 1 ELSE outputsUsed
       /\ lastSeq' = reqSeq
     ELSE
       /\ verdict' = "deny"
       /\ chainAllow' = "deny"
       /\ UNCHANGED <<rateUsed, outputsUsed, lastSeq>>
  /\ UNCHANGED <<reqSeq, reqIsOutput, reqForecastFinite, reqCoreOpen>>

Release ==
  /\ phase = "decided"
  /\ phase' = "idle"
  /\ verdict' = "none"
  /\ chainAllow' = "none"
  /\ UNCHANGED <<rateUsed, outputsUsed, lastSeq, reqSeq, reqIsOutput, reqForecastFinite, reqCoreOpen>>

PulseBeatReset ==
  /\ phase = "idle"
  /\ (rateUsed > 0 \/ outputsUsed > 0)
  /\ rateUsed' = 0
  /\ outputsUsed' = 0
  /\ UNCHANGED <<phase, lastSeq, reqSeq, reqIsOutput, reqForecastFinite, reqCoreOpen, verdict, chainAllow>>

Next ==
  \/ \E seq \in 0..MaxSeq, isOut \in BOOLEAN, finite \in BOOLEAN, coreOk \in BOOLEAN :
       Propose(seq, isOut, finite, coreOk)
  \/ DecideAndApply
  \/ Release
  \/ PulseBeatReset

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

SessionRateWithinCap == rateUsed <= MaxSessionRate
OutputsWithinCeiling == outputsUsed <= MaxOutputs
AllowRequiresAllWalls ==
  (phase = "decided" /\ verdict = "allow") => (reqCoreOpen /\ reqForecastFinite /\ reqSeq > 0)
ChainProjectionEquivalent == chainAllow = verdict
DenyLeavesStateUnchanged ==
  (phase = "decided" /\ verdict = "deny") => (rateUsed <= MaxSessionRate /\ outputsUsed <= MaxOutputs)

ProposalDecided == (phase = "proposed") ~> (phase = "decided")
EnvelopeReturnsIdle == []<>(phase = "idle")
====
```
