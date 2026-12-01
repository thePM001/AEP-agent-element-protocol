# PulseQueueBounds TLA+ Specification

Literate TLA+ module for Component 10 (`aep-base-node-pulse`) queue capacity, per-signer share fairness, replay digest rejection and beat release. Verified exhaustively by `aep-tla-verify` and TLC against sibling `PulseQueueBounds.cfg`.

```tla
---- MODULE PulseQueueBounds ----
\* Models the bounded pulse queue of aep-base-node-pulse:
\*   - total queued capsules <= CapCapsules
\*   - per-signer queued capsules <= CapCapsules \div SignerShareDivisor
\*   - no duplicate digest may be enqueued twice simultaneously
\*   - every queued capsule is released by a beat (ready or aged)
EXTENDS Naturals, FiniteSets

CONSTANTS
  Signers,
  Digests,
  CapCapsules,
  SignerShareDivisor

ASSUME
  /\ Signers # {}
  /\ IsFiniteSet(Signers)
  /\ Digests # {}
  /\ IsFiniteSet(Digests)
  /\ CapCapsules \in Nat
  /\ CapCapsules >= 2
  /\ SignerShareDivisor \in Nat
  /\ SignerShareDivisor >= 2

MaxSignerCapsules == CapCapsules \div SignerShareDivisor

VARIABLES
  owner,      \* [Digests -> Signers \cup {"none"}]
  state,      \* [Digests -> {"free", "queued", "released"}]
  lastDeny    \* {"none", "overflow", "signer_share", "duplicate"}

vars == <<owner, state, lastDeny>>

Queued == {d \in Digests : state[d] = "queued"}
QueuedBy(s) == {d \in Digests : state[d] = "queued" /\ owner[d] = s}

TypeOK ==
  /\ owner \in [Digests -> Signers \cup {"none"}]
  /\ state \in [Digests -> {"free", "queued", "released"}]
  /\ lastDeny \in {"none", "overflow", "signer_share", "duplicate"}

Init ==
  /\ owner = [d \in Digests |-> "none"]
  /\ state = [d \in Digests |-> "free"]
  /\ lastDeny = "none"

Enqueue(s, d) ==
  /\ s \in Signers
  /\ d \in Digests
  /\ IF state[d] = "queued" THEN
       /\ lastDeny' = "duplicate"
       /\ UNCHANGED <<owner, state>>
     ELSE IF state[d] = "free" /\ Cardinality(Queued) >= CapCapsules THEN
       /\ lastDeny' = "overflow"
       /\ UNCHANGED <<owner, state>>
     ELSE IF state[d] = "free" /\ Cardinality(QueuedBy(s)) >= MaxSignerCapsules THEN
       /\ lastDeny' = "signer_share"
       /\ UNCHANGED <<owner, state>>
     ELSE IF state[d] = "free" THEN
       /\ owner' = [owner EXCEPT ![d] = s]
       /\ state' = [state EXCEPT ![d] = "queued"]
       /\ lastDeny' = "none"
     ELSE
       FALSE

BeatRelease ==
  /\ Queued # {}
  /\ state' = [d \in Digests |-> IF state[d] = "queued" THEN "released" ELSE state[d]]
  /\ owner' = [d \in Digests |-> IF state[d] = "queued" THEN "none" ELSE owner[d]]
  /\ lastDeny' = "none"

Recycle(d) ==
  /\ d \in Digests
  /\ state[d] = "released"
  /\ state' = [state EXCEPT ![d] = "free"]
  /\ UNCHANGED <<owner, lastDeny>>

Next ==
  \/ \E s \in Signers, d \in Digests : Enqueue(s, d)
  \/ BeatRelease
  \/ \E d \in Digests : Recycle(d)

Spec == Init /\ [][Next]_vars /\ WF_vars(BeatRelease) /\ \A d \in Digests : WF_vars(Recycle(d))

QueueBounded == Cardinality(Queued) <= CapCapsules

SignerShareBounded ==
  \A s \in Signers : Cardinality(QueuedBy(s)) <= MaxSignerCapsules

QueuedHasOwner ==
  \A d \in Digests : state[d] = "queued" => owner[d] \in Signers

QueuedEventuallyReleased ==
  \A d \in Digests : (state[d] = "queued") ~> (state[d] = "released")

QueueReturnsEmpty == []<>(Queued = {})
====
```
