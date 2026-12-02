# PulseQueueBounds TLA+ Specification

Literate TLA+ module for Component 10 (`aep-base-node-pulse`) queue capsule capacity, byte capacity, per-signer half-share fairness, replay digest rejection and beat release. Verified exhaustively by `aep-tla-verify` and TLC against sibling `PulseQueueBounds.cfg`.

```tla
---- MODULE PulseQueueBounds ----
\* Models the bounded pulse queue of aep-base-node-pulse:
\*   - total queued capsules <= CapCapsules
\*   - total queued bytes <= CapBytes
\*   - per-signer queued capsules <= CapCapsules \div SignerShareDivisor
\*   - per-signer queued bytes <= CapBytes \div SignerShareDivisor
\*   - no duplicate digest may be enqueued twice simultaneously
\*   - every queued capsule is released by a beat (ready or aged)
EXTENDS Naturals, FiniteSets

CONSTANTS
  Signers,
  Digests,
  CapCapsules,
  CapBytes,
  SignerShareDivisor

ASSUME
  /\ Signers # {}
  /\ IsFiniteSet(Signers)
  /\ Digests # {}
  /\ IsFiniteSet(Digests)
  /\ CapCapsules \in Nat
  /\ CapCapsules >= 2
  /\ CapBytes \in Nat
  /\ CapBytes >= 2
  /\ SignerShareDivisor \in Nat
  /\ SignerShareDivisor >= 2

MaxSignerCapsules == CapCapsules \div SignerShareDivisor
MaxSignerBytes == CapBytes \div SignerShareDivisor

VARIABLES
  owner,      \* [Digests -> Signers \cup {"none"}]
  state,      \* [Digests -> {"free", "queued", "released"}]
  qbytes,     \* [Digests -> 0..CapBytes]
  lastDeny    \* {"none", "overflow", "overflow_bytes", "signer_share", "signer_share_bytes", "duplicate"}

vars == <<owner, state, qbytes, lastDeny>>

Queued == {d \in Digests : state[d] = "queued"}
QueuedBy(s) == {d \in Digests : state[d] = "queued" /\ owner[d] = s}

RECURSIVE SumBytes(_)
SumBytes(S) ==
  IF S = {} THEN 0
  ELSE LET d == CHOOSE x \in S : TRUE
       IN qbytes[d] + SumBytes(S \ {d})

TotalBytes == SumBytes(Queued)
SignerBytes(s) == SumBytes(QueuedBy(s))

TypeOK ==
  /\ owner \in [Digests -> Signers \cup {"none"}]
  /\ state \in [Digests -> {"free", "queued", "released"}]
  /\ qbytes \in [Digests -> 0..CapBytes]
  /\ lastDeny \in {"none", "overflow", "overflow_bytes", "signer_share", "signer_share_bytes", "duplicate"}

Init ==
  /\ owner = [d \in Digests |-> "none"]
  /\ state = [d \in Digests |-> "free"]
  /\ qbytes = [d \in Digests |-> 0]
  /\ lastDeny = "none"

Enqueue(s, d, sz) ==
  /\ s \in Signers
  /\ d \in Digests
  /\ sz \in 1..CapBytes
  /\ IF state[d] = "queued" THEN
       /\ lastDeny' = "duplicate"
       /\ UNCHANGED <<owner, state, qbytes>>
     ELSE IF state[d] = "free" /\ Cardinality(Queued) >= CapCapsules THEN
       /\ lastDeny' = "overflow"
       /\ UNCHANGED <<owner, state, qbytes>>
     ELSE IF state[d] = "free" /\ TotalBytes + sz > CapBytes THEN
       /\ lastDeny' = "overflow_bytes"
       /\ UNCHANGED <<owner, state, qbytes>>
     ELSE IF state[d] = "free" /\ Cardinality(QueuedBy(s)) >= MaxSignerCapsules THEN
       /\ lastDeny' = "signer_share"
       /\ UNCHANGED <<owner, state, qbytes>>
     ELSE IF state[d] = "free" /\ SignerBytes(s) + sz > MaxSignerBytes THEN
       /\ lastDeny' = "signer_share_bytes"
       /\ UNCHANGED <<owner, state, qbytes>>
     ELSE IF state[d] = "free" THEN
       /\ owner' = [owner EXCEPT ![d] = s]
       /\ state' = [state EXCEPT ![d] = "queued"]
       /\ qbytes' = [qbytes EXCEPT ![d] = sz]
       /\ lastDeny' = "none"
     ELSE
       FALSE

BeatRelease ==
  /\ Queued # {}
  /\ state' = [d \in Digests |-> IF state[d] = "queued" THEN "released" ELSE state[d]]
  /\ owner' = [d \in Digests |-> IF state[d] = "queued" THEN "none" ELSE owner[d]]
  /\ qbytes' = [d \in Digests |-> IF state[d] = "queued" THEN 0 ELSE qbytes[d]]
  /\ lastDeny' = "none"

Recycle(d) ==
  /\ d \in Digests
  /\ state[d] = "released"
  /\ state' = [state EXCEPT ![d] = "free"]
  /\ UNCHANGED <<owner, qbytes, lastDeny>>

Next ==
  \/ \E s \in Signers, d \in Digests, sz \in 1..CapBytes : Enqueue(s, d, sz)
  \/ BeatRelease
  \/ \E d \in Digests : Recycle(d)

Spec == Init /\ [][Next]_vars /\ WF_vars(BeatRelease) /\ \A d \in Digests : WF_vars(Recycle(d))

QueueBounded == Cardinality(Queued) <= CapCapsules

BytesBounded == TotalBytes <= CapBytes

SignerShareBounded ==
  \A s \in Signers : Cardinality(QueuedBy(s)) <= MaxSignerCapsules

SignerBytesBounded ==
  \A s \in Signers : SignerBytes(s) <= MaxSignerBytes

QueuedHasOwner ==
  \A d \in Digests : state[d] = "queued" => owner[d] \in Signers

QueuedEventuallyReleased ==
  \A d \in Digests : (state[d] = "queued") ~> (state[d] = "released")

QueueReturnsEmpty == []<>(Queued = {})
====
```
