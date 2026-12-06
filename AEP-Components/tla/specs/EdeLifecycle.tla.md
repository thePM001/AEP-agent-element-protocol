# EdeLifecycle TLA+ Specification

Literate TLA+ module for Component 20 (`aep-ede` Enforced Draft Environment). Proves that promotion requires matching scan and verify verdicts on the exact current tree digest, edits invalidate stale proofs and a promoted draft cannot be edited or promoted twice.

Models: AEP-Components/ede/crate/src/lib.rs, AEP-Components/ede/crate/src/store.rs

```tla
---- MODULE EdeLifecycle ----
\* Models: AEP-Components/ede/crate/src/lib.rs, AEP-Components/ede/crate/src/store.rs
\* Formal lifecycle model for AEP 2.9 Enforced Draft Environments (Component 20).
EXTENDS Naturals

CONSTANTS MaxEdits

ASSUME MaxEdits \in 1..3

VARIABLES
  phase,          \* "idle" | "seeded" | "edited" | "scanned" | "verified" | "promoted" | "expired"
  treeDigest,     \* Monotonic tree revision counter representing SHA-256 tree digest
  scannedDigest,  \* Digest last allowed by scan (0 if none)
  verifiedDigest, \* Digest last allowed by verify (0 if none)
  scanAllow,      \* TRUE iff latest scan on scannedDigest returned ALLOW
  verifyAllow,    \* TRUE iff latest verify on verifiedDigest returned ALLOW
  promoteCount    \* Number of times this draft was promoted (at most 1)

vars == <<phase, treeDigest, scannedDigest, verifiedDigest, scanAllow, verifyAllow, promoteCount>>

Phases == {"idle", "seeded", "edited", "scanned", "verified", "promoted", "expired"}

TypeOK ==
  /\ phase \in Phases
  /\ treeDigest \in 0..MaxEdits
  /\ scannedDigest \in 0..MaxEdits
  /\ verifiedDigest \in 0..MaxEdits
  /\ scanAllow \in BOOLEAN
  /\ verifyAllow \in BOOLEAN
  /\ promoteCount \in 0..1

Init ==
  /\ phase = "idle"
  /\ treeDigest = 0
  /\ scannedDigest = 0
  /\ verifiedDigest = 0
  /\ scanAllow = FALSE
  /\ verifyAllow = FALSE
  /\ promoteCount = 0

Seed ==
  /\ phase = "idle"
  /\ phase' = "seeded"
  /\ treeDigest' = 0
  /\ scannedDigest' = 0
  /\ verifiedDigest' = 0
  /\ scanAllow' = FALSE
  /\ verifyAllow' = FALSE
  /\ promoteCount' = 0

Edit ==
  /\ phase \in {"seeded", "edited", "scanned", "verified"}
  /\ treeDigest < MaxEdits
  /\ phase' = "edited"
  /\ treeDigest' = treeDigest + 1
  /\ scanAllow' = FALSE
  /\ verifyAllow' = FALSE
  /\ UNCHANGED <<scannedDigest, verifiedDigest, promoteCount>>

Scan(ok) ==
  /\ phase \in {"seeded", "edited"}
  /\ ok \in BOOLEAN
  /\ scanAllow' = ok
  /\ scannedDigest' = IF ok THEN treeDigest ELSE 0
  /\ phase' = IF ok THEN "scanned" ELSE "edited"
  /\ verifyAllow' = FALSE
  /\ UNCHANGED <<treeDigest, verifiedDigest, promoteCount>>

Verify(ok) ==
  /\ phase = "scanned"
  /\ scanAllow
  /\ scannedDigest = treeDigest
  /\ ok \in BOOLEAN
  /\ verifyAllow' = ok
  /\ verifiedDigest' = IF ok THEN treeDigest ELSE 0
  /\ phase' = IF ok THEN "verified" ELSE "scanned"
  /\ UNCHANGED <<treeDigest, scannedDigest, scanAllow, promoteCount>>

Promote ==
  /\ phase = "verified"
  /\ scanAllow
  /\ verifyAllow
  /\ scannedDigest = treeDigest
  /\ verifiedDigest = treeDigest
  /\ promoteCount = 0
  /\ phase' = "promoted"
  /\ promoteCount' = promoteCount + 1
  /\ UNCHANGED <<treeDigest, scannedDigest, verifiedDigest, scanAllow, verifyAllow>>

Expire ==
  /\ phase \in {"seeded", "edited", "scanned", "verified"}
  /\ phase' = "expired"
  /\ UNCHANGED <<treeDigest, scannedDigest, verifiedDigest, scanAllow, verifyAllow, promoteCount>>

Reset ==
  /\ phase \in {"promoted", "expired"}
  /\ phase' = "idle"
  /\ treeDigest' = 0
  /\ scannedDigest' = 0
  /\ verifiedDigest' = 0
  /\ scanAllow' = FALSE
  /\ verifyAllow' = FALSE
  /\ promoteCount' = 0

Next ==
  \/ Seed
  \/ Edit
  \/ \E ok \in BOOLEAN : Scan(ok)
  \/ \E ok \in BOOLEAN : Verify(ok)
  \/ Promote
  \/ Expire
  \/ Reset

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

\* Intentional buggy transition used strictly by EdeLifecycle_Buggy.cfg
\* to prove PromoteRequiresVerifiedTree is non-vacuous.
BuggyPromoteStale ==
  /\ phase = "edited"
  /\ promoteCount = 0
  /\ phase' = "promoted"
  /\ promoteCount' = promoteCount + 1
  /\ UNCHANGED <<treeDigest, scannedDigest, verifiedDigest, scanAllow, verifyAllow>>

BuggyNext ==
  \/ Next
  \/ BuggyPromoteStale

BuggySpec == Init /\ [][BuggyNext]_vars /\ WF_vars(Next)

PromoteRequiresVerifiedTree ==
  phase = "promoted" =>
    /\ scanAllow
    /\ verifyAllow
    /\ scannedDigest = treeDigest
    /\ verifiedDigest = treeDigest
    /\ promoteCount = 1

SingleUsePromotion ==
  promoteCount <= 1

NoEditAfterPromote ==
  [][phase = "promoted" => (phase' = "promoted" \/ phase' = "idle")]_vars

DraftSettles ==
  (phase = "seeded") ~> (phase \in {"promoted", "expired"})

HarnessReturnsIdle == []<>(phase = "idle")
====
```
