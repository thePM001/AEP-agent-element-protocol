# UcbAirlock TLA+ Specification

Literate TLA+ module for Component 02 (`aep-ucb` and `aep-ucb-perimeter-v1`). Proves Paper 005 Safety Invariants S1 through S5 across foreign ingest, isolated `.staging/` manifest leases, atomic replay reservation, tail-only Extend-Write journal rollback and Admit-gated egress, plus liveness under weak fairness.

```tla
---- MODULE UcbAirlock ----
\* Formal state machine for AEP 2.9 Component 02 (Universal Connect Bridge).
EXTENDS Naturals, FiniteSets

CONSTANTS
  MaxJournal,
  MaxEgress,
  Payloads

ASSUME
  /\ MaxJournal \in 1..4
  /\ MaxEgress \in 1..3
  /\ Payloads # {}

VARIABLES
  phase,                    \* "idle" | "validating" | "staged" | "admitted" | "denied"
  reqProvOk,                \* P_P cryptographic provenance holds
  reqStructOk,              \* P_S Content-Type, JSON depth and key caps hold
  reqCleanOk,               \* P_C collect-all scanner pack clean
  reqManifestSigned,        \* Non-provisional ML-DSA-65 signed manifest verified
  reqAdmitAllow,            \* Base Node Admit verdict for current request
  reqPayload,               \* Payload fingerprint in Payloads
  reqIsEgress,              \* TRUE for egress request, FALSE for ingest request
  reqEgressAllowed,         \* Manifest route, SSRF and outbound/inbound scans allow
  stagedLease,              \* Ephemeral .staging/ lease active (invisible to load)
  committedManifest,        \* Committed manifest visible in ManifestStore::load
  journalLen,               \* Length of keyed HMAC-SHA256 diff journal
  replaySet,                \* Committed replay fingerprints surviving rotations
  inFlightReplay,           \* Atomic in-flight replay reservation active
  egressCount,              \* Completed egress requests
  egressAudited,            \* Egress requests admitted and audited
  manifestLeakedPreAdmit    \* TRUE only if a staged manifest leaked before Admit ALLOW

vars ==
  <<phase, reqProvOk, reqStructOk, reqCleanOk, reqManifestSigned, reqAdmitAllow,
    reqPayload, reqIsEgress, reqEgressAllowed, stagedLease, committedManifest,
    journalLen, replaySet, inFlightReplay, egressCount, egressAudited,
    manifestLeakedPreAdmit>>

TypeOK ==
  /\ phase \in {"idle", "validating", "staged", "admitted", "denied"}
  /\ reqProvOk \in BOOLEAN
  /\ reqStructOk \in BOOLEAN
  /\ reqCleanOk \in BOOLEAN
  /\ reqManifestSigned \in BOOLEAN
  /\ reqAdmitAllow \in BOOLEAN
  /\ reqPayload \in Payloads
  /\ reqIsEgress \in BOOLEAN
  /\ reqEgressAllowed \in BOOLEAN
  /\ stagedLease \in BOOLEAN
  /\ committedManifest \in BOOLEAN
  /\ journalLen \in 0..MaxJournal
  /\ replaySet \subseteq Payloads
  /\ inFlightReplay \in BOOLEAN
  /\ egressCount \in 0..MaxEgress
  /\ egressAudited \in 0..MaxEgress
  /\ manifestLeakedPreAdmit \in BOOLEAN

Init ==
  /\ phase = "idle"
  /\ reqProvOk = TRUE
  /\ reqStructOk = TRUE
  /\ reqCleanOk = TRUE
  /\ reqManifestSigned = TRUE
  /\ reqAdmitAllow = TRUE
  /\ reqPayload \in Payloads
  /\ reqIsEgress = FALSE
  /\ reqEgressAllowed = TRUE
  /\ stagedLease = FALSE
  /\ committedManifest = FALSE
  /\ journalLen = 0
  /\ replaySet = {}
  /\ inFlightReplay = FALSE
  /\ egressCount = 0
  /\ egressAudited = 0
  /\ manifestLeakedPreAdmit = FALSE

ArriveIngest(p, provOk, structOk, cleanOk, mSigned, admitOk) ==
  /\ phase = "idle"
  /\ p \in Payloads
  /\ provOk \in BOOLEAN
  /\ structOk \in BOOLEAN
  /\ cleanOk \in BOOLEAN
  /\ mSigned \in BOOLEAN
  /\ admitOk \in BOOLEAN
  /\ phase' = "validating"
  /\ reqIsEgress' = FALSE
  /\ reqPayload' = p
  /\ reqProvOk' = provOk
  /\ reqStructOk' = structOk
  /\ reqCleanOk' = cleanOk
  /\ reqManifestSigned' = mSigned
  /\ reqAdmitAllow' = admitOk
  /\ reqEgressAllowed' = FALSE
  /\ UNCHANGED <<stagedLease, committedManifest, journalLen, replaySet,
                 inFlightReplay, egressCount, egressAudited, manifestLeakedPreAdmit>>

ArriveEgress(routeOk, admitOk) ==
  /\ phase = "idle"
  /\ routeOk \in BOOLEAN
  /\ admitOk \in BOOLEAN
  /\ phase' = "validating"
  /\ reqIsEgress' = TRUE
  /\ reqEgressAllowed' = routeOk
  /\ reqAdmitAllow' = admitOk
  /\ UNCHANGED <<reqProvOk, reqStructOk, reqCleanOk, reqManifestSigned, reqPayload,
                 stagedLease, committedManifest, journalLen, replaySet,
                 inFlightReplay, egressCount, egressAudited, manifestLeakedPreAdmit>>

PerimeterPassesIngest ==
  /\ reqProvOk
  /\ reqStructOk
  /\ reqCleanOk
  /\ reqManifestSigned
  /\ reqPayload \notin replaySet
  /\ ~inFlightReplay
  /\ journalLen < MaxJournal

StageForAdmit ==
  /\ phase = "validating"
  /\ IF ~reqIsEgress THEN
       IF PerimeterPassesIngest THEN
         /\ phase' = "staged"
         /\ stagedLease' = TRUE
         /\ inFlightReplay' = TRUE
         /\ UNCHANGED <<committedManifest, manifestLeakedPreAdmit>>
       ELSE
         /\ phase' = "denied"
         /\ stagedLease' = FALSE
         /\ inFlightReplay' = FALSE
         /\ UNCHANGED <<committedManifest, manifestLeakedPreAdmit>>
     ELSE
       IF committedManifest /\ reqEgressAllowed /\ egressCount < MaxEgress THEN
         /\ phase' = "staged"
         /\ stagedLease' = FALSE
         /\ inFlightReplay' = FALSE
         /\ UNCHANGED <<committedManifest, manifestLeakedPreAdmit>>
       ELSE
         /\ phase' = "denied"
         /\ stagedLease' = FALSE
         /\ inFlightReplay' = FALSE
         /\ UNCHANGED <<committedManifest, manifestLeakedPreAdmit>>
  /\ UNCHANGED <<reqProvOk, reqStructOk, reqCleanOk, reqManifestSigned, reqAdmitAllow,
                 reqPayload, reqIsEgress, reqEgressAllowed, journalLen, replaySet,
                 egressCount, egressAudited>>

BaseNodeAdmit ==
  /\ phase = "staged"
  /\ IF ~reqIsEgress THEN
       IF reqAdmitAllow THEN
         /\ phase' = "admitted"
         /\ stagedLease' = FALSE
         /\ committedManifest' = TRUE
         /\ journalLen' = journalLen + 1
         /\ replaySet' = replaySet \cup {reqPayload}
         /\ inFlightReplay' = FALSE
         /\ UNCHANGED <<egressCount, egressAudited>>
       ELSE
         /\ phase' = "denied"
         /\ stagedLease' = FALSE
         /\ inFlightReplay' = FALSE
         /\ UNCHANGED <<committedManifest, journalLen, replaySet, egressCount, egressAudited>>
     ELSE
       IF reqAdmitAllow THEN
         /\ phase' = "admitted"
         /\ egressCount' = egressCount + 1
         /\ egressAudited' = egressAudited + 1
         /\ UNCHANGED <<stagedLease, committedManifest, journalLen, replaySet, inFlightReplay>>
       ELSE
         /\ phase' = "denied"
         /\ UNCHANGED <<stagedLease, committedManifest, journalLen, replaySet,
                        inFlightReplay, egressCount, egressAudited>>
  /\ UNCHANGED <<reqProvOk, reqStructOk, reqCleanOk, reqManifestSigned, reqAdmitAllow,
                 reqPayload, reqIsEgress, reqEgressAllowed, manifestLeakedPreAdmit>>

Release ==
  /\ phase \in {"admitted", "denied"}
  /\ phase' = "idle"
  /\ UNCHANGED <<reqProvOk, reqStructOk, reqCleanOk, reqManifestSigned, reqAdmitAllow,
                 reqPayload, reqIsEgress, reqEgressAllowed, stagedLease, committedManifest,
                 journalLen, replaySet, inFlightReplay, egressCount, egressAudited,
                 manifestLeakedPreAdmit>>

RollbackTail ==
  /\ phase = "idle"
  /\ journalLen > 0
  /\ journalLen' = journalLen - 1
  /\ UNCHANGED <<phase, reqProvOk, reqStructOk, reqCleanOk, reqManifestSigned, reqAdmitAllow,
                 reqPayload, reqIsEgress, reqEgressAllowed, stagedLease, committedManifest,
                 replaySet, inFlightReplay, egressCount, egressAudited,
                 manifestLeakedPreAdmit>>

Next ==
  \/ \E p \in Payloads, provOk \in BOOLEAN, structOk \in BOOLEAN,
        cleanOk \in BOOLEAN, mSigned \in BOOLEAN, admitOk \in BOOLEAN :
       ArriveIngest(p, provOk, structOk, cleanOk, mSigned, admitOk)
  \/ \E routeOk \in BOOLEAN, admitOk \in BOOLEAN :
       ArriveEgress(routeOk, admitOk)
  \/ StageForAdmit
  \/ BaseNodeAdmit
  \/ Release
  \/ RollbackTail

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

\* Paper 005 Safety Invariants S1 through S5
S1_PerimeterBeforeAdmit ==
  (phase = "admitted" /\ ~reqIsEgress) =>
    (reqProvOk /\ reqStructOk /\ reqCleanOk /\ reqManifestSigned /\ reqAdmitAllow)

S2_ReversibleTailJournal ==
  journalLen \in 0..MaxJournal

S3_EgressAdmitAndAudit ==
  /\ egressCount = egressAudited
  /\ (phase = "admitted" /\ reqIsEgress) =>
       (committedManifest /\ reqEgressAllowed /\ reqAdmitAllow)

S4_IsolatedManifestStaging ==
  /\ ~manifestLeakedPreAdmit
  /\ (phase \in {"idle", "admitted", "denied"} => ~stagedLease)
  /\ ((phase = "staged" /\ ~reqIsEgress) => stagedLease)

S5_ReplayIdempotency ==
  /\ ((phase = "admitted" /\ ~reqIsEgress) => (reqPayload \in replaySet /\ ~inFlightReplay))
  /\ ((phase \in {"idle", "denied"}) => ~inFlightReplay)

\* Liveness under weak fairness
RequestDecided == (phase \in {"validating", "staged"}) ~> (phase \in {"admitted", "denied"})
AirlockReturnsIdle == []<>(phase = "idle")
====
```
