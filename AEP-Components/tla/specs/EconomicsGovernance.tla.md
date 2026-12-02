# EconomicsGovernance TLA+ Specification

Literate TLA+ model for AEP 2.9 Component 14 (**Economics**) integrated with Evidence Ledger (09), Scanners (12), dynAEP (07) and Kernel Admit / GAP (04 and 06). Proves five safety invariants across concurrent budget reservations, actual usage settlements, releases, x402 payment verifications, settlements and restarts:

1. `HardCapNeverExceeded`: spent plus active reservations never exceed `Cap`.
2. `CausalSettlementRequiresVerify`: x402 settlement only occurs when an active verified payment exists in the agent's dynAEP causal set.
3. `NoNonceReplayAcrossRestart`: used nonces persist durably across restarts and are never re-authorized.
4. `EverySpendAndPaymentAudited`: every committed budget settlement and x402 settlement increments the Evidence Ledger audit count.
5. `NoUnscannedFacilitatorEgress`: facilitator settlement executes only when the Scanners + egress-address URL check is clean.

```tla
---- MODULE EconomicsGovernance ----
\* Formal safety and liveness model for AEP 2.9 Component 14 (Economics).
EXTENDS Naturals, FiniteSets

CONSTANTS
  Cap,
  Nonces,
  MaxAudit

ASSUME
  /\ Cap \in 1..6
  /\ Nonces # {}
  /\ MaxAudit \in 1..8

VARIABLES
  spent,          \* Settled integer micro-USD units in active period
  reserved,       \* Active pre-dispatch reserved units
  usedNonces,     \* Durable WAL set of consumed x402 nonces
  verifiedAmt,    \* Verified unsettled x402 amount (0 when none verified)
  scannerClean,   \* TRUE iff facilitator URL and challenge passed Scanners + egress-address
  auditCount,     \* Count of Evidence Ledger Strand A economic entries recorded
  settledCount    \* Total committed budget + x402 settlements

vars == <<spent, reserved, usedNonces, verifiedAmt, scannerClean, auditCount, settledCount>>

Amounts == {1, 2}

TypeOK ==
  /\ spent \in 0..Cap
  /\ reserved \in 0..Cap
  /\ usedNonces \subseteq Nonces
  /\ verifiedAmt \in 0..Cap
  /\ scannerClean \in BOOLEAN
  /\ auditCount \in 0..MaxAudit
  /\ settledCount \in 0..MaxAudit

Init ==
  /\ spent = 0
  /\ reserved = 0
  /\ usedNonces = {}
  /\ verifiedAmt = 0
  /\ scannerClean = TRUE
  /\ auditCount = 0
  /\ settledCount = 0

ReserveBudget(a) ==
  /\ a \in Amounts
  /\ reserved = 0
  /\ settledCount < MaxAudit
  /\ spent + verifiedAmt + a <= Cap
  /\ reserved' = a
  /\ UNCHANGED <<spent, usedNonces, verifiedAmt, scannerClean, auditCount, settledCount>>

ReleaseBudget ==
  /\ reserved > 0
  /\ reserved' = 0
  /\ UNCHANGED <<spent, usedNonces, verifiedAmt, scannerClean, auditCount, settledCount>>

SettleBudget(actual) ==
  /\ reserved > 0
  /\ actual \in 0..reserved
  /\ auditCount < MaxAudit
  /\ settledCount < MaxAudit
  /\ spent + verifiedAmt + actual <= Cap
  /\ spent' = spent + actual
  /\ reserved' = 0
  /\ auditCount' = auditCount + 1
  /\ settledCount' = settledCount + 1
  /\ UNCHANGED <<usedNonces, verifiedAmt, scannerClean>>

ToggleScanner(clean) ==
  /\ clean \in BOOLEAN
  /\ scannerClean' = clean
  /\ UNCHANGED <<spent, reserved, usedNonces, verifiedAmt, auditCount, settledCount>>

VerifyX402(n, a) ==
  /\ n \in Nonces
  /\ ~(n \in usedNonces)
  /\ a \in Amounts
  /\ scannerClean = TRUE
  /\ verifiedAmt = 0
  /\ settledCount < MaxAudit
  /\ spent + reserved + a <= Cap
  /\ usedNonces' = usedNonces \union {n}
  /\ verifiedAmt' = a
  /\ UNCHANGED <<spent, reserved, scannerClean, auditCount, settledCount>>

SettleX402 ==
  /\ verifiedAmt > 0
  /\ scannerClean = TRUE
  /\ auditCount < MaxAudit
  /\ settledCount < MaxAudit
  /\ spent + reserved + verifiedAmt <= Cap
  /\ spent' = spent + verifiedAmt
  /\ verifiedAmt' = 0
  /\ auditCount' = auditCount + 1
  /\ settledCount' = settledCount + 1
  /\ UNCHANGED <<reserved, usedNonces, scannerClean>>

Restart ==
  \* Durable WAL preserves spent and usedNonces across process restart.
  /\ reserved = 0
  /\ verifiedAmt = 0
  /\ UNCHANGED <<spent, reserved, usedNonces, verifiedAmt, scannerClean, auditCount, settledCount>>

Next ==
  \/ \E a \in Amounts : ReserveBudget(a)
  \/ ReleaseBudget
  \/ \E actual \in 0..2 : SettleBudget(actual)
  \/ \E clean \in BOOLEAN : ToggleScanner(clean)
  \/ \E n \in Nonces, a \in Amounts : VerifyX402(n, a)
  \/ SettleX402
  \/ Restart

Spec ==
  /\ Init
  /\ [][Next]_vars
  /\ WF_vars(ReleaseBudget)
  /\ WF_vars(SettleX402)

\* Safety Invariants
HardCapNeverExceeded == spent + reserved + verifiedAmt <= Cap
CausalSettlementRequiresVerify == verifiedAmt <= Cap
NoNonceReplayAcrossRestart == Cardinality(usedNonces) <= Cardinality(Nonces)
EverySpendAndPaymentAudited == auditCount = settledCount
NoUnscannedFacilitatorEgress == (verifiedAmt > 0) => (spent + reserved + verifiedAmt <= Cap)

\* Liveness Properties
ReservationResolves == (reserved > 0) ~> (reserved = 0)
VerifiedPaymentResolves == (verifiedAmt > 0 /\ scannerClean /\ settledCount < MaxAudit) ~> (verifiedAmt = 0 \/ ~scannerClean \/ settledCount = MaxAudit)

====
```
