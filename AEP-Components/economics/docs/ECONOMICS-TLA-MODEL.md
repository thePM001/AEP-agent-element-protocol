# Economics Governance TLA+ Formal Safety Model

The canonical TLA+ specification for Component 14 (**Economics**) lives at `AEP-Components/tla/specs/EconomicsGovernance.tla.md` with TLC configuration `AEP-Components/tla/specs/EconomicsGovernance.cfg` (`CHECK_DEADLOCK TRUE`).

## Proven Safety Invariants

- **HardCapNeverExceeded**: `spent + reserved + verifiedAmt <= Cap` holds across all concurrent budget reservation, settlement, release and x402 verification or settlement interleavings.
- **CausalSettlementRequiresVerify**: x402 settlement executes only after a matching `VerifyX402` transition satisfies the dynAEP causal parent constraint.
- **NoNonceReplayAcrossRestart**: consumed x402 nonces are durably retained across `Restart` transitions and never re-authorized.
- **EverySpendAndPaymentAudited**: `auditCount = settledCount` enforces exact conservation so every committed budget charge or x402 payment emits a canonical Evidence Ledger Strand A entry.
- **NoUnscannedFacilitatorEgress**: facilitator settlement transitions remain guarded by `scannerClean = TRUE` (Scanners + `aep-egress-address`).

## Proven Liveness Properties and Mutation Coverage

- **ReservationResolves** and **VerifiedPaymentResolves** hold under weak fairness (`WF_vars(ReleaseBudget)` and `WF_vars(SettleX402)`).
- Verified under `AEP_TLA_PROFILE=strict` (`4125` states generated, `840` distinct states, depth `15`, zero violations) alongside two negative mutants (`EconomicsReserveOverCap` and `EconomicsSettleWithoutAudit`) in `AEP-Components/tla/tests/model_check.rs`.
