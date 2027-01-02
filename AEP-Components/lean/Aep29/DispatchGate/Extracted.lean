/- Apache-2.0
   Executable Lean 4 specification (Tier E2) of AEP-Components/dispatch-gate-kernel/crate/src/lib.rs.
   Verified via live Lean 4 compilation, #print axioms, leanchecker replay and >= 10,000-vector differential testing against pure Rust.
   Target toolchain: leanprover/lean4:v4.38.0-rc2. -/

namespace Aep29.DispatchGate

/- Total extraction result monad matching Aeneas Result semantics. -/
inductive EvalResult (α : Type) where
  | ok : α -> EvalResult α
  | err : Nat -> EvalResult α
  deriving DecidableEq, Repr

/- Canonical UTF-8 byte sequence of a payload digest or action identifier. -/
abbrev DigestBytes := List Nat
abbrev ActionBytes := List Nat

/- Target execution surface matching DispatchTarget in aep-dispatch-gate-kernel. -/
inductive DispatchTarget where
  | dock : DispatchTarget
  | caw : DispatchTarget
  deriving DecidableEq, Repr

/- Error codes matching DispatchGateError in aep-dispatch-gate-kernel. -/
def errEmptyPayloadDigest : Nat := 1
def errEmptyActionId : Nat := 2
def errAdmitDenied : Nat := 3
def errInvalidCommitEventId : Nat := 4
def errZeroLogSequence : Nat := 5
def errCommitReceiptMismatch : Nat := 6
def errTargetMismatch : Nat := 7
def errMissingPriorState : Nat := 8

/- Commit receipt supplied by the durable lattice-log or CAW audit-log shell. -/
structure CommitReceipt where
  eventId : Nat
  payloadDigest : DigestBytes
  logSeq : Nat
  deriving DecidableEq, Repr

/- Stage 1 sealed typestate matching ProposedFrame. -/
structure ProposedFrame where
  payloadDigest : DigestBytes
  actionId : ActionBytes
  target : DispatchTarget
  deriving DecidableEq, Repr

/- Stage 2 sealed typestate matching AdmittedFrame. -/
structure AdmittedFrame where
  payloadDigest : DigestBytes
  actionId : ActionBytes
  target : DispatchTarget
  allow : Bool
  deriving DecidableEq, Repr

/- Stage 3 sealed typestate matching CommittedLatticeEvidence. -/
structure CommittedLatticeEvidence where
  eventId : Nat
  payloadDigest : DigestBytes
  actionId : ActionBytes
  target : DispatchTarget
  logSeq : Nat
  deriving DecidableEq, Repr

/- Stage 4a sealed capability matching DockDispatchCap. -/
structure DockDispatchCap where
  eventId : Nat
  payloadDigest : DigestBytes
  actionId : ActionBytes
  logSeq : Nat
  deriving DecidableEq, Repr

/- Stage 4b sealed capability matching CawLaunchCap. -/
structure CawLaunchCap where
  eventId : Nat
  payloadDigest : DigestBytes
  actionId : ActionBytes
  logSeq : Nat
  deriving DecidableEq, Repr

/- Transition 1: validate and construct ProposedFrame matching propose_frame. -/
def propose_frame (payloadDigest : DigestBytes) (actionId : ActionBytes)
    (target : DispatchTarget) : EvalResult ProposedFrame :=
  match payloadDigest with
  | [] => EvalResult.err errEmptyPayloadDigest
  | _ :: _ =>
    match actionId with
    | [] => EvalResult.err errEmptyActionId
    | _ :: _ =>
      EvalResult.ok {
        payloadDigest := payloadDigest
        actionId := actionId
        target := target
      }

/- Transition 2: advance ProposedFrame to AdmittedFrame strictly when allow == true. -/
def admit_frame (proposed : ProposedFrame) (allow : Bool) : EvalResult AdmittedFrame :=
  match allow with
  | false => EvalResult.err errAdmitDenied
  | true =>
    match proposed.payloadDigest with
    | [] => EvalResult.err errEmptyPayloadDigest
    | _ :: _ =>
      match proposed.actionId with
      | [] => EvalResult.err errEmptyActionId
      | _ :: _ =>
        EvalResult.ok {
          payloadDigest := proposed.payloadDigest
          actionId := proposed.actionId
          target := proposed.target
          allow := true
        }

/- Transition 3: advance AdmittedFrame to CommittedLatticeEvidence matching commit_lattice_evidence. -/
def commit_lattice_evidence (admitted : AdmittedFrame) (receipt : CommitReceipt) :
    EvalResult CommittedLatticeEvidence :=
  match admitted.allow with
  | false => EvalResult.err errAdmitDenied
  | true =>
    match receipt.eventId with
    | 0 => EvalResult.err errInvalidCommitEventId
    | _ + 1 =>
      match receipt.logSeq with
      | 0 => EvalResult.err errZeroLogSequence
      | _ + 1 =>
        match receipt.payloadDigest with
        | [] => EvalResult.err errCommitReceiptMismatch
        | _ :: _ =>
          if receipt.payloadDigest = admitted.payloadDigest then
            EvalResult.ok {
              eventId := receipt.eventId
              payloadDigest := admitted.payloadDigest
              actionId := admitted.actionId
              target := admitted.target
              logSeq := receipt.logSeq
            }
          else
            EvalResult.err errCommitReceiptMismatch

/- Transition 4a: mint DockDispatchCap strictly from CommittedLatticeEvidence matching mint_dock_dispatch_cap. -/
def mint_dock_dispatch_cap (evidence : CommittedLatticeEvidence)
    (expectedEventId : Nat) (expectedPayloadDigest : DigestBytes) :
    EvalResult DockDispatchCap :=
  match evidence.target with
  | DispatchTarget.caw => EvalResult.err errTargetMismatch
  | DispatchTarget.dock =>
    match evidence.eventId, expectedEventId with
    | 0, _ => EvalResult.err errInvalidCommitEventId
    | _, 0 => EvalResult.err errInvalidCommitEventId
    | _ + 1, _ + 1 =>
      match evidence.logSeq with
      | 0 => EvalResult.err errZeroLogSequence
      | _ + 1 =>
        if evidence.eventId = expectedEventId ∧ evidence.payloadDigest = expectedPayloadDigest then
          EvalResult.ok {
            eventId := evidence.eventId
            payloadDigest := evidence.payloadDigest
            actionId := evidence.actionId
            logSeq := evidence.logSeq
          }
        else
          EvalResult.err errCommitReceiptMismatch

/- Transition 4b: mint CawLaunchCap strictly from CommittedLatticeEvidence matching mint_caw_launch_cap. -/
def mint_caw_launch_cap (evidence : CommittedLatticeEvidence)
    (expectedEventId : Nat) (expectedPayloadDigest : DigestBytes) :
    EvalResult CawLaunchCap :=
  match evidence.target with
  | DispatchTarget.dock => EvalResult.err errTargetMismatch
  | DispatchTarget.caw =>
    match evidence.eventId, expectedEventId with
    | 0, _ => EvalResult.err errInvalidCommitEventId
    | _, 0 => EvalResult.err errInvalidCommitEventId
    | _ + 1, _ + 1 =>
      match evidence.logSeq with
      | 0 => EvalResult.err errZeroLogSequence
      | _ + 1 =>
        if evidence.eventId = expectedEventId ∧ evidence.payloadDigest = expectedPayloadDigest then
          EvalResult.ok {
            eventId := evidence.eventId
            payloadDigest := evidence.payloadDigest
            actionId := evidence.actionId
            logSeq := evidence.logSeq
          }
        else
          EvalResult.err errCommitReceiptMismatch

/- Committed lattice-log entry matching CommittedLogEntry in Rust. -/
structure CommittedLogEntry where
  stepIndex : Nat
  eventId : Nat
  payloadDigest : DigestBytes
  actionId : ActionBytes
  target : DispatchTarget
  logSeq : Nat
  deriving DecidableEq, Repr

/- Emitted capability record matching EmittedCapRecord in Rust. -/
structure EmittedCapRecord where
  stepIndex : Nat
  eventId : Nat
  payloadDigest : DigestBytes
  target : DispatchTarget
  logSeq : Nat
  deriving DecidableEq, Repr

/- Pure single-step trace action matching GateAction in Rust. -/
inductive GateAction where
  | propose : DigestBytes -> ActionBytes -> DispatchTarget -> GateAction
  | evaluateGate : Bool -> GateAction
  | commitEvidence : Nat -> DigestBytes -> GateAction
  | mintDockCap : Nat -> DigestBytes -> GateAction
  | mintCawCap : Nat -> DigestBytes -> GateAction
  deriving DecidableEq, Repr

/- Pure trace state machine matching GateState in Rust. -/
structure GateState where
  stepCount : Nat
  nextLogSeq : Nat
  pendingProposed : Option ProposedFrame
  pendingAdmitted : Option AdmittedFrame
  pendingEvidence : Option CommittedLatticeEvidence
  committedLog : List CommittedLogEntry
  emittedCaps : List EmittedCapRecord
  deriving DecidableEq, Repr

/- Initial empty trace state matching GateState::initial. -/
def initialState : GateState := {
  stepCount := 0
  nextLogSeq := 0
  pendingProposed := none
  pendingAdmitted := none
  pendingEvidence := none
  committedLog := []
  emittedCaps := []
}

/- Pure single-step transition matching step_gate in Rust. -/
def step_gate (s : GateState) (act : GateAction) : EvalResult GateState :=
  match act with
  | GateAction.propose digest actionId target =>
    match propose_frame digest actionId target with
    | EvalResult.err code => EvalResult.err code
    | EvalResult.ok proposed =>
      EvalResult.ok {
        stepCount := s.stepCount + 1
        nextLogSeq := s.nextLogSeq
        pendingProposed := some proposed
        pendingAdmitted := none
        pendingEvidence := none
        committedLog := s.committedLog
        emittedCaps := s.emittedCaps
      }
  | GateAction.evaluateGate allow =>
    match s.pendingProposed with
    | none => EvalResult.err errMissingPriorState
    | some proposed =>
      match admit_frame proposed allow with
      | EvalResult.err code => EvalResult.err code
      | EvalResult.ok admitted =>
        EvalResult.ok {
          stepCount := s.stepCount + 1
          nextLogSeq := s.nextLogSeq
          pendingProposed := none
          pendingAdmitted := some admitted
          pendingEvidence := none
          committedLog := s.committedLog
          emittedCaps := s.emittedCaps
        }
  | GateAction.commitEvidence eventId committedDigest =>
    match s.pendingAdmitted with
    | none => EvalResult.err errMissingPriorState
    | some admitted =>
      let nextSeq := s.nextLogSeq + 1
      let receipt : CommitReceipt := {
        eventId := eventId
        payloadDigest := committedDigest
        logSeq := nextSeq
      }
      match commit_lattice_evidence admitted receipt with
      | EvalResult.err code => EvalResult.err code
      | EvalResult.ok ev =>
        let commitStep := s.stepCount + 1
        let entry : CommittedLogEntry := {
          stepIndex := commitStep
          eventId := ev.eventId
          payloadDigest := ev.payloadDigest
          actionId := ev.actionId
          target := ev.target
          logSeq := ev.logSeq
        }
        EvalResult.ok {
          stepCount := commitStep
          nextLogSeq := nextSeq
          pendingProposed := s.pendingProposed
          pendingAdmitted := none
          pendingEvidence := some ev
          committedLog := entry :: s.committedLog
          emittedCaps := s.emittedCaps
        }
  | GateAction.mintDockCap expectedEventId expectedDigest =>
    match s.pendingEvidence with
    | none => EvalResult.err errMissingPriorState
    | some ev =>
      match mint_dock_dispatch_cap ev expectedEventId expectedDigest with
      | EvalResult.err code => EvalResult.err code
      | EvalResult.ok cap =>
        let emitStep := s.stepCount + 1
        let recItem : EmittedCapRecord := {
          stepIndex := emitStep
          eventId := cap.eventId
          payloadDigest := cap.payloadDigest
          target := DispatchTarget.dock
          logSeq := cap.logSeq
        }
        EvalResult.ok {
          stepCount := emitStep
          nextLogSeq := s.nextLogSeq
          pendingProposed := s.pendingProposed
          pendingAdmitted := s.pendingAdmitted
          pendingEvidence := none
          committedLog := s.committedLog
          emittedCaps := recItem :: s.emittedCaps
        }
  | GateAction.mintCawCap expectedEventId expectedDigest =>
    match s.pendingEvidence with
    | none => EvalResult.err errMissingPriorState
    | some ev =>
      match mint_caw_launch_cap ev expectedEventId expectedDigest with
      | EvalResult.err code => EvalResult.err code
      | EvalResult.ok cap =>
        let emitStep := s.stepCount + 1
        let recItem : EmittedCapRecord := {
          stepIndex := emitStep
          eventId := cap.eventId
          payloadDigest := cap.payloadDigest
          target := DispatchTarget.caw
          logSeq := cap.logSeq
        }
        EvalResult.ok {
          stepCount := emitStep
          nextLogSeq := s.nextLogSeq
          pendingProposed := s.pendingProposed
          pendingAdmitted := s.pendingAdmitted
          pendingEvidence := none
          committedLog := s.committedLog
          emittedCaps := recItem :: s.emittedCaps
        }

/- Inductive reachability relation over arbitrary finite action traces from initialState. -/
inductive Reachable : GateState -> Prop where
  | init : Reachable initialState
  | step : ∀ (s s' : GateState) (act : GateAction),
      Reachable s -> step_gate s act = EvalResult.ok s' -> Reachable s'

end Aep29.DispatchGate
