/- Apache-2.0
   Deductive trace-induction proofs over extracted write-ahead dispatch typestate kernel
   (Aep29.DispatchGate.Extracted).
   Zero sorry placeholders and strictly standard Lean 4 core axioms only
   (propext, Quot.sound and Classical.choice).
   Proves by trace induction on Reachable that every reachable state emitting
   DockDispatchCap or CawLaunchCap carries a strictly earlier committed lattice-log
   step matching the exact payload digest, event identifier and log sequence. -/

import Aep29.DispatchGate.Extracted

namespace Aep29.DispatchGate

/- Predicate stating that every committed entry lies at or before stepCount with nonzero identifiers. -/
def LogEntriesBounded (s : GateState) : Prop :=
  ∀ (e : CommittedLogEntry), e ∈ s.committedLog ->
    e.stepIndex ≤ s.stepCount ∧ 0 < e.eventId ∧ 0 < e.logSeq

/- Predicate stating that any pending CommittedLatticeEvidence matches an entry already in committedLog. -/
def PendingEvidenceBacked (s : GateState) : Prop :=
  ∀ (ev : CommittedLatticeEvidence), s.pendingEvidence = some ev ->
    ∃ (e : CommittedLogEntry),
      e ∈ s.committedLog ∧
      e.stepIndex ≤ s.stepCount ∧
      e.eventId = ev.eventId ∧
      e.payloadDigest = ev.payloadDigest ∧
      e.target = ev.target ∧
      e.logSeq = ev.logSeq ∧
      0 < e.eventId ∧
      0 < e.logSeq

/- Predicate stating that any pending AdmittedFrame carries allow = true. -/
def PendingAdmittedAllowed (s : GateState) : Prop :=
  ∀ (a : AdmittedFrame), s.pendingAdmitted = some a -> a.allow = true

/- Write-ahead lattice-log invariant over all emitted capabilities in a state. -/
def WriteAheadInvariant (s : GateState) : Prop :=
  ∀ (cap : EmittedCapRecord), cap ∈ s.emittedCaps ->
    0 < cap.eventId ∧
    0 < cap.logSeq ∧
    ∃ (e : CommittedLogEntry),
      e ∈ s.committedLog ∧
      e.stepIndex < cap.stepIndex ∧
      e.eventId = cap.eventId ∧
      e.payloadDigest = cap.payloadDigest ∧
      e.target = cap.target ∧
      e.logSeq = cap.logSeq

/- Strengthened inductive invariant preserved by every step_gate transition. -/
def GateInvariant (s : GateState) : Prop :=
  LogEntriesBounded s ∧
  PendingEvidenceBacked s ∧
  PendingAdmittedAllowed s ∧
  WriteAheadInvariant s

private theorem admit_frame_ok_allow (proposed : ProposedFrame) (allow : Bool)
    (out : AdmittedFrame) (h : admit_frame proposed allow = EvalResult.ok out) :
    allow = true ∧ out.allow = true := by
  unfold admit_frame at h
  cases allow with
  | false => cases h
  | true =>
    cases hDigest : proposed.payloadDigest with
    | nil =>
      rw [hDigest] at h
      cases h
    | cons _ _ =>
      rw [hDigest] at h
      cases hAct : proposed.actionId with
      | nil =>
        rw [hAct] at h
        cases h
      | cons _ _ =>
        rw [hAct] at h
        cases h
        exact ⟨rfl, rfl⟩

private theorem commit_lattice_evidence_ok_pos (admitted : AdmittedFrame)
    (receipt : CommitReceipt) (ev : CommittedLatticeEvidence)
    (h : commit_lattice_evidence admitted receipt = EvalResult.ok ev) :
    0 < ev.eventId ∧ 0 < ev.logSeq ∧ ev.payloadDigest = receipt.payloadDigest := by
  unfold commit_lattice_evidence at h
  cases hAllow : admitted.allow with
  | false =>
    rw [hAllow] at h
    cases h
  | true =>
    rw [hAllow] at h
    cases hEv : receipt.eventId with
    | zero =>
      rw [hEv] at h
      cases h
    | succ eid =>
      rw [hEv] at h
      cases hSeq : receipt.logSeq with
      | zero =>
        rw [hSeq] at h
        cases h
      | succ seq =>
        rw [hSeq] at h
        cases hDig : receipt.payloadDigest with
        | nil =>
          rw [hDig] at h
          cases h
        | cons d ds =>
          rw [hDig] at h
          by_cases hEq : (d :: ds) = admitted.payloadDigest
          · simp [hEq] at h
            cases h
            exact ⟨Nat.zero_lt_succ eid, Nat.zero_lt_succ seq, Eq.symm hEq⟩
          · simp [hEq] at h

private theorem mint_dock_dispatch_cap_ok (ev : CommittedLatticeEvidence)
    (expectedEventId : Nat) (expectedDigest : DigestBytes) (cap : DockDispatchCap)
    (h : mint_dock_dispatch_cap ev expectedEventId expectedDigest = EvalResult.ok cap) :
    ev.target = DispatchTarget.dock ∧
    cap.eventId = ev.eventId ∧
    cap.payloadDigest = ev.payloadDigest ∧
    cap.logSeq = ev.logSeq ∧
    0 < cap.eventId ∧
    0 < cap.logSeq := by
  unfold mint_dock_dispatch_cap at h
  cases hTgt : ev.target with
  | caw =>
    rw [hTgt] at h
    cases h
  | dock =>
    rw [hTgt] at h
    cases hEv : ev.eventId with
    | zero =>
      rw [hEv] at h
      cases h
    | succ eid =>
      rw [hEv] at h
      cases expectedEventId with
      | zero =>
        cases h
      | succ expId =>
        cases hSeq : ev.logSeq with
        | zero =>
          rw [hSeq] at h
          cases h
        | succ seq =>
          rw [hSeq] at h
          by_cases hMatch : eid = expId ∧ ev.payloadDigest = expectedDigest
          · simp [hMatch] at h
            cases h
            exact ⟨rfl, by simp [hMatch.1], Eq.symm hMatch.2, rfl, Nat.zero_lt_succ expId, Nat.zero_lt_succ seq⟩
          · simp [hMatch] at h

private theorem mint_caw_launch_cap_ok (ev : CommittedLatticeEvidence)
    (expectedEventId : Nat) (expectedDigest : DigestBytes) (cap : CawLaunchCap)
    (h : mint_caw_launch_cap ev expectedEventId expectedDigest = EvalResult.ok cap) :
    ev.target = DispatchTarget.caw ∧
    cap.eventId = ev.eventId ∧
    cap.payloadDigest = ev.payloadDigest ∧
    cap.logSeq = ev.logSeq ∧
    0 < cap.eventId ∧
    0 < cap.logSeq := by
  unfold mint_caw_launch_cap at h
  cases hTgt : ev.target with
  | dock =>
    rw [hTgt] at h
    cases h
  | caw =>
    rw [hTgt] at h
    cases hEv : ev.eventId with
    | zero =>
      rw [hEv] at h
      cases h
    | succ eid =>
      rw [hEv] at h
      cases expectedEventId with
      | zero =>
        cases h
      | succ expId =>
        cases hSeq : ev.logSeq with
        | zero =>
          rw [hSeq] at h
          cases h
        | succ seq =>
          rw [hSeq] at h
          by_cases hMatch : eid = expId ∧ ev.payloadDigest = expectedDigest
          · simp [hMatch] at h
            cases h
            exact ⟨rfl, by simp [hMatch.1], Eq.symm hMatch.2, rfl, Nat.zero_lt_succ expId, Nat.zero_lt_succ seq⟩
          · simp [hMatch] at h

private theorem gate_invariant_init : GateInvariant initialState := by
  have h1 : LogEntriesBounded initialState := by
    intro e hMem
    cases hMem
  have h2 : PendingEvidenceBacked initialState := by
    intro ev hEq
    cases hEq
  have h3 : PendingAdmittedAllowed initialState := by
    intro a hEq
    cases hEq
  have h4 : WriteAheadInvariant initialState := by
    intro cap hMem
    cases hMem
  exact ⟨h1, h2, h3, h4⟩

private theorem gate_invariant_step (s s' : GateState) (act : GateAction)
    (hInv : GateInvariant s) (hStep : step_gate s act = EvalResult.ok s') :
    GateInvariant s' := by
  rcases hInv with ⟨hLogBnd, hPendEv, hPendAdm, hWA⟩
  cases act with
  | propose digest actionId target =>
    unfold step_gate at hStep
    dsimp only at hStep
    cases hProp : propose_frame digest actionId target with
    | err code =>
      simp [hProp] at hStep
    | ok proposed =>
      simp [hProp] at hStep
      subst hStep
      constructor
      · intro e hMem
        rcases hLogBnd e hMem with ⟨hLe, hPosEv, hPosSeq⟩
        exact ⟨Nat.le_succ_of_le hLe, hPosEv, hPosSeq⟩
      · constructor
        · intro ev hEq
          cases hEq
        · constructor
          · intro a hEq
            cases hEq
          · exact hWA
  | evaluateGate allow =>
    unfold step_gate at hStep
    dsimp only at hStep
    cases hPP : s.pendingProposed with
    | none =>
      simp [hPP] at hStep
    | some proposed =>
      simp [hPP] at hStep
      cases hAdm : admit_frame proposed allow with
      | err code =>
        simp [hAdm] at hStep
      | ok admitted =>
        simp [hAdm] at hStep
        subst hStep
        have hAllow := admit_frame_ok_allow proposed allow admitted hAdm
        constructor
        · intro e hMem
          rcases hLogBnd e hMem with ⟨hLe, hPosEv, hPosSeq⟩
          exact ⟨Nat.le_succ_of_le hLe, hPosEv, hPosSeq⟩
        · constructor
          · intro ev hEq
            cases hEq
          · constructor
            · intro a hEq
              cases hEq
              exact hAllow.2
            · exact hWA
  | commitEvidence eventId committedDigest =>
    unfold step_gate at hStep
    dsimp only at hStep
    cases hPA : s.pendingAdmitted with
    | none =>
      simp [hPA] at hStep
    | some admitted =>
      simp [hPA] at hStep
      let receipt : CommitReceipt := {
        eventId := eventId
        payloadDigest := committedDigest
        logSeq := s.nextLogSeq + 1
      }
      cases hCom : commit_lattice_evidence admitted receipt with
      | err code =>
        simp only [receipt] at hCom
        simp [hCom] at hStep
      | ok ev =>
        simp only [receipt] at hCom
        simp [hCom] at hStep
        subst hStep
        have hPos := commit_lattice_evidence_ok_pos admitted receipt ev hCom
        let entry : CommittedLogEntry := {
          stepIndex := s.stepCount + 1
          eventId := ev.eventId
          payloadDigest := ev.payloadDigest
          actionId := ev.actionId
          target := ev.target
          logSeq := ev.logSeq
        }
        constructor
        · intro e hMem
          cases hMem with
          | head =>
            exact ⟨Nat.le_refl (s.stepCount + 1), hPos.1, hPos.2.1⟩
          | tail _ hTail =>
            rcases hLogBnd e hTail with ⟨hLe, hPosEv, hPosSeq⟩
            exact ⟨Nat.le_succ_of_le hLe, hPosEv, hPosSeq⟩
        · constructor
          · intro ev' hEq
            cases hEq
            exact ⟨entry, List.Mem.head s.committedLog, Nat.le_refl (s.stepCount + 1), rfl, rfl, rfl, rfl, hPos.1, hPos.2.1⟩
          · constructor
            · intro a hEq
              cases hEq
            · intro cap hMem
              rcases hWA cap hMem with ⟨hPosEv, hPosSeq, e, hEMem, hLt, hEId, hEDig, hETgt, hESeq⟩
              exact ⟨hPosEv, hPosSeq, e, List.Mem.tail entry hEMem, hLt, hEId, hEDig, hETgt, hESeq⟩
  | mintDockCap expectedEventId expectedDigest =>
    unfold step_gate at hStep
    dsimp only at hStep
    cases hPE : s.pendingEvidence with
    | none =>
      simp [hPE] at hStep
    | some ev =>
      simp [hPE] at hStep
      cases hMint : mint_dock_dispatch_cap ev expectedEventId expectedDigest with
      | err code =>
        simp [hMint] at hStep
      | ok cap =>
        simp [hMint] at hStep
        subst hStep
        have hCapOk := mint_dock_dispatch_cap_ok ev expectedEventId expectedDigest cap hMint
        rcases hPendEv ev hPE with ⟨e, hEMem, hELe, hEId, hEDig, hETgt, hESeq, _, _⟩
        constructor
        · intro e' hMem
          rcases hLogBnd e' hMem with ⟨hLe, hPosEv, hPosSeq⟩
          exact ⟨Nat.le_succ_of_le hLe, hPosEv, hPosSeq⟩
        · constructor
          · intro ev' hEq
            cases hEq
          · constructor
            · exact hPendAdm
            · intro c hMem
              cases hMem with
              | head =>
                exact ⟨
                  hCapOk.2.2.2.2.1,
                  hCapOk.2.2.2.2.2,
                  e,
                  hEMem,
                  Nat.lt_succ_of_le hELe,
                  Eq.trans hEId (Eq.symm hCapOk.2.1),
                  Eq.trans hEDig (Eq.symm hCapOk.2.2.1),
                  Eq.trans hETgt hCapOk.1,
                  Eq.trans hESeq (Eq.symm hCapOk.2.2.2.1)
                ⟩
              | tail _ hTail =>
                exact hWA c hTail
  | mintCawCap expectedEventId expectedDigest =>
    unfold step_gate at hStep
    dsimp only at hStep
    cases hPE : s.pendingEvidence with
    | none =>
      simp [hPE] at hStep
    | some ev =>
      simp [hPE] at hStep
      cases hMint : mint_caw_launch_cap ev expectedEventId expectedDigest with
      | err code =>
        simp [hMint] at hStep
      | ok cap =>
        simp [hMint] at hStep
        subst hStep
        have hCapOk := mint_caw_launch_cap_ok ev expectedEventId expectedDigest cap hMint
        rcases hPendEv ev hPE with ⟨e, hEMem, hELe, hEId, hEDig, hETgt, hESeq, _, _⟩
        constructor
        · intro e' hMem
          rcases hLogBnd e' hMem with ⟨hLe, hPosEv, hPosSeq⟩
          exact ⟨Nat.le_succ_of_le hLe, hPosEv, hPosSeq⟩
        · constructor
          · intro ev' hEq
            cases hEq
          · constructor
            · exact hPendAdm
            · intro c hMem
              cases hMem with
              | head =>
                exact ⟨
                  hCapOk.2.2.2.2.1,
                  hCapOk.2.2.2.2.2,
                  e,
                  hEMem,
                  Nat.lt_succ_of_le hELe,
                  Eq.trans hEId (Eq.symm hCapOk.2.1),
                  Eq.trans hEDig (Eq.symm hCapOk.2.2.1),
                  Eq.trans hETgt hCapOk.1,
                  Eq.trans hESeq (Eq.symm hCapOk.2.2.2.1)
                ⟩
              | tail _ hTail =>
                exact hWA c hTail

private theorem reachable_preserves_gate_invariant (s : GateState) (hReach : Reachable s) :
    GateInvariant s := by
  induction hReach with
  | init => exact gate_invariant_init
  | step st st' act _ hStep ih => exact gate_invariant_step st st' act ih hStep

/- Theorem 1 (Unified write-ahead lattice-log invariant): Every reachable state emitting
   either DockDispatchCap or CawLaunchCap carries a strictly earlier committed lattice-log
   step matching the exact payload digest, event identifier and log sequence. -/
theorem write_ahead_any_cap_invariant (s : GateState) (hReach : Reachable s) :
    WriteAheadInvariant s :=
  (reachable_preserves_gate_invariant s hReach).2.2.2

/- Theorem 2 (Dock dispatch write-ahead proof): Every reachable state emitting a
   DockDispatchCap has a strictly earlier committed Dock lattice-log step matching
   the exact payload digest and nonzero event identifier. -/
theorem write_ahead_dock_cap_requires_prior_commit (s : GateState) (hReach : Reachable s)
    (cap : EmittedCapRecord) (hMem : cap ∈ s.emittedCaps)
    (hDock : cap.target = DispatchTarget.dock) :
    0 < cap.eventId ∧
    0 < cap.logSeq ∧
    ∃ (e : CommittedLogEntry),
      e ∈ s.committedLog ∧
      e.stepIndex < cap.stepIndex ∧
      e.eventId = cap.eventId ∧
      e.payloadDigest = cap.payloadDigest ∧
      e.target = DispatchTarget.dock ∧
      e.logSeq = cap.logSeq := by
  rcases write_ahead_any_cap_invariant s hReach cap hMem with
    ⟨hPosEv, hPosSeq, e, hEMem, hLt, hEId, hEDig, hETgt, hESeq⟩
  exact ⟨hPosEv, hPosSeq, e, hEMem, hLt, hEId, hEDig, Eq.trans hETgt hDock, hESeq⟩

/- Theorem 3 (CAW launch write-ahead proof): Every reachable state emitting a
   CawLaunchCap has a strictly earlier committed CAW audit-log step matching
   the exact sandbox plan payload digest and nonzero event identifier. -/
theorem write_ahead_caw_cap_requires_prior_commit (s : GateState) (hReach : Reachable s)
    (cap : EmittedCapRecord) (hMem : cap ∈ s.emittedCaps)
    (hCaw : cap.target = DispatchTarget.caw) :
    0 < cap.eventId ∧
    0 < cap.logSeq ∧
    ∃ (e : CommittedLogEntry),
      e ∈ s.committedLog ∧
      e.stepIndex < cap.stepIndex ∧
      e.eventId = cap.eventId ∧
      e.payloadDigest = cap.payloadDigest ∧
      e.target = DispatchTarget.caw ∧
      e.logSeq = cap.logSeq := by
  rcases write_ahead_any_cap_invariant s hReach cap hMem with
    ⟨hPosEv, hPosSeq, e, hEMem, hLt, hEId, hEDig, hETgt, hESeq⟩
  exact ⟨hPosEv, hPosSeq, e, hEMem, hLt, hEId, hEDig, Eq.trans hETgt hCaw, hESeq⟩

/- Theorem 4 (Deny refusal): Whenever allow = false, admit_frame returns errAdmitDenied
   and commit_lattice_evidence refuses any AdmittedFrame with allow = false. -/
theorem deny_never_commits_or_mints (proposed : ProposedFrame)
    (denied : AdmittedFrame) (receipt : CommitReceipt) (hDeny : denied.allow = false) :
    admit_frame proposed false = EvalResult.err errAdmitDenied ∧
    commit_lattice_evidence denied receipt = EvalResult.err errAdmitDenied := by
  constructor
  · rfl
  · unfold commit_lattice_evidence
    rw [hDeny]

/- Theorem 5 (Commit receipt mismatch refusal): Whenever expectedEventId or
   expectedPayloadDigest fails to match CommittedLatticeEvidence, neither
   DockDispatchCap nor CawLaunchCap can be minted. -/
theorem digest_mismatch_never_mints (ev : CommittedLatticeEvidence)
    (expectedEventId : Nat) (expectedDigest : DigestBytes)
    (hMismatch : ev.eventId ≠ expectedEventId ∨ ev.payloadDigest ≠ expectedDigest) :
    (∀ (cap : DockDispatchCap),
      mint_dock_dispatch_cap ev expectedEventId expectedDigest ≠ EvalResult.ok cap) ∧
    (∀ (cap : CawLaunchCap),
      mint_caw_launch_cap ev expectedEventId expectedDigest ≠ EvalResult.ok cap) := by
  have hNotBoth : ¬ (ev.eventId = expectedEventId ∧ ev.payloadDigest = expectedDigest) := by
    intro hBoth
    cases hMismatch with
    | inl hNeId => exact hNeId hBoth.1
    | inr hNeDig => exact hNeDig hBoth.2
  constructor
  · intro cap hOk
    unfold mint_dock_dispatch_cap at hOk
    cases hTgt : ev.target with
    | caw =>
      rw [hTgt] at hOk
      cases hOk
    | dock =>
      rw [hTgt] at hOk
      cases hEv : ev.eventId with
      | zero =>
        rw [hEv] at hOk
        cases hOk
      | succ eid =>
        rw [hEv] at hOk
        cases expectedEventId with
        | zero =>
          cases hOk
        | succ expId =>
          cases hSeq : ev.logSeq with
          | zero =>
            rw [hSeq] at hOk
            cases hOk
          | succ seq =>
            rw [hSeq] at hOk
            rw [hEv] at hNotBoth
            simp only [Nat.add_right_cancel_iff] at hNotBoth
            simp [hNotBoth] at hOk
  · intro cap hOk
    unfold mint_caw_launch_cap at hOk
    cases hTgt : ev.target with
    | dock =>
      rw [hTgt] at hOk
      cases hOk
    | caw =>
      rw [hTgt] at hOk
      cases hEv : ev.eventId with
      | zero =>
        rw [hEv] at hOk
        cases hOk
      | succ eid =>
        rw [hEv] at hOk
        cases expectedEventId with
        | zero =>
          cases hOk
        | succ expId =>
          cases hSeq : ev.logSeq with
          | zero =>
            rw [hSeq] at hOk
            cases hOk
          | succ seq =>
            rw [hSeq] at hOk
            rw [hEv] at hNotBoth
            simp only [Nat.add_right_cancel_iff] at hNotBoth
            simp [hNotBoth] at hOk

/- Theorem 6 (Cross-target isolation): Dock committed evidence never mints CawLaunchCap
   and CAW committed evidence never mints DockDispatchCap. -/
theorem cross_target_cap_forbidden (ev : CommittedLatticeEvidence)
    (expectedEventId : Nat) (expectedDigest : DigestBytes) :
    (ev.target = DispatchTarget.dock ->
      mint_caw_launch_cap ev expectedEventId expectedDigest = EvalResult.err errTargetMismatch) ∧
    (ev.target = DispatchTarget.caw ->
      mint_dock_dispatch_cap ev expectedEventId expectedDigest = EvalResult.err errTargetMismatch) := by
  constructor
  · intro hDock
    unfold mint_caw_launch_cap
    rw [hDock]
  · intro hCaw
    unfold mint_dock_dispatch_cap
    rw [hCaw]

end Aep29.DispatchGate
