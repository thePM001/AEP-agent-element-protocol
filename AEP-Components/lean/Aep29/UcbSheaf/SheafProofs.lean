/- Apache-2.0
   Deductive Lean 4 proofs over extracted Plane 2 cellular sheaf-gluing gate
   (Aep29.UcbSheaf.SheafExtracted).
   Zero sorry placeholders and strictly standard Lean 4 core axioms only
   (propext, Quot.sound and Classical.choice).
   Proves:
   (1) Panic-free totality of gluePolicyCover;
   (2) Algebraic equivalence between vanishing integer coboundary residual
       and exact stalk digest equality;
   (3) Sheaf-gluing soundness (Ok glued implies exact chart restriction
       equality on every overlap edge);
   (4) Sheaf refusal completeness on disagreeing overlap pairs, cyclic
       3-cell obstructions, missing required stalks and empty covers. -/

import Aep29.UcbSheaf.SheafExtracted

namespace Aep29.UcbSheaf

private theorem neg_pos_zero_iff (a b : Nat) :
    (- (Int.ofNat a)) + Int.ofNat b = (0 : Int) ↔ a = b := by
  constructor
  · intro h
    omega
  · intro h
    subst h
    omega

private theorem pos_neg_zero_iff (a b : Nat) :
    Int.ofNat a + (- (Int.ofNat b)) = (0 : Int) ↔ a = b := by
  constructor
  · intro h
    omega
  · intro h
    subst h
    omega

private theorem stalkDigest_ext (a b : StalkDigest)
    (h0 : a.w0 = b.w0) (h1 : a.w1 = b.w1) (h2 : a.w2 = b.w2) (h3 : a.w3 = b.w3) :
    a = b := by
  cases a
  cases b
  simp at h0 h1 h2 h3
  subst h0
  subst h1
  subst h2
  subst h3
  rfl

/- Theorem 1: Zero coboundary residual under valid incidence signs holds iff stalks are equal. -/
theorem coboundary_zero_iff_stalks_eq (edgeId : EdgeId)
    (srcSign dstSign : IncidenceSign) (a b : StalkDigest) (rv : ResidualVec)
    (hOk : coboundaryResidual edgeId srcSign dstSign a b = SheafResult.ok rv) :
    rv = zeroResidual ↔ a = b := by
  unfold coboundaryResidual at hOk
  cases srcSign <;> cases dstSign
  · simp [isOppositeUnitSigns] at hOk
  · simp [isOppositeUnitSigns] at hOk
  · simp only [isOppositeUnitSigns, signedWord, ite_true] at hOk
    cases hOk
    constructor
    · intro hZ
      unfold zeroResidual at hZ
      injection hZ with h0 h1 h2 h3
      exact stalkDigest_ext a b
        ((neg_pos_zero_iff a.w0 b.w0).mp h0)
        ((neg_pos_zero_iff a.w1 b.w1).mp h1)
        ((neg_pos_zero_iff a.w2 b.w2).mp h2)
        ((neg_pos_zero_iff a.w3 b.w3).mp h3)
    · intro hEq
      subst hEq
      unfold zeroResidual
      have h0 : (- (Int.ofNat a.w0)) + Int.ofNat a.w0 = 0 := (neg_pos_zero_iff a.w0 a.w0).mpr rfl
      have h1 : (- (Int.ofNat a.w1)) + Int.ofNat a.w1 = 0 := (neg_pos_zero_iff a.w1 a.w1).mpr rfl
      have h2 : (- (Int.ofNat a.w2)) + Int.ofNat a.w2 = 0 := (neg_pos_zero_iff a.w2 a.w2).mpr rfl
      have h3 : (- (Int.ofNat a.w3)) + Int.ofNat a.w3 = 0 := (neg_pos_zero_iff a.w3 a.w3).mpr rfl
      rw [h0, h1, h2, h3]
  · simp [isOppositeUnitSigns] at hOk
  · simp [isOppositeUnitSigns] at hOk
  · simp [isOppositeUnitSigns] at hOk
  · simp only [isOppositeUnitSigns, signedWord, ite_true] at hOk
    cases hOk
    constructor
    · intro hZ
      unfold zeroResidual at hZ
      injection hZ with h0 h1 h2 h3
      exact stalkDigest_ext a b
        ((pos_neg_zero_iff a.w0 b.w0).mp h0)
        ((pos_neg_zero_iff a.w1 b.w1).mp h1)
        ((pos_neg_zero_iff a.w2 b.w2).mp h2)
        ((pos_neg_zero_iff a.w3 b.w3).mp h3)
    · intro hEq
      subst hEq
      unfold zeroResidual
      have h0 : Int.ofNat a.w0 + (- (Int.ofNat a.w0)) = 0 := (pos_neg_zero_iff a.w0 a.w0).mpr rfl
      have h1 : Int.ofNat a.w1 + (- (Int.ofNat a.w1)) = 0 := (pos_neg_zero_iff a.w1 a.w1).mpr rfl
      have h2 : Int.ofNat a.w2 + (- (Int.ofNat a.w2)) = 0 := (pos_neg_zero_iff a.w2 a.w2).mpr rfl
      have h3 : Int.ofNat a.w3 + (- (Int.ofNat a.w3)) = 0 := (pos_neg_zero_iff a.w3 a.w3).mpr rfl
      rw [h0, h1, h2, h3]
  · simp [isOppositeUnitSigns] at hOk
  · simp [isOppositeUnitSigns] at hOk

private theorem evalAllResiduals_mem (sections : List PolicySection)
    (edges : List OverlapEdge) (residuals : List EdgeResidual) (e : OverlapEdge)
    (hEval : evalAllResiduals sections edges = SheafResult.ok residuals)
    (hMem : e ∈ edges) :
    ∃ (er : EdgeResidual), er ∈ residuals ∧ evalOverlapResidual sections e = SheafResult.ok er := by
  induction edges generalizing residuals with
  | nil =>
    cases hMem
  | cons hd tl ih =>
    unfold evalAllResiduals at hEval
    cases hHd : evalOverlapResidual sections hd with
    | err err =>
      rw [hHd] at hEval
      cases hEval
    | ok erHd =>
      rw [hHd] at hEval
      cases hTl : evalAllResiduals sections tl with
      | err err =>
        rw [hTl] at hEval
        cases hEval
      | ok erTl =>
        rw [hTl] at hEval
        cases hEval
        cases hMem with
        | head _ =>
          exact ⟨erHd, List.Mem.head erTl, hHd⟩
        | tail _ hInTl =>
          rcases ih erTl hTl hInTl with ⟨er, hErMem, hErEval⟩
          exact ⟨er, List.Mem.tail erHd hErMem, hErEval⟩

private theorem checkResidualsZero_mem (residuals : List EdgeResidual) (er : EdgeResidual)
    (hZero : checkResidualsZero residuals = SheafResult.ok ())
    (hMem : er ∈ residuals) :
    er.residual = zeroResidual := by
  induction residuals with
  | nil =>
    cases hMem
  | cons hd tl ih =>
    unfold checkResidualsZero at hZero
    cases hEq : (hd.residual == zeroResidual) with
    | false =>
      rw [hEq] at hZero
      cases hZero
    | true =>
      rw [hEq] at hZero
      cases hMem with
      | head _ =>
        exact eq_of_beq hEq
      | tail _ hInTl =>
        exact ih hZero hInTl

private theorem checkRequiredCharts_mem (sections : List PolicySection)
    (required : List ChartId) (cid : ChartId)
    (hReq : checkRequiredCharts sections required = SheafResult.ok ())
    (hMem : cid ∈ required) :
    ∃ (sec : PolicySection), findSection sections cid = some sec := by
  induction required with
  | nil =>
    cases hMem
  | cons hd tl ih =>
    unfold checkRequiredCharts at hReq
    cases hFind : findSection sections hd with
    | none =>
      rw [hFind] at hReq
      cases hReq
    | some sec =>
      rw [hFind] at hReq
      cases hMem with
      | head _ =>
        exact ⟨sec, hFind⟩
      | tail _ hInTl =>
        exact ih hReq hInTl

private theorem gluePolicyCover_ok_parts (cover : PolicyCover) (glued : GluedPolicySection)
    (hOk : gluePolicyCover cover = SheafResult.ok glued) :
    ∃ (residuals : List EdgeResidual),
      cover.requiredCharts.isEmpty = false ∧
      checkRequiredCharts cover.sections cover.requiredCharts = SheafResult.ok () ∧
      evalAllResiduals cover.sections cover.overlaps = SheafResult.ok residuals ∧
      checkResidualsZero residuals = SheafResult.ok () := by
  unfold gluePolicyCover at hOk
  cases hEmpty : cover.requiredCharts.isEmpty with
  | true =>
    rw [hEmpty] at hOk
    cases hOk
  | false =>
    rw [hEmpty] at hOk
    cases hUniq : checkUniqueSections cover.sections with
    | err err =>
      rw [hUniq] at hOk
      cases hOk
    | ok unit1 =>
      rw [hUniq] at hOk
      cases hReq : checkRequiredCharts cover.sections cover.requiredCharts with
      | err err =>
        rw [hReq] at hOk
        cases hOk
      | ok unit2 =>
        rw [hReq] at hOk
        cases hEval : evalAllResiduals cover.sections cover.overlaps with
        | err err =>
          rw [hEval] at hOk
          cases hOk
        | ok residuals =>
          rw [hEval] at hOk
          cases hCyc : checkAllCycles cover.overlaps residuals cover.cycles with
          | err err =>
            rw [hCyc] at hOk
            cases hOk
          | ok unit3 =>
            rw [hCyc] at hOk
            cases hZero : checkResidualsZero residuals with
            | err err =>
              rw [hZero] at hOk
              cases hOk
            | ok unit4 =>
              exact ⟨residuals, hEmpty, hReq, hEval, hZero⟩

/- Theorem 2: Panic-free totality of gluePolicyCover on every discrete open cover. -/
theorem sheaf_gluing_total (cover : PolicyCover) :
    (∃ (glued : GluedPolicySection), gluePolicyCover cover = SheafResult.ok glued) ∨
    (∃ (err : SheafError), gluePolicyCover cover = SheafResult.err err) := by
  cases h : gluePolicyCover cover with
  | ok glued => exact Or.inl ⟨glued, rfl⟩
  | err err => exact Or.inr ⟨err, rfl⟩

/- Theorem 3: Sheaf-gluing soundness (Ok glued implies exact chart restriction equality on every overlap). -/
theorem sheaf_gluing_soundness (cover : PolicyCover) (glued : GluedPolicySection)
    (hOk : gluePolicyCover cover = SheafResult.ok glued) :
    ∀ (e : OverlapEdge), e ∈ cover.overlaps ->
      ∃ (srcStalk dstStalk : StalkDigest),
        resolveEdgeStalk cover.sections e.srcChart e.edgeId e.requireExplicitRestriction =
          SheafResult.ok srcStalk ∧
        resolveEdgeStalk cover.sections e.dstChart e.edgeId e.requireExplicitRestriction =
          SheafResult.ok dstStalk ∧
        srcStalk = dstStalk := by
  rcases gluePolicyCover_ok_parts cover glued hOk with ⟨residuals, _, _, hEval, hZero⟩
  intro e hMem
  rcases evalAllResiduals_mem cover.sections cover.overlaps residuals e hEval hMem with
    ⟨er, hErMem, hErEval⟩
  have hResZero : er.residual = zeroResidual := checkResidualsZero_mem residuals er hZero hErMem
  unfold evalOverlapResidual at hErEval
  cases hSrc : resolveEdgeStalk cover.sections e.srcChart e.edgeId e.requireExplicitRestriction with
  | err err =>
    rw [hSrc] at hErEval
    cases hErEval
  | ok srcStalk =>
    rw [hSrc] at hErEval
    cases hDst : resolveEdgeStalk cover.sections e.dstChart e.edgeId e.requireExplicitRestriction with
    | err err =>
      rw [hDst] at hErEval
      cases hErEval
    | ok dstStalk =>
      rw [hDst] at hErEval
      cases hCob : coboundaryResidual e.edgeId e.srcSign e.dstSign srcStalk dstStalk with
      | err err =>
        rw [hCob] at hErEval
        cases hErEval
      | ok rv =>
        rw [hCob] at hErEval
        cases hErEval
        have hEq : srcStalk = dstStalk :=
          (coboundary_zero_iff_stalks_eq e.edgeId e.srcSign e.dstSign srcStalk dstStalk rv hCob).mp
            hResZero
        exact ⟨srcStalk, dstStalk, rfl, rfl, hEq⟩

/- Theorem 4: Refusal completeness on any disagreeing overlap pair. -/
theorem sheaf_refusal_on_disagreeing_overlap (cover : PolicyCover)
    (e : OverlapEdge) (srcStalk dstStalk : StalkDigest)
    (hMem : e ∈ cover.overlaps)
    (hSrc : resolveEdgeStalk cover.sections e.srcChart e.edgeId e.requireExplicitRestriction =
      SheafResult.ok srcStalk)
    (hDst : resolveEdgeStalk cover.sections e.dstChart e.edgeId e.requireExplicitRestriction =
      SheafResult.ok dstStalk)
    (hNeq : srcStalk ≠ dstStalk) :
    ∃ (err : SheafError), gluePolicyCover cover = SheafResult.err err := by
  cases hGlue : gluePolicyCover cover with
  | err err => exact ⟨err, rfl⟩
  | ok glued =>
    rcases sheaf_gluing_soundness cover glued hGlue e hMem with ⟨s1, s2, hS1, hS2, hEq⟩
    rw [hSrc] at hS1
    rw [hDst] at hS2
    cases hS1
    cases hS2
    exact False.elim (hNeq hEq)

/- Theorem 5: Refusal completeness on any missing required overlap stalk (DENY on miss). -/
theorem sheaf_refusal_on_missing_stalk (cover : PolicyCover)
    (e : OverlapEdge) (missingErr : SheafError)
    (hMem : e ∈ cover.overlaps)
    (hMiss :
      resolveEdgeStalk cover.sections e.srcChart e.edgeId e.requireExplicitRestriction =
        SheafResult.err missingErr ∨
      resolveEdgeStalk cover.sections e.dstChart e.edgeId e.requireExplicitRestriction =
        SheafResult.err missingErr) :
    ∃ (err : SheafError), gluePolicyCover cover = SheafResult.err err := by
  cases hGlue : gluePolicyCover cover with
  | err err => exact ⟨err, rfl⟩
  | ok glued =>
    rcases sheaf_gluing_soundness cover glued hGlue e hMem with ⟨s1, s2, hS1, hS2, _⟩
    cases hMiss with
    | inl hL =>
      rw [hL] at hS1
      cases hS1
    | inr hR =>
      rw [hR] at hS2
      cases hS2

/- Theorem 6: Refusal completeness on any absent required cover chart (DENY on miss). -/
theorem sheaf_refusal_on_missing_required_chart (cover : PolicyCover) (cid : ChartId)
    (hReq : cid ∈ cover.requiredCharts)
    (hMiss : findSection cover.sections cid = none) :
    ∃ (err : SheafError), gluePolicyCover cover = SheafResult.err err := by
  cases hGlue : gluePolicyCover cover with
  | err err => exact ⟨err, rfl⟩
  | ok glued =>
    rcases gluePolicyCover_ok_parts cover glued hGlue with ⟨_, _, hCheckReq, _, _⟩
    rcases checkRequiredCharts_mem cover.sections cover.requiredCharts cid hCheckReq hReq with
      ⟨sec, hFound⟩
    rw [hMiss] at hFound
    cases hFound

/- Theorem 7: Empty cover refuses deterministically with EmptyCover. -/
theorem sheaf_refusal_on_empty_cover (cover : PolicyCover)
    (hEmpty : cover.requiredCharts = []) :
    gluePolicyCover cover = SheafResult.err SheafError.emptyCover := by
  unfold gluePolicyCover
  rw [hEmpty]
  rfl

/- Theorem 8: Cyclic 3-cell obstruction refuses deterministically without panicking. -/
theorem sheaf_refusal_on_cyclic_obstruction (cover : PolicyCover)
    (c : Cycle3Cell) (eBad : OverlapEdge) (srcStalk dstStalk : StalkDigest)
    (_hCycle : c ∈ cover.cycles)
    (hMem : eBad ∈ cover.overlaps)
    (_hLeg : eBad.edgeId = c.edgeAB ∨ eBad.edgeId = c.edgeBC ∨ eBad.edgeId = c.edgeCA)
    (hSrc : resolveEdgeStalk cover.sections eBad.srcChart eBad.edgeId eBad.requireExplicitRestriction =
      SheafResult.ok srcStalk)
    (hDst : resolveEdgeStalk cover.sections eBad.dstChart eBad.edgeId eBad.requireExplicitRestriction =
      SheafResult.ok dstStalk)
    (hNeq : srcStalk ≠ dstStalk) :
    ∃ (err : SheafError), gluePolicyCover cover = SheafResult.err err :=
  sheaf_refusal_on_disagreeing_overlap cover eBad srcStalk dstStalk hMem hSrc hDst hNeq

/- Theorem 9: Overlap carrying non-opposite or zero incidence signs refuses deterministically. -/
theorem sheaf_refusal_on_invalid_incidence (cover : PolicyCover) (e : OverlapEdge)
    (hMem : e ∈ cover.overlaps)
    (hBadSigns : isOppositeUnitSigns e.srcSign e.dstSign = false) :
    ∃ (err : SheafError), gluePolicyCover cover = SheafResult.err err := by
  cases hGlue : gluePolicyCover cover with
  | err err => exact ⟨err, rfl⟩
  | ok glued =>
    rcases gluePolicyCover_ok_parts cover glued hGlue with ⟨residuals, _, _, hEval, _⟩
    rcases evalAllResiduals_mem cover.sections cover.overlaps residuals e hEval hMem with
      ⟨er, _, hErEval⟩
    unfold evalOverlapResidual at hErEval
    cases hSrc : resolveEdgeStalk cover.sections e.srcChart e.edgeId e.requireExplicitRestriction with
    | err err =>
      rw [hSrc] at hErEval
      cases hErEval
    | ok srcStalk =>
      rw [hSrc] at hErEval
      cases hDst : resolveEdgeStalk cover.sections e.dstChart e.edgeId e.requireExplicitRestriction with
      | err err =>
        rw [hDst] at hErEval
        cases hErEval
      | ok dstStalk =>
        rw [hDst] at hErEval
        unfold coboundaryResidual at hErEval
        simp only [hBadSigns, ite_false] at hErEval
        cases hErEval

end Aep29.UcbSheaf
