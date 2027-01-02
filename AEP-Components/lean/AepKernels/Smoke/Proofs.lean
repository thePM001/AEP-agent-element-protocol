/- Apache-2.0
   Deductive proofs over extracted smoke admit kernel (AepKernels.Smoke.Extracted).
   Zero sorry placeholders and strictly standard Lean 4 core axioms only.
   Covers totality, commutativity, DENY on miss completeness and closed wall dominance. -/

import AepKernels.Smoke.Extracted

namespace AepKernels.Smoke

private theorem canonicalPair_comm (a b : UInt8) :
    canonicalPair a b = canonicalPair b a := by
  unfold canonicalPair
  by_cases hab : a == b
  · have hEq : a = b := eq_of_beq hab
    subst hEq
    simp
  · have hba : (b == a) = false := by
      cases h : (b == a) with
      | false => rfl
      | true =>
        have hEq : b = a := eq_of_beq h
        subst hEq
        simp at hab
    have hNe : a ≠ b := by
      intro hEq
      subst hEq
      simp at hab
    simp [hab, hba]
    by_cases hle : a ≤ b
    · have hNotLe : ¬ (b ≤ a) := by
        intro hbaLe
        exact hNe (UInt8.le_antisymm hle hbaLe)
      simp [hle, hNotLe]
    · have hbaLe : b ≤ a := by
        cases UInt8.le_total a b with
        | inl h => exact False.elim (hle h)
        | inr h => exact h
      simp [hle, hbaLe]

/- Theorem 1 (Totality): Every pair of wall verdicts produces a concrete outcome. -/
theorem smoke_admit_total (first second : WallVerdict) :
    ∃ out : AdmitOutcome, smokeAdmitTwoWalls first second = out :=
  ⟨smokeAdmitTwoWalls first second, rfl⟩

/- Theorem 2 (Commutativity): Swapping the two walls yields the exact same outcome. -/
theorem smoke_admit_commutative (first second : WallVerdict) :
    smokeAdmitTwoWalls first second = smokeAdmitTwoWalls second first := by
  cases first with
  | openWall =>
    cases second with
    | openWall => rfl
    | closed _ => rfl
  | closed a =>
    cases second with
    | openWall => rfl
    | closed b =>
      exact canonicalPair_comm a b

/- Theorem 3 (DENY on miss): Allow holds if and only if both walls are open. -/
theorem smoke_admit_deny_on_miss (first second : WallVerdict) :
    smokeAdmitTwoWalls first second = AdmitOutcome.allow ↔
      (first = WallVerdict.openWall ∧ second = WallVerdict.openWall) := by
  constructor
  · intro hAllow
    cases first with
    | openWall =>
      cases second with
      | openWall => exact ⟨rfl, rfl⟩
      | closed _ => cases hAllow
    | closed a =>
      cases second with
      | openWall => cases hAllow
      | closed b =>
        unfold smokeAdmitTwoWalls canonicalPair at hAllow
        by_cases h1 : a == b
        · simp [h1] at hAllow
        · by_cases h2 : a ≤ b
          · simp [h1, h2] at hAllow
          · simp [h1, h2] at hAllow
  · intro hBoth
    rcases hBoth with ⟨h1, h2⟩
    subst h1
    subst h2
    rfl

/- Theorem 4 (Closed wall dominance): A closed wall never yields an allow outcome. -/
theorem smoke_admit_closed_dominates (code : UInt8) (other : WallVerdict) :
    isAllow (smokeAdmitTwoWalls (WallVerdict.closed code) other) = false := by
  cases other with
  | openWall => rfl
  | closed b =>
    unfold smokeAdmitTwoWalls canonicalPair
    by_cases h1 : code == b
    · simp [h1, isAllow]
    · by_cases h2 : code ≤ b
      · simp [h1, h2, isAllow]
      · simp [h1, h2, isAllow]

end AepKernels.Smoke
