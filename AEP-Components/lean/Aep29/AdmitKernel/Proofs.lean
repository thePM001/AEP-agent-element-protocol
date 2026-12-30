/- Apache-2.0
   Deductive proofs over extracted 15-wall Admit kernel (Aep29.AdmitKernel.Extracted).
   Zero sorry placeholders and strictly standard Lean 4 core axioms only
   (propext, Quot.sound and Classical.choice).
   Proves panic-free totality, arbitrary List.Perm commutativity covering both
   verdicts plus canonical sorted reasons and strict DENY on miss completeness. -/

import Aep29.AdmitKernel.Extracted

namespace Aep29.AdmitKernel

private theorem bool_or_left_comm (a b c : Bool) :
    (a || (b || c)) = (b || (a || c)) := by
  cases a <;> cases b <;> cases c <;> rfl

private theorem cmpBytes_refl (a : ReasonBytes) :
    cmpBytes a a = Ordering.eq := by
  induction a with
  | nil => rfl
  | cons x xs ih =>
    unfold cmpBytes
    simp [Nat.lt_irrefl, ih]

private theorem cmpBytes_eq_iff (a b : ReasonBytes) :
    cmpBytes a b = Ordering.eq -> a = b := by
  induction a generalizing b with
  | nil =>
    cases b with
    | nil =>
      intro _
      rfl
    | cons _ _ =>
      intro h
      cases h
  | cons x xs ih =>
    cases b with
    | nil =>
      intro h
      cases h
    | cons y ys =>
      intro h
      unfold cmpBytes at h
      by_cases hxy : x < y
      · simp [hxy] at h
      · by_cases hyx : y < x
        · simp [hxy, hyx] at h
        · simp [hxy, hyx] at h
          have hEq : x = y := Nat.le_antisymm (Nat.not_lt.mp hyx) (Nat.not_lt.mp hxy)
          have hTail : xs = ys := ih ys h
          rw [hEq, hTail]

private theorem cmpBytes_lt_asymm (a b : ReasonBytes) :
    cmpBytes a b = Ordering.lt -> cmpBytes b a = Ordering.gt := by
  induction a generalizing b with
  | nil =>
    cases b with
    | nil =>
      intro h
      cases h
    | cons _ _ =>
      intro _
      rfl
  | cons x xs ih =>
    cases b with
    | nil =>
      intro h
      cases h
    | cons y ys =>
      intro h
      unfold cmpBytes at h ⊢
      by_cases hxy : x < y
      · have hyx : ¬ (y < x) := Nat.lt_asymm hxy
        simp [hxy, hyx]
      · by_cases hyx : y < x
        · simp [hxy, hyx] at h
        · simp [hxy, hyx] at h ⊢
          exact ih ys h

private theorem cmpBytes_gt_iff_lt (a b : ReasonBytes) :
    cmpBytes a b = Ordering.gt -> cmpBytes b a = Ordering.lt := by
  induction a generalizing b with
  | nil =>
    cases b with
    | nil =>
      intro h
      cases h
    | cons _ _ =>
      intro h
      cases h
  | cons x xs ih =>
    cases b with
    | nil =>
      intro _
      rfl
    | cons y ys =>
      intro h
      unfold cmpBytes at h ⊢
      by_cases hxy : x < y
      · simp [hxy] at h
      · by_cases hyx : y < x
        · simp [hyx]
        · simp [hxy, hyx] at h ⊢
          exact ih ys h

private theorem cmpBytes_lt_trans (a b c : ReasonBytes) :
    cmpBytes a b = Ordering.lt ->
    cmpBytes b c = Ordering.lt ->
    cmpBytes a c = Ordering.lt := by
  induction a generalizing b c with
  | nil =>
    cases b with
    | nil =>
      intro h _
      cases h
    | cons _ _ =>
      cases c with
      | nil =>
        intro _ h2
        cases h2
      | cons _ _ =>
        intro _ _
        rfl
  | cons x xs ih =>
    cases b with
    | nil =>
      intro h _
      cases h
    | cons y ys =>
      cases c with
      | nil =>
        intro _ h2
        cases h2
      | cons z zs =>
        intro h1 h2
        unfold cmpBytes at h1 h2 ⊢
        by_cases hxy : x < y
        · by_cases hyz : y < z
          · have hxz : x < z := Nat.lt_trans hxy hyz
            simp [hxz]
          · by_cases hzy : z < y
            · simp [hyz, hzy] at h2
            · have hyEqz : y = z := Nat.le_antisymm (Nat.not_lt.mp hzy) (Nat.not_lt.mp hyz)
              rw [← hyEqz]
              simp [hxy]
        · by_cases hyx : y < x
          · simp [hxy, hyx] at h1
          · have hxEqy : x = y := Nat.le_antisymm (Nat.not_lt.mp hyx) (Nat.not_lt.mp hxy)
            simp [hxy, hyx] at h1
            rw [hxEqy]
            by_cases hyz : y < z
            · simp [hyz]
            · by_cases hzy : z < y
              · simp [hyz, hzy] at h2
              · simp [hyz, hzy] at h2 ⊢
                exact ih ys zs h1 h2

private theorem insertSortedDedup_comm (a b : ReasonBytes) (l : List ReasonBytes) :
    insertSortedDedup a (insertSortedDedup b l) =
      insertSortedDedup b (insertSortedDedup a l) := by
  induction l with
  | nil =>
    unfold insertSortedDedup
    cases hab : cmpBytes a b with
    | lt =>
      have hba : cmpBytes b a = Ordering.gt := cmpBytes_lt_asymm a b hab
      simp [hab, hba, insertSortedDedup]
    | eq =>
      have hEq : a = b := cmpBytes_eq_iff a b hab
      subst hEq
      simp [cmpBytes_refl]
    | gt =>
      have hba : cmpBytes b a = Ordering.lt := cmpBytes_gt_iff_lt a b hab
      simp [hab, hba, insertSortedDedup]
  | cons y ys ih =>
    cases hay : cmpBytes a y with
    | lt =>
      cases hby : cmpBytes b y with
      | lt =>
        simp only [insertSortedDedup, hay, hby]
        cases hab : cmpBytes a b with
        | lt =>
          have hba : cmpBytes b a = Ordering.gt := cmpBytes_lt_asymm a b hab
          simp [insertSortedDedup, hab, hba, hby]
        | eq =>
          have hEq : a = b := cmpBytes_eq_iff a b hab
          subst hEq
          simp [insertSortedDedup, cmpBytes_refl]
        | gt =>
          have hba : cmpBytes b a = Ordering.lt := cmpBytes_gt_iff_lt a b hab
          simp [insertSortedDedup, hab, hba, hay]
      | eq =>
        have hbyEq : b = y := cmpBytes_eq_iff b y hby
        subst hbyEq
        have hba : cmpBytes b a = Ordering.gt := cmpBytes_lt_asymm a b hay
        simp [insertSortedDedup, hay, cmpBytes_refl, hba]
      | gt =>
        have hyb : cmpBytes y b = Ordering.lt := cmpBytes_gt_iff_lt b y hby
        have hab : cmpBytes a b = Ordering.lt := cmpBytes_lt_trans a y b hay hyb
        have hba : cmpBytes b a = Ordering.gt := cmpBytes_lt_asymm a b hab
        simp [insertSortedDedup, hay, hby, hba]
    | eq =>
      have hayEq : a = y := cmpBytes_eq_iff a y hay
      subst hayEq
      cases hby : cmpBytes b a with
      | lt =>
        have hab : cmpBytes a b = Ordering.gt := cmpBytes_lt_asymm b a hby
        simp [insertSortedDedup, hby, cmpBytes_refl, hab]
      | eq =>
        have hEq : b = a := cmpBytes_eq_iff b a hby
        subst hEq
        simp [insertSortedDedup, cmpBytes_refl]
      | gt =>
        simp [insertSortedDedup, hby, cmpBytes_refl]
    | gt =>
      cases hby : cmpBytes b y with
      | lt =>
        have hya : cmpBytes y a = Ordering.lt := cmpBytes_gt_iff_lt a y hay
        have hba : cmpBytes b a = Ordering.lt := cmpBytes_lt_trans b y a hby hya
        have hab : cmpBytes a b = Ordering.gt := cmpBytes_lt_asymm b a hba
        simp [insertSortedDedup, hay, hby, hab]
      | eq =>
        have hbyEq : b = y := cmpBytes_eq_iff b y hby
        subst hbyEq
        simp [insertSortedDedup, hay, cmpBytes_refl]
      | gt =>
        simp [insertSortedDedup, hay, hby, ih]

private theorem hasWallReading_perm (w : WallId) {xs ys : List WallReading}
    (h : List.Perm xs ys) :
    hasWallReading w xs = hasWallReading w ys := by
  induction h with
  | nil => rfl
  | cons x _ ih =>
    simp [hasWallReading, ih]
  | swap x y l =>
    unfold hasWallReading
    exact bool_or_left_comm (y.wall == w) (x.wall == w) (hasWallReading w l)
  | trans _ _ ih1 ih2 =>
    exact Eq.trans ih1 ih2

private theorem hasDenyReading_perm (w : WallId) {xs ys : List WallReading}
    (h : List.Perm xs ys) :
    hasDenyReading w xs = hasDenyReading w ys := by
  induction h with
  | nil => rfl
  | cons x _ ih =>
    simp [hasDenyReading, ih]
  | swap x y l =>
    unfold hasDenyReading
    exact bool_or_left_comm
      ((y.wall == w) && isDenyOutcome y.outcome)
      ((x.wall == w) && isDenyOutcome x.outcome)
      (hasDenyReading w l)
  | trans _ _ ih1 ih2 =>
    exact Eq.trans ih1 ih2

private theorem collectWallReasons_perm (w : WallId) {xs ys : List WallReading}
    (h : List.Perm xs ys) :
    collectWallReasons w xs = collectWallReasons w ys := by
  induction h with
  | nil => rfl
  | cons x _ ih =>
    simp [collectWallReasons, ih]
  | swap x y l =>
    unfold collectWallReasons
    by_cases hy : y.wall == w
    · by_cases hx : x.wall == w
      · simp only [hy, hx, ite_true]
        cases hry : outcomeReasonBytes y.outcome with
        | none =>
          cases hrx : outcomeReasonBytes x.outcome with
          | none => rfl
          | some rx => rfl
        | some ry =>
          cases hrx : outcomeReasonBytes x.outcome with
          | none => rfl
          | some rx =>
            exact insertSortedDedup_comm ry rx (collectWallReasons w l)
      · simp [hy, hx]
    · by_cases hx : x.wall == w
      · simp [hy, hx]
      · simp [hy, hx]
  | trans _ _ ih1 ih2 =>
    exact Eq.trans ih1 ih2

private theorem evalWallSlot_perm (w : WallId) {xs ys : List WallReading}
    (h : List.Perm xs ys) :
    evalWallSlot w xs = evalWallSlot w ys := by
  unfold evalWallSlot
  rw [hasWallReading_perm w h, hasDenyReading_perm w h, collectWallReasons_perm w h]

private theorem buildClosedWalls_perm {xs ys : List WallReading}
    (h : List.Perm xs ys) (ws : List WallId) :
    buildClosedWalls xs ws = buildClosedWalls ys ws := by
  induction ws with
  | nil => rfl
  | cons w tail ih =>
    unfold buildClosedWalls
    rw [evalWallSlot_perm w h, ih]

private theorem buildOpenWalls_perm {xs ys : List WallReading}
    (h : List.Perm xs ys) (ws : List WallId) :
    buildOpenWalls xs ws = buildOpenWalls ys ws := by
  induction ws with
  | nil => rfl
  | cons w tail ih =>
    unfold buildOpenWalls
    rw [evalWallSlot_perm w h, ih]

private theorem wallId_mem_allWallIds (w : WallId) : w ∈ allWallIds := by
  cases w <;> simp [allWallIds]

private theorem mem_implies_hasDenyReading (w : WallId) (xs : List WallReading)
    (r : WallReading) (hMem : r ∈ xs) (hWall : r.wall = w)
    (hDeny : isDenyOutcome r.outcome = true) :
    hasDenyReading w xs = true := by
  induction xs with
  | nil =>
    cases hMem
  | cons hd tl ih =>
    cases hMem with
    | head =>
      unfold hasDenyReading
      rw [hWall, hDeny]
      simp
    | tail _ hTail =>
      unfold hasDenyReading
      rw [ih hTail]
      simp

private theorem buildClosedWalls_nonempty_of_slot_some (xs : List WallReading)
    (ws : List WallId) (w : WallId) (reasons : List ReasonBytes)
    (hMem : w ∈ ws) (hSlot : evalWallSlot w xs = some reasons) :
    (buildClosedWalls xs ws).isEmpty = false := by
  induction ws with
  | nil =>
    cases hMem
  | cons u us ih =>
    cases hMem with
    | head =>
      unfold buildClosedWalls
      rw [hSlot]
      rfl
    | tail _ hTail =>
      unfold buildClosedWalls
      cases evalWallSlot u xs with
      | some _ => rfl
      | none => exact ih hTail

/- Theorem 1 (Panic-free totality): Every input list yields EvalResult.ok without panic. -/
theorem eval_admit_total (xs : List WallReading) :
    ∃ v : CoreAdmitDecision, eval_admit xs = EvalResult.ok v :=
  ⟨eval_admit_core xs, rfl⟩

/- Theorem 2 (Arbitrary List.Perm commutativity): Any permutation of wall readings
   produces the identical verdict, closed walls, canonical sorted reasons and open walls. -/
theorem eval_admit_perm_commutative {xs ys : List WallReading} (h : List.Perm xs ys) :
    eval_admit xs = eval_admit ys := by
  unfold eval_admit eval_admit_core
  rw [buildClosedWalls_perm h allWallIds, buildOpenWalls_perm h allWallIds]

/- Theorem 3 (Strict DENY on miss completeness): Whenever any of the 15 canonical walls
   is omitted, missing, unverified or closed, eval_admit returns Deny. -/
theorem eval_admit_deny_on_miss (xs : List WallReading) (w : WallId)
    (hFail : hasWallReading w xs = false ∨
      ∃ r : WallReading, r ∈ xs ∧ r.wall = w ∧ isDenyOutcome r.outcome = true) :
    (eval_admit_core xs).verdict = AdmitVerdict.deny := by
  have hSlot : ∃ reasons : List ReasonBytes, evalWallSlot w xs = some reasons := by
    cases hFail with
    | inl hMissing =>
      refine ⟨[missingReasonBytes], ?_⟩
      unfold evalWallSlot
      simp [hMissing]
    | inr hEx =>
      rcases hEx with ⟨r, hMem, hWall, hDeny⟩
      have hDenyFlag : hasDenyReading w xs = true :=
        mem_implies_hasDenyReading w xs r hMem hWall hDeny
      unfold evalWallSlot
      cases hSeen : hasWallReading w xs with
      | false =>
        exact ⟨[missingReasonBytes], rfl⟩
      | true =>
        simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hDenyFlag]
        cases hEmpty : (collectWallReasons w xs).isEmpty with
        | true => exact ⟨[closedReasonBytes], rfl⟩
        | false => exact ⟨collectWallReasons w xs, rfl⟩
  rcases hSlot with ⟨reasons, hEq⟩
  have hNonEmpty : (buildClosedWalls xs allWallIds).isEmpty = false :=
    buildClosedWalls_nonempty_of_slot_some xs allWallIds w reasons (wallId_mem_allWallIds w) hEq
  unfold eval_admit_core
  simp [hNonEmpty]

private theorem buildClosedWalls_nil_of_all_none (xs : List WallReading) (ws : List WallId)
    (hNone : ∀ w : WallId, evalWallSlot w xs = none) :
    buildClosedWalls xs ws = [] := by
  induction ws with
  | nil => rfl
  | cons w tail ih =>
    unfold buildClosedWalls
    rw [hNone w]
    exact ih

/- Theorem 4 (Empty input strict DENY on miss): Evaluating the empty list always denies. -/
theorem eval_admit_empty_denies :
    (eval_admit_core []).verdict = AdmitVerdict.deny :=
  eval_admit_deny_on_miss [] WallId.causalSequence (Or.inl rfl)

/- Theorem 5 (Soundness and completeness bi-implication): Allow holds iff every canonical
   wall has at least one reading and zero denying readings. -/
theorem eval_admit_allow_iff (xs : List WallReading) :
    (eval_admit_core xs).verdict = AdmitVerdict.allow ↔
      (∀ w : WallId, hasWallReading w xs = true ∧ hasDenyReading w xs = false) := by
  constructor
  · intro hAllow w
    have hEmpty : (buildClosedWalls xs allWallIds).isEmpty = true := by
      unfold eval_admit_core at hAllow
      cases hIsEmpty : (buildClosedWalls xs allWallIds).isEmpty with
      | true => rfl
      | false =>
        simp [hIsEmpty] at hAllow
    cases hSeen : hasWallReading w xs with
    | false =>
      have hSlot : evalWallSlot w xs = some [missingReasonBytes] := by
        unfold evalWallSlot
        simp [hSeen]
      have hNe := buildClosedWalls_nonempty_of_slot_some xs allWallIds w [missingReasonBytes]
        (wallId_mem_allWallIds w) hSlot
      rw [hEmpty] at hNe
      cases hNe
    | true =>
      cases hDeny : hasDenyReading w xs with
      | false => exact ⟨rfl, rfl⟩
      | true =>
        have hSlot : ∃ rs : List ReasonBytes, evalWallSlot w xs = some rs := by
          unfold evalWallSlot
          simp only [hSeen, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hDeny]
          cases hREmpty : (collectWallReasons w xs).isEmpty with
          | true => exact ⟨[closedReasonBytes], rfl⟩
          | false => exact ⟨collectWallReasons w xs, rfl⟩
        rcases hSlot with ⟨rs, hEq⟩
        have hNe := buildClosedWalls_nonempty_of_slot_some xs allWallIds w rs
          (wallId_mem_allWallIds w) hEq
        rw [hEmpty] at hNe
        cases hNe
  · intro hAll
    have hNone : ∀ w : WallId, evalWallSlot w xs = none := by
      intro w
      rcases hAll w with ⟨hSeen, hDeny⟩
      unfold evalWallSlot
      simp [hSeen, hDeny]
    have hClosedNil : buildClosedWalls xs allWallIds = [] :=
      buildClosedWalls_nil_of_all_none xs allWallIds hNone
    unfold eval_admit_core
    simp [hClosedNil]

end Aep29.AdmitKernel
