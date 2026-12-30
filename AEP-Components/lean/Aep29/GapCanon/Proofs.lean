/- Apache-2.0
   Deductive Lean 4 proofs over extracted GAP canonical serializer and policy
   composer kernel (Aep29.GapCanon.Extracted).
   Zero sorry placeholders and strictly standard Lean 4 core axioms only
   (propext, Quot.sound and Classical.choice).
   Proves:
   (1) Canonical serialization determinism as bit-identical List UInt8 bytes;
   (2) Canonical round-trip injectivity decode_canonical (encode_canonical c) = Result.ok c;
   (3) Monotonic meet-semilattice policy composition plus associativity,
       canonical commutativity and idempotence. -/

import Aep29.GapCanon.Extracted

namespace Aep29.GapCanon

/- Abstract strict total order contract for canonical sorting proofs. -/
structure StrictTotalOrder {α : Type} (cmp : α -> α -> Ordering) : Prop where
  refl : ∀ a, cmp a a = Ordering.eq
  eq_of_cmp : ∀ a b, cmp a b = Ordering.eq -> a = b
  asymm : ∀ a b, cmp a b = Ordering.lt -> cmp b a = Ordering.gt
  gt_iff_lt : ∀ a b, cmp a b = Ordering.gt -> cmp b a = Ordering.lt
  trans : ∀ a b c, cmp a b = Ordering.lt -> cmp b c = Ordering.lt -> cmp a c = Ordering.lt

/- Strictly ascending sorted list predicate under comparator cmp. -/
inductive IsStrictSorted {α : Type} (cmp : α -> α -> Ordering) : List α -> Prop where
  | nil : IsStrictSorted cmp []
  | cons : ∀ (x : α) (xs : List α),
      (∀ y : α, y ∈ xs -> cmp x y = Ordering.lt) ->
      IsStrictSorted cmp xs ->
      IsStrictSorted cmp (x :: xs)

private theorem uint8_toNat_inj (a b : UInt8) (h : a.toNat = b.toNat) : a = b := by
  rcases a with ⟨⟨⟨an, ha⟩⟩⟩
  rcases b with ⟨⟨⟨bn, hb⟩⟩⟩
  have hEq : an = bn := h
  subst hEq
  rfl

private theorem strictOrder_cmpByte : StrictTotalOrder cmpByte := by
  constructor
  · intro a
    unfold cmpByte
    simp [Nat.lt_irrefl]
  · intro a b h
    unfold cmpByte at h
    by_cases hab : a.toNat < b.toNat
    · simp [hab] at h
    · by_cases hba : b.toNat < a.toNat
      · simp [hab, hba] at h
      · exact uint8_toNat_inj a b (Nat.le_antisymm (Nat.not_lt.mp hba) (Nat.not_lt.mp hab))
  · intro a b h
    unfold cmpByte at h ⊢
    by_cases hab : a.toNat < b.toNat
    · have hba : ¬ (b.toNat < a.toNat) := Nat.lt_asymm hab
      simp [hab, hba]
    · by_cases hba : b.toNat < a.toNat
      · simp [hab, hba] at h
      · simp [hab, hba] at h
  · intro a b h
    unfold cmpByte at h ⊢
    by_cases hab : a.toNat < b.toNat
    · simp [hab] at h
    · by_cases hba : b.toNat < a.toNat
      · simp [hba]
      · simp [hab, hba] at h
  · intro a b c h1 h2
    unfold cmpByte at h1 h2 ⊢
    by_cases hab : a.toNat < b.toNat
    · by_cases hbc : b.toNat < c.toNat
      · simp [Nat.lt_trans hab hbc]
      · by_cases hcb : c.toNat < b.toNat
        · simp [hbc, hcb] at h2
        · simp [hbc, hcb] at h2
    · by_cases hba : b.toNat < a.toNat
      · simp [hab, hba] at h1
      · simp [hab, hba] at h1

private theorem cmpByteStr_refl (a : ByteStr) : cmpByteStr a a = Ordering.eq := by
  induction a with
  | nil => rfl
  | cons x xs ih =>
    unfold cmpByteStr
    rw [strictOrder_cmpByte.refl x]
    exact ih

private theorem cmpByteStr_eq (a b : ByteStr) : cmpByteStr a b = Ordering.eq -> a = b := by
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
      unfold cmpByteStr at h
      cases hxy : cmpByte x y with
      | lt =>
        rw [hxy] at h
        cases h
      | gt =>
        rw [hxy] at h
        cases h
      | eq =>
        rw [hxy] at h
        have hHead : x = y := strictOrder_cmpByte.eq_of_cmp x y hxy
        have hTail : xs = ys := ih ys h
        rw [hHead, hTail]

private theorem cmpByteStr_asymm (a b : ByteStr) :
    cmpByteStr a b = Ordering.lt -> cmpByteStr b a = Ordering.gt := by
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
      unfold cmpByteStr at h ⊢
      cases hxy : cmpByte x y with
      | lt =>
        rw [strictOrder_cmpByte.asymm x y hxy]
      | gt =>
        rw [hxy] at h
        cases h
      | eq =>
        rw [hxy] at h
        have hHead : x = y := strictOrder_cmpByte.eq_of_cmp x y hxy
        subst hHead
        rw [strictOrder_cmpByte.refl x]
        exact ih ys h

private theorem cmpByteStr_gt_iff_lt (a b : ByteStr) :
    cmpByteStr a b = Ordering.gt -> cmpByteStr b a = Ordering.lt := by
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
      unfold cmpByteStr at h ⊢
      cases hxy : cmpByte x y with
      | lt =>
        rw [hxy] at h
        cases h
      | gt =>
        rw [strictOrder_cmpByte.gt_iff_lt x y hxy]
      | eq =>
        rw [hxy] at h
        have hHead : x = y := strictOrder_cmpByte.eq_of_cmp x y hxy
        subst hHead
        rw [strictOrder_cmpByte.refl x]
        exact ih ys h

private theorem cmpByteStr_trans (a b c : ByteStr) :
    cmpByteStr a b = Ordering.lt ->
    cmpByteStr b c = Ordering.lt ->
    cmpByteStr a c = Ordering.lt := by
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
        unfold cmpByteStr at h1 h2 ⊢
        cases hxy : cmpByte x y with
        | gt =>
          rw [hxy] at h1
          cases h1
        | lt =>
          cases hyz : cmpByte y z with
          | gt =>
            rw [hyz] at h2
            cases h2
          | lt =>
            rw [strictOrder_cmpByte.trans x y z hxy hyz]
          | eq =>
            have hyEqz : y = z := strictOrder_cmpByte.eq_of_cmp y z hyz
            subst hyEqz
            rw [hxy]
        | eq =>
          rw [hxy] at h1
          have hxEqy : x = y := strictOrder_cmpByte.eq_of_cmp x y hxy
          subst hxEqy
          cases hyz : cmpByte x z with
          | gt =>
            rw [hyz] at h2
            cases h2
          | lt =>
            rw [hyz]
          | eq =>
            rw [hyz] at h2
            rw [hyz]
            exact ih ys zs h1 h2

private theorem strictOrder_cmpByteStr : StrictTotalOrder cmpByteStr :=
  ⟨cmpByteStr_refl, cmpByteStr_eq, cmpByteStr_asymm, cmpByteStr_gt_iff_lt, cmpByteStr_trans⟩

private theorem strictOrder_cmpAgentPerm : StrictTotalOrder cmpAgentPerm := by
  constructor
  · intro a
    unfold cmpAgentPerm
    rw [strictOrder_cmpByteStr.refl a.agentId, strictOrder_cmpByteStr.refl a.action]
  · intro a b h
    unfold cmpAgentPerm at h
    cases h1 : cmpByteStr a.agentId b.agentId with
    | lt =>
      rw [h1] at h
      cases h
    | gt =>
      rw [h1] at h
      cases h
    | eq =>
      rw [h1] at h
      have hId : a.agentId = b.agentId := strictOrder_cmpByteStr.eq_of_cmp a.agentId b.agentId h1
      have hAct : a.action = b.action := strictOrder_cmpByteStr.eq_of_cmp a.action b.action h
      cases a
      cases b
      cases hId
      cases hAct
      rfl
  · intro a b h
    unfold cmpAgentPerm at h ⊢
    cases h1 : cmpByteStr a.agentId b.agentId with
    | lt =>
      rw [strictOrder_cmpByteStr.asymm a.agentId b.agentId h1]
    | gt =>
      rw [h1] at h
      cases h
    | eq =>
      rw [h1] at h
      have hId : a.agentId = b.agentId := strictOrder_cmpByteStr.eq_of_cmp a.agentId b.agentId h1
      rw [hId, strictOrder_cmpByteStr.refl b.agentId]
      exact strictOrder_cmpByteStr.asymm a.action b.action h
  · intro a b h
    unfold cmpAgentPerm at h ⊢
    cases h1 : cmpByteStr a.agentId b.agentId with
    | lt =>
      rw [h1] at h
      cases h
    | gt =>
      rw [strictOrder_cmpByteStr.gt_iff_lt a.agentId b.agentId h1]
    | eq =>
      rw [h1] at h
      have hId : a.agentId = b.agentId := strictOrder_cmpByteStr.eq_of_cmp a.agentId b.agentId h1
      rw [hId, strictOrder_cmpByteStr.refl b.agentId]
      exact strictOrder_cmpByteStr.gt_iff_lt a.action b.action h
  · intro a b c h1 h2
    unfold cmpAgentPerm at h1 h2 ⊢
    cases hab : cmpByteStr a.agentId b.agentId with
    | gt =>
      rw [hab] at h1
      cases h1
    | lt =>
      cases hbc : cmpByteStr b.agentId c.agentId with
      | gt =>
        rw [hbc] at h2
        cases h2
      | lt =>
        rw [strictOrder_cmpByteStr.trans a.agentId b.agentId c.agentId hab hbc]
      | eq =>
        have hEq : b.agentId = c.agentId := strictOrder_cmpByteStr.eq_of_cmp b.agentId c.agentId hbc
        rw [← hEq, hab]
    | eq =>
      rw [hab] at h1
      have hEq : a.agentId = b.agentId := strictOrder_cmpByteStr.eq_of_cmp a.agentId b.agentId hab
      rw [hEq]
      cases hbc : cmpByteStr b.agentId c.agentId with
      | gt =>
        rw [hbc] at h2
        cases h2
      | lt =>
        rw [hbc]
      | eq =>
        rw [hbc] at h2
        rw [hbc]
        exact strictOrder_cmpByteStr.trans a.action b.action c.action h1 h2

private theorem strictOrder_cmpPolicyAttr : StrictTotalOrder cmpPolicyAttr := by
  constructor
  · intro a
    unfold cmpPolicyAttr
    rw [strictOrder_cmpByteStr.refl a.key, strictOrder_cmpByteStr.refl a.value]
  · intro a b h
    unfold cmpPolicyAttr at h
    cases h1 : cmpByteStr a.key b.key with
    | lt =>
      rw [h1] at h
      cases h
    | gt =>
      rw [h1] at h
      cases h
    | eq =>
      rw [h1] at h
      have hKey : a.key = b.key := strictOrder_cmpByteStr.eq_of_cmp a.key b.key h1
      have hVal : a.value = b.value := strictOrder_cmpByteStr.eq_of_cmp a.value b.value h
      cases a
      cases b
      cases hKey
      cases hVal
      rfl
  · intro a b h
    unfold cmpPolicyAttr at h ⊢
    cases h1 : cmpByteStr a.key b.key with
    | lt =>
      rw [strictOrder_cmpByteStr.asymm a.key b.key h1]
    | gt =>
      rw [h1] at h
      cases h
    | eq =>
      rw [h1] at h
      have hKey : a.key = b.key := strictOrder_cmpByteStr.eq_of_cmp a.key b.key h1
      rw [hKey, strictOrder_cmpByteStr.refl b.key]
      exact strictOrder_cmpByteStr.asymm a.value b.value h
  · intro a b h
    unfold cmpPolicyAttr at h ⊢
    cases h1 : cmpByteStr a.key b.key with
    | lt =>
      rw [h1] at h
      cases h
    | gt =>
      rw [strictOrder_cmpByteStr.gt_iff_lt a.key b.key h1]
    | eq =>
      rw [h1] at h
      have hKey : a.key = b.key := strictOrder_cmpByteStr.eq_of_cmp a.key b.key h1
      rw [hKey, strictOrder_cmpByteStr.refl b.key]
      exact strictOrder_cmpByteStr.gt_iff_lt a.value b.value h
  · intro a b c h1 h2
    unfold cmpPolicyAttr at h1 h2 ⊢
    cases hab : cmpByteStr a.key b.key with
    | gt =>
      rw [hab] at h1
      cases h1
    | lt =>
      cases hbc : cmpByteStr b.key c.key with
      | gt =>
        rw [hbc] at h2
        cases h2
      | lt =>
        rw [strictOrder_cmpByteStr.trans a.key b.key c.key hab hbc]
      | eq =>
        have hEq : b.key = c.key := strictOrder_cmpByteStr.eq_of_cmp b.key c.key hbc
        rw [← hEq, hab]
    | eq =>
      rw [hab] at h1
      have hEq : a.key = b.key := strictOrder_cmpByteStr.eq_of_cmp a.key b.key hab
      rw [hEq]
      cases hbc : cmpByteStr b.key c.key with
      | gt =>
        rw [hbc] at h2
        cases h2
      | lt =>
        rw [hbc]
      | eq =>
        rw [hbc] at h2
        rw [hbc]
        exact strictOrder_cmpByteStr.trans a.value b.value c.value h1 h2

/- Generic membership, strict-sortedness and uniqueness proofs for canonical lists. -/
private theorem mem_insertSortedDedupBy {α : Type} {cmp : α -> α -> Ordering}
    (hOrd : StrictTotalOrder cmp) (x z : α) (l : List α) :
    z ∈ insertSortedDedupBy cmp x l ↔ z = x ∨ z ∈ l := by
  induction l with
  | nil =>
    simp [insertSortedDedupBy]
  | cons y ys ih =>
    unfold insertSortedDedupBy
    cases hxy : cmp x y with
    | lt =>
      simp [List.mem_cons]
    | eq =>
      have hEq : x = y := hOrd.eq_of_cmp x y hxy
      subst hEq
      constructor
      · intro h
        exact Or.inr h
      · intro h
        cases h with
        | inl hzx =>
          subst hzx
          exact List.Mem.head ys
        | inr hIn => exact hIn
    | gt =>
      constructor
      · intro h
        cases h with
        | head => exact Or.inr (List.Mem.head ys)
        | tail _ hTail =>
          cases (ih.mp hTail) with
          | inl hzx => exact Or.inl hzx
          | inr hInYs => exact Or.inr (List.Mem.tail y hInYs)
      · intro h
        cases h with
        | inl hzx => exact List.Mem.tail y (ih.mpr (Or.inl hzx))
        | inr hIn =>
          cases hIn with
          | head => exact List.Mem.head _
          | tail _ hInYs => exact List.Mem.tail y (ih.mpr (Or.inr hInYs))

private theorem sorted_insertSortedDedupBy {α : Type} {cmp : α -> α -> Ordering}
    (hOrd : StrictTotalOrder cmp) (x : α) (l : List α) (hS : IsStrictSorted cmp l) :
    IsStrictSorted cmp (insertSortedDedupBy cmp x l) := by
  induction hS with
  | nil =>
    unfold insertSortedDedupBy
    exact IsStrictSorted.cons x [] (fun _ h => by cases h) IsStrictSorted.nil
  | cons y ys hyLt hSys ih =>
    unfold insertSortedDedupBy
    cases hxy : cmp x y with
    | lt =>
      apply IsStrictSorted.cons x (y :: ys)
      · intro w hw
        cases hw with
        | head => exact hxy
        | tail _ hwYs => exact hOrd.trans x y w hxy (hyLt w hwYs)
      · exact IsStrictSorted.cons y ys hyLt hSys
    | eq =>
      exact IsStrictSorted.cons y ys hyLt hSys
    | gt =>
      apply IsStrictSorted.cons y (insertSortedDedupBy cmp x ys)
      · intro w hw
        cases (mem_insertSortedDedupBy hOrd x w ys).mp hw with
        | inl hwx =>
          subst hwx
          exact hOrd.gt_iff_lt x y hxy
        | inr hwYs => exact hyLt w hwYs
      · exact ih

private theorem mem_sortDedupBy {α : Type} {cmp : α -> α -> Ordering}
    (hOrd : StrictTotalOrder cmp) (z : α) (l : List α) :
    z ∈ sortDedupBy cmp l ↔ z ∈ l := by
  induction l with
  | nil =>
    simp [sortDedupBy]
  | cons x xs ih =>
    unfold sortDedupBy
    rw [mem_insertSortedDedupBy hOrd x z (sortDedupBy cmp xs), ih, List.mem_cons]

private theorem sorted_sortDedupBy {α : Type} {cmp : α -> α -> Ordering}
    (hOrd : StrictTotalOrder cmp) (l : List α) :
    IsStrictSorted cmp (sortDedupBy cmp l) := by
  induction l with
  | nil => exact IsStrictSorted.nil
  | cons x xs ih =>
    unfold sortDedupBy
    exact sorted_insertSortedDedupBy hOrd x (sortDedupBy cmp xs) ih

private theorem strictSorted_unique {α : Type} {cmp : α -> α -> Ordering}
    (hOrd : StrictTotalOrder cmp) (l1 l2 : List α)
    (hS1 : IsStrictSorted cmp l1) (hS2 : IsStrictSorted cmp l2)
    (hMem : listMemEquiv l1 l2) : l1 = l2 := by
  induction l1 generalizing l2 with
  | nil =>
    cases l2 with
    | nil => rfl
    | cons y ys =>
      have hContra : y ∈ ([] : List α) := (hMem y).mpr (List.Mem.head ys)
      cases hContra
  | cons x xs ih =>
    cases l2 with
    | nil =>
      have hContra : x ∈ ([] : List α) := (hMem x).mp (List.Mem.head xs)
      cases hContra
    | cons y ys =>
      cases hS1 with
      | cons _ _ hxLt hSxs =>
        cases hS2 with
        | cons _ _ hyLt hSys =>
          have hxy : x = y := by
            have hxIn : x ∈ y :: ys := (hMem x).mp (List.Mem.head xs)
            cases hxIn with
            | head => rfl
            | tail _ hxYs =>
              have hyIn : y ∈ x :: xs := (hMem y).mpr (List.Mem.head ys)
              cases hyIn with
              | head => rfl
              | tail _ hyXs =>
                have h1 : cmp y x = Ordering.lt := hyLt x hxYs
                have h2 : cmp x y = Ordering.lt := hxLt y hyXs
                have h3 : cmp y x = Ordering.gt := hOrd.asymm x y h2
                rw [h1] at h3
                cases h3
          subst hxy
          have hTailMem : listMemEquiv xs ys := by
            intro z
            constructor
            · intro hzXs
              have hzx : cmp x z = Ordering.lt := hxLt z hzXs
              have hzIn : z ∈ x :: ys := (hMem z).mp (List.Mem.tail x hzXs)
              cases hzIn with
              | head =>
                rw [hOrd.refl x] at hzx
                cases hzx
              | tail _ hzYs => exact hzYs
            · intro hzYs
              have hzx : cmp x z = Ordering.lt := hyLt z hzYs
              have hzIn : z ∈ x :: xs := (hMem z).mpr (List.Mem.tail x hzYs)
              cases hzIn with
              | head =>
                rw [hOrd.refl x] at hzx
                cases hzx
              | tail _ hzXs => exact hzXs
          have hEqTail : xs = ys := ih ys hSxs hSys hTailMem
          rw [hEqTail]

private theorem sortDedupBy_eq_of_mem_equiv {α : Type} {cmp : α -> α -> Ordering}
    (hOrd : StrictTotalOrder cmp) {a b : List α} (h : listMemEquiv a b) :
    sortDedupBy cmp a = sortDedupBy cmp b := by
  apply strictSorted_unique hOrd
  · exact sorted_sortDedupBy hOrd a
  · exact sorted_sortDedupBy hOrd b
  · intro z
    rw [mem_sortDedupBy hOrd z a, mem_sortDedupBy hOrd z b]
    exact h z

private theorem sortDedupBy_idempotent {α : Type} {cmp : α -> α -> Ordering}
    (hOrd : StrictTotalOrder cmp) (a : List α) :
    sortDedupBy cmp (sortDedupBy cmp a) = sortDedupBy cmp a := by
  apply sortDedupBy_eq_of_mem_equiv hOrd
  intro z
  exact mem_sortDedupBy hOrd z a

private theorem containsBy_eq_true_iff {α : Type} {cmp : α -> α -> Ordering}
    (hOrd : StrictTotalOrder cmp) (xs : List α) (x : α) :
    containsBy cmp xs x = true ↔ x ∈ xs := by
  induction xs with
  | nil =>
    simp [containsBy]
  | cons y ys ih =>
    unfold containsBy
    cases hyx : cmp y x with
    | eq =>
      have hEq : y = x := hOrd.eq_of_cmp y x hyx
      subst hEq
      simp
    | lt =>
      constructor
      · intro h
        exact List.Mem.tail y (ih.mp h)
      · intro h
        cases h with
        | head =>
          rw [hOrd.refl y] at hyx
          cases hyx
        | tail _ hIn => exact ih.mpr hIn
    | gt =>
      constructor
      · intro h
        exact List.Mem.tail y (ih.mp h)
      · intro h
        cases h with
        | head =>
          rw [hOrd.refl y] at hyx
          cases hyx
        | tail _ hIn => exact ih.mpr hIn

private theorem mem_unionSortedBy {α : Type} {cmp : α -> α -> Ordering}
    (hOrd : StrictTotalOrder cmp) (a b : List α) (z : α) :
    z ∈ unionSortedBy cmp a b ↔ z ∈ a ∨ z ∈ b := by
  unfold unionSortedBy
  rw [mem_sortDedupBy hOrd z (a ++ b), List.mem_append]

private theorem mem_intersectSortedBy {α : Type} {cmp : α -> α -> Ordering}
    (hOrd : StrictTotalOrder cmp) (a b : List α) (z : α) :
    z ∈ intersectSortedBy cmp a b ↔ z ∈ a ∧ z ∈ b := by
  unfold intersectSortedBy
  rw [mem_sortDedupBy hOrd z (a.filter (fun x => containsBy cmp b x)), List.mem_filter]
  rw [containsBy_eq_true_iff hOrd b z]

private theorem unionSortedBy_assoc {α : Type} {cmp : α -> α -> Ordering}
    (hOrd : StrictTotalOrder cmp) (a b c : List α) :
    unionSortedBy cmp (unionSortedBy cmp a b) c = unionSortedBy cmp a (unionSortedBy cmp b c) := by
  apply strictSorted_unique hOrd
  · exact sorted_sortDedupBy hOrd _
  · exact sorted_sortDedupBy hOrd _
  · intro z
    rw [mem_unionSortedBy hOrd, mem_unionSortedBy hOrd, mem_unionSortedBy hOrd, mem_unionSortedBy hOrd]
    exact or_assoc

private theorem unionSortedBy_comm {α : Type} {cmp : α -> α -> Ordering}
    (hOrd : StrictTotalOrder cmp) (a b : List α) :
    unionSortedBy cmp a b = unionSortedBy cmp b a := by
  apply strictSorted_unique hOrd
  · exact sorted_sortDedupBy hOrd _
  · exact sorted_sortDedupBy hOrd _
  · intro z
    rw [mem_unionSortedBy hOrd, mem_unionSortedBy hOrd]
    exact or_comm

private theorem unionSortedBy_idem {α : Type} {cmp : α -> α -> Ordering}
    (hOrd : StrictTotalOrder cmp) (a : List α) :
    unionSortedBy cmp a a = sortDedupBy cmp a := by
  apply strictSorted_unique hOrd
  · exact sorted_sortDedupBy hOrd _
  · exact sorted_sortDedupBy hOrd _
  · intro z
    rw [mem_unionSortedBy hOrd, mem_sortDedupBy hOrd]
    exact or_self (z ∈ a)

private theorem intersectSortedBy_assoc {α : Type} {cmp : α -> α -> Ordering}
    (hOrd : StrictTotalOrder cmp) (a b c : List α) :
    intersectSortedBy cmp (intersectSortedBy cmp a b) c =
      intersectSortedBy cmp a (intersectSortedBy cmp b c) := by
  apply strictSorted_unique hOrd
  · exact sorted_sortDedupBy hOrd _
  · exact sorted_sortDedupBy hOrd _
  · intro z
    rw [mem_intersectSortedBy hOrd, mem_intersectSortedBy hOrd,
        mem_intersectSortedBy hOrd, mem_intersectSortedBy hOrd]
    exact and_assoc

private theorem intersectSortedBy_comm {α : Type} {cmp : α -> α -> Ordering}
    (hOrd : StrictTotalOrder cmp) (a b : List α) :
    intersectSortedBy cmp a b = intersectSortedBy cmp b a := by
  apply strictSorted_unique hOrd
  · exact sorted_sortDedupBy hOrd _
  · exact sorted_sortDedupBy hOrd _
  · intro z
    rw [mem_intersectSortedBy hOrd, mem_intersectSortedBy hOrd]
    exact and_comm

private theorem intersectSortedBy_idem {α : Type} {cmp : α -> α -> Ordering}
    (hOrd : StrictTotalOrder cmp) (a : List α) :
    intersectSortedBy cmp a a = sortDedupBy cmp a := by
  apply strictSorted_unique hOrd
  · exact sorted_sortDedupBy hOrd _
  · exact sorted_sortDedupBy hOrd _
  · intro z
    rw [mem_intersectSortedBy hOrd, mem_sortDedupBy hOrd]
    exact and_self (z ∈ a)

private theorem allContainedBy_eq_true_iff {α : Type} {cmp : α -> α -> Ordering}
    (hOrd : StrictTotalOrder cmp) (required provided : List α) :
    allContainedBy cmp required provided = true ↔ ∀ r : α, r ∈ required -> r ∈ provided := by
  induction required with
  | nil =>
    constructor
    · intro _ r hMem
      cases hMem
    · intro _
      rfl
  | cons hd tl ih =>
    unfold allContainedBy
    rw [Bool.and_eq_true, containsBy_eq_true_iff hOrd provided hd, ih]
    constructor
    · intro ⟨hHd, hTl⟩ r hMem
      cases hMem with
      | head => exact hHd
      | tail _ hIn => exact hTl r hIn
    · intro hAll
      exact ⟨hAll hd (List.Mem.head tl), fun r hIn => hAll r (List.Mem.tail hd hIn)⟩

/- Part 1: Canonicalization and bit-identical byte serialization determinism. -/

private theorem canonicalize_ast_eq_of_equiv (a b : GapPolicyAst) (h : ast_equiv a b) :
    canonicalize_ast a = canonicalize_ast b := by
  rcases h with ⟨hVer, hAk, hCk, hW, hEn, hSt, hDom, hId, hG, hWr, hP, hInv, hDen, hAttr⟩
  unfold canonicalize_ast
  rw [hVer, hAk, hCk, hW, hEn, hSt]
  rw [sortDedupBy_eq_of_mem_equiv strictOrder_cmpByteStr hDom]
  rw [sortDedupBy_eq_of_mem_equiv strictOrder_cmpByteStr hId]
  rw [sortDedupBy_eq_of_mem_equiv strictOrder_cmpByteStr hG]
  rw [sortDedupBy_eq_of_mem_equiv strictOrder_cmpByteStr hWr]
  rw [sortDedupBy_eq_of_mem_equiv strictOrder_cmpAgentPerm hP]
  rw [sortDedupBy_eq_of_mem_equiv strictOrder_cmpByteStr hInv]
  rw [sortDedupBy_eq_of_mem_equiv strictOrder_cmpByteStr hDen]
  rw [sortDedupBy_eq_of_mem_equiv strictOrder_cmpPolicyAttr hAttr]

/- Theorem 1 (Canonical serialization determinism): Equivalent GAP Policy ASTs produce
   bit-identical List UInt8 bytes after canonicalization and encoding. -/
theorem canonical_serialization_determinism (a b : GapPolicyAst) (h : ast_equiv a b) :
    encode_canonical (canonicalize_ast a) = encode_canonical (canonicalize_ast b) := by
  rw [canonicalize_ast_eq_of_equiv a b h]

/- Theorem 2 (Canonicalization idempotence): Canonicalizing an already canonical AST
   produces the identical AST. -/
theorem canonicalize_ast_idempotent (a : GapPolicyAst) :
    canonicalize_ast (canonicalize_ast a) = canonicalize_ast a := by
  unfold canonicalize_ast
  simp only [
    sortDedupBy_idempotent strictOrder_cmpByteStr,
    sortDedupBy_idempotent strictOrder_cmpAgentPerm,
    sortDedupBy_idempotent strictOrder_cmpPolicyAttr
  ]

/- Part 2: Canonical round-trip injectivity over List UInt8 byte streams. -/

private theorem decodeNibbleByte_stop (d : Nat) (h : d < 16) :
    decodeNibbleByte (nibbleStopByte d) = some (false, d) := by
  match d with
  | 0 => rfl | 1 => rfl | 2 => rfl | 3 => rfl
  | 4 => rfl | 5 => rfl | 6 => rfl | 7 => rfl
  | 8 => rfl | 9 => rfl | 10 => rfl | 11 => rfl
  | 12 => rfl | 13 => rfl | 14 => rfl | 15 => rfl
  | n + 16 =>
    exfalso
    exact Nat.not_lt_of_ge (Nat.le_add_left 16 n) h

private theorem decodeNibbleByte_cont (d : Nat) (h : d < 16) :
    decodeNibbleByte (nibbleContByte d) = some (true, d) := by
  match d with
  | 0 => rfl | 1 => rfl | 2 => rfl | 3 => rfl
  | 4 => rfl | 5 => rfl | 6 => rfl | 7 => rfl
  | 8 => rfl | 9 => rfl | 10 => rfl | 11 => rfl
  | 12 => rfl | 13 => rfl | 14 => rfl | 15 => rfl
  | n + 16 =>
    exfalso
    exact Nat.not_lt_of_ge (Nat.le_add_left 16 n) h

private theorem decodeVarNat_encodeVarNat (n : Nat) (rest : List UInt8) :
    decodeVarNat (encodeVarNat n ++ rest) = Result.ok (n, rest) := by
  conv => lhs; rw [encodeVarNat]
  split
  · rename_i hLt
    simp only [List.cons_append, List.nil_append]
    unfold decodeVarNat
    rw [decodeNibbleByte_stop n hLt]
  · rename_i hGe
    have hMod : n % 16 < 16 := Nat.mod_lt n (by decide : 0 < 16)
    have hDivPos : 0 < n / 16 := Nat.div_pos (Nat.le_of_not_lt hGe) (by decide : 0 < 16)
    simp only [List.cons_append]
    unfold decodeVarNat
    rw [decodeNibbleByte_cont (n % 16) hMod]
    have ih := decodeVarNat_encodeVarNat (n / 16) rest
    rw [ih]
    cases hQ : n / 16 with
    | zero =>
      rw [hQ] at hDivPos
      cases hDivPos
    | succ q =>
      have hDivMod : 16 * (q + 1) + n % 16 = n := by
        rw [← hQ]
        exact Nat.div_add_mod n 16
      have hEq : n % 16 + 16 * (q + 1) = n := by
        rw [Nat.add_comm]
        exact hDivMod
      rw [hEq]
termination_by n
decreasing_by
  exact Nat.div_lt_self
    (Nat.lt_of_lt_of_le (by decide : 0 < 16) (Nat.le_of_not_lt hGe))
    (by decide : 1 < 16)

private theorem takeExact_append (xs rest : List UInt8) :
    takeExact xs.length (xs ++ rest) = some (xs, rest) := by
  induction xs with
  | nil => rfl
  | cons b bs ih =>
    simp only [List.length_cons, List.cons_append, takeExact]
    rw [ih]

private theorem decodeByteStr_encodeByteStr (bs : ByteStr) (rest : List UInt8) :
    decodeByteStr (encodeByteStr bs ++ rest) = Result.ok (bs, rest) := by
  unfold encodeByteStr decodeByteStr
  rw [List.append_assoc, decodeVarNat_encodeVarNat, takeExact_append]

private theorem decodePerm_encodePerm (p : AgentPermission) (rest : List UInt8) :
    decodePerm (encodePerm p ++ rest) = Result.ok (p, rest) := by
  cases p with
  | mk agentId action =>
    unfold encodePerm decodePerm
    rw [List.append_assoc, decodeByteStr_encodeByteStr, decodeByteStr_encodeByteStr]

private theorem decodeAttr_encodeAttr (a : PolicyAttr) (rest : List UInt8) :
    decodeAttr (encodeAttr a ++ rest) = Result.ok (a, rest) := by
  cases a with
  | mk key value =>
    unfold encodeAttr decodeAttr
    rw [List.append_assoc, decodeByteStr_encodeByteStr, decodeByteStr_encodeByteStr]

private theorem decodeCount_encodeItems {α : Type}
    (enc : α -> List UInt8) (dec : List UInt8 -> Result (α × List UInt8))
    (hItem : ∀ (x : α) (rest : List UInt8), dec (enc x ++ rest) = Result.ok (x, rest))
    (xs : List α) (rest : List UInt8) :
    decodeCount dec xs.length (encodeItems enc xs ++ rest) = Result.ok (xs, rest) := by
  induction xs with
  | nil => rfl
  | cons x tl ih =>
    simp only [List.length_cons, encodeItems, List.append_assoc, decodeCount]
    rw [hItem x (encodeItems enc tl ++ rest), ih]

private theorem decodeList_encodeList {α : Type}
    (enc : α -> List UInt8) (dec : List UInt8 -> Result (α × List UInt8))
    (hItem : ∀ (x : α) (rest : List UInt8), dec (enc x ++ rest) = Result.ok (x, rest))
    (xs : List α) (rest : List UInt8) :
    decodeList dec (encodeList enc xs ++ rest) = Result.ok (xs, rest) := by
  unfold encodeList decodeList
  rw [List.append_assoc, decodeVarNat_encodeVarNat, decodeCount_encodeItems enc dec hItem xs rest]

private theorem actionKindFromTag_tag (k : ActionKind) :
    actionKindFromTag (actionKindTag k) = Result.ok k := by
  cases k <;> rfl

private theorem compositionKindFromTag_tag (k : CompositionKind) :
    compositionKindFromTag (compositionKindTag k) = Result.ok k := by
  cases k <;> rfl

private theorem stabilityFromTag_tag (s : Stability) :
    stabilityFromTag (stabilityTag s) = Result.ok s := by
  cases s <;> rfl

private theorem decodeBoolByte_encodeBoolByte (b : Bool) :
    decodeBoolByte (encodeBoolByte b) = Result.ok b := by
  cases b <;> rfl

/- Theorem 3 (Canonical round-trip injectivity): Decoding any canonical byte encoding
   recovers the exact original GapPolicyAst with zero information loss. -/
theorem canonical_roundtrip_injectivity (c : GapPolicyAst) :
    decode_canonical (encode_canonical c) = Result.ok c := by
  cases c with
  | mk schemaVersion addressDomains addressIds guards actionKind compositionKind
       weightMicros enabled stability requiredWraps allowedPermissions
       hardInvariants deniedActions attributes =>
    unfold encode_canonical canonicalHeader
    simp only [List.append_assoc, List.cons_append, List.nil_append]
    unfold decode_canonical
    rw [decodeVarNat_encodeVarNat]
    simp only [List.cons_append]
    rw [actionKindFromTag_tag actionKind, compositionKindFromTag_tag compositionKind]
    rw [decodeVarNat_encodeVarNat]
    simp only [List.cons_append]
    rw [decodeBoolByte_encodeBoolByte enabled, stabilityFromTag_tag stability]
    rw [decodeList_encodeList encodeByteStr decodeByteStr decodeByteStr_encodeByteStr]
    rw [decodeList_encodeList encodeByteStr decodeByteStr decodeByteStr_encodeByteStr]
    rw [decodeList_encodeList encodeByteStr decodeByteStr decodeByteStr_encodeByteStr]
    rw [decodeList_encodeList encodeByteStr decodeByteStr decodeByteStr_encodeByteStr]
    rw [decodeList_encodeList encodePerm decodePerm decodePerm_encodePerm]
    rw [decodeList_encodeList encodeByteStr decodeByteStr decodeByteStr_encodeByteStr]
    rw [decodeList_encodeList encodeByteStr decodeByteStr decodeByteStr_encodeByteStr]
    have hLast := decodeList_encodeList encodeAttr decodeAttr decodeAttr_encodeAttr attributes []
    rw [List.append_nil] at hLast
    rw [hLast]

/- Theorem 4 (Strict encoder injectivity corollary): Equal canonical byte vectors
   imply equal GapPolicyAst structures. -/
theorem encode_canonical_injective (c1 c2 : GapPolicyAst)
    (h : encode_canonical c1 = encode_canonical c2) : c1 = c2 := by
  have h1 : decode_canonical (encode_canonical c1) = Result.ok c1 :=
    canonical_roundtrip_injectivity c1
  have h2 : decode_canonical (encode_canonical c2) = Result.ok c2 :=
    canonical_roundtrip_injectivity c2
  rw [h] at h1
  rw [h1] at h2
  cases h2
  rfl

/- Part 3: Monotonic policy composition and meet-semilattice algebraic laws. -/

private theorem minActionKind_assoc (a b c : ActionKind) :
    minActionKind (minActionKind a b) c = minActionKind a (minActionKind b c) := by
  cases a <;> cases b <;> cases c <;> rfl

private theorem minActionKind_comm (a b : ActionKind) :
    minActionKind a b = minActionKind b a := by
  cases a <;> cases b <;> rfl

private theorem minActionKind_idem (a : ActionKind) :
    minActionKind a a = a := by
  cases a <;> rfl

private theorem minCompositionKind_assoc (a b c : CompositionKind) :
    minCompositionKind (minCompositionKind a b) c =
      minCompositionKind a (minCompositionKind b c) := by
  cases a <;> cases b <;> cases c <;> rfl

private theorem minCompositionKind_comm (a b : CompositionKind) :
    minCompositionKind a b = minCompositionKind b a := by
  cases a <;> cases b <;> rfl

private theorem minCompositionKind_idem (a : CompositionKind) :
    minCompositionKind a a = a := by
  cases a <;> rfl

private theorem minStability_assoc (a b c : Stability) :
    minStability (minStability a b) c = minStability a (minStability b c) := by
  cases a <;> cases b <;> cases c <;> rfl

private theorem minStability_comm (a b : Stability) :
    minStability a b = minStability b a := by
  cases a <;> cases b <;> rfl

private theorem minStability_idem (a : Stability) :
    minStability a a = a := by
  cases a <;> rfl

private theorem bool_not_eq_true_iff_eq_false (b : Bool) : Bool.not b = true ↔ b = false := by
  cases b <;> simp

private theorem containsBy_eq_false_iff {α : Type} {cmp : α -> α -> Ordering}
    (hOrd : StrictTotalOrder cmp) (xs : List α) (x : α) :
    containsBy cmp xs x = false ↔ ¬ (x ∈ xs) := by
  constructor
  · intro hF hMem
    have hT : containsBy cmp xs x = true := (containsBy_eq_true_iff hOrd xs x).mpr hMem
    rw [hF] at hT
    cases hT
  · intro hNotMem
    cases hC : containsBy cmp xs x with
    | false => rfl
    | true =>
      exfalso
      exact hNotMem ((containsBy_eq_true_iff hOrd xs x).mp hC)

/- Theorem 5 (Monotonic policy composition): Composing two policies can only tighten
   authorization; any request allowed by compose_policies p1 p2 is allowed by both p1 and p2. -/
theorem compose_policies_monotonic (p1 p2 : GapPolicyAst) (req : PolicyRequest)
    (h : policy_allows (compose_policies p1 p2) req = true) :
    policy_allows p1 req = true ∧ policy_allows p2 req = true := by
  unfold policy_allows compose_policies at h ⊢
  simp only [Bool.and_eq_true, bool_not_eq_true_iff_eq_false] at h ⊢
  rcases h with ⟨⟨⟨hPerm, hNotDen⟩, hWraps⟩, hInvs⟩
  have hPermMem := (containsBy_eq_true_iff strictOrder_cmpAgentPerm _ _).mp hPerm
  have hPermBoth := (mem_intersectSortedBy strictOrder_cmpAgentPerm _ _ _).mp hPermMem
  have hDenNotMem := (containsBy_eq_false_iff strictOrder_cmpByteStr _ _).mp hNotDen
  have hDenNot1 : ¬ (req.action ∈ p1.deniedActions) := by
    intro hIn
    exact hDenNotMem ((mem_unionSortedBy strictOrder_cmpByteStr _ _ _).mpr (Or.inl hIn))
  have hDenNot2 : ¬ (req.action ∈ p2.deniedActions) := by
    intro hIn
    exact hDenNotMem ((mem_unionSortedBy strictOrder_cmpByteStr _ _ _).mpr (Or.inr hIn))
  have hWrapsAll := (allContainedBy_eq_true_iff strictOrder_cmpByteStr _ _).mp hWraps
  have hInvsAll := (allContainedBy_eq_true_iff strictOrder_cmpByteStr _ _).mp hInvs
  constructor
  · exact ⟨⟨⟨
      (containsBy_eq_true_iff strictOrder_cmpAgentPerm _ _).mpr hPermBoth.1,
      (containsBy_eq_false_iff strictOrder_cmpByteStr _ _).mpr hDenNot1⟩,
      (allContainedBy_eq_true_iff strictOrder_cmpByteStr _ _).mpr (fun w hw =>
        hWrapsAll w ((mem_unionSortedBy strictOrder_cmpByteStr _ _ _).mpr (Or.inl hw)))⟩,
      (allContainedBy_eq_true_iff strictOrder_cmpByteStr _ _).mpr (fun v hv =>
        hInvsAll v ((mem_unionSortedBy strictOrder_cmpByteStr _ _ _).mpr (Or.inl hv)))⟩
  · exact ⟨⟨⟨
      (containsBy_eq_true_iff strictOrder_cmpAgentPerm _ _).mpr hPermBoth.2,
      (containsBy_eq_false_iff strictOrder_cmpByteStr _ _).mpr hDenNot2⟩,
      (allContainedBy_eq_true_iff strictOrder_cmpByteStr _ _).mpr (fun w hw =>
        hWrapsAll w ((mem_unionSortedBy strictOrder_cmpByteStr _ _ _).mpr (Or.inr hw)))⟩,
      (allContainedBy_eq_true_iff strictOrder_cmpByteStr _ _).mpr (fun v hv =>
        hInvsAll v ((mem_unionSortedBy strictOrder_cmpByteStr _ _ _).mpr (Or.inr hv)))⟩

/- Theorem 6 (Exact meet-conjunction bi-implication): compose_policies allows req iff
   both constituent policies allow req. -/
theorem compose_policies_allow_iff (p1 p2 : GapPolicyAst) (req : PolicyRequest) :
    policy_allows (compose_policies p1 p2) req = true ↔
      (policy_allows p1 req = true ∧ policy_allows p2 req = true) := by
  constructor
  · exact compose_policies_monotonic p1 p2 req
  · intro ⟨h1, h2⟩
    unfold policy_allows compose_policies at h1 h2 ⊢
    simp only [Bool.and_eq_true, bool_not_eq_true_iff_eq_false] at h1 h2 ⊢
    rcases h1 with ⟨⟨⟨hP1, hD1⟩, hW1⟩, hI1⟩
    rcases h2 with ⟨⟨⟨hP2, hD2⟩, hW2⟩, hI2⟩
    have hPMem1 := (containsBy_eq_true_iff strictOrder_cmpAgentPerm _ _).mp hP1
    have hPMem2 := (containsBy_eq_true_iff strictOrder_cmpAgentPerm _ _).mp hP2
    have hDNot1 := (containsBy_eq_false_iff strictOrder_cmpByteStr _ _).mp hD1
    have hDNot2 := (containsBy_eq_false_iff strictOrder_cmpByteStr _ _).mp hD2
    have hWAll1 := (allContainedBy_eq_true_iff strictOrder_cmpByteStr _ _).mp hW1
    have hWAll2 := (allContainedBy_eq_true_iff strictOrder_cmpByteStr _ _).mp hW2
    have hIAll1 := (allContainedBy_eq_true_iff strictOrder_cmpByteStr _ _).mp hI1
    have hIAll2 := (allContainedBy_eq_true_iff strictOrder_cmpByteStr _ _).mp hI2
    have hPermOut :
        containsBy cmpAgentPerm
          (intersectSortedBy cmpAgentPerm p1.allowedPermissions p2.allowedPermissions)
          { agentId := req.agentId, action := req.action } = true :=
      (containsBy_eq_true_iff strictOrder_cmpAgentPerm _ _).mpr
        ((mem_intersectSortedBy strictOrder_cmpAgentPerm _ _ _).mpr ⟨hPMem1, hPMem2⟩)
    have hDenOut :
        containsBy cmpByteStr
          (unionSortedBy cmpByteStr p1.deniedActions p2.deniedActions)
          req.action = false := by
      apply (containsBy_eq_false_iff strictOrder_cmpByteStr _ _).mpr
      intro hIn
      cases (mem_unionSortedBy strictOrder_cmpByteStr _ _ _).mp hIn with
      | inl hIn1 => exact hDNot1 hIn1
      | inr hIn2 => exact hDNot2 hIn2
    have hWrapsOut :
        allContainedBy cmpByteStr
          (unionSortedBy cmpByteStr p1.requiredWraps p2.requiredWraps)
          req.wraps = true := by
      apply (allContainedBy_eq_true_iff strictOrder_cmpByteStr _ _).mpr
      intro w hw
      cases (mem_unionSortedBy strictOrder_cmpByteStr _ _ _).mp hw with
      | inl hw1 => exact hWAll1 w hw1
      | inr hw2 => exact hWAll2 w hw2
    have hInvsOut :
        allContainedBy cmpByteStr
          (unionSortedBy cmpByteStr p1.hardInvariants p2.hardInvariants)
          req.satisfiedInvariants = true := by
      apply (allContainedBy_eq_true_iff strictOrder_cmpByteStr _ _).mpr
      intro v hv
      cases (mem_unionSortedBy strictOrder_cmpByteStr _ _ _).mp hv with
      | inl hv1 => exact hIAll1 v hv1
      | inr hv2 => exact hIAll2 v hv2
    exact ⟨⟨⟨hPermOut, hDenOut⟩, hWrapsOut⟩, hInvsOut⟩

/- Theorem 7 (Policy composition associativity): compose_policies is strictly associative. -/
theorem compose_policies_assoc (p1 p2 p3 : GapPolicyAst) :
    compose_policies (compose_policies p1 p2) p3 =
      compose_policies p1 (compose_policies p2 p3) := by
  unfold compose_policies
  simp only [
    Nat.min_assoc,
    Bool.and_assoc,
    minActionKind_assoc,
    minCompositionKind_assoc,
    minStability_assoc,
    unionSortedBy_assoc strictOrder_cmpByteStr,
    unionSortedBy_assoc strictOrder_cmpPolicyAttr,
    intersectSortedBy_assoc strictOrder_cmpAgentPerm
  ]

/- Theorem 8 (Canonical policy composition commutativity): compose_policies is strictly
   commutative and emits bit-identical canonical bytes regardless of operand order. -/
theorem compose_policies_comm (p1 p2 : GapPolicyAst) :
    compose_policies p1 p2 = compose_policies p2 p1 := by
  unfold compose_policies
  simp only [
    Nat.min_comm,
    Bool.and_comm,
    minActionKind_comm,
    minCompositionKind_comm,
    minStability_comm,
    unionSortedBy_comm strictOrder_cmpByteStr,
    unionSortedBy_comm strictOrder_cmpPolicyAttr,
    intersectSortedBy_comm strictOrder_cmpAgentPerm
  ]

/- Theorem 9 (Policy composition idempotence): Composing a policy with itself yields its
   exact canonicalized AST. -/
theorem compose_policies_idempotent (p : GapPolicyAst) :
    compose_policies p p = canonicalize_ast p := by
  unfold compose_policies canonicalize_ast
  simp only [
    Nat.min_self,
    Bool.and_self,
    minActionKind_idem,
    minCompositionKind_idem,
    minStability_idem,
    unionSortedBy_idem strictOrder_cmpByteStr,
    unionSortedBy_idem strictOrder_cmpPolicyAttr,
    intersectSortedBy_idem strictOrder_cmpAgentPerm
  ]

private theorem perm_symm_local {α : Type} {xs ys : List α} (h : List.Perm xs ys) :
    List.Perm ys xs := by
  induction h with
  | nil => exact List.Perm.nil
  | cons x _ ih => exact List.Perm.cons x ih
  | swap x y l => exact List.Perm.swap y x l
  | trans _ _ ih1 ih2 => exact List.Perm.trans ih2 ih1

private theorem mem_of_perm_local {α : Type} {xs ys : List α} (h : List.Perm xs ys) :
    ∀ z : α, z ∈ xs -> z ∈ ys := by
  induction h with
  | nil =>
    intro z hz
    exact hz
  | cons x _ ih =>
    intro z hz
    cases hz with
    | head => exact List.Mem.head _
    | tail _ hTl => exact List.Mem.tail x (ih z hTl)
  | swap x y l =>
    intro z hz
    cases hz with
    | head => exact List.Mem.tail x (List.Mem.head l)
    | tail _ h1 =>
      cases h1 with
      | head => exact List.Mem.head (y :: l)
      | tail _ h2 => exact List.Mem.tail x (List.Mem.tail y h2)
  | trans _ _ ih1 ih2 =>
    intro z hz
    exact ih2 z (ih1 z hz)

private theorem listMemEquiv_of_perm_local {α : Type} {xs ys : List α} (h : List.Perm xs ys) :
    listMemEquiv xs ys := by
  intro z
  exact ⟨mem_of_perm_local h z, mem_of_perm_local (perm_symm_local h) z⟩

/- Theorem 10 (List.Perm byte determinism): Any per-field List.Perm permutation of
   a GAP Policy AST serializes to bit-identical canonical List UInt8 bytes. -/
theorem canonical_serialization_perm_determinism (a b : GapPolicyAst)
    (hVer : a.schemaVersion = b.schemaVersion)
    (hAk : a.actionKind = b.actionKind)
    (hCk : a.compositionKind = b.compositionKind)
    (hW : a.weightMicros = b.weightMicros)
    (hEn : a.enabled = b.enabled)
    (hSt : a.stability = b.stability)
    (hDom : List.Perm a.addressDomains b.addressDomains)
    (hId : List.Perm a.addressIds b.addressIds)
    (hG : List.Perm a.guards b.guards)
    (hWr : List.Perm a.requiredWraps b.requiredWraps)
    (hP : List.Perm a.allowedPermissions b.allowedPermissions)
    (hInv : List.Perm a.hardInvariants b.hardInvariants)
    (hDen : List.Perm a.deniedActions b.deniedActions)
    (hAttr : List.Perm a.attributes b.attributes) :
    encode_canonical (canonicalize_ast a) = encode_canonical (canonicalize_ast b) := by
  apply canonical_serialization_determinism a b
  exact ⟨hVer, hAk, hCk, hW, hEn, hSt,
    listMemEquiv_of_perm_local hDom,
    listMemEquiv_of_perm_local hId,
    listMemEquiv_of_perm_local hG,
    listMemEquiv_of_perm_local hWr,
    listMemEquiv_of_perm_local hP,
    listMemEquiv_of_perm_local hInv,
    listMemEquiv_of_perm_local hDen,
    listMemEquiv_of_perm_local hAttr⟩

/- Theorem 11 (Canonical byte commutativity of composition): Composing two policies
   in either order yields bit-identical canonical List UInt8 bytes. -/
theorem compose_policies_canonical_bytes_comm (p1 p2 : GapPolicyAst) :
    encode_canonical (compose_policies p1 p2) = encode_canonical (compose_policies p2 p1) := by
  rw [compose_policies_comm p1 p2]

end Aep29.GapCanon
