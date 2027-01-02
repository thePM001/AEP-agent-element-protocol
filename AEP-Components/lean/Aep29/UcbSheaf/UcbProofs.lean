/- Apache-2.0
   Deductive Lean 4 proofs over the extracted UCB Airlock journal kernel
   (Aep29.UcbSheaf.UcbExtracted).
   Zero sorry placeholders and strictly standard Lean 4 core axioms only
   (propext, Quot.sound and Classical.choice).
   Proves:
   (1) Tail-only rollback exact state restoration and non-tail refusal;
   (2) Chain validity preservation across append and tail rollback;
   (3) Truncated-prefix crash recovery atomicity matching UcbAirlock.tla.md S2. -/

import Aep29.UcbSheaf.UcbExtracted

namespace Aep29.UcbSheaf

private theorem beq_false_from_ne {α : Type} [BEq α] [LawfulBEq α]
    (a b : α) (hNeq : a ≠ b) : (a == b) = false := by
  cases h : (a == b) with
  | false => rfl
  | true => exact False.elim (hNeq (eq_of_beq h))

private theorem chainAppendBytes_diffId (mac : MacFn) (prev : ByteStr)
    (p : PendingRecord) (rec : ByteChainedRecord)
    (h : chainAppendBytes mac prev p = JournalResult.ok rec) :
    rec.diffId = p.diffId ∧
    rec.prevDigest = prev ∧
    rec.operation = p.operation ∧
    rec.payloadBytes = p.payloadBytes ∧
    rec.recordDigest = mac p.diffId prev p.operation p.payloadBytes := by
  unfold chainAppendBytes at h
  dsimp only at h
  cases hEmptyId : p.diffId.isEmpty with
  | true =>
    simp [hEmptyId] at h
  | false =>
    simp only [hEmptyId, Bool.false_eq_true, ↓reduceIte] at h
    cases hEmptyOp : p.operation.isEmpty with
    | true =>
      simp only [hEmptyOp, ↓reduceIte] at h
      cases h
    | false =>
      simp only [hEmptyOp, Bool.false_eq_true, ↓reduceIte] at h
      cases hEmptyDig : (mac p.diffId prev p.operation p.payloadBytes).isEmpty with
      | true =>
        simp only [hEmptyDig, ↓reduceIte] at h
        cases h
      | false =>
        simp only [hEmptyDig, Bool.false_eq_true, ↓reduceIte] at h
        cases h
        exact ⟨rfl, rfl, rfl, rfl, rfl⟩

/- Theorem 1: Rolling back the appended tail record restores the exact prior chain. -/
theorem rollback_named_append_ok (chain : List ByteChainedRecord) (r : ByteChainedRecord) :
    rollbackNamed (chain ++ [r]) r.diffId = JournalResult.ok chain := by
  induction chain with
  | nil =>
    simp [rollbackNamed]
  | cons x xs ih =>
    cases xs with
    | nil =>
      simp [rollbackNamed]
    | cons y ys =>
      change
        (match rollbackNamed ((y :: ys) ++ [r]) r.diffId with
         | JournalResult.ok prev => JournalResult.ok (x :: prev)
         | JournalResult.err err => JournalResult.err err) = JournalResult.ok (x :: y :: ys)
      rw [ih]

/- Theorem 2: Rolling back any identifier that does not match the tail is refused with NotTail. -/
theorem rollback_non_tail_refused (chain : List ByteChainedRecord) (r : ByteChainedRecord)
    (targetId : ByteStr) (hNeq : r.diffId ≠ targetId) :
    rollbackNamed (chain ++ [r]) targetId = JournalResult.err JournalError.notTail := by
  have hBeqFalse : (r.diffId == targetId) = false := beq_false_from_ne r.diffId targetId hNeq
  induction chain with
  | nil =>
    simp [rollbackNamed, hBeqFalse]
  | cons x xs ih =>
    cases xs with
    | nil =>
      simp [rollbackNamed, hBeqFalse]
    | cons y ys =>
      change
        (match rollbackNamed ((y :: ys) ++ [r]) targetId with
         | JournalResult.ok prev => JournalResult.ok (x :: prev)
         | JournalResult.err err => JournalResult.err err) =
          JournalResult.err JournalError.notTail
      rw [ih]

/- Theorem 3: Appending a pending record and rolling back its diffId restores exact prior state. -/
theorem ucb_rollback_append_restores_exact_state (mac : MacFn) (anchor : ByteStr)
    (chain next : List ByteChainedRecord) (p : PendingRecord)
    (hApp : appendRecord mac anchor chain p = JournalResult.ok next) :
    rollbackNamed next p.diffId = JournalResult.ok chain := by
  unfold appendRecord at hApp
  dsimp only at hApp
  cases hMake : chainAppendBytes mac (tailDigest anchor chain) p with
  | err err =>
    simp [hMake] at hApp
  | ok rec =>
    simp [hMake] at hApp
    subst hApp
    have hFields := chainAppendBytes_diffId mac (tailDigest anchor chain) p rec hMake
    have hId : rec.diffId = p.diffId := hFields.1
    rw [← hId]
    exact rollback_named_append_ok chain rec

/- Theorem 4: Rolling back an empty chain refuses with UnknownId. -/
theorem ucb_rollback_empty_refused (targetId : ByteStr) :
    rollbackNamed [] targetId = JournalResult.err (JournalError.unknownId targetId) := rfl

/- Theorem 5: Valid tail rollback preserves chain verification and decrements length by 1. -/
theorem ucb_rollback_preserves_valid_chain (mac : MacFn) (anchor : ByteStr)
    (chain prevChain : List ByteChainedRecord) (targetId : ByteStr)
    (hValid : verifyChain mac anchor chain = JournalResult.ok ())
    (hRb : rollbackNamed chain targetId = JournalResult.ok prevChain) :
    verifyChain mac anchor prevChain = JournalResult.ok () ∧
    prevChain.length + 1 = chain.length := by
  unfold verifyChain at hValid ⊢
  induction chain generalizing anchor prevChain with
  | nil =>
    cases hRb
  | cons r rest ih =>
    cases rest with
    | nil =>
      unfold rollbackNamed at hRb
      cases hEq : (r.diffId == targetId) with
      | false =>
        rw [hEq] at hRb
        cases hRb
      | true =>
        rw [hEq] at hRb
        cases hRb
        exact ⟨rfl, rfl⟩
    | cons r2 tail =>
      unfold verifyChainFrom at hValid
      cases hMatch : recordMatchesExpected mac anchor r with
      | false =>
        rw [hMatch] at hValid
        cases hValid
      | true =>
        rw [hMatch] at hValid
        change
          (match rollbackNamed (r2 :: tail) targetId with
           | JournalResult.ok prev => JournalResult.ok (r :: prev)
           | JournalResult.err err => JournalResult.err err) = JournalResult.ok prevChain at hRb
        cases hSub : rollbackNamed (r2 :: tail) targetId with
        | err err =>
          rw [hSub] at hRb
          cases hRb
        | ok prevTail =>
          rw [hSub] at hRb
          cases hRb
          have hIh := ih r.recordDigest prevTail hValid hSub
          constructor
          · unfold verifyChainFrom
            simp only [hMatch, ite_true]
            exact hIh.1
          · exact congrArg Nat.succ hIh.2

private theorem verifyChainFrom_append_record (mac : MacFn) (anchor : ByteStr)
    (chain : List ByteChainedRecord) (rec : ByteChainedRecord)
    (hValid : verifyChainFrom mac anchor chain = JournalResult.ok ())
    (hMatch : recordMatchesExpected mac (tailDigest anchor chain) rec = true) :
    verifyChainFrom mac anchor (chain ++ [rec]) = JournalResult.ok () := by
  induction chain generalizing anchor with
  | nil =>
    unfold verifyChainFrom
    change recordMatchesExpected mac anchor rec = true at hMatch
    simp [hMatch]
    rfl
  | cons r rs ih =>
    unfold verifyChainFrom at hValid
    cases hHead : recordMatchesExpected mac anchor r with
    | false =>
      simp [hHead] at hValid
    | true =>
      simp [hHead] at hValid
      unfold verifyChainFrom
      simp [hHead]
      exact ih r.recordDigest hValid hMatch

/- Theorem 6: Appending a valid pending record preserves chain verification. -/
theorem ucb_append_preserves_valid_chain (mac : MacFn) (anchor : ByteStr)
    (chain next : List ByteChainedRecord) (p : PendingRecord)
    (hValid : verifyChain mac anchor chain = JournalResult.ok ())
    (hApp : appendRecord mac anchor chain p = JournalResult.ok next) :
    verifyChain mac anchor next = JournalResult.ok () := by
  unfold appendRecord at hApp
  dsimp only at hApp
  cases hMake : chainAppendBytes mac (tailDigest anchor chain) p with
  | err err =>
    simp [hMake] at hApp
  | ok rec =>
    simp [hMake] at hApp
    subst hApp
    have hF := chainAppendBytes_diffId mac (tailDigest anchor chain) p rec hMake
    have hRecOk : recordMatchesExpected mac (tailDigest anchor chain) rec = true := by
      unfold recordMatchesExpected
      rw [hF.1, hF.2.1, hF.2.2.1, hF.2.2.2.1, hF.2.2.2.2]
      simp
    exact verifyChainFrom_append_record mac anchor chain rec hValid hRecOk

/- Theorem 7: Truncated-prefix crash recovery always yields a cryptographically valid chain. -/
theorem ucb_prefix_recovery_always_valid (mac : MacFn) (anchor : ByteStr)
    (chain : List ByteChainedRecord) :
    verifyChain mac anchor (recoverVerifiedPrefix mac anchor chain) = JournalResult.ok () := by
  unfold verifyChain recoverVerifiedPrefix
  induction chain generalizing anchor with
  | nil => rfl
  | cons r rs ih =>
    unfold recoverVerifiedPrefixFrom
    cases hMatch : recordMatchesExpected mac anchor r with
    | false => rfl
    | true =>
      unfold verifyChainFrom
      simp only [hMatch, ite_true]
      exact ih r.recordDigest

private theorem recoverVerifiedPrefixFrom_length_le (mac : MacFn) (anchor : ByteStr)
    (chain : List ByteChainedRecord) :
    (recoverVerifiedPrefixFrom mac anchor chain).length ≤ chain.length := by
  induction chain generalizing anchor with
  | nil => exact Nat.le_refl 0
  | cons r rs ih =>
    unfold recoverVerifiedPrefixFrom
    cases hMatch : recordMatchesExpected mac anchor r with
    | false => exact Nat.zero_le (r :: rs).length
    | true => exact Nat.succ_le_succ (ih r.recordDigest)

/- Theorem 8: Recovered prefix length remains bounded by MaxJournal (UcbAirlock.tla.md S2). -/
theorem ucb_prefix_recovery_length_bounded (mac : MacFn) (anchor : ByteStr)
    (chain : List ByteChainedRecord) (maxJournal : Nat)
    (hBound : chain.length ≤ maxJournal) :
    (recoverVerifiedPrefix mac anchor chain).length ≤ maxJournal :=
  Nat.le_trans (recoverVerifiedPrefixFrom_length_le mac anchor chain) hBound

/- Theorem 9: Prefix recovery is lossless on an intact verified chain. -/
theorem ucb_prefix_recovery_lossless_on_valid_chain (mac : MacFn) (anchor : ByteStr)
    (chain : List ByteChainedRecord)
    (hValid : verifyChain mac anchor chain = JournalResult.ok ()) :
    recoverVerifiedPrefix mac anchor chain = chain := by
  unfold verifyChain at hValid
  unfold recoverVerifiedPrefix
  induction chain generalizing anchor with
  | nil => rfl
  | cons r rs ih =>
    unfold verifyChainFrom at hValid
    cases hMatch : recordMatchesExpected mac anchor r with
    | false =>
      rw [hMatch] at hValid
      cases hValid
    | true =>
      rw [hMatch] at hValid
      unfold recoverVerifiedPrefixFrom
      simp only [hMatch, ite_true]
      exact congrArg (List.cons r) (ih r.recordDigest hValid)

/- Theorem 10: Crash recovery atomically drops any corrupt tail and restores the exact valid prefix. -/
theorem ucb_prefix_recovery_exact_on_corrupt_tail (mac : MacFn) (anchor : ByteStr)
    (validPrefix : List ByteChainedRecord) (badRec : ByteChainedRecord)
    (corruptTail : List ByteChainedRecord)
    (hValid : verifyChain mac anchor validPrefix = JournalResult.ok ())
    (hBad : recordMatchesExpected mac (tailDigest anchor validPrefix) badRec = false) :
    recoverVerifiedPrefix mac anchor (validPrefix ++ badRec :: corruptTail) = validPrefix := by
  unfold verifyChain at hValid
  unfold recoverVerifiedPrefix
  induction validPrefix generalizing anchor with
  | nil =>
    unfold recoverVerifiedPrefixFrom
    change recordMatchesExpected mac anchor badRec = false at hBad
    simp [hBad]
  | cons r rs ih =>
    unfold verifyChainFrom at hValid
    cases hMatch : recordMatchesExpected mac anchor r with
    | false =>
      simp [hMatch] at hValid
    | true =>
      simp [hMatch] at hValid
      unfold recoverVerifiedPrefixFrom
      simp [hMatch]
      exact ih r.recordDigest hValid hBad

/- Theorem 11: Batch rollback deterministically refuses empty and multi-id requests. -/
theorem ucb_rollback_batch_refuses_empty_and_multi (chain : List ByteChainedRecord) :
    rollbackNamedBatch chain [] = JournalResult.err JournalError.notTail ∧
    ∀ (a b : ByteStr) (rest : List ByteStr),
      rollbackNamedBatch chain (a :: b :: rest) = JournalResult.err JournalError.notTail := by
  constructor
  · rfl
  · intro a b rest
    rfl

/- Theorem 12: Truncated-prefix crash recovery is idempotent. -/
theorem ucb_prefix_recovery_idempotent (mac : MacFn) (anchor : ByteStr)
    (chain : List ByteChainedRecord) :
    recoverVerifiedPrefix mac anchor (recoverVerifiedPrefix mac anchor chain) =
      recoverVerifiedPrefix mac anchor chain :=
  ucb_prefix_recovery_lossless_on_valid_chain mac anchor
    (recoverVerifiedPrefix mac anchor chain)
    (ucb_prefix_recovery_always_valid mac anchor chain)

end Aep29.UcbSheaf
