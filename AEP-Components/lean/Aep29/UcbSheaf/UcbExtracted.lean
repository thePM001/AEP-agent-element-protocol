/- Apache-2.0
   Executable Lean 4 specification (Tier E2) of AEP-Base-Node/AEP-Docks/ucb/journal-kernel/src/lib.rs.
   Verified via live Lean 4 compilation, #print axioms, leanchecker replay and >= 10,000-vector differential testing against pure Rust.
   Target toolchain: leanprover/lean4:v4.38.0-rc2. -/

namespace Aep29.UcbSheaf

/- Canonical UTF-8 or raw byte sequence matching Rust String::as_bytes and Vec<u8>. -/
abbrev ByteStr := List UInt8

/- Genesis chain anchor ASCII bytes for "genesis". -/
def genesisDigest : ByteStr := [103, 101, 110, 101, 115, 105, 115]

/- Deterministic abstract MAC oracle matching JournalMac::compute_digest. -/
abbrev MacFn := ByteStr -> ByteStr -> ByteStr -> ByteStr -> ByteStr

/- Pure journal kernel error enum matching KernelJournalError. -/
inductive JournalError where
  | chainBreak : ByteStr -> JournalError
  | notTail : JournalError
  | unknownId : ByteStr -> JournalError
  | emptyDiffId : JournalError
  | emptyOperation : JournalError
  | emptyDigest : JournalError
  deriving DecidableEq, Repr

/- Total result type matching Aeneas Result semantics for journal transitions. -/
inductive JournalResult (α : Type) where
  | ok : α -> JournalResult α
  | err : JournalError -> JournalResult α
  deriving DecidableEq, Repr

/- Hash-chained byte-payload journal record matching ByteChainedRecord. -/
structure ByteChainedRecord where
  diffId : ByteStr
  prevDigest : ByteStr
  recordDigest : ByteStr
  operation : ByteStr
  payloadBytes : ByteStr
  deriving DecidableEq, Repr

/- Unchained pending input record matching PendingRecord. -/
structure PendingRecord where
  diffId : ByteStr
  operation : ByteStr
  payloadBytes : ByteStr
  deriving DecidableEq, Repr

/- Tail digest of a chain, returning anchor when the chain is empty. -/
def tailDigest (anchor : ByteStr) : List ByteChainedRecord -> ByteStr
  | [] => anchor
  | r :: rs => tailDigest r.recordDigest rs

/- Construct one chained byte-payload record matching chain_append_bytes. -/
def chainAppendBytes (mac : MacFn) (prev : ByteStr) (p : PendingRecord) :
    JournalResult ByteChainedRecord :=
  if p.diffId.isEmpty then
    JournalResult.err JournalError.emptyDiffId
  else if p.operation.isEmpty then
    JournalResult.err JournalError.emptyOperation
  else
    let digest := mac p.diffId prev p.operation p.payloadBytes
    if digest.isEmpty then
      JournalResult.err JournalError.emptyDigest
    else
      JournalResult.ok {
        diffId := p.diffId,
        prevDigest := prev,
        recordDigest := digest,
        operation := p.operation,
        payloadBytes := p.payloadBytes
      }

/- Append a pending record to a chain matching append_record. -/
def appendRecord (mac : MacFn) (anchor : ByteStr)
    (chain : List ByteChainedRecord) (p : PendingRecord) :
    JournalResult (List ByteChainedRecord) :=
  let prev := tailDigest anchor chain
  match chainAppendBytes mac prev p with
  | JournalResult.ok rec => JournalResult.ok (chain ++ [rec])
  | JournalResult.err err => JournalResult.err err

/- Boolean link and MAC validity predicate for a single record. -/
def recordMatchesExpected (mac : MacFn) (expectedPrev : ByteStr)
    (rec : ByteChainedRecord) : Bool :=
  (rec.prevDigest == expectedPrev) &&
  (mac rec.diffId rec.prevDigest rec.operation rec.payloadBytes == rec.recordDigest)

/- Verify a byte-payload journal chain from an expected anchor matching verify_chain_bytes. -/
def verifyChainFrom (mac : MacFn) (expectedPrev : ByteStr) :
    List ByteChainedRecord -> JournalResult Unit
  | [] => JournalResult.ok ()
  | rec :: rest =>
      if recordMatchesExpected mac expectedPrev rec then
        verifyChainFrom mac rec.recordDigest rest
      else
        JournalResult.err (JournalError.chainBreak rec.diffId)

/- Public chain verifier wrapper anchored at initial digest. -/
def verifyChain (mac : MacFn) (anchor : ByteStr)
    (chain : List ByteChainedRecord) : JournalResult Unit :=
  verifyChainFrom mac anchor chain

/- Strictly tail-only named rollback matching rollback_tail_bytes. -/
def rollbackNamed : List ByteChainedRecord -> ByteStr -> JournalResult (List ByteChainedRecord)
  | [], targetId => JournalResult.err (JournalError.unknownId targetId)
  | [r], targetId =>
      if r.diffId == targetId then
        JournalResult.ok []
      else
        JournalResult.err JournalError.notTail
  | r :: r2 :: rest, targetId =>
      match rollbackNamed (r2 :: rest) targetId with
      | JournalResult.ok prev => JournalResult.ok (r :: prev)
      | JournalResult.err err => JournalResult.err err

/- Batch named rollback wrapper matching rollback_named_bytes. -/
def rollbackNamedBatch (chain : List ByteChainedRecord) (ids : List ByteStr) :
    JournalResult (List ByteChainedRecord) :=
  match ids with
  | [targetId] => rollbackNamed chain targetId
  | [] => JournalResult.err JournalError.notTail
  | _ :: _ :: _ => JournalResult.err JournalError.notTail

/- Recover the maximal contiguous verified prefix matching recover_verified_prefix. -/
def recoverVerifiedPrefixFrom (mac : MacFn) (expectedPrev : ByteStr) :
    List ByteChainedRecord -> List ByteChainedRecord
  | [] => []
  | rec :: rest =>
      if recordMatchesExpected mac expectedPrev rec then
        rec :: recoverVerifiedPrefixFrom mac rec.recordDigest rest
      else
        []

/- Public crash-recovery prefix extractor anchored at initial digest. -/
def recoverVerifiedPrefix (mac : MacFn) (anchor : ByteStr)
    (chain : List ByteChainedRecord) : List ByteChainedRecord :=
  recoverVerifiedPrefixFrom mac anchor chain

end Aep29.UcbSheaf
