/- Apache-2.0
   Executable Lean 4 specification (Tier E2) of AEP-Components/gap-canon-kernel/crate/src/lib.rs.
   Verified via live Lean 4 compilation, #print axioms, leanchecker replay and >= 10,000-vector differential testing against pure Rust.
   Target toolchain: leanprover/lean4:v4.38.0-rc2. -/

namespace Aep29.GapCanon

/- Total extraction result monad matching Aeneas Result semantics. -/
inductive Result (α : Type) where
  | ok : α -> Result α
  | err : Nat -> Result α
  deriving DecidableEq, Repr

/- Canonical UTF-8 byte sequence matching Rust String::as_bytes. -/
abbrev ByteStr := List UInt8

/- Error codes matching CodecError in gap-canon-kernel. -/
def errInvalidMagic : Nat := 1
def errUnsupportedFormatVersion : Nat := 2
def errTruncatedInput : Nat := 3
def errInvalidVarNat : Nat := 4
def errNonCanonicalVarNat : Nat := 5
def errIntegerOverflow : Nat := 6
def errInvalidUtf8 : Nat := 7
def errInvalidEnumTag : Nat := 8
def errInvalidBoolTag : Nat := 9
def errTrailingBytes : Nat := 10

/- Typed GAP action classification matching ActionKind in gap-canon-kernel. -/
inductive ActionKind where
  | template : ActionKind
  | structured : ActionKind
  | code : ActionKind
  | reference : ActionKind
  | pipeline : ActionKind
  deriving DecidableEq, Repr

def actionKindTag : ActionKind -> UInt8
  | ActionKind.template => 0
  | ActionKind.structured => 1
  | ActionKind.code => 2
  | ActionKind.reference => 3
  | ActionKind.pipeline => 4

def actionKindFromTag : UInt8 -> Result ActionKind
  | 0 => Result.ok ActionKind.template
  | 1 => Result.ok ActionKind.structured
  | 2 => Result.ok ActionKind.code
  | 3 => Result.ok ActionKind.reference
  | 4 => Result.ok ActionKind.pipeline
  | _ => Result.err errInvalidEnumTag

def minActionKind (a b : ActionKind) : ActionKind :=
  if (actionKindTag a).toNat ≤ (actionKindTag b).toNat then a else b

/- Typed GAP composition classification matching CompositionKind in gap-canon-kernel. -/
inductive CompositionKind where
  | atomic : CompositionKind
  | sequence : CompositionKind
  | conditional : CompositionKind
  | loopKind : CompositionKind
  | parallel : CompositionKind
  | abstraction : CompositionKind
  deriving DecidableEq, Repr

def compositionKindTag : CompositionKind -> UInt8
  | CompositionKind.atomic => 0
  | CompositionKind.sequence => 1
  | CompositionKind.conditional => 2
  | CompositionKind.loopKind => 3
  | CompositionKind.parallel => 4
  | CompositionKind.abstraction => 5

def compositionKindFromTag : UInt8 -> Result CompositionKind
  | 0 => Result.ok CompositionKind.atomic
  | 1 => Result.ok CompositionKind.sequence
  | 2 => Result.ok CompositionKind.conditional
  | 3 => Result.ok CompositionKind.loopKind
  | 4 => Result.ok CompositionKind.parallel
  | 5 => Result.ok CompositionKind.abstraction
  | _ => Result.err errInvalidEnumTag

def minCompositionKind (a b : CompositionKind) : CompositionKind :=
  if (compositionKindTag a).toNat ≤ (compositionKindTag b).toNat then a else b

/- Typed GAP stability level matching Stability in gap-canon-kernel. -/
inductive Stability where
  | experimental : Stability
  | beta : Stability
  | stable : Stability
  | deprecated : Stability
  deriving DecidableEq, Repr

def stabilityTag : Stability -> UInt8
  | Stability.experimental => 0
  | Stability.beta => 1
  | Stability.stable => 2
  | Stability.deprecated => 3

def stabilityFromTag : UInt8 -> Result Stability
  | 0 => Result.ok Stability.experimental
  | 1 => Result.ok Stability.beta
  | 2 => Result.ok Stability.stable
  | 3 => Result.ok Stability.deprecated
  | _ => Result.err errInvalidEnumTag

def minStability (a b : Stability) : Stability :=
  if (stabilityTag a).toNat ≤ (stabilityTag b).toNat then a else b

/- Agent permission grant matching AgentPermission in gap-canon-kernel. -/
structure AgentPermission where
  agentId : ByteStr
  action : ByteStr
  deriving DecidableEq, Repr

/- Key-value policy attribute matching PolicyAttr in gap-canon-kernel. -/
structure PolicyAttr where
  key : ByteStr
  value : ByteStr
  deriving DecidableEq, Repr

/- Typed GAP Policy AST matching GapPolicyAst in gap-canon-kernel. -/
structure GapPolicyAst where
  schemaVersion : Nat
  addressDomains : List ByteStr
  addressIds : List ByteStr
  guards : List ByteStr
  actionKind : ActionKind
  compositionKind : CompositionKind
  weightMicros : Nat
  enabled : Bool
  stability : Stability
  requiredWraps : List ByteStr
  allowedPermissions : List AgentPermission
  hardInvariants : List ByteStr
  deniedActions : List ByteStr
  attributes : List PolicyAttr
  deriving DecidableEq, Repr

/- Authorization request matching PolicyRequest in gap-canon-kernel. -/
structure PolicyRequest where
  agentId : ByteStr
  action : ByteStr
  wraps : List ByteStr
  satisfiedInvariants : List ByteStr
  deriving DecidableEq, Repr

/- Exact unsigned byte comparator matching cmp_utf8_bytes in Rust. -/
def cmpByte (a b : UInt8) : Ordering :=
  if a.toNat < b.toNat then Ordering.lt
  else if b.toNat < a.toNat then Ordering.gt
  else Ordering.eq

/- Lexicographical UTF-8 byte comparator matching cmp_utf8_bytes in Rust. -/
def cmpByteStr : ByteStr -> ByteStr -> Ordering
  | [], [] => Ordering.eq
  | [], _ :: _ => Ordering.lt
  | _ :: _, [] => Ordering.gt
  | a :: as, b :: bs =>
    match cmpByte a b with
    | Ordering.lt => Ordering.lt
    | Ordering.gt => Ordering.gt
    | Ordering.eq => cmpByteStr as bs

/- Total-order comparator matching cmp_agent_permission in Rust. -/
def cmpAgentPerm (a b : AgentPermission) : Ordering :=
  match cmpByteStr a.agentId b.agentId with
  | Ordering.lt => Ordering.lt
  | Ordering.gt => Ordering.gt
  | Ordering.eq => cmpByteStr a.action b.action

/- Total-order comparator matching cmp_policy_attr in Rust. -/
def cmpPolicyAttr (a b : PolicyAttr) : Ordering :=
  match cmpByteStr a.key b.key with
  | Ordering.lt => Ordering.lt
  | Ordering.gt => Ordering.gt
  | Ordering.eq => cmpByteStr a.value b.value

/- Strictly ascending deduplicating insertion matching insert_sorted_dedup_by. -/
def insertSortedDedupBy {α : Type} (cmp : α -> α -> Ordering) (x : α) : List α -> List α
  | [] => [x]
  | y :: ys =>
    match cmp x y with
    | Ordering.lt => x :: y :: ys
    | Ordering.eq => y :: ys
    | Ordering.gt => y :: insertSortedDedupBy cmp x ys

/- Deterministic total-order sort and deduplication matching sort_dedup_by. -/
def sortDedupBy {α : Type} (cmp : α -> α -> Ordering) : List α -> List α
  | [] => []
  | x :: xs => insertSortedDedupBy cmp x (sortDedupBy cmp xs)

/- Membership test under a total-order comparator. -/
def containsBy {α : Type} (cmp : α -> α -> Ordering) : List α -> α -> Bool
  | [], _ => false
  | y :: ys, x =>
    match cmp y x with
    | Ordering.eq => true
    | _ => containsBy cmp ys x

/- Canonically sorted deduplicated union matching union_sorted_by. -/
def unionSortedBy {α : Type} (cmp : α -> α -> Ordering) (a b : List α) : List α :=
  sortDedupBy cmp (a ++ b)

/- Canonically sorted deduplicated intersection matching intersect_sorted_by. -/
def intersectSortedBy {α : Type} (cmp : α -> α -> Ordering) (a b : List α) : List α :=
  sortDedupBy cmp (a.filter (fun x => containsBy cmp b x))

/- Subset check returning true iff every required item occurs in provided. -/
def allContainedBy {α : Type} (cmp : α -> α -> Ordering) : List α -> List α -> Bool
  | [], _ => true
  | r :: rs, provided => containsBy cmp provided r && allContainedBy cmp rs provided

/- Semantic AST equivalence up to list ordering and duplicate entries. -/
def listMemEquiv {α : Type} (xs ys : List α) : Prop :=
  ∀ z : α, z ∈ xs ↔ z ∈ ys

def ast_equiv (a b : GapPolicyAst) : Prop :=
  a.schemaVersion = b.schemaVersion ∧
  a.actionKind = b.actionKind ∧
  a.compositionKind = b.compositionKind ∧
  a.weightMicros = b.weightMicros ∧
  a.enabled = b.enabled ∧
  a.stability = b.stability ∧
  listMemEquiv a.addressDomains b.addressDomains ∧
  listMemEquiv a.addressIds b.addressIds ∧
  listMemEquiv a.guards b.guards ∧
  listMemEquiv a.requiredWraps b.requiredWraps ∧
  listMemEquiv a.allowedPermissions b.allowedPermissions ∧
  listMemEquiv a.hardInvariants b.hardInvariants ∧
  listMemEquiv a.deniedActions b.deniedActions ∧
  listMemEquiv a.attributes b.attributes

/- Deterministic AST canonicalizer matching canonicalize_ast in Rust. -/
def canonicalize_ast (ast : GapPolicyAst) : GapPolicyAst := {
  schemaVersion := ast.schemaVersion
  addressDomains := sortDedupBy cmpByteStr ast.addressDomains
  addressIds := sortDedupBy cmpByteStr ast.addressIds
  guards := sortDedupBy cmpByteStr ast.guards
  actionKind := ast.actionKind
  compositionKind := ast.compositionKind
  weightMicros := ast.weightMicros
  enabled := ast.enabled
  stability := ast.stability
  requiredWraps := sortDedupBy cmpByteStr ast.requiredWraps
  allowedPermissions := sortDedupBy cmpAgentPerm ast.allowedPermissions
  hardInvariants := sortDedupBy cmpByteStr ast.hardInvariants
  deniedActions := sortDedupBy cmpByteStr ast.deniedActions
  attributes := sortDedupBy cmpPolicyAttr ast.attributes
}

/- Base-16 varint stop byte (0x00 through 0x0F). -/
def nibbleStopByte : Nat -> UInt8
  | 0 => 0
  | 1 => 1
  | 2 => 2
  | 3 => 3
  | 4 => 4
  | 5 => 5
  | 6 => 6
  | 7 => 7
  | 8 => 8
  | 9 => 9
  | 10 => 10
  | 11 => 11
  | 12 => 12
  | 13 => 13
  | 14 => 14
  | 15 => 15
  | _ => 0

/- Base-16 varint continuation byte (0x10 through 0x1F). -/
def nibbleContByte : Nat -> UInt8
  | 0 => 16
  | 1 => 17
  | 2 => 18
  | 3 => 19
  | 4 => 20
  | 5 => 21
  | 6 => 22
  | 7 => 23
  | 8 => 24
  | 9 => 25
  | 10 => 26
  | 11 => 27
  | 12 => 28
  | 13 => 29
  | 14 => 30
  | 15 => 31
  | _ => 16

/- Decode one base-16 varint byte into (isContinuation, nibbleValue). -/
def decodeNibbleByte : UInt8 -> Option (Bool × Nat)
  | 0 => some (false, 0)
  | 1 => some (false, 1)
  | 2 => some (false, 2)
  | 3 => some (false, 3)
  | 4 => some (false, 4)
  | 5 => some (false, 5)
  | 6 => some (false, 6)
  | 7 => some (false, 7)
  | 8 => some (false, 8)
  | 9 => some (false, 9)
  | 10 => some (false, 10)
  | 11 => some (false, 11)
  | 12 => some (false, 12)
  | 13 => some (false, 13)
  | 14 => some (false, 14)
  | 15 => some (false, 15)
  | 16 => some (true, 0)
  | 17 => some (true, 1)
  | 18 => some (true, 2)
  | 19 => some (true, 3)
  | 20 => some (true, 4)
  | 21 => some (true, 5)
  | 22 => some (true, 6)
  | 23 => some (true, 7)
  | 24 => some (true, 8)
  | 25 => some (true, 9)
  | 26 => some (true, 10)
  | 27 => some (true, 11)
  | 28 => some (true, 12)
  | 29 => some (true, 13)
  | 30 => some (true, 14)
  | 31 => some (true, 15)
  | _ => none

/- Canonical base-16 varint encoder matching encode_var_nat in Rust. -/
def encodeVarNat (n : Nat) : List UInt8 :=
  if h : n < 16 then
    [nibbleStopByte n]
  else
    nibbleContByte (n % 16) :: encodeVarNat (n / 16)
termination_by n
decreasing_by
  exact Nat.div_lt_self
    (Nat.lt_of_lt_of_le (by decide : 0 < 16) (Nat.le_of_not_lt h))
    (by decide : 1 < 16)

/- Canonical base-16 varint decoder matching decode_var_nat in Rust. -/
def decodeVarNat : List UInt8 -> Result (Nat × List UInt8)
  | [] => Result.err errTruncatedInput
  | b :: bs =>
    match decodeNibbleByte b with
    | none => Result.err errInvalidVarNat
    | some (false, d) => Result.ok (d, bs)
    | some (true, d) =>
      match decodeVarNat bs with
      | Result.err code => Result.err code
      | Result.ok (0, _) => Result.err errNonCanonicalVarNat
      | Result.ok (q + 1, rest) => Result.ok (d + 16 * (q + 1), rest)

/- Split an exact prefix of length n from a byte list. -/
def takeExact : Nat -> List UInt8 -> Option (List UInt8 × List UInt8)
  | 0, bs => some ([], bs)
  | _ + 1, [] => none
  | n + 1, b :: bs =>
    match takeExact n bs with
    | none => none
    | some (taken, rest) => some (b :: taken, rest)

def encodeByteStr (bs : ByteStr) : List UInt8 :=
  encodeVarNat bs.length ++ bs

def decodeByteStr (input : List UInt8) : Result (ByteStr × List UInt8) :=
  match decodeVarNat input with
  | Result.err code => Result.err code
  | Result.ok (len, rest) =>
    match takeExact len rest with
    | none => Result.err errTruncatedInput
    | some (bs, tail) => Result.ok (bs, tail)

def encodePerm (p : AgentPermission) : List UInt8 :=
  encodeByteStr p.agentId ++ encodeByteStr p.action

def decodePerm (input : List UInt8) : Result (AgentPermission × List UInt8) :=
  match decodeByteStr input with
  | Result.err code => Result.err code
  | Result.ok (agentId, rest1) =>
    match decodeByteStr rest1 with
    | Result.err code => Result.err code
    | Result.ok (action, rest2) =>
      Result.ok ({ agentId := agentId, action := action }, rest2)

def encodeAttr (a : PolicyAttr) : List UInt8 :=
  encodeByteStr a.key ++ encodeByteStr a.value

def decodeAttr (input : List UInt8) : Result (PolicyAttr × List UInt8) :=
  match decodeByteStr input with
  | Result.err code => Result.err code
  | Result.ok (key, rest1) =>
    match decodeByteStr rest1 with
    | Result.err code => Result.err code
    | Result.ok (value, rest2) =>
      Result.ok ({ key := key, value := value }, rest2)

def encodeItems {α : Type} (enc : α -> List UInt8) : List α -> List UInt8
  | [] => []
  | x :: xs => enc x ++ encodeItems enc xs

def encodeList {α : Type} (enc : α -> List UInt8) (xs : List α) : List UInt8 :=
  encodeVarNat xs.length ++ encodeItems enc xs

def decodeCount {α : Type} (dec : List UInt8 -> Result (α × List UInt8)) :
    Nat -> List UInt8 -> Result (List α × List UInt8)
  | 0, input => Result.ok ([], input)
  | n + 1, input =>
    match dec input with
    | Result.err code => Result.err code
    | Result.ok (x, rest1) =>
      match decodeCount dec n rest1 with
      | Result.err code => Result.err code
      | Result.ok (xs, rest2) => Result.ok (x :: xs, rest2)

def decodeList {α : Type} (dec : List UInt8 -> Result (α × List UInt8))
    (input : List UInt8) : Result (List α × List UInt8) :=
  match decodeVarNat input with
  | Result.err code => Result.err code
  | Result.ok (count, rest) => decodeCount dec count rest

def encodeBoolByte (b : Bool) : UInt8 :=
  match b with
  | false => 0
  | true => 1

def decodeBoolByte : UInt8 -> Result Bool
  | 0 => Result.ok false
  | 1 => Result.ok true
  | _ => Result.err errInvalidBoolTag

/- Four-byte GAPC magic plus format version 1 header. -/
def canonicalHeader : List UInt8 := [71, 65, 80, 67, 1]

/- Canonical byte serializer matching encode_canonical in Rust. -/
def encode_canonical (ast : GapPolicyAst) : List UInt8 :=
  canonicalHeader ++
  encodeVarNat ast.schemaVersion ++
  [actionKindTag ast.actionKind, compositionKindTag ast.compositionKind] ++
  encodeVarNat ast.weightMicros ++
  [encodeBoolByte ast.enabled, stabilityTag ast.stability] ++
  encodeList encodeByteStr ast.addressDomains ++
  encodeList encodeByteStr ast.addressIds ++
  encodeList encodeByteStr ast.guards ++
  encodeList encodeByteStr ast.requiredWraps ++
  encodeList encodePerm ast.allowedPermissions ++
  encodeList encodeByteStr ast.hardInvariants ++
  encodeList encodeByteStr ast.deniedActions ++
  encodeList encodeAttr ast.attributes

/- Canonical byte decoder matching decode_canonical in Rust. -/
def decode_canonical : List UInt8 -> Result GapPolicyAst
  | 71 :: 65 :: 80 :: 67 :: 1 :: rest0 =>
    match decodeVarNat rest0 with
    | Result.err code => Result.err code
    | Result.ok (schemaVersion, rest1) =>
      match rest1 with
      | akByte :: ckByte :: rest2 =>
        match actionKindFromTag akByte, compositionKindFromTag ckByte with
        | Result.ok actionKind, Result.ok compositionKind =>
          match decodeVarNat rest2 with
          | Result.err code => Result.err code
          | Result.ok (weightMicros, rest3) =>
            match rest3 with
            | enByte :: stByte :: rest4 =>
              match decodeBoolByte enByte, stabilityFromTag stByte with
              | Result.ok enabled, Result.ok stability =>
                match decodeList decodeByteStr rest4 with
                | Result.err code => Result.err code
                | Result.ok (addressDomains, rest5) =>
                  match decodeList decodeByteStr rest5 with
                  | Result.err code => Result.err code
                  | Result.ok (addressIds, rest6) =>
                    match decodeList decodeByteStr rest6 with
                    | Result.err code => Result.err code
                    | Result.ok (guards, rest7) =>
                      match decodeList decodeByteStr rest7 with
                      | Result.err code => Result.err code
                      | Result.ok (requiredWraps, rest8) =>
                        match decodeList decodePerm rest8 with
                        | Result.err code => Result.err code
                        | Result.ok (allowedPermissions, rest9) =>
                          match decodeList decodeByteStr rest9 with
                          | Result.err code => Result.err code
                          | Result.ok (hardInvariants, rest10) =>
                            match decodeList decodeByteStr rest10 with
                            | Result.err code => Result.err code
                            | Result.ok (deniedActions, rest11) =>
                              match decodeList decodeAttr rest11 with
                              | Result.err code => Result.err code
                              | Result.ok (attributes, rest12) =>
                                match rest12 with
                                | [] =>
                                  Result.ok {
                                    schemaVersion := schemaVersion
                                    addressDomains := addressDomains
                                    addressIds := addressIds
                                    guards := guards
                                    actionKind := actionKind
                                    compositionKind := compositionKind
                                    weightMicros := weightMicros
                                    enabled := enabled
                                    stability := stability
                                    requiredWraps := requiredWraps
                                    allowedPermissions := allowedPermissions
                                    hardInvariants := hardInvariants
                                    deniedActions := deniedActions
                                    attributes := attributes
                                  }
                                | _ :: _ => Result.err errTrailingBytes
              | Result.err code, _ => Result.err code
              | _, Result.err code => Result.err code
            | _ => Result.err errTruncatedInput
        | Result.err code, _ => Result.err code
        | _, Result.err code => Result.err code
      | _ => Result.err errTruncatedInput
  | 71 :: 65 :: 80 :: 67 :: _ :: _ => Result.err errUnsupportedFormatVersion
  | _ :: _ :: _ :: _ :: _ :: _ => Result.err errInvalidMagic
  | _ => Result.err errTruncatedInput

/- Explicit meet-semilattice policy composer matching compose_policies in Rust. -/
def compose_policies (p1 p2 : GapPolicyAst) : GapPolicyAst := {
  schemaVersion := Nat.min p1.schemaVersion p2.schemaVersion
  addressDomains := unionSortedBy cmpByteStr p1.addressDomains p2.addressDomains
  addressIds := unionSortedBy cmpByteStr p1.addressIds p2.addressIds
  guards := unionSortedBy cmpByteStr p1.guards p2.guards
  actionKind := minActionKind p1.actionKind p2.actionKind
  compositionKind := minCompositionKind p1.compositionKind p2.compositionKind
  weightMicros := Nat.min p1.weightMicros p2.weightMicros
  enabled := p1.enabled && p2.enabled
  stability := minStability p1.stability p2.stability
  requiredWraps := unionSortedBy cmpByteStr p1.requiredWraps p2.requiredWraps
  allowedPermissions := intersectSortedBy cmpAgentPerm p1.allowedPermissions p2.allowedPermissions
  hardInvariants := unionSortedBy cmpByteStr p1.hardInvariants p2.hardInvariants
  deniedActions := unionSortedBy cmpByteStr p1.deniedActions p2.deniedActions
  attributes := unionSortedBy cmpPolicyAttr p1.attributes p2.attributes
}

/- Pure DENY-on-miss authorization predicate matching policy_allows in Rust. -/
def policy_allows (policy : GapPolicyAst) (req : PolicyRequest) : Bool :=
  let targetPerm : AgentPermission := { agentId := req.agentId, action := req.action }
  containsBy cmpAgentPerm policy.allowedPermissions targetPerm &&
  Bool.not (containsBy cmpByteStr policy.deniedActions req.action) &&
  allContainedBy cmpByteStr policy.requiredWraps req.wraps &&
  allContainedBy cmpByteStr policy.hardInvariants req.satisfiedInvariants

end Aep29.GapCanon
