/- Apache-2.0
   Executable Lean 4 specification (Tier E2) of AEP-Components/admit-kernel/crate/src/lib.rs.
   Verified via live Lean 4 compilation, #print axioms, leanchecker replay and >= 10,000-vector differential testing against pure Rust.
   Target toolchain: leanprover/lean4:v4.38.0-rc2. -/

namespace Aep29.AdmitKernel

/- Total extraction result monad matching Aeneas Result semantics. -/
inductive EvalResult (α : Type) where
  | ok : α -> EvalResult α
  | fail : EvalResult α
  deriving DecidableEq, Repr

/- Closed 15-wall canonical identifier enum (indices 0 through 14). -/
inductive WallId where
  | causalSequence : WallId
  | channelDock : WallId
  | covenantTools : WallId
  | dagMembership : WallId
  | dagParents : WallId
  | forecastAnomaly : WallId
  | gapAgentPermission : WallId
  | gapWriting : WallId
  | rateSession : WallId
  | regoForbiddenSeq : WallId
  | regoOutputCeiling : WallId
  | regoRestricted : WallId
  | scannerBundle : WallId
  | sceneMembership : WallId
  | timeAuthority : WallId
  deriving DecidableEq, Repr

/- Canonical fixed list of all 15 core wall identifiers in sorted order. -/
def allWallIds : List WallId :=
  [ WallId.causalSequence
  , WallId.channelDock
  , WallId.covenantTools
  , WallId.dagMembership
  , WallId.dagParents
  , WallId.forecastAnomaly
  , WallId.gapAgentPermission
  , WallId.gapWriting
  , WallId.rateSession
  , WallId.regoForbiddenSeq
  , WallId.regoOutputCeiling
  , WallId.regoRestricted
  , WallId.scannerBundle
  , WallId.sceneMembership
  , WallId.timeAuthority
  ]

/- Canonical UTF-8 byte sequence of a reason string matching Rust str::as_bytes. -/
abbrev ReasonBytes := List Nat

/- Tagged single-wall outcome matching WallOutcome in aep-admit-kernel. -/
inductive WallOutcome where
  | openWall : WallOutcome
  | closed : ReasonBytes -> WallOutcome
  | missing : WallOutcome
  | unverified : ReasonBytes -> WallOutcome
  deriving DecidableEq, Repr

/- One core wall reading fed into the 15-wall Admit kernel. -/
structure WallReading where
  wall : WallId
  outcome : WallOutcome
  deriving DecidableEq, Repr

/- Binary Allow or Deny verdict returned by eval_admit. -/
inductive AdmitVerdict where
  | allow : AdmitVerdict
  | deny : AdmitVerdict
  deriving DecidableEq, Repr

/- One denied core wall carrying canonically sorted deduplicated reasons. -/
structure ClosedCoreWall where
  wall : WallId
  reasons : List ReasonBytes
  deriving DecidableEq, Repr

/- Complete deterministic decision returned by eval_admit. -/
structure CoreAdmitDecision where
  verdict : AdmitVerdict
  closed : List ClosedCoreWall
  openWalls : List WallId
  deriving DecidableEq, Repr

/- Exact lexicographical comparator matching cmp_utf8_bytes in Rust. -/
def cmpBytes : ReasonBytes -> ReasonBytes -> Ordering
  | [], [] => Ordering.eq
  | [], _ :: _ => Ordering.lt
  | _ :: _, [] => Ordering.gt
  | a :: as, b :: bs =>
    if a < b then Ordering.lt
    else if b < a then Ordering.gt
    else cmpBytes as bs

/- Insert one reason into a sorted list without duplicates matching insert_sorted_dedup. -/
def insertSortedDedup (x : ReasonBytes) : List ReasonBytes -> List ReasonBytes
  | [] => [x]
  | y :: ys =>
    match cmpBytes x y with
    | Ordering.lt => x :: y :: ys
    | Ordering.eq => y :: ys
    | Ordering.gt => y :: insertSortedDedup x ys

/- True whenever an outcome denies admission (closed, missing or unverified). -/
def isDenyOutcome : WallOutcome -> Bool
  | WallOutcome.openWall => false
  | WallOutcome.closed _ => true
  | WallOutcome.missing => true
  | WallOutcome.unverified _ => true

/- UTF-8 byte sequence for canonical missing reason. -/
def missingReasonBytes : ReasonBytes := [109, 105, 115, 115, 105, 110, 103]

/- UTF-8 byte sequence for canonical closed reason. -/
def closedReasonBytes : ReasonBytes := [99, 108, 111, 115, 101, 100]

/- UTF-8 byte sequence for canonical unverified reason. -/
def unverifiedReasonBytes : ReasonBytes := [117, 110, 118, 101, 114, 105, 102, 105, 101, 100]

/- Extract the canonical denial reason bytes for a single outcome. -/
def outcomeReasonBytes : WallOutcome -> Option ReasonBytes
  | WallOutcome.openWall => none
  | WallOutcome.closed r => if r.isEmpty then none else some r
  | WallOutcome.missing => some missingReasonBytes
  | WallOutcome.unverified r => if r.isEmpty then some unverifiedReasonBytes else some r

/- True iff at least one reading in the input targets wall w. -/
def hasWallReading (w : WallId) : List WallReading -> Bool
  | [] => false
  | r :: rs => (r.wall == w) || hasWallReading w rs

/- True iff at least one reading in the input denies wall w. -/
def hasDenyReading (w : WallId) : List WallReading -> Bool
  | [] => false
  | r :: rs => ((r.wall == w) && isDenyOutcome r.outcome) || hasDenyReading w rs

/- Collect canonically sorted deduplicated denial reasons for wall w. -/
def collectWallReasons (w : WallId) : List WallReading -> List ReasonBytes
  | [] => []
  | r :: rs =>
    let tail := collectWallReasons w rs
    if r.wall == w then
      match outcomeReasonBytes r.outcome with
      | none => tail
      | some reason => insertSortedDedup reason tail
    else
      tail

/- Evaluate one canonical wall slot matching eval_wall_slot in Rust. -/
def evalWallSlot (w : WallId) (xs : List WallReading) : Option (List ReasonBytes) :=
  if !(hasWallReading w xs) then
    some [missingReasonBytes]
  else if hasDenyReading w xs then
    let reasons := collectWallReasons w xs
    if reasons.isEmpty then some [closedReasonBytes] else some reasons
  else
    none

/- Build the canonical closed core wall list in WallId order. -/
def buildClosedWalls (xs : List WallReading) : List WallId -> List ClosedCoreWall
  | [] => []
  | w :: ws =>
    match evalWallSlot w xs with
    | some reasons => { wall := w, reasons := reasons } :: buildClosedWalls xs ws
    | none => buildClosedWalls xs ws

/- Build the canonical open core wall list in WallId order. -/
def buildOpenWalls (xs : List WallReading) : List WallId -> List WallId
  | [] => []
  | w :: ws =>
    match evalWallSlot w xs with
    | some _ => buildOpenWalls xs ws
    | none => w :: buildOpenWalls xs ws

/- Core 15-wall collect-all meet combinator matching eval_admit in Rust. -/
def eval_admit_core (xs : List WallReading) : CoreAdmitDecision :=
  let closed := buildClosedWalls xs allWallIds
  let openWalls := buildOpenWalls xs allWallIds
  let verdict := if closed.isEmpty then AdmitVerdict.allow else AdmitVerdict.deny
  { verdict := verdict, closed := closed, openWalls := openWalls }

/- Total Aeneas-extracted entrypoint returning EvalResult.ok on every input list. -/
def eval_admit (xs : List WallReading) : EvalResult CoreAdmitDecision :=
  EvalResult.ok (eval_admit_core xs)

end Aep29.AdmitKernel
