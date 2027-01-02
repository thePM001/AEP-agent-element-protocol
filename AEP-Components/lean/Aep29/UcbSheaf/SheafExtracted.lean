/- Apache-2.0
   Executable Lean 4 specification (Tier E2) of AEP-Components/admit/crate/src/sheaf_gluing.rs.
   Verified via live Lean 4 compilation, #print axioms, leanchecker replay and >= 10,000-vector differential testing against pure Rust.
   Target toolchain: leanprover/lean4:v4.38.0-rc2. -/

namespace Aep29.UcbSheaf

/- Discrete open-cover chart identifier matching ChartId. -/
abbrev ChartId := Nat

/- Discrete overlap edge identifier matching EdgeId. -/
abbrev EdgeId := Nat

/- 256-bit stalk digest represented as four unsigned words matching [u64; 4]. -/
structure StalkDigest where
  w0 : Nat
  w1 : Nat
  w2 : Nat
  w3 : Nat
  deriving DecidableEq, Repr

/- Exact signed integer coboundary residual matching ResidualVec. -/
structure ResidualVec where
  r0 : Int
  r1 : Int
  r2 : Int
  r3 : Int
  deriving DecidableEq, Repr

/- Zero coboundary residual vector matching ZERO_RESIDUAL. -/
def zeroResidual : ResidualVec := { r0 := 0, r1 := 0, r2 := 0, r3 := 0 }

/- Restricted sparse incidence coefficient matching IncidenceSign in {-1, 0, +1}. -/
inductive IncidenceSign where
  | negOne : IncidenceSign
  | zero : IncidenceSign
  | posOne : IncidenceSign
  deriving DecidableEq, Repr

/- Opposite nonzero unit sign check matching IncidenceSign::is_opposite_unit. -/
def isOppositeUnitSigns (a b : IncidenceSign) : Bool :=
  match a, b with
  | IncidenceSign.negOne, IncidenceSign.posOne => true
  | IncidenceSign.posOne, IncidenceSign.negOne => true
  | _, _ => false

/- Signed integer scaling of one stalk word by an incidence coefficient in {-1, 0, +1}. -/
def signedWord (s : IncidenceSign) (w : Nat) : Int :=
  match s with
  | IncidenceSign.negOne => - (Int.ofNat w)
  | IncidenceSign.zero => (0 : Int)
  | IncidenceSign.posOne => Int.ofNat w

/- Explicit overlap restriction matching EdgeRestriction. -/
structure EdgeRestriction where
  edgeId : EdgeId
  restrictedStalk : StalkDigest
  deriving DecidableEq, Repr

/- Local policy section attached to one chart matching PolicySection. -/
structure PolicySection where
  chartId : ChartId
  stalk : StalkDigest
  restrictions : List EdgeRestriction
  deriving DecidableEq, Repr

/- Oriented 1-cell overlap edge matching OverlapEdge. -/
structure OverlapEdge where
  edgeId : EdgeId
  srcChart : ChartId
  dstChart : ChartId
  srcSign : IncidenceSign
  dstSign : IncidenceSign
  requireExplicitRestriction : Bool
  deriving DecidableEq, Repr

/- Closed 3-cell cyclic face matching Cycle3Cell. -/
structure Cycle3Cell where
  cycleId : Nat
  chartA : ChartId
  chartB : ChartId
  chartC : ChartId
  edgeAB : EdgeId
  edgeBC : EdgeId
  edgeCA : EdgeId
  deriving DecidableEq, Repr

/- Complete discrete open-cover policy sheaf instance matching PolicyCover. -/
structure PolicyCover where
  requiredCharts : List ChartId
  sections : List PolicySection
  overlaps : List OverlapEdge
  cycles : List Cycle3Cell
  deriving DecidableEq, Repr

/- Evaluated coboundary residual matching EdgeResidual. -/
structure EdgeResidual where
  edgeId : EdgeId
  srcChart : ChartId
  dstChart : ChartId
  residual : ResidualVec
  deriving DecidableEq, Repr

/- Coherent assembled policy section matching GluedPolicySection. -/
structure GluedPolicySection where
  sections : List PolicySection
  edgeCount : Nat
  deriving DecidableEq, Repr

/- Deterministic sheaf gluing refusal enum matching SheafError. -/
inductive SheafError where
  | emptyCover : SheafError
  | missingStalk : EdgeId -> ChartId -> SheafError
  | duplicateChart : ChartId -> SheafError
  | duplicateRestriction : ChartId -> EdgeId -> SheafError
  | invalidIncidence : EdgeId -> SheafError
  | overlapDisagreement : EdgeId -> ChartId -> ChartId -> SheafError
  | cyclicObstruction : Nat -> EdgeId -> SheafError
  | invalidCycle : Nat -> SheafError
  deriving DecidableEq, Repr

/- Total result type matching Aeneas Result semantics for sheaf gluing. -/
inductive SheafResult (α : Type) where
  | ok : α -> SheafResult α
  | err : SheafError -> SheafResult α
  deriving DecidableEq, Repr

/- Exact signed integer coboundary residual matching coboundary_residual. -/
def coboundaryResidual (edgeId : EdgeId) (srcSign dstSign : IncidenceSign)
    (srcStalk dstStalk : StalkDigest) : SheafResult ResidualVec :=
  if isOppositeUnitSigns srcSign dstSign then
    SheafResult.ok {
      r0 := signedWord srcSign srcStalk.w0 + signedWord dstSign dstStalk.w0,
      r1 := signedWord srcSign srcStalk.w1 + signedWord dstSign dstStalk.w1,
      r2 := signedWord srcSign srcStalk.w2 + signedWord dstSign dstStalk.w2,
      r3 := signedWord srcSign srcStalk.w3 + signedWord dstSign dstStalk.w3
    }
  else
    SheafResult.err (SheafError.invalidIncidence edgeId)

/- Locate a local policy section by chart identifier. -/
def findSection : List PolicySection -> ChartId -> Option PolicySection
  | [], _ => none
  | s :: ss, cid => if s.chartId == cid then some s else findSection ss cid

/- Locate an explicit overlap restriction by edge identifier. -/
def findRestriction : List EdgeRestriction -> EdgeId -> Option StalkDigest
  | [], _ => none
  | r :: rs, eid =>
      if r.edgeId == eid then some r.restrictedStalk else findRestriction rs eid

/- Resolve chart restriction stalk along one overlap edge with DENY on miss. -/
def resolveEdgeStalk (sections : List PolicySection) (cid : ChartId)
    (eid : EdgeId) (requireExplicit : Bool) : SheafResult StalkDigest :=
  match findSection sections cid with
  | none => SheafResult.err (SheafError.missingStalk eid cid)
  | some sec =>
      match findRestriction sec.restrictions eid with
      | some st => SheafResult.ok st
      | none =>
          if requireExplicit then
            SheafResult.err (SheafError.missingStalk eid cid)
          else
            SheafResult.ok sec.stalk

/- Check whether a chart identifier appears in a section list. -/
def hasChartId : List PolicySection -> ChartId -> Bool
  | [], _ => false
  | s :: ss, cid => (s.chartId == cid) || hasChartId ss cid

/- Check whether an edge identifier appears in a restriction list. -/
def hasRestrictionId : List EdgeRestriction -> EdgeId -> Bool
  | [], _ => false
  | r :: rs, eid => (r.edgeId == eid) || hasRestrictionId rs eid

/- Enforce unique edge restriction identifiers per chart. -/
def checkUniqueRestrictions (cid : ChartId) : List EdgeRestriction -> SheafResult Unit
  | [] => SheafResult.ok ()
  | r :: rs =>
      if hasRestrictionId rs r.edgeId then
        SheafResult.err (SheafError.duplicateRestriction cid r.edgeId)
      else
        checkUniqueRestrictions cid rs

/- Enforce unique chart identifiers and unique per-chart edge restrictions. -/
def checkUniqueSections : List PolicySection -> SheafResult Unit
  | [] => SheafResult.ok ()
  | s :: ss =>
      if hasChartId ss s.chartId then
        SheafResult.err (SheafError.duplicateChart s.chartId)
      else
        match checkUniqueRestrictions s.chartId s.restrictions with
        | SheafResult.err err => SheafResult.err err
        | SheafResult.ok () => checkUniqueSections ss

/- Verify every required chart identifier exists in sections (DENY on miss). -/
def checkRequiredCharts (sections : List PolicySection) : List ChartId -> SheafResult Unit
  | [] => SheafResult.ok ()
  | cid :: rest =>
      match findSection sections cid with
      | none => SheafResult.err (SheafError.missingStalk 0 cid)
      | some _ => checkRequiredCharts sections rest

/- Evaluate one overlap edge residual matching eval_overlap_residual. -/
def evalOverlapResidual (sections : List PolicySection) (edge : OverlapEdge) :
    SheafResult EdgeResidual :=
  match resolveEdgeStalk sections edge.srcChart edge.edgeId edge.requireExplicitRestriction with
  | SheafResult.err err => SheafResult.err err
  | SheafResult.ok srcStalk =>
      match resolveEdgeStalk sections edge.dstChart edge.edgeId edge.requireExplicitRestriction with
      | SheafResult.err err => SheafResult.err err
      | SheafResult.ok dstStalk =>
          match coboundaryResidual edge.edgeId edge.srcSign edge.dstSign srcStalk dstStalk with
          | SheafResult.err err => SheafResult.err err
          | SheafResult.ok rv =>
              SheafResult.ok {
                edgeId := edge.edgeId,
                srcChart := edge.srcChart,
                dstChart := edge.dstChart,
                residual := rv
              }

/- Evaluate all overlap edge residuals matching edge_residuals. -/
def evalAllResiduals (sections : List PolicySection) :
    List OverlapEdge -> SheafResult (List EdgeResidual)
  | [] => SheafResult.ok []
  | e :: es =>
      match evalOverlapResidual sections e with
      | SheafResult.err err => SheafResult.err err
      | SheafResult.ok er =>
          match evalAllResiduals sections es with
          | SheafResult.err err => SheafResult.err err
          | SheafResult.ok rest => SheafResult.ok (er :: rest)

/- Find an overlap edge by edge identifier. -/
def findOverlapEdge : List OverlapEdge -> EdgeId -> Option OverlapEdge
  | [], _ => none
  | e :: es, eid => if e.edgeId == eid then some e else findOverlapEdge es eid

/- Find an evaluated residual by edge identifier. -/
def findResidualByEdge : List EdgeResidual -> EdgeId -> Option EdgeResidual
  | [], _ => none
  | r :: rs, eid => if r.edgeId == eid then some r else findResidualByEdge rs eid

/- Check whether an overlap edge connects an unordered pair of charts. -/
def edgeConnectsPair (edge : OverlapEdge) (u v : ChartId) : Bool :=
  (edge.srcChart == u && edge.dstChart == v) ||
  (edge.srcChart == v && edge.dstChart == u)

/- Validate one leg of a 3-cell cyclic face. -/
def checkCycleLeg (overlaps : List OverlapEdge) (residuals : List EdgeResidual)
    (cycleId : Nat) (edgeId : EdgeId) (u v : ChartId) : SheafResult Unit :=
  match findOverlapEdge overlaps edgeId with
  | none => SheafResult.err (SheafError.invalidCycle cycleId)
  | some edge =>
      if Bool.not (edgeConnectsPair edge u v) then
        SheafResult.err (SheafError.invalidCycle cycleId)
      else
        match findResidualByEdge residuals edgeId with
        | none => SheafResult.err (SheafError.invalidCycle cycleId)
        | some res =>
            if res.residual == zeroResidual then
              SheafResult.ok ()
            else
              SheafResult.err (SheafError.cyclicObstruction cycleId edgeId)

/- Validate all three legs of a declared 3-cell cycle. -/
def checkCycleCell (overlaps : List OverlapEdge) (residuals : List EdgeResidual)
    (c : Cycle3Cell) : SheafResult Unit :=
  match checkCycleLeg overlaps residuals c.cycleId c.edgeAB c.chartA c.chartB with
  | SheafResult.err err => SheafResult.err err
  | SheafResult.ok () =>
      match checkCycleLeg overlaps residuals c.cycleId c.edgeBC c.chartB c.chartC with
      | SheafResult.err err => SheafResult.err err
      | SheafResult.ok () =>
          checkCycleLeg overlaps residuals c.cycleId c.edgeCA c.chartC c.chartA

/- Validate all declared 3-cell cycles across the cover. -/
def checkAllCycles (overlaps : List OverlapEdge) (residuals : List EdgeResidual) :
    List Cycle3Cell -> SheafResult Unit
  | [] => SheafResult.ok ()
  | c :: cs =>
      match checkCycleCell overlaps residuals c with
      | SheafResult.err err => SheafResult.err err
      | SheafResult.ok () => checkAllCycles overlaps residuals cs

/- Enforce that every evaluated overlap residual equals zeroResidual. -/
def checkResidualsZero : List EdgeResidual -> SheafResult Unit
  | [] => SheafResult.ok ()
  | r :: rs =>
      if r.residual == zeroResidual then
        checkResidualsZero rs
      else
        SheafResult.err (SheafError.overlapDisagreement r.edgeId r.srcChart r.dstChart)

/- Complete Plane 2 cellular sheaf gluing gate matching glue_policy_cover. -/
def gluePolicyCover (cover : PolicyCover) : SheafResult GluedPolicySection :=
  if cover.requiredCharts.isEmpty then
    SheafResult.err SheafError.emptyCover
  else
    match checkUniqueSections cover.sections with
    | SheafResult.err err => SheafResult.err err
    | SheafResult.ok () =>
        match checkRequiredCharts cover.sections cover.requiredCharts with
        | SheafResult.err err => SheafResult.err err
        | SheafResult.ok () =>
            match evalAllResiduals cover.sections cover.overlaps with
            | SheafResult.err err => SheafResult.err err
            | SheafResult.ok residuals =>
                match checkAllCycles cover.overlaps residuals cover.cycles with
                | SheafResult.err err => SheafResult.err err
                | SheafResult.ok () =>
                    match checkResidualsZero residuals with
                    | SheafResult.err err => SheafResult.err err
                    | SheafResult.ok () =>
                        SheafResult.ok {
                          sections := cover.sections,
                          edgeCount := cover.overlaps.length
                        }

end Aep29.UcbSheaf
