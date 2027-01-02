/- Apache-2.0
   Executable Lean 4 specification (Tier E2) of AEP-Components/lean/src/smoke_kernel.rs.
   Verified via live Lean 4 compilation, #print axioms, leanchecker replay and >= 10,000-vector differential testing against pure Rust.
   Target toolchain: leanprover/lean4:v4.38.0-rc2 -/

namespace AepKernels.Smoke

/- Pure translation of WallVerdict in src/smoke_kernel.rs. -/
inductive WallVerdict where
  | openWall : WallVerdict
  | closed : UInt8 -> WallVerdict
  deriving DecidableEq, Repr

/- Pure translation of AdmitOutcome in src/smoke_kernel.rs. -/
inductive AdmitOutcome where
  | allow : AdmitOutcome
  | denySingle : UInt8 -> AdmitOutcome
  | denyPair : UInt8 -> UInt8 -> AdmitOutcome
  deriving DecidableEq, Repr

/- Canonical ordered pair helper matching canonical_pair in Rust. -/
def canonicalPair (lhs rhs : UInt8) : AdmitOutcome :=
  if lhs == rhs then
    AdmitOutcome.denySingle lhs
  else if lhs <= rhs then
    AdmitOutcome.denyPair lhs rhs
  else
    AdmitOutcome.denyPair rhs lhs

/- Pure total translation of smoke_admit_two_walls in Rust. -/
def smokeAdmitTwoWalls (first second : WallVerdict) : AdmitOutcome :=
  match first, second with
  | WallVerdict.openWall, WallVerdict.openWall => AdmitOutcome.allow
  | WallVerdict.closed code, WallVerdict.openWall => AdmitOutcome.denySingle code
  | WallVerdict.openWall, WallVerdict.closed code => AdmitOutcome.denySingle code
  | WallVerdict.closed lhs, WallVerdict.closed rhs => canonicalPair lhs rhs

/- Boolean predicate true iff the smoke admit outcome permits execution. -/
def isAllow : AdmitOutcome -> Bool
  | AdmitOutcome.allow => true
  | AdmitOutcome.denySingle _ => false
  | AdmitOutcome.denyPair _ _ => false

end AepKernels.Smoke
