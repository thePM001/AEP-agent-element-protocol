/- Apache-2.0
   Compiled native Lean 4 differential verification oracle for all six AEP 2.9
   Tier E2 kernel specifications (Smoke, AdmitKernel, DispatchGate, GapCanon,
   UcbJournal and AdmitSheaf).
   Reads one vector per stdin line and emits deterministic canonical results
   on stdout for bit-for-bit comparison against the pure-Rust kernel crates. -/

import AepKernels.Smoke.Extracted
import Aep29.AdmitKernel.Extracted
import Aep29.DispatchGate.Extracted
import Aep29.GapCanon.Extracted
import Aep29.UcbSheaf.UcbExtracted
import Aep29.UcbSheaf.SheafExtracted

namespace AepKernels.DiffOracle

private def strToUInt8s (s : String) : List UInt8 :=
  if s == "-" || s.isEmpty then [] else s.toUTF8.toList

private def strToNats (s : String) : List Nat :=
  (strToUInt8s s).map UInt8.toNat

private def natsToAscii (ns : List Nat) : String :=
  String.ofList (ns.map fun n => Char.ofNat n)

private def hexDigit (n : Nat) : Char :=
  match n with
  | 0 => '0' | 1 => '1' | 2 => '2' | 3 => '3'
  | 4 => '4' | 5 => '5' | 6 => '6' | 7 => '7'
  | 8 => '8' | 9 => '9' | 10 => 'a' | 11 => 'b'
  | 12 => 'c' | 13 => 'd' | 14 => 'e' | _ => 'f'

private def bytesToHex (bs : List UInt8) : String :=
  String.ofList <| bs.foldr (fun b acc =>
    hexDigit (b.toNat / 16) :: hexDigit (b.toNat % 16) :: acc) []

private def splitNonEmpty (s : String) (sep : Char) : List String :=
  if s == "-" || s.isEmpty then []
  else (s.splitOn (String.singleton sep)).filter (fun p => Bool.not p.isEmpty)

private def trimStr (s : String) : String :=
  let cs := s.toList.dropWhile Char.isWhitespace
  String.ofList (cs.reverse.dropWhile Char.isWhitespace).reverse

private def parseNatLoop (acc : Nat) : List Char -> Nat
  | [] => acc
  | c :: cs =>
    let code := c.toNat
    if 48 <= code && code <= 57 then
      parseNatLoop (acc * 10 + (code - 48)) cs
    else
      0

private def parseNat (s : String) : Nat :=
  let t := trimStr s
  if t.isEmpty then 0 else parseNatLoop 0 t.toList

private def listGetOr : List String -> Nat -> String -> String
  | [], _, fallback => fallback
  | x :: _, 0, _ => x
  | _ :: xs, n + 1, fallback => listGetOr xs n fallback

private def evalSmokeLine (parts : List String) : String :=
  match parts with
  | [t1, v1, t2, v2] =>
    let w1 := if parseNat t1 == 0 then AepKernels.Smoke.WallVerdict.openWall
              else AepKernels.Smoke.WallVerdict.closed (UInt8.ofNat (parseNat v1))
    let w2 := if parseNat t2 == 0 then AepKernels.Smoke.WallVerdict.openWall
              else AepKernels.Smoke.WallVerdict.closed (UInt8.ofNat (parseNat v2))
    match AepKernels.Smoke.smokeAdmitTwoWalls w1 w2 with
    | .allow => "allow"
    | .denySingle c => "single:" ++ toString c.toNat
    | .denyPair a b => "pair:" ++ toString a.toNat ++ "," ++ toString b.toNat
  | _ => "err:smoke_args"

private def wallFromIdx : Nat -> Aep29.AdmitKernel.WallId
  | 0 => .causalSequence
  | 1 => .channelDock
  | 2 => .covenantTools
  | 3 => .dagMembership
  | 4 => .dagParents
  | 5 => .forecastAnomaly
  | 6 => .gapAgentPermission
  | 7 => .gapWriting
  | 8 => .rateSession
  | 9 => .regoForbiddenSeq
  | 10 => .regoOutputCeiling
  | 11 => .regoRestricted
  | 12 => .scannerBundle
  | 13 => .sceneMembership
  | _ => .timeAuthority

private def wallToIdx : Aep29.AdmitKernel.WallId -> Nat
  | .causalSequence => 0
  | .channelDock => 1
  | .covenantTools => 2
  | .dagMembership => 3
  | .dagParents => 4
  | .forecastAnomaly => 5
  | .gapAgentPermission => 6
  | .gapWriting => 7
  | .rateSession => 8
  | .regoForbiddenSeq => 9
  | .regoOutputCeiling => 10
  | .regoRestricted => 11
  | .scannerBundle => 12
  | .sceneMembership => 13
  | .timeAuthority => 14

private def parseAdmitReading (tok : String) : Option Aep29.AdmitKernel.WallReading :=
  match tok.splitOn ":" with
  | [wStr, kStr, rStr] =>
    let w := wallFromIdx (parseNat wStr)
    let r := strToNats rStr
    let outcome := match parseNat kStr with
      | 0 => Aep29.AdmitKernel.WallOutcome.openWall
      | 1 => Aep29.AdmitKernel.WallOutcome.closed r
      | 2 => Aep29.AdmitKernel.WallOutcome.missing
      | _ => Aep29.AdmitKernel.WallOutcome.unverified r
    some { wall := w, outcome := outcome }
  | _ => none

private def evalAdmitLine (spec : String) : String :=
  let readings :=
    if spec == "EMPTY" || spec == "-" || spec.isEmpty then []
    else (splitNonEmpty spec ';').filterMap parseAdmitReading
  let dec := Aep29.AdmitKernel.eval_admit_core readings
  let verdictStr := match dec.verdict with
    | .allow => "allow"
    | .deny => "deny"
  let closedStr := String.intercalate ";" <| dec.closed.map fun cw =>
    let rs := String.intercalate "," (cw.reasons.map natsToAscii)
    toString (wallToIdx cw.wall) ++ ":" ++ rs
  let openStr := String.intercalate "," (dec.openWalls.map (fun w => toString (wallToIdx w)))
  verdictStr ++ "|" ++ closedStr ++ "|" ++ openStr

private def parseDispatchAction (tok : String) : Option Aep29.DispatchGate.GateAction :=
  match tok.splitOn ":" with
  | ["P", dig, act, tgt] =>
    let t := if parseNat tgt == 0 then Aep29.DispatchGate.DispatchTarget.dock
             else Aep29.DispatchGate.DispatchTarget.caw
    some (.propose (strToNats dig) (strToNats act) t)
  | ["E", al] => some (.evaluateGate (parseNat al == 1))
  | ["C", ev, dig] => some (.commitEvidence (parseNat ev) (strToNats dig))
  | ["D", ev, dig] => some (.mintDockCap (parseNat ev) (strToNats dig))
  | ["W", ev, dig] => some (.mintCawCap (parseNat ev) (strToNats dig))
  | _ => none

private def consumeLinearSlotOnErr (st : Aep29.DispatchGate.GateState)
    (a : Aep29.DispatchGate.GateAction) : Aep29.DispatchGate.GateState :=
  match a with
  | .propose _ _ _ => st
  | .evaluateGate _ => { st with pendingProposed := none }
  | .commitEvidence _ _ => { st with pendingAdmitted := none }
  | .mintDockCap _ _ => { st with pendingEvidence := none }
  | .mintCawCap _ _ => { st with pendingEvidence := none }

private def runDispatchTrace (st : Aep29.DispatchGate.GateState)
    (acts : List Aep29.DispatchGate.GateAction) : List String :=
  match acts with
  | [] => []
  | a :: rest =>
    match Aep29.DispatchGate.step_gate st a with
    | .ok st' =>
      let line :=
        "ok:" ++ toString st'.stepCount ++ ":" ++ toString st'.committedLog.length ++ ":" ++
          toString st'.emittedCaps.length
      line :: runDispatchTrace st' rest
    | .err code =>
      ("err:" ++ toString code) :: runDispatchTrace (consumeLinearSlotOnErr st a) rest

private def evalDispatchLine (spec : String) : String :=
  let acts := (splitNonEmpty spec ';').filterMap parseDispatchAction
  String.intercalate ";" (runDispatchTrace Aep29.DispatchGate.initialState acts)

private def parseActionKind (n : Nat) : Aep29.GapCanon.ActionKind :=
  match n with
  | 0 => .template
  | 1 => .structured
  | 2 => .code
  | 3 => .reference
  | _ => .pipeline

private def parseCompKind (n : Nat) : Aep29.GapCanon.CompositionKind :=
  match n with
  | 0 => .atomic
  | 1 => .sequence
  | 2 => .conditional
  | 3 => .loopKind
  | 4 => .parallel
  | _ => .abstraction

private def parseStability (n : Nat) : Aep29.GapCanon.Stability :=
  match n with
  | 0 => .experimental
  | 1 => .beta
  | 2 => .stable
  | _ => .deprecated

private def parseStrList (s : String) : List Aep29.GapCanon.ByteStr :=
  (splitNonEmpty s ',').map strToUInt8s

private def parsePerms (s : String) : List Aep29.GapCanon.AgentPermission :=
  (splitNonEmpty s ',').filterMap fun item =>
    match item.splitOn ":" with
    | [ag, act] => some { agentId := strToUInt8s ag, action := strToUInt8s act }
    | _ => none

private def parseAttrs (s : String) : List Aep29.GapCanon.PolicyAttr :=
  (splitNonEmpty s ',').filterMap fun item =>
    match item.splitOn ":" with
    | [k, v] => some { key := strToUInt8s k, value := strToUInt8s v }
    | _ => none

private def parseGapPolicy (spec : String) : Aep29.GapCanon.GapPolicyAst :=
  let fields := spec.splitOn ";"
  let get (idx : Nat) : String := listGetOr fields idx "-"
  {
    schemaVersion := parseNat (get 0)
    addressDomains := parseStrList (get 1)
    addressIds := parseStrList (get 2)
    guards := parseStrList (get 3)
    actionKind := parseActionKind (parseNat (get 4))
    compositionKind := parseCompKind (parseNat (get 5))
    weightMicros := parseNat (get 6)
    enabled := parseNat (get 7) == 1
    stability := parseStability (parseNat (get 8))
    requiredWraps := parseStrList (get 9)
    allowedPermissions := parsePerms (get 10)
    hardInvariants := parseStrList (get 11)
    deniedActions := parseStrList (get 12)
    attributes := parseAttrs (get 13)
  }

private def parseGapReq (spec : String) : Aep29.GapCanon.PolicyRequest :=
  let fields := spec.splitOn ";"
  let get (idx : Nat) : String := listGetOr fields idx "-"
  {
    agentId := strToUInt8s (get 0)
    action := strToUInt8s (get 1)
    wraps := parseStrList (get 2)
    satisfiedInvariants := parseStrList (get 3)
  }

private def evalGapcLine (rest : String) : String :=
  match rest.splitOn "|" with
  | [p1Str, p2Str, reqStr] =>
    let p1 := parseGapPolicy p1Str
    let p2 := parseGapPolicy p2Str
    let req := parseGapReq reqStr
    let c1 := Aep29.GapCanon.canonicalize_ast p1
    let b1 := Aep29.GapCanon.encode_canonical c1
    let rt := match Aep29.GapCanon.decode_canonical b1 with
      | .ok decoded => if decoded == c1 then "1" else "0"
      | .err _ => "0"
    let comp := Aep29.GapCanon.compose_policies p1 p2
    let bcomp := Aep29.GapCanon.encode_canonical comp
    let a1 := if Aep29.GapCanon.policy_allows p1 req then "1" else "0"
    let a2 := if Aep29.GapCanon.policy_allows p2 req then "1" else "0"
    let ac := if Aep29.GapCanon.policy_allows comp req then "1" else "0"
    bytesToHex b1 ++ "|" ++ rt ++ "|" ++ bytesToHex bcomp ++ "|" ++ a1 ++ "," ++ a2 ++ "," ++ ac
  | _ => "err:gapc_args"

private def mixStep (acc : UInt64) (b : UInt8) : UInt64 :=
  (acc ^^^ b.toUInt64) * 0x01000193

private def detUcbMac : Aep29.UcbSheaf.MacFn := fun diffId prev op payload =>
  let sep : UInt8 := 0xff
  let all := diffId ++ [sep] ++ prev ++ [sep] ++ op ++ [sep] ++ payload
  let h := all.foldl mixStep 0x811c9dc5
  let bs : List UInt8 := [
    UInt8.ofNat ((h >>> 24).toNat % 256),
    UInt8.ofNat ((h >>> 16).toNat % 256),
    UInt8.ofNat ((h >>> 8).toNat % 256),
    UInt8.ofNat (h.toNat % 256)
  ]
  (bytesToHex bs).toUTF8.toList

private def ucbErrName : Aep29.UcbSheaf.JournalError -> String
  | .chainBreak _ => "chainBreak"
  | .notTail => "notTail"
  | .unknownId _ => "unknownId"
  | .emptyDiffId => "emptyDiffId"
  | .emptyOperation => "emptyOperation"
  | .emptyDigest => "emptyDigest"

private def runUcbOps (chain : List Aep29.UcbSheaf.ByteChainedRecord) (ops : List String) : List String :=
  match ops with
  | [] => []
  | opStr :: rest =>
    match opStr.splitOn ":" with
    | ["A", idStr, opName, payload] =>
      let p : Aep29.UcbSheaf.PendingRecord := {
        diffId := strToUInt8s idStr
        operation := strToUInt8s opName
        payloadBytes := strToUInt8s payload
      }
      match Aep29.UcbSheaf.appendRecord detUcbMac Aep29.UcbSheaf.genesisDigest chain p with
      | .ok next => ("ok:" ++ toString next.length) :: runUcbOps next rest
      | .err e => ("err:" ++ ucbErrName e) :: runUcbOps chain rest
    | ["R", idStr] =>
      match Aep29.UcbSheaf.rollbackNamed chain (strToUInt8s idStr) with
      | .ok prev => ("ok:" ++ toString prev.length) :: runUcbOps prev rest
      | .err e => ("err:" ++ ucbErrName e) :: runUcbOps chain rest
    | ["V"] =>
      match Aep29.UcbSheaf.verifyChain detUcbMac Aep29.UcbSheaf.genesisDigest chain with
      | .ok () => ("ok:" ++ toString chain.length) :: runUcbOps chain rest
      | .err e => ("err:" ++ ucbErrName e) :: runUcbOps chain rest
    | ["P"] =>
      let recov := Aep29.UcbSheaf.recoverVerifiedPrefix detUcbMac Aep29.UcbSheaf.genesisDigest chain
      ("ok:" ++ toString recov.length) :: runUcbOps recov rest
    | ["X", idStr, opName, payload] =>
      let bad : Aep29.UcbSheaf.ByteChainedRecord := {
        diffId := strToUInt8s idStr
        prevDigest := strToUInt8s "badprev"
        recordDigest := strToUInt8s "baddig"
        operation := strToUInt8s opName
        payloadBytes := strToUInt8s payload
      }
      let next := chain ++ [bad]
      ("ok:" ++ toString next.length) :: runUcbOps next rest
    | _ => "err:bad_op" :: runUcbOps chain rest

private def evalUcbLine (spec : String) : String :=
  String.intercalate ";" (runUcbOps [] (splitNonEmpty spec ';'))

private def parseStalk (s : String) : Aep29.UcbSheaf.StalkDigest :=
  match s.splitOn "," with
  | [a, b, c, d] => { w0 := parseNat a, w1 := parseNat b, w2 := parseNat c, w3 := parseNat d }
  | _ => { w0 := 0, w1 := 0, w2 := 0, w3 := 0 }

private def parseSign (s : String) : Aep29.UcbSheaf.IncidenceSign :=
  if s == "-1" then .negOne
  else if s == "1" then .posOne
  else .zero

private def parseSheafSection (tok : String) : Option Aep29.UcbSheaf.PolicySection :=
  match tok.splitOn ":" with
  | [cid, stalkStr, restStr] =>
    let rests := (splitNonEmpty restStr '/').filterMap fun r =>
      match r.splitOn "=" with
      | [eid, st] => some { edgeId := parseNat eid, restrictedStalk := parseStalk st }
      | _ => none
    some { chartId := parseNat cid, stalk := parseStalk stalkStr, restrictions := rests }
  | _ => none

private def parseSheafOverlap (tok : String) : Option Aep29.UcbSheaf.OverlapEdge :=
  match tok.splitOn ":" with
  | [eid, src, dst, ss, ds, req] =>
    some {
      edgeId := parseNat eid
      srcChart := parseNat src
      dstChart := parseNat dst
      srcSign := parseSign ss
      dstSign := parseSign ds
      requireExplicitRestriction := parseNat req == 1
    }
  | _ => none

private def parseSheafCycle (tok : String) : Option Aep29.UcbSheaf.Cycle3Cell :=
  match tok.splitOn ":" with
  | [cid, ca, cb, cc, eab, ebc, eca] =>
    some {
      cycleId := parseNat cid
      chartA := parseNat ca
      chartB := parseNat cb
      chartC := parseNat cc
      edgeAB := parseNat eab
      edgeBC := parseNat ebc
      edgeCA := parseNat eca
    }
  | _ => none

private def sheafErrStr : Aep29.UcbSheaf.SheafError -> String
  | .emptyCover => "err:emptyCover"
  | .missingStalk e c => "err:missingStalk:" ++ toString e ++ ":" ++ toString c
  | .duplicateChart c => "err:duplicateChart:" ++ toString c
  | .duplicateRestriction c e => "err:duplicateRestriction:" ++ toString c ++ ":" ++ toString e
  | .invalidIncidence e => "err:invalidIncidence:" ++ toString e
  | .overlapDisagreement e s d =>
    "err:overlapDisagreement:" ++ toString e ++ ":" ++ toString s ++ ":" ++ toString d
  | .cyclicObstruction cy e => "err:cyclicObstruction:" ++ toString cy ++ ":" ++ toString e
  | .invalidCycle cy => "err:invalidCycle:" ++ toString cy

private def evalSheafLine (rest : String) : String :=
  match rest.splitOn "|" with
  | [reqStr, secStr, ovStr, cycStr] =>
    let cover : Aep29.UcbSheaf.PolicyCover := {
      requiredCharts := (splitNonEmpty reqStr ',').map parseNat
      sections := (splitNonEmpty secStr ';').filterMap parseSheafSection
      overlaps := (splitNonEmpty ovStr ';').filterMap parseSheafOverlap
      cycles := (splitNonEmpty cycStr ';').filterMap parseSheafCycle
    }
    match Aep29.UcbSheaf.gluePolicyCover cover with
    | .ok glued => "ok:" ++ toString glued.sections.length ++ ":" ++ toString glued.edgeCount
    | .err e => sheafErrStr e
  | _ => "err:sheaf_args"

private def handleLine (line : String) : String :=
  let trimmed := trimStr line
  if trimmed.isEmpty then ""
  else
    match trimmed.splitOn " " with
    | "SMOKE" :: rest => evalSmokeLine rest
    | "ADMIT" :: rest => evalAdmitLine (String.intercalate " " rest)
    | "DISPATCH" :: rest => evalDispatchLine (String.intercalate " " rest)
    | "GAPC" :: rest => evalGapcLine (String.intercalate " " rest)
    | "UCB" :: rest => evalUcbLine (String.intercalate " " rest)
    | "SHEAF" :: rest => evalSheafLine (String.intercalate " " rest)
    | _ => "err:unknown_cmd"

end AepKernels.DiffOracle

def main : IO Unit := do
  let stdin <- IO.getStdin
  let stdout <- IO.getStdout
  let content <- stdin.readToEnd
  for line in content.splitOn "\n" do
    let trimmed := (line.toList.dropWhile Char.isWhitespace).reverse.dropWhile Char.isWhitespace |>.reverse |> String.ofList
    if Bool.not trimmed.isEmpty then
      stdout.putStrLn (AepKernels.DiffOracle.handleLine trimmed)
  stdout.flush
