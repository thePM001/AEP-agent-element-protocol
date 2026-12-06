//! Runs TLC on all 10 shipped models (5 raw `.tla` and 5 literate `specs/*.tla.md`)
//! and on 18 negative mutants that each break one safety, liveness or deadlock rule.
//! Every mutant must fail for its exact violation class.

use aep_tla_verify::tlc::{self, Outcome};
use std::path::{Path, PathBuf};

const MODELS: [(&str, &str); 15] = [
    ("AdmitConjunction", "AdmitConjunction.tla"),
    ("BudgetWindow", "specs/BudgetWindow.tla.md"),
    ("CawKernelGate", "specs/CawKernelGate.tla.md"),
    ("DockPulse", "DockPulse.tla"),
    ("EconomicsGovernance", "specs/EconomicsGovernance.tla.md"),
    ("EdeLifecycle", "specs/EdeLifecycle.tla.md"),
    ("GraphEngine", "specs/GraphEngine.tla.md"),
    ("LastApplied", "LastApplied.tla"),
    ("LatticeMemorySafety", "specs/LatticeMemorySafety.tla.md"),
    ("PulseQueueBounds", "specs/PulseQueueBounds.tla.md"),
    ("TemporalBounds", "TemporalBounds.tla"),
    ("UcbAirlock", "specs/UcbAirlock.tla.md"),
    (
        "UnifiedValidationEnvelope",
        "specs/UnifiedValidationEnvelope.tla.md",
    ),
    (
        "WorkspaceOrchestrator",
        "specs/WorkspaceOrchestrator.tla.md",
    ),
    ("WrapComplete", "WrapComplete.tla"),
];

fn model_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(path: &Path) -> String {
    match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => panic!("{}: {e}", path.display()),
    }
}

fn require_tlc() {
    assert!(tlc::available(), "TLC is not installed: see src/tlc.rs");
}

#[test]
fn shipped_models_pass() {
    require_tlc();
    let root = model_dir();
    for (name, rel) in MODELS {
        let out = tlc::check_model(&root.join(rel));
        match out {
            Outcome::Pass(metrics) => {
                assert!(
                    metrics.states_generated.unwrap_or(0) > 0,
                    "{name}: expected nonzero generated states"
                );
                assert!(
                    metrics.distinct_states.unwrap_or(0) > 0,
                    "{name}: expected nonzero distinct states"
                );
            }
            other => panic!("{name} ({rel}) failed TLC: {other:?}"),
        }
    }
}

/// Load `base_rel`, rename the module to `mutant_name`, apply exact text edits
/// (each matching exactly once) and run TLC with the base `.cfg`.
fn mutant(base_name: &str, base_rel: &str, mutant_name: &str, edits: &[(&str, &str)]) -> Outcome {
    let path = model_dir().join(base_rel);
    let raw = read(&path);
    let Some(mut text) = aep_tla_verify::extract_tla_source(&path, &raw) else {
        panic!("{base_rel}: missing tla source");
    };
    let cfg = read(&aep_tla_verify::sibling_cfg_path(&path));
    text = text.replacen(
        &format!("---- MODULE {base_name} ----"),
        &format!("---- MODULE {mutant_name} ----"),
        1,
    );
    for (from, to) in edits {
        assert_eq!(
            text.matches(from).count(),
            1,
            "{mutant_name}: edit target {from:?}"
        );
        text = text.replacen(from, to, 1);
    }
    tlc::check_model_text(mutant_name, &text, &cfg)
}

type Mutant = (
    &'static str,
    &'static str,
    &'static str,
    Vec<(&'static str, &'static str)>,
    &'static str,
);

#[test]
fn mutants_fail_for_their_reason() {
    require_tlc();
    let cases: Vec<Mutant> = vec![
        // 1-3: DockPulse
        (
            "DockPulse",
            "DockPulse.tla",
            "DockPulseUnfair",
            vec![(
                "Spec == Init /\\ [][Next]_vars /\\ WF_vars(Next)",
                "Spec == Init /\\ [][Next]_vars",
            )],
            "tlc-liveness",
        ),
        (
            "DockPulse",
            "DockPulse.tla",
            "DockPulseApplyOnDeny",
            vec![(
                "phase' = IF ok THEN \"apply\" ELSE \"refuse\"",
                "phase' = \"apply\"",
            )],
            "tlc-safety",
        ),
        (
            "DockPulse",
            "DockPulse.tla",
            "DockPulseStops",
            vec![("  \\/ NextPulse\n", "")],
            "tlc-deadlock",
        ),
        // 4: AdmitConjunction
        (
            "AdmitConjunction",
            "AdmitConjunction.tla",
            "AdmitEarly",
            vec![("  /\\ checked = Walls\n", "")],
            "tlc-safety",
        ),
        // 5: WrapComplete
        (
            "WrapComplete",
            "WrapComplete.tla",
            "WrapLoose",
            vec![(
                "IF present = Parts THEN \"ok\"",
                "IF present # {} THEN \"ok\"",
            )],
            "tlc-safety",
        ),
        // 6: TemporalBounds
        (
            "TemporalBounds",
            "TemporalBounds.tla",
            "TemporalWide",
            vec![(
                "IF stamp = \"valid\" /\\ offset > MaxDrift\n",
                "IF stamp = \"valid\" /\\ offset > MaxDrift + 1\n",
            )],
            "tlc-safety",
        ),
        // 7-8: LastApplied
        (
            "LastApplied",
            "LastApplied.tla",
            "LastUnbounded",
            vec![("IF Len(order) >= Cap", "IF FALSE")],
            "tlc-safety",
        ),
        (
            "LastApplied",
            "LastApplied.tla",
            "LastLosesHeld",
            vec![(
                "Expire(d) ==\n  /\\ st[d] = \"settled\"",
                "Expire(d) ==\n  /\\ st[d] \\in {\"held\", \"settled\"}",
            )],
            "tlc-safety",
        ),
        // 9-10: GraphEngine
        (
            "GraphEngine",
            "specs/GraphEngine.tla.md",
            "GraphEngineSkipsAdmit",
            vec![("  /\\ admitDecision[b] = \"allow\"\n", "")],
            "tlc-safety",
        ),
        (
            "GraphEngine",
            "specs/GraphEngine.tla.md",
            "GraphEngineJoinBeforeQuorum",
            vec![
                (
                    "AdmitJoin(decision) ==\n  /\\ phase = \"running\"\n  /\\ ~joinDone\n  /\\ Cardinality(branchDone) >= JoinQuorum",
                    "AdmitJoin(decision) ==\n  /\\ phase = \"running\"\n  /\\ ~joinDone",
                ),
                (
                    "ExecuteJoin ==\n  /\\ phase = \"running\"\n  /\\ ~joinDone\n  /\\ Cardinality(branchDone) >= JoinQuorum",
                    "ExecuteJoin ==\n  /\\ phase = \"running\"\n  /\\ ~joinDone",
                ),
            ],
            "tlc-safety",
        ),
        // 11-12: PulseQueueBounds
        (
            "PulseQueueBounds",
            "specs/PulseQueueBounds.tla.md",
            "PulseQueueIgnoresSignerShare",
            vec![(
                "ELSE IF state[d] = \"free\" /\\ Cardinality(QueuedBy(s)) >= MaxSignerCapsules THEN",
                "ELSE IF FALSE THEN",
            )],
            "tlc-safety",
        ),
        (
            "PulseQueueBounds",
            "specs/PulseQueueBounds.tla.md",
            "PulseQueueIgnoresSignerBytes",
            vec![(
                "ELSE IF state[d] = \"free\" /\\ SignerBytes(s) + sz > MaxSignerBytes THEN",
                "ELSE IF FALSE THEN",
            )],
            "tlc-safety",
        ),
        (
            "PulseQueueBounds",
            "specs/PulseQueueBounds.tla.md",
            "PulseQueueStallsNoBeat",
            vec![(" /\\ WF_vars(BeatRelease)", "")],
            "tlc-liveness",
        ),
        // 13-14: EdeLifecycle
        (
            "EdeLifecycle",
            "specs/EdeLifecycle.tla.md",
            "EdePromoteStaleDigest",
            vec![(
                "Promote ==\n  /\\ phase = \"verified\"\n  /\\ scanAllow\n  /\\ verifyAllow\n  /\\ scannedDigest = treeDigest\n  /\\ verifiedDigest = treeDigest",
                "Promote ==\n  /\\ phase \\in {\"edited\", \"verified\"}",
            )],
            "tlc-safety",
        ),
        (
            "EdeLifecycle",
            "specs/EdeLifecycle.tla.md",
            "EdeStallsNoReset",
            vec![("  \\/ Reset\n", "")],
            "tlc-deadlock",
        ),
        // 15-16: CawKernelGate
        (
            "CawKernelGate",
            "specs/CawKernelGate.tla.md",
            "CawRunsOnSilentDock",
            vec![
                ("dockAdmit' = IF alive THEN admit ELSE FALSE", "dockAdmit' = admit"),
                ("  /\\ dockAlive\n  /\\ dockAdmit\n", "  /\\ dockAdmit\n"),
            ],
            "tlc-safety",
        ),
        (
            "CawKernelGate",
            "specs/CawKernelGate.tla.md",
            "CawIgnoresToolsetTamper",
            vec![("  /\\ toolsetPinned\n", "")],
            "tlc-safety",
        ),
        // 17-18: BudgetWindow
        (
            "BudgetWindow",
            "specs/BudgetWindow.tla.md",
            "BudgetAllowsOverVolume",
            vec![(
                "windowVol + reqCost <= CapVolume",
                "windowVol + reqCost <= CapVolume + 1",
            )],
            "tlc-safety",
        ),
        (
            "BudgetWindow",
            "specs/BudgetWindow.tla.md",
            "BudgetAllowsOverNovelty",
            vec![(
                "(~reqNovel \\/ (windowNovelty + 1 <= CapNovelty))",
                "TRUE",
            )],
            "tlc-safety",
        ),
        // 19-20: UnifiedValidationEnvelope
        (
            "UnifiedValidationEnvelope",
            "specs/UnifiedValidationEnvelope.tla.md",
            "EnvelopeAllowsNonFiniteForecast",
            vec![("  /\\ reqForecastFinite\n", "")],
            "tlc-safety",
        ),
        (
            "UnifiedValidationEnvelope",
            "specs/UnifiedValidationEnvelope.tla.md",
            "EnvelopeAllowsOverOutputCeiling",
            vec![("(~reqIsOutput \\/ outputsUsed < MaxOutputs)", "TRUE")],
            "tlc-safety",
        ),
        // 21-22: AdmitConjunction extended invariants
        (
            "AdmitConjunction",
            "AdmitConjunction.tla",
            "AdmitAllowUnboundSigner",
            vec![(
                "verdict' = IF holds = Walls /\\ signerBound /\\ mandatoryOk THEN \"allow\" ELSE \"deny\"",
                "verdict' = IF holds = Walls /\\ mandatoryOk THEN \"allow\" ELSE \"deny\"",
            )],
            "tlc-safety",
        ),
        (
            "AdmitConjunction",
            "AdmitConjunction.tla",
            "AdmitCommitBudgetOnDeny",
            vec![(
                "budgetCommitted' = (holds = Walls /\\ signerBound /\\ mandatoryOk)",
                "budgetCommitted' = TRUE",
            )],
            "tlc-safety",
        ),
        // 23-25: UcbAirlock (Paper 005 Invariants S1, S3 and S4)
        (
            "UcbAirlock",
            "specs/UcbAirlock.tla.md",
            "UcbSkipPerimeterScan",
            vec![("  /\\ reqCleanOk\n", "")],
            "tlc-safety",
        ),
        (
            "UcbAirlock",
            "specs/UcbAirlock.tla.md",
            "UcbLeakStagedManifestPreAdmit",
            vec![(
                "         /\\ phase' = \"staged\"\n         /\\ stagedLease' = TRUE\n         /\\ inFlightReplay' = TRUE\n         /\\ UNCHANGED <<committedManifest, manifestLeakedPreAdmit>>",
                "         /\\ phase' = \"staged\"\n         /\\ stagedLease' = TRUE\n         /\\ inFlightReplay' = TRUE\n         /\\ committedManifest' = TRUE\n         /\\ manifestLeakedPreAdmit' = TRUE",
            )],
            "tlc-safety",
        ),
        (
            "UcbAirlock",
            "specs/UcbAirlock.tla.md",
            "UcbEgressWithoutAudit",
            vec![(
                "         /\\ egressCount' = egressCount + 1\n         /\\ egressAudited' = egressAudited + 1\n",
                "         /\\ egressCount' = egressCount + 1\n         /\\ UNCHANGED egressAudited\n",
            )],
            "tlc-safety",
        ),
        // 27-28: EconomicsGovernance
        (
            "EconomicsGovernance",
            "specs/EconomicsGovernance.tla.md",
            "EconomicsReserveOverCap",
            vec![(
                "  /\\ spent + verifiedAmt + a <= Cap\n",
                "  /\\ spent + verifiedAmt + a <= Cap + 1\n",
            )],
            "tlc-safety",
        ),
        (
            "EconomicsGovernance",
            "specs/EconomicsGovernance.tla.md",
            "EconomicsSettleWithoutAudit",
            vec![(
                "  /\\ auditCount' = auditCount + 1\n  /\\ settledCount' = settledCount + 1\n  /\\ UNCHANGED <<usedNonces, verifiedAmt, scannerClean>>",
                "  /\\ settledCount' = settledCount + 1\n  /\\ UNCHANGED <<usedNonces, verifiedAmt, scannerClean, auditCount>>",
            )],
            "tlc-safety",
        ),
        // 29-30: LatticeMemorySafety
        (
            "LatticeMemorySafety",
            "specs/LatticeMemorySafety.tla.md",
            "LatticeMemoryDenyFormsAttractor",
            vec![(
                "LET formAttractor == (pendingVerdict = \"allow\")",
                "LET formAttractor == (pendingVerdict \\in {\"allow\", \"deny\"})",
            )],
            "tlc-safety",
        ),
        (
            "LatticeMemorySafety",
            "specs/LatticeMemorySafety.tla.md",
            "LatticeMemoryReplaysStalePolicyMemo",
            vec![(
                "LET memoHit == useMemo /\\ memoPresent /\\ (memoScope = activeScope) IN",
                "LET memoHit == useMemo /\\ memoPresent IN",
            )],
            "tlc-safety",
        ),
        // 31-33: WorkspaceOrchestrator
        (
            "WorkspaceOrchestrator",
            "specs/WorkspaceOrchestrator.tla.md",
            "WorkspaceOpenBypassesPause",
            vec![(
                "OpenOk(p) ==\n  /\\ p \\in Paths\n  /\\ lockDepth = 0\n  /\\ ~EffectivelyPaused",
                "OpenOk(p) ==\n  /\\ p \\in Paths\n  /\\ lockDepth = 0\n  /\\ openedWhilePaused' = EffectivelyPaused",
            ),
            (
                "       pathCollision, cawOrphanDraft, openedWhilePaused, promotedWhilePaused, corruptUsed\n     >>\n\n\\* EDE seed succeeds",
                "       pathCollision, cawOrphanDraft, promotedWhilePaused, corruptUsed\n     >>\n\n\\* EDE seed succeeds",
            )],
            "tlc-safety",
        ),
        (
            "WorkspaceOrchestrator",
            "specs/WorkspaceOrchestrator.tla.md",
            "WorkspaceCawFailLeavesOrphanDraft",
            vec![(
                "OpenCawFailRollback(p) ==\n  /\\ p \\in Paths\n  /\\ lockDepth = 0\n  /\\ ~EffectivelyPaused\n  /\\ activeCount < MaxActive\n  /\\ p \\notin heldPaths\n  /\\ ledgerSeq < MaxOps\n  /\\ ledgerSeq' = ledgerSeq + 1\n  /\\ UNCHANGED <<\n       lockDepth, paused, corruptControl, controlEpoch, resumeBeatPause,\n       activeCount, heldPaths, pathCollision, cawOrphanDraft,\n       openedWhilePaused, promotedWhilePaused, corruptUsed\n     >>",
                "OpenCawFailRollback(p) ==\n  /\\ p \\in Paths\n  /\\ lockDepth = 0\n  /\\ ~EffectivelyPaused\n  /\\ activeCount < MaxActive\n  /\\ p \\notin heldPaths\n  /\\ ledgerSeq < MaxOps\n  /\\ cawOrphanDraft' = TRUE\n  /\\ ledgerSeq' = ledgerSeq + 1\n  /\\ UNCHANGED <<\n       lockDepth, paused, corruptControl, controlEpoch, resumeBeatPause,\n       activeCount, heldPaths, pathCollision,\n       openedWhilePaused, promotedWhilePaused, corruptUsed\n     >>",
            )],
            "tlc-safety",
        ),
        (
            "WorkspaceOrchestrator",
            "specs/WorkspaceOrchestrator.tla.md",
            "WorkspaceResumeBeatsConcurrentPause",
            vec![(
                "ConcurrentPauseBeatsResume ==\n  /\\ lockDepth = 0\n  /\\ controlEpoch < 2\n  /\\ ledgerSeq < MaxOps\n  /\\ paused' = TRUE\n  /\\ controlEpoch' = controlEpoch + 1\n  /\\ ledgerSeq' = ledgerSeq + 1\n  /\\ UNCHANGED <<\n       lockDepth, corruptControl, resumeBeatPause, activeCount, heldPaths,\n       pathCollision, cawOrphanDraft, openedWhilePaused, promotedWhilePaused, corruptUsed\n     >>",
                "ConcurrentPauseBeatsResume ==\n  /\\ lockDepth = 0\n  /\\ controlEpoch < 2\n  /\\ ledgerSeq < MaxOps\n  /\\ paused' = FALSE\n  /\\ resumeBeatPause' = TRUE\n  /\\ controlEpoch' = controlEpoch + 1\n  /\\ ledgerSeq' = ledgerSeq + 1\n  /\\ UNCHANGED <<\n       lockDepth, corruptControl, activeCount, heldPaths,\n       pathCollision, cawOrphanDraft, openedWhilePaused, promotedWhilePaused, corruptUsed\n     >>",
            )],
            "tlc-safety",
        ),
    ];
    assert_eq!(cases.len(), 33);
    for (base_name, base_rel, mutant_name, edits, reason) in cases {
        assert_eq!(
            mutant(base_name, base_rel, mutant_name, &edits),
            Outcome::Fail(reason),
            "{mutant_name}"
        );
    }
}

#[test]
fn paired_fixed_and_buggy_vacuity_configs_hold() {
    require_tlc();
    let root = model_dir();
    let pairs = [
        (
            "specs/WorkspaceOrchestrator.tla.md",
            "specs/WorkspaceOrchestrator_Fixed.cfg",
            "specs/WorkspaceOrchestrator_Buggy.cfg",
            "tlc-safety",
        ),
        (
            "specs/EdeLifecycle.tla.md",
            "specs/EdeLifecycle_Fixed.cfg",
            "specs/EdeLifecycle_Buggy.cfg",
            "tlc-safety",
        ),
    ];
    for (model_rel, fixed_rel, buggy_rel, expected_fail) in pairs {
        let model_path = root.join(model_rel);
        let fixed_out = tlc::check_model_with_cfg(&model_path, &root.join(fixed_rel));
        match fixed_out {
            Outcome::Pass(m) => {
                assert!(
                    m.states_generated.unwrap_or(0) > 0,
                    "{fixed_rel}: expected nonzero states"
                );
            }
            other => panic!("{fixed_rel} failed TLC: {other:?}"),
        }
        let buggy_out = tlc::check_model_with_cfg(&model_path, &root.join(buggy_rel));
        assert_eq!(
            buggy_out,
            Outcome::Fail(expected_fail),
            "{buggy_rel}: buggy vacuity config must fail with {expected_fail}"
        );
    }
}
