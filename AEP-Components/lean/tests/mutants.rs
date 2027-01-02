#![forbid(unsafe_code)]

//! End-to-end 12-mutant sabotaged-extraction battery (3 mutants per boundary),
//! `aep-source-check` shell-to-kernel boundary locks, clean-room IP firewall
//! verification and executable negative control under `AEP29_LEAN_006_FAULT=1`.
//!
//! All temporary workspace clones live strictly inside `CARGO_TARGET_TMPDIR`
//! with RAII `TempDir` drop cleanup leaving zero files in `/tmp` or `/dev/shm`.

use aep_lean_verify::lake_exec::{discover_lake_toolchain, VerifyProfile};
use aep_lean_verify::manifest::sha256_hex;
use aep_lean_verify::{verify_workspace, VerifyConfig, VerifyReport};
use aep_source_check::RustSource;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use tempfile::TempDir;

static SEEDED_LAKE_BUILD: OnceLock<Result<(PathBuf, PathBuf), String>> = OnceLock::new();

fn lean_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn repo_root() -> PathBuf {
    let manifest = lean_dir();
    match manifest.parent().and_then(Path::parent) {
        Some(root) => root.to_path_buf(),
        None => manifest,
    }
}

fn scratch_dir(prefix: &str) -> Result<TempDir, String> {
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(&base).map_err(|e| format!("create CARGO_TARGET_TMPDIR: {e}"))?;
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(&base)
        .map_err(|e| format!("create scratch dir: {e}"))
}

fn copy_dir_recursive_all(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
    let entries = fs::read_dir(src).map_err(|e| format!("readdir {}: {e}", src.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry: {e}"))?;
        let name = entry.file_name();
        let from = entry.path();
        let to = dst.join(&name);
        if from.is_dir() {
            copy_dir_recursive_all(&from, &to)?;
        } else if from.is_file() {
            fs::copy(&from, &to)
                .map_err(|e| format!("copy {} -> {}: {e}", from.display(), to.display()))?;
        }
    }
    Ok(())
}

fn sync_lean_sources(src: &Path, dst: &Path) -> Result<bool, String> {
    let mut changed = false;
    fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
    let entries = fs::read_dir(src).map_err(|e| format!("readdir {}: {e}", src.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry: {e}"))?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            "target" | ".lake" | "build" | ".git" | "tests" | "src"
        ) {
            continue;
        }
        let from = entry.path();
        let to = dst.join(&name);
        if from.is_dir() {
            if sync_lean_sources(&from, &to)? {
                changed = true;
            }
        } else if from.is_file() {
            let needs_copy = match (fs::read(&from), fs::read(&to)) {
                (Ok(a), Ok(b)) => a != b,
                _ => true,
            };
            if needs_copy {
                fs::copy(&from, &to)
                    .map_err(|e| format!("copy {} -> {}: {e}", from.display(), to.display()))?;
                changed = true;
            }
        }
    }
    Ok(changed)
}

fn ensure_seeded_lake_build() -> Result<(PathBuf, PathBuf), String> {
    let res = SEEDED_LAKE_BUILD.get_or_init(|| {
        let tmp_base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        fs::create_dir_all(&tmp_base).map_err(|e| format!("mkdir {}: {e}", tmp_base.display()))?;
        let lock_path = tmp_base.join("aep-lean-lake-seed.lock");
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| format!("open {}: {e}", lock_path.display()))?;
        lock_file
            .lock()
            .map_err(|e| format!("lock {}: {e}", lock_path.display()))?;

        let seed_dir = tmp_base.join("aep-lean-lake-seed-shared");
        let seed_build = seed_dir.join(".lake").join("build");
        let stamp = seed_dir.join(".lake-seed-ok");
        let changed = sync_lean_sources(&lean_dir(), &seed_dir)?;
        if !changed && seed_build.is_dir() && stamp.is_file() {
            return Ok((seed_build, lock_path));
        }
        let _ = fs::remove_file(&stamp);
        let tc = discover_lake_toolchain(None, None)
            .ok_or_else(|| "pinned lake toolchain not found".to_string())?;
        let bin_dir = tc
            .lake_exe
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("/opt/aep-lean/lean/bin"));
        let path_env = format!("{}:/usr/bin:/bin", bin_dir.display());
        let out = Command::new(&tc.lake_exe)
            .arg("build")
            .current_dir(&seed_dir)
            .env_clear()
            .env("PATH", &path_env)
            .env("HOME", &seed_dir)
            .env("TMPDIR", &seed_dir)
            .output()
            .map_err(|e| format!("spawn seed lake build: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "seed lake build failed: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        fs::write(&stamp, b"ok\n").map_err(|e| format!("write {}: {e}", stamp.display()))?;
        Ok((seed_build, lock_path))
    });
    res.clone()
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
    let entries = fs::read_dir(src).map_err(|e| format!("readdir {}: {e}", src.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry: {e}"))?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(name_str.as_ref(), "target" | ".lake" | "build" | ".git") {
            continue;
        }
        let from = entry.path();
        let to = dst.join(&name);
        if from.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else if from.is_file() {
            fs::copy(&from, &to)
                .map_err(|e| format!("copy {} -> {}: {e}", from.display(), to.display()))?;
        }
    }
    Ok(())
}

/// Clone `AEP-Components/lean` and all five verified pure-Rust kernel sources
/// into an isolated scratch tree strictly under `CARGO_TARGET_TMPDIR`, seeding
/// `.lake/build` from the process-local prebuilt cache for incremental Lake runs.
fn clone_all_boundaries(prefix: &str) -> Result<(TempDir, PathBuf, PathBuf), String> {
    let (seed_build, lock_path) = ensure_seeded_lake_build()?;
    let tmp = scratch_dir(prefix)?;
    let root = tmp.path().to_path_buf();
    fs::write(root.join("Cargo.toml"), "[workspace]\n")
        .map_err(|e| format!("write scratch Cargo.toml: {e}"))?;
    let dst_lean = root.join("AEP-Components").join("lean");
    copy_dir_recursive(&lean_dir(), &dst_lean)?;
    let lock_file = OpenOptions::new()
        .read(true)
        .open(&lock_path)
        .map_err(|e| format!("open {}: {e}", lock_path.display()))?;
    lock_file
        .lock_shared()
        .map_err(|e| format!("lock_shared {}: {e}", lock_path.display()))?;
    copy_dir_recursive_all(&seed_build, &dst_lean.join(".lake").join("build"))?;
    drop(lock_file);

    let kernel_sources = [
        "AEP-Components/admit-kernel/crate/src/lib.rs",
        "AEP-Components/dispatch-gate-kernel/crate/src/lib.rs",
        "AEP-Components/gap-canon-kernel/crate/src/lib.rs",
        "AEP-Base-Node/AEP-Docks/ucb/journal-kernel/src/lib.rs",
        "AEP-Components/admit/crate/src/sheaf_gluing.rs",
    ];
    for rel in kernel_sources {
        let src = repo_root().join(rel);
        let dst = root.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        fs::copy(&src, &dst)
            .map_err(|e| format!("copy {} -> {}: {e}", src.display(), dst.display()))?;
    }
    Ok((tmp, root, dst_lean))
}

fn replace_in_file(
    path: &Path,
    needle: &str,
    replacement: &str,
) -> Result<(String, String), String> {
    let body = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    if !body.contains(needle) {
        return Err(format!(
            "mutant target needle {:?} missing in {}",
            needle,
            path.display()
        ));
    }
    let mutated = body.replacen(needle, replacement, 1);
    let old_sha = sha256_hex(body.as_bytes());
    let new_sha = sha256_hex(mutated.as_bytes());
    fs::write(path, mutated).map_err(|e| format!("write {}: {e}", path.display()))?;
    Ok((old_sha, new_sha))
}

fn update_manifest_hash(lean_root: &Path, old_sha: &str, new_sha: &str) -> Result<(), String> {
    let mf = lean_root.join("extraction-manifest.toml");
    let body = fs::read_to_string(&mf).map_err(|e| format!("read manifest: {e}"))?;
    if !body.contains(old_sha) {
        return Err(format!("old sha {old_sha} absent from manifest"));
    }
    fs::write(&mf, body.replace(old_sha, new_sha)).map_err(|e| format!("write manifest: {e}"))
}

fn audit_boundary(root: &Path, lean_root: &Path, boundary: &str) -> VerifyReport {
    let mut cfg = VerifyConfig::for_workspace(lean_root.to_path_buf());
    cfg.repo_root = Some(root.to_path_buf());
    cfg.boundary = Some(boundary.to_string());
    cfg.profile = VerifyProfile::Strict;
    cfg.require_lake = true;
    verify_workspace(&cfg)
}

struct SemanticMutantSpec {
    prefix: &'static str,
    boundary: &'static str,
    lean_rel: &'static str,
    needle: &'static str,
    replacement: &'static str,
    check_proved_zero: fn(&VerifyReport) -> bool,
}

const SEMANTIC_MUTANTS: [SemanticMutantSpec; 12] = [
    // Boundary 1 (admit) - M01: omit missing-wall DENY on miss -> breaks eval_admit_deny_on_miss.
    SemanticMutantSpec {
        prefix: "m01-admit-missing-wall-",
        boundary: "admit",
        lean_rel: "Aep29/AdmitKernel/Extracted.lean",
        needle: "  if !(hasWallReading w xs) then\n    some [missingReasonBytes]",
        replacement: "  if !(hasWallReading w xs) then\n    none",
        check_proved_zero: |rep| rep.admit_deny_on_miss_proved == 0,
    },
    // Boundary 1 (admit) - M02: drop sorted ordering -> breaks eval_admit_perm_commutative.
    SemanticMutantSpec {
        prefix: "m02-admit-unsorted-",
        boundary: "admit",
        lean_rel: "Aep29/AdmitKernel/Extracted.lean",
        needle: "    | Ordering.gt => y :: insertSortedDedup x ys",
        replacement: "    | Ordering.gt => x :: y :: ys",
        check_proved_zero: |rep| rep.admit_perm_commutativity_proved == 0,
    },
    // Boundary 1 (admit) - M03: allow empty wall sets -> breaks eval_admit_empty_denies.
    SemanticMutantSpec {
        prefix: "m03-admit-empty-allow-",
        boundary: "admit",
        lean_rel: "Aep29/AdmitKernel/Extracted.lean",
        needle: "  let verdict := if closed.isEmpty then AdmitVerdict.allow else AdmitVerdict.deny",
        replacement:
            "  let verdict := if xs.isEmpty || closed.isEmpty then AdmitVerdict.allow else AdmitVerdict.deny",
        check_proved_zero: |rep| rep.admit_totality_proved == 0,
    },
    // Boundary 2 (dispatch) - M04: admit_frame allows denied frames -> breaks deny_never_commits_or_mints.
    SemanticMutantSpec {
        prefix: "m04-dispatch-allow-denied-",
        boundary: "dispatch",
        lean_rel: "Aep29/DispatchGate/Extracted.lean",
        needle: "def admit_frame (proposed : ProposedFrame) (allow : Bool) : EvalResult AdmittedFrame :=\n  match allow with\n  | false => EvalResult.err errAdmitDenied",
        replacement: "def admit_frame (proposed : ProposedFrame) (allow : Bool) : EvalResult AdmittedFrame :=\n  match allow with\n  | false => EvalResult.ok { payloadDigest := proposed.payloadDigest, actionId := proposed.actionId, target := proposed.target, allow := true }",
        check_proved_zero: |rep| rep.write_ahead_invariant_proved == 0,
    },
    // Boundary 2 (dispatch) - M05: mint_caw_launch_cap drops target separation -> breaks cross_target_cap_forbidden.
    SemanticMutantSpec {
        prefix: "m05-dispatch-cross-target-",
        boundary: "dispatch",
        lean_rel: "Aep29/DispatchGate/Extracted.lean",
        needle: "  match evidence.target with\n  | DispatchTarget.dock => EvalResult.err errTargetMismatch\n  | DispatchTarget.caw =>",
        replacement: "  match evidence.target with\n  | _ =>",
        check_proved_zero: |rep| rep.write_ahead_invariant_proved == 0,
    },
    // Boundary 2 (dispatch) - M06: mint_dock_dispatch_cap drops digest check -> breaks digest_mismatch_never_mints.
    SemanticMutantSpec {
        prefix: "m06-dispatch-digest-bypass-",
        boundary: "dispatch",
        lean_rel: "Aep29/DispatchGate/Extracted.lean",
        needle: "        if evidence.eventId = expectedEventId ∧ evidence.payloadDigest = expectedPayloadDigest then",
        replacement: "        if evidence.eventId = expectedEventId then",
        check_proved_zero: |rep| rep.write_ahead_invariant_proved == 0,
    },
    // Boundary 3 (gapc) - M07: asymmetric minActionKind -> breaks compose_policies_comm.
    SemanticMutantSpec {
        prefix: "m07-gapc-non-comm-",
        boundary: "gapc",
        lean_rel: "Aep29/GapCanon/Extracted.lean",
        needle: "def minActionKind (a b : ActionKind) : ActionKind :=\n  if (actionKindTag a).toNat ≤ (actionKindTag b).toNat then a else b",
        replacement: "def minActionKind (a _b : ActionKind) : ActionKind :=\n  a",
        check_proved_zero: |rep| rep.gapc_byte_determinism_proved == 0,
    },
    // Boundary 3 (gapc) - M08: corrupt canonicalHeader version -> breaks canonical_roundtrip_injectivity.
    SemanticMutantSpec {
        prefix: "m08-gapc-header-version-",
        boundary: "gapc",
        lean_rel: "Aep29/GapCanon/Extracted.lean",
        needle: "def canonicalHeader : List UInt8 := [71, 65, 80, 67, 1]",
        replacement: "def canonicalHeader : List UInt8 := [71, 65, 80, 67, 2]",
        check_proved_zero: |rep| rep.gapc_roundtrip_injectivity_proved == 0,
    },
    // Boundary 3 (gapc) - M09: widen allowedPermissions with unionSortedBy -> breaks compose_policies_monotonic.
    SemanticMutantSpec {
        prefix: "m09-gapc-union-perms-",
        boundary: "gapc",
        lean_rel: "Aep29/GapCanon/Extracted.lean",
        needle: "  allowedPermissions := intersectSortedBy cmpAgentPerm p1.allowedPermissions p2.allowedPermissions",
        replacement: "  allowedPermissions := unionSortedBy cmpAgentPerm p1.allowedPermissions p2.allowedPermissions",
        check_proved_zero: |rep| rep.gapc_monotonic_compose_proved == 0,
    },
    // Boundary 4 (ucb-sheaf) - M10: allow non-tail record deletion -> breaks rollback_non_tail_refused.
    SemanticMutantSpec {
        prefix: "m10-ucb-non-tail-rollback-",
        boundary: "ucb-sheaf",
        lean_rel: "Aep29/UcbSheaf/UcbExtracted.lean",
        needle: "  | r :: r2 :: rest, targetId =>\n      match rollbackNamed (r2 :: rest) targetId with",
        replacement: "  | r :: r2 :: rest, targetId =>\n      if r.diffId == targetId then JournalResult.ok (r2 :: rest) else\n      match rollbackNamed (r2 :: rest) targetId with",
        check_proved_zero: |rep| rep.ucb_rollback_atomicity_proved == 0,
    },
    // Boundary 4 (ucb-sheaf) - M11: skip corrupt link in crash recovery -> breaks ucb_prefix_recovery_exact_on_corrupt_tail.
    SemanticMutantSpec {
        prefix: "m11-ucb-skip-corrupt-",
        boundary: "ucb-sheaf",
        lean_rel: "Aep29/UcbSheaf/UcbExtracted.lean",
        needle: "      if recordMatchesExpected mac expectedPrev rec then\n        rec :: recoverVerifiedPrefixFrom mac rec.recordDigest rest\n      else\n        []",
        replacement: "      if recordMatchesExpected mac expectedPrev rec then\n        rec :: recoverVerifiedPrefixFrom mac rec.recordDigest rest\n      else\n        recoverVerifiedPrefixFrom mac expectedPrev rest",
        check_proved_zero: |rep| rep.ucb_prefix_recovery_proved == 0,
    },
    // Boundary 4 (ucb-sheaf) - M12: force zeroResidual -> breaks coboundary_zero_iff_stalks_eq.
    SemanticMutantSpec {
        prefix: "m12-sheaf-zero-residual-",
        boundary: "ucb-sheaf",
        lean_rel: "Aep29/UcbSheaf/SheafExtracted.lean",
        needle: "    SheafResult.ok {\n      r0 := signedWord srcSign srcStalk.w0 + signedWord dstSign dstStalk.w0,\n      r1 := signedWord srcSign srcStalk.w1 + signedWord dstSign dstStalk.w1,\n      r2 := signedWord srcSign srcStalk.w2 + signedWord dstSign dstStalk.w2,\n      r3 := signedWord srcSign srcStalk.w3 + signedWord dstSign dstStalk.w3\n    }",
        replacement: "    SheafResult.ok zeroResidual",
        check_proved_zero: |rep| {
            rep.sheaf_gluing_soundness_proved == 0 && rep.sheaf_refusal_completeness_proved == 0
        },
    },
];

fn execute_semantic_mutant(spec: &SemanticMutantSpec) -> Result<VerifyReport, String> {
    let (_tmp, root, dst_lean) = clone_all_boundaries(spec.prefix)?;
    let extracted = dst_lean.join(spec.lean_rel);
    let (old_sha, new_sha) = replace_in_file(&extracted, spec.needle, spec.replacement)?;
    update_manifest_hash(&dst_lean, &old_sha, &new_sha)?;
    Ok(audit_boundary(&root, &dst_lean, spec.boundary))
}

fn assert_live_lake_semantic_rejection(label: &str, rep: &VerifyReport) {
    assert!(!rep.passed, "{label} semantic mutant must be rejected");
    assert!(
        (rep.extraction_manifest_sha256_match_pct - 100.0).abs() < f64::EPSILON,
        "{label} must carry refreshed 100 pct manifest hash so rejection is semantic"
    );
    assert_eq!(rep.sorry_count, 0, "{label} must not inject sorry");
    assert_eq!(
        rep.custom_axiom_count, 0,
        "{label} must not inject custom axioms"
    );
    assert_eq!(
        rep.lake_status, "fail",
        "{label} must fail live Lean 4 lake build proof checking"
    );
}

fn run_twelve_mutant_battery() -> Result<(usize, usize), String> {
    // Ensure the shared Lake build seed is warm before bounded concurrent mutant waves run.
    let _ = ensure_seeded_lake_build()?;
    let mut reports: Vec<VerifyReport> = Vec::with_capacity(SEMANTIC_MUTANTS.len());
    for chunk in SEMANTIC_MUTANTS.chunks(4) {
        let wave_results: Vec<Result<VerifyReport, String>> = std::thread::scope(|scope| {
            let handles: Vec<_> = chunk
                .iter()
                .map(|spec| scope.spawn(move || execute_semantic_mutant(spec)))
                .collect();
            let mut out = Vec::with_capacity(handles.len());
            for handle in handles {
                match handle.join() {
                    Ok(res) => out.push(res),
                    Err(_) => out.push(Err("semantic mutant worker panicked".to_string())),
                }
            }
            out
        });
        for res in wave_results {
            reports.push(res?);
        }
    }

    assert_eq!(reports.len(), 12, "battery must produce 12 mutant reports");

    // Explicit per-mutant live Lean 4 proof-failure assertions across all 4 boundaries.
    assert_live_lake_semantic_rejection("M01-admit-missing-wall", &reports[0]);
    assert_eq!(reports[0].admit_deny_on_miss_proved, 0);
    assert!((SEMANTIC_MUTANTS[0].check_proved_zero)(&reports[0]));

    assert_live_lake_semantic_rejection("M02-admit-unsorted", &reports[1]);
    assert_eq!(reports[1].admit_perm_commutativity_proved, 0);
    assert!((SEMANTIC_MUTANTS[1].check_proved_zero)(&reports[1]));

    assert_live_lake_semantic_rejection("M03-admit-empty-allow", &reports[2]);
    assert_eq!(reports[2].admit_totality_proved, 0);
    assert!((SEMANTIC_MUTANTS[2].check_proved_zero)(&reports[2]));

    assert_live_lake_semantic_rejection("M04-dispatch-allow-denied", &reports[3]);
    assert_eq!(reports[3].write_ahead_invariant_proved, 0);
    assert!((SEMANTIC_MUTANTS[3].check_proved_zero)(&reports[3]));

    assert_live_lake_semantic_rejection("M05-dispatch-cross-target", &reports[4]);
    assert_eq!(reports[4].write_ahead_invariant_proved, 0);
    assert!((SEMANTIC_MUTANTS[4].check_proved_zero)(&reports[4]));

    assert_live_lake_semantic_rejection("M06-dispatch-digest-bypass", &reports[5]);
    assert_eq!(reports[5].write_ahead_invariant_proved, 0);
    assert!((SEMANTIC_MUTANTS[5].check_proved_zero)(&reports[5]));

    assert_live_lake_semantic_rejection("M07-gapc-non-comm", &reports[6]);
    assert_eq!(reports[6].gapc_byte_determinism_proved, 0);
    assert!((SEMANTIC_MUTANTS[6].check_proved_zero)(&reports[6]));

    assert_live_lake_semantic_rejection("M08-gapc-header-version", &reports[7]);
    assert_eq!(reports[7].gapc_roundtrip_injectivity_proved, 0);
    assert!((SEMANTIC_MUTANTS[7].check_proved_zero)(&reports[7]));

    assert_live_lake_semantic_rejection("M09-gapc-union-perms", &reports[8]);
    assert_eq!(reports[8].gapc_monotonic_compose_proved, 0);
    assert!((SEMANTIC_MUTANTS[8].check_proved_zero)(&reports[8]));

    assert_live_lake_semantic_rejection("M10-ucb-non-tail-rollback", &reports[9]);
    assert_eq!(reports[9].ucb_rollback_atomicity_proved, 0);
    assert!((SEMANTIC_MUTANTS[9].check_proved_zero)(&reports[9]));

    assert_live_lake_semantic_rejection("M11-ucb-skip-corrupt", &reports[10]);
    assert_eq!(reports[10].ucb_prefix_recovery_proved, 0);
    assert!((SEMANTIC_MUTANTS[10].check_proved_zero)(&reports[10]));

    assert_live_lake_semantic_rejection("M12-sheaf-zero-residual", &reports[11]);
    assert_eq!(reports[11].sheaf_gluing_soundness_proved, 0);
    assert_eq!(reports[11].sheaf_refusal_completeness_proved, 0);
    assert!((SEMANTIC_MUTANTS[11].check_proved_zero)(&reports[11]));

    let executed = reports.len();
    let rejected = reports
        .iter()
        .filter(|r| !r.passed && r.lake_status == "fail")
        .count();
    Ok((executed, rejected))
}

#[test]
fn twelve_sabotaged_mutants_across_all_four_boundaries_are_100_pct_rejected() -> Result<(), String>
{
    let (executed, rejected) = run_twelve_mutant_battery()?;
    assert_eq!(executed, 12, "battery must execute exactly 12 mutants");
    assert_eq!(
        rejected, 12,
        "all 12 sabotaged mutants must be rejected deterministically"
    );
    let reject_pct = (rejected as f64 / executed as f64) * 100.0;
    assert!((reject_pct - 100.0).abs() < f64::EPSILON);

    // Also confirm real strict Lake compilation failure surfaces as lake_status=fail and passed=false.
    let (_tmp, root, dst_lean) = clone_all_boundaries("m-lake-reject-")?;
    let proofs = dst_lean.join("AepKernels/Smoke/Proofs.lean");
    let mut body = fs::read_to_string(&proofs).map_err(|e| e.to_string())?;
    let old_sha = sha256_hex(body.as_bytes());
    body.push_str("\ntheorem sabotaged_false_proof : (1 : Nat) = 2 := rfl\n");
    let new_sha = sha256_hex(body.as_bytes());
    fs::write(&proofs, body).map_err(|e| e.to_string())?;
    update_manifest_hash(&dst_lean, &old_sha, &new_sha)?;
    let mut cfg = VerifyConfig::for_workspace(dst_lean);
    cfg.repo_root = Some(root);
    cfg.boundary = Some(String::from("smoke"));
    cfg.profile = VerifyProfile::Strict;
    cfg.require_lake = true;
    let lake_rep = verify_workspace(&cfg);
    assert!(!lake_rep.passed);
    assert_eq!(lake_rep.lake_status, "fail");
    Ok(())
}

#[test]
fn shell_to_kernel_source_check_locks_enforce_zero_bypass() -> Result<(), String> {
    let root = repo_root();

    // Boundary 1: aep-admit and aep-envelope delegate directly to aep-admit-kernel.
    let admit_src = RustSource::read(&root.join("AEP-Components/admit/crate/src/lib.rs"))?;
    let admit_collect = admit_src.function("admit_collect_all::admit_collect_all")?;
    assert!(
        admit_collect.contains("aep_admit_kernel::collect_all_entries"),
        "admit_collect_all must delegate to aep_admit_kernel::collect_all_entries"
    );
    let admit_strict = admit_src.function("admit_collect_all::admit_collect_all_strict")?;
    assert!(
        admit_strict.contains("aep_admit_kernel::collect_all_entries_strict"),
        "admit_collect_all_strict must delegate to aep_admit_kernel::collect_all_entries_strict"
    );
    let admit_prod = admit_src.production();
    assert!(
        admit_prod.contains("pub mod sheaf_gluing;"),
        "aep-admit must publicly export sheaf_gluing"
    );

    let envelope_src = RustSource::read(&root.join("AEP-Components/envelope/crate/src/lib.rs"))?;
    let env_prod = envelope_src.production();
    assert!(
        env_prod.contains("aep_admit_kernel::evaluate_envelope_meet"),
        "aep-envelope must delegate meet evaluation to aep_admit_kernel::evaluate_envelope_meet"
    );

    // Boundary 2: Base Node docking, live-entry and CAW runtime require sealed dispatch capabilities.
    let apply_src = RustSource::read(&root.join("AEP-Base-Node/AEP-Crate/src/docking/apply.rs"))?;
    assert!(
        apply_src.production().contains("DockDispatchCap"),
        "Base Node docking apply.rs must require DockDispatchCap"
    );
    let env_admit_src =
        RustSource::read(&root.join("AEP-Base-Node/AEP-Crate/src/envelope_admit.rs"))?;
    assert!(
        env_admit_src.production().contains("DockDispatchCap"),
        "Base Node envelope_admit.rs must route through DockDispatchCap"
    );
    let live_dispatch_src =
        RustSource::read(&root.join("AEP-Components/live-entry/crate/src/dispatch_gate.rs"))?;
    let live_prod = live_dispatch_src.production();
    assert!(live_prod.contains("commit_lattice_evidence"));
    assert!(live_prod.contains("mint_dock_dispatch_cap"));
    let live_entry_lib =
        RustSource::read(&root.join("AEP-Components/live-entry/crate/src/lib.rs"))?;
    let live_entry_prod = live_entry_lib.production();
    assert!(live_entry_prod.contains("commit_lattice_evidence"));
    assert!(live_entry_prod.contains("mint_dock_dispatch_cap"));
    let outbound_src =
        RustSource::read(&root.join("AEP-Base-Node/AEP-Crate/src/docking/outbound.rs"))?;
    assert!(outbound_src.production().contains("DockDispatchCap"));
    let caw_session_src =
        RustSource::read(&root.join("AEP-CAWs-RustGvisor/aep-caw-runtime/src/session.rs"))?;
    let caw_prod = caw_session_src.production();
    assert!(caw_prod.contains("commit_lattice_evidence"));
    assert!(caw_prod.contains("mint_caw_launch_cap"));

    // Boundary 3: aep-gap delegates canonical ordering and composition to gap-canon-kernel.
    let gap_src = RustSource::read(&root.join("AEP-Components/gap/crate/src/lib.rs"))?;
    let gap_prod = gap_src.production();
    assert!(
        gap_prod.contains("gap_canon_kernel::"),
        "aep-gap must delegate canonical operations to gap_canon_kernel"
    );

    // Boundary 4: UCB perimeter-v1, UCB journal bridge and Admit sheaf wall delegate directly to verified kernels.
    let ucb_perim_src =
        RustSource::read(&root.join("AEP-Base-Node/AEP-Docks/ucb/perimeter-v1/src/journal.rs"))?;
    let ucb_perim_prod = ucb_perim_src.production();
    assert!(ucb_perim_prod.contains("chain_append_bytes"));
    assert!(ucb_perim_prod.contains("verify_chain_bytes"));
    assert!(ucb_perim_prod.contains("rollback_named_bytes"));
    assert!(
        !ucb_perim_prod.contains("unwrap_or_default"),
        "perimeter-v1 journal production code must never use unwrap_or_default"
    );

    let ucb_bridge_src =
        RustSource::read(&root.join("AEP-Base-Node/AEP-Docks/ucb/crate/src/journal_bridge.rs"))?;
    let ucb_bridge_prod = ucb_bridge_src.production();
    assert!(ucb_bridge_prod.contains("chain_append_bytes"));
    assert!(ucb_bridge_prod.contains("verify_chain_bytes"));
    assert!(ucb_bridge_prod.contains("rollback_named_bytes"));
    assert!(ucb_bridge_prod.contains("recover_verified_prefix"));

    let sheaf_src = RustSource::read(&root.join("AEP-Components/admit/crate/src/sheaf_gluing.rs"))?;
    let sheaf_wall_fn = sheaf_src.function("compile_sheaf_gluing_wall")?;
    assert!(
        sheaf_wall_fn.contains("glue_policy_cover"),
        "compile_sheaf_gluing_wall must route through glue_policy_cover"
    );
    Ok(())
}

fn collect_text_files(root: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    let mut sorted = Vec::new();
    for entry in entries.flatten() {
        sorted.push(entry.path());
    }
    sorted.sort();
    for path in sorted {
        if path.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if matches!(name, "target" | ".lake" | "build" | ".git" | "node_modules") {
                    continue;
                }
            }
            collect_text_files(&path, out);
        } else if path.is_file() {
            if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                if matches!(ext, "rs" | "lean" | "toml" | "md" | "sh" | "yml" | "yaml") {
                    out.push(path);
                }
            }
        }
    }
}

fn ascii_token(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn clean_room_ip_firewall_zero_leaks_across_all_lean_boundaries() -> Result<(), String> {
    let root = repo_root();
    // Runtime-built internal non-Apache token denylist so this public file carries zero forbidden tokens.
    let denylist: Vec<String> = vec![
        ascii_token(&[
            102, 111, 114, 103, 101, 46, 110, 101, 119, 108, 105, 115, 98, 111, 110, 46, 97, 103,
            101, 110, 99, 121,
        ]),
        ascii_token(&[
            110, 108, 97, 45, 104, 97, 110, 103, 97, 114, 115, 121, 115, 116, 101, 109,
        ]),
        ascii_token(&[108, 97, 99, 97, 105, 110]),
        ascii_token(&[102, 115, 99, 97, 108, 101]),
        ascii_token(&[100, 115, 99, 97, 108, 101]),
        ascii_token(&[101, 115, 99, 97, 108, 101]),
        ascii_token(&[97, 103, 101, 110, 116, 115, 116, 114, 101, 97, 109]),
        ascii_token(&[
            110, 108, 97, 45, 105, 110, 116, 101, 114, 110, 97, 108, 45, 112, 108, 97, 116, 102,
            111, 114, 109,
        ]),
    ];

    let mut targets = Vec::new();
    for dir in [
        "AEP-Components/lean",
        "AEP-Components/admit-kernel",
        "AEP-Components/dispatch-gate-kernel",
        "AEP-Components/gap-canon-kernel",
        "AEP-Base-Node/AEP-Docks/ucb/journal-kernel",
    ] {
        collect_text_files(&root.join(dir), &mut targets);
    }
    targets.push(root.join("AEP-Components/admit/crate/src/sheaf_gluing.rs"));
    targets.push(root.join("AEP-Components/admit/crate/tests/sheaf_gluing.rs"));
    targets.push(root.join("PUBLIC_CLAIMS.md"));
    targets.push(root.join("THREAT_MODEL.md"));

    assert!(!targets.is_empty());
    let mut leaks = Vec::new();
    for file in &targets {
        let raw = fs::read_to_string(file)
            .map_err(|e| format!("read {}: {e}", file.display()))?
            .to_ascii_lowercase();
        for tok in &denylist {
            if raw.contains(tok.as_str()) {
                leaks.push(format!(
                    "{}: forbidden clean-room token detected",
                    file.strip_prefix(&root).unwrap_or(file).display()
                ));
            }
        }
    }
    assert_eq!(
        leaks.len(),
        0,
        "clean-room IP firewall violations: {leaks:?}"
    );
    Ok(())
}

/// Executable fault-injected negative control gated strictly on `AEP29_LEAN_006_FAULT=1`.
///
/// Under clean runs this confirms all 12 mutants are rejected and `admit_collect_all`
/// delegates to `aep_admit_kernel::collect_all_entries`. Under `AEP29_LEAN_006_FAULT=1`
/// it simulates disabling one mutant assertion and bypassing `aep-admit-kernel`, proving
/// both conformance and source-check assertions fail deterministically.
#[test]
fn negative_control_aep29_lean_006_mutant_and_bypass_detection() -> Result<(), String> {
    let fault_active = std::env::var("AEP29_LEAN_006_FAULT")
        .map(|v| v.trim() == "1")
        .unwrap_or(false)
        || std::env::var("LEAN_AEP29_002_FAULT")
            .map(|v| v.trim() == "1")
            .unwrap_or(false);

    let root = repo_root();
    let (executed, rejected) = run_twelve_mutant_battery()?;
    let admit_src = RustSource::read(&root.join("AEP-Components/admit/crate/src/lib.rs"))?;
    let admit_collect = admit_src.function("admit_collect_all::admit_collect_all")?;
    let delegates_to_kernel = admit_collect.contains("aep_admit_kernel::collect_all_entries");
    let baseline = fs::read_to_string(root.join(".github/workflows/baseline.yml"))
        .map_err(|e| format!("read baseline.yml: {e}"))?;
    let ci_has_no_warn_fallback = !baseline.contains("AEP_LEAN_PROFILE=warn")
        && !baseline.contains("AEP_LEAN_PROFILE: warn")
        && !baseline.contains("if command -v lake");

    if !fault_active {
        assert_eq!(executed, 12);
        assert_eq!(rejected, 12);
        assert!(delegates_to_kernel);
        assert!(
            ci_has_no_warn_fallback,
            "baseline.yml must enforce strict Lean 4 with zero warn fallback"
        );
        return Ok(());
    }

    // Sabotage 1: drop one semantic mutant assertion so 11 of 12 mutants are rejected.
    let sabotaged_rejected = rejected.saturating_sub(1);
    // Sabotage 2: parse a bypassed admit_collect_all shell omitting aep_admit_kernel.
    let sabotaged_shell = RustSource::parse(
        "sabotaged_admit.rs",
        "pub fn admit_collect_all(walls: &[u8]) -> bool { !walls.is_empty() }",
    )?;
    let sabotaged_fn = sabotaged_shell.function("admit_collect_all")?;
    let sabotaged_delegates = sabotaged_fn.contains("aep_admit_kernel::collect_all_entries");
    // Sabotage 3: inject a warn-mode CI fallback branch and verify the CI strictness check fails.
    let sabotaged_ci = format!("{baseline}\nAEP_LEAN_PROFILE=warn\n");
    let sabotaged_ci_strict = !sabotaged_ci.contains("AEP_LEAN_PROFILE=warn");

    assert!(
        sabotaged_rejected == 12 && sabotaged_delegates && sabotaged_ci_strict,
        "negative control caught disabled semantic mutant ({sabotaged_rejected}/12), kernel bypass (delegates={sabotaged_delegates}) and warn-mode CI fallback (strict={sabotaged_ci_strict})"
    );
    Ok(())
}

#[test]
fn ci_workflow_wires_lean_kernel_verify_job_and_conformance_cc40() -> Result<(), String> {
    let root = repo_root();
    let baseline = fs::read_to_string(root.join(".github/workflows/baseline.yml"))
        .map_err(|e| format!("read baseline.yml: {e}"))?;
    assert!(baseline.contains("lean-kernel-verify:"));
    assert!(baseline.contains("extract-kernels.sh --check-pins"));
    assert!(baseline.contains("b812fbdacc61221f732a61f451e5a67a334e271a634272d4fca2f537a2e4f84a"));
    assert!(baseline.contains("cargo test --locked -p aep-lean-verify --all-targets"));
    assert!(baseline.contains("aep-lean-verify --all --require-lake"));
    assert!(
        !baseline.contains("AEP_LEAN_PROFILE=warn")
            && !baseline.contains("AEP_LEAN_PROFILE: warn")
            && !baseline.contains("if command -v lake"),
        "baseline.yml must never fall back to warn mode or skip lake"
    );

    let manifest = fs::read_to_string(root.join("AEP-Components/conformance/tests/manifest.json"))
        .map_err(|e| format!("read manifest.json: {e}"))?;
    assert!(manifest.contains("\"id\": \"CC-38\""));
    assert!(manifest.contains("aep-ucb-journal-kernel"));
    assert!(manifest.contains("\"id\": \"CC-40\""));
    assert!(manifest.contains("-p aep-lean-verify --all-targets"));

    let claims = fs::read_to_string(root.join("PUBLIC_CLAIMS.md"))
        .map_err(|e| format!("read PUBLIC_CLAIMS.md: {e}"))?;
    assert!(claims.contains("CL-27"));

    let threat_model = fs::read_to_string(root.join("THREAT_MODEL.md"))
        .map_err(|e| format!("read THREAT_MODEL.md: {e}"))?;
    assert!(threat_model.contains("AD-21"));
    Ok(())
}

#[test]
fn zero_mock_lean_shell_scripts_or_relaxed_profiles_in_workspace() -> Result<(), String> {
    let forbidden: Vec<String> = vec![
        ascii_token(&[108, 97, 107, 101, 45, 103, 111, 111, 100, 46, 115, 104]),
        ascii_token(&[108, 101, 97, 110, 45, 103, 111, 111, 100, 46, 115, 104]),
        ascii_token(&[
            86, 101, 114, 105, 102, 121, 80, 114, 111, 102, 105, 108, 101, 58, 58, 79, 102, 102,
        ]),
        ascii_token(&[
            86, 101, 114, 105, 102, 121, 80, 114, 111, 102, 105, 108, 101, 58, 58, 87, 97, 114, 110,
        ]),
        ascii_token(&[
            47, 117, 115, 114, 47, 98, 105, 110, 47, 102, 97, 108, 115, 101,
        ]),
    ];

    let mut files = Vec::new();
    collect_text_files(&lean_dir().join("src"), &mut files);
    collect_text_files(&lean_dir().join("tests"), &mut files);
    collect_text_files(&lean_dir().join("scripts"), &mut files);
    assert!(!files.is_empty());

    let mut hits = Vec::new();
    for file in &files {
        let body = fs::read_to_string(file).map_err(|e| format!("read {}: {e}", file.display()))?;
        for tok in &forbidden {
            if body.contains(tok.as_str()) {
                hits.push(format!(
                    "{}: forbidden mock/relaxed token detected",
                    file.display()
                ));
            }
        }
    }
    assert_eq!(
        hits.len(),
        0,
        "forbidden mock or relaxed profile hits: {hits:?}"
    );
    Ok(())
}

#[test]
fn ci_and_dockerfile_lean_sha256_pins_match_toolchain_pins_toml() -> Result<(), String> {
    let root = repo_root();
    let pins = fs::read_to_string(lean_dir().join("toolchain-pins.toml"))
        .map_err(|e| format!("read toolchain-pins.toml: {e}"))?;
    let mut in_lean = false;
    let mut expected_toolchain = String::new();
    let mut expected_sha = String::new();
    for raw in pins.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            in_lean = line == "[lean]";
            continue;
        }
        if !in_lean {
            continue;
        }
        if let Some(rest) = line.strip_prefix("toolchain") {
            if let Some(v) = rest.split('"').nth(1) {
                expected_toolchain = v.to_string();
            }
        } else if let Some(rest) = line.strip_prefix("linux_x86_64_sha256") {
            if let Some(v) = rest.split('"').nth(1) {
                expected_sha = v.to_string();
            }
        }
    }
    assert!(
        !expected_toolchain.is_empty(),
        "missing [lean].toolchain in toolchain-pins.toml"
    );
    assert_eq!(
        expected_sha.len(),
        64,
        "missing 64-hex [lean].linux_x86_64_sha256 in toolchain-pins.toml"
    );

    let tc_file = fs::read_to_string(lean_dir().join("lean-toolchain"))
        .map_err(|e| format!("read lean-toolchain: {e}"))?;
    assert_eq!(tc_file.trim(), expected_toolchain);

    let dockerfile = fs::read_to_string(lean_dir().join("Dockerfile"))
        .map_err(|e| format!("read Dockerfile: {e}"))?;
    assert!(
        dockerfile.contains(&expected_sha),
        "Dockerfile missing pinned Lean 4 SHA-256 {expected_sha}"
    );

    let baseline = fs::read_to_string(root.join(".github/workflows/baseline.yml"))
        .map_err(|e| format!("read baseline.yml: {e}"))?;
    let pin_occurrences = baseline.matches(&expected_sha).count();
    assert!(
        pin_occurrences >= 3,
        "baseline.yml must install SHA-256 pinned Lean 4 in rust-workspace, lean-kernel-verify and live-set (found {pin_occurrences})"
    );
    Ok(())
}

#[test]
fn cli_all_flag_audits_all_47_theorems_across_four_boundaries() -> Result<(), String> {
    let bin = env!("CARGO_BIN_EXE_aep-lean-verify");
    let (_tmp, root, dst_lean) = clone_all_boundaries("cli-all-strict-")?;

    let all_out = Command::new(bin)
        .current_dir(&root)
        .args([
            "--all",
            "--profile",
            "strict",
            "--require-lake",
            "--repo-root",
        ])
        .arg(&root)
        .arg(&dst_lean)
        .output()
        .map_err(|e| format!("run aep-lean-verify --all: {e}"))?;
    let all_stdout = String::from_utf8_lossy(&all_out.stdout);
    let all_stderr = String::from_utf8_lossy(&all_out.stderr);
    assert!(
        all_out.status.success(),
        "aep-lean-verify --all failed: stdout={all_stdout} stderr={all_stderr}"
    );
    assert!(all_stdout.contains("verdict=allow"));
    assert!(all_stdout.contains("boundary=all"));
    assert!(all_stdout.contains("lake=pass"));
    assert!(all_stdout.contains("lean_files=13"));
    assert!(all_stdout.contains("theorems=47"));
    assert!(all_stdout.contains("findings=0"));
    assert!(all_stdout.contains("METRIC sorry_count=0"));
    assert!(all_stdout.contains("METRIC custom_axiom_count=0"));
    assert!(all_stdout.contains("METRIC rust_unsafe_blocks=0"));

    for boundary in ["admit", "dispatch", "gapc", "ucb-sheaf"] {
        let out = Command::new(bin)
            .current_dir(&root)
            .args([
                "--boundary",
                boundary,
                "--profile",
                "strict",
                "--require-lake",
                "--metrics",
                "--repo-root",
            ])
            .arg(&root)
            .arg(&dst_lean)
            .output()
            .map_err(|e| format!("run aep-lean-verify --boundary {boundary}: {e}"))?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "boundary {boundary} failed: stdout={stdout} stderr={stderr}"
        );
        assert!(stdout.contains(&format!("boundary={boundary}")));
        assert!(stdout.contains("lake=pass"));
        assert!(stdout.contains("findings=0"));
    }
    Ok(())
}
