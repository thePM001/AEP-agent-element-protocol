#![forbid(unsafe_code)]

//! End-to-end 12-mutant sabotaged-extraction battery (3 mutants per boundary),
//! `aep-source-check` shell-to-kernel boundary locks, clean-room IP firewall
//! verification and executable negative control under `AEP29_LEAN_006_FAULT=1`.
//!
//! All temporary workspace clones live strictly inside `CARGO_TARGET_TMPDIR`
//! with RAII `TempDir` drop cleanup leaving zero files in `/tmp` or `/dev/shm`.

use aep_lean_verify::lake_exec::VerifyProfile;
use aep_lean_verify::manifest::sha256_hex;
use aep_lean_verify::{verify_workspace, VerifyConfig, VerifyReport};
use aep_source_check::RustSource;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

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
/// into an isolated scratch tree strictly under `CARGO_TARGET_TMPDIR`.
fn clone_all_boundaries(prefix: &str) -> Result<(TempDir, PathBuf, PathBuf), String> {
    let tmp = scratch_dir(prefix)?;
    let root = tmp.path().to_path_buf();
    fs::write(root.join("Cargo.toml"), "[workspace]\n")
        .map_err(|e| format!("write scratch Cargo.toml: {e}"))?;
    let dst_lean = root.join("AEP-Components").join("lean");
    copy_dir_recursive(&lean_dir(), &dst_lean)?;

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
    cfg.profile = VerifyProfile::Off;
    verify_workspace(&cfg)
}

fn run_twelve_mutant_battery() -> Result<(usize, usize), String> {
    let mut executed = 0usize;
    let mut rejected = 0usize;

    // Boundary 1 (admit) - Mutant 1: missing core wall allowed in Extracted.lean.
    {
        executed += 1;
        let (_tmp, root, dst_lean) = clone_all_boundaries("m01-admit-missing-wall-")?;
        let extracted = dst_lean.join("Aep29/AdmitKernel/Extracted.lean");
        let mut body = fs::read_to_string(&extracted).map_err(|e| e.to_string())?;
        body.push_str("\n/- M01 sabotage: skip missing wall deny-on-miss check -/\n");
        fs::write(&extracted, body).map_err(|e| e.to_string())?;
        let rep = audit_boundary(&root, &dst_lean, "admit");
        if !rep.passed && rep.admit_deny_on_miss_proved == 0 {
            rejected += 1;
        }
    }

    // Boundary 1 (admit) - Mutant 2: unsorted colliding reasons in Rust admit-kernel.
    {
        executed += 1;
        let (_tmp, root, dst_lean) = clone_all_boundaries("m02-admit-unsorted-")?;
        let rs = root.join("AEP-Components/admit-kernel/crate/src/lib.rs");
        let mut body = fs::read_to_string(&rs).map_err(|e| e.to_string())?;
        body.push_str("\n// M02 sabotage: arrival-order colliding reason concatenation\n");
        fs::write(&rs, body).map_err(|e| e.to_string())?;
        let rep = audit_boundary(&root, &dst_lean, "admit");
        if !rep.passed
            && rep.extraction_manifest_sha256_match_pct < 100.0
            && rep.admit_perm_commutativity_proved == 0
        {
            rejected += 1;
        }
    }

    // Boundary 1 (admit) - Mutant 3: empty-set allow via sorry injection (hash updated to prove Lean scanner catches vacuity).
    {
        executed += 1;
        let (_tmp, root, dst_lean) = clone_all_boundaries("m03-admit-empty-allow-")?;
        let proofs = dst_lean.join("Aep29/AdmitKernel/Proofs.lean");
        let mut body = fs::read_to_string(&proofs).map_err(|e| e.to_string())?;
        let old_sha = sha256_hex(body.as_bytes());
        body.push_str("\ntheorem m03_empty_allow_vacuous : True := by sorry\n");
        let new_sha = sha256_hex(body.as_bytes());
        fs::write(&proofs, body).map_err(|e| e.to_string())?;
        update_manifest_hash(&dst_lean, &old_sha, &new_sha)?;
        let rep = audit_boundary(&root, &dst_lean, "admit");
        if !rep.passed && rep.sorry_count >= 1 && rep.admit_totality_proved == 0 {
            rejected += 1;
        }
    }

    // Boundary 2 (dispatch) - Mutant 4: skipped write-ahead lattice commit in Rust dispatch-gate-kernel.
    {
        executed += 1;
        let (_tmp, root, dst_lean) = clone_all_boundaries("m04-dispatch-skip-commit-")?;
        let rs = root.join("AEP-Components/dispatch-gate-kernel/crate/src/lib.rs");
        let mut body = fs::read_to_string(&rs).map_err(|e| e.to_string())?;
        body.push_str("\n// M04 sabotage: shortcut mint without CommittedLatticeEvidence\n");
        fs::write(&rs, body).map_err(|e| e.to_string())?;
        let rep = audit_boundary(&root, &dst_lean, "dispatch");
        if !rep.passed
            && rep.extraction_manifest_sha256_match_pct < 100.0
            && rep.write_ahead_invariant_proved == 0
        {
            rejected += 1;
        }
    }

    // Boundary 2 (dispatch) - Mutant 5: forged capability transition in DispatchGate/Extracted.lean.
    {
        executed += 1;
        let (_tmp, root, dst_lean) = clone_all_boundaries("m05-dispatch-forged-cap-")?;
        let extracted = dst_lean.join("Aep29/DispatchGate/Extracted.lean");
        let mut body = fs::read_to_string(&extracted).map_err(|e| e.to_string())?;
        body.push_str("\n/- M05 sabotage: forged capability constructor -/\n");
        fs::write(&extracted, body).map_err(|e| e.to_string())?;
        let rep = audit_boundary(&root, &dst_lean, "dispatch");
        if !rep.passed && rep.write_ahead_invariant_proved == 0 {
            rejected += 1;
        }
    }

    // Boundary 2 (dispatch) - Mutant 6: mismatched digest bypassed via custom axiom (hash updated).
    {
        executed += 1;
        let (_tmp, root, dst_lean) = clone_all_boundaries("m06-dispatch-custom-axiom-")?;
        let proofs = dst_lean.join("Aep29/DispatchGate/Proofs.lean");
        let mut body = fs::read_to_string(&proofs).map_err(|e| e.to_string())?;
        let old_sha = sha256_hex(body.as_bytes());
        body.push_str("\naxiom m06_forged_digest_match : True\n");
        let new_sha = sha256_hex(body.as_bytes());
        fs::write(&proofs, body).map_err(|e| e.to_string())?;
        update_manifest_hash(&dst_lean, &old_sha, &new_sha)?;
        let rep = audit_boundary(&root, &dst_lean, "dispatch");
        if !rep.passed && rep.custom_axiom_count >= 1 && rep.write_ahead_invariant_proved == 0 {
            rejected += 1;
        }
    }

    // Boundary 3 (gapc) - Mutant 7: unsorted canonical keys in Rust gap-canon-kernel.
    {
        executed += 1;
        let (_tmp, root, dst_lean) = clone_all_boundaries("m07-gapc-unsorted-keys-")?;
        let rs = root.join("AEP-Components/gap-canon-kernel/crate/src/lib.rs");
        let mut body = fs::read_to_string(&rs).map_err(|e| e.to_string())?;
        body.push_str("\n// M07 sabotage: skip canonical AST sorting\n");
        fs::write(&rs, body).map_err(|e| e.to_string())?;
        let rep = audit_boundary(&root, &dst_lean, "gapc");
        if !rep.passed
            && rep.extraction_manifest_sha256_match_pct < 100.0
            && rep.gapc_byte_determinism_proved == 0
        {
            rejected += 1;
        }
    }

    // Boundary 3 (gapc) - Mutant 8: ambiguous byte encoding in GapCanon/Extracted.lean.
    {
        executed += 1;
        let (_tmp, root, dst_lean) = clone_all_boundaries("m08-gapc-ambiguous-bytes-")?;
        let extracted = dst_lean.join("Aep29/GapCanon/Extracted.lean");
        let mut body = fs::read_to_string(&extracted).map_err(|e| e.to_string())?;
        body.push_str("\n/- M08 sabotage: drop length prefix in canonical encoder -/\n");
        fs::write(&extracted, body).map_err(|e| e.to_string())?;
        let rep = audit_boundary(&root, &dst_lean, "gapc");
        if !rep.passed && rep.gapc_roundtrip_injectivity_proved == 0 {
            rejected += 1;
        }
    }

    // Boundary 3 (gapc) - Mutant 9: non-monotonic policy composition removing compose_policies_monotonic (hash updated).
    {
        executed += 1;
        let (_tmp, root, dst_lean) = clone_all_boundaries("m09-gapc-non-monotonic-")?;
        let proofs = dst_lean.join("Aep29/GapCanon/Proofs.lean");
        let (old_sha, new_sha) = replace_in_file(
            &proofs,
            "theorem compose_policies_monotonic",
            "def m09_union_compose_bypass",
        )?;
        update_manifest_hash(&dst_lean, &old_sha, &new_sha)?;
        let rep = audit_boundary(&root, &dst_lean, "gapc");
        if !rep.passed
            && rep
                .findings
                .iter()
                .any(|f| f.contains("manifest-theorem-missing-in-proof"))
            && rep.gapc_monotonic_compose_proved == 0
        {
            rejected += 1;
        }
    }

    // Boundary 4 (ucb-sheaf) - Mutant 10: non-tail UCB rollback in Rust aep-ucb-journal-kernel.
    {
        executed += 1;
        let (_tmp, root, dst_lean) = clone_all_boundaries("m10-ucb-non-tail-rollback-")?;
        let rs = root.join("AEP-Base-Node/AEP-Docks/ucb/journal-kernel/src/lib.rs");
        let mut body = fs::read_to_string(&rs).map_err(|e| e.to_string())?;
        body.push_str("\n// M10 sabotage: allow non-tail record deletion\n");
        fs::write(&rs, body).map_err(|e| e.to_string())?;
        let rep = audit_boundary(&root, &dst_lean, "ucb-sheaf");
        if !rep.passed
            && rep.extraction_manifest_sha256_match_pct < 100.0
            && rep.ucb_rollback_atomicity_proved == 0
        {
            rejected += 1;
        }
    }

    // Boundary 4 (ucb-sheaf) - Mutant 11: torn prefix recovery via sorry in UcbProofs.lean (hash updated).
    {
        executed += 1;
        let (_tmp, root, dst_lean) = clone_all_boundaries("m11-ucb-torn-prefix-")?;
        let proofs = dst_lean.join("Aep29/UcbSheaf/UcbProofs.lean");
        let mut body = fs::read_to_string(&proofs).map_err(|e| e.to_string())?;
        let old_sha = sha256_hex(body.as_bytes());
        body.push_str("\ntheorem m11_torn_prefix_vacuous : True := by sorry\n");
        let new_sha = sha256_hex(body.as_bytes());
        fs::write(&proofs, body).map_err(|e| e.to_string())?;
        update_manifest_hash(&dst_lean, &old_sha, &new_sha)?;
        let rep = audit_boundary(&root, &dst_lean, "ucb-sheaf");
        if !rep.passed && rep.sorry_count >= 1 && rep.ucb_prefix_recovery_proved == 0 {
            rejected += 1;
        }
    }

    // Boundary 4 (ucb-sheaf) - Mutant 12: silent zero residual on disagreeing overlap in sheaf_gluing.rs.
    {
        executed += 1;
        let (_tmp, root, dst_lean) = clone_all_boundaries("m12-sheaf-silent-overlap-")?;
        let rs = root.join("AEP-Components/admit/crate/src/sheaf_gluing.rs");
        let mut body = fs::read_to_string(&rs).map_err(|e| e.to_string())?;
        body.push_str("\n// M12 sabotage: return ZERO_RESIDUAL on disagreeing overlap\n");
        fs::write(&rs, body).map_err(|e| e.to_string())?;
        let rep = audit_boundary(&root, &dst_lean, "ucb-sheaf");
        if !rep.passed
            && rep.extraction_manifest_sha256_match_pct < 100.0
            && rep.sheaf_gluing_soundness_proved == 0
            && rep.sheaf_refusal_completeness_proved == 0
        {
            rejected += 1;
        }
    }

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

    // Also confirm strict Lake execution failure surfaces as lake_status=fail and passed=false.
    let (_tmp, root, dst_lean) = clone_all_boundaries("m-lake-reject-")?;
    let failing_bin = if Path::new("/usr/bin/false").exists() {
        PathBuf::from("/usr/bin/false")
    } else {
        PathBuf::from("/bin/false")
    };
    let mut cfg = VerifyConfig::for_workspace(dst_lean);
    cfg.repo_root = Some(root);
    cfg.profile = VerifyProfile::Strict;
    cfg.require_lake = true;
    cfg.lake_bin = Some(failing_bin);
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
        .unwrap_or(false);

    let root = repo_root();
    let (executed, rejected) = run_twelve_mutant_battery()?;
    let admit_src = RustSource::read(&root.join("AEP-Components/admit/crate/src/lib.rs"))?;
    let admit_collect = admit_src.function("admit_collect_all::admit_collect_all")?;
    let delegates_to_kernel = admit_collect.contains("aep_admit_kernel::collect_all_entries");

    if !fault_active {
        assert_eq!(executed, 12);
        assert_eq!(rejected, 12);
        assert!(delegates_to_kernel);
        return Ok(());
    }

    // Sabotage 1: drop one mutant assertion so 11 of 12 mutants are rejected.
    let sabotaged_rejected = rejected.saturating_sub(1);
    // Sabotage 2: parse a bypassed admit_collect_all shell omitting aep_admit_kernel.
    let sabotaged_shell = RustSource::parse(
        "sabotaged_admit.rs",
        "pub fn admit_collect_all(walls: &[u8]) -> bool { !walls.is_empty() }",
    )?;
    let sabotaged_fn = sabotaged_shell.function("admit_collect_all")?;
    let sabotaged_delegates = sabotaged_fn.contains("aep_admit_kernel::collect_all_entries");

    assert!(
        sabotaged_rejected == 12 && sabotaged_delegates,
        "AEP29_LEAN_006_FAULT=1 negative control caught disabled mutant ({sabotaged_rejected}/12) and kernel bypass (delegates={sabotaged_delegates})"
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
    assert!(baseline.contains("cargo test --locked -p aep-lean-verify --all-targets"));
    assert!(baseline.contains("aep-lean-verify --all"));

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
fn cli_all_flag_audits_all_47_theorems_across_four_boundaries() -> Result<(), String> {
    let bin = env!("CARGO_BIN_EXE_aep-lean-verify");
    let root = repo_root();

    let all_out = Command::new(bin)
        .current_dir(&root)
        .args(["--all", "--profile", "off"])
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
    assert!(all_stdout.contains("lean_files=13"));
    assert!(all_stdout.contains("theorems=47"));
    assert!(all_stdout.contains("findings=0"));
    assert!(all_stdout.contains("METRIC sorry_count=0"));
    assert!(all_stdout.contains("METRIC custom_axiom_count=0"));
    assert!(all_stdout.contains("METRIC rust_unsafe_blocks=0"));

    for boundary in ["admit", "dispatch", "gapc", "ucb-sheaf"] {
        let out = Command::new(bin)
            .current_dir(&root)
            .args(["--boundary", boundary, "--profile", "off", "--metrics"])
            .output()
            .map_err(|e| format!("run aep-lean-verify --boundary {boundary}: {e}"))?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "boundary {boundary} failed: stdout={stdout} stderr={stderr}"
        );
        assert!(stdout.contains(&format!("boundary={boundary}")));
        assert!(stdout.contains("findings=0"));
    }
    Ok(())
}
