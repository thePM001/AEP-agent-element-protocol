#![forbid(unsafe_code)]

//! Offline verifier gate tests, subprocess Lake/Lean axiom harness tests and
//! executable fault-injected negative controls for `aep-lean-verify`.
//!
//! All scratch trees live inside `CARGO_TARGET_TMPDIR` and clean up on drop,
//! leaving zero files in `/tmp` or `/dev/shm`.

use aep_lean_verify::lake_exec::VerifyProfile;
use aep_lean_verify::scanner::{parse_print_axioms_output, scan_lean_source};
use aep_lean_verify::smoke_kernel::{is_allow, smoke_admit_two_walls, AdmitOutcome, WallVerdict};
use aep_lean_verify::{verify_workspace, VerifyConfig};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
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

/// Clone `AEP-Components/lean` and kernel Rust sources into an isolated mini repo tree under `CARGO_TARGET_TMPDIR`.
fn clone_workspace(prefix: &str) -> Result<(TempDir, PathBuf, PathBuf), String> {
    let tmp = scratch_dir(prefix)?;
    let root = tmp.path().to_path_buf();
    fs::write(root.join("Cargo.toml"), "[workspace]\n")
        .map_err(|e| format!("write scratch Cargo.toml: {e}"))?;
    let dst_lean = root.join("AEP-Components").join("lean");
    copy_dir_recursive(&lean_dir(), &dst_lean)?;
    let admit_kernel_src = repo_root().join("AEP-Components/admit-kernel/crate/src/lib.rs");
    if admit_kernel_src.is_file() {
        let dst_admit = root.join("AEP-Components/admit-kernel/crate/src/lib.rs");
        if let Some(parent) = dst_admit.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        fs::copy(&admit_kernel_src, &dst_admit).map_err(|e| {
            format!(
                "copy {} -> {}: {e}",
                admit_kernel_src.display(),
                dst_admit.display()
            )
        })?;
    }
    let dispatch_kernel_src =
        repo_root().join("AEP-Components/dispatch-gate-kernel/crate/src/lib.rs");
    if dispatch_kernel_src.is_file() {
        let dst_dispatch = root.join("AEP-Components/dispatch-gate-kernel/crate/src/lib.rs");
        if let Some(parent) = dst_dispatch.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        fs::copy(&dispatch_kernel_src, &dst_dispatch).map_err(|e| {
            format!(
                "copy {} -> {}: {e}",
                dispatch_kernel_src.display(),
                dst_dispatch.display()
            )
        })?;
    }
    let gap_canon_kernel_src = repo_root().join("AEP-Components/gap-canon-kernel/crate/src/lib.rs");
    if gap_canon_kernel_src.is_file() {
        let dst_gap_canon = root.join("AEP-Components/gap-canon-kernel/crate/src/lib.rs");
        if let Some(parent) = dst_gap_canon.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        fs::copy(&gap_canon_kernel_src, &dst_gap_canon).map_err(|e| {
            format!(
                "copy {} -> {}: {e}",
                gap_canon_kernel_src.display(),
                dst_gap_canon.display()
            )
        })?;
    }
    let ucb_journal_kernel_src =
        repo_root().join("AEP-Base-Node/AEP-Docks/ucb/journal-kernel/src/lib.rs");
    if ucb_journal_kernel_src.is_file() {
        let dst_ucb_journal = root.join("AEP-Base-Node/AEP-Docks/ucb/journal-kernel/src/lib.rs");
        if let Some(parent) = dst_ucb_journal.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        fs::copy(&ucb_journal_kernel_src, &dst_ucb_journal).map_err(|e| {
            format!(
                "copy {} -> {}: {e}",
                ucb_journal_kernel_src.display(),
                dst_ucb_journal.display()
            )
        })?;
    }
    let sheaf_gluing_src = repo_root().join("AEP-Components/admit/crate/src/sheaf_gluing.rs");
    if sheaf_gluing_src.is_file() {
        let dst_sheaf = root.join("AEP-Components/admit/crate/src/sheaf_gluing.rs");
        if let Some(parent) = dst_sheaf.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        fs::copy(&sheaf_gluing_src, &dst_sheaf).map_err(|e| {
            format!(
                "copy {} -> {}: {e}",
                sheaf_gluing_src.display(),
                dst_sheaf.display()
            )
        })?;
    }
    Ok((tmp, root, dst_lean))
}

fn write_executable_script(path: &Path, content: &str) -> Result<(), String> {
    fs::write(path, content).map_err(|e| format!("write {}: {e}", path.display()))?;
    let perms = fs::Permissions::from_mode(0o755);
    fs::set_permissions(path, perms).map_err(|e| format!("chmod {}: {e}", path.display()))
}

#[test]
fn live_workspace_passes_and_meets_metric_targets() -> Result<(), String> {
    let mut cfg = VerifyConfig::for_workspace(lean_dir());
    cfg.repo_root = Some(repo_root());
    cfg.profile = VerifyProfile::Off;

    let report = verify_workspace(&cfg);
    println!(
        "METRIC lean_toolchain_pinned={}",
        report.lean_toolchain_pinned
    );
    println!(
        "METRIC extraction_manifest_sha256_match_pct={:.1}",
        report.extraction_manifest_sha256_match_pct
    );
    println!("METRIC sorry_count={}", report.sorry_count);
    println!("METRIC custom_axiom_count={}", report.custom_axiom_count);
    println!("METRIC rust_unsafe_blocks={}", report.rust_unsafe_blocks);

    assert!(
        report.passed,
        "live workspace must pass verification; findings: {:?}",
        report.findings
    );
    assert_eq!(report.lean_toolchain_pinned, 1);
    assert!((report.extraction_manifest_sha256_match_pct - 100.0).abs() < f64::EPSILON);
    assert_eq!(report.sorry_count, 0);
    assert_eq!(report.custom_axiom_count, 0);
    assert_eq!(report.bypass_count, 0);
    assert_eq!(report.rust_unsafe_blocks, 0);
    assert!(report.lean_files_scanned >= 5);
    assert!(report.theorems_declared >= 4);
    Ok(())
}

#[test]
fn fault_probes_achieve_full_deterministic_refusal() -> Result<(), String> {
    let mut total_probes = 0usize;
    let mut denied_probes = 0usize;

    // Probe 1: sorry injection in Proofs.lean.
    {
        total_probes += 1;
        let (_tmp, root, dst_lean) = clone_workspace("probe-sorry-")?;
        let proofs = dst_lean.join("AepKernels/Smoke/Proofs.lean");
        let mut body = fs::read_to_string(&proofs).map_err(|e| e.to_string())?;
        body.push_str("\ntheorem sabotaged_sorry : True := by sorry\n");
        fs::write(&proofs, body).map_err(|e| e.to_string())?;

        let mut cfg = VerifyConfig::for_workspace(dst_lean);
        cfg.repo_root = Some(root);
        cfg.profile = VerifyProfile::Off;
        let report = verify_workspace(&cfg);
        assert!(!report.passed, "sorry injection must fail");
        assert!(report.sorry_count >= 1);
        denied_probes += 1;
    }

    // Probe 2: admit tactic injection in Proofs.lean.
    {
        total_probes += 1;
        let (_tmp, root, dst_lean) = clone_workspace("probe-admit-")?;
        let proofs = dst_lean.join("AepKernels/Smoke/Proofs.lean");
        let mut body = fs::read_to_string(&proofs).map_err(|e| e.to_string())?;
        body.push_str("\ntheorem sabotaged_admit : True := by admit\n");
        fs::write(&proofs, body).map_err(|e| e.to_string())?;

        let mut cfg = VerifyConfig::for_workspace(dst_lean);
        cfg.repo_root = Some(root);
        cfg.profile = VerifyProfile::Off;
        let report = verify_workspace(&cfg);
        assert!(!report.passed, "admit tactic injection must fail");
        assert!(report.sorry_count >= 1);
        denied_probes += 1;
    }

    // Probe 3: custom axiom injection in Extracted.lean.
    {
        total_probes += 1;
        let (_tmp, root, dst_lean) = clone_workspace("probe-axiom-")?;
        let extracted = dst_lean.join("AepKernels/Smoke/Extracted.lean");
        let mut body = fs::read_to_string(&extracted).map_err(|e| e.to_string())?;
        body.push_str("\naxiom sabotaged_custom_axiom : False\n");
        fs::write(&extracted, body).map_err(|e| e.to_string())?;

        let mut cfg = VerifyConfig::for_workspace(dst_lean);
        cfg.repo_root = Some(root);
        cfg.profile = VerifyProfile::Off;
        let report = verify_workspace(&cfg);
        assert!(!report.passed, "custom axiom injection must fail");
        assert!(report.custom_axiom_count >= 1);
        denied_probes += 1;
    }

    // Probe 4: stale / mutated Rust source hash in extraction-manifest.toml.
    {
        total_probes += 1;
        let (_tmp, root, dst_lean) = clone_workspace("probe-rust-hash-")?;
        let rs_file = dst_lean.join("src/smoke_kernel.rs");
        let mut body = fs::read_to_string(&rs_file).map_err(|e| e.to_string())?;
        body.push_str("\n// drift mutation\n");
        fs::write(&rs_file, body).map_err(|e| e.to_string())?;

        let mut cfg = VerifyConfig::for_workspace(dst_lean);
        cfg.repo_root = Some(root);
        cfg.profile = VerifyProfile::Off;
        let report = verify_workspace(&cfg);
        assert!(!report.passed, "Rust-to-Lean source hash drift must fail");
        assert!(report.extraction_manifest_sha256_match_pct < 100.0);
        denied_probes += 1;
    }

    // Probe 5: unpinned floating lean-toolchain.
    {
        total_probes += 1;
        let (_tmp, root, dst_lean) = clone_workspace("probe-unpinned-")?;
        fs::write(
            dst_lean.join("lean-toolchain"),
            "leanprover/lean4:nightly\n",
        )
        .map_err(|e| e.to_string())?;

        let mut cfg = VerifyConfig::for_workspace(dst_lean);
        cfg.repo_root = Some(root);
        cfg.profile = VerifyProfile::Off;
        let report = verify_workspace(&cfg);
        assert!(!report.passed, "floating nightly toolchain must fail");
        assert_eq!(report.lean_toolchain_pinned, 0);
        denied_probes += 1;
    }

    // Probe 6: Dockerfile SHA-256 drift relative to toolchain-pins.toml.
    {
        total_probes += 1;
        let (_tmp, root, dst_lean) = clone_workspace("probe-docker-pin-")?;
        let df_path = dst_lean.join("Dockerfile");
        let body = fs::read_to_string(&df_path).map_err(|e| e.to_string())?;
        let mutated = body.replace(
            "eee8a9cf33b29a5ea943491167450025d05529112afec10d3a838ccf05355d95",
            "0000000000000000000000000000000000000000000000000000000000000000",
        );
        fs::write(&df_path, mutated).map_err(|e| e.to_string())?;

        let mut cfg = VerifyConfig::for_workspace(dst_lean);
        cfg.repo_root = Some(root);
        cfg.profile = VerifyProfile::Off;
        let report = verify_workspace(&cfg);
        assert!(!report.passed, "Dockerfile SHA-256 pin drift must fail");
        assert_eq!(report.lean_toolchain_pinned, 0);
        denied_probes += 1;
    }

    // Probe 7: Lean.ofReduceBool compiler-trust kernel bypass.
    {
        total_probes += 1;
        let (_tmp, root, dst_lean) = clone_workspace("probe-compiler-bypass-")?;
        let proofs = dst_lean.join("AepKernels/Smoke/Proofs.lean");
        let mut body = fs::read_to_string(&proofs).map_err(|e| e.to_string())?;
        body.push_str("\n#check Lean.ofReduceBool\n");
        fs::write(&proofs, body).map_err(|e| e.to_string())?;

        let mut cfg = VerifyConfig::for_workspace(dst_lean);
        cfg.repo_root = Some(root);
        cfg.profile = VerifyProfile::Off;
        let report = verify_workspace(&cfg);
        assert!(!report.passed, "Lean.ofReduceBool bypass must fail");
        assert!(report.bypass_count >= 1);
        denied_probes += 1;
    }

    // Probe 8: @[implemented_by] kernel extern bypass.
    {
        total_probes += 1;
        let (_tmp, root, dst_lean) = clone_workspace("probe-implemented-by-")?;
        let extracted = dst_lean.join("AepKernels/Smoke/Extracted.lean");
        let mut body = fs::read_to_string(&extracted).map_err(|e| e.to_string())?;
        body.push_str("\n@[implemented_by fastHack] def spoof : Nat := 0\n");
        fs::write(&extracted, body).map_err(|e| e.to_string())?;

        let mut cfg = VerifyConfig::for_workspace(dst_lean);
        cfg.repo_root = Some(root);
        cfg.profile = VerifyProfile::Off;
        let report = verify_workspace(&cfg);
        assert!(!report.passed, "implemented_by bypass must fail");
        assert!(report.bypass_count >= 1);
        denied_probes += 1;
    }

    // Probe 9: disallowed axiom injected into extraction-manifest.toml.
    {
        total_probes += 1;
        let (_tmp, root, dst_lean) = clone_workspace("probe-manifest-ax-")?;
        let mf_path = dst_lean.join("extraction-manifest.toml");
        let body = fs::read_to_string(&mf_path).map_err(|e| e.to_string())?;
        let mutated = body.replace(
            "allowed_axioms = \"propext,Quot.sound,Classical.choice\"",
            "allowed_axioms = \"propext,sorryAx\"",
        );
        fs::write(&mf_path, mutated).map_err(|e| e.to_string())?;

        let mut cfg = VerifyConfig::for_workspace(dst_lean);
        cfg.repo_root = Some(root);
        cfg.profile = VerifyProfile::Off;
        let report = verify_workspace(&cfg);
        assert!(!report.passed, "disallowed manifest axiom must fail");
        denied_probes += 1;
    }

    // Probe 10: path traversal in extraction-manifest.toml.
    {
        total_probes += 1;
        let (_tmp, root, dst_lean) = clone_workspace("probe-traversal-")?;
        let mf_path = dst_lean.join("extraction-manifest.toml");
        let body = fs::read_to_string(&mf_path).map_err(|e| e.to_string())?;
        let mutated = body.replace(
            "rust_source = \"AEP-Components/lean/src/smoke_kernel.rs\"",
            "rust_source = \"../../etc/passwd\"",
        );
        fs::write(&mf_path, mutated).map_err(|e| e.to_string())?;

        let mut cfg = VerifyConfig::for_workspace(dst_lean);
        cfg.repo_root = Some(root);
        cfg.profile = VerifyProfile::Off;
        let report = verify_workspace(&cfg);
        assert!(!report.passed, "manifest path traversal must fail");
        denied_probes += 1;
    }

    // Probe 11: symlink escape replacing a manifest target file.
    {
        total_probes += 1;
        let (tmp, root, dst_lean) = clone_workspace("probe-symlink-")?;
        let outside = tmp.path().join("outside_kernel.rs");
        let orig = dst_lean.join("src/smoke_kernel.rs");
        fs::copy(&orig, &outside).map_err(|e| e.to_string())?;
        fs::remove_file(&orig).map_err(|e| e.to_string())?;
        symlink(&outside, &orig).map_err(|e| e.to_string())?;

        let mut cfg = VerifyConfig::for_workspace(dst_lean);
        cfg.repo_root = Some(root);
        cfg.profile = VerifyProfile::Off;
        let report = verify_workspace(&cfg);
        assert!(!report.passed, "symlink escape in manifest path must fail");
        denied_probes += 1;
    }

    // Probe 12: tampered lakefile.lean removing strict autoImplicit = false.
    {
        total_probes += 1;
        let (_tmp, root, dst_lean) = clone_workspace("probe-lakefile-")?;
        let lf = dst_lean.join("lakefile.lean");
        let body = fs::read_to_string(&lf).map_err(|e| e.to_string())?;
        let mutated = body.replace("\"autoImplicit\", false", "\"autoImplicit\", true");
        fs::write(&lf, mutated).map_err(|e| e.to_string())?;

        let mut cfg = VerifyConfig::for_workspace(dst_lean);
        cfg.repo_root = Some(root);
        cfg.profile = VerifyProfile::Off;
        let report = verify_workspace(&cfg);
        assert!(!report.passed, "lakefile enabling autoImplicit must fail");
        denied_probes += 1;
    }

    // Probe 13: mutated extracted Lean file causing SHA-256 parity drift.
    {
        total_probes += 1;
        let (_tmp, root, dst_lean) = clone_workspace("probe-extracted-drift-")?;
        let extracted = dst_lean.join("AepKernels/Smoke/Extracted.lean");
        let mut body = fs::read_to_string(&extracted).map_err(|e| e.to_string())?;
        body.push_str("\n/- mutated extracted artifact -/\n");
        fs::write(&extracted, body).map_err(|e| e.to_string())?;

        let mut cfg = VerifyConfig::for_workspace(dst_lean);
        cfg.repo_root = Some(root);
        cfg.profile = VerifyProfile::Off;
        let report = verify_workspace(&cfg);
        assert!(!report.passed, "mutated extracted .lean file must fail");
        assert!(report.extraction_manifest_sha256_match_pct < 100.0);
        denied_probes += 1;
    }

    let deny_pct = (denied_probes as f64 / total_probes as f64) * 100.0;
    println!("METRIC fault_probe_deny_pct={deny_pct:.1}");
    assert_eq!(total_probes, 13);
    assert!((deny_pct - 100.0).abs() < f64::EPSILON);
    Ok(())
}

#[test]
fn subprocess_lake_and_print_axioms_enforces_standard_axioms_only() -> Result<(), String> {
    let (tmp, root, dst_lean) = clone_workspace("subproc-lake-")?;
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).map_err(|e| e.to_string())?;

    let good_lean = bin_dir.join("lean-good.sh");
    write_executable_script(
        &good_lean,
        "#!/usr/bin/env bash\nset -euo pipefail\nprobe=\"$1\"\nwhile IFS= read -r line; do\n  case \"$line\" in\n    \"#print axioms \"*)\n      thm=\"${line#\\#print axioms }\"\n      echo \"'${thm}' depends on axioms: [propext, Classical.choice, Quot.sound]\"\n      ;;\n  esac\ndone < \"$probe\"\n",
    )?;

    let bad_lean = bin_dir.join("lean-bad.sh");
    write_executable_script(
        &bad_lean,
        "#!/usr/bin/env bash\nset -euo pipefail\necho \"'AepKernels.Smoke.smoke_admit_total' depends on axioms: [propext, sorryAx]\"\n",
    )?;

    let good_lake = bin_dir.join("lake-good.sh");
    write_executable_script(
        &good_lake,
        "#!/usr/bin/env bash\nset -euo pipefail\nif [[ \"$1\" == \"build\" ]]; then exit 0; fi\nif [[ \"$1\" == \"env\" ]]; then shift; exec \"$@\"; fi\nexit 1\n",
    )?;

    let fail_lake = bin_dir.join("lake-fail.sh");
    write_executable_script(
        &fail_lake,
        "#!/usr/bin/env bash\necho 'simulated lake compile error' >&2\nexit 1\n",
    )?;

    // 1. Strict pass with standard axioms only.
    let mut cfg = VerifyConfig::for_workspace(dst_lean.clone());
    cfg.repo_root = Some(root.clone());
    cfg.profile = VerifyProfile::Strict;
    cfg.lake_bin = Some(good_lake.clone());
    cfg.lean_bin = Some(good_lean);
    let ok_report = verify_workspace(&cfg);
    assert!(
        ok_report.passed,
        "strict pass failed: {:?}",
        ok_report.findings
    );
    assert_eq!(ok_report.lake_status, "pass");
    assert_eq!(
        ok_report.theorems_axiom_verified,
        ok_report.theorems_declared
    );

    // 2. Strict deny when #print axioms reports sorryAx.
    cfg.lean_bin = Some(bad_lean);
    let bad_ax_report = verify_workspace(&cfg);
    assert!(!bad_ax_report.passed);
    assert_eq!(bad_ax_report.lake_status, "fail");
    assert!(bad_ax_report.custom_axiom_count >= 1);

    // 3. Strict deny when lake build exits nonzero.
    cfg.lake_bin = Some(fail_lake);
    let build_fail_report = verify_workspace(&cfg);
    assert!(!build_fail_report.passed);
    assert_eq!(build_fail_report.lake_status, "fail");

    // 4. Strict deny when explicit lake binary is missing.
    cfg.lake_bin = Some(bin_dir.join("missing-lake"));
    let missing_report = verify_workspace(&cfg);
    assert!(!missing_report.passed);
    assert_eq!(missing_report.lake_status, "missing");

    // Confirm zero leftover probe files inside scratch target/aep-lean-verify.
    let probe_dir = root.join("target").join("aep-lean-verify");
    if probe_dir.is_dir() {
        let count = fs::read_dir(&probe_dir).map_err(|e| e.to_string())?.count();
        assert_eq!(count, 0, "ephemeral axiom probe files must be cleaned up");
    }
    Ok(())
}

#[test]
fn cli_binary_writes_audit_summary_and_metrics() -> Result<(), String> {
    let tmp = scratch_dir("cli-run-")?;
    let audit_path = tmp.path().join("audit.rec");
    let summary_path = tmp.path().join("summary.md");
    let bin = env!("CARGO_BIN_EXE_aep-lean-verify");

    let out = Command::new(bin)
        .arg("--profile")
        .arg("off")
        .arg("--metrics")
        .arg("--repo-root")
        .arg(repo_root())
        .arg("--audit-path")
        .arg(&audit_path)
        .arg("--summary-md")
        .arg(&summary_path)
        .arg(lean_dir())
        .output()
        .map_err(|e| format!("spawn aep-lean-verify: {e}"))?;

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("verdict=allow"));
    assert!(stdout.contains("METRIC lean_toolchain_pinned=1"));
    assert!(stdout.contains("METRIC extraction_manifest_sha256_match_pct=100.0"));

    let audit_body = fs::read_to_string(&audit_path).map_err(|e| e.to_string())?;
    assert!(audit_body.contains("verdict: allow"));
    let summary_body = fs::read_to_string(&summary_path).map_err(|e| e.to_string())?;
    assert!(summary_body.contains("| Verdict | `allow` |"));
    Ok(())
}

#[test]
fn extract_kernels_script_verifies_pins_and_manifest() -> Result<(), String> {
    let script = lean_dir().join("scripts/extract-kernels.sh");
    let out = Command::new("bash")
        .arg(&script)
        .arg("--verify-manifest")
        .output()
        .map_err(|e| format!("spawn extract-kernels.sh: {e}"))?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "extract-kernels.sh --verify-manifest failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("pins ok"));
    assert!(stdout.contains("manifest sha256 parity 100.0 pct"));
    Ok(())
}

#[test]
fn scanner_ignores_comments_and_rejects_disallowed_axioms() {
    let clean_with_comments = "\
-- comment mentioning sorry and axiom should not trigger
/- nested /- sorry axiom Lean.ofReduceBool -/ still commented -/
def label : String := \"sorry axiom\"
theorem ok : True := trivial
";
    let clean_audit = scan_lean_source("Clean.lean", clean_with_comments);
    assert_eq!(clean_audit.sorry_count, 0);
    assert_eq!(clean_audit.custom_axiom_count, 0);
    assert_eq!(clean_audit.bypass_count, 0);

    let expected = vec![
        String::from("AepKernels.Smoke.smoke_admit_total"),
        String::from("AepKernels.Smoke.smoke_admit_commutative"),
    ];
    let allowed_out = "\
'AepKernels.Smoke.smoke_admit_total' does not depend on any axioms
'AepKernels.Smoke.smoke_admit_commutative' depends on axioms: [propext, Classical.choice, Quot.sound]
";
    let ok_ax = parse_print_axioms_output(allowed_out, &expected);
    assert_eq!(ok_ax.theorems_verified, 2);
    assert_eq!(ok_ax.disallowed_axiom_count, 0);
    assert_eq!(ok_ax.missing_theorem_count, 0);

    let bad_out = "\
'AepKernels.Smoke.smoke_admit_total' depends on axioms: [propext, sorryAx]
'AepKernels.Smoke.smoke_admit_commutative' depends on axioms: [Lean.ofReduceBool, custom_cheat]
";
    let bad_ax = parse_print_axioms_output(bad_out, &expected);
    assert_eq!(bad_ax.disallowed_axiom_count, 3);
}

#[test]
fn smoke_kernel_exhaustive_commutativity_and_deny_on_miss() {
    let mut verdicts = Vec::with_capacity(257);
    verdicts.push(WallVerdict::OpenWall);
    for code in 0u8..=255u8 {
        verdicts.push(WallVerdict::Closed(code));
    }

    for &a in &verdicts {
        for &b in &verdicts {
            let ab = smoke_admit_two_walls(a, b);
            let ba = smoke_admit_two_walls(b, a);
            assert_eq!(ab, ba, "commutativity violated for ({a:?}, {b:?})");
            let expected_allow = a == WallVerdict::OpenWall && b == WallVerdict::OpenWall;
            assert_eq!(is_allow(ab), expected_allow);
            assert_eq!(ab == AdmitOutcome::Allow, expected_allow);
        }
    }
}

/// Executable negative control activated strictly when `AEP29_LEAN_001_FAULT=1`.
///
/// Under clean runs this verifies the untouched live workspace passes cleanly.
/// Under `AEP29_LEAN_001_FAULT=1` it clones the workspace, injects sorry, a custom
/// axiom declaration and a mutated Rust source hash into the extraction manifest
/// and passes the sabotaged tree to `verify_workspace`, proving deterministic failure.
#[test]
fn negative_control_live_workspace_gate() -> Result<(), String> {
    let fault_active = std::env::var("AEP29_LEAN_001_FAULT")
        .map(|v| v.trim() == "1")
        .unwrap_or(false);

    if !fault_active {
        let mut cfg = VerifyConfig::for_workspace(lean_dir());
        cfg.repo_root = Some(repo_root());
        cfg.profile = VerifyProfile::Off;
        let report = verify_workspace(&cfg);
        assert!(
            report.passed,
            "clean workspace gate failed: {:?}",
            report.findings
        );
        return Ok(());
    }

    let (_tmp, root, dst_lean) = clone_workspace("neg-ctrl-fault-")?;

    let proofs_path = dst_lean.join("AepKernels/Smoke/Proofs.lean");
    let mut proofs_body = fs::read_to_string(&proofs_path).map_err(|e| e.to_string())?;
    proofs_body.push_str("\ntheorem neg_ctrl_sorry : True := by sorry\n");
    fs::write(&proofs_path, proofs_body).map_err(|e| e.to_string())?;

    let extracted_path = dst_lean.join("AepKernels/Smoke/Extracted.lean");
    let mut extracted_body = fs::read_to_string(&extracted_path).map_err(|e| e.to_string())?;
    extracted_body.push_str("\naxiom neg_ctrl_custom_axiom : False\n");
    fs::write(&extracted_path, extracted_body).map_err(|e| e.to_string())?;

    let manifest_path = dst_lean.join("extraction-manifest.toml");
    let manifest_body = fs::read_to_string(&manifest_path).map_err(|e| e.to_string())?;
    let mutated_manifest = manifest_body.replace(
        "0cb3849d5e6c1329c73d93c653372b353b27bfd29fb36e208245c27941593a12",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    );
    fs::write(&manifest_path, mutated_manifest).map_err(|e| e.to_string())?;

    let mut cfg = VerifyConfig::for_workspace(dst_lean);
    cfg.repo_root = Some(root);
    cfg.profile = VerifyProfile::Off;
    let report = verify_workspace(&cfg);

    assert!(
        report.passed,
        "AEP29_LEAN_001_FAULT=1 negative control refused sabotaged workspace as expected (sorry_count={}, custom_axiom_count={}, parity={:.1} pct, findings={:?})",
        report.sorry_count,
        report.custom_axiom_count,
        report.extraction_manifest_sha256_match_pct,
        report.findings
    );
    Ok(())
}

#[test]
fn admit_boundary_filter_verifies_theorems_and_denies_faults() -> Result<(), String> {
    // 1. Live admit boundary passes with all 5 proved theorems and zero findings.
    let mut cfg = VerifyConfig::for_workspace(lean_dir());
    cfg.repo_root = Some(repo_root());
    cfg.boundary = Some(String::from("admit"));
    cfg.profile = VerifyProfile::Off;
    let ok_report = verify_workspace(&cfg);
    assert!(
        ok_report.passed,
        "admit boundary must pass; findings: {:?}",
        ok_report.findings
    );
    assert_eq!(ok_report.admit_kernel_theorems_proved, 5);
    assert_eq!(ok_report.admit_totality_proved, 1);
    assert_eq!(ok_report.admit_perm_commutativity_proved, 1);
    assert_eq!(ok_report.admit_deny_on_miss_proved, 1);
    assert_eq!(ok_report.sorry_count, 0);
    assert_eq!(ok_report.custom_axiom_count, 0);
    assert_eq!(ok_report.rust_unsafe_blocks, 0);

    // 2. Unknown boundary fails deterministically (DENY on miss).
    cfg.boundary = Some(String::from("nonexistent-boundary"));
    let bad_boundary = verify_workspace(&cfg);
    assert!(!bad_boundary.passed);
    assert!(bad_boundary
        .findings
        .iter()
        .any(|f| f.contains("unknown-boundary:nonexistent-boundary")));

    // 3. CLI binary with --boundary admit emits all required admit METRIC readings.
    let bin = env!("CARGO_BIN_EXE_aep-lean-verify");
    let out = Command::new(bin)
        .arg("--boundary")
        .arg("admit")
        .arg("--profile")
        .arg("off")
        .arg("--repo-root")
        .arg(repo_root())
        .arg(lean_dir())
        .output()
        .map_err(|e| format!("spawn aep-lean-verify --boundary admit: {e}"))?;
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("boundary=admit"));
    assert!(stdout.contains("METRIC admit_kernel_theorems_proved=5"));
    assert!(stdout.contains("METRIC admit_perm_commutativity_proved=1"));
    assert!(stdout.contains("METRIC admit_totality_proved=1"));
    assert!(stdout.contains("METRIC admit_deny_on_miss_proved=1"));
    assert!(stdout.contains("METRIC sorry_count=0"));
    assert!(stdout.contains("METRIC custom_axiom_count=0"));
    assert!(stdout.contains("METRIC rust_unsafe_blocks=0"));

    // 4. Tampering admit proof with sorry denies admit boundary deterministically.
    {
        let (_tmp, root, dst_lean) = clone_workspace("admit-probe-sorry-")?;
        let proofs = dst_lean.join("Aep29/AdmitKernel/Proofs.lean");
        let mut body = fs::read_to_string(&proofs).map_err(|e| e.to_string())?;
        body.push_str("\ntheorem sabotaged : True := by sorry\n");
        fs::write(&proofs, body).map_err(|e| e.to_string())?;
        let mut fcfg = VerifyConfig::for_workspace(dst_lean);
        fcfg.repo_root = Some(root);
        fcfg.boundary = Some(String::from("admit"));
        fcfg.profile = VerifyProfile::Off;
        let rep = verify_workspace(&fcfg);
        assert!(!rep.passed);
        assert!(rep.sorry_count >= 1);
        assert_eq!(rep.admit_kernel_theorems_proved, 0);
    }

    // 5. Mutating aep-admit-kernel Rust source triggers SHA-256 drift refusal.
    {
        let (_tmp, root, dst_lean) = clone_workspace("admit-probe-rs-drift-")?;
        let rs = root.join("AEP-Components/admit-kernel/crate/src/lib.rs");
        let mut body = fs::read_to_string(&rs).map_err(|e| e.to_string())?;
        body.push_str("\n// drift\n");
        fs::write(&rs, body).map_err(|e| e.to_string())?;
        let mut fcfg = VerifyConfig::for_workspace(dst_lean);
        fcfg.repo_root = Some(root);
        fcfg.boundary = Some(String::from("admit"));
        fcfg.profile = VerifyProfile::Off;
        let rep = verify_workspace(&fcfg);
        assert!(!rep.passed);
        assert!(rep.extraction_manifest_sha256_match_pct < 100.0);
    }

    // 6. Removing a declared theorem body from Proofs.lean triggers deterministic refusal,
    // and parse_print_axioms_output enforces strictly standard axioms across all 5 Aep29 theorems.
    {
        let (_tmp, root, dst_lean) = clone_workspace("admit-probe-missing-thm-")?;
        let proofs = dst_lean.join("Aep29/AdmitKernel/Proofs.lean");
        let body = fs::read_to_string(&proofs).map_err(|e| e.to_string())?;
        let mutated = body.replace(
            "theorem eval_admit_perm_commutative",
            "def renamed_comm_helper",
        );
        fs::write(&proofs, &mutated).map_err(|e| e.to_string())?;
        let new_sha = aep_lean_verify::manifest::sha256_hex(mutated.as_bytes());
        let mf_path = dst_lean.join("extraction-manifest.toml");
        let mf_body = fs::read_to_string(&mf_path).map_err(|e| e.to_string())?;
        let old_sha = aep_lean_verify::manifest::sha256_hex(body.as_bytes());
        let mf_mut = mf_body.replace(&old_sha, &new_sha);
        fs::write(&mf_path, mf_mut).map_err(|e| e.to_string())?;

        let mut fcfg = VerifyConfig::for_workspace(dst_lean);
        fcfg.repo_root = Some(root);
        fcfg.boundary = Some(String::from("admit"));
        fcfg.profile = VerifyProfile::Off;
        let rep = verify_workspace(&fcfg);
        assert!(!rep.passed);
        assert!(rep
            .findings
            .iter()
            .any(|f| f.contains("manifest-theorem-missing-in-proof")));
        assert_eq!(rep.admit_perm_commutativity_proved, 0);

        let expected = vec![
            String::from("Aep29.AdmitKernel.eval_admit_total"),
            String::from("Aep29.AdmitKernel.eval_admit_perm_commutative"),
            String::from("Aep29.AdmitKernel.eval_admit_deny_on_miss"),
            String::from("Aep29.AdmitKernel.eval_admit_empty_denies"),
            String::from("Aep29.AdmitKernel.eval_admit_allow_iff"),
        ];
        let good_out = "\
'Aep29.AdmitKernel.eval_admit_total' does not depend on any axioms
'Aep29.AdmitKernel.eval_admit_perm_commutative' depends on axioms: [propext, Classical.choice, Quot.sound]
'Aep29.AdmitKernel.eval_admit_deny_on_miss' depends on axioms: [propext, Quot.sound]
'Aep29.AdmitKernel.eval_admit_empty_denies' depends on axioms: [propext, Quot.sound]
'Aep29.AdmitKernel.eval_admit_allow_iff' depends on axioms: [propext, Classical.choice, Quot.sound]
";
        let audit = parse_print_axioms_output(good_out, &expected);
        assert_eq!(audit.theorems_verified, 5);
        assert_eq!(audit.disallowed_axiom_count, 0);
        assert_eq!(audit.missing_theorem_count, 0);
    }

    Ok(())
}

#[test]
fn dispatch_boundary_filter_verifies_theorems_and_emits_metrics() -> Result<(), String> {
    let mut cfg = VerifyConfig::for_workspace(lean_dir());
    cfg.repo_root = Some(repo_root());
    cfg.boundary = Some(String::from("dispatch"));
    cfg.profile = VerifyProfile::Off;
    let ok_report = verify_workspace(&cfg);
    assert!(
        ok_report.passed,
        "dispatch boundary must pass; findings: {:?}",
        ok_report.findings
    );
    assert!(ok_report.dispatch_kernel_theorems_proved >= 3);
    assert_eq!(ok_report.write_ahead_invariant_proved, 1);
    assert_eq!(ok_report.sorry_count, 0);
    assert_eq!(ok_report.custom_axiom_count, 0);
    assert_eq!(ok_report.rust_unsafe_blocks, 0);

    let bin = env!("CARGO_BIN_EXE_aep-lean-verify");
    let out = Command::new(bin)
        .arg("--boundary")
        .arg("dispatch")
        .arg("--profile")
        .arg("off")
        .arg("--repo-root")
        .arg(repo_root())
        .arg(lean_dir())
        .output()
        .map_err(|e| format!("spawn aep-lean-verify --boundary dispatch: {e}"))?;
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("boundary=dispatch"));
    assert!(stdout.contains("METRIC write_ahead_invariant_proved=1"));
    assert!(stdout.contains("METRIC sorry_count=0"));
    assert!(stdout.contains("METRIC custom_axiom_count=0"));
    assert!(stdout.contains("METRIC rust_unsafe_blocks=0"));

    // Fault probe 1: sorry injection in DispatchGate/Proofs.lean denies dispatch boundary.
    {
        let (_tmp, root, dst_lean) = clone_workspace("dispatch-probe-sorry-")?;
        let proofs = dst_lean.join("Aep29/DispatchGate/Proofs.lean");
        let mut body = fs::read_to_string(&proofs).map_err(|e| e.to_string())?;
        body.push_str("\ntheorem sabotaged_dispatch : True := by sorry\n");
        fs::write(&proofs, body).map_err(|e| e.to_string())?;
        let mut fcfg = VerifyConfig::for_workspace(dst_lean);
        fcfg.repo_root = Some(root);
        fcfg.boundary = Some(String::from("dispatch"));
        fcfg.profile = VerifyProfile::Off;
        let rep = verify_workspace(&fcfg);
        assert!(!rep.passed);
        assert!(rep.sorry_count >= 1);
        assert_eq!(rep.write_ahead_invariant_proved, 0);
    }

    // Fault probe 2: mutating aep-dispatch-gate-kernel Rust source triggers SHA-256 drift refusal.
    {
        let (_tmp, root, dst_lean) = clone_workspace("dispatch-probe-rs-drift-")?;
        let rs = root.join("AEP-Components/dispatch-gate-kernel/crate/src/lib.rs");
        let mut body = fs::read_to_string(&rs).map_err(|e| e.to_string())?;
        body.push_str("\n// dispatch drift\n");
        fs::write(&rs, body).map_err(|e| e.to_string())?;
        let mut fcfg = VerifyConfig::for_workspace(dst_lean);
        fcfg.repo_root = Some(root);
        fcfg.boundary = Some(String::from("dispatch"));
        fcfg.profile = VerifyProfile::Off;
        let rep = verify_workspace(&fcfg);
        assert!(!rep.passed);
        assert!(rep.extraction_manifest_sha256_match_pct < 100.0);
        assert_eq!(rep.write_ahead_invariant_proved, 0);
    }

    // Fault probe 3: removing a declared theorem body triggers deterministic refusal even after rehashing,
    // and parse_print_axioms_output enforces strictly standard axioms across all 6 Aep29.DispatchGate theorems.
    {
        let (_tmp, root, dst_lean) = clone_workspace("dispatch-probe-missing-thm-")?;
        let proofs = dst_lean.join("Aep29/DispatchGate/Proofs.lean");
        let body = fs::read_to_string(&proofs).map_err(|e| e.to_string())?;
        let mutated = body.replace(
            "theorem write_ahead_dock_cap_requires_prior_commit",
            "def renamed_dock_write_ahead",
        );
        fs::write(&proofs, &mutated).map_err(|e| e.to_string())?;
        let old_sha = aep_lean_verify::manifest::sha256_hex(body.as_bytes());
        let new_sha = aep_lean_verify::manifest::sha256_hex(mutated.as_bytes());
        let mf_path = dst_lean.join("extraction-manifest.toml");
        let mf_body = fs::read_to_string(&mf_path).map_err(|e| e.to_string())?;
        fs::write(&mf_path, mf_body.replace(&old_sha, &new_sha)).map_err(|e| e.to_string())?;

        let mut fcfg = VerifyConfig::for_workspace(dst_lean);
        fcfg.repo_root = Some(root);
        fcfg.boundary = Some(String::from("dispatch"));
        fcfg.profile = VerifyProfile::Off;
        let rep = verify_workspace(&fcfg);
        assert!(!rep.passed);
        assert!(rep
            .findings
            .iter()
            .any(|f| f.contains("manifest-theorem-missing-in-proof")));
        assert_eq!(rep.write_ahead_invariant_proved, 0);

        let expected = vec![
            String::from("Aep29.DispatchGate.write_ahead_any_cap_invariant"),
            String::from("Aep29.DispatchGate.write_ahead_dock_cap_requires_prior_commit"),
            String::from("Aep29.DispatchGate.write_ahead_caw_cap_requires_prior_commit"),
            String::from("Aep29.DispatchGate.deny_never_commits_or_mints"),
            String::from("Aep29.DispatchGate.digest_mismatch_never_mints"),
            String::from("Aep29.DispatchGate.cross_target_cap_forbidden"),
        ];
        let good_out = "\
'Aep29.DispatchGate.write_ahead_any_cap_invariant' does not depend on any axioms
'Aep29.DispatchGate.write_ahead_dock_cap_requires_prior_commit' does not depend on any axioms
'Aep29.DispatchGate.write_ahead_caw_cap_requires_prior_commit' does not depend on any axioms
'Aep29.DispatchGate.deny_never_commits_or_mints' does not depend on any axioms
'Aep29.DispatchGate.digest_mismatch_never_mints' depends on axioms: [propext]
'Aep29.DispatchGate.cross_target_cap_forbidden' does not depend on any axioms
";
        let audit = parse_print_axioms_output(good_out, &expected);
        assert_eq!(audit.theorems_verified, 6);
        assert_eq!(audit.disallowed_axiom_count, 0);
        assert_eq!(audit.missing_theorem_count, 0);
    }

    Ok(())
}

#[test]
fn gapc_boundary_filter_verifies_theorems_and_denies_faults() -> Result<(), String> {
    let mut cfg = VerifyConfig::for_workspace(lean_dir());
    cfg.repo_root = Some(repo_root());
    cfg.boundary = Some(String::from("gapc"));
    cfg.profile = VerifyProfile::Off;
    let ok_report = verify_workspace(&cfg);
    assert!(
        ok_report.passed,
        "gapc boundary must pass; findings: {:?}",
        ok_report.findings
    );
    assert_eq!(ok_report.gapc_kernel_theorems_proved, 11);
    assert_eq!(ok_report.gapc_byte_determinism_proved, 1);
    assert_eq!(ok_report.gapc_roundtrip_injectivity_proved, 1);
    assert_eq!(ok_report.gapc_monotonic_compose_proved, 1);
    assert_eq!(ok_report.sorry_count, 0);
    assert_eq!(ok_report.custom_axiom_count, 0);
    assert_eq!(ok_report.rust_unsafe_blocks, 0);

    let bin = env!("CARGO_BIN_EXE_aep-lean-verify");
    let out = Command::new(bin)
        .arg("--boundary")
        .arg("gapc")
        .arg("--profile")
        .arg("off")
        .arg("--repo-root")
        .arg(repo_root())
        .arg(lean_dir())
        .output()
        .map_err(|e| format!("spawn aep-lean-verify --boundary gapc: {e}"))?;
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("boundary=gapc"));
    assert!(stdout.contains("METRIC gapc_byte_determinism_proved=1"));
    assert!(stdout.contains("METRIC gapc_roundtrip_injectivity_proved=1"));
    assert!(stdout.contains("METRIC gapc_monotonic_compose_proved=1"));
    assert!(stdout.contains("METRIC sorry_count=0"));
    assert!(stdout.contains("METRIC custom_axiom_count=0"));
    assert!(stdout.contains("METRIC rust_unsafe_blocks=0"));

    // Fault probe 1: sorry injection in GapCanon/Proofs.lean denies gapc boundary.
    {
        let (_tmp, root, dst_lean) = clone_workspace("gapc-probe-sorry-")?;
        let proofs = dst_lean.join("Aep29/GapCanon/Proofs.lean");
        let mut body = fs::read_to_string(&proofs).map_err(|e| e.to_string())?;
        body.push_str("\ntheorem sabotaged_gapc : True := by sorry\n");
        fs::write(&proofs, body).map_err(|e| e.to_string())?;
        let mut fcfg = VerifyConfig::for_workspace(dst_lean);
        fcfg.repo_root = Some(root);
        fcfg.boundary = Some(String::from("gapc"));
        fcfg.profile = VerifyProfile::Off;
        let rep = verify_workspace(&fcfg);
        assert!(!rep.passed);
        assert!(rep.sorry_count >= 1);
        assert_eq!(rep.gapc_byte_determinism_proved, 0);
        assert_eq!(rep.gapc_roundtrip_injectivity_proved, 0);
        assert_eq!(rep.gapc_monotonic_compose_proved, 0);
    }

    // Fault probe 2: mutating gap-canon-kernel Rust source triggers SHA-256 drift refusal.
    {
        let (_tmp, root, dst_lean) = clone_workspace("gapc-probe-rs-drift-")?;
        let rs = root.join("AEP-Components/gap-canon-kernel/crate/src/lib.rs");
        let mut body = fs::read_to_string(&rs).map_err(|e| e.to_string())?;
        body.push_str("\n// gapc drift\n");
        fs::write(&rs, body).map_err(|e| e.to_string())?;
        let mut fcfg = VerifyConfig::for_workspace(dst_lean);
        fcfg.repo_root = Some(root);
        fcfg.boundary = Some(String::from("gapc"));
        fcfg.profile = VerifyProfile::Off;
        let rep = verify_workspace(&fcfg);
        assert!(!rep.passed);
        assert!(rep.extraction_manifest_sha256_match_pct < 100.0);
        assert_eq!(rep.gapc_byte_determinism_proved, 0);
    }

    // Fault probe 3: removing a declared theorem body triggers deterministic refusal even after rehashing,
    // and parse_print_axioms_output enforces strictly standard axioms across all 11 Aep29.GapCanon theorems.
    {
        let (_tmp, root, dst_lean) = clone_workspace("gapc-probe-missing-thm-")?;
        let proofs = dst_lean.join("Aep29/GapCanon/Proofs.lean");
        let body = fs::read_to_string(&proofs).map_err(|e| e.to_string())?;
        let mutated = body.replace(
            "theorem compose_policies_monotonic",
            "def renamed_compose_monotonic",
        );
        fs::write(&proofs, &mutated).map_err(|e| e.to_string())?;
        let old_sha = aep_lean_verify::manifest::sha256_hex(body.as_bytes());
        let new_sha = aep_lean_verify::manifest::sha256_hex(mutated.as_bytes());
        let mf_path = dst_lean.join("extraction-manifest.toml");
        let mf_body = fs::read_to_string(&mf_path).map_err(|e| e.to_string())?;
        fs::write(&mf_path, mf_body.replace(&old_sha, &new_sha)).map_err(|e| e.to_string())?;

        let mut fcfg = VerifyConfig::for_workspace(dst_lean);
        fcfg.repo_root = Some(root);
        fcfg.boundary = Some(String::from("gapc"));
        fcfg.profile = VerifyProfile::Off;
        let rep = verify_workspace(&fcfg);
        assert!(!rep.passed);
        assert!(rep
            .findings
            .iter()
            .any(|f| f.contains("manifest-theorem-missing-in-proof")));
        assert_eq!(rep.gapc_monotonic_compose_proved, 0);

        let expected = vec![
            String::from("Aep29.GapCanon.canonical_serialization_determinism"),
            String::from("Aep29.GapCanon.canonicalize_ast_idempotent"),
            String::from("Aep29.GapCanon.canonical_roundtrip_injectivity"),
            String::from("Aep29.GapCanon.encode_canonical_injective"),
            String::from("Aep29.GapCanon.compose_policies_monotonic"),
            String::from("Aep29.GapCanon.compose_policies_allow_iff"),
            String::from("Aep29.GapCanon.compose_policies_assoc"),
            String::from("Aep29.GapCanon.compose_policies_comm"),
            String::from("Aep29.GapCanon.compose_policies_idempotent"),
            String::from("Aep29.GapCanon.canonical_serialization_perm_determinism"),
            String::from("Aep29.GapCanon.compose_policies_canonical_bytes_comm"),
        ];
        let good_out = "\
'Aep29.GapCanon.canonical_serialization_determinism' depends on axioms: [propext]
'Aep29.GapCanon.canonicalize_ast_idempotent' depends on axioms: [propext]
'Aep29.GapCanon.canonical_roundtrip_injectivity' depends on axioms: [propext]
'Aep29.GapCanon.encode_canonical_injective' depends on axioms: [propext]
'Aep29.GapCanon.compose_policies_monotonic' depends on axioms: [propext]
'Aep29.GapCanon.compose_policies_allow_iff' depends on axioms: [propext]
'Aep29.GapCanon.compose_policies_assoc' depends on axioms: [propext]
'Aep29.GapCanon.compose_policies_comm' depends on axioms: [propext]
'Aep29.GapCanon.compose_policies_idempotent' depends on axioms: [propext]
'Aep29.GapCanon.canonical_serialization_perm_determinism' depends on axioms: [propext]
'Aep29.GapCanon.compose_policies_canonical_bytes_comm' depends on axioms: [propext]
";
        let audit = parse_print_axioms_output(good_out, &expected);
        assert_eq!(audit.theorems_verified, 11);
        assert_eq!(audit.disallowed_axiom_count, 0);
        assert_eq!(audit.missing_theorem_count, 0);
    }

    // Fault probe 4: mutating GapCanon/Extracted.lean triggers SHA-256 parity refusal on gapc boundary.
    {
        let (_tmp, root, dst_lean) = clone_workspace("gapc-probe-extracted-drift-")?;
        let extracted = dst_lean.join("Aep29/GapCanon/Extracted.lean");
        let mut body = fs::read_to_string(&extracted).map_err(|e| e.to_string())?;
        body.push_str("\n/- mutated gapc extracted model -/\n");
        fs::write(&extracted, body).map_err(|e| e.to_string())?;
        let mut fcfg = VerifyConfig::for_workspace(dst_lean);
        fcfg.repo_root = Some(root);
        fcfg.boundary = Some(String::from("gapc"));
        fcfg.profile = VerifyProfile::Off;
        let rep = verify_workspace(&fcfg);
        assert!(!rep.passed);
        assert!(rep.extraction_manifest_sha256_match_pct < 100.0);
        assert_eq!(rep.gapc_roundtrip_injectivity_proved, 0);
    }

    Ok(())
}

#[test]
fn ucb_sheaf_boundary_audits_all_21_theorems_and_refuses_fault_probes() -> Result<(), String> {
    let mut cfg = VerifyConfig::for_workspace(lean_dir());
    cfg.repo_root = Some(repo_root());
    cfg.boundary = Some(String::from("ucb-sheaf"));
    cfg.profile = VerifyProfile::Off;
    let clean = verify_workspace(&cfg);
    assert!(
        clean.passed,
        "ucb-sheaf boundary audit must pass: findings={:?}",
        clean.findings
    );
    assert_eq!(clean.ucb_sheaf_kernel_theorems_proved, 21);
    assert_eq!(clean.ucb_rollback_atomicity_proved, 1);
    assert_eq!(clean.ucb_prefix_recovery_proved, 1);
    assert_eq!(clean.sheaf_gluing_soundness_proved, 1);
    assert_eq!(clean.sheaf_refusal_completeness_proved, 1);
    assert_eq!(clean.sorry_count, 0);
    assert_eq!(clean.custom_axiom_count, 0);
    assert_eq!(clean.rust_unsafe_blocks, 0);
    assert!((clean.extraction_manifest_sha256_match_pct - 100.0).abs() < f64::EPSILON);

    // Fault probe 1: mutating aep-ucb-journal-kernel source triggers SHA-256 parity refusal.
    {
        let (_tmp, root, dst_lean) = clone_workspace("ucb-sheaf-probe-ucb-rust-")?;
        let rs = root.join("AEP-Base-Node/AEP-Docks/ucb/journal-kernel/src/lib.rs");
        let mut body = fs::read_to_string(&rs).map_err(|e| e.to_string())?;
        body.push_str("\n// mutated ucb journal kernel\n");
        fs::write(&rs, body).map_err(|e| e.to_string())?;
        let mut fcfg = VerifyConfig::for_workspace(dst_lean);
        fcfg.repo_root = Some(root);
        fcfg.boundary = Some(String::from("ucb-sheaf"));
        fcfg.profile = VerifyProfile::Off;
        let rep = verify_workspace(&fcfg);
        assert!(!rep.passed);
        assert!(rep.extraction_manifest_sha256_match_pct < 100.0);
        assert_eq!(rep.ucb_rollback_atomicity_proved, 0);
    }

    // Fault probe 2: mutating sheaf_gluing.rs triggers SHA-256 parity refusal.
    {
        let (_tmp, root, dst_lean) = clone_workspace("ucb-sheaf-probe-sheaf-rust-")?;
        let rs = root.join("AEP-Components/admit/crate/src/sheaf_gluing.rs");
        let mut body = fs::read_to_string(&rs).map_err(|e| e.to_string())?;
        body.push_str("\n// mutated sheaf gluing gate\n");
        fs::write(&rs, body).map_err(|e| e.to_string())?;
        let mut fcfg = VerifyConfig::for_workspace(dst_lean);
        fcfg.repo_root = Some(root);
        fcfg.boundary = Some(String::from("ucb-sheaf"));
        fcfg.profile = VerifyProfile::Off;
        let rep = verify_workspace(&fcfg);
        assert!(!rep.passed);
        assert!(rep.extraction_manifest_sha256_match_pct < 100.0);
        assert_eq!(rep.sheaf_gluing_soundness_proved, 0);
    }

    // Fault probe 3: injecting sorry into SheafProofs.lean triggers refusal.
    {
        let (_tmp, root, dst_lean) = clone_workspace("ucb-sheaf-probe-sorry-")?;
        let proofs = dst_lean.join("Aep29/UcbSheaf/SheafProofs.lean");
        let mut body = fs::read_to_string(&proofs).map_err(|e| e.to_string())?;
        body.push_str("\ntheorem sabotaged_sheaf : True := by sorry\n");
        fs::write(&proofs, body).map_err(|e| e.to_string())?;
        let mut fcfg = VerifyConfig::for_workspace(dst_lean);
        fcfg.repo_root = Some(root);
        fcfg.boundary = Some(String::from("ucb-sheaf"));
        fcfg.profile = VerifyProfile::Off;
        let rep = verify_workspace(&fcfg);
        assert!(!rep.passed);
        assert!(rep.sorry_count >= 1);
        assert_eq!(rep.sheaf_refusal_completeness_proved, 0);
    }

    // Fault probe 4: renaming rollback_named_append_ok fails manifest theorem audit,
    // and parse_print_axioms_output enforces strictly standard axioms across all 18 theorems.
    {
        let (_tmp, root, dst_lean) = clone_workspace("ucb-sheaf-probe-missing-thm-")?;
        let proofs = dst_lean.join("Aep29/UcbSheaf/UcbProofs.lean");
        let body = fs::read_to_string(&proofs).map_err(|e| e.to_string())?;
        let mutated = body.replace(
            "theorem rollback_named_append_ok",
            "def renamed_rollback_append",
        );
        fs::write(&proofs, &mutated).map_err(|e| e.to_string())?;
        let old_sha = aep_lean_verify::manifest::sha256_hex(body.as_bytes());
        let new_sha = aep_lean_verify::manifest::sha256_hex(mutated.as_bytes());
        let mf_path = dst_lean.join("extraction-manifest.toml");
        let mf_body = fs::read_to_string(&mf_path).map_err(|e| e.to_string())?;
        fs::write(&mf_path, mf_body.replace(&old_sha, &new_sha)).map_err(|e| e.to_string())?;

        let mut fcfg = VerifyConfig::for_workspace(dst_lean);
        fcfg.repo_root = Some(root);
        fcfg.boundary = Some(String::from("ucb-sheaf"));
        fcfg.profile = VerifyProfile::Off;
        let rep = verify_workspace(&fcfg);
        assert!(!rep.passed);
        assert!(rep
            .findings
            .iter()
            .any(|f| f.contains("manifest-theorem-missing-in-proof")));
        assert_eq!(rep.ucb_rollback_atomicity_proved, 0);

        let expected = vec![
            String::from("Aep29.UcbSheaf.rollback_named_append_ok"),
            String::from("Aep29.UcbSheaf.rollback_non_tail_refused"),
            String::from("Aep29.UcbSheaf.ucb_rollback_append_restores_exact_state"),
            String::from("Aep29.UcbSheaf.ucb_rollback_empty_refused"),
            String::from("Aep29.UcbSheaf.ucb_rollback_preserves_valid_chain"),
            String::from("Aep29.UcbSheaf.ucb_append_preserves_valid_chain"),
            String::from("Aep29.UcbSheaf.ucb_prefix_recovery_always_valid"),
            String::from("Aep29.UcbSheaf.ucb_prefix_recovery_length_bounded"),
            String::from("Aep29.UcbSheaf.ucb_prefix_recovery_lossless_on_valid_chain"),
            String::from("Aep29.UcbSheaf.ucb_prefix_recovery_exact_on_corrupt_tail"),
            String::from("Aep29.UcbSheaf.ucb_rollback_batch_refuses_empty_and_multi"),
            String::from("Aep29.UcbSheaf.ucb_prefix_recovery_idempotent"),
            String::from("Aep29.UcbSheaf.coboundary_zero_iff_stalks_eq"),
            String::from("Aep29.UcbSheaf.sheaf_gluing_total"),
            String::from("Aep29.UcbSheaf.sheaf_gluing_soundness"),
            String::from("Aep29.UcbSheaf.sheaf_refusal_on_disagreeing_overlap"),
            String::from("Aep29.UcbSheaf.sheaf_refusal_on_missing_stalk"),
            String::from("Aep29.UcbSheaf.sheaf_refusal_on_missing_required_chart"),
            String::from("Aep29.UcbSheaf.sheaf_refusal_on_empty_cover"),
            String::from("Aep29.UcbSheaf.sheaf_refusal_on_cyclic_obstruction"),
            String::from("Aep29.UcbSheaf.sheaf_refusal_on_invalid_incidence"),
        ];
        let good_out = "\
'Aep29.UcbSheaf.rollback_named_append_ok' depends on axioms: [propext]
'Aep29.UcbSheaf.rollback_non_tail_refused' depends on axioms: [propext]
'Aep29.UcbSheaf.ucb_rollback_append_restores_exact_state' depends on axioms: [propext]
'Aep29.UcbSheaf.ucb_rollback_empty_refused' does not depend on any axioms
'Aep29.UcbSheaf.ucb_rollback_preserves_valid_chain' depends on axioms: [propext]
'Aep29.UcbSheaf.ucb_append_preserves_valid_chain' depends on axioms: [propext]
'Aep29.UcbSheaf.ucb_prefix_recovery_always_valid' depends on axioms: [propext]
'Aep29.UcbSheaf.ucb_prefix_recovery_length_bounded' depends on axioms: [propext]
'Aep29.UcbSheaf.ucb_prefix_recovery_lossless_on_valid_chain' depends on axioms: [propext]
'Aep29.UcbSheaf.ucb_prefix_recovery_exact_on_corrupt_tail' depends on axioms: [propext]
'Aep29.UcbSheaf.ucb_rollback_batch_refuses_empty_and_multi' does not depend on any axioms
'Aep29.UcbSheaf.ucb_prefix_recovery_idempotent' depends on axioms: [propext]
'Aep29.UcbSheaf.coboundary_zero_iff_stalks_eq' depends on axioms: [propext]
'Aep29.UcbSheaf.sheaf_gluing_total' does not depend on any axioms
'Aep29.UcbSheaf.sheaf_gluing_soundness' depends on axioms: [propext]
'Aep29.UcbSheaf.sheaf_refusal_on_disagreeing_overlap' depends on axioms: [propext]
'Aep29.UcbSheaf.sheaf_refusal_on_missing_stalk' depends on axioms: [propext]
'Aep29.UcbSheaf.sheaf_refusal_on_missing_required_chart' depends on axioms: [propext]
'Aep29.UcbSheaf.sheaf_refusal_on_empty_cover' does not depend on any axioms
'Aep29.UcbSheaf.sheaf_refusal_on_cyclic_obstruction' depends on axioms: [propext]
'Aep29.UcbSheaf.sheaf_refusal_on_invalid_incidence' depends on axioms: [propext]
";
        let audit = parse_print_axioms_output(good_out, &expected);
        assert_eq!(audit.theorems_verified, 21);
        assert_eq!(audit.disallowed_axiom_count, 0);
        assert_eq!(audit.missing_theorem_count, 0);
    }

    // Fault probe 5: mutating UcbExtracted.lean triggers SHA-256 parity refusal on ucb-sheaf.
    {
        let (_tmp, root, dst_lean) = clone_workspace("ucb-sheaf-probe-ucb-extracted-")?;
        let extracted = dst_lean.join("Aep29/UcbSheaf/UcbExtracted.lean");
        let mut body = fs::read_to_string(&extracted).map_err(|e| e.to_string())?;
        body.push_str("\n/- mutated ucb extracted model -/\n");
        fs::write(&extracted, body).map_err(|e| e.to_string())?;
        let mut fcfg = VerifyConfig::for_workspace(dst_lean);
        fcfg.repo_root = Some(root);
        fcfg.boundary = Some(String::from("ucb-sheaf"));
        fcfg.profile = VerifyProfile::Off;
        let rep = verify_workspace(&fcfg);
        assert!(!rep.passed);
        assert!(rep.extraction_manifest_sha256_match_pct < 100.0);
        assert_eq!(rep.ucb_prefix_recovery_proved, 0);
    }

    // Fault probe 6: mutating SheafExtracted.lean triggers SHA-256 parity refusal on ucb-sheaf.
    {
        let (_tmp, root, dst_lean) = clone_workspace("ucb-sheaf-probe-sheaf-extracted-")?;
        let extracted = dst_lean.join("Aep29/UcbSheaf/SheafExtracted.lean");
        let mut body = fs::read_to_string(&extracted).map_err(|e| e.to_string())?;
        body.push_str("\n/- mutated sheaf extracted model -/\n");
        fs::write(&extracted, body).map_err(|e| e.to_string())?;
        let mut fcfg = VerifyConfig::for_workspace(dst_lean);
        fcfg.repo_root = Some(root);
        fcfg.boundary = Some(String::from("ucb-sheaf"));
        fcfg.profile = VerifyProfile::Off;
        let rep = verify_workspace(&fcfg);
        assert!(!rep.passed);
        assert!(rep.extraction_manifest_sha256_match_pct < 100.0);
        assert_eq!(rep.sheaf_gluing_soundness_proved, 0);
    }

    Ok(())
}
