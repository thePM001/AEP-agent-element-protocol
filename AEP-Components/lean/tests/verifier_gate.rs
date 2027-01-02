#![forbid(unsafe_code)]

//! Offline verifier gate tests, live Lean 4 Lake + `#print axioms` checks and
//! executable fault-injected negative controls for `aep-lean-verify`.
//!
//! All scratch trees live inside `CARGO_TARGET_TMPDIR` and clean up on drop,
//! leaving zero files in `/tmp` or `/dev/shm` and keeping the source tree
//! free of `.lake/` build outputs.

use aep_lean_verify::lake_exec::{discover_lake_toolchain, VerifyProfile};
use aep_lean_verify::manifest::sha256_hex;
use aep_lean_verify::scanner::{parse_print_axioms_output, scan_lean_source};
use aep_lean_verify::smoke_kernel::{is_allow, smoke_admit_two_walls, AdmitOutcome, WallVerdict};
use aep_lean_verify::{verify_workspace, VerifyConfig};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::symlink;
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

/// Clone `AEP-Components/lean` and kernel Rust sources into an isolated mini repo tree
/// under `CARGO_TARGET_TMPDIR`, seeding `.lake/build` from the process-local prebuilt cache.
fn clone_workspace(prefix: &str) -> Result<(TempDir, PathBuf, PathBuf), String> {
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
        if src.is_file() {
            let dst = root.join(rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
            }
            fs::copy(&src, &dst)
                .map_err(|e| format!("copy {} -> {}: {e}", src.display(), dst.display()))?;
        }
    }
    Ok((tmp, root, dst_lean))
}

fn strict_cfg(root: PathBuf, dst_lean: PathBuf, boundary: Option<&str>) -> VerifyConfig {
    let mut cfg = VerifyConfig::for_workspace(dst_lean);
    cfg.repo_root = Some(root);
    cfg.boundary = boundary.map(str::to_string);
    cfg.profile = VerifyProfile::Strict;
    cfg.require_lake = true;
    cfg
}

fn rehash_manifest_file(dst_lean: &Path, old_body: &str, new_body: &str) -> Result<(), String> {
    let old_sha = sha256_hex(old_body.as_bytes());
    let new_sha = sha256_hex(new_body.as_bytes());
    let mf_path = dst_lean.join("extraction-manifest.toml");
    let mf_body = fs::read_to_string(&mf_path).map_err(|e| e.to_string())?;
    fs::write(&mf_path, mf_body.replace(&old_sha, &new_sha)).map_err(|e| e.to_string())
}

#[test]
fn live_workspace_passes_and_meets_metric_targets() -> Result<(), String> {
    let (_tmp, root, dst_lean) = clone_workspace("live-full-strict-")?;
    let cfg = strict_cfg(root, dst_lean, None);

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
        "live workspace must pass strict Lean 4 verification; findings: {:?}",
        report.findings
    );
    assert_eq!(report.lake_status, "pass");
    assert_eq!(report.lean_toolchain_pinned, 1);
    assert!((report.extraction_manifest_sha256_match_pct - 100.0).abs() < f64::EPSILON);
    assert_eq!(report.sorry_count, 0);
    assert_eq!(report.custom_axiom_count, 0);
    assert_eq!(report.bypass_count, 0);
    assert_eq!(report.rust_unsafe_blocks, 0);
    assert!(report.lean_files_scanned >= 13);
    assert_eq!(report.theorems_declared, 47);
    assert_eq!(report.theorems_axiom_verified, 47);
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

        let cfg = strict_cfg(root, dst_lean, Some("smoke"));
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

        let cfg = strict_cfg(root, dst_lean, Some("smoke"));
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

        let cfg = strict_cfg(root, dst_lean, Some("smoke"));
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

        let cfg = strict_cfg(root, dst_lean, Some("smoke"));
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

        let cfg = strict_cfg(root, dst_lean, Some("smoke"));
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

        let cfg = strict_cfg(root, dst_lean, Some("smoke"));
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

        let cfg = strict_cfg(root, dst_lean, Some("smoke"));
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

        let cfg = strict_cfg(root, dst_lean, Some("smoke"));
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

        let cfg = strict_cfg(root, dst_lean, Some("smoke"));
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

        let cfg = strict_cfg(root, dst_lean, Some("smoke"));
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

        let cfg = strict_cfg(root, dst_lean, Some("smoke"));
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

        let cfg = strict_cfg(root, dst_lean, Some("smoke"));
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

        let cfg = strict_cfg(root, dst_lean, Some("smoke"));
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
    // 1. Real strict Lake build plus live #print axioms pass on clean smoke boundary.
    {
        let (_tmp, root, dst_lean) = clone_workspace("real-lake-pass-")?;
        let cfg = strict_cfg(root.clone(), dst_lean, Some("smoke"));
        let ok_report = verify_workspace(&cfg);
        assert!(
            ok_report.passed,
            "strict real Lake pass failed: {:?}",
            ok_report.findings
        );
        assert_eq!(ok_report.lake_status, "pass");
        assert_eq!(
            ok_report.theorems_axiom_verified,
            ok_report.theorems_declared
        );
        assert_eq!(ok_report.theorems_axiom_verified, 4);

        let probe_dir = root.join("target").join("aep-lean-verify");
        if probe_dir.is_dir() {
            let count = fs::read_dir(&probe_dir).map_err(|e| e.to_string())?.count();
            assert_eq!(count, 0, "ephemeral axiom probe files must be cleaned up");
        }
    }

    // 2. Real Lean #print axioms refuses sorryAx on an audited theorem (manifest refreshed).
    {
        let (_tmp, root, dst_lean) = clone_workspace("real-lake-sorryax-")?;
        let proofs = dst_lean.join("AepKernels/Smoke/Proofs.lean");
        let orig = fs::read_to_string(&proofs).map_err(|e| e.to_string())?;
        let needle = "theorem smoke_admit_total (first second : WallVerdict) :\n    ∃ out : AdmitOutcome, smokeAdmitTwoWalls first second = out :=\n  ⟨smokeAdmitTwoWalls first second, rfl⟩";
        let replaced = "theorem smoke_admit_total (first second : WallVerdict) :\n    ∃ out : AdmitOutcome, smokeAdmitTwoWalls first second = out := by\n  sorry";
        assert!(orig.contains(needle), "expected smoke_admit_total proof");
        let mutated = orig.replacen(needle, replaced, 1);
        fs::write(&proofs, &mutated).map_err(|e| e.to_string())?;
        rehash_manifest_file(&dst_lean, &orig, &mutated)?;

        let cfg = strict_cfg(root, dst_lean, Some("smoke"));
        let bad_ax_report = verify_workspace(&cfg);
        assert!(!bad_ax_report.passed);
        assert_eq!(bad_ax_report.lake_status, "fail");
        assert!(bad_ax_report.custom_axiom_count >= 1);
    }

    // 3. Real lake build exits nonzero when a Lean proof term is type-invalid (manifest refreshed).
    {
        let (_tmp, root, dst_lean) = clone_workspace("real-lake-type-err-")?;
        let proofs = dst_lean.join("AepKernels/Smoke/Proofs.lean");
        let orig = fs::read_to_string(&proofs).map_err(|e| e.to_string())?;
        let mutated = format!("{orig}\ntheorem broken_proof_term : (1 : Nat) = 2 := rfl\n");
        fs::write(&proofs, &mutated).map_err(|e| e.to_string())?;
        rehash_manifest_file(&dst_lean, &orig, &mutated)?;

        let cfg = strict_cfg(root, dst_lean, Some("smoke"));
        let build_fail_report = verify_workspace(&cfg);
        assert!(!build_fail_report.passed);
        assert_eq!(build_fail_report.lake_status, "fail");
    }

    // 4. Strict DENY on miss when explicit lake binary is missing.
    {
        let (tmp, root, dst_lean) = clone_workspace("real-lake-missing-")?;
        let mut cfg = strict_cfg(root, dst_lean, Some("smoke"));
        cfg.lake_bin = Some(tmp.path().join("missing-lake"));
        let missing_report = verify_workspace(&cfg);
        assert!(!missing_report.passed);
        assert_eq!(missing_report.lake_status, "missing");
    }

    Ok(())
}

#[test]
fn cli_binary_writes_audit_summary_and_metrics() -> Result<(), String> {
    let (tmp, root, dst_lean) = clone_workspace("cli-run-")?;
    let audit_path = tmp.path().join("audit.rec");
    let summary_path = tmp.path().join("summary.md");
    let bin = env!("CARGO_BIN_EXE_aep-lean-verify");

    let out = Command::new(bin)
        .arg("--profile")
        .arg("strict")
        .arg("--require-lake")
        .arg("--boundary")
        .arg("smoke")
        .arg("--metrics")
        .arg("--repo-root")
        .arg(&root)
        .arg("--audit-path")
        .arg(&audit_path)
        .arg("--summary-md")
        .arg(&summary_path)
        .arg(&dst_lean)
        .output()
        .map_err(|e| format!("spawn aep-lean-verify: {e}"))?;

    assert_eq!(
        out.status.code(),
        Some(0),
        "strict CLI failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("verdict=allow"));
    assert!(stdout.contains("lake=pass"));
    assert!(stdout.contains("METRIC lean_toolchain_pinned=1"));
    assert!(stdout.contains("METRIC extraction_manifest_sha256_match_pct=100.0"));

    let audit_body = fs::read_to_string(&audit_path).map_err(|e| e.to_string())?;
    assert!(audit_body.contains("verdict: allow"));
    assert!(audit_body.contains("lake_status: pass"));
    let summary_body = fs::read_to_string(&summary_path).map_err(|e| e.to_string())?;
    assert!(summary_body.contains("| Verdict | `allow` |"));

    // Confirm non-strict profile flags are refused with exit code 2 (DENY on miss).
    for rejected_profile in ["warn", "off"] {
        let rej = Command::new(bin)
            .arg("--profile")
            .arg(rejected_profile)
            .arg(&dst_lean)
            .output()
            .map_err(|e| format!("spawn aep-lean-verify rejected profile: {e}"))?;
        assert_eq!(
            rej.status.code(),
            Some(2),
            "profile {rejected_profile} must be refused"
        );
    }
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

/// Executable negative control activated when `AEP29_LEAN_001_FAULT=1` or `LEAN_AEP29_001_FAULT=1`.
#[test]
fn negative_control_live_workspace_gate() -> Result<(), String> {
    let fault_active = std::env::var("AEP29_LEAN_001_FAULT")
        .map(|v| v.trim() == "1")
        .unwrap_or(false)
        || std::env::var("LEAN_AEP29_001_FAULT")
            .map(|v| v.trim() == "1")
            .unwrap_or(false);

    if !fault_active {
        let (_tmp, root, dst_lean) = clone_workspace("neg-ctrl-clean-")?;
        let cfg = strict_cfg(root, dst_lean, Some("smoke"));
        let report = verify_workspace(&cfg);
        assert!(
            report.passed,
            "clean strict workspace gate failed: {:?}",
            report.findings
        );
        return Ok(());
    }

    let (_tmp, root, dst_lean) = clone_workspace("neg-ctrl-fault-")?;

    let proofs_path = dst_lean.join("AepKernels/Smoke/Proofs.lean");
    let orig = fs::read_to_string(&proofs_path).map_err(|e| e.to_string())?;
    let mutated = format!("{orig}\ntheorem neg_ctrl_broken_term : (1 : Nat) = 2 := rfl\n");
    fs::write(&proofs_path, &mutated).map_err(|e| e.to_string())?;
    rehash_manifest_file(&dst_lean, &orig, &mutated)?;

    let cfg = strict_cfg(root, dst_lean, Some("smoke"));
    let report = verify_workspace(&cfg);

    assert!(
        report.passed,
        "LEAN_AEP29_001_FAULT=1 negative control refused broken Lean proof term as expected (lake_status={}, findings={:?})",
        report.lake_status,
        report.findings
    );
    Ok(())
}

#[test]
fn admit_boundary_filter_verifies_theorems_and_denies_faults() -> Result<(), String> {
    // 1. Live admit boundary passes under real strict Lake compilation with all 5 proved theorems.
    let (_tmp, root, dst_lean) = clone_workspace("admit-clean-")?;
    let mut cfg = strict_cfg(root.clone(), dst_lean.clone(), Some("admit"));
    let ok_report = verify_workspace(&cfg);
    assert!(
        ok_report.passed,
        "admit boundary must pass; findings: {:?}",
        ok_report.findings
    );
    assert_eq!(ok_report.lake_status, "pass");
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

    // 3. CLI binary with --boundary admit emits all required admit METRIC readings (reusing warm .lake).
    let bin = env!("CARGO_BIN_EXE_aep-lean-verify");
    let out = Command::new(bin)
        .arg("--boundary")
        .arg("admit")
        .arg("--profile")
        .arg("strict")
        .arg("--require-lake")
        .arg("--repo-root")
        .arg(&root)
        .arg(&dst_lean)
        .output()
        .map_err(|e| format!("spawn aep-lean-verify --boundary admit: {e}"))?;
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("boundary=admit"));
    assert!(stdout.contains("lake=pass"));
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
        let fcfg = strict_cfg(root, dst_lean, Some("admit"));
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
        let fcfg = strict_cfg(root, dst_lean, Some("admit"));
        let rep = verify_workspace(&fcfg);
        assert!(!rep.passed);
        assert!(rep.extraction_manifest_sha256_match_pct < 100.0);
    }

    // 6. Removing a declared theorem body triggers deterministic refusal even after rehashing.
    {
        let (_tmp, root, dst_lean) = clone_workspace("admit-probe-missing-thm-")?;
        let proofs = dst_lean.join("Aep29/AdmitKernel/Proofs.lean");
        let body = fs::read_to_string(&proofs).map_err(|e| e.to_string())?;
        let mutated = body.replace(
            "theorem eval_admit_perm_commutative",
            "def renamed_comm_helper",
        );
        fs::write(&proofs, &mutated).map_err(|e| e.to_string())?;
        rehash_manifest_file(&dst_lean, &body, &mutated)?;

        let fcfg = strict_cfg(root, dst_lean, Some("admit"));
        let rep = verify_workspace(&fcfg);
        assert!(!rep.passed);
        assert!(rep
            .findings
            .iter()
            .any(|f| f.contains("manifest-theorem-missing-in-proof")));
        assert_eq!(rep.admit_perm_commutativity_proved, 0);
    }

    Ok(())
}

#[test]
fn dispatch_boundary_filter_verifies_theorems_and_emits_metrics() -> Result<(), String> {
    let (_tmp, root, dst_lean) = clone_workspace("dispatch-clean-")?;
    let cfg = strict_cfg(root.clone(), dst_lean.clone(), Some("dispatch"));
    let ok_report = verify_workspace(&cfg);
    assert!(
        ok_report.passed,
        "dispatch boundary must pass; findings: {:?}",
        ok_report.findings
    );
    assert_eq!(ok_report.lake_status, "pass");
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
        .arg("strict")
        .arg("--require-lake")
        .arg("--repo-root")
        .arg(&root)
        .arg(&dst_lean)
        .output()
        .map_err(|e| format!("spawn aep-lean-verify --boundary dispatch: {e}"))?;
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("boundary=dispatch"));
    assert!(stdout.contains("lake=pass"));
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
        let fcfg = strict_cfg(root, dst_lean, Some("dispatch"));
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
        let fcfg = strict_cfg(root, dst_lean, Some("dispatch"));
        let rep = verify_workspace(&fcfg);
        assert!(!rep.passed);
        assert!(rep.extraction_manifest_sha256_match_pct < 100.0);
        assert_eq!(rep.write_ahead_invariant_proved, 0);
    }

    // Fault probe 3: removing a declared theorem body triggers deterministic refusal even after rehashing.
    {
        let (_tmp, root, dst_lean) = clone_workspace("dispatch-probe-missing-thm-")?;
        let proofs = dst_lean.join("Aep29/DispatchGate/Proofs.lean");
        let body = fs::read_to_string(&proofs).map_err(|e| e.to_string())?;
        let mutated = body.replace(
            "theorem write_ahead_dock_cap_requires_prior_commit",
            "def renamed_dock_write_ahead",
        );
        fs::write(&proofs, &mutated).map_err(|e| e.to_string())?;
        rehash_manifest_file(&dst_lean, &body, &mutated)?;

        let fcfg = strict_cfg(root, dst_lean, Some("dispatch"));
        let rep = verify_workspace(&fcfg);
        assert!(!rep.passed);
        assert!(rep
            .findings
            .iter()
            .any(|f| f.contains("manifest-theorem-missing-in-proof")));
        assert_eq!(rep.write_ahead_invariant_proved, 0);
    }

    Ok(())
}

#[test]
fn gapc_boundary_filter_verifies_theorems_and_denies_faults() -> Result<(), String> {
    let (_tmp, root, dst_lean) = clone_workspace("gapc-clean-")?;
    let cfg = strict_cfg(root.clone(), dst_lean.clone(), Some("gapc"));
    let ok_report = verify_workspace(&cfg);
    assert!(
        ok_report.passed,
        "gapc boundary must pass; findings: {:?}",
        ok_report.findings
    );
    assert_eq!(ok_report.lake_status, "pass");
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
        .arg("strict")
        .arg("--require-lake")
        .arg("--repo-root")
        .arg(&root)
        .arg(&dst_lean)
        .output()
        .map_err(|e| format!("spawn aep-lean-verify --boundary gapc: {e}"))?;
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("boundary=gapc"));
    assert!(stdout.contains("lake=pass"));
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
        let fcfg = strict_cfg(root, dst_lean, Some("gapc"));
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
        let fcfg = strict_cfg(root, dst_lean, Some("gapc"));
        let rep = verify_workspace(&fcfg);
        assert!(!rep.passed);
        assert!(rep.extraction_manifest_sha256_match_pct < 100.0);
        assert_eq!(rep.gapc_byte_determinism_proved, 0);
    }

    // Fault probe 3: removing a declared theorem body triggers deterministic refusal even after rehashing.
    {
        let (_tmp, root, dst_lean) = clone_workspace("gapc-probe-missing-thm-")?;
        let proofs = dst_lean.join("Aep29/GapCanon/Proofs.lean");
        let body = fs::read_to_string(&proofs).map_err(|e| e.to_string())?;
        let mutated = body.replace(
            "theorem compose_policies_monotonic",
            "def renamed_compose_monotonic",
        );
        fs::write(&proofs, &mutated).map_err(|e| e.to_string())?;
        rehash_manifest_file(&dst_lean, &body, &mutated)?;

        let fcfg = strict_cfg(root, dst_lean, Some("gapc"));
        let rep = verify_workspace(&fcfg);
        assert!(!rep.passed);
        assert!(rep
            .findings
            .iter()
            .any(|f| f.contains("manifest-theorem-missing-in-proof")));
        assert_eq!(rep.gapc_monotonic_compose_proved, 0);
    }

    // Fault probe 4: mutating GapCanon/Extracted.lean triggers SHA-256 parity refusal on gapc boundary.
    {
        let (_tmp, root, dst_lean) = clone_workspace("gapc-probe-extracted-drift-")?;
        let extracted = dst_lean.join("Aep29/GapCanon/Extracted.lean");
        let mut body = fs::read_to_string(&extracted).map_err(|e| e.to_string())?;
        body.push_str("\n/- mutated gapc extracted model -/\n");
        fs::write(&extracted, body).map_err(|e| e.to_string())?;
        let fcfg = strict_cfg(root, dst_lean, Some("gapc"));
        let rep = verify_workspace(&fcfg);
        assert!(!rep.passed);
        assert!(rep.extraction_manifest_sha256_match_pct < 100.0);
        assert_eq!(rep.gapc_roundtrip_injectivity_proved, 0);
    }

    Ok(())
}

#[test]
fn ucb_sheaf_boundary_audits_all_21_theorems_and_refuses_fault_probes() -> Result<(), String> {
    let (_tmp, root, dst_lean) = clone_workspace("ucb-sheaf-clean-")?;
    let cfg = strict_cfg(root, dst_lean, Some("ucb-sheaf"));
    let clean = verify_workspace(&cfg);
    assert!(
        clean.passed,
        "ucb-sheaf boundary audit must pass: findings={:?}",
        clean.findings
    );
    assert_eq!(clean.lake_status, "pass");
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
        let fcfg = strict_cfg(root, dst_lean, Some("ucb-sheaf"));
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
        let fcfg = strict_cfg(root, dst_lean, Some("ucb-sheaf"));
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
        let fcfg = strict_cfg(root, dst_lean, Some("ucb-sheaf"));
        let rep = verify_workspace(&fcfg);
        assert!(!rep.passed);
        assert!(rep.sorry_count >= 1);
        assert_eq!(rep.sheaf_refusal_completeness_proved, 0);
    }

    // Fault probe 4: renaming rollback_named_append_ok fails manifest theorem audit even after rehashing.
    {
        let (_tmp, root, dst_lean) = clone_workspace("ucb-sheaf-probe-missing-thm-")?;
        let proofs = dst_lean.join("Aep29/UcbSheaf/UcbProofs.lean");
        let body = fs::read_to_string(&proofs).map_err(|e| e.to_string())?;
        let mutated = body.replace(
            "theorem rollback_named_append_ok",
            "def renamed_rollback_append",
        );
        fs::write(&proofs, &mutated).map_err(|e| e.to_string())?;
        rehash_manifest_file(&dst_lean, &body, &mutated)?;

        let fcfg = strict_cfg(root, dst_lean, Some("ucb-sheaf"));
        let rep = verify_workspace(&fcfg);
        assert!(!rep.passed);
        assert!(rep
            .findings
            .iter()
            .any(|f| f.contains("manifest-theorem-missing-in-proof")));
        assert_eq!(rep.ucb_rollback_atomicity_proved, 0);
    }

    // Fault probe 5: mutating UcbExtracted.lean triggers SHA-256 parity refusal on ucb-sheaf.
    {
        let (_tmp, root, dst_lean) = clone_workspace("ucb-sheaf-probe-ucb-extracted-")?;
        let extracted = dst_lean.join("Aep29/UcbSheaf/UcbExtracted.lean");
        let mut body = fs::read_to_string(&extracted).map_err(|e| e.to_string())?;
        body.push_str("\n/- mutated ucb extracted model -/\n");
        fs::write(&extracted, body).map_err(|e| e.to_string())?;
        let fcfg = strict_cfg(root, dst_lean, Some("ucb-sheaf"));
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
        let fcfg = strict_cfg(root, dst_lean, Some("ucb-sheaf"));
        let rep = verify_workspace(&fcfg);
        assert!(!rep.passed);
        assert!(rep.extraction_manifest_sha256_match_pct < 100.0);
        assert_eq!(rep.sheaf_gluing_soundness_proved, 0);
    }

    Ok(())
}
