#![forbid(unsafe_code)]

//! Pure-Rust Lean 4 formal verification auditor for AEP 2.9 extracted kernels.
//!
//! Enforces SHA-256 toolchain pinning, Dockerfile digest alignment, Rust-to-Lean
//! extraction manifest hash parity, zero `sorry` / `admit` placeholders, zero
//! custom axiom declarations and strict `#print axioms` verification allowing
//! solely `propext`, `Quot.sound` and `Classical.choice`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub mod lake_exec;
pub mod manifest;
pub mod scanner;
pub mod smoke_kernel;

use lake_exec::{
    execute_lake_verification_scoped, LakeCheckOutcome, VerifyProfile,
    DEFAULT_SUBPROCESS_TIMEOUT_SECS,
};
use manifest::{
    filter_manifest_by_boundary, find_repo_root, is_pinned_lean_toolchain,
    parse_extraction_manifest, parse_toolchain_pins, resolve_safe_relative, verify_manifest_parity,
    KernelBinding,
};
use scanner::{
    count_rust_unsafe_tokens, extract_declared_theorems, merge_source_audit, scan_lean_source,
    SourceAudit,
};
use std::collections::BTreeSet;

/// Configuration for one `aep-lean-verify` run.
#[derive(Clone, Debug)]
pub struct VerifyConfig {
    pub workspace_dir: PathBuf,
    pub repo_root: Option<PathBuf>,
    pub boundary: Option<String>,
    pub profile: VerifyProfile,
    pub require_lake: bool,
    pub lake_bin: Option<PathBuf>,
    pub lean_bin: Option<PathBuf>,
    pub timeout_secs: u64,
    pub audit_path: Option<PathBuf>,
    pub summary_md: Option<PathBuf>,
    pub print_metrics: bool,
}

impl VerifyConfig {
    /// Construct a default strict configuration pointing at `workspace_dir`.
    #[must_use]
    pub fn for_workspace(workspace_dir: PathBuf) -> Self {
        Self {
            workspace_dir,
            repo_root: None,
            boundary: None,
            profile: VerifyProfile::Strict,
            require_lake: true,
            lake_bin: None,
            lean_bin: None,
            timeout_secs: DEFAULT_SUBPROCESS_TIMEOUT_SECS,
            audit_path: None,
            summary_md: None,
            print_metrics: false,
        }
    }
}

/// Complete machine-checkable audit result produced by `verify_workspace`.
#[derive(Clone, Debug)]
pub struct VerifyReport {
    pub passed: bool,
    pub boundary: Option<String>,
    pub lean_toolchain_pinned: u8,
    pub extraction_manifest_sha256_match_pct: f64,
    pub sorry_count: usize,
    pub custom_axiom_count: usize,
    pub bypass_count: usize,
    pub rust_unsafe_blocks: usize,
    pub lean_files_scanned: usize,
    pub theorems_declared: usize,
    pub theorems_axiom_verified: usize,
    pub admit_kernel_theorems_proved: usize,
    pub admit_totality_proved: u8,
    pub admit_perm_commutativity_proved: u8,
    pub admit_deny_on_miss_proved: u8,
    pub dispatch_kernel_theorems_proved: usize,
    pub write_ahead_invariant_proved: u8,
    pub gapc_kernel_theorems_proved: usize,
    pub gapc_byte_determinism_proved: u8,
    pub gapc_roundtrip_injectivity_proved: u8,
    pub gapc_monotonic_compose_proved: u8,
    pub ucb_sheaf_kernel_theorems_proved: usize,
    pub ucb_rollback_atomicity_proved: u8,
    pub ucb_prefix_recovery_proved: u8,
    pub sheaf_gluing_soundness_proved: u8,
    pub sheaf_refusal_completeness_proved: u8,
    pub lake_status: String,
    pub findings: Vec<String>,
}

fn collect_files_with_ext(root: &Path, ext: &str, out: &mut Vec<PathBuf>) {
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
                if matches!(name, ".lake" | "build" | "target" | ".git") {
                    continue;
                }
            }
            collect_files_with_ext(&path, ext, out);
        } else if path.is_file() && path.extension().is_some_and(|e| e == ext) {
            out.push(path);
        }
    }
}

/// Run the full deterministic audit against a sibling Lean 4 workspace.
#[must_use]
pub fn verify_workspace(cfg: &VerifyConfig) -> VerifyReport {
    let mut report = VerifyReport {
        passed: false,
        boundary: cfg.boundary.clone(),
        lean_toolchain_pinned: 0,
        extraction_manifest_sha256_match_pct: 0.0,
        sorry_count: 0,
        custom_axiom_count: 0,
        bypass_count: 0,
        rust_unsafe_blocks: 0,
        lean_files_scanned: 0,
        theorems_declared: 0,
        theorems_axiom_verified: 0,
        admit_kernel_theorems_proved: 0,
        admit_totality_proved: 0,
        admit_perm_commutativity_proved: 0,
        admit_deny_on_miss_proved: 0,
        dispatch_kernel_theorems_proved: 0,
        write_ahead_invariant_proved: 0,
        gapc_kernel_theorems_proved: 0,
        gapc_byte_determinism_proved: 0,
        gapc_roundtrip_injectivity_proved: 0,
        gapc_monotonic_compose_proved: 0,
        ucb_sheaf_kernel_theorems_proved: 0,
        ucb_rollback_atomicity_proved: 0,
        ucb_prefix_recovery_proved: 0,
        sheaf_gluing_soundness_proved: 0,
        sheaf_refusal_completeness_proved: 0,
        lake_status: String::from("not-run"),
        findings: Vec::new(),
    };

    let lean_dir = &cfg.workspace_dir;
    if !lean_dir.is_dir() {
        report
            .findings
            .push(format!("workspace-missing:{}", lean_dir.display()));
        return report;
    }

    let repo_root = cfg
        .repo_root
        .clone()
        .unwrap_or_else(|| find_repo_root(lean_dir));

    // 1. Validate lean-toolchain pin.
    let tc_path = lean_dir.join("lean-toolchain");
    let tc_value = match fs::read_to_string(&tc_path) {
        Ok(raw) => raw.trim().to_string(),
        Err(err) => {
            report
                .findings
                .push(format!("lean-toolchain-missing:{err}"));
            String::new()
        }
    };
    let tc_ok = is_pinned_lean_toolchain(&tc_value);
    if !tc_ok && !tc_value.is_empty() {
        report
            .findings
            .push(format!("lean-toolchain-unpinned:{tc_value}"));
    }

    // 2. Validate lakefile.lean exists and disables autoImplicit.
    let lakefile_path = lean_dir.join("lakefile.lean");
    match fs::read_to_string(&lakefile_path) {
        Ok(body) => {
            let disables_auto =
                body.contains("\"autoImplicit\", false") || body.contains("autoImplicit, false");
            if !disables_auto {
                report
                    .findings
                    .push(String::from("lakefile-missing-autoImplicit-false"));
            }
        }
        Err(err) => {
            report.findings.push(format!("lakefile-missing:{err}"));
        }
    }

    // 3. Validate toolchain-pins.toml and Dockerfile SHA-256 parity.
    let pins_path = lean_dir.join("toolchain-pins.toml");
    let pins = match fs::read_to_string(&pins_path) {
        Ok(raw) => match parse_toolchain_pins(&raw) {
            Ok(p) => Some(p),
            Err(err) => {
                report
                    .findings
                    .push(format!("toolchain-pins-invalid:{err}"));
                None
            }
        },
        Err(err) => {
            report
                .findings
                .push(format!("toolchain-pins-missing:{err}"));
            None
        }
    };

    let mut dockerfile_ok = false;
    if let Some(pins) = &pins {
        if tc_ok && pins.lean_toolchain != tc_value {
            report.findings.push(format!(
                "toolchain-mismatch:lean-toolchain={tc_value}:pins={}",
                pins.lean_toolchain
            ));
        }
        let dockerfile_path = lean_dir.join("Dockerfile");
        match fs::read_to_string(&dockerfile_path) {
            Ok(df) => {
                let mut all_present = true;
                for (name, sha) in [
                    ("lean", &pins.lean_sha256),
                    ("charon", &pins.charon_sha256),
                    ("aeneas", &pins.aeneas_sha256),
                    ("aeneas_lean_lib", &pins.aeneas_lean_lib_sha256),
                ] {
                    if !df.contains(sha.as_str()) {
                        all_present = false;
                        report
                            .findings
                            .push(format!("dockerfile-missing-sha256:{name}:{sha}"));
                    }
                }
                dockerfile_ok = all_present && tc_ok && pins.lean_toolchain == tc_value;
            }
            Err(err) => {
                report.findings.push(format!("dockerfile-missing:{err}"));
            }
        }
    }
    report.lean_toolchain_pinned = u8::from(dockerfile_ok);

    // 4. Parse extraction-manifest.toml, apply boundary filter and verify Rust-to-Lean SHA-256 parity.
    let manifest_path = lean_dir.join("extraction-manifest.toml");
    let mut declared_theorems: Vec<String> = Vec::new();
    let mut matched_kernels: Vec<KernelBinding> = Vec::new();
    match fs::read_to_string(&manifest_path) {
        Ok(raw) => match parse_extraction_manifest(&raw) {
            Ok(parsed_manifest) => {
                if let Some(pins) = &pins {
                    if parsed_manifest.lean_toolchain != pins.lean_toolchain {
                        report.findings.push(format!(
                            "manifest-toolchain-mismatch:{}!={}",
                            parsed_manifest.lean_toolchain, pins.lean_toolchain
                        ));
                    }
                    if parsed_manifest.charon_sha256 != pins.charon_sha256 {
                        report
                            .findings
                            .push(String::from("manifest-charon-sha256-mismatch"));
                    }
                    if parsed_manifest.aeneas_sha256 != pins.aeneas_sha256 {
                        report
                            .findings
                            .push(String::from("manifest-aeneas-sha256-mismatch"));
                    }
                }
                match filter_manifest_by_boundary(&parsed_manifest, cfg.boundary.as_deref()) {
                    Ok(manifest) => {
                        for k in &manifest.kernels {
                            declared_theorems.extend(k.theorems.iter().cloned());
                        }
                        let parity = verify_manifest_parity(&repo_root, &manifest);
                        report.extraction_manifest_sha256_match_pct = parity.match_pct;
                        report.findings.extend(parity.findings);
                        matched_kernels = manifest.kernels;
                    }
                    Err(err) => {
                        report.findings.push(err);
                    }
                }
            }
            Err(err) => {
                report
                    .findings
                    .push(format!("extraction-manifest-invalid:{err}"));
            }
        },
        Err(err) => {
            report
                .findings
                .push(format!("extraction-manifest-missing:{err}"));
        }
    }
    report.theorems_declared = declared_theorems.len();

    // 5. Scan Lean files in scope for sorry, admit, custom axioms and kernel bypasses.
    let mut lean_files = Vec::new();
    if cfg.boundary.is_some() && !matched_kernels.is_empty() {
        let mut scoped = BTreeSet::new();
        for kernel in &matched_kernels {
            if let Ok(p) = resolve_safe_relative(&repo_root, &kernel.extracted_lean) {
                if p.is_file() {
                    scoped.insert(p);
                }
            }
            if let Ok(p) = resolve_safe_relative(&repo_root, &kernel.proof_lean) {
                if p.is_file() {
                    scoped.insert(p);
                }
            }
        }
        let root_lean = lean_dir.join("AepKernels.lean");
        if root_lean.is_file() {
            scoped.insert(root_lean);
        }
        lean_files.extend(scoped);
    } else {
        collect_files_with_ext(lean_dir, "lean", &mut lean_files);
    }
    let mut source_audit = SourceAudit::default();
    for path in &lean_files {
        let rel = path
            .strip_prefix(lean_dir)
            .unwrap_or(path)
            .to_string_lossy()
            .into_owned();
        match fs::read_to_string(path) {
            Ok(src) => merge_source_audit(&mut source_audit, scan_lean_source(&rel, &src)),
            Err(err) => {
                report.findings.push(format!("lean-read-error:{rel}:{err}"));
            }
        }
    }
    if lean_files.is_empty() {
        report
            .findings
            .push(String::from("lean-workspace-contains-no-lean-files"));
    }
    report.lean_files_scanned = source_audit.files_scanned;
    report.sorry_count = source_audit.sorry_count;
    report.custom_axiom_count = source_audit.custom_axiom_count;
    report.bypass_count = source_audit.bypass_count;
    report.findings.extend(source_audit.findings);

    // 5b. Verify every manifest theorem is declared in its kernel proof_lean file.
    let mut verified_admit_theorems: BTreeSet<String> = BTreeSet::new();
    let mut verified_dispatch_theorems: BTreeSet<String> = BTreeSet::new();
    let mut verified_gapc_theorems: BTreeSet<String> = BTreeSet::new();
    let mut verified_ucb_sheaf_theorems: BTreeSet<String> = BTreeSet::new();
    for kernel in &matched_kernels {
        let Ok(proof_path) = resolve_safe_relative(&repo_root, &kernel.proof_lean) else {
            continue;
        };
        let Ok(proof_src) = fs::read_to_string(&proof_path) else {
            continue;
        };
        let declared_in_file = extract_declared_theorems(&proof_src);
        for fq_name in &kernel.theorems {
            let short = fq_name.rsplit('.').next().unwrap_or(fq_name.as_str());
            if !declared_in_file.contains(short) {
                report.findings.push(format!(
                    "manifest-theorem-missing-in-proof:{}:{fq_name}",
                    kernel.id
                ));
            } else if kernel.boundary.eq_ignore_ascii_case("admit") {
                verified_admit_theorems.insert(short.to_string());
            } else if kernel.boundary.eq_ignore_ascii_case("dispatch") {
                verified_dispatch_theorems.insert(short.to_string());
            } else if kernel.boundary.eq_ignore_ascii_case("gapc") {
                verified_gapc_theorems.insert(short.to_string());
            } else if kernel.boundary.eq_ignore_ascii_case("ucb-sheaf") {
                verified_ucb_sheaf_theorems.insert(short.to_string());
            }
        }
    }

    // 5c. Enforce explicit Tier E1 / Tier E2 extraction provenance honesty.
    for kernel in &matched_kernels {
        let Ok(extracted_path) = resolve_safe_relative(&repo_root, &kernel.extracted_lean) else {
            continue;
        };
        let Ok(extracted_src) = fs::read_to_string(&extracted_path) else {
            continue;
        };
        if kernel.verification_tier == "E1" {
            let has_aeneas_import = extracted_src
                .lines()
                .any(|l| l.trim().starts_with("import Aeneas"));
            if !has_aeneas_import {
                report.findings.push(format!(
                    "mislabelled-tier-e1-missing-aeneas-import:{}",
                    kernel.id
                ));
            }
        } else if kernel.verification_tier == "E2"
            && (extracted_src.contains("Pipeline: Charon LLBC to Aeneas")
                || extracted_src.contains("Charon LLBC to Aeneas pure Lean 4 backend"))
        {
            report.findings.push(format!(
                "mislabelled-tier-e2-claims-aeneas-extraction:{}",
                kernel.id
            ));
        }
    }

    // 6. Audit Rust source files inside workspace `src/` and matched kernel rust_sources for zero unsafe blocks.
    let mut rs_files_set = BTreeSet::new();
    let src_dir = lean_dir.join("src");
    if src_dir.is_dir() {
        let mut ws_rs = Vec::new();
        collect_files_with_ext(&src_dir, "rs", &mut ws_rs);
        for rs in ws_rs {
            rs_files_set.insert(rs);
        }
    }
    for kernel in &matched_kernels {
        if let Ok(rs_path) = resolve_safe_relative(&repo_root, &kernel.rust_source) {
            if rs_path.is_file() {
                rs_files_set.insert(rs_path);
            }
        }
    }
    for rs in &rs_files_set {
        if let Ok(src) = fs::read_to_string(rs) {
            let u = count_rust_unsafe_tokens(&src);
            if u > 0 {
                report.rust_unsafe_blocks += u;
                report.findings.push(format!(
                    "rust-unsafe-block:{}",
                    rs.strip_prefix(&repo_root).unwrap_or(rs).display()
                ));
            }
        }
    }

    // 7. Execute strict live `lake build` and `#print axioms` unconditionally (`DENY on miss`).
    let mut target_modules: Vec<String> = Vec::new();
    if cfg.boundary.is_some()
        && !cfg
            .boundary
            .as_deref()
            .is_some_and(|b| b.eq_ignore_ascii_case("all"))
        && !matched_kernels.is_empty()
    {
        for kernel in &matched_kernels {
            if let Ok(p) = resolve_safe_relative(&repo_root, &kernel.proof_lean) {
                if let Ok(rel) = p.strip_prefix(lean_dir) {
                    let mod_name = rel
                        .with_extension("")
                        .components()
                        .map(|c| c.as_os_str().to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                        .join(".");
                    if !mod_name.is_empty() && !target_modules.contains(&mod_name) {
                        target_modules.push(mod_name);
                    }
                }
            }
        }
    }
    if declared_theorems.is_empty() {
        report.lake_status = String::from("fail");
        report.findings.push(String::from(
            "lake-verification-refused-empty-theorem-scope",
        ));
    } else {
        match execute_lake_verification_scoped(
            &repo_root,
            lean_dir,
            &target_modules,
            &declared_theorems,
            cfg.lake_bin.as_deref(),
            cfg.lean_bin.as_deref(),
            cfg.timeout_secs,
        ) {
            LakeCheckOutcome::Passed(ax) => {
                report.lake_status = String::from("pass");
                report.theorems_axiom_verified = ax.theorems_verified;
            }
            LakeCheckOutcome::MissingToolchain => {
                report.lake_status = String::from("missing");
                report
                    .findings
                    .push(String::from("lake-toolchain-missing-in-strict-mode"));
            }
            LakeCheckOutcome::Failed { reason, audit } => {
                report.lake_status = String::from("fail");
                report.custom_axiom_count += audit.disallowed_axiom_count;
                report.theorems_axiom_verified = audit.theorems_verified;
                report.findings.push(reason);
            }
        }
    }

    let lake_verified = report.lake_status == "pass"
        && report.theorems_declared > 0
        && report.theorems_axiom_verified == report.theorems_declared;

    report.passed = report.findings.is_empty()
        && lake_verified
        && report.lean_toolchain_pinned == 1
        && (report.extraction_manifest_sha256_match_pct - 100.0).abs() < f64::EPSILON
        && report.sorry_count == 0
        && report.custom_axiom_count == 0
        && report.bypass_count == 0
        && report.rust_unsafe_blocks == 0;

    if report.passed && !verified_admit_theorems.is_empty() {
        report.admit_kernel_theorems_proved = verified_admit_theorems.len();
        report.admit_totality_proved =
            u8::from(verified_admit_theorems.contains("eval_admit_total"));
        report.admit_perm_commutativity_proved =
            u8::from(verified_admit_theorems.contains("eval_admit_perm_commutative"));
        report.admit_deny_on_miss_proved =
            u8::from(verified_admit_theorems.contains("eval_admit_deny_on_miss"));
    }

    if report.passed && !verified_dispatch_theorems.is_empty() {
        report.dispatch_kernel_theorems_proved = verified_dispatch_theorems.len();
        report.write_ahead_invariant_proved = u8::from(
            verified_dispatch_theorems.contains("write_ahead_any_cap_invariant")
                && verified_dispatch_theorems
                    .contains("write_ahead_dock_cap_requires_prior_commit")
                && verified_dispatch_theorems.contains("write_ahead_caw_cap_requires_prior_commit"),
        );
    }

    if report.passed && !verified_gapc_theorems.is_empty() {
        report.gapc_kernel_theorems_proved = verified_gapc_theorems.len();
        report.gapc_byte_determinism_proved =
            u8::from(verified_gapc_theorems.contains("canonical_serialization_determinism"));
        report.gapc_roundtrip_injectivity_proved =
            u8::from(verified_gapc_theorems.contains("canonical_roundtrip_injectivity"));
        report.gapc_monotonic_compose_proved = u8::from(
            verified_gapc_theorems.contains("compose_policies_monotonic")
                && verified_gapc_theorems.contains("compose_policies_assoc")
                && verified_gapc_theorems.contains("compose_policies_comm")
                && verified_gapc_theorems.contains("compose_policies_idempotent"),
        );
    }

    if report.passed && !verified_ucb_sheaf_theorems.is_empty() {
        report.ucb_sheaf_kernel_theorems_proved = verified_ucb_sheaf_theorems.len();
        report.ucb_rollback_atomicity_proved = u8::from(
            verified_ucb_sheaf_theorems.contains("rollback_named_append_ok")
                && verified_ucb_sheaf_theorems.contains("rollback_non_tail_refused")
                && verified_ucb_sheaf_theorems.contains("ucb_rollback_append_restores_exact_state"),
        );
        report.ucb_prefix_recovery_proved = u8::from(
            verified_ucb_sheaf_theorems.contains("ucb_prefix_recovery_always_valid")
                && verified_ucb_sheaf_theorems.contains("ucb_prefix_recovery_length_bounded")
                && verified_ucb_sheaf_theorems
                    .contains("ucb_prefix_recovery_exact_on_corrupt_tail"),
        );
        report.sheaf_gluing_soundness_proved =
            u8::from(verified_ucb_sheaf_theorems.contains("sheaf_gluing_soundness"));
        report.sheaf_refusal_completeness_proved = u8::from(
            verified_ucb_sheaf_theorems.contains("sheaf_refusal_on_disagreeing_overlap")
                && verified_ucb_sheaf_theorems.contains("sheaf_refusal_on_missing_stalk")
                && verified_ucb_sheaf_theorems.contains("sheaf_refusal_on_cyclic_obstruction"),
        );
    }

    report
}

fn write_audit_record(
    path: &Path,
    report: &VerifyReport,
    profile: VerifyProfile,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create audit dir {}: {e}", parent.display()))?;
        }
    }
    let mut f = fs::File::create(path).map_err(|e| format!("create {}: {e}", path.display()))?;
    writeln!(f, "profile: {}", profile.as_str()).map_err(|e| e.to_string())?;
    writeln!(
        f,
        "verdict: {}",
        if report.passed { "allow" } else { "deny" }
    )
    .map_err(|e| e.to_string())?;
    writeln!(f, "lean_toolchain_pinned: {}", report.lean_toolchain_pinned)
        .map_err(|e| e.to_string())?;
    writeln!(
        f,
        "extraction_manifest_sha256_match_pct: {:.1}",
        report.extraction_manifest_sha256_match_pct
    )
    .map_err(|e| e.to_string())?;
    writeln!(f, "sorry_count: {}", report.sorry_count).map_err(|e| e.to_string())?;
    writeln!(f, "custom_axiom_count: {}", report.custom_axiom_count).map_err(|e| e.to_string())?;
    writeln!(f, "rust_unsafe_blocks: {}", report.rust_unsafe_blocks).map_err(|e| e.to_string())?;
    writeln!(f, "lake_status: {}", report.lake_status).map_err(|e| e.to_string())?;
    writeln!(f, "findings_count: {}", report.findings.len()).map_err(|e| e.to_string())?;
    for finding in &report.findings {
        writeln!(f, "finding: {finding}").map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn write_summary_md(
    path: &Path,
    report: &VerifyReport,
    profile: VerifyProfile,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create summary dir {}: {e}", parent.display()))?;
        }
    }
    let mut f = fs::File::create(path).map_err(|e| format!("create {}: {e}", path.display()))?;
    writeln!(f, "## AEP 2.9 Lean 4 Kernel Verification Summary").map_err(|e| e.to_string())?;
    writeln!(f).map_err(|e| e.to_string())?;
    writeln!(f, "| Check | Value |").map_err(|e| e.to_string())?;
    writeln!(f, "|---|---|").map_err(|e| e.to_string())?;
    writeln!(f, "| Profile | `{}` |", profile.as_str()).map_err(|e| e.to_string())?;
    writeln!(
        f,
        "| Verdict | `{}` |",
        if report.passed { "allow" } else { "deny" }
    )
    .map_err(|e| e.to_string())?;
    writeln!(
        f,
        "| Toolchain pinned | `{}` |",
        report.lean_toolchain_pinned
    )
    .map_err(|e| e.to_string())?;
    writeln!(
        f,
        "| Manifest SHA-256 parity | `{:.1} pct` |",
        report.extraction_manifest_sha256_match_pct
    )
    .map_err(|e| e.to_string())?;
    writeln!(f, "| Sorry count | `{}` |", report.sorry_count).map_err(|e| e.to_string())?;
    writeln!(
        f,
        "| Custom axiom count | `{}` |",
        report.custom_axiom_count
    )
    .map_err(|e| e.to_string())?;
    writeln!(f, "| Lake build status | `{}` |", report.lake_status).map_err(|e| e.to_string())?;
    Ok(())
}

fn parse_cli(args: Vec<String>) -> Result<VerifyConfig, (i32, String)> {
    let mut profile = match VerifyProfile::from_env() {
        Ok(p) => p,
        Err(e) => {
            return Err((
                2,
                format!(
                    "aep-lean-verify: unsupported profile {:?}: strict only",
                    e.0
                ),
            ));
        }
    };
    let mut require_lake = true;
    let mut lake_bin = None;
    let mut lean_bin = None;
    let mut timeout_secs = DEFAULT_SUBPROCESS_TIMEOUT_SECS;
    let mut audit_path = None;
    let mut summary_md = None;
    let mut repo_root = None;
    let mut boundary = None;
    let mut print_metrics = false;
    let mut target: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--all" => {
                boundary = Some(String::from("all"));
                print_metrics = true;
                i += 1;
            }
            "--boundary" => {
                let Some(v) = args.get(i + 1) else {
                    return Err((2, String::from("aep-lean-verify: --boundary needs a value")));
                };
                boundary = Some(v.clone());
                i += 2;
            }
            "--profile" => {
                let Some(v) = args.get(i + 1) else {
                    return Err((2, String::from("aep-lean-verify: --profile needs a value")));
                };
                profile = VerifyProfile::parse_name(v).map_err(|e| {
                    (
                        2,
                        format!(
                            "aep-lean-verify: unsupported profile {:?}: strict only",
                            e.0
                        ),
                    )
                })?;
                i += 2;
            }
            "--require-lake" => {
                require_lake = true;
                i += 1;
            }
            "--metrics" => {
                print_metrics = true;
                i += 1;
            }
            "--lake-bin" => {
                let Some(v) = args.get(i + 1) else {
                    return Err((2, String::from("aep-lean-verify: --lake-bin needs a value")));
                };
                lake_bin = Some(PathBuf::from(v));
                i += 2;
            }
            "--lean-bin" => {
                let Some(v) = args.get(i + 1) else {
                    return Err((2, String::from("aep-lean-verify: --lean-bin needs a value")));
                };
                lean_bin = Some(PathBuf::from(v));
                i += 2;
            }
            "--timeout-secs" => {
                let Some(v) = args.get(i + 1) else {
                    return Err((
                        2,
                        String::from("aep-lean-verify: --timeout-secs needs a value"),
                    ));
                };
                timeout_secs = v.parse::<u64>().map_err(|_| {
                    (
                        2,
                        format!("aep-lean-verify: invalid --timeout-secs value {v:?}"),
                    )
                })?;
                i += 2;
            }
            "--repo-root" => {
                let Some(v) = args.get(i + 1) else {
                    return Err((
                        2,
                        String::from("aep-lean-verify: --repo-root needs a value"),
                    ));
                };
                repo_root = Some(PathBuf::from(v));
                i += 2;
            }
            "--audit-path" => {
                let Some(v) = args.get(i + 1) else {
                    return Err((
                        2,
                        String::from("aep-lean-verify: --audit-path needs a value"),
                    ));
                };
                audit_path = Some(PathBuf::from(v));
                i += 2;
            }
            "--summary-md" => {
                let Some(v) = args.get(i + 1) else {
                    return Err((
                        2,
                        String::from("aep-lean-verify: --summary-md needs a value"),
                    ));
                };
                summary_md = Some(PathBuf::from(v));
                i += 2;
            }
            "-h" | "--help" => {
                return Err((
                    0,
                    String::from(
                        "usage: aep-lean-verify [--all] [--boundary NAME] [--profile strict] [--require-lake] [--metrics] [--lake-bin PATH] [--lean-bin PATH] [--repo-root PATH] [--audit-path PATH] [--summary-md PATH] [WORKSPACE_DIR]",
                    ),
                ));
            }
            other if other.starts_with('-') => {
                return Err((2, format!("aep-lean-verify: unknown flag {other}")));
            }
            pos => {
                target = Some(PathBuf::from(pos));
                i += 1;
            }
        }
    }

    Ok(VerifyConfig {
        workspace_dir: target.unwrap_or_else(|| PathBuf::from("AEP-Components/lean")),
        repo_root,
        boundary,
        profile,
        require_lake,
        lake_bin,
        lean_bin,
        timeout_secs,
        audit_path,
        summary_md,
        print_metrics,
    })
}

/// CLI entrypoint returning process exit status (0 on allow, 1 on deny, 2 on usage error).
#[must_use]
pub fn run(args: Vec<String>) -> i32 {
    let cfg = match parse_cli(args) {
        Ok(c) => c,
        Err((code, msg)) => {
            if code == 0 {
                println!("{msg}");
            } else {
                eprintln!("{msg}");
            }
            return code;
        }
    };

    let report = verify_workspace(&cfg);

    if let Some(audit_path) = &cfg.audit_path {
        if let Err(err) = write_audit_record(audit_path, &report, cfg.profile) {
            eprintln!("aep-lean-verify: {err}");
            return 1;
        }
    }
    if let Some(summary_md) = &cfg.summary_md {
        if let Err(err) = write_summary_md(summary_md, &report, cfg.profile) {
            eprintln!("aep-lean-verify: {err}");
            return 1;
        }
    }

    println!(
        "aep-lean-verify: verdict={} boundary={} profile={} lake={} lean_files={} theorems={} findings={}",
        if report.passed { "allow" } else { "deny" },
        report.boundary.as_deref().unwrap_or("all"),
        cfg.profile.as_str(),
        report.lake_status,
        report.lean_files_scanned,
        report.theorems_declared,
        report.findings.len()
    );
    let emit_admit_metrics = cfg
        .boundary
        .as_deref()
        .is_some_and(|b| b.eq_ignore_ascii_case("admit"))
        || report.admit_kernel_theorems_proved > 0;
    let emit_dispatch_metrics = cfg
        .boundary
        .as_deref()
        .is_some_and(|b| b.eq_ignore_ascii_case("dispatch"))
        || report.dispatch_kernel_theorems_proved > 0;
    let emit_gapc_metrics = cfg
        .boundary
        .as_deref()
        .is_some_and(|b| b.eq_ignore_ascii_case("gapc"))
        || report.gapc_kernel_theorems_proved > 0;
    let emit_ucb_sheaf_metrics = cfg.boundary.as_deref().is_some_and(|b| {
        b.eq_ignore_ascii_case("ucb-sheaf")
            || b.eq_ignore_ascii_case("ucb-journal-kernel")
            || b.eq_ignore_ascii_case("admit-sheaf-gluing")
    }) || report.ucb_sheaf_kernel_theorems_proved > 0;
    if cfg.print_metrics
        || emit_admit_metrics
        || emit_dispatch_metrics
        || emit_gapc_metrics
        || emit_ucb_sheaf_metrics
    {
        if cfg.print_metrics {
            println!(
                "METRIC lean_toolchain_pinned={}",
                report.lean_toolchain_pinned
            );
            println!(
                "METRIC extraction_manifest_sha256_match_pct={:.1}",
                report.extraction_manifest_sha256_match_pct
            );
        }
        if emit_admit_metrics {
            println!(
                "METRIC admit_kernel_theorems_proved={}",
                report.admit_kernel_theorems_proved
            );
            println!(
                "METRIC admit_perm_commutativity_proved={}",
                report.admit_perm_commutativity_proved
            );
            println!(
                "METRIC admit_totality_proved={}",
                report.admit_totality_proved
            );
            println!(
                "METRIC admit_deny_on_miss_proved={}",
                report.admit_deny_on_miss_proved
            );
        }
        if emit_dispatch_metrics {
            println!(
                "METRIC write_ahead_invariant_proved={}",
                report.write_ahead_invariant_proved
            );
        }
        if emit_gapc_metrics {
            println!(
                "METRIC gapc_byte_determinism_proved={}",
                report.gapc_byte_determinism_proved
            );
            println!(
                "METRIC gapc_roundtrip_injectivity_proved={}",
                report.gapc_roundtrip_injectivity_proved
            );
            println!(
                "METRIC gapc_monotonic_compose_proved={}",
                report.gapc_monotonic_compose_proved
            );
        }
        if emit_ucb_sheaf_metrics {
            println!(
                "METRIC ucb_rollback_atomicity_proved={}",
                report.ucb_rollback_atomicity_proved
            );
            println!(
                "METRIC ucb_prefix_recovery_proved={}",
                report.ucb_prefix_recovery_proved
            );
            println!(
                "METRIC sheaf_gluing_soundness_proved={}",
                report.sheaf_gluing_soundness_proved
            );
            println!(
                "METRIC sheaf_refusal_completeness_proved={}",
                report.sheaf_refusal_completeness_proved
            );
        }
        println!(
            "METRIC real_print_axioms_verified_theorems={}",
            report.theorems_axiom_verified
        );
        println!("METRIC sorry_count={}", report.sorry_count);
        println!("METRIC custom_axiom_count={}", report.custom_axiom_count);
        println!("METRIC rust_unsafe_blocks={}", report.rust_unsafe_blocks);
    }
    for finding in &report.findings {
        println!("aep-lean-verify: finding {finding}");
    }

    if report.passed {
        0
    } else {
        1
    }
}

#[cfg(test)]
mod unit_tests {
    use super::lake_exec::VerifyProfile;
    use super::manifest::{is_pinned_lean_toolchain, is_valid_sha256, sha256_hex};

    #[test]
    fn lean_toolchain_pin_validation_accepts_semver_and_rejects_floating() {
        assert!(is_pinned_lean_toolchain("leanprover/lean4:v4.38.0-rc2"));
        assert!(is_pinned_lean_toolchain("leanprover/lean4:v4.37.1"));
        assert!(!is_pinned_lean_toolchain("leanprover/lean4:nightly"));
        assert!(!is_pinned_lean_toolchain("leanprover/lean4:stable"));
        assert!(!is_pinned_lean_toolchain(""));
    }

    #[test]
    fn sha256_helpers_and_profiles_are_deterministic() {
        let digest = sha256_hex(b"aep-lean-verify");
        assert!(is_valid_sha256(&digest));
        assert!(!is_valid_sha256("not-a-sha256"));
        assert_eq!(
            VerifyProfile::parse_name("").ok(),
            Some(VerifyProfile::Strict)
        );
        assert_eq!(
            VerifyProfile::parse_name("strict").ok(),
            Some(VerifyProfile::Strict)
        );
        assert!(VerifyProfile::parse_name("warn").is_err());
        assert!(VerifyProfile::parse_name("off").is_err());
        assert!(VerifyProfile::parse_name("bogus").is_err());
    }
}
