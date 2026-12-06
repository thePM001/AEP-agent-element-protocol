//! CLI entrypoint for validating all five AEP WebAssembly kernel components and executing
//! the native-vs-Wasmtime byte-for-byte differential verification suite.

use aep_wasm_differential::admit_diff::run_admit_differential;
use aep_wasm_differential::evidence_ledger_diff::{
    emit_browser_fixtures, run_evidence_ledger_differential,
};
use aep_wasm_differential::extra_diff::{
    run_envelope_differential, run_lattice_differential, run_policy_differential, ExtraDiffReport,
};
use aep_wasm_differential::ucm_diff::run_ucm_differential;
use aep_wasm_differential::{
    create_deterministic_engine, load_and_validate_component, prove_strict_allowlist_refusals,
    ComponentKind,
};
use serde_json::json;
use std::path::PathBuf;
use std::process::ExitCode;

fn parse_flag(args: &[String], name: &str) -> Result<PathBuf, String> {
    let mut i = 0;
    while i + 1 < args.len() {
        if args[i] == name {
            return Ok(PathBuf::from(&args[i + 1]));
        }
        i += 1;
    }
    Err(format!("missing required argument {name}"))
}

fn parse_optional_flag(args: &[String], name: &str) -> Option<PathBuf> {
    let mut i = 0;
    while i + 1 < args.len() {
        if args[i] == name {
            return Some(PathBuf::from(&args[i + 1]));
        }
        i += 1;
    }
    None
}

fn run_cli() -> Result<String, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        return Err(
            "usage: aep-wasm-differential <validate|run> --admit <wasm> --ucm <wasm> [--envelope <wasm>] [--policy <wasm>] [--lattice <wasm>] [--repo-root <dir>]"
                .into(),
        );
    };
    let rest = &args[1..];
    if cmd == "emit-browser-fixtures" {
        let out_path = parse_flag(rest, "--out")?;
        return emit_browser_fixtures(&out_path).map_err(|e| e.to_string());
    }
    let admit_path = parse_flag(rest, "--admit")?;
    let ucm_path = parse_flag(rest, "--ucm")?;
    let envelope_path = parse_optional_flag(rest, "--envelope");
    let policy_path = parse_optional_flag(rest, "--policy");
    let lattice_path = parse_optional_flag(rest, "--lattice");
    let evidence_ledger_path = parse_optional_flag(rest, "--evidence-ledger");

    let engine = create_deterministic_engine().map_err(|e| e.to_string())?;
    let (admit_comp, admit_info) =
        load_and_validate_component(&engine, ComponentKind::Admit, &admit_path)
            .map_err(|e| e.to_string())?;
    let (ucm_comp, ucm_info) = load_and_validate_component(&engine, ComponentKind::Ucm, &ucm_path)
        .map_err(|e| e.to_string())?;
    let envelope_loaded = match envelope_path {
        Some(p) => Some(
            load_and_validate_component(&engine, ComponentKind::Envelope, &p)
                .map_err(|e| e.to_string())?,
        ),
        None => None,
    };
    let policy_loaded = match policy_path {
        Some(p) => Some(
            load_and_validate_component(&engine, ComponentKind::Policy, &p)
                .map_err(|e| e.to_string())?,
        ),
        None => None,
    };
    let lattice_loaded = match lattice_path {
        Some(p) => Some(
            load_and_validate_component(&engine, ComponentKind::Lattice, &p)
                .map_err(|e| e.to_string())?,
        ),
        None => None,
    };
    let evidence_ledger_loaded = match evidence_ledger_path {
        Some(p) => Some(
            load_and_validate_component(&engine, ComponentKind::EvidenceLedger, &p)
                .map_err(|e| e.to_string())?,
        ),
        None => None,
    };
    let refused_forbidden = prove_strict_allowlist_refusals(&engine).map_err(|e| e.to_string())?;

    match cmd {
        "validate" => {
            let out = json!({
                "status": "pass",
                "mode": "validate",
                "admit": admit_info,
                "envelope": envelope_loaded.as_ref().map(|(_, i)| i),
                "policy": policy_loaded.as_ref().map(|(_, i)| i),
                "ucm": ucm_info,
                "lattice": lattice_loaded.as_ref().map(|(_, i)| i),
                "evidence_ledger": evidence_ledger_loaded.as_ref().map(|(_, i)| i),
                "forbidden_imports_refused": refused_forbidden,
            });
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())
        }
        "run" => {
            let repo_root = parse_flag(rest, "--repo-root").unwrap_or_else(|_| PathBuf::from("."));
            let admit_report = run_admit_differential(&engine, &admit_comp, &repo_root)
                .map_err(|e| e.to_string())?;
            let ucm_report =
                run_ucm_differential(&engine, &ucm_comp, &repo_root).map_err(|e| e.to_string())?;
            let envelope_cases = match &envelope_loaded {
                Some((comp, _)) => run_envelope_differential(&engine, comp, &repo_root)
                    .map_err(|e| e.to_string())?,
                None => 0,
            };
            let (policy_gap_cases, policy_dynaep_cases) = match &policy_loaded {
                Some((comp, _)) => {
                    run_policy_differential(&engine, comp, &repo_root).map_err(|e| e.to_string())?
                }
                None => (0, 0),
            };
            let lattice_cases = match &lattice_loaded {
                Some((comp, _)) => {
                    run_lattice_differential(&engine, comp).map_err(|e| e.to_string())?
                }
                None => 0,
            };
            let evidence_ledger_cases = match &evidence_ledger_loaded {
                Some((comp, _)) => {
                    run_evidence_ledger_differential(&engine, comp).map_err(|e| e.to_string())?
                }
                None => 0,
            };
            let extra_report = ExtraDiffReport {
                envelope_cases,
                policy_gap_cases,
                policy_dynaep_cases,
                lattice_cases,
                total_cases: envelope_cases
                    + policy_gap_cases
                    + policy_dynaep_cases
                    + lattice_cases,
            };
            let out = json!({
                "status": "pass",
                "mode": "differential",
                "admit_component": admit_info,
                "envelope_component": envelope_loaded.as_ref().map(|(_, i)| i),
                "policy_component": policy_loaded.as_ref().map(|(_, i)| i),
                "ucm_component": ucm_info,
                "lattice_component": lattice_loaded.as_ref().map(|(_, i)| i),
                "evidence_ledger_component": evidence_ledger_loaded.as_ref().map(|(_, i)| i),
                "forbidden_imports_refused": refused_forbidden,
                "admit_differential": admit_report,
                "ucm_differential": ucm_report,
                "extra_differential": extra_report,
                "evidence_ledger_cases": evidence_ledger_cases,
                "total_differential_cases": admit_report.total_cases + ucm_report.total_cases + extra_report.total_cases + evidence_ledger_cases,
            });
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())
        }
        other => Err(format!(
            "unknown command `{other}` (expected validate or run)"
        )),
    }
}

fn main() -> ExitCode {
    match run_cli() {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
