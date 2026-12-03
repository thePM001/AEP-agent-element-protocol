//! CLI entrypoint for validating AEP WebAssembly components and executing the
//! native-vs-Wasmtime byte-for-byte differential verification suite.

use aep_wasm_differential::admit_diff::run_admit_differential;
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

fn run_cli() -> Result<String, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        return Err(
            "usage: aep-wasm-differential <validate|run> --admit <wasm> --ucm <wasm> [--repo-root <dir>]"
                .into(),
        );
    };
    let rest = &args[1..];
    let admit_path = parse_flag(rest, "--admit")?;
    let ucm_path = parse_flag(rest, "--ucm")?;

    let engine = create_deterministic_engine().map_err(|e| e.to_string())?;
    let (admit_comp, admit_info) =
        load_and_validate_component(&engine, ComponentKind::Admit, &admit_path)
            .map_err(|e| e.to_string())?;
    let (ucm_comp, ucm_info) = load_and_validate_component(&engine, ComponentKind::Ucm, &ucm_path)
        .map_err(|e| e.to_string())?;
    let refused_forbidden = prove_strict_allowlist_refusals(&engine).map_err(|e| e.to_string())?;

    match cmd {
        "validate" => {
            let out = json!({
                "status": "pass",
                "mode": "validate",
                "admit": admit_info,
                "ucm": ucm_info,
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
            let out = json!({
                "status": "pass",
                "mode": "differential",
                "admit_component": admit_info,
                "ucm_component": ucm_info,
                "forbidden_imports_refused": refused_forbidden,
                "admit_differential": admit_report,
                "ucm_differential": ucm_report,
                "total_differential_cases": admit_report.total_cases + ucm_report.total_cases,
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
