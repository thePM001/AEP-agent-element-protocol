use aep_gap::{
    collect_gap_files, evaluate, is_instruction, parse_gapdsl, project_instruction_to_vgraph,
    read_documents, EvalContext, GapChecker, GapDslValue, VERSION,
};
use gap_schema_profile_v13::{PROFILE, SCHEMA_V13_JSON};
use std::path::PathBuf;
use std::process::ExitCode;

fn parse_env_value(raw: &str) -> GapDslValue {
    if raw == "true" {
        return GapDslValue::Bool(true);
    }
    if raw == "false" {
        return GapDslValue::Bool(false);
    }
    if raw == "null" {
        return GapDslValue::Null;
    }
    if let Ok(i) = raw.parse::<i64>() {
        return GapDslValue::Int(i);
    }
    if let Ok(f) = raw.parse::<f64>() {
        return GapDslValue::Float(f);
    }
    GapDslValue::Str(raw.to_string())
}

fn run_check(args: &[String]) -> ExitCode {
    if args.is_empty() {
        eprintln!("usage: aep-gap check <path>...");
        return ExitCode::from(2);
    }
    let checker = match GapChecker::new() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("aep-gap: {e}");
            return ExitCode::from(2);
        }
    };
    let paths: Vec<PathBuf> = args.iter().map(PathBuf::from).collect();
    let files = match collect_gap_files(&paths) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("aep-gap: {e}");
            return ExitCode::from(2);
        }
    };
    let mut total_instructions = 0usize;
    let mut failed = 0usize;
    for file in &files {
        match checker.check_file(file) {
            Ok(report) => {
                total_instructions += report.instructions.len();
                if report.ok() {
                    println!("ok {} {}", file.display(), report.instructions.join(","));
                } else {
                    failed += 1;
                    for p in &report.problems {
                        match p.document {
                            Some(idx) => {
                                eprintln!("FAIL {} doc[{idx}]: {}", file.display(), p.message)
                            }
                            None => eprintln!("FAIL {}: {}", file.display(), p.message),
                        }
                    }
                }
            }
            Err(e) => {
                failed += 1;
                eprintln!("FAIL {}: {e}", file.display());
            }
        }
    }
    println!(
        "aep-gap check: {} files, {} instructions, {} failed",
        files.len(),
        total_instructions,
        failed
    );
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn run_eval(args: &[String]) -> ExitCode {
    if args.is_empty() {
        eprintln!("usage: aep-gap eval <expr> [--env key=value]...");
        return ExitCode::from(2);
    }
    let expr_src = &args[0];
    let mut ctx = EvalContext::new();
    let mut i = 1usize;
    while i < args.len() {
        if args[i] == "--env" {
            if i + 1 >= args.len() {
                eprintln!("aep-gap eval: --env requires key=value");
                return ExitCode::from(2);
            }
            let pair = &args[i + 1];
            match pair.split_once('=') {
                Some((k, v)) if !k.is_empty() => {
                    ctx.bind(k, parse_env_value(v));
                }
                _ => {
                    eprintln!("aep-gap eval: invalid --env pair '{pair}'");
                    return ExitCode::from(2);
                }
            }
            i += 2;
        } else {
            eprintln!("aep-gap eval: unknown argument '{}'", args[i]);
            return ExitCode::from(2);
        }
    }
    let expr = match parse_gapdsl(expr_src) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("aep-gap eval: {e}");
            return ExitCode::from(1);
        }
    };
    match evaluate(&expr, &ctx) {
        Ok(val) => {
            println!("{val:?}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("aep-gap eval: {e}");
            ExitCode::from(1)
        }
    }
}

fn run_vgraph_project(args: &[String]) -> ExitCode {
    let Some(path) = args.first() else {
        eprintln!("usage: aep-gap vgraph-project <file.gap>");
        return ExitCode::from(2);
    };
    let source = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("aep-gap: failed to read {path}: {e}");
            return ExitCode::from(2);
        }
    };
    let docs = match read_documents(&source) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("aep-gap: {e}");
            return ExitCode::from(1);
        }
    };
    let Some(doc) = docs.into_iter().find(|d| is_instruction(&d.value)) else {
        eprintln!("aep-gap: no GAP v1.3 instruction found in {path}");
        return ExitCode::from(1);
    };
    match project_instruction_to_vgraph(&doc.value) {
        Ok(vgraph) => {
            print!("{vgraph}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("aep-gap: {e}");
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: aep-gap <check|validate|eval|vgraph-project|schema|version> [args...]");
        return ExitCode::from(2);
    }
    match args[0].as_str() {
        "check" | "validate" => run_check(&args[1..]),
        "eval" => run_eval(&args[1..]),
        "vgraph-project" => run_vgraph_project(&args[1..]),
        "schema" => {
            println!("{SCHEMA_V13_JSON}");
            ExitCode::SUCCESS
        }
        "version" | "--version" => {
            println!(
                "aep-gap {VERSION} (profile {} {})",
                gap_schema_profile_v13::VERSION,
                PROFILE
            );
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("aep-gap: unknown subcommand '{other}'");
            ExitCode::from(2)
        }
    }
}
