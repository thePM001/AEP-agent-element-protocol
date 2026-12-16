use aep_scanners::{
    admit_rule_count, classes, format_static_text_report, rule_table_loaded, scan_path_static,
    scan_result_to_sarif_v210, static_packs_loaded, static_report_to_sarif_v210, static_rule_count,
    FailOnThreshold, ScanPolicy, ScannerPipeline, Severity, StaticPack, StaticScanConfig,
};
use clap::{Parser, Subcommand, ValueEnum};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Clone, Copy, Debug, ValueEnum)]
enum OutputFormat {
    Json,
    Sarif,
    Text,
}

#[derive(Parser)]
#[command(
    name = "aep-scanners",
    about = "AEP 2.9 linear-time runtime and static AI-safety content scanner CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan stdin and emit JSON, text or SARIF 2.1.0 output.
    Scan {
        /// Profile: envelope, ucb or all.
        #[arg(long, default_value = "envelope")]
        profile: String,
        /// Override maximum input byte ceiling.
        #[arg(long)]
        max_bytes: Option<usize>,
        /// Additive custom case-insensitive needles.
        #[arg(long)]
        needle: Vec<String>,
        /// Output format: json, sarif or text.
        #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
        output: OutputFormat,
        /// Failure threshold: hard (error), soft (warning) or none.
        #[arg(long, default_value = "hard")]
        fail_on: String,
    },
    /// Scan a repository or file using pure-Rust static AI-safety rule packs (model, llmio, agent, iac).
    #[command(visible_alias = "static-scan")]
    RepoScan {
        /// Repository directory or single file to scan.
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Comma-separated static rule packs to enable (model,llmio,agent,iac).
        #[arg(long, default_value = "model,llmio,agent,iac")]
        packs: String,
        /// Output format: text, json or sarif (SARIF 2.1.0).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        output: OutputFormat,
        /// Restrict scanning to git-modified or untracked files under <path>.
        #[arg(long, default_value_t = false)]
        changed_only: bool,
        /// Optional git base ref for --changed-only diff computation (e.g. HEAD~1 or main).
        #[arg(long)]
        base_ref: Option<String>,
        /// Severity threshold that triggers exit code 1: hard (error), soft (warning) or none.
        #[arg(long, default_value = "hard")]
        fail_on: String,
        /// Optional file path to write the rendered report.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify the embedded scan-rule-table.json and static AI-safety packs load and compile cleanly.
    CheckRules,
    /// Evaluate scan latency across a JSON corpus file.
    EvalLatency {
        #[arg(long)]
        corpus: PathBuf,
        #[arg(long, default_value_t = 5)]
        max_ms: u64,
    },
}

#[derive(Deserialize)]
struct CorpusEntry {
    id: String,
    input: String,
}

fn build_policy(profile: &str, max_bytes: Option<usize>, needles: Vec<String>) -> ScanPolicy {
    let mut policy = match profile {
        "ucb" => ScanPolicy::ucb_perimeter(),
        "all" => ScanPolicy::all_classes(),
        _ => ScanPolicy::default_envelope(),
    };
    if let Some(limit) = max_bytes {
        policy = policy.with_max_input_bytes(limit);
    }
    if !needles.is_empty() {
        policy = policy.with_custom_needles(needles);
    }
    policy
}

fn parse_packs_csv(raw: &str) -> Result<BTreeSet<StaticPack>, String> {
    let mut out = BTreeSet::new();
    for item in raw.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.eq_ignore_ascii_case("all") {
            for p in StaticPack::ALL {
                out.insert(p);
            }
            continue;
        }
        match StaticPack::parse_name(trimmed) {
            Some(pack) => {
                out.insert(pack);
            }
            None => {
                return Err(format!(
                    "unknown static pack '{trimmed}' (expected model, llmio, agent, iac or all)"
                ));
            }
        }
    }
    if out.is_empty() {
        return Err("at least one static rule pack must be enabled".to_string());
    }
    Ok(out)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Scan {
            profile,
            max_bytes,
            needle,
            output,
            fail_on,
        } => {
            let Some(threshold) = FailOnThreshold::parse_name(&fail_on) else {
                eprintln!("invalid --fail-on value '{fail_on}' (expected hard, soft or none)");
                return ExitCode::from(2);
            };
            let mut input = String::new();
            if io::stdin().read_to_string(&mut input).is_err() {
                eprintln!("failed to read stdin");
                return ExitCode::from(2);
            }
            let pipeline = ScannerPipeline::new(build_policy(&profile, max_bytes, needle));
            let result = pipeline.scan(&input);
            let hard_count = result
                .findings
                .iter()
                .filter(|f| f.severity == Severity::Hard)
                .count();
            let soft_count = result
                .findings
                .iter()
                .filter(|f| f.severity == Severity::Soft)
                .count();
            let blocked = threshold.blocks(hard_count, soft_count);

            let rendered = match output {
                OutputFormat::Json => serde_json::to_string(&result),
                OutputFormat::Sarif => {
                    let sarif = scan_result_to_sarif_v210(&result, "stdin");
                    serde_json::to_string_pretty(&sarif)
                }
                OutputFormat::Text => Ok(format!(
                    "aep-scanners runtime scan: hard={hard_count} soft={soft_count} verdict={}",
                    if blocked { "DENY" } else { "ALLOW" }
                )),
            };
            match rendered {
                Ok(text) => {
                    println!("{text}");
                    if blocked {
                        ExitCode::from(1)
                    } else {
                        ExitCode::SUCCESS
                    }
                }
                Err(e) => {
                    eprintln!("serialization failed: {e}");
                    ExitCode::from(2)
                }
            }
        }
        Commands::RepoScan {
            path,
            packs,
            output,
            changed_only,
            base_ref,
            fail_on,
            out,
        } => {
            let parsed_packs = match parse_packs_csv(&packs) {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::from(2);
                }
            };
            let Some(threshold) = FailOnThreshold::parse_name(&fail_on) else {
                eprintln!(
                    "error: invalid --fail-on value '{fail_on}' (expected hard, soft or none)"
                );
                return ExitCode::from(2);
            };
            let cfg = StaticScanConfig {
                packs: parsed_packs,
                fail_on: threshold,
                changed_only,
                base_ref,
                ..StaticScanConfig::default()
            };
            let report = match scan_path_static(&path, &cfg) {
                Ok(r) => r,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::from(2);
                }
            };
            let rendered = match output {
                OutputFormat::Json => serde_json::to_string_pretty(&report),
                OutputFormat::Sarif => {
                    let sarif = static_report_to_sarif_v210(&report);
                    serde_json::to_string_pretty(&sarif)
                }
                OutputFormat::Text => Ok(format_static_text_report(&report)),
            };
            match rendered {
                Ok(text) => {
                    if let Some(out_path) = out {
                        if let Err(err) = fs::write(&out_path, &text) {
                            eprintln!("failed to write {}: {err}", out_path.display());
                            return ExitCode::from(2);
                        }
                    }
                    println!("{text}");
                    if report.blocked {
                        ExitCode::from(1)
                    } else {
                        ExitCode::SUCCESS
                    }
                }
                Err(err) => {
                    eprintln!("report serialization failed: {err}");
                    ExitCode::from(2)
                }
            }
        }
        Commands::CheckRules => {
            if !rule_table_loaded() || !static_packs_loaded() {
                eprintln!("rule table or static AI-safety packs failed to load");
                return ExitCode::from(1);
            }
            let count = admit_rule_count();
            let static_count = static_rule_count();
            let class_list: Vec<&str> = classes().into_iter().collect();
            let pack_list: Vec<&str> = StaticPack::ALL.iter().map(|p| p.as_str()).collect();
            println!(
                "{{\"loaded\":true,\"rules\":{count},\"classes\":{},\"static_packs_loaded\":true,\"static_rules\":{static_count},\"static_packs\":{}}}",
                serde_json::to_string(&class_list).unwrap_or_else(|_| String::from("[]")),
                serde_json::to_string(&pack_list).unwrap_or_else(|_| String::from("[]"))
            );
            ExitCode::SUCCESS
        }
        Commands::EvalLatency { corpus, max_ms } => {
            let Ok(raw) = fs::read_to_string(&corpus) else {
                eprintln!("unable to read corpus {}", corpus.display());
                return ExitCode::from(2);
            };
            let Ok(entries) = serde_json::from_str::<Vec<CorpusEntry>>(&raw) else {
                eprintln!("invalid JSON corpus {}", corpus.display());
                return ExitCode::from(2);
            };
            let pipeline = ScannerPipeline::default_envelope();
            let max_us = max_ms.saturating_mul(1000);
            let mut worst_us = 0u64;
            let mut failed = 0usize;
            for entry in &entries {
                let res = pipeline.scan(&entry.input);
                if res.scan_duration_us > worst_us {
                    worst_us = res.scan_duration_us;
                }
                if res.scan_duration_us > max_us {
                    eprintln!(
                        "latency ceiling exceeded for {}: {} us > {} us",
                        entry.id, res.scan_duration_us, max_us
                    );
                    failed += 1;
                }
            }
            println!(
                "{{\"entries\":{},\"worst_us\":{worst_us},\"max_us\":{max_us},\"failed\":{failed}}}",
                entries.len()
            );
            if failed > 0 {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
    }
}
