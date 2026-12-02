use aep_scanners::{admit_rule_count, classes, rule_table_loaded, ScanPolicy, ScannerPipeline};
use clap::{Parser, Subcommand};
use serde::Deserialize;
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "aep-scanners",
    about = "AEP 2.9 linear-time content scanner CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan stdin and emit JSON ScanResult.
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
    },
    /// Verify the embedded scan-rule-table.json loads and compiles cleanly.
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

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Scan {
            profile,
            max_bytes,
            needle,
        } => {
            let mut input = String::new();
            if io::stdin().read_to_string(&mut input).is_err() {
                eprintln!("failed to read stdin");
                return ExitCode::from(2);
            }
            let pipeline = ScannerPipeline::new(build_policy(&profile, max_bytes, needle));
            let result = pipeline.scan(&input);
            match serde_json::to_string(&result) {
                Ok(json) => {
                    println!("{json}");
                    if result.hard_blocked {
                        ExitCode::from(1)
                    } else {
                        ExitCode::SUCCESS
                    }
                }
                Err(e) => {
                    eprintln!("json serialization failed: {e}");
                    ExitCode::from(2)
                }
            }
        }
        Commands::CheckRules => {
            if !rule_table_loaded() {
                eprintln!("rule table failed to load");
                return ExitCode::from(1);
            }
            let count = admit_rule_count();
            let class_list: Vec<&str> = classes().into_iter().collect();
            println!(
                "{{\"loaded\":true,\"rules\":{count},\"classes\":{}}}",
                serde_json::to_string(&class_list).unwrap_or_else(|_| String::from("[]"))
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
