//! Entry point for the `aep-weight-mini` CLI binary.
//! Exposes probe, propose, evaluate, commit, rollback and inspect subcommands.

#![forbid(unsafe_code)]

use aep_weight_reprogram_mini::cli::{run_cli, MiniCli};
use clap::Parser;
use std::process::ExitCode;

fn main() -> ExitCode {
    let cli = MiniCli::parse();
    match run_cli(cli) {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}
