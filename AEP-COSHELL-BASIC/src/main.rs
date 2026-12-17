//! COSHELL Basic CLI (`aep-coshell`) for AEP 2.9.
//!
//! ```text
//! aep-coshell spawn        --state <dir> --cell <id> --agent <id> --profile <id> --workspace <dir> [--lane <name>] [--caw-data <dir>] [--var K=V]...
//! aep-coshell exec         --state <dir> --cell <id> [--caw-data <dir>] [--base-node <dir>] [--time-limit <sec>] -- <cmd> [args...]
//! aep-coshell deliver      --state <dir> --cell <id> --artifact <rel-path> --to <dest-path>
//! aep-coshell freeze       --state <dir> --cell <id> --checkpoint <id> --action <path> --diff-sha256 <hex> [--reason <text>] [--ttl <sec>]
//! aep-coshell checkpoint   --state <dir> --cell <id> [--checkpoint <id>]
//! aep-coshell resume       --state <dir> --cell <id> --checkpoint <id> --approval <sig-hex> --diff-sha256 <hex> --ocap-lease <id> --ocap-sig <sig-hex> --ocap-expires <unix>
//! aep-coshell rollback     --state <dir> --cell <id> --checkpoint <id> [--reason <text>] [--timeout <true|false>]
//! aep-coshell status       --state <dir> --cell <id>
//! aep-coshell terminate    --state <dir> --cell <id>
//! aep-coshell audit-verify --state <dir> --cell <id>
//! aep-coshell doctor       --state <dir> [--caw-data <dir>] [--base-node <dir>]
//! ```

use aep_coshell::caw::{
    resolve_base_node_dir, resolve_caw_data_dir, run_doctor, validate_var_name, SignedOcapLease,
};
use aep_coshell::cell::{CellManager, SpawnOptions};
use aep_coshell::hibernate::CoshellHibernator;
use aep_coshell::{CoshellError, Result};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str = "usage:
  aep-coshell spawn            --state <dir> --cell <id> --agent <id> --profile <id> --workspace <dir> [--lane <name>] [--caw-data <dir>] [--var K=V]...
  aep-coshell exec             --state <dir> --cell <id> [--caw-data <dir>] [--base-node <dir>] [--time-limit <sec>] -- <cmd> [args...]
  aep-coshell deliver          --state <dir> --cell <id> --artifact <rel-path> --to <dest-path>
  aep-coshell freeze           --state <dir> --cell <id> --checkpoint <id> --action <path> --diff-sha256 <hex> [--reason <text>] [--ttl <sec>]
  aep-coshell checkpoint       --state <dir> --cell <id> [--checkpoint <id>]
  aep-coshell resume           --state <dir> --cell <id> --checkpoint <id> --approval <sig-hex> --diff-sha256 <hex> --ocap-lease <id> --ocap-sig <sig-hex> --ocap-expires <unix>
  aep-coshell rollback         --state <dir> --cell <id> --checkpoint <id> [--reason <text>] [--timeout <true|false>]
  aep-coshell pause            --state <dir> --cell <id> --checkpoint <id>
  aep-coshell resume-bundle    --state <dir> --cell <id> --checkpoint <id>
  aep-coshell snapshot         --state <dir> --cell <id> --snapshot <id>
  aep-coshell branch           --state <dir> --cell <id> --snapshot <id> --branch <new-cell-id> --workspace <dir> [--caw-data <dir>]
  aep-coshell status           --state <dir> --cell <id>
  aep-coshell terminate        --state <dir> --cell <id>
  aep-coshell audit-verify     --state <dir> --cell <id>
  aep-coshell doctor           --state <dir> [--caw-data <dir>] [--base-node <dir>]";

#[derive(Default)]
struct ParsedArgs {
    values: Vec<(String, String)>,
    vars: Vec<(String, String)>,
    command: Vec<String>,
}

impl ParsedArgs {
    fn parse(args: &[String]) -> Result<Self> {
        let mut out = Self::default();
        let mut i = 0usize;
        while i < args.len() {
            let key = args[i].as_str();
            if key == "--" || key == "--run" {
                out.command = args[i + 1..].to_vec();
                return Ok(out);
            }
            if !key.starts_with("--") {
                return Err(CoshellError::InvalidInput(format!(
                    "unexpected positional argument: {key}"
                )));
            }
            let val = args
                .get(i + 1)
                .ok_or_else(|| CoshellError::InvalidInput(format!("{key} requires a value")))?;
            if key == "--var" {
                let (k, v) = val.split_once('=').ok_or_else(|| {
                    CoshellError::InvalidInput("--var requires NAME=VALUE".into())
                })?;
                validate_var_name(k)?;
                out.vars.push((k.to_string(), v.to_string()));
            } else {
                out.values.push((key.to_string(), val.clone()));
            }
            i += 2;
        }
        Ok(out)
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.values
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    fn require(&self, key: &str) -> Result<&str> {
        self.get(key)
            .ok_or_else(|| CoshellError::InvalidInput(format!("missing required option {key}")))
    }
}

fn run(args: &[String]) -> Result<ExitCode> {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("{USAGE}");
        return Ok(ExitCode::from(64));
    };
    if sub == "--help" || sub == "-h" || sub == "help" {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }

    let parsed = ParsedArgs::parse(&args[1..])?;
    let state_root = PathBuf::from(parsed.require("--state")?);
    let mgr = CellManager::new(&state_root);

    match sub {
        "spawn" => {
            let record = mgr.spawn(SpawnOptions {
                cell_id: parsed.require("--cell")?.to_string(),
                agent_id: parsed.require("--agent")?.to_string(),
                caw_profile: parsed.require("--profile")?.to_string(),
                workspace: PathBuf::from(parsed.require("--workspace")?),
                workspace_lane: parsed.get("--lane").map(ToString::to_string),
                caw_data_dir: parsed.get("--caw-data").map(PathBuf::from),
                caw_vars: parsed.vars,
            })?;
            println!("{}", serde_json::to_string_pretty(&record)?);
            Ok(ExitCode::SUCCESS)
        }
        "exec" => {
            let cell_id = parsed.require("--cell")?;
            let caw_dir = resolve_caw_data_dir(
                &state_root,
                parsed.get("--caw-data").map(std::path::Path::new),
            );
            let base_dir = resolve_base_node_dir(
                &state_root,
                parsed.get("--base-node").map(std::path::Path::new),
            );
            let time_limit = match parsed.get("--time-limit") {
                Some(raw) => {
                    let secs: u64 = raw.parse().map_err(|_| {
                        CoshellError::InvalidInput(format!("invalid --time-limit value: {raw}"))
                    })?;
                    Some(Duration::from_secs(secs))
                }
                None => None,
            };
            let code = mgr.exec(cell_id, &caw_dir, &base_dir, &parsed.command, time_limit)?;
            Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)))
        }
        "deliver" => {
            let receipt = mgr.deliver(
                parsed.require("--cell")?,
                parsed.require("--artifact")?,
                &PathBuf::from(parsed.require("--to")?),
            )?;
            println!("{}", serde_json::to_string_pretty(&receipt)?);
            Ok(ExitCode::SUCCESS)
        }
        "freeze" => {
            let ttl_secs: u64 = match parsed.get("--ttl") {
                Some(raw) => raw.parse().map_err(|_| {
                    CoshellError::InvalidInput(format!("invalid --ttl value: {raw}"))
                })?,
                None => 300,
            };
            let cp = mgr.freeze(
                parsed.require("--cell")?,
                parsed.require("--checkpoint")?,
                parsed.require("--action")?,
                parsed
                    .get("--reason")
                    .unwrap_or("high-risk action halted for ESCALATE approval"),
                parsed.require("--diff-sha256")?,
                ttl_secs,
                None,
            )?;
            println!("{}", serde_json::to_string_pretty(&cp)?);
            Ok(ExitCode::SUCCESS)
        }
        "checkpoint" => {
            let cp = mgr.checkpoint(parsed.require("--cell")?, parsed.get("--checkpoint"))?;
            println!("{}", serde_json::to_string_pretty(&cp)?);
            Ok(ExitCode::SUCCESS)
        }
        "resume" => {
            let expires_raw = parsed.require("--ocap-expires")?;
            let expires_at_unix: u64 = expires_raw.parse().map_err(|_| {
                CoshellError::InvalidInput(format!("invalid --ocap-expires value: {expires_raw}"))
            })?;
            let lease = SignedOcapLease {
                lease_id: parsed.require("--ocap-lease")?.to_string(),
                signature_hex: parsed.require("--ocap-sig")?.to_string(),
                expires_at_unix,
            };
            let record = mgr.resume(
                parsed.require("--cell")?,
                parsed.require("--checkpoint")?,
                parsed.require("--approval")?,
                parsed.require("--diff-sha256")?,
                &lease,
                None,
            )?;
            println!("{}", serde_json::to_string_pretty(&record)?);
            Ok(ExitCode::SUCCESS)
        }
        "rollback" => {
            let timed_out = matches!(parsed.get("--timeout"), Some("true" | "1"));
            let receipt = mgr.rollback(
                parsed.require("--cell")?,
                parsed.require("--checkpoint")?,
                parsed.get("--reason").unwrap_or("operator rollback"),
                timed_out,
                None,
            )?;
            println!("{}", serde_json::to_string_pretty(&receipt)?);
            Ok(ExitCode::SUCCESS)
        }
        "pause" => {
            let hib = CoshellHibernator::new(&mgr);
            let receipt =
                hib.hibernate_cell(parsed.require("--cell")?, parsed.require("--checkpoint")?)?;
            println!("{}", serde_json::to_string_pretty(&receipt)?);
            Ok(ExitCode::SUCCESS)
        }
        "resume-bundle" => {
            let hib = CoshellHibernator::new(&mgr);
            let receipt = hib.resume_hibernated_cell(
                parsed.require("--cell")?,
                parsed.require("--checkpoint")?,
            )?;
            println!("{}", serde_json::to_string_pretty(&receipt)?);
            Ok(ExitCode::SUCCESS)
        }
        "snapshot" => {
            let hib = CoshellHibernator::new(&mgr);
            let manifest =
                hib.snapshot_cell(parsed.require("--cell")?, parsed.require("--snapshot")?)?;
            println!("{}", serde_json::to_string_pretty(&manifest)?);
            Ok(ExitCode::SUCCESS)
        }
        "branch" => {
            let hib = CoshellHibernator::new(&mgr);
            let receipt = hib.branch_cell(
                parsed.require("--cell")?,
                parsed.require("--snapshot")?,
                parsed.require("--branch")?,
                &PathBuf::from(parsed.require("--workspace")?),
                parsed.get("--caw-data").map(std::path::Path::new),
            )?;
            println!("{}", serde_json::to_string_pretty(&receipt)?);
            Ok(ExitCode::SUCCESS)
        }
        "status" => {
            let record = mgr.status(parsed.require("--cell")?)?;
            println!("{}", serde_json::to_string_pretty(&record)?);
            Ok(ExitCode::SUCCESS)
        }
        "terminate" => {
            let record = mgr.terminate(parsed.require("--cell")?)?;
            println!("{}", serde_json::to_string_pretty(&record)?);
            Ok(ExitCode::SUCCESS)
        }
        "audit-verify" => {
            let count = mgr.verify_audit(parsed.require("--cell")?)?;
            println!(
                "{}",
                serde_json::json!({
                    "ok": true,
                    "verified_entries": count
                })
            );
            Ok(ExitCode::SUCCESS)
        }
        "doctor" => {
            let caw_dir = resolve_caw_data_dir(
                &state_root,
                parsed.get("--caw-data").map(std::path::Path::new),
            );
            let base_dir = resolve_base_node_dir(
                &state_root,
                parsed.get("--base-node").map(std::path::Path::new),
            );
            let report = run_doctor(&caw_dir, &base_dir);
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(ExitCode::SUCCESS)
        }
        other => Err(CoshellError::InvalidInput(format!(
            "unknown subcommand: {other}"
        ))),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("aep-coshell error: {err}");
            ExitCode::from(1)
        }
    }
}
