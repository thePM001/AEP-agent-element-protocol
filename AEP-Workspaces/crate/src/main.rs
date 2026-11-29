//! `aep-workspace` CLI: default generic AEP Workspaces orchestrator.

use aep_workspaces::check::check_topology;
use aep_workspaces::init::{init_topology, InitTemplate};
use aep_workspaces::ledger::{list_records, read_and_verify_ledger};
use aep_workspaces::manifest::load_topology;
use aep_workspaces::orchestrator::{
    close_work, diff_work, exec_work, open_work, promote_work, scan_work, verify_work, OpenRequest,
    RunnerBins, SystemRunner,
};
use clap::{Parser, Subcommand, ValueEnum};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "aep-workspace",
    about = "Default generic AEP Workspaces CLI harmonized with aep-ede, aep-caw and aep-base-node"
)]
struct Cli {
    /// Path to the workspace topology directory containing aep-workspaces.gap.
    #[arg(long, default_value = ".")]
    root: PathBuf,
    /// Path or binary name for aep-ede.
    #[arg(long, default_value = "aep-ede")]
    ede_bin: String,
    /// Path or binary name for aep-caw.
    #[arg(long, default_value = "aep-caw")]
    caw_bin: String,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum TemplateArg {
    Default,
    MultiWorkspace,
}

#[derive(Subcommand)]
enum Cmd {
    /// Scaffold a fresh AEP Workspaces topology directory.
    Init {
        /// Destination directory.
        dir: PathBuf,
        /// Starter template to generate.
        #[arg(long, value_enum, default_value_t = TemplateArg::Default)]
        template: TemplateArg,
    },
    /// Validate topology, workspace manifests, wrap coverage and CAW profiles.
    Check {
        /// Also verify host files, Base Node dock socket and aep-caw doctor.
        #[arg(long)]
        live: bool,
    },
    /// List configured workspaces, lanes, repositories and active paired sessions.
    List,
    /// Open an EDE draft outside the sandbox and pair it with a CAW gVisor session.
    Open {
        /// Workspace identifier.
        workspace: String,
        /// Owned repository (owner/name).
        repo: String,
        /// Base git branch.
        #[arg(default_value = "main")]
        branch: String,
        /// Lane inside the workspace.
        #[arg(long, default_value = "dev")]
        lane: String,
        /// Registered agent identifier.
        #[arg(long)]
        agent: String,
    },
    /// Run a command inside the paired CAW gVisor sandbox.
    Exec {
        /// Work session identifier (wks-...).
        work_id: String,
        /// Optional time limit in seconds (capped by lane time_limit_secs).
        #[arg(long)]
        time_limit: Option<u64>,
        /// Command and arguments to run inside the CAW sandbox.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        command: Vec<String>,
    },
    /// Show the EDE diff for a paired work session.
    Diff { work_id: String },
    /// Run aep-ede scan outside the sandbox and record the scan id.
    Scan { work_id: String },
    /// Run declared lane verify_commands inside the paired CAW and bind the green tree digest.
    Verify { work_id: String },
    /// Promote a scanned and verified work session through aep-ede promote.
    Promote {
        work_id: String,
        /// Commit or pull request message.
        #[arg(short = 'm', long)]
        message: String,
    },
    /// Expire an unpromoted draft and close the paired work session.
    Close { work_id: String },
    /// Verify the SHA-256 hash chain of workspace-ledger.jsonl.
    LedgerCheck,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let runner = SystemRunner;
    let bins = RunnerBins {
        ede_bin: cli.ede_bin,
        caw_bin: cli.caw_bin,
    };

    match run(cli.cmd, &cli.root, &runner, &bins) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("aep-workspace error: {err}");
            ExitCode::from(1)
        }
    }
}

fn run(
    cmd: Cmd,
    root: &Path,
    runner: &SystemRunner,
    bins: &RunnerBins,
) -> aep_workspaces::Result<ExitCode> {
    match cmd {
        Cmd::Init { dir, template } => {
            let tpl = match template {
                TemplateArg::Default => InitTemplate::Default,
                TemplateArg::MultiWorkspace => InitTemplate::MultiWorkspace,
            };
            let files = init_topology(&dir, tpl)?;
            println!(
                "initialized AEP Workspaces at {} ({} file(s))",
                dir.display(),
                files.len()
            );
            for f in files {
                println!("  {f}");
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Check { live } => {
            let report = check_topology(root, live, runner, &bins.caw_bin)?;
            for item in &report.checks {
                let tag = if item.passed { "PASS" } else { "FAIL" };
                println!("[{tag}] {}: {}", item.name, item.detail);
            }
            if report.passed {
                println!(
                    "aep-workspace check: PASS ({} workspace(s))",
                    report.workspaces
                );
                Ok(ExitCode::SUCCESS)
            } else {
                for f in &report.findings {
                    eprintln!("finding: {f}");
                }
                Ok(ExitCode::from(1))
            }
        }
        Cmd::List => {
            let loaded = load_topology(root)?;
            println!("workspaces ({}):", loaded.workspaces.len());
            for (ws_id, (_, ws)) in &loaded.workspaces {
                let lanes: Vec<&str> = ws.lanes.keys().map(String::as_str).collect();
                println!(
                    "  {ws_id} | repos={} | lanes={} | role={}",
                    ws.repositories.join(","),
                    lanes.join(","),
                    ws.role
                );
            }
            let records = list_records(Path::new(&loaded.topology.ledger_dir))?;
            println!("sessions ({}):", records.len());
            for r in records {
                println!(
                    "  {} | ws={} lane={} repo={} state={:?} draft={} caw={}",
                    r.work_id,
                    r.workspace_id,
                    r.lane,
                    r.repository,
                    r.state,
                    r.ede_draft_id,
                    r.caw_session_id
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Open {
            workspace,
            repo,
            branch,
            lane,
            agent,
        } => {
            let rec = open_work(
                root,
                &OpenRequest {
                    workspace_id: &workspace,
                    repository: &repo,
                    branch: &branch,
                    lane: &lane,
                    agent_id: &agent,
                },
                runner,
                bins,
            )?;
            println!("work_id: {}", rec.work_id);
            println!("ede_draft_id: {}", rec.ede_draft_id);
            println!("caw_session_id: {}", rec.caw_session_id);
            println!("tree_path: {}", rec.tree_path);
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Exec {
            work_id,
            time_limit,
            command,
        } => {
            let out = exec_work(root, &work_id, time_limit, &command, runner, bins)?;
            print!("{}", out.stdout);
            eprint!("{}", out.stderr);
            let code = u8::try_from(out.exit_code).unwrap_or(1);
            Ok(ExitCode::from(code))
        }
        Cmd::Diff { work_id } => {
            let out = diff_work(root, &work_id, runner, bins)?;
            print!("{}", out.stdout);
            eprint!("{}", out.stderr);
            let code = u8::try_from(out.exit_code).unwrap_or(1);
            Ok(ExitCode::from(code))
        }
        Cmd::Scan { work_id } => {
            let rec = scan_work(root, &work_id, runner, bins)?;
            println!("work_id: {}", rec.work_id);
            println!("scan_id: {}", rec.last_scan_id.as_deref().unwrap_or("none"));
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Verify { work_id } => {
            let out = verify_work(root, &work_id, runner, bins)?;
            println!("work_id: {}", out.work_id);
            println!("tree_digest: {}", out.tree_digest);
            println!("commands_passed: {}", out.commands_passed);
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Promote { work_id, message } => {
            let rec = promote_work(root, &work_id, &message, runner, bins)?;
            println!("work_id: {}", rec.work_id);
            println!(
                "commit: {}",
                rec.promote_commit.as_deref().unwrap_or("promoted")
            );
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Close { work_id } => {
            let rec = close_work(root, &work_id, runner, bins)?;
            println!("work_id: {} state={:?}", rec.work_id, rec.state);
            Ok(ExitCode::SUCCESS)
        }
        Cmd::LedgerCheck => {
            let loaded = load_topology(root)?;
            let entries = read_and_verify_ledger(Path::new(&loaded.topology.ledger_dir))?;
            println!("workspace ledger ok: {} entry(s) verified", entries.len());
            Ok(ExitCode::SUCCESS)
        }
    }
}
