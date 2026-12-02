use aep_envelope::{admit, load_lattice_file, plan_apply, EnvelopeAction, Snapshot, CORE_WALL_IDS};
use aep_evaluation_chain::{project_from_admit, step_for_wall_id, STEP_NAMES};
use clap::{Parser, Subcommand};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "aep-envelope",
    about = "AEP 2.9 Unified Validation Envelope CLI"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Evaluate one JSON {action, snapshot} request on stdin and emit {result, apply}.
    Admit,
    /// Load and validate a YAML or GAP action lattice file.
    ValidateLattice { path: PathBuf },
    /// Print the 15 canonical core walls and their evaluation-chain step projections.
    InspectWalls,
    /// Evaluate one JSON {action, snapshot} request on stdin and print structured deny diagnostics.
    ExplainDeny,
    /// Evaluate one JSON {action, snapshot} request on stdin and project the 15-row evaluation-chain ledger.
    ProjectChain,
}

#[derive(serde::Deserialize)]
struct AdmitRequest {
    action: EnvelopeAction,
    snapshot: Snapshot,
}

#[derive(serde::Serialize)]
struct AdmitResponse {
    result: aep_envelope::AdmitResult,
    apply: aep_envelope::ApplyPlan,
}

#[derive(serde::Serialize)]
struct WallInspectionRow {
    wall_id: &'static str,
    chain_step: usize,
    chain_name: &'static str,
}

#[derive(serde::Serialize)]
struct LatticeValidationReport {
    ok: bool,
    nodes: usize,
    actions: Vec<String>,
}

#[derive(serde::Serialize)]
struct DenyExplanation {
    allow: bool,
    closed_count: usize,
    closed_walls: Vec<aep_envelope::AdmitWall>,
    evaluation_chain: aep_evaluation_chain::MeetResult,
}

/// Failure of one CLI run. Each one exits 1 with no Admit answer on stdout.
#[derive(Debug, thiserror::Error)]
enum CliError {
    #[error("stdin read failed: {0}")]
    Stdin(#[from] std::io::Error),
    #[error("admit request is not valid JSON: {0}")]
    Request(serde_json::Error),
    #[error("admit response could not be written as JSON: {0}")]
    Response(serde_json::Error),
    #[error("lattice validation failed: {0}")]
    Lattice(#[from] aep_envelope::EnvelopeError),
}

fn admit_from_text(buf: &str) -> Result<String, CliError> {
    let req: AdmitRequest = serde_json::from_str(buf).map_err(CliError::Request)?;
    let result = admit(&req.action, &req.snapshot);
    let apply = plan_apply(&result, &req.snapshot);
    let out = AdmitResponse { result, apply };
    serde_json::to_string(&out).map_err(CliError::Response)
}

fn inspect_walls_json() -> Result<String, CliError> {
    let rows: Vec<WallInspectionRow> = CORE_WALL_IDS
        .iter()
        .map(|&wall_id| {
            let step = step_for_wall_id(wall_id);
            WallInspectionRow {
                wall_id,
                chain_step: step,
                chain_name: STEP_NAMES[step],
            }
        })
        .collect();
    serde_json::to_string(&rows).map_err(CliError::Response)
}

fn explain_deny_from_text(buf: &str) -> Result<String, CliError> {
    let req: AdmitRequest = serde_json::from_str(buf).map_err(CliError::Request)?;
    let result = admit(&req.action, &req.snapshot);
    let chain = project_from_admit(&result);
    let out = DenyExplanation {
        allow: result.allow,
        closed_count: result.closed.len(),
        closed_walls: result.closed,
        evaluation_chain: chain,
    };
    serde_json::to_string(&out).map_err(CliError::Response)
}

fn project_chain_from_text(buf: &str) -> Result<String, CliError> {
    let req: AdmitRequest = serde_json::from_str(buf).map_err(CliError::Request)?;
    let result = admit(&req.action, &req.snapshot);
    let chain = project_from_admit(&result);
    serde_json::to_string(&chain).map_err(CliError::Response)
}

fn validate_lattice_path(path: &Path) -> Result<String, CliError> {
    let nodes = load_lattice_file(path)?;
    let mut actions: Vec<String> = nodes.keys().cloned().collect();
    actions.sort();
    let report = LatticeValidationReport {
        ok: true,
        nodes: actions.len(),
        actions,
    };
    serde_json::to_string(&report).map_err(CliError::Response)
}

fn read_stdin() -> Result<String, CliError> {
    let mut buf = String::new();
    std::io::stdin().read_to_string(&mut buf)?;
    Ok(buf)
}

fn run(cmd: Cmd) -> Result<String, CliError> {
    match cmd {
        Cmd::Admit => admit_from_text(&read_stdin()?),
        Cmd::ValidateLattice { path } => validate_lattice_path(&path),
        Cmd::InspectWalls => inspect_walls_json(),
        Cmd::ExplainDeny => explain_deny_from_text(&read_stdin()?),
        Cmd::ProjectChain => project_chain_from_text(&read_stdin()?),
    }
}

fn main() {
    let cli = Cli::parse();
    match run(cli.cmd) {
        Ok(line) => {
            let mut stdout = std::io::stdout();
            writeln!(stdout, "{line}").ok();
        }
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_request_is_an_error_not_a_panic() {
        assert!(matches!(
            admit_from_text("{not json"),
            Err(CliError::Request(_))
        ));
        assert!(matches!(admit_from_text(""), Err(CliError::Request(_))));
    }

    #[test]
    fn inspect_walls_and_project_chain_emit_15_rows() {
        let Ok(walls_json) = inspect_walls_json() else {
            panic!("inspect_walls failed");
        };
        let parsed: Result<Vec<serde_json::Value>, _> = serde_json::from_str(&walls_json);
        let Ok(rows) = parsed else {
            panic!("invalid inspect_walls json");
        };
        assert_eq!(rows.len(), 15);

        let sample = r#"{"action":{"action_path":"bogus:path"},"snapshot":{}}"#;
        let Ok(explained) = explain_deny_from_text(sample) else {
            panic!("explain_deny failed");
        };
        assert!(explained.contains("\"allow\":false"));
        assert!(explained.contains("dag.membership"));

        let Ok(projected) = project_chain_from_text(sample) else {
            panic!("project_chain failed");
        };
        assert!(projected.contains("\"derived\":true"));
        assert!(projected.contains("\"allow\":false"));
    }
}
