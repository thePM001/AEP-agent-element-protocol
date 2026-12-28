//! CLI entrypoint for the AEP 2.9 Graph Engine (`aep-graph-engine`).

use aep_graph_engine::{
    compute_graph_digest, execute_visual_gap, load_visual_gap_as_graph_spec, validate_graph,
    verify_checkpoint_chain, AllowAllAdmitGate, ChainVerification, DenyAllAdmitGate,
    GraphCheckpoint, GraphEngine, GraphExecutionContext, GraphNode, GraphSpec,
    InMemoryCheckpointStore, NodeExecutor, RunOptions,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::process::ExitCode;

struct NoopActionExecutor;
impl NodeExecutor for NoopActionExecutor {
    fn execute(
        &self,
        node: &GraphNode,
        _ctx: &GraphExecutionContext,
    ) -> Result<BTreeMap<String, Value>, String> {
        let mut map = BTreeMap::new();
        map.insert(format!("executed_{}", node.id), json!(true));
        Ok(map)
    }
}

fn read_spec(path: &str) -> Result<GraphSpec, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("failed reading {path}: {e}"))?;
    serde_json::from_str(&raw).map_err(|e| format!("invalid graph JSON in {path}: {e}"))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        eprintln!("usage: aep-graph-engine <validate|digest|run|validate-vgraph|run-vgraph|verify-checkpoints> <graph> [options]");
        return ExitCode::from(2);
    };

    match cmd {
        "validate-vgraph" => {
            let Some(path) = args.get(1) else {
                eprintln!("missing Visual GAP .gap path");
                return ExitCode::from(2);
            };
            let raw = match fs::read_to_string(path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("failed reading {path}: {e}");
                    return ExitCode::from(2);
                }
            };
            match load_visual_gap_as_graph_spec(&raw) {
                Ok((spec, verified)) => {
                    let digest = compute_graph_digest(&spec).unwrap_or_default();
                    println!(
                        "{}",
                        json!({
                            "valid": true,
                            "topologyId": verified.topology.header.topology_id,
                            "vgraphDigest": verified.digest,
                            "graphDigest": digest,
                            "nodes": spec.nodes.len()
                        })
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("deny: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "run-vgraph" => {
            let Some(path) = args.get(1) else {
                eprintln!("missing Visual GAP .gap path");
                return ExitCode::from(2);
            };
            let allow_all = args.iter().any(|a| a == "--allow-all");
            let raw = match fs::read_to_string(path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("failed reading {path}: {e}");
                    return ExitCode::from(2);
                }
            };
            let ctx = GraphExecutionContext {
                agent_id: "cli-agent".to_string(),
                session_id: "cli-session".to_string(),
                variables: BTreeMap::new(),
                trace_id: None,
            };
            let mut opts = RunOptions::new("cli-vgraph-run");
            opts.executor = Some(&NoopActionExecutor);
            let res = if allow_all {
                execute_visual_gap(
                    &raw,
                    AllowAllAdmitGate,
                    InMemoryCheckpointStore::default(),
                    ctx,
                    opts,
                )
            } else {
                execute_visual_gap(
                    &raw,
                    DenyAllAdmitGate,
                    InMemoryCheckpointStore::default(),
                    ctx,
                    opts,
                )
            };
            match res {
                Ok((r, verified)) => {
                    println!(
                        "{}",
                        json!({
                            "topologyId": verified.topology.header.topology_id,
                            "vgraphDigest": verified.digest,
                            "run": r
                        })
                    );
                    if r.status == aep_graph_engine::RunStatus::Completed {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(1)
                    }
                }
                Err(e) => {
                    eprintln!("deny: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "validate" => {
            let Some(path) = args.get(1) else {
                eprintln!("missing graph path");
                return ExitCode::from(2);
            };
            match read_spec(path) {
                Ok(spec) => {
                    let result = validate_graph(&spec);
                    let digest = compute_graph_digest(&spec).unwrap_or_default();
                    println!(
                        "{}",
                        json!({ "valid": result.valid, "errors": result.errors, "graphDigest": digest })
                    );
                    if result.valid {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(1)
                    }
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            }
        }
        "digest" => {
            let Some(path) = args.get(1) else {
                eprintln!("missing graph path");
                return ExitCode::from(2);
            };
            match read_spec(path).and_then(|s| compute_graph_digest(&s).map_err(|e| e.to_string()))
            {
                Ok(digest) => {
                    println!("{digest}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            }
        }
        "run" => {
            let Some(path) = args.get(1) else {
                eprintln!("missing graph path");
                return ExitCode::from(2);
            };
            let allow_all = args.iter().any(|a| a == "--allow-all");
            let spec = match read_spec(path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
            };
            let ctx = GraphExecutionContext {
                agent_id: "cli-agent".to_string(),
                session_id: "cli-session".to_string(),
                variables: BTreeMap::new(),
                trace_id: None,
            };
            let mut opts = RunOptions::new("cli-run");
            opts.executor = Some(&NoopActionExecutor);
            let res = if allow_all {
                let mut eng = GraphEngine::with_components(
                    spec,
                    AllowAllAdmitGate,
                    InMemoryCheckpointStore::default(),
                );
                eng.execute(ctx, opts)
            } else {
                let mut eng = GraphEngine::with_components(
                    spec,
                    DenyAllAdmitGate,
                    InMemoryCheckpointStore::default(),
                );
                eng.execute(ctx, opts)
            };
            match res {
                Ok(r) => {
                    if let Ok(text) = serde_json::to_string_pretty(&r) {
                        println!("{text}");
                    }
                    if r.status == aep_graph_engine::RunStatus::Completed {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(1)
                    }
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            }
        }
        "verify-checkpoints" => {
            let (Some(graph_path), Some(cp_path)) = (args.get(1), args.get(2)) else {
                eprintln!(
                    "usage: aep-graph-engine verify-checkpoints <graph.json> <checkpoints.json>"
                );
                return ExitCode::from(2);
            };
            let spec = match read_spec(graph_path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
            };
            let digest = match compute_graph_digest(&spec) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
            };
            let raw_cp = match fs::read_to_string(cp_path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("failed reading {cp_path}: {e}");
                    return ExitCode::from(1);
                }
            };
            let cps: Vec<GraphCheckpoint> = match serde_json::from_str(&raw_cp) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("invalid checkpoints JSON: {e}");
                    return ExitCode::from(1);
                }
            };
            match verify_checkpoint_chain(&cps, &digest) {
                ChainVerification::Valid => {
                    println!(
                        "{}",
                        json!({ "valid": true, "graphDigest": digest, "count": cps.len() })
                    );
                    ExitCode::SUCCESS
                }
                ChainVerification::Invalid(reason) => {
                    println!("{}", json!({ "valid": false, "reason": reason }));
                    ExitCode::from(1)
                }
            }
        }
        other => {
            eprintln!("unknown subcommand: {other}");
            ExitCode::from(2)
        }
    }
}
