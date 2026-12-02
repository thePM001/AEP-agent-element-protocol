// CLI: standalone dynAEP 2.0.
// Supports subcommands:
//   ede-wall          - EDE lifecycle wall (100% backward-compatible flags & exit codes)
//   check-lattice     - Validate Action Lattice YAML (cycles, unknown parents, permissions)
//   admit             - Collect-all Admit check on one event JSON from stdin
//   perception-check  - Evaluate live UI & multimodal perception bounds + soft clamping
//   system1-check     - Evaluate GLiNER-2 / GLiNER2.5-Decide System-1 rules (stub or loopback bridge)
//   verify-chain      - Verify durable FileCausalStore JSONL or SqliteCausalStore integrity
//   recover           - Execute 3-phase Bridge Recovery verification against a durable store
// Plus legacy stdin mode (`aep-dynaep [--yaml <path>] < event.json`).

use aep_dynaep::{
    clamp_soft_envelope, evaluate_system1_walls, load_lattice_yaml_file, wall_perception,
    AdaptivePerceptionProfile, BridgeRecoveryProtocol, DeterministicStubEvaluator, DynAep,
    FileCausalStore, LatticeEvent, LoopbackSystem1Client, Perception, PerceptionProfilePreset,
    ProcessOut, Snapshot, SqliteCausalStore, System1Evaluator,
};
use serde_json::Value;
use std::collections::BTreeSet;
use std::env;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process;

fn emit_err(msg: &str) {
    let _ = std::io::stderr().write_all(msg.as_bytes());
    let _ = std::io::stderr().write_all(b"\n");
}

fn emit_out(msg: &str) {
    let _ = std::io::stdout().write_all(msg.as_bytes());
    let _ = std::io::stdout().write_all(b"\n");
}

/// aep-dynaep ede-wall: the EDE lifecycle wall. Every argument is
/// a flag with a value; an unknown flag, a missing value or a lattice that does not load
/// is a usage error with exit 2. The answer is a verdict line and one line per wall,
/// exit 0 for allow and 1 for deny.
fn ede_wall(args: &[String]) -> i32 {
    use aep_dynaep::ede::{ede_wall, render, EdeRequest};
    let mut lattice = PathBuf::new();
    let mut req = EdeRequest {
        verb: String::new(),
        state: String::new(),
        satisfied: Default::default(),
        now: 0,
        seeded: 0,
        scanned: 0,
        sealed: 0,
        draft_max: 0,
        scan_max: 0,
        seal_max: 0,
        staged: 0,
        stage_max: 0,
    };
    let mut i = 0;
    while i < args.len() {
        let v = match args.get(i + 1) {
            Some(v) => v.clone(),
            None => {
                emit_err(&format!("ede-wall: {} needs a value", args[i]));
                return 2;
            }
        };
        let num = |v: &str| v.parse::<u64>().ok();
        let ok = match args[i].as_str() {
            "--lattice" => {
                lattice = PathBuf::from(&v);
                true
            }
            "--verb" => {
                req.verb = v.clone();
                true
            }
            "--state" => {
                req.state = v.clone();
                true
            }
            "--satisfied" => {
                req.satisfied = v
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
                    .collect();
                true
            }
            "--now" => num(&v).map(|n| req.now = n).is_some(),
            "--seeded" => num(&v).map(|n| req.seeded = n).is_some(),
            "--scanned" => num(&v).map(|n| req.scanned = n).is_some(),
            "--sealed" => num(&v).map(|n| req.sealed = n).is_some(),
            "--draft-max" => num(&v).map(|n| req.draft_max = n).is_some(),
            "--scan-max" => num(&v).map(|n| req.scan_max = n).is_some(),
            "--seal-max" => num(&v).map(|n| req.seal_max = n).is_some(),
            "--staged" => num(&v).map(|n| req.staged = n).is_some(),
            "--stage-max" => num(&v).map(|n| req.stage_max = n).is_some(),
            _ => false,
        };
        if !ok {
            emit_err(&format!("ede-wall: bad flag or value {} {}", args[i], v));
            return 2;
        }
        i += 2;
    }
    let nodes = match load_lattice_yaml_file(&lattice) {
        Ok(n) => n,
        Err(e) => {
            emit_err(&format!("ede-wall: lattice {}: {}", lattice.display(), e));
            return 2;
        }
    };
    let result = ede_wall(&nodes, &req);
    let _ = std::io::stdout().write_all(render(&result).as_bytes());
    if result.allow {
        0
    } else {
        1
    }
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            return args.get(i + 1).cloned();
        }
        i += 1;
    }
    None
}

fn check_lattice(args: &[String]) -> i32 {
    let Some(path) = flag_value(args, "--lattice") else {
        emit_err("check-lattice: missing --lattice <path>");
        return 2;
    };
    let nodes = match load_lattice_yaml_file(&PathBuf::from(&path)) {
        Ok(n) => n,
        Err(e) => {
            emit_err(&format!("check-lattice: {e}"));
            return 1;
        }
    };
    let empty_perms: Vec<&str> = nodes
        .iter()
        .filter(|(_, n)| n.agent_permission.is_empty())
        .map(|(k, _)| k.as_str())
        .collect();
    let out = serde_json::json!({
        "valid": empty_perms.is_empty(),
        "node_count": nodes.len(),
        "empty_agent_permission_nodes": empty_perms,
    });
    emit_out(&out.to_string());
    if empty_perms.is_empty() {
        0
    } else {
        1
    }
}

fn perception_check(args: &[String]) -> i32 {
    let preset_name = flag_value(args, "--preset").unwrap_or_else(|| String::from("default"));
    let preset = match preset_name.as_str() {
        "default" => PerceptionProfilePreset::Default,
        "reduced_motion" => PerceptionProfilePreset::ReducedMotion,
        "high_contrast" => PerceptionProfilePreset::HighContrast,
        "quiet" => PerceptionProfilePreset::Quiet,
        "accessible" => PerceptionProfilePreset::Accessible,
        other => {
            emit_err(&format!("perception-check: unknown preset '{other}'"));
            return 2;
        }
    };
    let mut buf = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut buf) {
        emit_err(&e.to_string());
        return 2;
    }
    let p: Perception = match serde_json::from_str(&buf) {
        Ok(v) => v,
        Err(e) => {
            emit_err(&format!("perception-check: invalid JSON: {e}"));
            return 2;
        }
    };
    let ev = LatticeEvent {
        source: String::from("cli"),
        action_path: String::from("output:perception"),
        agent_id: String::new(),
        payload: Value::Null,
        agent_ts_ms: 1,
        sender_clock_offset_ms: None,
        perception: p.clone(),
        causal: None,
    };
    let w = wall_perception(&ev);
    let profile = AdaptivePerceptionProfile::from_preset("cli", preset);
    let env = clamp_soft_envelope(&p, &profile);
    let out = serde_json::json!({
        "allow": !w.closed,
        "wall": { "id": w.id, "closed": w.closed, "reason": w.reason },
        "governed_envelope": env,
    });
    emit_out(&out.to_string());
    if w.closed {
        1
    } else {
        0
    }
}

fn system1_check(args: &[String]) -> i32 {
    let Some(lattice_path) = flag_value(args, "--lattice") else {
        emit_err("system1-check: missing --lattice <path>");
        return 2;
    };
    let nodes = match load_lattice_yaml_file(&PathBuf::from(&lattice_path)) {
        Ok(n) => n,
        Err(e) => {
            emit_err(&format!("system1-check: {e}"));
            return 2;
        }
    };
    let mut buf = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut buf) {
        emit_err(&e.to_string());
        return 2;
    }
    let event: LatticeEvent = match serde_json::from_str(&buf) {
        Ok(v) => v,
        Err(e) => {
            emit_err(&format!("system1-check: invalid event JSON: {e}"));
            return 2;
        }
    };
    let snap = Snapshot {
        lattice_nodes: nodes,
        satisfied_actions: BTreeSet::new(),
        bridge_ts_ms: 1,
        ..Default::default()
    };

    let evaluator: Box<dyn System1Evaluator> = if let Some(addr_s) = flag_value(args, "--bridge") {
        let addr: SocketAddr = match addr_s.parse() {
            Ok(a) => a,
            Err(e) => {
                emit_err(&format!("system1-check: invalid --bridge addr: {e}"));
                return 2;
            }
        };
        let path =
            flag_value(args, "--path").unwrap_or_else(|| String::from("/v1/system1/evaluate"));
        match LoopbackSystem1Client::new(addr, path) {
            Ok(c) => Box::new(c),
            Err(e) => {
                emit_err(&format!("system1-check: {e}"));
                return 2;
            }
        }
    } else {
        let pin = flag_value(args, "--pin-sha256").unwrap_or_default();
        Box::new(DeterministicStubEvaluator::gliner2_decide_stub(pin))
    };

    let (walls, audits) = evaluate_system1_walls(&event, &snap, Some(evaluator.as_ref()), None);
    let allow = walls.iter().all(|w| !w.closed);
    let out = serde_json::json!({
        "allow": allow,
        "walls": walls,
        "audits": audits,
    });
    emit_out(&out.to_string());
    if allow {
        0
    } else {
        1
    }
}

fn verify_chain(args: &[String]) -> i32 {
    if let Some(p) = flag_value(args, "--sqlite") {
        let store = match SqliteCausalStore::open(&PathBuf::from(&p)) {
            Ok(s) => s,
            Err(e) => {
                emit_err(&format!("verify-chain: {e}"));
                return 1;
            }
        };
        match store.load_latest_strict() {
            Ok(Some(cp)) => {
                let out = serde_json::json!({
                    "valid": true,
                    "backend": "sqlite",
                    "session_id": cp.session_id,
                    "committed_events": cp.causal.committed_events.len(),
                    "chain_sha256": cp.chain_sha256,
                });
                emit_out(&out.to_string());
                0
            }
            Ok(None) => {
                emit_out(
                    &serde_json::json!({"valid": true, "backend": "sqlite", "empty": true})
                        .to_string(),
                );
                0
            }
            Err(e) => {
                emit_err(&format!("verify-chain: {e}"));
                1
            }
        }
    } else if let Some(p) = flag_value(args, "--jsonl") {
        let store = match FileCausalStore::open_path(PathBuf::from(&p)) {
            Ok(s) => s,
            Err(e) => {
                emit_err(&format!("verify-chain: {e}"));
                return 1;
            }
        };
        match store.load_all_strict() {
            Ok(all) => {
                let out = serde_json::json!({
                    "valid": true,
                    "backend": "jsonl",
                    "checkpoints": all.len(),
                    "latest_sha256": all.last().map(|c| c.chain_sha256.clone()),
                });
                emit_out(&out.to_string());
                0
            }
            Err(e) => {
                emit_err(&format!("verify-chain: {e}"));
                1
            }
        }
    } else {
        emit_err("verify-chain: specify --sqlite <path> or --jsonl <path>");
        2
    }
}

fn recover_cmd(args: &[String]) -> i32 {
    let now_ms: i64 = flag_value(args, "--now-ms")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
                .unwrap_or(1)
        });
    let max_gap: i64 = flag_value(args, "--max-gap-ms")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(60_000);

    let cp = if let Some(p) = flag_value(args, "--sqlite") {
        match SqliteCausalStore::open(&PathBuf::from(&p)).and_then(|s| s.load_latest_strict()) {
            Ok(Some(c)) => c,
            Ok(None) => {
                emit_err("recover: no checkpoint found in sqlite store");
                return 1;
            }
            Err(e) => {
                emit_err(&format!("recover: {e}"));
                return 1;
            }
        }
    } else if let Some(p) = flag_value(args, "--jsonl") {
        match FileCausalStore::open_path(PathBuf::from(&p)).and_then(|s| s.load_latest_strict()) {
            Ok(Some(c)) => c,
            Ok(None) => {
                emit_err("recover: no checkpoint found in jsonl store");
                return 1;
            }
            Err(e) => {
                emit_err(&format!("recover: {e}"));
                return 1;
            }
        }
    } else {
        emit_err("recover: specify --sqlite <path> or --jsonl <path>");
        return 2;
    };

    let mut proto = BridgeRecoveryProtocol::new(max_gap);
    if let Err(e) = proto.begin_halt(now_ms) {
        emit_err(&format!("recover halt: {e}"));
        return 1;
    }
    if let Err(e) = proto.restore_checkpoint(cp, now_ms) {
        emit_err(&format!("recover restore: {e}"));
        return 1;
    }
    match proto.verify_and_resume() {
        Ok(restored) => {
            let out = serde_json::json!({
                "recovered": true,
                "phase": proto.phase,
                "session_id": restored.session_id,
                "committed_events": restored.causal.committed_events.len(),
                "chain_sha256": restored.chain_sha256,
            });
            emit_out(&out.to_string());
            0
        }
        Err(e) => {
            emit_err(&format!("recover verify: {e}"));
            1
        }
    }
}

fn main() {
    let all: Vec<String> = env::args().skip(1).collect();
    match all.first().map(|s| s.as_str()) {
        Some("ede-wall") => process::exit(ede_wall(&all[1..])),
        Some("check-lattice") => process::exit(check_lattice(&all[1..])),
        Some("perception-check") => process::exit(perception_check(&all[1..])),
        Some("system1-check") => process::exit(system1_check(&all[1..])),
        Some("verify-chain") => process::exit(verify_chain(&all[1..])),
        Some("recover") => process::exit(recover_cmd(&all[1..])),
        _ => {}
    }

    let mut yaml_path = PathBuf::from("");
    let mut args = env::args().skip(1);
    while let Some(a) = args.next() {
        if a == "--yaml" || a == "--lattice" {
            if let Some(v) = args.next() {
                yaml_path = PathBuf::from(v);
            }
        }
    }
    let mut dyna = if !yaml_path.as_os_str().is_empty() {
        match DynAep::from_yaml_file(&yaml_path) {
            Ok(v) => v,
            Err(e) => {
                emit_err(&e);
                process::exit(1);
            }
        }
    } else {
        DynAep::new()
    };
    let mut buf = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut buf) {
        emit_err(&e.to_string());
        process::exit(1);
    }
    let event: Value = match serde_json::from_str(&buf) {
        Ok(v) => v,
        Err(e) => {
            emit_err(&e.to_string());
            process::exit(1);
        }
    };
    match dyna.process_event(event) {
        ProcessOut::Event(v) => {
            emit_out(&v.to_string());
            process::exit(0);
        }
        ProcessOut::Reject(r) => {
            let mut m = serde_json::Map::new();
            m.insert(
                String::from("dynaep_type"),
                Value::String(String::from("DYNAEP_REJECTION")),
            );
            m.insert(String::from("target_id"), Value::String(r.target_id));
            m.insert(String::from("error"), Value::String(r.error));
            emit_out(&Value::Object(m).to_string());
            process::exit(1);
        }
    }
}
