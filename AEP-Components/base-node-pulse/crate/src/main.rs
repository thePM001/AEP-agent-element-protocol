//! Standalone CLI binary `aep-base-node-pulse` (Component 10).
//!
//! Subcommands:
//!   constants [--json]
//!   check-window --kernel-ms <i64> --stamp-ms <i64> [--max-drift-ms <i64>] [--max-age-ms <i64>]
//!   simulate-beat --now-mono-ms <i64> [--file <path>]

use aep_base_node_pulse::{
    check_stamp_window, clamp_temporal_bounds, freeze_temporal_snapshot_dual, PulseQueue,
    QueuedCapsule, MAX_AGE_MS, MAX_DRIFT_MS, MAX_FRAME_AGE_SECS, MAX_FRAME_FUTURE_SKEW_SECS,
    PULSE_MS, QUEUE_CAP_BYTES, QUEUE_CAP_CAPSULES, QUEUE_SIGNER_SHARE_BYTES,
    QUEUE_SIGNER_SHARE_CAPSULES, QUEUE_SIGNER_SHARE_DIVISOR,
};
use serde::Deserialize;
use serde_json::json;
use std::env;
use std::fs;
use std::io::{self, Read};
use std::process::ExitCode;

#[derive(Deserialize)]
struct SimCapsuleInput {
    digest: String,
    agent_id: String,
    #[serde(default)]
    sequence_number: i64,
    #[serde(default = "default_byte_len")]
    byte_len: usize,
    arrival_mono_ms: i64,
    #[serde(default)]
    bridge_ts_ms: Option<i64>,
}

fn default_byte_len() -> usize {
    1
}

fn usage() {
    eprintln!("usage:");
    eprintln!("  aep-base-node-pulse constants [--json]");
    eprintln!("  aep-base-node-pulse check-window --kernel-ms <i64> --stamp-ms <i64> [--max-drift-ms <i64>] [--max-age-ms <i64>]");
    eprintln!("  aep-base-node-pulse simulate-beat --now-mono-ms <i64> [--file <path>]");
}

fn cmd_constants(args: &[String]) -> ExitCode {
    let as_json = args.iter().any(|a| a == "--json");
    if as_json {
        let out = json!({
            "pulse_ms": PULSE_MS,
            "max_drift_ms": MAX_DRIFT_MS,
            "max_age_ms": MAX_AGE_MS,
            "max_frame_age_secs": MAX_FRAME_AGE_SECS,
            "max_frame_future_skew_secs": MAX_FRAME_FUTURE_SKEW_SECS,
            "queue_cap_capsules": QUEUE_CAP_CAPSULES,
            "queue_cap_bytes": QUEUE_CAP_BYTES,
            "queue_signer_share_divisor": QUEUE_SIGNER_SHARE_DIVISOR,
            "queue_signer_share_capsules": QUEUE_SIGNER_SHARE_CAPSULES,
            "queue_signer_share_bytes": QUEUE_SIGNER_SHARE_BYTES,
        });
        println!("{out}");
    } else {
        println!("PULSE_MS={PULSE_MS}");
        println!("MAX_DRIFT_MS={MAX_DRIFT_MS}");
        println!("MAX_AGE_MS={MAX_AGE_MS}");
        println!("MAX_FRAME_AGE_SECS={MAX_FRAME_AGE_SECS}");
        println!("MAX_FRAME_FUTURE_SKEW_SECS={MAX_FRAME_FUTURE_SKEW_SECS}");
        println!("QUEUE_CAP_CAPSULES={QUEUE_CAP_CAPSULES}");
        println!("QUEUE_CAP_BYTES={QUEUE_CAP_BYTES}");
        println!("QUEUE_SIGNER_SHARE_CAPSULES={QUEUE_SIGNER_SHARE_CAPSULES}");
        println!("QUEUE_SIGNER_SHARE_BYTES={QUEUE_SIGNER_SHARE_BYTES}");
    }
    ExitCode::SUCCESS
}

fn parse_i64_flag(args: &[String], name: &str) -> Result<Option<i64>, String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            let val = args
                .get(i + 1)
                .ok_or_else(|| format!("missing value for {name}"))?;
            let parsed = val
                .parse::<i64>()
                .map_err(|e| format!("invalid i64 for {name}: {e}"))?;
            return Ok(Some(parsed));
        }
        i += 1;
    }
    Ok(None)
}

fn parse_str_flag(args: &[String], name: &str) -> Result<Option<String>, String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            let val = args
                .get(i + 1)
                .ok_or_else(|| format!("missing value for {name}"))?;
            return Ok(Some(val.clone()));
        }
        i += 1;
    }
    Ok(None)
}

fn cmd_check_window(args: &[String]) -> ExitCode {
    let kernel_ms = match parse_i64_flag(args, "--kernel-ms") {
        Ok(Some(v)) => v,
        Ok(None) => {
            eprintln!("error: --kernel-ms is required");
            return ExitCode::from(2);
        }
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let stamp_ms = match parse_i64_flag(args, "--stamp-ms") {
        Ok(Some(v)) => v,
        Ok(None) => {
            eprintln!("error: --stamp-ms is required");
            return ExitCode::from(2);
        }
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let req_drift = match parse_i64_flag(args, "--max-drift-ms") {
        Ok(Some(v)) => v,
        Ok(None) => MAX_DRIFT_MS,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let req_age = match parse_i64_flag(args, "--max-age-ms") {
        Ok(Some(v)) => v,
        Ok(None) => MAX_AGE_MS,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let (eff_drift, eff_age) = clamp_temporal_bounds(req_drift, req_age);
    match check_stamp_window(stamp_ms, kernel_ms, req_drift, req_age) {
        None => {
            println!(
                "{}",
                json!({
                    "open": true,
                    "kernel_wall_ms": kernel_ms,
                    "stamp_ms": stamp_ms,
                    "effective_drift_ms": eff_drift,
                    "effective_age_ms": eff_age,
                })
            );
            ExitCode::SUCCESS
        }
        Some((wall_id, detail)) => {
            println!(
                "{}",
                json!({
                    "open": false,
                    "wall_id": wall_id,
                    "detail": detail,
                    "kernel_wall_ms": kernel_ms,
                    "stamp_ms": stamp_ms,
                    "effective_drift_ms": eff_drift,
                    "effective_age_ms": eff_age,
                })
            );
            ExitCode::from(1)
        }
    }
}

fn cmd_simulate_beat(args: &[String]) -> ExitCode {
    let now_mono_ms = match parse_i64_flag(args, "--now-mono-ms") {
        Ok(Some(v)) => v,
        Ok(None) => {
            eprintln!("error: --now-mono-ms is required");
            return ExitCode::from(2);
        }
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let input = match parse_str_flag(args, "--file") {
        Ok(Some(path)) => match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: cannot read {path}: {e}");
                return ExitCode::from(2);
            }
        },
        Ok(None) => {
            let mut buf = String::new();
            if let Err(e) = io::stdin().read_to_string(&mut buf) {
                eprintln!("error: cannot read stdin: {e}");
                return ExitCode::from(2);
            }
            buf
        }
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    let mut q = PulseQueue::new();
    let mut refused = Vec::new();
    for (idx, line) in input.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: SimCapsuleInput = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("error: line {}: invalid JSON: {e}", idx + 1);
                return ExitCode::from(2);
            }
        };
        let wall_ms = parsed.bridge_ts_ms.unwrap_or(parsed.arrival_mono_ms);
        let freeze = freeze_temporal_snapshot_dual(
            wall_ms,
            parsed.arrival_mono_ms,
            q.epoch_id(),
            MAX_DRIFT_MS,
            MAX_AGE_MS,
        );
        let digest = parsed.digest.clone();
        let cap = QueuedCapsule {
            digest: parsed.digest,
            agent_id: parsed.agent_id,
            sequence_number: parsed.sequence_number,
            byte_len: parsed.byte_len,
            freeze,
        };
        if let Err(deny) = q.enqueue(cap) {
            refused.push(json!({ "digest": digest, "deny": deny.as_str() }));
        }
    }
    let release = q.beat(now_mono_ms);
    let out = json!({
        "epoch_id": release.epoch_id,
        "ready": release.ready,
        "aged": release.aged,
        "refused": refused,
        "remaining_len": q.len(),
        "remaining_bytes": q.bytes(),
    });
    println!("{out}");
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        usage();
        return ExitCode::from(2);
    };
    match cmd {
        "constants" => cmd_constants(&args[1..]),
        "check-window" => cmd_check_window(&args[1..]),
        "simulate-beat" => cmd_simulate_beat(&args[1..]),
        "-h" | "--help" | "help" => {
            usage();
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("error: unknown subcommand '{other}'");
            usage();
            ExitCode::from(2)
        }
    }
}
