//! `aep-nodelet-ext.wasm` (`wasm32-wasip2`) standalone external-safe Base Nodelet entrypoint.
//!
//! 100 pct free Apache-2.0, zero unsafe blocks, zero neural weights and `< 250 KiB` WASM.
//! Supports `--self-check`, `--attest <nonce>`, `--meta-router-tools`, `--sanitize`,
//! `--frame` (Streamable-HTTP single frame) and `--stdio` (newline-delimited MCP JSON-RPC).

#![forbid(unsafe_code)]

use aep_nodelet_ext::{
    meta_router_tools_json, parse_strict_json, read_bounded_line, read_bounded_to_string,
    sanitize_json_value, sha256_hex, verify_handshake, AirlockRequest, EchoVerbHandler, JsonValue,
    ReferenceHost, SidewaysAirlock, ToolDefinition, CANONICAL_WIT_CONTRACT, MAX_JSON_BYTES,
    NODELET_ID,
};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::time::{SystemTime, UNIX_EPOCH};

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn build_default_airlock(host: &ReferenceHost) -> SidewaysAirlock<EchoVerbHandler> {
    let mut airlock = SidewaysAirlock::new_without_lease_for_local_demo(EchoVerbHandler);
    let mut schema = BTreeMap::new();
    schema.insert("type".to_string(), JsonValue::Str("object".to_string()));
    schema.insert("additionalProperties".to_string(), JsonValue::Bool(false));
    let def = ToolDefinition::new(
        "ext:org.aep.nodelet.health:ping",
        "Deterministic health probe",
        JsonValue::Object(schema),
        "health.ping",
        host,
    )
    .in_states(["ready"]);
    airlock.register_tool(def);
    airlock
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let host = ReferenceHost::default();

    if args.iter().any(|a| a == "--self-check") {
        let mut obj = BTreeMap::new();
        obj.insert("ok".to_string(), JsonValue::Bool(true));
        obj.insert(
            "nodelet_id".to_string(),
            JsonValue::Str(NODELET_ID.to_string()),
        );
        obj.insert(
            "license".to_string(),
            JsonValue::Str("Apache-2.0".to_string()),
        );
        obj.insert("paid_nodelet_sku".to_string(), JsonValue::Bool(false));
        obj.insert(
            "wit_sha256".to_string(),
            JsonValue::Str(sha256_hex(CANONICAL_WIT_CONTRACT.as_bytes())),
        );
        println!("{}", JsonValue::Object(obj).to_canonical_string());
        return;
    }

    if args.iter().any(|a| a == "--meta-router-tools") {
        println!("{}", meta_router_tools_json().to_canonical_string());
        return;
    }

    if let Some(pos) = args.iter().position(|a| a == "--attest") {
        let nonce = args
            .get(pos + 1)
            .map(String::as_str)
            .unwrap_or("wasip2-cli");
        let gap_root = sha256_hex(b"aep-nodelet-ext-local-gap-root");
        match verify_handshake(None, None, &gap_root, nonce, &host) {
            Ok(report) => println!("{}", report.to_json().to_canonical_string()),
            Err(err) => {
                eprintln!("{err}");
                std::process::exit(1);
            }
        }
        return;
    }

    if args.iter().any(|a| a == "--sanitize") {
        let Ok(buf) = read_bounded_to_string(&mut io::stdin(), MAX_JSON_BYTES) else {
            eprintln!("invalid or oversized JSON input (DENY on miss)");
            std::process::exit(2);
        };
        let Ok(raw) = parse_strict_json(&buf) else {
            eprintln!("invalid JSON input (DENY on miss)");
            std::process::exit(2);
        };
        let (clean, summary) = sanitize_json_value(&raw, true, &host);
        let mut out = BTreeMap::new();
        out.insert("sanitized".to_string(), clean);
        out.insert(
            "stripped_keys".to_string(),
            JsonValue::Int(summary.stripped_keys.len() as i64),
        );
        out.insert(
            "neutralized_patterns".to_string(),
            JsonValue::Int(i64::from(summary.neutralized_patterns)),
        );
        out.insert(
            "sanitized_sha256_hex".to_string(),
            JsonValue::Str(summary.sanitized_sha256_hex),
        );
        println!("{}", JsonValue::Object(out).to_canonical_string());
        return;
    }

    if args.iter().any(|a| a == "--stdio") {
        let mut airlock = build_default_airlock(&host);
        let stdin = io::stdin();
        let mut lock = stdin.lock();
        let mut stdout = io::stdout();
        let state_hash = sha256_hex(b"stdio-state-ready");
        loop {
            let line = match read_bounded_line(&mut lock, MAX_JSON_BYTES) {
                Ok(Some(l)) => l,
                Ok(None) => break,
                Err(err) => {
                    let msg = JsonValue::Str(err.message).to_canonical_string();
                    let _ = writeln!(
                        stdout,
                        "{{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{{\"code\":-32700,\"message\":{msg}}}}}"
                    );
                    let _ = stdout.flush();
                    continue;
                }
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let resp = airlock.handle_stdio_line(
                "stdio-session",
                "did:aep:stdio-caller",
                "default",
                "ready",
                &state_hash,
                current_epoch_ms(),
                trimmed,
                &host,
            );
            let _ = writeln!(stdout, "{}", resp.body_frame);
            let _ = stdout.flush();
        }
        return;
    }

    if args.iter().any(|a| a == "--frame") {
        let Ok(buf) = read_bounded_to_string(&mut io::stdin(), MAX_JSON_BYTES) else {
            eprintln!("invalid or oversized frame input (DENY on miss)");
            std::process::exit(2);
        };
        let mut airlock = build_default_airlock(&host);
        let req = AirlockRequest::new(
            "http",
            "frame-session",
            "did:aep:http-caller",
            "default",
            "ready",
            sha256_hex(b"frame-state-ready"),
            current_epoch_ms(),
            buf,
        );
        let resp = airlock.handle_airlock_frame(&req, &host);
        println!("{}", resp.body_frame);
        return;
    }

    let gap_root = sha256_hex(b"aep-nodelet-ext-local-gap-root");
    match verify_handshake(None, None, &gap_root, "wasip2-boot", &host) {
        Ok(report) => println!("{}", report.to_json().to_canonical_string()),
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    }
}
