//! `aep-nodelet-ext.wasm` (`wasm32-wasip2`) standalone external-safe Base Nodelet entrypoint.
//!
//! 100 pct free Apache-2.0, zero unsafe blocks, zero neural weights and `< 250 KiB` WASM.
//! Supports `--self-check`, `--attest <nonce>`, `--meta-router-tools`, `--sanitize`,
//! `--frame` (Streamable-HTTP single frame) and `--stdio` (newline-delimited MCP JSON-RPC).

#![forbid(unsafe_code)]

use aep_nodelet_ext::{
    meta_router_tools_json, parse_strict_json, sanitize_json_value, sha256_hex, verify_handshake,
    AirlockRequest, EchoVerbHandler, JsonValue, ReferenceHost, SidewaysAirlock, ToolDefinition,
    CANONICAL_WIT_CONTRACT, NODELET_ID,
};
use std::collections::BTreeMap;
use std::io::{self, BufRead, Read, Write};

fn build_default_airlock(host: &ReferenceHost) -> SidewaysAirlock<EchoVerbHandler> {
    let mut airlock = SidewaysAirlock::new(EchoVerbHandler);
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
        let mut buf = String::new();
        if io::stdin().read_to_string(&mut buf).is_err() {
            std::process::exit(2);
        }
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
        let mut stdout = io::stdout();
        let mut step: u64 = 0;
        for line_res in stdin.lock().lines() {
            let Ok(line) = line_res else {
                break;
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            step = step.saturating_add(1);
            let state_hash = sha256_hex(format!("stdio-state-{step}").as_bytes());
            let resp = airlock.handle_stdio_line(
                "stdio-session",
                "did:aep:stdio-caller",
                "default",
                "ready",
                &state_hash,
                step.saturating_mul(1000),
                trimmed,
                &host,
            );
            let _ = writeln!(stdout, "{}", resp.body_frame);
            let _ = stdout.flush();
        }
        return;
    }

    if args.iter().any(|a| a == "--frame") {
        let mut buf = String::new();
        if io::stdin().read_to_string(&mut buf).is_err() {
            std::process::exit(2);
        }
        let mut airlock = build_default_airlock(&host);
        let req = AirlockRequest::new(
            "http",
            "frame-session",
            "did:aep:http-caller",
            "default",
            "ready",
            sha256_hex(b"frame-state-1"),
            1000,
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
