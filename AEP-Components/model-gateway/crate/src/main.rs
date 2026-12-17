//! CLI and local governed OpenAI/Anthropic-compatible proxy daemon for AEP 2.9 Component 17.

use aep_egress_address::EgressPolicy;
use aep_model_gateway::{
    build_proxy_router, evaluate_pre_call, load_ucb_inference_config, proxy_key_digest,
    run_conformance_vectors, GatewayPolicy, LatencyRouter, ModelGatewayEngine, ProviderKind,
    ProxyState, DEFAULT_PROXY_BIND,
};
use clap::{Parser, Subcommand};
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

#[derive(Parser)]
#[command(
    name = "aep-model-gateway",
    version,
    about = "AEP 2.9 Component 17 Governed Model Gateway CLI and local proxy daemon"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start the local OpenAI/Anthropic-compatible governed proxy daemon.
    Serve {
        #[arg(long, default_value = DEFAULT_PROXY_BIND)]
        bind: String,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long, default_value = "openai")]
        provider: String,
        #[arg(long, default_value = "gpt-4o")]
        model: String,
        #[arg(long)]
        api_key: Option<String>,
    },
    /// Run collect-all pre-call policy and input governance checks.
    CheckPolicy {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        provider: String,
        #[arg(long)]
        model: String,
        #[arg(long)]
        input: String,
    },
    /// Rank candidate providers by health and observed latency.
    Route {
        #[arg(long, value_delimiter = ',')]
        providers: Vec<String>,
    },
    /// Probe UCB inference configuration and SSRF safety in a Base Node data directory.
    Probe {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long, default_value_t = false)]
        allow_loopback: bool,
    },
    /// Run cross-language golden conformance vectors.
    Conformance {
        #[arg(long)]
        vectors: PathBuf,
    },
}

fn load_policy(path: Option<&PathBuf>) -> Result<GatewayPolicy, String> {
    match path {
        Some(p) => {
            let text = fs::read_to_string(p).map_err(|e| format!("read policy: {e}"))?;
            serde_json::from_str(&text).map_err(|e| format!("parse policy: {e}"))
        }
        None => Ok(GatewayPolicy::default()),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(msg) => {
            if !msg.is_empty() {
                println!("{msg}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<String, String> {
    match cli.command {
        Command::Serve {
            bind,
            policy,
            provider,
            model,
            api_key,
        } => {
            let env_key = std::env::var("AEP_MODEL_GATEWAY_API_KEY").ok();
            let key = api_key
                .as_deref()
                .or(env_key.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    String::from(
                        "aep-model-gateway serve refuses to start without --api-key or AEP_MODEL_GATEWAY_API_KEY (DENY on miss)",
                    )
                })?;
            let gw_policy = load_policy(policy.as_ref())?;
            let default_provider = ProviderKind::parse(&provider)
                .ok_or_else(|| format!("unknown provider: {provider}"))?;
            let state = ProxyState {
                engine: Arc::new(Mutex::new(ModelGatewayEngine::new(gw_policy))),
                default_provider,
                default_model: model,
                api_key_digest: Some(proxy_key_digest(key)),
                backend_reply: None,
                allow_stub_backend_for_tests: false,
            };
            let app = build_proxy_router(state);
            let listener = tokio::net::TcpListener::bind(&bind)
                .await
                .map_err(|e| format!("bind {bind}: {e}"))?;
            println!("aep-model-gateway listening on http://{bind}");
            axum::serve(listener, app)
                .await
                .map_err(|e| format!("serve error: {e}"))?;
            Ok(String::new())
        }
        Command::CheckPolicy {
            policy,
            provider,
            model,
            input,
        } => {
            let gw_policy = load_policy(Some(&policy))?;
            let prov = ProviderKind::parse(&provider)
                .ok_or_else(|| format!("unknown provider: {provider}"))?;
            let verdict = evaluate_pre_call(&gw_policy, prov, &model, &input, true, None);
            let json = serde_json::to_string_pretty(&verdict).map_err(|e| e.to_string())?;
            if verdict.allow {
                Ok(json)
            } else {
                Err(json)
            }
        }
        Command::Route { providers } => {
            let mut parsed = Vec::new();
            for p in &providers {
                let kind =
                    ProviderKind::parse(p).ok_or_else(|| format!("unknown provider: {p}"))?;
                parsed.push(kind);
            }
            let router = LatencyRouter::default();
            let chosen = router
                .select_best(&parsed)
                .ok_or_else(|| String::from("no healthy provider"))?;
            Ok(serde_json::json!({ "selected_provider": chosen.as_str() }).to_string())
        }
        Command::Probe {
            data_dir,
            allow_loopback,
        } => {
            let egress = EgressPolicy {
                allow_loopback,
                allow_private: false,
            };
            let cfg = load_ucb_inference_config(&data_dir, &egress).map_err(|e| e.to_string())?;
            serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())
        }
        Command::Conformance { vectors } => {
            let count = run_conformance_vectors(&vectors)?;
            Ok(format!("conformance ok: {count} vectors passed"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn serve_refuses_without_api_key() {
        std::env::remove_var("AEP_MODEL_GATEWAY_API_KEY");
        let res = run(Cli {
            command: Command::Serve {
                bind: String::from("127.0.0.1:0"),
                policy: None,
                provider: String::from("openai"),
                model: String::from("gpt-4o"),
                api_key: None,
            },
        })
        .await;
        assert!(res.is_err());
        if let Err(msg) = res {
            assert!(msg.contains("DENY on miss"), "{msg}");
        }
    }
}
