//! Standalone CLI for AEP 2.9 Component 14 (Economics).

use aep_economics::{
    estimate_cost, load_economics_gap_policy, parse_payment_required_header,
    validate_facilitator_url, BalanceConfig, BalanceEngine, BalanceStrategy, BudgetScopeContext,
    EstimateInput, MicroUsd, ModelPrice, PriceCatalog, PriceCatalogEntry, WeightedTarget,
};
use clap::{Parser, Subcommand};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "aep-economics",
    version,
    about = "AEP 2.9 Component 14 Economics CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Estimate exact integer micro-USD cost for a prompt and model rate.
    Estimate {
        #[arg(long)]
        provider: String,
        #[arg(long)]
        model: String,
        #[arg(long)]
        prompt: String,
        #[arg(long)]
        prompt_usd_per_m: f64,
        #[arg(long)]
        completion_usd_per_m: f64,
        #[arg(long, default_value_t = 0)]
        cache_read_tokens: u64,
        #[arg(long, default_value_t = 0)]
        cache_write_tokens: u64,
    },
    /// Validate a GAP v1.3 economics reference policy file via `aep-gap`.
    CheckPolicy {
        #[arg(long)]
        policy: PathBuf,
    },
    /// Validate and scan an x402 facilitator URL (HTTPS + SSRF + Scanners).
    CheckFacilitator {
        #[arg(long)]
        url: String,
    },
    /// Parse and scan an inbound HTTP 402 X-PAYMENT-REQUIRED header.
    X402Parse402 {
        #[arg(long)]
        header: String,
    },
    /// Evaluate hierarchical budget caps from an economics.gap policy against a proposed micro-USD charge.
    CheckBudget {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        amount_micro_usd: u128,
        #[arg(long, default_value = "default")]
        session_id: String,
        #[arg(long, default_value = "default")]
        agent_id: String,
        #[arg(long, default_value = "default")]
        workspace_id: String,
        #[arg(long, default_value_t = 0)]
        now_ms: i64,
    },
    /// Deterministically route a healthy provider list under cost/latency or weighted policy.
    Route {
        #[arg(long, default_value = "provider-weighted")]
        strategy: String,
        #[arg(long, required = true)]
        providers: Vec<String>,
    },
    /// Emit component readiness and configuration health summary.
    Health,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(val) => {
            if let Ok(text) = serde_json::to_string_pretty(&val) {
                println!("{text}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("DENY: {err}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<serde_json::Value, String> {
    match cli.command {
        Commands::Estimate {
            provider,
            model,
            prompt,
            prompt_usd_per_m,
            completion_usd_per_m,
            cache_read_tokens,
            cache_write_tokens,
        } => {
            let price = ModelPrice::from_usd_per_million(
                prompt_usd_per_m,
                completion_usd_per_m,
                None,
                None,
            )
            .map_err(|e| e.to_string())?;
            let entry = PriceCatalogEntry {
                provider,
                model,
                price,
                context_window: None,
                max_output_tokens: None,
                capabilities: Vec::new(),
            };
            let est = estimate_cost(&EstimateInput {
                prompt_text: Some(&prompt),
                prompt_tokens: None,
                expected_output_tokens: None,
                cache_read_tokens,
                cache_write_tokens,
                price_entry: &entry,
            });
            serde_json::to_value(est).map_err(|e| e.to_string())
        }
        Commands::CheckPolicy { policy } => {
            let parsed = load_economics_gap_policy(&policy).map_err(|e| e.to_string())?;
            Ok(json!({
                "valid": true,
                "policy": parsed
            }))
        }
        Commands::CheckFacilitator { url } => {
            validate_facilitator_url(&url).map_err(|e| e.to_string())?;
            Ok(json!({ "allowed": true, "url": url }))
        }
        Commands::X402Parse402 { header } => {
            let challenge = parse_payment_required_header(&header).map_err(|e| e.to_string())?;
            serde_json::to_value(challenge).map_err(|e| e.to_string())
        }
        Commands::CheckBudget {
            policy,
            amount_micro_usd,
            session_id,
            agent_id,
            workspace_id,
            now_ms,
        } => {
            let parsed = load_economics_gap_policy(&policy).map_err(|e| e.to_string())?;
            let enforcer = parsed.build_budget_enforcer();
            let ctx = BudgetScopeContext {
                session_id,
                agent_id,
                workspace_id,
                ..Default::default()
            };
            let status = enforcer.check_all(MicroUsd::new(amount_micro_usd), &ctx, now_ms);
            if !status.allowed {
                return Err(status.denied_reasons.join("; "));
            }
            serde_json::to_value(status).map_err(|e| e.to_string())
        }
        Commands::Route {
            strategy,
            providers,
        } => {
            let strat = match strategy.as_str() {
                "balanced-latency" => BalanceStrategy::BalancedLatency,
                "cost-optimized" => BalanceStrategy::CostOptimized,
                "cost-latency-pareto" => BalanceStrategy::CostLatencyPareto,
                _ => BalanceStrategy::ProviderWeighted,
            };
            let targets: Vec<WeightedTarget> = providers
                .into_iter()
                .map(|id| WeightedTarget { id, weight: 10 })
                .collect();
            let mut map = BTreeMap::new();
            map.insert(
                String::from("default"),
                BalanceConfig {
                    strategy: strat,
                    providers: targets,
                    models: Vec::new(),
                },
            );
            let mut engine = BalanceEngine::new(map);
            let cat = PriceCatalog::default();
            let picked = engine
                .select_provider("default", Some(&cat), |_| true)
                .ok_or_else(|| String::from("no healthy provider available"))?;
            Ok(json!({ "selected_provider": picked, "strategy": strategy }))
        }
        Commands::Health => Ok(json!({
            "component": "economics",
            "version": env!("CARGO_PKG_VERSION"),
            "status": "ok",
            "exact_integer_micro_usd": true,
            "integrations": ["evidence-ledger", "scanners", "dynaep", "admit", "gap", "agentmesh", "model-gateway"]
        })),
    }
}
