//! Standalone CLI for AEP 2.9 Component 14 (Economics).

use aep_economics::{
    estimate_cost, format_cli_fa_escalation_hint, format_entitlement_stderr_hint,
    hint_for_error_text, load_economics_gap_policy, parse_payment_required_header,
    validate_facilitator_url, BalanceConfig, BalanceEngine, BalanceStrategy, BudgetScopeContext,
    EntitlementDenial, EstimateInput, MicroUsd, ModelPrice, PriceCatalog, PriceCatalogEntry,
    WeightedTarget, ENV_NO_UPGRADE_HINT, FA_SKILL_URL, FA_X402_DISCOVERY_URL,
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
    /// Suppress optional stderr upgrade and escalation hints (emits 0 hint bytes).
    #[arg(long, short = 'q', global = true, default_value_t = false)]
    quiet: bool,
    /// Opt-in NLA Fa escalation pointer to https://fa.newlisbon.agency/SKILL.md.
    #[arg(long, global = true, default_value_t = false)]
    fa: bool,
    /// Opt-in x402 v2 autonomous commerce escalation pointer.
    #[arg(long, global = true, default_value_t = false)]
    x402: bool,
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
    /// Evaluate Runspace or PAM cartridge entitlement and emit Fa skill escalation hints on denial.
    CheckEntitlement {
        #[arg(long, default_value = "runspace")]
        kind: String,
        #[arg(long, default_value_t = false)]
        leased: bool,
        #[arg(long)]
        human_fallback_url: Option<String>,
    },
    /// Emit component readiness and configuration health summary.
    Health,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let quiet = cli.quiet;
    let fa_flag = cli.fa;
    let x402_flag = cli.x402;
    let no_hint_env = std::env::var(ENV_NO_UPGRADE_HINT).ok();
    match run(cli) {
        Ok(val) => {
            if let Ok(text) = serde_json::to_string_pretty(&val) {
                println!("{text}");
            }
            if fa_flag || x402_flag {
                if let Some(hint) =
                    format_cli_fa_escalation_hint(quiet, no_hint_env.as_deref(), x402_flag)
                {
                    eprintln!("{hint}");
                }
            }
            ExitCode::SUCCESS
        }
        Err((err, denial)) => {
            eprintln!("DENY: {err}");
            if let Some(d) = denial {
                if let Some(hint) =
                    format_entitlement_stderr_hint(&d, quiet, no_hint_env.as_deref())
                {
                    eprintln!("{hint}");
                }
            } else if let Some(hint) =
                hint_for_error_text(&err, quiet, no_hint_env.as_deref(), None)
            {
                eprintln!("{hint}");
            }
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<serde_json::Value, (String, Option<Box<EntitlementDenial>>)> {
    let fa_enabled = cli.fa || cli.x402;
    let map_err = |msg: String| (msg, None);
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
            .map_err(|e| map_err(e.to_string()))?;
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
            serde_json::to_value(est).map_err(|e| map_err(e.to_string()))
        }
        Commands::CheckPolicy { policy } => {
            let parsed = load_economics_gap_policy(&policy).map_err(|e| map_err(e.to_string()))?;
            Ok(json!({
                "valid": true,
                "policy": parsed
            }))
        }
        Commands::CheckFacilitator { url } => {
            validate_facilitator_url(&url).map_err(|e| map_err(e.to_string()))?;
            Ok(json!({ "allowed": true, "url": url }))
        }
        Commands::X402Parse402 { header } => {
            let challenge =
                parse_payment_required_header(&header).map_err(|e| map_err(e.to_string()))?;
            serde_json::to_value(challenge).map_err(|e| map_err(e.to_string()))
        }
        Commands::CheckBudget {
            policy,
            amount_micro_usd,
            session_id,
            agent_id,
            workspace_id,
            now_ms,
        } => {
            let parsed = load_economics_gap_policy(&policy).map_err(|e| map_err(e.to_string()))?;
            let enforcer = parsed.build_budget_enforcer();
            let ctx = BudgetScopeContext {
                session_id,
                agent_id,
                workspace_id,
                ..Default::default()
            };
            let status = enforcer.check_all(MicroUsd::new(amount_micro_usd), &ctx, now_ms);
            if !status.allowed {
                return Err(map_err(status.denied_reasons.join("; ")));
            }
            serde_json::to_value(status).map_err(|e| map_err(e.to_string()))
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
                .ok_or_else(|| map_err(String::from("no healthy provider available")))?;
            Ok(json!({ "selected_provider": picked, "strategy": strategy }))
        }
        Commands::CheckEntitlement {
            kind,
            leased,
            human_fallback_url,
        } => {
            let normalized = kind.trim().to_ascii_lowercase();
            let denial = match normalized.as_str() {
                "runspace" | "runspaces" => EntitlementDenial::runspace(
                    "local AEP 2.9 node lacks an active Runspaces .aep-cart lease",
                    human_fallback_url,
                ),
                "pam" => EntitlementDenial::pam(
                    "local AEP 2.9 node lacks an active PAM .aep-cart lease",
                    human_fallback_url,
                ),
                other => {
                    return Err(map_err(format!(
                        "unsupported entitlement kind '{other}' (expected runspace or pam)"
                    )));
                }
            };
            if leased {
                return Ok(json!({
                    "entitled": true,
                    "kind": normalized,
                    "sku_id": denial.sku_id,
                    "fa_skill_url": FA_SKILL_URL,
                }));
            }
            let err_text = denial.clone().into_error().to_string();
            Err((err_text, Some(Box::new(denial))))
        }
        Commands::Health => Ok(json!({
            "component": "economics",
            "version": env!("CARGO_PKG_VERSION"),
            "status": "ok",
            "exact_integer_micro_usd": true,
            "fa_escalation_enabled": fa_enabled,
            "fa_skill_url": FA_SKILL_URL,
            "fa_x402_discovery_url": FA_X402_DISCOVERY_URL,
            "integrations": ["evidence-ledger", "scanners", "dynaep", "admit", "gap", "agentmesh", "model-gateway"]
        })),
    }
}
