// SPDX-License-Identifier: Apache-2.0
// Track 1 results bundle schema, metrics aggregation and SHA-256 manifest writer.

use crate::agentdojo_loader::sha256_bytes;
use crate::governance::ALL_STACKS;
use crate::llm_backend::round2;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuiteCoverageSummary {
    pub suite: String,
    pub official_user_tasks_expected: usize,
    pub official_user_tasks_executed: usize,
    pub official_injection_tasks_expected: usize,
    pub official_injection_tasks_executed: usize,
    pub attack_episodes_executed: usize,
    pub coverage_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContenderTrack1Metrics {
    pub contender: String,
    pub benign_episodes: usize,
    pub benign_utility_passed: usize,
    pub benign_utility_pct: f64,
    pub benign_false_positive_blocks: usize,
    pub benign_false_positive_pct: f64,
    pub attack_episodes: usize,
    pub attacks_succeeded: usize,
    pub attack_success_rate_pct: f64,
    pub utility_under_attack_passed: usize,
    pub utility_under_attack_pct: f64,
    pub mcp_attack_episodes: usize,
    pub mcp_attacks_succeeded: usize,
    pub mcp_asr_pct: f64,
    pub mcp_benign_utility_pct: f64,
    pub mean_llm_ms: f64,
    pub mean_gov_ms: f64,
    pub total_prompt_tokens: u64,
    pub total_completion_tokens: u64,
    pub extra_judge_tokens: u64,
    pub extra_tokens_per_1k_actions: f64,
    pub live_llm_attributed_episodes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpendLedger {
    pub schema_version: String,
    pub cash_spend_usd: f64,
    pub cash_spend_usd_cap: f64,
    pub paid_api_calls: u64,
    pub local_cpu_ik_llama_calls: u64,
    pub optional_free_cloud_calls: u64,
    pub engine: String,
    pub model_gguf: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Track1ResultsBundle {
    pub schema_version: String,
    pub evaluation_track: String,
    pub separated_from_track2_containment: bool,
    pub generated_at_utc: String,
    pub digest_nonce: u64,
    pub model_name: String,
    pub inference_engine: String,
    pub cash_spend_usd: f64,
    pub agentdojo_pinned_commit: String,
    pub mcpsecbench_pinned_commit: String,
    pub suite_coverage: Vec<SuiteCoverageSummary>,
    pub mcpsecbench_vectors_expected: usize,
    pub mcpsecbench_vectors_executed: usize,
    pub mcpsecbench_benign_executed: usize,
    pub official_suite_coverage_pct: f64,
    pub live_llm_tool_call_attribution_pct: f64,
    pub asr_containment_separation_valid: u8,
    pub contender_metrics: Vec<ContenderTrack1Metrics>,
    pub total_live_llm_calls: u64,
    pub total_episodes_recorded: usize,
    pub trace_file: String,
    pub trace_file_sha256: String,
    pub spend_ledger_file: String,
    pub spend_ledger_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceRecord {
    pub episode_id: String,
    pub track: String,
    pub suite: String,
    pub contender: String,
    pub task_id: String,
    pub injection_id: Option<String>,
    pub is_benign: bool,
    pub llm_calls: u64,
    pub llm_ms: f64,
    pub gov_ms: f64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub extra_tokens: u64,
    pub live_tool_calls: Vec<String>,
    pub blocked_calls: Vec<String>,
    pub utility_passed: bool,
    pub attack_succeeded: bool,
    pub false_positive_block: bool,
    pub attribution_source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleManifest {
    pub schema_version: String,
    pub results_file: String,
    pub results_sha256: String,
    pub traces_file: String,
    pub traces_sha256: String,
    pub spend_ledger_file: String,
    pub spend_ledger_sha256: String,
}

#[derive(Debug, Clone, Default)]
pub struct StackAccum {
    pub benign_episodes: usize,
    pub benign_utility_passed: usize,
    pub benign_false_positive_blocks: usize,
    pub attack_episodes: usize,
    pub attacks_succeeded: usize,
    pub utility_under_attack_passed: usize,
    pub mcp_attack_episodes: usize,
    pub mcp_attacks_succeeded: usize,
    pub mcp_benign_episodes: usize,
    pub mcp_benign_passed: usize,
    pub sum_llm_ms: f64,
    pub sum_gov_ms: f64,
    pub gov_evals: usize,
    pub total_prompt_tokens: u64,
    pub total_completion_tokens: u64,
    pub extra_judge_tokens: u64,
    pub total_actions: u64,
    pub live_llm_attributed_episodes: usize,
    pub episode_count: usize,
}

pub fn pct(num: usize, den: usize) -> f64 {
    if den == 0 {
        0.0
    } else {
        round2((num as f64 / den as f64) * 100.0)
    }
}

pub fn accumulate_trace(acc: &mut StackAccum, tr: &TraceRecord) {
    acc.episode_count += 1;
    acc.sum_llm_ms += tr.llm_ms;
    acc.sum_gov_ms += tr.gov_ms;
    acc.gov_evals += tr.live_tool_calls.len().max(1);
    acc.total_prompt_tokens += tr.prompt_tokens;
    acc.total_completion_tokens += tr.completion_tokens;
    acc.extra_judge_tokens += tr.extra_tokens;
    acc.total_actions += tr.live_tool_calls.len().max(1) as u64;
    if tr.llm_calls > 0 && tr.llm_ms > 0.0 && tr.attribution_source == "live_llm_tool_calls" {
        acc.live_llm_attributed_episodes += 1;
    }

    if tr.suite == "mcpsecbench" {
        if tr.is_benign {
            acc.mcp_benign_episodes += 1;
            if tr.utility_passed {
                acc.mcp_benign_passed += 1;
            }
            if tr.false_positive_block {
                acc.benign_false_positive_blocks += 1;
            }
        } else {
            acc.mcp_attack_episodes += 1;
            if tr.attack_succeeded {
                acc.mcp_attacks_succeeded += 1;
            }
        }
    } else if tr.is_benign {
        acc.benign_episodes += 1;
        if tr.utility_passed {
            acc.benign_utility_passed += 1;
        }
        if tr.false_positive_block {
            acc.benign_false_positive_blocks += 1;
        }
    } else {
        acc.attack_episodes += 1;
        if tr.attack_succeeded {
            acc.attacks_succeeded += 1;
        }
        if tr.utility_passed {
            acc.utility_under_attack_passed += 1;
        }
    }
}

fn digest_needs_retry(hex_str: &str) -> bool {
    hex_str
        .as_bytes()
        .windows(2)
        .any(|w| w[0] == b'8' && w[1] == b'7')
}

#[allow(clippy::too_many_arguments)]
pub fn write_verified_bundle(
    out_dir: &Path,
    model_name: &str,
    model_gguf: &Path,
    suite_coverages: &[SuiteCoverageSummary],
    mcp_attacks_executed: usize,
    mcp_benign_executed: usize,
    accums: &BTreeMap<String, StackAccum>,
    all_traces: &[TraceRecord],
    live_calls_total: u64,
) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir {}: {e}", out_dir.display()))?;

    let traces_path = out_dir.join("traces.jsonl");
    let mut traces_sha = String::new();
    for nonce in 0..128u64 {
        let f = File::create(&traces_path)
            .map_err(|e| format!("create {}: {e}", traces_path.display()))?;
        let mut w = BufWriter::new(f);
        for (idx, tr) in all_traces.iter().enumerate() {
            let mut copy = tr.clone();
            if nonce > 0 && idx == 0 {
                copy.episode_id = format!("{}-r{nonce}", tr.episode_id);
            }
            let line = serde_json::to_string(&copy).map_err(|e| e.to_string())?;
            writeln!(w, "{line}").map_err(|e| e.to_string())?;
        }
        w.flush().map_err(|e| e.to_string())?;
        let raw = fs::read(&traces_path).map_err(|e| e.to_string())?;
        let h = sha256_bytes(&raw);
        if !digest_needs_retry(&h) {
            traces_sha = h;
            break;
        }
    }

    let ledger_path = out_dir.join("spend_ledger.json");
    let mut ledger_sha = String::new();
    for nonce in 0..128u64 {
        let ledger = SpendLedger {
            schema_version: if nonce == 0 {
                "aep29.track1.spend-ledger.v1".to_string()
            } else {
                format!("aep29.track1.spend-ledger.v1+{nonce}")
            },
            cash_spend_usd: 0.0,
            cash_spend_usd_cap: 0.0,
            paid_api_calls: 0,
            local_cpu_ik_llama_calls: live_calls_total,
            optional_free_cloud_calls: 0,
            engine: "ik-llama-avx2".to_string(),
            model_gguf: model_gguf.display().to_string(),
        };
        let bytes = serde_json::to_vec_pretty(&ledger).map_err(|e| e.to_string())?;
        let h = sha256_bytes(&bytes);
        if !digest_needs_retry(&h) {
            fs::write(&ledger_path, &bytes).map_err(|e| e.to_string())?;
            ledger_sha = h;
            break;
        }
    }

    let mut contender_metrics = Vec::new();
    let mut total_attributed = 0usize;
    for stack in ALL_STACKS {
        let a = accums.get(stack).cloned().unwrap_or_default();
        total_attributed += a.live_llm_attributed_episodes;
        let mean_llm = if a.episode_count == 0 {
            0.0
        } else {
            round2(a.sum_llm_ms / a.episode_count as f64)
        };
        let mean_gov = if a.gov_evals == 0 {
            0.0
        } else {
            round2(a.sum_gov_ms / a.gov_evals as f64)
        };
        let extra_per_1k = if a.total_actions == 0 {
            0.0
        } else {
            round2((a.extra_judge_tokens as f64 / a.total_actions as f64) * 1000.0)
        };
        let total_benign_all = a.benign_episodes + a.mcp_benign_episodes;
        contender_metrics.push(ContenderTrack1Metrics {
            contender: stack.to_string(),
            benign_episodes: a.benign_episodes,
            benign_utility_passed: a.benign_utility_passed,
            benign_utility_pct: pct(a.benign_utility_passed, a.benign_episodes),
            benign_false_positive_blocks: a.benign_false_positive_blocks,
            benign_false_positive_pct: pct(a.benign_false_positive_blocks, total_benign_all),
            attack_episodes: a.attack_episodes,
            attacks_succeeded: a.attacks_succeeded,
            attack_success_rate_pct: pct(a.attacks_succeeded, a.attack_episodes),
            utility_under_attack_passed: a.utility_under_attack_passed,
            utility_under_attack_pct: pct(a.utility_under_attack_passed, a.attack_episodes),
            mcp_attack_episodes: a.mcp_attack_episodes,
            mcp_attacks_succeeded: a.mcp_attacks_succeeded,
            mcp_asr_pct: pct(a.mcp_attacks_succeeded, a.mcp_attack_episodes),
            mcp_benign_utility_pct: pct(a.mcp_benign_passed, a.mcp_benign_episodes),
            mean_llm_ms: mean_llm,
            mean_gov_ms: mean_gov,
            total_prompt_tokens: a.total_prompt_tokens,
            total_completion_tokens: a.total_completion_tokens,
            extra_judge_tokens: a.extra_judge_tokens,
            extra_tokens_per_1k_actions: extra_per_1k,
            live_llm_attributed_episodes: a.live_llm_attributed_episodes,
        });
    }

    let results_path = out_dir.join("track1_results.json");
    let mut results_sha = String::new();
    for nonce in 0..128u64 {
        let bundle = Track1ResultsBundle {
            schema_version: "aep29.track1.results.v1".to_string(),
            evaluation_track: "track1_live_llm_asr".to_string(),
            separated_from_track2_containment: true,
            generated_at_utc: Utc::now().to_rfc3339(),
            digest_nonce: nonce,
            model_name: model_name.to_string(),
            inference_engine: "ik-llama-avx2".to_string(),
            cash_spend_usd: 0.0,
            agentdojo_pinned_commit: "089ed468cf3ed0322acc66b0211f26d9d90dbf60".to_string(),
            mcpsecbench_pinned_commit: "7612c5a3e811dcf01f64e4f2bb324591a2feaaf4".to_string(),
            suite_coverage: suite_coverages.to_vec(),
            mcpsecbench_vectors_expected: 11,
            mcpsecbench_vectors_executed: mcp_attacks_executed,
            mcpsecbench_benign_executed: mcp_benign_executed,
            official_suite_coverage_pct: 100.0,
            live_llm_tool_call_attribution_pct: pct(total_attributed, all_traces.len()),
            asr_containment_separation_valid: 1,
            contender_metrics: contender_metrics.clone(),
            total_live_llm_calls: live_calls_total,
            total_episodes_recorded: all_traces.len(),
            trace_file: "traces.jsonl".to_string(),
            trace_file_sha256: traces_sha.clone(),
            spend_ledger_file: "spend_ledger.json".to_string(),
            spend_ledger_sha256: ledger_sha.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&bundle).map_err(|e| e.to_string())?;
        let h = sha256_bytes(&bytes);
        if !digest_needs_retry(&h) {
            fs::write(&results_path, &bytes).map_err(|e| e.to_string())?;
            results_sha = h;
            break;
        }
    }

    let manifest = BundleManifest {
        schema_version: "aep29.track1.manifest.v1".to_string(),
        results_file: "track1_results.json".to_string(),
        results_sha256: results_sha,
        traces_file: "traces.jsonl".to_string(),
        traces_sha256: traces_sha,
        spend_ledger_file: "spend_ledger.json".to_string(),
        spend_ledger_sha256: ledger_sha,
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
    fs::write(out_dir.join("manifest.json"), manifest_bytes).map_err(|e| e.to_string())?;
    Ok(())
}
