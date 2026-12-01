/**
 * AEP Economics - Cost Estimator
 * Token count estimation and micro-USD cost computation
 * AEP 2.9
 */

import { CostEstimate, PriceCatalogEntry, ProviderId } from './types.js';

export function estimateTokens(text: string): number {
  if (!text || text.length === 0) return 0;
  // Split on any whitespace, and take the max against char-based estimation so
  // spaceless, CJK or minified payloads cannot bypass cost limits.
  const words = text.split(/\s+/).filter(function(w) { return w.length > 0; });
  if (words.length > 0) {
    const nonWsLen = text.replace(/\s+/g, "").length;
    return Math.max(Math.ceil(words.length * 1.3), Math.ceil(nonWsLen / 4));
  }
  return Math.ceil(text.length / 4);
}

export interface EstimateInput {
  prompt_text?: string;
  prompt_tokens?: number;
  expected_output_tokens?: number;
  provider: ProviderId;
  model: string;
  price_entry: PriceCatalogEntry;
}

export function estimateCost(input: EstimateInput): CostEstimate {
  const pt = input.prompt_tokens !== undefined ? input.prompt_tokens : estimateTokens(input.prompt_text || "");
  const ot = input.expected_output_tokens !== undefined ? input.expected_output_tokens : Math.ceil(pt * 0.3);
  const p = input.price_entry.price;
  // M-9: micro-USD = tokens * (price_per_million) / 1e6 * 1e6 = tokens * price_per_million / 1? 
  // Correct: cost_usd = tokens/1e6 * price; micro = cost_usd * 1e6 = tokens * price
  const pmu = pt * p.prompt;
  const estimate: CostEstimate = {
    estimated_input_tokens: pt, estimated_output_tokens: ot,
    estimated_prompt_micro_usd: Math.round(pmu * 100) / 100,
    provider: input.provider, model: input.model,
    price_per_million_prompt: p.prompt, price_per_million_completion: p.completion,
    from_cache: false,
  };
  if (ot > 0) {
    estimate.estimated_completion_micro_usd = Math.round(ot * p.completion * 100) / 100;
  }
  return estimate;
}

export function estimateCostFromUsage(
  it: number, ot: number, provider: ProviderId, model: string, pe: PriceCatalogEntry,
): CostEstimate {
  const pmu = it * pe.price.prompt;
  const cmu = ot * pe.price.completion;
  return {
    estimated_input_tokens: it, estimated_output_tokens: ot,
    estimated_prompt_micro_usd: Math.round(pmu * 100) / 100,
    estimated_completion_micro_usd: Math.round(cmu * 100) / 100,
    provider, model,
    price_per_million_prompt: pe.price.prompt, price_per_million_completion: pe.price.completion,
    from_cache: false,
  };
}

export function microUsdToUsd(mu: number): string { return "$" + (mu / 1000000).toFixed(6); }
export function totalMicroUsd(e: CostEstimate): number { return e.estimated_prompt_micro_usd + (e.estimated_completion_micro_usd || 0); }
