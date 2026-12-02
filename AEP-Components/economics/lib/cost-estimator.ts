/**
 * AEP Economics - Cost Estimator
 * Scanners-normalized token count estimation and exact micro-USD cost computation
 * with cache_read / cache_write pricing and max_output_tokens ceiling enforcement.
 * AEP 2.9
 */

import { normalizeTextForCost } from "./scanner-guard.js";
import { CostEstimate, PriceCatalogEntry, ProviderId } from "./types.js";

export function estimateTokens(text: string): number {
  if (!text || text.length === 0) return 0;
  const normalized = normalizeTextForCost(text);
  const rawWords = text.split(/\s+/).filter((w) => w.length > 0);
  const normWords = normalized.split(/\s+/).filter((w) => w.length > 0);
  const wordCount = Math.max(rawWords.length, normWords.length);
  if (wordCount > 0) {
    const rawNonWsBytes = Buffer.byteLength(text.replace(/\s+/g, ""), "utf8");
    const normNonWsBytes = Buffer.byteLength(normalized.replace(/\s+/g, ""), "utf8");
    return Math.max(
      Math.ceil(wordCount * 1.3),
      Math.ceil(Math.max(rawNonWsBytes, normNonWsBytes) / 4),
    );
  }
  return Math.ceil(Buffer.byteLength(text, "utf8") / 4);
}

/** Exact integer micro-USD calculation (ceiling) matching Rust `ModelPrice::cost_for_tokens_ceil`. */
export function costForTokensExactMicroUsd(tokens: number, rateUsdPerMillion: number): number {
  if (!Number.isFinite(tokens) || !Number.isFinite(rateUsdPerMillion) || tokens <= 0 || rateUsdPerMillion <= 0) {
    return 0;
  }
  const scaledRate = BigInt(Math.round(rateUsdPerMillion * 1_000_000));
  const tok = BigInt(Math.trunc(tokens));
  const micro = (tok * scaledRate + 999_999n) / 1_000_000n;
  return Number(micro);
}

export interface EstimateInput {
  prompt_text?: string;
  prompt_tokens?: number;
  expected_output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
  provider: ProviderId;
  model: string;
  price_entry: PriceCatalogEntry;
}

export function estimateCost(input: EstimateInput): CostEstimate {
  const pt =
    input.prompt_tokens !== undefined
      ? input.prompt_tokens
      : estimateTokens(input.prompt_text || "");
  const rawOt =
    input.expected_output_tokens !== undefined
      ? input.expected_output_tokens
      : Math.ceil(pt * 0.3);
  const ot =
    input.price_entry.max_output_tokens !== undefined
      ? Math.min(rawOt, input.price_entry.max_output_tokens)
      : rawOt;
  const cr = input.cache_read_tokens ?? 0;
  const cw = input.cache_write_tokens ?? 0;
  const p = input.price_entry.price;

  const pmu = pt * p.prompt;
  const estimate: CostEstimate = {
    estimated_input_tokens: pt,
    estimated_output_tokens: ot,
    estimated_prompt_micro_usd: Math.round(pmu * 100) / 100,
    provider: input.provider,
    model: input.model,
    price_per_million_prompt: p.prompt,
    price_per_million_completion: p.completion,
    from_cache: false,
  };
  if (ot > 0) {
    estimate.estimated_completion_micro_usd = Math.round(ot * p.completion * 100) / 100;
  }
  if (cr > 0) {
    estimate.cache_read_tokens = cr;
    const rate = p.cache_read ?? p.prompt;
    estimate.estimated_cache_read_micro_usd = Math.round(cr * rate * 100) / 100;
  }
  if (cw > 0) {
    estimate.cache_write_tokens = cw;
    const rate = p.cache_write ?? p.prompt;
    estimate.estimated_cache_write_micro_usd = Math.round(cw * rate * 100) / 100;
  }
  return estimate;
}

export function estimateCostFromUsage(
  it: number,
  ot: number,
  provider: ProviderId,
  model: string,
  pe: PriceCatalogEntry,
  cacheReadTokens: number = 0,
  cacheWriteTokens: number = 0,
): CostEstimate {
  const p = pe.price;
  const pmu = it * p.prompt;
  const cmu = ot * p.completion;
  const res: CostEstimate = {
    estimated_input_tokens: it,
    estimated_output_tokens: ot,
    estimated_prompt_micro_usd: Math.round(pmu * 100) / 100,
    estimated_completion_micro_usd: Math.round(cmu * 100) / 100,
    provider,
    model,
    price_per_million_prompt: p.prompt,
    price_per_million_completion: p.completion,
    from_cache: false,
  };
  if (cacheReadTokens > 0) {
    res.cache_read_tokens = cacheReadTokens;
    res.estimated_cache_read_micro_usd =
      Math.round(cacheReadTokens * (p.cache_read ?? p.prompt) * 100) / 100;
  }
  if (cacheWriteTokens > 0) {
    res.cache_write_tokens = cacheWriteTokens;
    res.estimated_cache_write_micro_usd =
      Math.round(cacheWriteTokens * (p.cache_write ?? p.prompt) * 100) / 100;
  }
  return res;
}

export function microUsdToUsd(mu: number): string {
  return "$" + (mu / 1_000_000).toFixed(6);
}

export function totalMicroUsd(e: CostEstimate): number {
  return (
    e.estimated_prompt_micro_usd +
    (e.estimated_completion_micro_usd ?? 0) +
    (e.estimated_cache_read_micro_usd ?? 0) +
    (e.estimated_cache_write_micro_usd ?? 0)
  );
}
