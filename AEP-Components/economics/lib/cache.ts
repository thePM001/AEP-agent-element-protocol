/**
 * AEP Economics - Policy-Scoped Deterministic Exact-Match Response-Cost Cache
 * Implements SemanticCacheConfig with bounded LRU + TTL and canonical SHA-256 keys,
 * returning from_cache: true and 0 marginal provider micro-USD on verified hits.
 */

import { createHash } from "node:crypto";
import type { CostEstimate, SemanticCacheConfig } from "./types.js";
import { DEFAULT_SEMANTIC_CACHE } from "./types.js";

export interface CachedEconomicResponse {
  responseText: string;
  responseSha256: string;
  storedAtMs: number;
  expiresAtMs: number;
  estimate: CostEstimate;
}

export class ExactResponseCache {
  private readonly config: SemanticCacheConfig;
  private readonly maxEntries: number;
  private readonly entries = new Map<string, CachedEconomicResponse>();
  private hitsCount = 0;
  private missesCount = 0;

  constructor(config: Partial<SemanticCacheConfig> = {}) {
    this.config = { ...DEFAULT_SEMANTIC_CACHE, ...config };
    this.maxEntries = Math.max(0, Math.floor(this.config.max_entries ?? 1024));
  }

  static computeKey(
    policyScopeHash: string,
    scopeId: string,
    provider: string,
    model: string,
    canonicalRequest: string,
  ): string {
    return createHash("sha256")
      .update(`aep-economics-cache-v1|${policyScopeHash}|${scopeId}|${provider}|${model}|${canonicalRequest}`)
      .digest("hex");
  }

  get(key: string, nowMs: number = Date.now()): CachedEconomicResponse | null {
    if (!this.config.enabled) {
      this.missesCount++;
      return null;
    }
    const found = this.entries.get(key);
    if (!found) {
      this.missesCount++;
      return null;
    }
    if (nowMs > found.expiresAtMs) {
      this.entries.delete(key);
      this.missesCount++;
      return null;
    }
    // Refresh LRU recency
    this.entries.delete(key);
    this.entries.set(key, found);
    this.hitsCount++;
    return found;
  }

  put(
    key: string,
    responseText: string,
    provider: string,
    model: string,
    nowMs: number = Date.now(),
  ): void {
    if (!this.config.enabled || this.maxEntries === 0) return;
    const responseSha256 = createHash("sha256").update(responseText, "utf8").digest("hex");
    if (this.entries.has(key)) {
      this.entries.delete(key);
    } else if (this.entries.size >= this.maxEntries) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey !== undefined) {
        this.entries.delete(oldestKey);
      }
    }
    this.entries.set(key, {
      responseText,
      responseSha256,
      storedAtMs: nowMs,
      expiresAtMs: nowMs + this.config.ttl_seconds * 1000,
      estimate: {
        estimated_input_tokens: 0,
        estimated_output_tokens: 0,
        estimated_prompt_micro_usd: 0,
        estimated_completion_micro_usd: 0,
        provider,
        model,
        price_per_million_prompt: 0,
        price_per_million_completion: 0,
        from_cache: true,
      },
    });
  }

  get hits(): number {
    return this.hitsCount;
  }

  get misses(): number {
    return this.missesCount;
  }

  get size(): number {
    return this.entries.size;
  }
}

export function createExactResponseCache(config?: Partial<SemanticCacheConfig>): ExactResponseCache {
  return new ExactResponseCache(config);
}
