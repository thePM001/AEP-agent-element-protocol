/**
 * AEP Economics - Balance Engine
 * Deterministic smooth weighted round-robin, EWMA/p95 latency tracking
 * and cost-aware / cost-latency-pareto routing.
 * AEP 2.9
 */

import type { PriceCatalog } from "./pricing.js";
import { BalanceConfig, ProviderId, ModelId } from "./types.js";

function isLatencyStrategy(strat: string): boolean {
  return (
    strat === "latency" ||
    strat === "lowest-latency" ||
    strat === "latency-based" ||
    strat === "balanced-latency" ||
    strat === "model-latency"
  );
}

export class BalanceEngine {
  private configs: Map<string, BalanceConfig>;
  private latencyCache: Map<string, number[]>;
  private ewmaCache: Map<string, number>;
  private swrrState: Map<string, Map<string, number>>;

  constructor(configs: Record<string, BalanceConfig>) {
    this.configs = new Map(Object.entries(configs));
    this.latencyCache = new Map();
    this.ewmaCache = new Map();
    this.swrrState = new Map();
  }

  getMeanLatency(key: string): number | null {
    const samples = this.latencyCache.get(key);
    if (!samples || samples.length === 0) return null;
    return samples.reduce((a, b) => a + b, 0) / samples.length;
  }

  getEwmaLatency(key: string): number | null {
    return this.ewmaCache.get(key) ?? null;
  }

  getP95Latency(key: string): number | null {
    const samples = this.latencyCache.get(key);
    if (!samples || samples.length === 0) return null;
    const sorted = [...samples].sort((a, b) => a - b);
    const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(sorted.length * 0.95) - 1));
    return sorted[idx] ?? null;
  }

  private pickDeterministicSwrr<T extends { weight: number }>(
    bucketKey: string,
    items: T[],
    getId: (t: T) => string,
  ): T | null {
    const first = items[0];
    if (!first) return null;
    const total = items.reduce((s, x) => s + x.weight, 0);
    if (total <= 0) return first;
    let state = this.swrrState.get(bucketKey);
    if (!state) {
      state = new Map();
      this.swrrState.set(bucketKey, state);
    }
    let best = first;
    let bestVal = -Infinity;
    for (const item of items) {
      const id = getId(item);
      const cur = (state.get(id) ?? 0) + item.weight;
      state.set(id, cur);
      if (cur > bestVal) {
        bestVal = cur;
        best = item;
      }
    }
    const bestId = getId(best);
    state.set(bestId, (state.get(bestId) ?? 0) - total);
    return best;
  }

  selectProvider(
    endpointType: string,
    isHealthy?: (provider: ProviderId) => boolean,
    catalog?: PriceCatalog,
  ): ProviderId | null {
    const config = this.configs.get(endpointType);
    const rawProviders = config?.providers;
    if (!rawProviders || rawProviders.length === 0) return null;

    const providers = isHealthy
      ? rawProviders.filter((p) => isHealthy(p.provider))
      : rawProviders;
    const first = providers[0];
    if (!first) return null;

    const strat = String(config.strategy);
    if (strat === "cost-optimized" && catalog) {
      let best: ProviderId | null = null;
      let bestCost = Infinity;
      for (const p of providers) {
        const entries = catalog.listByProvider(p.provider);
        const minCost = entries.reduce(
          (m, e) => Math.min(m, e.price.prompt + e.price.completion),
          Infinity,
        );
        if (minCost < bestCost) {
          bestCost = minCost;
          best = p.provider;
        }
      }
      if (best !== null) return best;
    }

    if (strat === "cost-latency-pareto") {
      let best: ProviderId | null = null;
      let bestScore = Infinity;
      for (const p of providers) {
        const cost = catalog
          ? catalog
              .listByProvider(p.provider)
              .reduce((m, e) => Math.min(m, e.price.prompt + e.price.completion), Infinity)
          : 1;
        const safeCost = Number.isFinite(cost) && cost > 0 ? cost : 1;
        const lat = this.getEwmaLatency(p.provider) ?? this.getMeanLatency(p.provider) ?? 100;
        const score = safeCost * Math.max(1, lat);
        if (score < bestScore) {
          bestScore = score;
          best = p.provider;
        }
      }
      if (best !== null) return best;
    }

    if (isLatencyStrategy(strat)) {
      let bestProvider: ProviderId | null = null;
      let bestMean = Infinity;
      for (const p of providers) {
        const mean = this.getMeanLatency(p.provider);
        if (mean !== null && mean < bestMean) {
          bestMean = mean;
          bestProvider = p.provider;
        }
      }
      if (bestProvider !== null) return bestProvider;
    }

    if (config.deterministic) {
      return this.pickDeterministicSwrr(`prov:${endpointType}`, providers, (p) => p.provider)?.provider ?? first.provider;
    }

    const totalWeight = providers.reduce((sum, p) => sum + p.weight, 0);
    if (totalWeight <= 0) return first.provider;
    let r = Math.random() * totalWeight;
    let picked = first;
    for (const p of providers) {
      picked = p;
      r -= p.weight;
      if (r <= 0) return p.provider;
    }
    return picked.provider;
  }

  rankProviders(
    endpointType: string,
    isHealthy?: (provider: ProviderId) => boolean,
  ): ProviderId[] {
    const config = this.configs.get(endpointType);
    const rawProviders = config?.providers ?? [];
    const providers = isHealthy
      ? rawProviders.filter((p) => isHealthy(p.provider))
      : [...rawProviders];
    if (providers.length === 0) return [];

    const strat = String(config?.strategy ?? "");
    if (isLatencyStrategy(strat)) {
      return [...providers]
        .sort((a, b) => {
          const la = this.getMeanLatency(a.provider) ?? Number.POSITIVE_INFINITY;
          const lb = this.getMeanLatency(b.provider) ?? Number.POSITIVE_INFINITY;
          if (la !== lb) return la - lb;
          return b.weight - a.weight;
        })
        .map((p) => p.provider);
    }

    return [...providers]
      .sort((a, b) => b.weight - a.weight)
      .map((p) => p.provider);
  }

  resolveModel(
    endpointType: string,
    isHealthy?: (provider: ProviderId) => boolean,
    catalog?: PriceCatalog,
  ): ModelId | null {
    const config = this.configs.get(endpointType);
    const rawModels = config?.models;
    if (!rawModels || rawModels.length === 0) return null;

    const models = isHealthy
      ? rawModels.filter((m) => {
          const provider = m.model.includes("/") ? (m.model.split("/")[0] ?? "") : "";
          return provider === "" || isHealthy(provider);
        })
      : rawModels;
    const first = models[0];
    if (!first) return null;

    const strat = String(config.strategy);
    if (strat === "cost-optimized" && catalog) {
      const cheapest = catalog.findCheapest(models.map((m) => m.model));
      if (cheapest) return `${cheapest.provider}/${cheapest.model}`;
    }

    if (isLatencyStrategy(strat)) {
      let bestModel: ModelId | null = null;
      let bestMean = Infinity;
      for (const m of models) {
        const provider = m.model.includes("/") ? (m.model.split("/")[0] ?? m.model) : m.model;
        const mean = this.getMeanLatency(m.model) ?? this.getMeanLatency(provider);
        if (mean !== null && mean < bestMean) {
          bestMean = mean;
          bestModel = m.model;
        }
      }
      if (bestModel !== null) return bestModel;
    }

    if (config.deterministic) {
      return this.pickDeterministicSwrr(`model:${endpointType}`, models, (m) => m.model)?.model ?? first.model;
    }

    const totalWeight = models.reduce((sum, m) => sum + m.weight, 0);
    if (totalWeight <= 0) return first.model;
    let r = Math.random() * totalWeight;
    let picked = first;
    for (const m of models) {
      picked = m;
      r -= m.weight;
      if (r <= 0) return m.model;
    }
    return picked.model;
  }

  recordLatency(provider: ProviderId, latencyMs: number): void {
    if (!Number.isFinite(latencyMs) || latencyMs < 0) return;
    const latencies = this.latencyCache.get(provider) || [];
    latencies.push(latencyMs);
    if (latencies.length > 100) latencies.shift();
    this.latencyCache.set(provider, latencies);
    const prev = this.ewmaCache.get(provider);
    this.ewmaCache.set(provider, prev === undefined ? latencyMs : prev * 0.75 + latencyMs * 0.25);
  }

  validate(): string[] {
    const errors: string[] = [];
    for (const [key, config] of this.configs) {
      if (!config.providers || config.providers.length === 0) {
        errors.push(key + ": strategy requires non-empty providers list");
      }
      if (config.models && config.models.length > 0) {
        const totalWeight = config.models.reduce((s, m) => s + m.weight, 0);
        if (totalWeight <= 0) {
          errors.push(key + ": model weights must sum to > 0, got " + totalWeight);
        }
      }
    }
    return errors;
  }

  testDefaults(): BalanceConfig {
    return {
      strategy: "provider-weighted",
      providers: [
        { provider: "openai", weight: 0.5 },
        { provider: "anthropic", weight: 0.3 },
        { provider: "deepseek", weight: 0.2 },
      ],
    };
  }
}

export function createBalanceEngine(configs?: Record<string, BalanceConfig>): BalanceEngine {
  return new BalanceEngine(configs || {});
}
