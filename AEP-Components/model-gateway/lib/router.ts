// AEP 2.9 - Multi-Provider Fallback and Governed Parallel Dispatch Router.
// Coordinates ModelMapper, BalanceEngine (latency/weighted) and FallbackManager
// to build ordered healthy candidate chains and execute race, hedged and consensus calls.

import type {
  ModelConfig,
  ModelProvider,
  ModelRequest,
  ModelResponse,
  ParallelDispatchConfig,
  ProviderCallOptions,
} from "./types.js";
import { ModelProviderSchema } from "./types.js";
import type { ProviderRegistry } from "./registry.js";
import { ModelMapper } from "../../economics/lib/model-mapping.js";
import type { EconomicsGatewayHooks } from "../../economics/lib/gateway-integration.js";

/** Classifies transient transport, timeout, rate-limit (429) and 5xx provider failures as retryable. */
export function isRetryableProviderError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  if (/\b(429|500|502|503|504|529)\b/.test(msg)) return true;
  if (/rate limit|timeout|timed out|econnreset|econnrefused|enotfound|socket|overloaded|unavailable/i.test(msg)) {
    return true;
  }
  return false;
}

/**
 * Builds the ordered list of candidate ModelConfigs by combining:
 * 1. Primary config + explicit candidateConfigs
 * 2. ModelMapper canonical alias resolution (when wired)
 * 3. BalanceEngine latency/weight ranking (when endpointType is configured)
 * 4. FallbackManager health filtering (healthy candidates first; unhealthy skipped when alternatives exist)
 */
export function resolveCandidateConfigs(params: {
  primary: ModelConfig;
  request: ModelRequest;
  candidateConfigs?: ModelConfig[];
  balanceEndpointType?: string;
  economics?: EconomicsGatewayHooks | null;
}): ModelConfig[] {
  const { primary, request, candidateConfigs = [], balanceEndpointType, economics } = params;
  const all: ModelConfig[] = [];

  const mapper = economics?.getModelMapper();
  const requestedModel = request.model ?? primary.model;
  const mappedIds = mapper && requestedModel ? mapper.resolve(requestedModel) : [];
  if (mappedIds.length > 0) {
    // Canonical model alias resolved: use the concrete provider/model targets first.
    for (const id of mappedIds) {
      const providerRaw = ModelMapper.providerFromId(id);
      const modelName = ModelMapper.modelFromId(id);
      const parsedProvider = ModelProviderSchema.safeParse(providerRaw);
      if (!parsedProvider.success || !modelName) continue;
      all.push({
        ...primary,
        provider: parsedProvider.data,
        model: modelName,
      });
    }
    all.push(...candidateConfigs);
  } else {
    all.push(primary, ...candidateConfigs);
  }

  // Deduplicate by provider + model + baseUrl.
  const deduped: ModelConfig[] = [];
  const seen = new Set<string>();
  for (const cfg of all) {
    const key = `${cfg.provider}|${cfg.model}|${cfg.baseUrl ?? ""}`;
    if (!seen.has(key)) {
      seen.add(key);
      deduped.push(cfg);
    }
  }

  // Reorder by BalanceEngine latency/weight ranking when configured.
  const balance = economics?.getBalanceEngine();
  let ordered = deduped;
  if (balance && balanceEndpointType) {
    const rankedProviders = balance.rankProviders(
      balanceEndpointType,
      (p) => economics?.isProviderHealthy(p) ?? true,
    );
    if (rankedProviders.length > 0) {
      const rankIndex = new Map<string, number>();
      rankedProviders.forEach((p, idx) => rankIndex.set(p, idx));
      ordered = [...deduped].sort((a, b) => {
        const ra = rankIndex.get(a.provider) ?? Number.MAX_SAFE_INTEGER;
        const rb = rankIndex.get(b.provider) ?? Number.MAX_SAFE_INTEGER;
        return ra - rb;
      });
    }
  }

  // Filter unhealthy providers when FallbackManager is wired.
  if (economics?.getFallbackManager()) {
    const healthy = ordered.filter((c) => economics.isProviderHealthy(c.provider));
    return healthy;
  }

  return ordered;
}

export interface ParallelDispatchResult {
  response: ModelResponse;
  selectedConfig: ModelConfig;
  attemptedProviders: ModelProvider[];
  branchResponses: ModelResponse[];
}

/**
 * Executes governed parallel dispatch across healthy candidate providers:
 * - race: runs up to maxConcurrency candidates concurrently and cancels losers on first success.
 * - hedged: dispatches primary first, starts hedged secondary after hedgeDelayMs if still pending.
 * - consensus: runs up to maxConcurrency candidates, requires minQuorum responses and selects
 *   majority agreement (falling back deterministically to the first lowest-latency response).
 */
export async function dispatchParallel(params: {
  parallel: ParallelDispatchConfig;
  request: ModelRequest;
  registry: ProviderRegistry;
  buildCallOptions: (cfg: ModelConfig, signal: AbortSignal) => ProviderCallOptions;
  economics?: EconomicsGatewayHooks | null;
  externalSignal?: AbortSignal;
}): Promise<ParallelDispatchResult> {
  const { parallel, request, registry, buildCallOptions, economics, externalSignal } = params;
  const maxConc = Math.max(1, Math.min(parallel.maxConcurrency ?? 4, parallel.candidates.length));

  const healthyCandidates = economics?.getFallbackManager()
    ? parallel.candidates.filter((c) => economics.isProviderHealthy(c.provider))
    : [...parallel.candidates];

  if (healthyCandidates.length === 0) {
    throw new Error("Parallel dispatch denied: no healthy candidate providers available");
  }

  const chosen = healthyCandidates.slice(0, maxConc);
  const attemptedProviders: ModelProvider[] = [];

  if (parallel.mode === "race") {
    const controllers = chosen.map(() => new AbortController());
    const abortAllExcept = (winnerIdx: number) => {
      controllers.forEach((ctrl, idx) => {
        if (idx !== winnerIdx && !ctrl.signal.aborted) {
          ctrl.abort(new Error("Parallel race winner settled"));
        }
      });
    };

    const onExternalAbort = () => abortAllExcept(-1);
    if (externalSignal) {
      if (externalSignal.aborted) onExternalAbort();
      else externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }

    try {
      const promises = chosen.map(async (cfg, idx) => {
        attemptedProviders.push(cfg.provider);
        const adapter = registry.resolve(cfg);
        const ctrl = controllers[idx];
        const callOpts = buildCallOptions(cfg, ctrl ? ctrl.signal : new AbortController().signal);
        try {
          const response = await adapter.complete(request, cfg, callOpts);
          abortAllExcept(idx);
          return { response, selectedConfig: cfg };
        } catch (err) {
          economics?.recordProviderErrorOnly(cfg, err);
          throw err;
        }
      });

      const winner = await Promise.any(promises);
      return {
        response: winner.response,
        selectedConfig: winner.selectedConfig,
        attemptedProviders,
        branchResponses: [winner.response],
      };
    } catch (aggErr) {
      if (aggErr instanceof AggregateError) {
        const reasons = aggErr.errors
          .map((e) => (e instanceof Error ? e.message : String(e)))
          .join("; ");
        throw new Error(`Parallel race failed across all candidates: ${reasons}`, {
          cause: aggErr,
        });
      }
      throw aggErr;
    } finally {
      if (externalSignal) {
        externalSignal.removeEventListener("abort", onExternalAbort);
      }
    }
  }

  if (parallel.mode === "hedged") {
    const hedgeDelayMs = Math.max(0, parallel.hedgeDelayMs ?? 150);
    const primaryCfg = chosen[0];
    if (!primaryCfg) {
      throw new Error("Parallel hedged dispatch requires at least one candidate");
    }
    const secondaryCfg = chosen[1];
    if (!secondaryCfg) {
      attemptedProviders.push(primaryCfg.provider);
      const adapter = registry.resolve(primaryCfg);
      const ctrl = new AbortController();
      const response = await adapter.complete(
        request,
        primaryCfg,
        buildCallOptions(primaryCfg, externalSignal ?? ctrl.signal),
      );
      return {
        response,
        selectedConfig: primaryCfg,
        attemptedProviders,
        branchResponses: [response],
      };
    }

    const primaryCtrl = new AbortController();
    const secondaryCtrl = new AbortController();
    const onExternalAbort = () => {
      primaryCtrl.abort(new Error("External abort"));
      secondaryCtrl.abort(new Error("External abort"));
    };
    if (externalSignal) {
      if (externalSignal.aborted) onExternalAbort();
      else externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }

    let hedgeTimer: ReturnType<typeof setTimeout> | undefined;
    let settled = false;

    try {
      return await new Promise<ParallelDispatchResult>((resolve, reject) => {
        const errors: string[] = [];
        let pendingCount = 1;

        const finishSuccess = (
          response: ModelResponse,
          selectedConfig: ModelConfig,
          cancelOther: AbortController,
        ) => {
          if (settled) return;
          settled = true;
          if (hedgeTimer !== undefined) clearTimeout(hedgeTimer);
          if (!cancelOther.signal.aborted) {
            cancelOther.abort(new Error("Hedged winner settled"));
          }
          resolve({
            response,
            selectedConfig,
            attemptedProviders,
            branchResponses: [response],
          });
        };

        const finishError = (cfg: ModelConfig, err: unknown) => {
          economics?.recordProviderErrorOnly(cfg, err);
          errors.push(err instanceof Error ? err.message : String(err));
          pendingCount--;
          if (pendingCount === 0 && !settled) {
            settled = true;
            if (hedgeTimer !== undefined) clearTimeout(hedgeTimer);
            reject(new Error(`Parallel hedged dispatch failed: ${errors.join("; ")}`));
          }
        };

        const launchSecondary = () => {
          if (settled) return;
          pendingCount++;
          attemptedProviders.push(secondaryCfg.provider);
          const secAdapter = registry.resolve(secondaryCfg);
          secAdapter
            .complete(request, secondaryCfg, buildCallOptions(secondaryCfg, secondaryCtrl.signal))
            .then((res) => finishSuccess(res, secondaryCfg, primaryCtrl))
            .catch((err) => finishError(secondaryCfg, err));
        };

        attemptedProviders.push(primaryCfg.provider);
        const primaryAdapter = registry.resolve(primaryCfg);
        hedgeTimer = setTimeout(launchSecondary, hedgeDelayMs);

        primaryAdapter
          .complete(request, primaryCfg, buildCallOptions(primaryCfg, primaryCtrl.signal))
          .then((res) => finishSuccess(res, primaryCfg, secondaryCtrl))
          .catch((err) => {
            if (!settled && pendingCount === 1) {
              if (hedgeTimer !== undefined) {
                clearTimeout(hedgeTimer);
                hedgeTimer = undefined;
              }
              launchSecondary();
            }
            finishError(primaryCfg, err);
          });
      });
    } finally {
      if (hedgeTimer !== undefined) clearTimeout(hedgeTimer);
      if (externalSignal) {
        externalSignal.removeEventListener("abort", onExternalAbort);
      }
    }
  }

  // Consensus mode: gather quorum responses and select majority normalized content.
  const minQuorum = Math.max(1, Math.min(parallel.minQuorum ?? 2, chosen.length));
  const results = await Promise.allSettled(
    chosen.map(async (cfg) => {
      attemptedProviders.push(cfg.provider);
      const adapter = registry.resolve(cfg);
      const ctrl = new AbortController();
      const response = await adapter.complete(
        request,
        cfg,
        buildCallOptions(cfg, externalSignal ?? ctrl.signal),
      );
      return { response, cfg };
    }),
  );

  const succeeded: Array<{ response: ModelResponse; cfg: ModelConfig }> = [];
  const failureMessages: string[] = [];
  results.forEach((res, idx) => {
    const cfg = chosen[idx];
    if (res.status === "fulfilled") {
      succeeded.push(res.value);
    } else {
      if (cfg) economics?.recordProviderErrorOnly(cfg, res.reason);
      failureMessages.push(
        res.reason instanceof Error ? res.reason.message : String(res.reason),
      );
    }
  });

  if (succeeded.length < minQuorum) {
    throw new Error(
      `Parallel consensus quorum not met (${succeeded.length}/${minQuorum}): ${failureMessages.join("; ")}`,
    );
  }

  const counts = new Map<string, number>();
  for (const item of succeeded) {
    const normalized = item.response.content.trim();
    counts.set(normalized, (counts.get(normalized) ?? 0) + 1);
  }

  let best = succeeded[0]!;
  let bestCount = counts.get(best.response.content.trim()) ?? 1;
  for (const item of succeeded.slice(1)) {
    const c = counts.get(item.response.content.trim()) ?? 1;
    if (c > bestCount || (c === bestCount && item.response.latencyMs < best.response.latencyMs)) {
      best = item;
      bestCount = c;
    }
  }

  return {
    response: best.response,
    selectedConfig: best.cfg,
    attemptedProviders,
    branchResponses: succeeded.map((s) => s.response),
  };
}
