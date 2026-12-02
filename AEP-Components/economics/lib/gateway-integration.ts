/**
 * Economics hooks for GovernedModelGateway pre/post dispatch,
 * unknown-model DENY-on-miss guard, Evidence Ledger audit sink,
 * dynAEP causal guard, exact-match cache, recovery budget reservation,
 * latency tracking and spend/health separation.
 */

import type {
  ModelConfig,
  ModelRequest,
  ModelResponse,
  TokenUsage,
} from "../../model-gateway/lib/types.js";
import type { EconomicsAuditSink } from "./audit-ledger.js";
import type { BalanceEngine } from "./balance.js";
import type { BudgetEnforcer } from "./budget.js";
import type { ExactResponseCache } from "./cache.js";
import type { ConcurrencyLimiter } from "./concurrency.js";
import { estimateCost, estimateCostFromUsage, estimateTokens, totalMicroUsd } from "./cost-estimator.js";
import type { EconomicsDynAepGuard } from "./dynaep-guard.js";
import type { FallbackManager } from "./fallback.js";
import type { ModelMapper } from "./model-mapping.js";
import type { PriceCatalog } from "./pricing.js";
import type { CostEstimate } from "./types.js";

export interface EconomicsGatewayDeps {
  priceCatalog?: PriceCatalog;
  budget?: BudgetEnforcer;
  concurrency?: ConcurrencyLimiter;
  fallback?: FallbackManager;
  balance?: BalanceEngine;
  modelMapper?: ModelMapper;
  costEstimateEnabled?: boolean;
  /** Enforce DENY on miss when requested (provider, model) is absent from PriceCatalog. */
  denyUnknownModel?: boolean;
  budgetScope?: string;
  agentId?: string;
  auditSink?: EconomicsAuditSink;
  dynAepGuard?: EconomicsDynAepGuard;
  responseCache?: ExactResponseCache;
}

export interface EconomicsPrecheckResult {
  estimate?: CostEstimate;
  budgetWarning?: boolean;
  /** True when preDispatch already charged `estimate` to the budget (checkAndRecord). */
  reserved?: boolean;
}

export class EconomicsGatewayHooks {
  constructor(private readonly deps: EconomicsGatewayDeps = {}) {}

  getPriceCatalog(): PriceCatalog | undefined {
    return this.deps.priceCatalog;
  }

  getFallbackManager(): FallbackManager | undefined {
    return this.deps.fallback;
  }

  getBalanceEngine(): BalanceEngine | undefined {
    return this.deps.balance;
  }

  getModelMapper(): ModelMapper | undefined {
    return this.deps.modelMapper;
  }

  getResponseCache(): ExactResponseCache | undefined {
    return this.deps.responseCache;
  }

  isProviderHealthy(provider: string): boolean {
    if (!this.deps.fallback) return true;
    this.deps.fallback.registerProvider(provider);
    return this.deps.fallback.isHealthy(provider);
  }

  recordLatency(provider: string, latencyMs: number): void {
    this.deps.balance?.recordLatency(provider, latencyMs);
  }

  async preDispatch(
    request: ModelRequest,
    config: ModelConfig,
    options?: { skipHealthCheck?: boolean },
  ): Promise<EconomicsPrecheckResult> {
    const {
      budget,
      concurrency,
      fallback,
      priceCatalog,
      costEstimateEnabled,
      denyUnknownModel,
      budgetScope,
      agentId,
      auditSink,
      dynAepGuard,
    } = this.deps;

    budget?.maybeResetPeriod();

    if (concurrency) {
      await concurrency.acquire(agentId !== undefined ? { agentId } : undefined);
    }

    const provider = config.provider;
    fallback?.registerProvider(provider);
    if (!options?.skipHealthCheck && fallback && !fallback.isHealthy(provider)) {
      concurrency?.release(agentId);
      throw new Error(`Provider '${provider}' is unhealthy (economics fallback)`);
    }

    const enforceEstimate = costEstimateEnabled ?? Boolean(budget && budget.isEnabled);
    if (!enforceEstimate || !priceCatalog) {
      if (budget && budget.isEnabled && !priceCatalog && (denyUnknownModel ?? true)) {
        concurrency?.release(agentId);
        auditSink?.emit({
          kind: "economics:budget_deny",
          actorId: agentId ?? budgetScope ?? "default",
          metadata: { provider, model: request.model ?? config.model, reason: "missing_price_catalog" },
        });
        throw new Error(
          `Budget enforcer active without PriceCatalog (DENY on miss): ${provider}/${request.model ?? config.model}`,
        );
      }
      return {};
    }

    const model = request.model ?? config.model;
    const priceEntry = priceCatalog.lookup(provider, model);
    if (!priceEntry) {
      const shouldDenyUnknown = denyUnknownModel ?? Boolean(budget && budget.isEnabled);
      if (shouldDenyUnknown) {
        concurrency?.release(agentId);
        auditSink?.emit({
          kind: "economics:budget_deny",
          actorId: agentId ?? budgetScope ?? "default",
          metadata: { provider, model, reason: "unknown_model_pricing" },
        });
        throw new Error(`Unknown model pricing (DENY on miss): ${provider}/${model}`);
      }
      return {};
    }

    const actor = agentId ?? budgetScope ?? "default";
    if (dynAepGuard) {
      const estCheck = dynAepGuard.evaluateAndApply(
        "economics:estimate",
        actor,
        dynAepGuard.getBridgeTsMs(),
      );
      if (!estCheck.allowed) {
        concurrency?.release(agentId);
        throw new Error(`dynAEP denied economics:estimate: ${estCheck.reasons.join("; ")}`);
      }
    }

    const promptText = request.messages.map((m) => m.content).join("\n");
    const estimate = estimateCost({
      prompt_text: promptText,
      provider,
      model,
      price_entry: priceEntry,
    });

    if (budget) {
      if (dynAepGuard) {
        const resCheck = dynAepGuard.evaluateAndApply(
          "economics:reserve",
          actor,
          dynAepGuard.getBridgeTsMs(),
        );
        if (!resCheck.allowed) {
          concurrency?.release(agentId);
          throw new Error(`dynAEP denied economics:reserve: ${resCheck.reasons.join("; ")}`);
        }
      }
      const status =
        typeof budget.checkAndRecord === "function"
          ? budget.checkAndRecord(estimate, budgetScope)
          : budget.check(estimate, budgetScope);
      if (!status.allowed) {
        concurrency?.release(agentId);
        auditSink?.emit({
          kind: "economics:budget_deny",
          actorId: actor,
          estimate,
          amountMicroUsd: totalMicroUsd(estimate),
          metadata: { reason: status.reason ?? "Budget denied model call" },
        });
        throw new Error(status.reason ?? "Budget denied model call");
      }
      if (status.warning) {
        auditSink?.emit({
          kind: "economics:budget_warn",
          actorId: actor,
          estimate,
          amountMicroUsd: totalMicroUsd(estimate),
          metadata: { consumed_ratio: status.consumed_ratio },
        });
      }
      auditSink?.emit({
        kind: "economics:reserve",
        actorId: actor,
        estimate,
        amountMicroUsd: totalMicroUsd(estimate),
        metadata: { provider, model },
      });
      return { estimate, budgetWarning: status.warning, reserved: true };
    }

    return { estimate };
  }

  reserveAdditionalCall(
    request: ModelRequest,
    config: ModelConfig,
  ): EconomicsPrecheckResult {
    const { budget, priceCatalog, costEstimateEnabled, denyUnknownModel, budgetScope } = this.deps;
    const enforceEstimate = costEstimateEnabled ?? Boolean(budget && budget.isEnabled);
    if (!enforceEstimate || !priceCatalog || !budget) {
      return {};
    }
    budget.maybeResetPeriod();
    const model = request.model ?? config.model;
    const priceEntry = priceCatalog.lookup(config.provider, model);
    if (!priceEntry) {
      if (denyUnknownModel ?? budget.isEnabled) {
        throw new Error(`Unknown model pricing (DENY on miss): ${config.provider}/${model}`);
      }
      return {};
    }
    const promptText = request.messages.map((m) => m.content).join("\n");
    const estimate = estimateCost({
      prompt_text: promptText,
      provider: config.provider,
      model,
      price_entry: priceEntry,
    });
    const status =
      typeof budget.checkAndRecord === "function"
        ? budget.checkAndRecord(estimate, budgetScope)
        : budget.check(estimate, budgetScope);
    if (!status.allowed) {
      throw new Error(status.reason ?? "Budget denied recovery call");
    }
    return { estimate, budgetWarning: status.warning, reserved: true };
  }

  releaseAdditionalReservation(precheck: EconomicsPrecheckResult | undefined): void {
    this.releaseReservation(precheck);
  }

  recordSuccess(
    response: ModelResponse,
    config: ModelConfig,
    precheck?: EconomicsPrecheckResult,
  ): void {
    const { budget, fallback, concurrency, priceCatalog, budgetScope, agentId, auditSink, dynAepGuard } =
      this.deps;
    const actor = agentId ?? budgetScope ?? "default";

    if (priceCatalog && budget) {
      const priceEntry = priceCatalog.lookup(config.provider, response.model);
      const validTokens =
        Number.isFinite(response.usage.inputTokens) &&
        response.usage.inputTokens >= 0 &&
        Number.isFinite(response.usage.outputTokens) &&
        response.usage.outputTokens >= 0;
      if (priceEntry && validTokens) {
        const actual = estimateCostFromUsage(
          response.usage.inputTokens,
          response.usage.outputTokens,
          config.provider,
          response.model,
          priceEntry,
        );
        const actualTotal = totalMicroUsd(actual);
        if (Number.isFinite(actualTotal) && actualTotal >= 0) {
          this.releaseReservation(precheck);
          budget.record(actual, budgetScope);
          budget.recordCleanCompletion?.(budgetScope);
          if (dynAepGuard) {
            dynAepGuard.evaluateAndApply("economics:settle", actor, dynAepGuard.getBridgeTsMs());
          }
          auditSink?.emit({
            kind: "economics:settle",
            actorId: actor,
            estimate: actual,
            amountMicroUsd: actualTotal,
            metadata: { provider: config.provider, model: response.model, governed_block: false },
          });
        }
      }
    }

    this.deps.balance?.recordLatency(config.provider, response.latencyMs);
    fallback?.recordSuccess(config.provider);
    concurrency?.release(agentId);
  }

  recordGovernedBlock(
    response: ModelResponse,
    config: ModelConfig,
    precheck?: EconomicsPrecheckResult,
  ): void {
    const { budget, fallback, concurrency, priceCatalog, budgetScope, agentId, auditSink } =
      this.deps;
    const actor = agentId ?? budgetScope ?? "default";

    if (priceCatalog && budget) {
      const priceEntry = priceCatalog.lookup(config.provider, response.model);
      const validTokens =
        Number.isFinite(response.usage.inputTokens) &&
        response.usage.inputTokens >= 0 &&
        Number.isFinite(response.usage.outputTokens) &&
        response.usage.outputTokens >= 0;
      if (priceEntry && validTokens) {
        const actual = estimateCostFromUsage(
          response.usage.inputTokens,
          response.usage.outputTokens,
          config.provider,
          response.model,
          priceEntry,
        );
        const actualTotal = totalMicroUsd(actual);
        if (Number.isFinite(actualTotal) && actualTotal >= 0) {
          this.releaseReservation(precheck);
          budget.record(actual, budgetScope);
          const tripped = budget.recordGovernedBlock?.(budgetScope) ?? false;
          auditSink?.emit({
            kind: tripped ? "economics:governed_block_trip" : "economics:settle",
            actorId: actor,
            estimate: actual,
            amountMicroUsd: actualTotal,
            metadata: {
              provider: config.provider,
              model: response.model,
              governed_block: true,
              breaker_tripped: tripped,
            },
          });
        }
      }
    }

    this.deps.balance?.recordLatency(config.provider, response.latencyMs);
    fallback?.recordSuccess(config.provider);
    concurrency?.release(agentId);
  }

  recordStreamComplete(
    config: ModelConfig,
    usage?: TokenUsage,
    model?: string,
    precheck?: EconomicsPrecheckResult,
    latencyMs?: number,
  ): void {
    const { budget, fallback, concurrency, priceCatalog, budgetScope, agentId, auditSink } =
      this.deps;
    if (usage && priceCatalog && budget) {
      const resolvedModel = model ?? config.model;
      const priceEntry = priceCatalog.lookup(config.provider, resolvedModel);
      const validTokens =
        Number.isFinite(usage.inputTokens) &&
        usage.inputTokens >= 0 &&
        Number.isFinite(usage.outputTokens) &&
        usage.outputTokens >= 0;
      if (priceEntry && validTokens) {
        const actual = estimateCostFromUsage(
          usage.inputTokens,
          usage.outputTokens,
          config.provider,
          resolvedModel,
          priceEntry,
        );
        const actualTotal = totalMicroUsd(actual);
        if (Number.isFinite(actualTotal) && actualTotal >= 0) {
          this.releaseReservation(precheck);
          budget.record(actual, budgetScope);
          auditSink?.emit({
            kind: "economics:settle",
            actorId: agentId ?? budgetScope ?? "default",
            estimate: actual,
            amountMicroUsd: actualTotal,
            metadata: { provider: config.provider, model: resolvedModel, stream: true },
          });
        }
      }
    }
    if (latencyMs !== undefined) {
      this.deps.balance?.recordLatency(config.provider, latencyMs);
    }
    fallback?.recordSuccess(config.provider);
    concurrency?.release(agentId);
  }

  recordProviderErrorOnly(config: ModelConfig, err: unknown): void {
    if (err instanceof Error && /rate limit|429/i.test(err.message)) {
      this.deps.fallback?.recordRateLimit(config.provider);
    } else {
      this.deps.fallback?.recordError(config.provider);
    }
  }

  recordFailure(config: ModelConfig, err: unknown, precheck?: EconomicsPrecheckResult): void {
    this.releaseReservation(precheck);
    if (err instanceof Error && /rate limit|429/i.test(err.message)) {
      this.deps.fallback?.recordRateLimit(config.provider);
    } else {
      this.deps.fallback?.recordError(config.provider);
    }
    this.deps.concurrency?.release(this.deps.agentId);
  }

  releasePreCallDeny(precheck?: EconomicsPrecheckResult): void {
    this.releaseReservation(precheck);
    this.deps.concurrency?.release(this.deps.agentId);
  }

  private releaseReservation(precheck: EconomicsPrecheckResult | undefined): void {
    const { budget, budgetScope, agentId, auditSink } = this.deps;
    if (!budget || !precheck?.reserved || !precheck.estimate) return;
    budget.release(precheck.estimate, budgetScope);
    auditSink?.emit({
      kind: "economics:release",
      actorId: agentId ?? budgetScope ?? "default",
      estimate: precheck.estimate,
      amountMicroUsd: totalMicroUsd(precheck.estimate),
    });
  }

  estimateRequestCost(request: ModelRequest, config: ModelConfig): CostEstimate | null {
    const { priceCatalog } = this.deps;
    if (!priceCatalog) return null;
    const model = request.model ?? config.model;
    const priceEntry = priceCatalog.lookup(config.provider, model);
    if (!priceEntry) return null;
    const promptText = request.messages.map((m) => m.content).join("\n");
    return estimateCost({
      prompt_text: promptText,
      prompt_tokens: estimateTokens(promptText),
      provider: config.provider,
      model,
      price_entry: priceEntry,
    });
  }
}

export function createEconomicsGatewayHooks(deps?: EconomicsGatewayDeps): EconomicsGatewayHooks {
  return new EconomicsGatewayHooks(deps);
}
