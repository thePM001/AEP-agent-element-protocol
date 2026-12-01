/**
 * Economics hooks for GovernedModelGateway pre/post dispatch,
 * recovery budget reservation, latency tracking and spend/health separation.
 */

import type {
  ModelConfig,
  ModelRequest,
  ModelResponse,
  TokenUsage,
} from "../../model-gateway/lib/types.js";
import type { PriceCatalog } from "./pricing.js";
import type { BudgetEnforcer } from "./budget.js";
import type { ConcurrencyLimiter } from "./concurrency.js";
import type { FallbackManager } from "./fallback.js";
import type { BalanceEngine } from "./balance.js";
import type { ModelMapper } from "./model-mapping.js";
import { estimateCost, estimateCostFromUsage, estimateTokens } from "./cost-estimator.js";
import type { CostEstimate } from "./types.js";

export interface EconomicsGatewayDeps {
  priceCatalog?: PriceCatalog;
  budget?: BudgetEnforcer;
  concurrency?: ConcurrencyLimiter;
  fallback?: FallbackManager;
  balance?: BalanceEngine;
  modelMapper?: ModelMapper;
  costEstimateEnabled?: boolean;
  budgetScope?: string;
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
    const { budget, concurrency, fallback, priceCatalog, costEstimateEnabled, budgetScope } =
      this.deps;

    budget?.maybeResetPeriod();

    if (concurrency) {
      await concurrency.acquire();
    }

    const provider = config.provider;
    fallback?.registerProvider(provider);
    if (!options?.skipHealthCheck && fallback && !fallback.isHealthy(provider)) {
      concurrency?.release();
      throw new Error(`Provider '${provider}' is unhealthy (economics fallback)`);
    }

    if (!costEstimateEnabled || !priceCatalog) {
      return {};
    }

    const priceEntry = priceCatalog.lookup(provider, request.model ?? config.model);
    if (!priceEntry) {
      return {};
    }

    const promptText = request.messages.map((m) => m.content).join("\n");
    const estimate = estimateCost({
      prompt_text: promptText,
      provider,
      model: request.model ?? config.model,
      price_entry: priceEntry,
    });

    if (budget) {
      // Reserve on preDispatch (checkAndRecord) to close TOCTOU vs check-only.
      const status =
        typeof budget.checkAndRecord === "function"
          ? budget.checkAndRecord(estimate, budgetScope)
          : budget.check(estimate, budgetScope);
      if (!status.allowed) {
        concurrency?.release();
        throw new Error(status.reason ?? "Budget denied model call");
      }
      return { estimate, budgetWarning: status.warning, reserved: true };
    }

    return { estimate };
  }

  /**
   * Reserves budget for an additional recovery retry without acquiring a second concurrency permit.
   */
  reserveAdditionalCall(
    request: ModelRequest,
    config: ModelConfig,
  ): EconomicsPrecheckResult {
    const { budget, priceCatalog, costEstimateEnabled, budgetScope } = this.deps;
    if (!costEstimateEnabled || !priceCatalog || !budget) {
      return {};
    }
    budget.maybeResetPeriod();
    const model = request.model ?? config.model;
    const priceEntry = priceCatalog.lookup(config.provider, model);
    if (!priceEntry) {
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

  /** Releases an additional reservation (e.g. a failed recovery attempt). */
  releaseAdditionalReservation(precheck: EconomicsPrecheckResult | undefined): void {
    this.releaseReservation(precheck);
  }

  /**
   * Charge the actual usage. Pass the preDispatch result so a reserved estimate is
   * released first; without it the reservation and the actual usage are both charged.
   */
  recordSuccess(
    response: ModelResponse,
    config: ModelConfig,
    precheck?: EconomicsPrecheckResult,
  ): void {
    const { budget, fallback, concurrency, priceCatalog, budgetScope } = this.deps;

    if (priceCatalog && budget) {
      const priceEntry = priceCatalog.lookup(config.provider, response.model);
      if (priceEntry) {
        const actual = estimateCostFromUsage(
          response.usage.inputTokens,
          response.usage.outputTokens,
          config.provider,
          response.model,
          priceEntry,
        );
        this.releaseReservation(precheck);
        budget.record(actual, budgetScope);
      }
    }

    this.deps.balance?.recordLatency(config.provider, response.latencyMs);
    fallback?.recordSuccess(config.provider);
    concurrency?.release();
  }

  /**
   * Settles a completed provider response that was subsequently blocked by output
   * governance (policy forbidden pattern or hard scanner finding).
   * Actual provider tokens were consumed and MUST be charged to budget, while the
   * provider transport succeeded and MUST NOT be penalized in FallbackManager.
   */
  recordGovernedBlock(
    response: ModelResponse,
    config: ModelConfig,
    precheck?: EconomicsPrecheckResult,
  ): void {
    const { budget, fallback, concurrency, priceCatalog, budgetScope } = this.deps;

    if (priceCatalog && budget) {
      const priceEntry = priceCatalog.lookup(config.provider, response.model);
      if (priceEntry) {
        const actual = estimateCostFromUsage(
          response.usage.inputTokens,
          response.usage.outputTokens,
          config.provider,
          response.model,
          priceEntry,
        );
        this.releaseReservation(precheck);
        budget.record(actual, budgetScope);
      }
    }

    this.deps.balance?.recordLatency(config.provider, response.latencyMs);
    fallback?.recordSuccess(config.provider);
    concurrency?.release();
  }

  /**
   * Settle a stream that reached the provider. When actual stream token usage was
   * captured, settle exact usage against the preDispatch reservation; otherwise keep
   * the reserved estimate as the charge and return the concurrency permit.
   */
  recordStreamComplete(
    config: ModelConfig,
    usage?: TokenUsage,
    model?: string,
    precheck?: EconomicsPrecheckResult,
    latencyMs?: number,
  ): void {
    const { budget, fallback, concurrency, priceCatalog, budgetScope } = this.deps;
    if (usage && priceCatalog && budget) {
      const priceEntry = priceCatalog.lookup(config.provider, model ?? config.model);
      if (priceEntry) {
        const actual = estimateCostFromUsage(
          usage.inputTokens,
          usage.outputTokens,
          config.provider,
          model ?? config.model,
          priceEntry,
        );
        this.releaseReservation(precheck);
        budget.record(actual, budgetScope);
      }
    }
    if (latencyMs !== undefined) {
      this.deps.balance?.recordLatency(config.provider, latencyMs);
    }
    fallback?.recordSuccess(config.provider);
    concurrency?.release();
  }

  /**
   * Records a transport/provider failure for one fallback candidate without releasing
   * the caller's concurrency permit (used mid-fallback before trying the next provider).
   */
  recordProviderErrorOnly(config: ModelConfig, err: unknown): void {
    if (err instanceof Error && /rate limit|429/i.test(err.message)) {
      this.deps.fallback?.recordRateLimit(config.provider);
    } else {
      this.deps.fallback?.recordError(config.provider);
    }
  }

  /** Pass the preDispatch result so a reserved estimate is returned to the budget. */
  recordFailure(config: ModelConfig, err: unknown, precheck?: EconomicsPrecheckResult): void {
    this.releaseReservation(precheck);
    if (err instanceof Error && /rate limit|429/i.test(err.message)) {
      this.deps.fallback?.recordRateLimit(config.provider);
    } else {
      this.deps.fallback?.recordError(config.provider);
    }
    this.deps.concurrency?.release();
  }

  /** Releases budget reservation and concurrency permit when a pre-dispatch gate denies before provider I/O. */
  releasePreCallDeny(precheck?: EconomicsPrecheckResult): void {
    this.releaseReservation(precheck);
    this.deps.concurrency?.release();
  }

  private releaseReservation(precheck: EconomicsPrecheckResult | undefined): void {
    const { budget, budgetScope } = this.deps;
    if (!budget || !precheck?.reserved || !precheck.estimate) return;
    budget.release(precheck.estimate, budgetScope);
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
