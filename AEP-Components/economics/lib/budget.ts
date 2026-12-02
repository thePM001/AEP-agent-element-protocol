/**
 * AEP Economics - Budget Enforcer
 * Exact micro-USD spend tracking, hierarchical multi-scope tiers, sliding-window velocity,
 * governed-block spend circuit breaker and optional durable WAL persistence.
 * AEP 2.9
 */

import { totalMicroUsd } from "./cost-estimator.js";
import type { EconomicsWalStore } from "./store.js";
import {
  BudgetConfig,
  BudgetScope,
  BudgetStatus,
  CostEstimate,
  HierarchicalBudgetStatus,
  ScopeBudgetStatus,
} from "./types.js";

export interface BudgetScopeContext {
  requestId?: string;
  sessionId?: string;
  agentId?: string;
  userId?: string;
  workspaceId?: string;
  wrapId?: string;
}

interface GovernedBlockState {
  consecutiveBlocks: number;
  trippedUntilMs: number | null;
}

export class BudgetEnforcer {
  private config: BudgetConfig;
  private spentMicroUsd: Map<string, number>;
  private periodStart: number;
  private velocityEvents: Map<string, Array<{ ts: number; cost: number }>>;
  private governedBlocks: Map<string, GovernedBlockState>;
  private wal: EconomicsWalStore | undefined;

  constructor(config: BudgetConfig, options?: { wal?: EconomicsWalStore }) {
    this.config = config;
    this.spentMicroUsd = new Map();
    this.periodStart = Date.now();
    this.velocityEvents = new Map();
    this.governedBlocks = new Map();
    this.wal = options?.wal;
    if (this.wal) {
      this.replayWal(this.wal);
    }
  }

  private replayWal(wal: EconomicsWalStore): void {
    const records = wal.loadAll();
    for (const rec of records) {
      if (rec.kind === "budget_reserve") {
        const key = rec.scope_key || "default";
        this.spentMicroUsd.set(key, (this.spentMicroUsd.get(key) ?? 0) + rec.amount_micro_usd);
        const evs = this.velocityEvents.get(key) ?? [];
        evs.push({ ts: rec.ts_ms, cost: rec.amount_micro_usd });
        this.velocityEvents.set(key, evs);
      } else if (rec.kind === "budget_release") {
        const key = rec.scope_key || "default";
        this.spentMicroUsd.set(
          key,
          Math.max(0, (this.spentMicroUsd.get(key) ?? 0) - rec.amount_micro_usd),
        );
      } else if (rec.kind === "budget_settle") {
        const key = rec.scope_key || "default";
        const cur = this.spentMicroUsd.get(key) ?? 0;
        this.spentMicroUsd.set(
          key,
          Math.max(0, cur - rec.reserved_micro_usd) + rec.actual_micro_usd,
        );
      } else if (rec.kind === "budget_reset") {
        if (rec.scope_key) this.spentMicroUsd.delete(rec.scope_key);
        else this.spentMicroUsd.clear();
      }
    }
  }

  private isValidEstimate(estimate: CostEstimate): boolean {
    const parts = [
      estimate.estimated_prompt_micro_usd,
      estimate.estimated_completion_micro_usd ?? 0,
      estimate.estimated_cache_read_micro_usd ?? 0,
      estimate.estimated_cache_write_micro_usd ?? 0,
    ];
    return parts.every((v) => Number.isFinite(v) && v >= 0);
  }

  check(estimate: CostEstimate, scope?: string, nowMs: number = Date.now()): BudgetStatus {
    if (!this.config.enabled) {
      return { allowed: true, remaining_usd: Infinity, consumed_ratio: 0, warning: false };
    }
    if (!this.isValidEstimate(estimate)) {
      return {
        allowed: false,
        remaining_usd: 0,
        consumed_ratio: 1,
        warning: true,
        reason: "Invalid negative or non-finite cost estimate",
      };
    }

    const key = scope || "default";
    const blockState = this.governedBlocks.get(key);
    if (blockState?.trippedUntilMs !== null && blockState?.trippedUntilMs !== undefined && nowMs < blockState.trippedUntilMs) {
      return {
        allowed: false,
        remaining_usd: 0,
        consumed_ratio: 1,
        warning: true,
        reason: `Governed-block spend circuit breaker open for '${key}'`,
      };
    }

    const proposed = totalMicroUsd(estimate);
    if (this.config.velocity) {
      const vel = this.config.velocity;
      const cutoff = nowMs - vel.window_ms;
      const evs = (this.velocityEvents.get(key) ?? []).filter((e) => e.ts >= cutoff && e.ts <= nowMs);
      const winSpend = evs.reduce((s, e) => s + e.cost, 0);
      if (winSpend + proposed > vel.max_spend_micro_usd) {
        return {
          allowed: false,
          remaining_usd: Math.max(0, (vel.max_spend_micro_usd - winSpend) / 1_000_000),
          consumed_ratio: 1,
          warning: true,
          reason: `Velocity spend cap exceeded: ${vel.max_spend_micro_usd} micro-USD`,
        };
      }
      if (evs.length + 1 > vel.max_calls) {
        return {
          allowed: false,
          remaining_usd: 0,
          consumed_ratio: 1,
          warning: true,
          reason: `Velocity call cap exceeded: ${vel.max_calls} calls`,
        };
      }
    }

    const isPerRequest =
      String(this.config.period) === "per-request" ||
      String(this.config.scope) === "per-request";
    const currentSpent = isPerRequest ? 0 : (this.spentMicroUsd.get(key) ?? 0);
    const newTotal = currentSpent + proposed;
    const hardCapMicroUsd = Math.round(this.config.hard_cap * 1_000_000);
    const consumedRatio = hardCapMicroUsd > 0 ? newTotal / hardCapMicroUsd : 1;
    const remaining = hardCapMicroUsd - newTotal;
    const warning = this.config.soft_warning_at > 0 && consumedRatio >= this.config.soft_warning_at;

    if (this.config.mode === "deny" && newTotal > hardCapMicroUsd) {
      return {
        allowed: false,
        remaining_usd: Math.max(0, (hardCapMicroUsd - currentSpent) / 1_000_000),
        consumed_ratio: hardCapMicroUsd > 0 ? currentSpent / hardCapMicroUsd : 1,
        warning,
        reason: "Budget hard cap exceeded: " + this.config.hard_cap + " USD",
      };
    }
    if (this.config.mode === "quota" && newTotal > hardCapMicroUsd) {
      return { allowed: false, remaining_usd: 0, consumed_ratio: 1, warning, reason: "Quota exhausted" };
    }
    return { allowed: true, remaining_usd: remaining / 1_000_000, consumed_ratio: consumedRatio, warning };
  }

  /** Collect-all hierarchical budget check across every configured tier in `config.tiers`. */
  checkAll(
    estimate: CostEstimate,
    ctx: BudgetScopeContext,
    nowMs: number = Date.now(),
  ): HierarchicalBudgetStatus {
    const tiers = this.config.tiers ?? [
      {
        scope: this.config.scope,
        period: this.config.period,
        mode: this.config.mode,
        hard_cap: this.config.hard_cap,
        soft_warning_at: this.config.soft_warning_at,
      },
    ];
    const proposed = totalMicroUsd(estimate);
    if (!this.isValidEstimate(estimate)) {
      const reason = "Invalid cost estimate (negative or non-finite)";
      return {
        allowed: false,
        warning: true,
        tiers: tiers.map((tier) => ({
          scope: tier.scope,
          scope_key: `${tier.scope}:invalid`,
          allowed: false,
          warning: true,
          spent_micro_usd: 0,
          hard_cap_micro_usd: Math.round(tier.hard_cap * 1_000_000),
          remaining_micro_usd: 0,
          reason,
        })),
        denied_reasons: [reason],
      };
    }
    const results: ScopeBudgetStatus[] = [];
    const deniedReasons: string[] = [];
    let anyWarning = false;

    const keyFor = (s: BudgetScope): string => {
      switch (s) {
        case "per-request":
          return ctx.requestId || "default";
        case "per-session":
          return ctx.sessionId || "default";
        case "per-agent":
          return ctx.agentId || "default";
        case "per-user":
          return ctx.userId || "default";
        case "per-workspace":
          return ctx.workspaceId || "default";
        case "per-wrap":
          return ctx.wrapId || "default";
      }
    };

    for (const tier of tiers) {
      const scopeKey = `${tier.scope}:${keyFor(tier.scope)}`;
      const isPerReq = tier.scope === "per-request" || tier.period === "per-request";
      const cur = isPerReq ? 0 : (this.spentMicroUsd.get(scopeKey) ?? 0);
      const next = cur + proposed;
      const cap = Math.round(tier.hard_cap * 1_000_000);
      const ratio = cap > 0 ? next / cap : 1;
      const warning = tier.soft_warning_at > 0 && ratio >= tier.soft_warning_at;
      if (warning) anyWarning = true;
      const exceeded = next > cap && (tier.mode === "deny" || tier.mode === "quota");
      const reason = exceeded
        ? `Budget hard cap exceeded for ${tier.scope} (${tier.hard_cap} USD)`
        : undefined;
      if (reason) deniedReasons.push(reason);
      results.push({
        scope: tier.scope,
        scope_key: scopeKey,
        allowed: !exceeded,
        warning,
        spent_micro_usd: cur,
        hard_cap_micro_usd: cap,
        remaining_micro_usd: Math.max(0, cap - (exceeded ? cur : next)),
        ...(reason !== undefined ? { reason } : {}),
      });
    }

    const baseStatus = this.check(estimate, ctx.agentId ?? ctx.sessionId, nowMs);
    if (!baseStatus.allowed && baseStatus.reason && !deniedReasons.includes(baseStatus.reason)) {
      deniedReasons.push(baseStatus.reason);
    }

    return {
      allowed: deniedReasons.length === 0,
      warning: anyWarning || baseStatus.warning,
      tiers: results,
      denied_reasons: deniedReasons,
    };
  }

  record(estimate: CostEstimate, scope?: string, nowMs: number = Date.now()): void {
    if (!this.config.enabled) return;
    if (!this.isValidEstimate(estimate)) {
      throw new Error("BudgetEnforcer.record refused negative or non-finite cost");
    }
    const key = scope || "default";
    const cost = totalMicroUsd(estimate);
    this.spentMicroUsd.set(key, (this.spentMicroUsd.get(key) ?? 0) + cost);
    if (this.config.velocity) {
      const cutoff = nowMs - this.config.velocity.window_ms;
      const evs = (this.velocityEvents.get(key) ?? []).filter((e) => e.ts >= cutoff);
      evs.push({ ts: nowMs, cost });
      this.velocityEvents.set(key, evs);
    }
    this.wal?.append({
      kind: "budget_reserve",
      ts_ms: nowMs,
      scope: this.config.scope,
      scope_key: key,
      amount_micro_usd: cost,
    });
  }

  release(estimate: CostEstimate, scope?: string, nowMs: number = Date.now()): void {
    if (!this.config.enabled) return;
    if (!this.isValidEstimate(estimate)) return;
    const key = scope || "default";
    const cost = totalMicroUsd(estimate);
    this.spentMicroUsd.set(key, Math.max(0, (this.spentMicroUsd.get(key) ?? 0) - cost));
    this.wal?.append({
      kind: "budget_release",
      ts_ms: nowMs,
      scope: this.config.scope,
      scope_key: key,
      amount_micro_usd: cost,
    });
  }

  checkAndRecord(estimate: CostEstimate, scope?: string, nowMs: number = Date.now()): BudgetStatus {
    const status = this.check(estimate, scope, nowMs);
    if (status.allowed) {
      this.record(estimate, scope, nowMs);
    }
    return status;
  }

  recordGovernedBlock(scope?: string, nowMs: number = Date.now()): boolean {
    const guard = this.config.governed_block_guard;
    if (!guard) return false;
    const key = scope || "default";
    const state = this.governedBlocks.get(key) ?? { consecutiveBlocks: 0, trippedUntilMs: null };
    state.consecutiveBlocks += 1;
    let tripped = false;
    if (state.consecutiveBlocks >= guard.max_consecutive_blocks) {
      state.trippedUntilMs = nowMs + guard.cooldown_ms;
      tripped = true;
    }
    this.governedBlocks.set(key, state);
    return tripped;
  }

  recordCleanCompletion(scope?: string): void {
    const key = scope || "default";
    const state = this.governedBlocks.get(key);
    if (state) {
      state.consecutiveBlocks = 0;
    }
  }

  resetPeriod(scope?: string, nowMs: number = Date.now()): void {
    if (scope) {
      this.spentMicroUsd.delete(scope);
      this.wal?.append({ kind: "budget_reset", ts_ms: nowMs, scope: this.config.scope, scope_key: scope });
    } else {
      this.spentMicroUsd.clear();
      this.wal?.append({ kind: "budget_reset", ts_ms: nowMs });
    }
    this.periodStart = nowMs;
  }

  getSpent(scope?: string): number {
    return (this.spentMicroUsd.get(scope || "default") ?? 0) / 1_000_000;
  }

  maybeResetPeriod(nowMs: number = Date.now()): boolean {
    if (this.config.period === "hourly") {
      if (nowMs - this.periodStart > 3_600_000) {
        this.resetPeriod(undefined, nowMs);
        return true;
      }
      return false;
    }
    if (this.config.period === "daily") {
      if (nowMs - this.periodStart > 86_400_000) {
        this.resetPeriod(undefined, nowMs);
        return true;
      }
      return false;
    }
    if (this.config.period === "monthly") {
      const start = new Date(this.periodStart);
      const boundary = new Date(
        start.getFullYear(),
        start.getMonth() + 1,
        start.getDate(),
        start.getHours(),
        start.getMinutes(),
        start.getSeconds(),
        start.getMilliseconds(),
      );
      if (nowMs >= boundary.getTime()) {
        this.resetPeriod(undefined, nowMs);
        return true;
      }
      return false;
    }
    return false;
  }

  get isEnabled(): boolean {
    return this.config.enabled;
  }

  validate(): string[] {
    const errors: string[] = [];
    if (this.config.hard_cap <= 0) errors.push("hard_cap must be > 0");
    if (this.config.soft_warning_at < 0 || this.config.soft_warning_at > 1) {
      errors.push("soft_warning_at must be between 0 and 1");
    }
    return errors;
  }
}

export function createBudgetEnforcer(
  config?: BudgetConfig,
  options?: { wal?: EconomicsWalStore },
): BudgetEnforcer {
  return new BudgetEnforcer(
    config || {
      enabled: true,
      mode: "deny",
      scope: "per-workspace",
      period: "monthly",
      hard_cap: 100,
      soft_warning_at: 0.8,
    },
    options,
  );
}
