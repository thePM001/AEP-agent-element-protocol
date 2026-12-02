/**
 * AEP Economics - Fallback Manager
 * Bounded sliding-window circuit breaker, provider health tracking and retry logic.
 * AEP 2.9
 */

import { ProviderHealth, FallbackConfig, ProviderId } from "./types.js";

const DEFAULTS: FallbackConfig = {
  enabled: true,
  max_retries: 2,
  error_ratio_threshold: 0.1,
  health_check_interval_seconds: 5,
  grace_period_min_requests: 20,
  default_retry_after_seconds: 30,
  restore_buffer_seconds: 30,
  window_size: 100,
  window_ms: 60_000,
  half_open_max_probes: 2,
};

export class FallbackManager {
  private config: FallbackConfig;
  private providers: Map<ProviderId, ProviderHealth>;
  private outcomes: Map<ProviderId, Array<{ ts: number; isError: boolean }>>;
  private unhealthySince: Map<ProviderId, number>;
  private rateLimitedUntil: Map<ProviderId, number>;

  constructor(config: Partial<FallbackConfig> = {}) {
    this.config = { ...DEFAULTS, ...config };
    this.providers = new Map();
    this.outcomes = new Map();
    this.unhealthySince = new Map();
    this.rateLimitedUntil = new Map();
  }

  registerProvider(provider: ProviderId): void {
    if (!this.providers.has(provider)) {
      this.providers.set(provider, {
        provider,
        status: "healthy",
        error_ratio: 0,
        total_requests: 0,
        error_requests: 0,
        last_checked: Date.now(),
      });
      this.outcomes.set(provider, []);
    }
  }

  recordSuccess(provider: ProviderId, nowMs: number = Date.now()): void {
    this.registerProvider(provider);
    const h = this.providers.get(provider);
    const list = this.outcomes.get(provider);
    if (!h || !list) return;
    h.total_requests++;
    h.last_checked = nowMs;
    list.push({ ts: nowMs, isError: false });
    this.recompute(provider, nowMs);
  }

  recordError(provider: ProviderId, nowMs: number = Date.now()): void {
    this.registerProvider(provider);
    const h = this.providers.get(provider);
    const list = this.outcomes.get(provider);
    if (!h || !list) return;
    h.total_requests++;
    h.error_requests++;
    h.last_checked = nowMs;
    list.push({ ts: nowMs, isError: true });
    this.recompute(provider, nowMs);
  }

  recordRateLimit(provider: ProviderId, retryAfter?: number, nowMs: number = Date.now()): void {
    this.registerProvider(provider);
    const h = this.providers.get(provider);
    const list = this.outcomes.get(provider);
    if (!h || !list) return;
    h.error_requests++;
    h.total_requests++;
    h.rate_limit_restore_seconds = retryAfter || this.config.default_retry_after_seconds;
    h.last_checked = nowMs;
    list.push({ ts: nowMs, isError: true });
    this.rateLimitedUntil.set(provider, nowMs + h.rate_limit_restore_seconds * 1000);
    this.recompute(provider, nowMs);
  }

  private recompute(provider: ProviderId, nowMs: number = Date.now()): void {
    const h = this.providers.get(provider);
    const list = this.outcomes.get(provider);
    if (!h || !list) return;

    const winSize = this.config.window_size ?? 100;
    const winMs = this.config.window_ms ?? 60_000;
    const cutoff = nowMs - winMs;
    while (list.length > 0 && ((list[0]?.ts ?? nowMs) < cutoff || list.length > winSize)) {
      list.shift();
    }

    const winTotal = list.length;
    const winErrors = list.filter((o) => o.isError).length;
    const errRatio = winTotal > 0 ? winErrors / winTotal : 0;
    h.error_ratio = errRatio;

    const limitedUntil = this.rateLimitedUntil.get(provider);
    if (limitedUntil !== undefined) {
      if (nowMs < limitedUntil) {
        h.status = "degraded";
        return;
      }
      this.rateLimitedUntil.delete(provider);
      delete h.rate_limit_restore_seconds;
    }

    const inGrace = winTotal < this.config.grace_period_min_requests;
    if (inGrace) {
      h.status = "healthy";
      this.unhealthySince.delete(provider);
      return;
    }
    if (errRatio >= this.config.error_ratio_threshold) {
      if (h.status !== "unhealthy") this.unhealthySince.set(provider, nowMs);
      h.status = "unhealthy";
    } else if (errRatio >= this.config.error_ratio_threshold * 0.5) {
      h.status = "degraded";
      this.unhealthySince.delete(provider);
    } else {
      h.status = "healthy";
      this.unhealthySince.delete(provider);
    }
  }

  isHealthy(provider: ProviderId, nowMs: number = Date.now()): boolean {
    const h = this.providers.get(provider);
    if (!h) return true;
    if (this.rateLimitedUntil.has(provider)) this.recompute(provider, nowMs);
    if (h.status === "healthy" || h.status === "degraded") return true;
    const since = this.unhealthySince.get(provider);
    if (since && nowMs - since > this.config.restore_buffer_seconds * 1000) {
      h.status = "degraded";
      this.unhealthySince.delete(provider);
      return true;
    }
    return false;
  }

  filterHealthy(providers: ProviderId[]): ProviderId[] {
    return providers.filter((p) => this.isHealthy(p));
  }

  pickBest(providers: ProviderId[]): ProviderId | null {
    const healthy = this.filterHealthy(providers);
    if (healthy.length === 0) return null;
    const full = healthy.filter((p) => {
      const h = this.providers.get(p);
      return h && h.status === "healthy";
    });
    return full[0] ?? healthy[0] ?? null;
  }

  getAllHealth(): ProviderHealth[] {
    return Array.from(this.providers.values());
  }
  getHealth(provider: ProviderId): ProviderHealth | null {
    return this.providers.get(provider) || null;
  }
  get maxRetries(): number {
    return this.config.max_retries;
  }
  reset(): void {
    this.providers.clear();
    this.outcomes.clear();
    this.unhealthySince.clear();
    this.rateLimitedUntil.clear();
  }
}

export function createFallbackManager(config?: Partial<FallbackConfig>): FallbackManager {
  return new FallbackManager(config);
}
