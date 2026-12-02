/**
 * AEP Economics - Concurrency Limiter
 * Limits simultaneous in-flight requests with per-agent fairness,
 * bounded queue depth (DENY on overflow) and AbortSignal cancellation.
 * AEP 2.9
 */

export interface ConcurrencyOptions {
  maxPerAgent?: number;
  maxQueueDepth?: number;
}

export class ConcurrencyLimiter {
  private maxConcurrent: number;
  private maxPerAgent: number;
  private maxQueueDepth: number;
  private inFlight: number;
  private inFlightByAgent: Map<string, number>;
  private waitQueue: Array<{ wake: () => void; agentId?: string }>;

  constructor(maxConcurrent: number = 10, options?: ConcurrencyOptions) {
    this.maxConcurrent = maxConcurrent;
    this.maxPerAgent = options?.maxPerAgent ?? maxConcurrent;
    this.maxQueueDepth = options?.maxQueueDepth ?? 1024;
    this.inFlight = 0;
    this.inFlightByAgent = new Map();
    this.waitQueue = [];
  }

  async acquire(options?: { agentId?: string; signal?: AbortSignal }): Promise<void> {
    if (options?.signal?.aborted) {
      throw new Error("Concurrency acquire aborted");
    }
    const agentId = options?.agentId;
    if (this.canAcquire(agentId)) {
      this.grant(agentId);
      return Promise.resolve();
    }
    if (this.waitQueue.length >= this.maxQueueDepth) {
      throw new Error(`Concurrency wait queue cap reached (${this.maxQueueDepth})`);
    }
    return new Promise<void>((resolve, reject) => {
      const entry: { wake: () => void; agentId?: string } = {
        wake: () => {
          if (options?.signal) {
            options.signal.removeEventListener("abort", onAbort);
          }
          this.grant(agentId);
          resolve();
        },
        ...(agentId !== undefined ? { agentId } : {}),
      };
      const onAbort = (): void => {
        const idx = this.waitQueue.indexOf(entry);
        if (idx >= 0) this.waitQueue.splice(idx, 1);
        reject(new Error("Concurrency acquire aborted"));
      };
      if (options?.signal) {
        options.signal.addEventListener("abort", onAbort, { once: true });
      }
      this.waitQueue.push(entry);
    });
  }

  tryAcquire(agentId?: string): boolean {
    if (this.canAcquire(agentId)) {
      this.grant(agentId);
      return true;
    }
    return false;
  }

  private canAcquire(agentId?: string): boolean {
    if (this.inFlight >= this.maxConcurrent) return false;
    if (agentId !== undefined) {
      const cur = this.inFlightByAgent.get(agentId) ?? 0;
      if (cur >= this.maxPerAgent) return false;
    }
    return true;
  }

  private grant(agentId?: string): void {
    this.inFlight++;
    if (agentId !== undefined) {
      this.inFlightByAgent.set(agentId, (this.inFlightByAgent.get(agentId) ?? 0) + 1);
    }
  }

  release(agentId?: string): void {
    if (this.inFlight <= 0) return;
    this.inFlight--;
    if (agentId !== undefined) {
      const cur = this.inFlightByAgent.get(agentId) ?? 0;
      if (cur <= 1) this.inFlightByAgent.delete(agentId);
      else this.inFlightByAgent.set(agentId, cur - 1);
    }
    this.drainWaiters();
  }

  private drainWaiters(): void {
    for (let i = 0; i < this.waitQueue.length; i++) {
      const waiter = this.waitQueue[i];
      if (!waiter) continue;
      if (this.canAcquire(waiter.agentId)) {
        this.waitQueue.splice(i, 1);
        waiter.wake();
        return;
      }
    }
  }

  get active(): number {
    return this.inFlight;
  }
  get waiting(): number {
    return this.waitQueue.length;
  }
  get limit(): number {
    return this.maxConcurrent;
  }

  activeForAgent(agentId: string): number {
    return this.inFlightByAgent.get(agentId) ?? 0;
  }

  setLimit(n: number): void {
    this.maxConcurrent = Math.max(1, n);
    while (this.inFlight < this.maxConcurrent && this.waitQueue.length > 0) {
      const before = this.waitQueue.length;
      this.drainWaiters();
      if (this.waitQueue.length === before) break;
    }
  }

  reset(): void {
    this.inFlight = 0;
    this.inFlightByAgent.clear();
    this.waitQueue = [];
  }

  get utilization(): number {
    return this.maxConcurrent > 0 ? this.inFlight / this.maxConcurrent : 0;
  }
}

export function createConcurrencyLimiter(
  maxConcurrent?: number,
  options?: ConcurrencyOptions,
): ConcurrencyLimiter {
  return new ConcurrencyLimiter(maxConcurrent || 10, options);
}
