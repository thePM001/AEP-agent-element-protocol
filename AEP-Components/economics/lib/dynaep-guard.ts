/**
 * AEP Economics - Component 07 (dynAEP) Causal Spend Lattice and Bridge-Clock Guard
 * Enforces per-(sessionId, agentId) causal parent closure and bridge-clock temporal bounds
 * across economic lifecycle paths.
 */

export const ECONOMICS_ACTION_PARENTS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  "economics:estimate": [],
  "economics:reserve": ["economics:estimate"],
  "economics:settle": ["economics:reserve"],
  "economics:release": ["economics:reserve"],
  "economics:x402:verify": [],
  "economics:x402:settle": ["economics:x402:verify"],
  "economics:x402:close": ["economics:x402:verify"],
  "economics:budget:reset": [],
});

export interface DynAepEconomicsVerdict {
  allowed: boolean;
  reasons: string[];
}

export class EconomicsDynAepGuard {
  private bridgeTsMs: number;
  private readonly satisfied = new Set<string>();
  private readonly maxDriftMs: number;
  private readonly maxAgeMs: number;
  private readonly maxFutureMs: number;

  constructor(
    private readonly sessionId: string,
    bridgeTsMs: number,
    options?: { maxDriftMs?: number; maxAgeMs?: number; maxFutureMs?: number },
  ) {
    this.bridgeTsMs = bridgeTsMs;
    this.maxDriftMs = options?.maxDriftMs ?? 50;
    this.maxAgeMs = options?.maxAgeMs ?? 5_000;
    this.maxFutureMs = options?.maxFutureMs ?? 500;
  }

  advanceBridgeClock(nowMs: number): void {
    if (Number.isFinite(nowMs) && nowMs >= this.bridgeTsMs) {
      this.bridgeTsMs = nowMs;
    }
  }

  getBridgeTsMs(): number {
    return this.bridgeTsMs;
  }

  private key(agentId: string, actionPath: string): string {
    const ag = agentId.trim() || "unbound";
    return `${this.sessionId}:${ag}:${actionPath}`;
  }

  evaluateAndApply(actionPath: string, agentId: string, agentTsMs: number): DynAepEconomicsVerdict {
    const reasons: string[] = [];
    const parents = ECONOMICS_ACTION_PARENTS[actionPath];
    if (!parents) {
      reasons.push(`Unknown economics action path '${actionPath}'`);
    } else {
      for (const p of parents) {
        if (!this.satisfied.has(this.key(agentId, p))) {
          reasons.push(`Causal parent '${p}' not satisfied for agent '${agentId}' in session '${this.sessionId}'`);
        }
      }
    }

    if (!Number.isFinite(agentTsMs) || agentTsMs <= 0) {
      reasons.push("Missing or invalid agent_ts_ms");
    } else {
      const ahead = agentTsMs - this.bridgeTsMs;
      const behind = this.bridgeTsMs - agentTsMs;
      if (ahead > this.maxFutureMs || ahead > this.maxDriftMs) {
        reasons.push(`Timestamp exceeds bridge clock drift/future bound (${ahead} ms)`);
      }
      if (behind > this.maxAgeMs) {
        reasons.push(`Timestamp exceeds bridge clock max age (${behind} ms > ${this.maxAgeMs} ms)`);
      }
    }

    if (reasons.length > 0) {
      return { allowed: false, reasons };
    }
    this.satisfied.add(this.key(agentId, actionPath));
    return { allowed: true, reasons: [] };
  }
}
