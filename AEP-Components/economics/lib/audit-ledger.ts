/**
 * AEP Economics - Component 09 (Evidence Ledger) Audit Integration
 * Records canonical, secret-redacted economic spend, reservation, denial
 * and x402 payment events into EvidenceLedger with exact CostRecord and TokenUsage.
 */

import type { EvidenceLedger } from "../../evidence-ledger/lib/ledger/ledger.js";
import type { CostRecord, LedgerEntryType, TokenUsage } from "../../evidence-ledger/lib/ledger/types.js";
import { redactRecord } from "./scanner-guard.js";
import type { CostEstimate } from "./types.js";

export type EconomicsAuditEventKind =
  | "economics:reserve"
  | "economics:release"
  | "economics:settle"
  | "economics:budget_warn"
  | "economics:budget_deny"
  | "economics:velocity_trip"
  | "economics:governed_block_trip"
  | "economics:period_reset"
  | "economics:x402:verify"
  | "economics:x402:settle"
  | "economics:x402:refund"
  | "economics:x402:close"
  | "economics:rollback";

export interface EconomicsAuditEvent {
  kind: EconomicsAuditEventKind;
  actorId: string;
  estimate?: CostEstimate;
  amountMicroUsd?: number;
  metadata?: Record<string, unknown>;
}

export interface EconomicsAuditSink {
  emit(event: EconomicsAuditEvent): void;
}

function mapEntryType(kind: EconomicsAuditEventKind): LedgerEntryType {
  switch (kind) {
    case "economics:reserve":
    case "economics:settle":
      return "model:call";
    case "economics:release":
    case "economics:rollback":
      return "action:rollback";
    case "economics:budget_warn":
      return "action:evaluate";
    case "economics:budget_deny":
    case "economics:velocity_trip":
      return "aep:reject";
    case "economics:governed_block_trip":
      return "scanner:finding";
    case "economics:period_reset":
      return "action:result";
    case "economics:x402:verify":
    case "economics:x402:settle":
    case "economics:x402:refund":
    case "economics:x402:close":
      return "commerce:payment";
  }
}

export class EvidenceLedgerEconomicsAuditor implements EconomicsAuditSink {
  constructor(
    private readonly ledger: EvidenceLedger,
    private readonly strictAudit: boolean = true,
  ) {}

  emit(event: EconomicsAuditEvent): void {
    const cleanMeta = redactRecord({
      economics_action: event.kind,
      actor_id: event.actorId,
      ...(event.amountMicroUsd !== undefined ? { amount_micro_usd: event.amountMicroUsd } : {}),
      ...(event.metadata ?? {}),
    });

    let tokens: TokenUsage | undefined;
    let cost: CostRecord | undefined;
    if (event.estimate) {
      const est = event.estimate;
      const inTok = est.estimated_input_tokens + (est.cache_read_tokens ?? 0) + (est.cache_write_tokens ?? 0);
      const outTok = est.estimated_output_tokens ?? 0;
      tokens = { input: inTok, output: outTok, total: inTok + outTok };
      const inMicro =
        est.estimated_prompt_micro_usd +
        (est.estimated_cache_read_micro_usd ?? 0) +
        (est.estimated_cache_write_micro_usd ?? 0);
      const outMicro = est.estimated_completion_micro_usd ?? 0;
      cost = {
        input_cost: inMicro / 1_000_000,
        output_cost: outMicro / 1_000_000,
        total_cost: (inMicro + outMicro) / 1_000_000,
        currency: "USD",
      };
    } else if (event.amountMicroUsd !== undefined) {
      cost = {
        input_cost: 0,
        output_cost: 0,
        total_cost: event.amountMicroUsd / 1_000_000,
        currency: "USD",
      };
    }

    try {
      this.ledger.append(mapEntryType(event.kind), cleanMeta, {
        ...(tokens !== undefined ? { tokens } : {}),
        ...(cost !== undefined ? { cost } : {}),
      });
    } catch (err) {
      if (this.strictAudit) {
        throw new Error(
          `Evidence Ledger economics audit persistence failed (strictAudit DENY on miss): ${err instanceof Error ? err.message : String(err)}`,
          { cause: err },
        );
      }
    }
  }
}
