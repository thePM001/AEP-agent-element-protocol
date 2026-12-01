// Evidence Ledger sink adapter for AEP 2.9 GraphEngine.
// Appends hash-chained workflow transition and checkpoint receipts to EvidenceLedger.
import type { EvidenceLedger } from "../../../evidence-ledger/lib/ledger/ledger.js";
import type { LedgerEntryType } from "../../../evidence-ledger/lib/ledger/types.js";
import type { AfterNodeHook, GraphContext, NodeExecutionResult } from "../graph/types.js";

export interface EvidenceLedgerSinkOptions {
  /** EvidenceLedger instance from AEP-Components/evidence-ledger. */
  ledger: EvidenceLedger;
  /** Optional run identifier recorded in every ledger entry. */
  runId?: string;
  /** When true (default), throws if ledger append fails (DENY on miss). */
  strict?: boolean;
}

/**
 * Creates an AfterNodeHook that writes every node transition and checkpoint digest
 * to the hash-chained EvidenceLedger.
 */
export function createEvidenceLedgerSink(options: EvidenceLedgerSinkOptions): AfterNodeHook {
  const strict = options.strict ?? true;

  return async (result: NodeExecutionResult, context: GraphContext): Promise<void> => {
    const entryType: LedgerEntryType =
      result.status === "failed"
        ? "workflow:fail"
        : result.status === "completed"
          ? "workflow:phase_verdict"
          : "action:gate";

    try {
      options.ledger.append(entryType, {
        runId: options.runId ?? result.checkpoint?.runId ?? "unknown",
        nodeId: result.nodeId,
        nodeType: result.type,
        status: result.status,
        attempts: result.attempts,
        error: result.error ?? null,
        stepIndex: result.checkpoint?.stepIndex ?? null,
        graphDigest: result.checkpoint?.graphDigest ?? null,
        checkpointDigest: result.checkpoint?.checkpointDigest ?? null,
        historyLen: context.history.length,
      });
    } catch (err) {
      if (strict) throw err;
    }
  };
}
