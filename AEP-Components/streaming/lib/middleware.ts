import { createHash } from "node:crypto";
import type { EvidenceLedger } from "../../evidence-ledger/lib/ledger/ledger.js";
import type { AEPStreamValidator } from "./validator.js";
import type { StreamViolation } from "./types.js";

export interface StreamAbortInfo {
  accumulated: string;
  accumulatedLength?: number;
  accumulatedSha256?: string;
  violationAt: number;
  rule: string;
  reason: string;
  violations?: StreamViolation[];
}

export interface StreamMiddlewareOptions {
  /** Trailing characters held back before downstream enqueue so split secrets never leak ahead of abort. */
  holdbackChars?: number;
  /** Optional callback triggered immediately when the stream aborts. */
  onAbort?: (info: StreamAbortInfo) => void;
}

export class StreamMiddleware {
  /**
   * Wraps a ReadableStream with AEP streaming validation.
   * Passes each chunk through the validator. On violation:
   * cancels the underlying stream, logs a redacted SHA-256 receipt to evidence ledger
   * and terminates the output stream. When holdbackChars > 0, trailing bytes are held
   * in a sliding buffer until validated cleanly so split secrets cannot leak ahead of abort.
   */
  static wrap(
    readableStream: ReadableStream<string>,
    validator: AEPStreamValidator,
    ledger?: EvidenceLedger,
    options?: StreamMiddlewareOptions,
  ): ReadableStream<string> {
    let accumulated = "";
    let pending = "";
    const holdback = Math.max(0, Math.floor(options?.holdbackChars ?? 0));
    const reader = readableStream.getReader();

    return new ReadableStream<string>({
      async pull(controller) {
        try {
          for (;;) {
            const { done, value } = await reader.read();

            if (done) {
              if (pending.length > 0) {
                const closingVerdict = validator.onChunk("", accumulated);
                if (!closingVerdict.continue && closingVerdict.violation) {
                  const abortInfo: StreamAbortInfo = {
                    accumulated: "[REDACTED]",
                    accumulatedLength: accumulated.length,
                    accumulatedSha256: createHash("sha256").update(accumulated).digest("hex"),
                    violationAt: Math.max(0, accumulated.length - pending.length),
                    rule: closingVerdict.violation.rule,
                    reason: closingVerdict.violation.reason,
                    ...(closingVerdict.violations ? { violations: closingVerdict.violations } : {}),
                  };
                  pending = "";
                  ledger?.append("stream:abort", { ...abortInfo });
                  options?.onAbort?.(abortInfo);
                  try {
                    controller.error(
                      new Error(
                        `AEP stream aborted: ${closingVerdict.violation.rule} - ${closingVerdict.violation.reason}`,
                      ),
                    );
                  } catch {
                    try {
                      controller.close();
                    } catch {
                      // stream already closed
                    }
                  }
                  return;
                }
                const flush = pending;
                pending = "";
                controller.enqueue(flush);
              }
              controller.close();
              return;
            }

            const chunk = value;
            accumulated += chunk;

            const verdict = validator.onChunk(chunk, accumulated);

            if (!verdict.continue && verdict.violation) {
              pending = "";
              // Log abort to evidence ledger without leaking raw detected secrets or PII
              const abortInfo: StreamAbortInfo = {
                accumulated: "[REDACTED]",
                accumulatedLength: accumulated.length,
                accumulatedSha256: createHash("sha256").update(accumulated).digest("hex"),
                violationAt: accumulated.length - chunk.length,
                rule: verdict.violation.rule,
                reason: verdict.violation.reason,
                ...(verdict.violations ? { violations: verdict.violations } : {}),
              };

              ledger?.append("stream:abort", { ...abortInfo });
              options?.onAbort?.(abortInfo);

              // Cancel the upstream reader
              try {
                await reader.cancel();
              } catch {
                // Upstream may already be closed
              }

              try {
                controller.error(
                  new Error(
                    `AEP stream aborted: ${verdict.violation.rule} - ${verdict.violation.reason}`,
                  ),
                );
              } catch {
                try {
                  controller.close();
                } catch {
                  // stream already closed
                }
              }
              return;
            }

            if (holdback === 0) {
              controller.enqueue(chunk);
              return;
            }

            pending += chunk;
            if (pending.length > holdback) {
              const safeLen = pending.length - holdback;
              const emit = pending.slice(0, safeLen);
              pending = pending.slice(safeLen);
              controller.enqueue(emit);
              return;
            }
            // Buffer still within holdback window; read next upstream chunk.
          }
        } catch (err) {
          controller.error(err);
        }
      },

      cancel() {
        reader.cancel().catch(() => {});
      },
    });
  }
}
