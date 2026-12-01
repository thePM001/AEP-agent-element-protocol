import { createHash } from "node:crypto";
import type { EvidenceLedger } from "../../evidence-ledger/lib/ledger/ledger.js";
import type { AEPStreamValidator } from "./validator.js";

export interface StreamAbortInfo {
  accumulated: string;
  accumulatedLength?: number;
  accumulatedSha256?: string;
  violationAt: number;
  rule: string;
  reason: string;
}

export class StreamMiddleware {
  /**
   * Wraps a ReadableStream with AEP streaming validation.
   * Passes each chunk through the validator. On violation:
   * cancels the underlying stream, logs to evidence ledger
   * and terminates the output stream with partial content.
   */
  static wrap(
    readableStream: ReadableStream<string>,
    validator: AEPStreamValidator,
    ledger?: EvidenceLedger
  ): ReadableStream<string> {
    let accumulated = "";
    const reader = readableStream.getReader();

    return new ReadableStream<string>({
      async pull(controller) {
        try {
          const { done, value } = await reader.read();

          if (done) {
            controller.close();
            return;
          }

          const chunk = value;
          accumulated += chunk;

          const verdict = validator.onChunk(chunk, accumulated);

          if (!verdict.continue && verdict.violation) {
            // Log abort to evidence ledger without leaking raw detected secrets or PII
            const abortInfo: StreamAbortInfo = {
              accumulated: "[REDACTED]",
              accumulatedLength: accumulated.length,
              accumulatedSha256: createHash("sha256").update(accumulated).digest("hex"),
              violationAt: accumulated.length - chunk.length,
              rule: verdict.violation.rule,
              reason: verdict.violation.reason,
            };

            ledger?.append("stream:abort", { ...abortInfo });

            // Cancel the upstream reader
            try {
              await reader.cancel();
            } catch {
              // Upstream may already be closed
            }

            // M-32: controller.error after cancel can throw if already errored/closed
            try {
              controller.error(
                new Error(
                  `AEP stream aborted: ${verdict.violation.rule} - ${verdict.violation.reason}`
                )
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

          // Clean chunk - pass it through
          controller.enqueue(chunk);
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
