export interface StreamViolation {
  rule: string;
  reason: string;
  severity?: "hard" | "soft";
}

export interface StreamVerdict {
  continue: boolean;
  /** Primary hard violation (first collected wall) for backward compatibility. */
  violation?: { rule: string; reason: string };
  /** All hard violations collected across every stream wall in one collect-all pass. */
  violations?: StreamViolation[];
  /** Soft violations collected during the chunk pass (evaluated at stream close). */
  softViolations?: StreamViolation[];
  abortSignal?: AbortSignal;
}

export interface StreamValidator {
  onChunk(chunk: string, accumulated: string): StreamVerdict;
}
