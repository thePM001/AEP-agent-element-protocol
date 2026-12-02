// AEP 2.9 - O(N) Incremental Sliding-Window Scanner for Streaming Validation.
// Scans only `overlapTail + newChunk` so total streaming work stays linear O(N)
// while still detecting secrets, PII or injections split across arbitrary chunk boundaries.

import type { ScanResult } from "./types.js";
import type { ScannerPipeline } from "./pipeline.js";

export const DEFAULT_OVERLAP_CHARS = 4096;

export class SlidingWindowScannerPipeline {
  private pipeline: ScannerPipeline;
  private overlapChars: number;
  private tail = "";
  private totalCharsScanned = 0;

  constructor(pipeline: ScannerPipeline, overlapChars = DEFAULT_OVERLAP_CHARS) {
    this.pipeline = pipeline;
    this.overlapChars = Math.max(64, overlapChars);
  }

  reset(): void {
    this.tail = "";
    this.totalCharsScanned = 0;
  }

  getTotalCharsScanned(): number {
    return this.totalCharsScanned;
  }

  /** Push a new stream chunk and scan only `tail + chunk` (O(N) total across a stream). */
  push(chunk: string): ScanResult {
    this.totalCharsScanned += chunk.length;
    const windowText = this.tail + chunk;
    const result = this.pipeline.scan(windowText);
    this.tail =
      windowText.length <= this.overlapChars
        ? windowText
        : windowText.slice(windowText.length - this.overlapChars);
    return result;
  }

  /**
   * Scan the active sliding window from a `(chunk, accumulated)` streaming callback.
   * Limits each invocation to `overlapChars + chunk.length` characters so streaming stays O(N).
   */
  scanChunkWindow(chunk: string, accumulated: string): ScanResult {
    const windowSize = this.overlapChars + Math.max(chunk.length, 64);
    const slice =
      accumulated.length <= windowSize
        ? accumulated
        : accumulated.slice(accumulated.length - windowSize);
    this.totalCharsScanned += chunk.length;
    return this.pipeline.scan(slice);
  }
}
