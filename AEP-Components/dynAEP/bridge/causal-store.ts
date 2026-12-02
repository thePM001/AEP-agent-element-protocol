// =============================================================================
// dynAEP Durable Causal & Order-State Store (TypeScript parity with store.rs)
// Append-only SHA-256 chained JSONL checkpoints with strict startup recovery
// and atomic temp+rename compaction.
// =============================================================================

import { existsSync, mkdirSync, readFileSync, appendFileSync, writeFileSync, renameSync } from "node:fs";
import { dirname } from "node:path";
import { canonicalJson, sha256Hex, type CausalEventRecord } from "./causal.js";

export const CAUSAL_GENESIS_DIGEST = "0".repeat(64);

export interface DurableSpilledEvent {
  action_path: string;
  source: string;
  agent_id?: string;
  payload: Record<string, unknown>;
  bridge_timestamp: number;
  enqueued_at_ms: number;
  priority: number;
  causal?: Record<string, unknown>;
}

export interface CausalCheckpointState {
  satisfied: string[];
  satisfaction_counts: Record<string, number>;
  local_vector_clock: Record<string, number>;
  committed_events: CausalEventRecord[];
  spilled_events: DurableSpilledEvent[];
}

export interface CausalCheckpointRecord {
  schema_version: 1;
  seq: number;
  prev_digest: string;
  digest: string;
  saved_at_ms: number;
  state: CausalCheckpointState;
}

export interface CausalStoreConfig {
  enabled?: boolean;
  path: string;
  compactEveryWrites?: number;
}

function computeCheckpointDigest(
  seq: number,
  prevDigest: string,
  savedAtMs: number,
  state: CausalCheckpointState,
): string {
  return sha256Hex(
    canonicalJson({
      schema_version: 1,
      seq,
      prev_digest: prevDigest,
      saved_at_ms: savedAtMs,
      state,
    }),
  );
}

export class FileCausalStore {
  readonly filePath: string;
  private lastSeq = 0;
  private lastDigest = CAUSAL_GENESIS_DIGEST;
  private writesSinceCompact = 0;
  private readonly compactEveryWrites: number;

  constructor(filePath: string, opts: { compactEveryWrites?: number } = {}) {
    this.filePath = filePath;
    this.compactEveryWrites = opts.compactEveryWrites ?? 0;
  }

  /** Append a chained checkpoint record. */
  appendCheckpoint(state: CausalCheckpointState, savedAtMs: number = Date.now()): CausalCheckpointRecord {
    const dir = dirname(this.filePath);
    if (!existsSync(dir)) {
      mkdirSync(dir, { recursive: true });
    }
    const seq = this.lastSeq + 1;
    const prev_digest = this.lastDigest;
    const normalized: CausalCheckpointState = {
      satisfied: [...state.satisfied].sort(),
      satisfaction_counts: Object.fromEntries(
        Object.entries(state.satisfaction_counts).sort(([a], [b]) => a.localeCompare(b)),
      ),
      local_vector_clock: Object.fromEntries(
        Object.entries(state.local_vector_clock).sort(([a], [b]) => a.localeCompare(b)),
      ),
      committed_events: [...state.committed_events],
      spilled_events: [...state.spilled_events],
    };
    const digest = computeCheckpointDigest(seq, prev_digest, savedAtMs, normalized);
    const record: CausalCheckpointRecord = {
      schema_version: 1,
      seq,
      prev_digest,
      digest,
      saved_at_ms: savedAtMs,
      state: normalized,
    };
    appendFileSync(this.filePath, `${JSON.stringify(record)}\n`, "utf8");
    this.lastSeq = seq;
    this.lastDigest = digest;
    this.writesSinceCompact += 1;

    if (this.compactEveryWrites > 0 && this.writesSinceCompact >= this.compactEveryWrites) {
      this.compact();
    }
    return record;
  }

  /**
   * Load and verify the entire SHA-256 checkpoint chain from disk.
   * Refuses tampered, truncated or out-of-sequence records.
   */
  loadLatestStrict(): CausalCheckpointRecord | null {
    if (!existsSync(this.filePath)) {
      this.lastSeq = 0;
      this.lastDigest = CAUSAL_GENESIS_DIGEST;
      return null;
    }
    const raw = readFileSync(this.filePath, "utf8");
    const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
    if (lines.length === 0) {
      this.lastSeq = 0;
      this.lastDigest = CAUSAL_GENESIS_DIGEST;
      return null;
    }

    let expectedPrev = CAUSAL_GENESIS_DIGEST;
    let latest: CausalCheckpointRecord | null = null;
    for (let i = 0; i < lines.length; i++) {
      let parsed: CausalCheckpointRecord;
      try {
        parsed = JSON.parse(lines[i]!) as CausalCheckpointRecord;
      } catch (err) {
        throw new Error(
          `FileCausalStore: corrupt JSON on line ${i + 1}: ${err instanceof Error ? err.message : String(err)}`,
          { cause: err },
        );
      }
      if (parsed.schema_version !== 1) {
        throw new Error(`FileCausalStore: unsupported schema_version on line ${i + 1}`);
      }
      if (parsed.prev_digest !== expectedPrev) {
        throw new Error(
          `FileCausalStore: hash chain break on line ${i + 1} (expected prev_digest ${expectedPrev}, got ${parsed.prev_digest})`,
        );
      }
      const recomputed = computeCheckpointDigest(
        parsed.seq,
        parsed.prev_digest,
        parsed.saved_at_ms,
        parsed.state,
      );
      if (recomputed !== parsed.digest) {
        throw new Error(`FileCausalStore: digest mismatch on line ${i + 1} (tampered checkpoint)`);
      }
      expectedPrev = parsed.digest;
      latest = parsed;
    }

    if (latest) {
      this.lastSeq = latest.seq;
      this.lastDigest = latest.digest;
    }
    return latest;
  }

  /**
   * Compact the JSONL log down to a single verified snapshot using atomic write + rename.
   */
  compact(): CausalCheckpointRecord | null {
    const latest = this.loadLatestStrict();
    if (!latest) return null;
    const compactedDigest = computeCheckpointDigest(
      latest.seq,
      CAUSAL_GENESIS_DIGEST,
      latest.saved_at_ms,
      latest.state,
    );
    const compacted: CausalCheckpointRecord = {
      schema_version: 1,
      seq: latest.seq,
      prev_digest: CAUSAL_GENESIS_DIGEST,
      digest: compactedDigest,
      saved_at_ms: latest.saved_at_ms,
      state: latest.state,
    };
    const tmpPath = `${this.filePath}.compact.${process.pid}.${Date.now()}.tmp`;
    writeFileSync(tmpPath, `${JSON.stringify(compacted)}\n`, "utf8");
    renameSync(tmpPath, this.filePath);
    this.lastSeq = compacted.seq;
    this.lastDigest = compacted.digest;
    this.writesSinceCompact = 0;
    return compacted;
  }

  /** Count non-empty checkpoint records currently stored on disk. */
  lineCount(): number {
    if (!existsSync(this.filePath)) return 0;
    return readFileSync(this.filePath, "utf8")
      .split(/\r?\n/)
      .filter((l) => l.trim().length > 0).length;
  }
}
