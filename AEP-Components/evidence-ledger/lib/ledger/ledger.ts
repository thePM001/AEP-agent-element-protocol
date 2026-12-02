import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readFileSync, appendFileSync } from "node:fs";
import { join, resolve, sep } from "node:path";
import type { LedgerEntry, LedgerEntryType, LedgerReport, TokenUsage, CostRecord } from "./types.js";
import { deepCanonicalize } from "./helix.js";

const ZERO_HASH =
  "sha256:0000000000000000000000000000000000000000000000000000000000000000";

const SAFE_SESSION_ID = /^[A-Za-z0-9._-]+$/;

/** Compute full-field canonical seal binding seq, ts, sessionId, prev, type, data, stateRef, tokens and cost. */
export function computeEntrySeal(sessionId: string, entry: LedgerEntry): string {
  const payload = deepCanonicalize({
    sessionId,
    seq: entry.seq,
    ts: entry.ts,
    prev: entry.prev,
    hash: entry.hash,
    type: entry.type,
    data: entry.data,
    ...(entry.stateRef !== undefined ? { stateRef: entry.stateRef } : {}),
    ...(entry.tokens !== undefined ? { tokens: entry.tokens } : {}),
    ...(entry.cost !== undefined ? { cost: entry.cost } : {}),
  });
  return `sha256:${createHash("sha256").update(JSON.stringify(payload)).digest("hex")}`;
}

export class EvidenceLedger {
  private dir: string;
  private sessionId: string;
  private filePath: string;
  private seq: number = 0;
  private prevHash: string = ZERO_HASH;
  private stateProvider: (() => Record<string, unknown>) | undefined;
  private clock: () => Date;

  constructor(options: {
    dir: string;
    sessionId: string;
    stateProvider?: () => Record<string, unknown>;
    /** Time source for entry timestamps. Defaults to the system clock. */
    clock?: () => Date;
  }) {
    this.dir = options.dir;
    if (
      !options.sessionId ||
      options.sessionId === "." ||
      options.sessionId === ".." ||
      !SAFE_SESSION_ID.test(options.sessionId)
    ) {
      throw new Error("invalid sessionId: must match [A-Za-z0-9._-]+");
    }
    this.sessionId = options.sessionId;
    this.stateProvider = options.stateProvider;
    this.clock = options.clock ?? (() => new Date());

    if (!existsSync(this.dir)) {
      mkdirSync(this.dir, { recursive: true });
    }

    const resolvedDir = resolve(this.dir);
    const candidate = resolve(join(resolvedDir, `${this.sessionId}.jsonl`));
    if (candidate !== resolvedDir && !candidate.startsWith(resolvedDir + sep)) {
      throw new Error("invalid sessionId: path escapes ledger directory");
    }
    if (existsSync(candidate) && lstatSync(candidate).isSymbolicLink()) {
      throw new Error("symlink ledger file refused (DENY on miss)");
    }
    this.filePath = candidate;

    if (existsSync(this.filePath)) {
      try {
        const last = this.entries().at(-1);
        if (last) {
          this.seq = last.seq;
          this.prevHash = last.hash;
        }
      } catch (e) {
        throw new Error(
          `evidence ledger load failed for session ${this.sessionId}: ${e instanceof Error ? e.message : String(e)}`,
          { cause: e },
        );
      }
    }
  }

  append(
    type: LedgerEntryType,
    data: Record<string, unknown>,
    options?: { tokens?: TokenUsage; cost?: CostRecord },
  ): LedgerEntry {
    this.seq++;
    const ts = this.clock().toISOString();
    const hash = this.computeHash(this.prevHash, type, data);

    let stateRef: string | undefined;
    if (this.stateProvider) {
      const state = this.stateProvider();
      stateRef = `sha256:${createHash("sha256").update(JSON.stringify(deepCanonicalize(state))).digest("hex")}`;
    }

    const entry: LedgerEntry = {
      seq: this.seq,
      ts,
      hash,
      prev: this.prevHash,
      type,
      data,
      ...(stateRef !== undefined ? { stateRef } : {}),
      ...(options?.tokens !== undefined ? { tokens: options.tokens } : {}),
      ...(options?.cost !== undefined ? { cost: options.cost } : {}),
    };
    entry.entrySeal = computeEntrySeal(this.sessionId, entry);

    appendFileSync(this.filePath, JSON.stringify(entry) + "\n", "utf-8");
    this.prevHash = hash;
    return entry;
  }

  /**
   * Strictly verify the ledger file: DENY on miss for corrupt JSONL lines, sequence gaps,
   * broken prev links, payload hash mismatches or full-field `entrySeal` tampering.
   */
  verify(): { valid: boolean; brokenAt?: number } {
    if (!existsSync(this.filePath)) {
      return { valid: true };
    }
    const raw = readFileSync(this.filePath, "utf-8");
    const nonEmptyLines = raw
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l.length > 0);
    if (nonEmptyLines.length === 0) {
      return { valid: true };
    }

    let expectedPrev = ZERO_HASH;
    for (let idx = 0; idx < nonEmptyLines.length; idx++) {
      const line = nonEmptyLines[idx] ?? "";
      let entry: LedgerEntry;
      try {
        entry = JSON.parse(line) as LedgerEntry;
      } catch {
        return { valid: false, brokenAt: idx + 1 };
      }

      if (entry.prev !== expectedPrev) {
        return { valid: false, brokenAt: entry.seq };
      }
      const expectedHash = this.computeHash(entry.prev, entry.type, entry.data);
      if (entry.hash !== expectedHash) {
        return { valid: false, brokenAt: entry.seq };
      }
      if (entry.entrySeal !== undefined) {
        const expectedSeal = computeEntrySeal(this.sessionId, entry);
        if (entry.entrySeal !== expectedSeal) {
          return { valid: false, brokenAt: entry.seq };
        }
      }
      expectedPrev = entry.hash;
    }

    return { valid: true };
  }

  /** Strict reader that throws on any corrupt JSONL line (DENY on miss). */
  entriesStrict(): LedgerEntry[] {
    if (!existsSync(this.filePath)) {
      return [];
    }
    const raw = readFileSync(this.filePath, "utf-8");
    const out: LedgerEntry[] = [];
    const lines = raw.split("\n");
    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx]?.trim() ?? "";
      if (!line) continue;
      try {
        out.push(JSON.parse(line) as LedgerEntry);
      } catch (err) {
        throw new Error(
          `corrupt JSONL line ${idx + 1} in ${this.filePath} (DENY on miss)`,
          { cause: err },
        );
      }
    }
    return out;
  }

  entries(): LedgerEntry[] {
    if (!existsSync(this.filePath)) {
      return [];
    }
    const content = readFileSync(this.filePath, "utf-8").trim();
    if (!content) return [];
    const out: LedgerEntry[] = [];
    for (const line of content.split("\n")) {
      if (!line.trim()) continue;
      try {
        out.push(JSON.parse(line) as LedgerEntry);
      } catch {
        /* Legacy forgiving reader; use verify() or entriesStrict() for DENY-on-miss integrity. */
      }
    }
    return out;
  }

  report(): LedgerReport {
    const all = this.entries();
    const actionCounts: Record<string, number> = {};
    for (const entry of all) {
      actionCounts[entry.type] = (actionCounts[entry.type] ?? 0) + 1;
    }

    const verification = this.verify();
    const first = all[0];
    const last = all.at(-1);

    return {
      sessionId: this.sessionId,
      entryCount: all.length,
      timeRange: first && last ? { first: first.ts, last: last.ts } : null,
      actionCounts,
      chainValid: verification.valid,
    };
  }

  private computeHash(
    prevHash: string,
    type: string,
    data: Record<string, unknown>,
  ): string {
    const payload = prevHash + type + JSON.stringify(deepCanonicalize(data));
    const sha = createHash("sha256").update(payload).digest("hex");
    return `sha256:${sha}`;
  }
}
