import { createHash } from "node:crypto";
import {
  appendFileSync,
  closeSync,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { join, resolve, sep } from "node:path";
import type { LedgerEntry, LedgerEntryType, LedgerReport, TokenUsage, CostRecord } from "./types.js";
import { deepCanonicalize } from "./helix.js";

const ZERO_HASH =
  "sha256:0000000000000000000000000000000000000000000000000000000000000000";

const SAFE_SESSION_ID = /^[A-Za-z0-9._-]+$/;
const LOCK_SLEEP_BUF = new Int32Array(new SharedArrayBuffer(4));
const LOCK_MAX_ATTEMPTS = 200;
const LOCK_WAIT_MS = 5;
const STALE_LOCK_MS = 10_000;

export interface LedgerHeadAnchor {
  sessionId: string;
  seq: number;
  lastHash: string;
  entrySeal: string;
}

function sleepMs(ms: number): void {
  Atomics.wait(LOCK_SLEEP_BUF, 0, 0, ms);
}

function withFileLock<T>(lockPath: string, fn: () => T): T {
  let fd: number | null = null;
  for (let attempt = 0; attempt < LOCK_MAX_ATTEMPTS; attempt++) {
    try {
      fd = openSync(lockPath, "wx");
      writeFileSync(fd, `${process.pid}\n`, "utf-8");
      break;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code !== "EEXIST") throw err;
      try {
        const st = statSync(lockPath);
        if (Date.now() - st.mtimeMs > STALE_LOCK_MS) {
          unlinkSync(lockPath);
          continue;
        }
      } catch {
        /* lock vanished between check and stat; retry */
      }
      sleepMs(LOCK_WAIT_MS);
    }
  }
  if (fd === null) {
    throw new Error(`evidence ledger lock timed out: ${lockPath}`);
  }
  try {
    return fn();
  } finally {
    try {
      closeSync(fd);
    } catch {
      /* ignore close errors */
    }
    try {
      unlinkSync(lockPath);
    } catch {
      /* ignore unlink errors */
    }
  }
}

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
  private anchorPath: string;
  private lockPath: string;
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
    const anchorCandidate = resolve(join(resolvedDir, `${this.sessionId}.head.json`));
    if (anchorCandidate !== resolvedDir && !anchorCandidate.startsWith(resolvedDir + sep)) {
      throw new Error("invalid sessionId: head anchor escapes ledger directory");
    }
    if (existsSync(anchorCandidate) && lstatSync(anchorCandidate).isSymbolicLink()) {
      throw new Error("symlink ledger head anchor refused (DENY on miss)");
    }
    this.filePath = candidate;
    this.anchorPath = anchorCandidate;
    this.lockPath = resolve(join(resolvedDir, `.${this.sessionId}.lock`));

    if (existsSync(this.filePath)) {
      try {
        // Strict load: refuse opening a damaged ledger so it never restarts at seq 0.
        const loaded = this.entriesStrict();
        const last = loaded.at(-1);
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

  /** Path to the external head anchor file used to detect tail truncation. */
  getHeadAnchorPath(): string {
    return this.anchorPath;
  }

  /** Read the persisted external head anchor, if present. */
  readHeadAnchor(): LedgerHeadAnchor | null {
    if (!existsSync(this.anchorPath)) {
      return null;
    }
    if (lstatSync(this.anchorPath).isSymbolicLink()) {
      throw new Error("symlink ledger head anchor refused (DENY on miss)");
    }
    return JSON.parse(readFileSync(this.anchorPath, "utf-8")) as LedgerHeadAnchor;
  }

  private writeHeadAnchor(anchor: LedgerHeadAnchor): void {
    const tmpPath = `${this.anchorPath}.${process.pid}.${Date.now()}.tmp`;
    writeFileSync(tmpPath, JSON.stringify(anchor) + "\n", "utf-8");
    renameSync(tmpPath, this.anchorPath);
  }

  append(
    type: LedgerEntryType,
    data: Record<string, unknown>,
    options?: { tokens?: TokenUsage; cost?: CostRecord },
  ): LedgerEntry {
    return withFileLock(this.lockPath, () => {
      // Refresh head from disk under lock so concurrent writers never fork the chain.
      if (existsSync(this.filePath)) {
        const diskEntries = this.entriesStrict();
        const last = diskEntries.at(-1);
        if (last) {
          this.seq = last.seq;
          this.prevHash = last.hash;
        } else {
          this.seq = 0;
          this.prevHash = ZERO_HASH;
        }
      }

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
      this.writeHeadAnchor({
        sessionId: this.sessionId,
        seq: entry.seq,
        lastHash: entry.hash,
        entrySeal: entry.entrySeal,
      });
      this.prevHash = hash;
      return entry;
    });
  }

  /**
   * Strictly verify the ledger file: DENY on miss for corrupt JSONL lines, sequence gaps,
   * broken prev links, payload hash mismatches, missing or tampered full-field `entrySeal`,
   * and external head anchor mismatches (tail truncation or emptied ledger).
   */
  verify(options?: { requireAnchor?: boolean }): { valid: boolean; brokenAt?: number } {
    let anchor: LedgerHeadAnchor | null = null;
    if (existsSync(this.anchorPath)) {
      try {
        anchor = this.readHeadAnchor();
      } catch {
        return { valid: false, brokenAt: 1 };
      }
      if (
        !anchor ||
        anchor.sessionId !== this.sessionId ||
        !Number.isInteger(anchor.seq) ||
        anchor.seq < 1 ||
        typeof anchor.lastHash !== "string" ||
        typeof anchor.entrySeal !== "string"
      ) {
        return { valid: false, brokenAt: 1 };
      }
    } else if (options?.requireAnchor) {
      return { valid: false, brokenAt: 1 };
    }

    if (!existsSync(this.filePath)) {
      if (anchor !== null || this.seq > 0) {
        return { valid: false, brokenAt: 1 };
      }
      return { valid: true };
    }
    const raw = readFileSync(this.filePath, "utf-8");
    const nonEmptyLines = raw
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l.length > 0);
    if (nonEmptyLines.length === 0) {
      if (anchor !== null || this.seq > 0) {
        return { valid: false, brokenAt: 1 };
      }
      return { valid: true };
    }

    let expectedPrev = ZERO_HASH;
    let lastEntry: LedgerEntry | null = null;
    for (let idx = 0; idx < nonEmptyLines.length; idx++) {
      const line = nonEmptyLines[idx] ?? "";
      let entry: LedgerEntry;
      try {
        entry = JSON.parse(line) as LedgerEntry;
      } catch {
        return { valid: false, brokenAt: idx + 1 };
      }

      if (entry.prev !== expectedPrev) {
        return { valid: false, brokenAt: typeof entry.seq === "number" ? entry.seq : idx + 1 };
      }
      if (entry.seq !== idx + 1) {
        return { valid: false, brokenAt: idx + 1 };
      }
      const expectedHash = this.computeHash(entry.prev, entry.type, entry.data);
      if (entry.hash !== expectedHash) {
        return { valid: false, brokenAt: entry.seq };
      }
      if (typeof entry.entrySeal !== "string" || entry.entrySeal.length === 0) {
        return { valid: false, brokenAt: entry.seq };
      }
      const expectedSeal = computeEntrySeal(this.sessionId, entry);
      if (entry.entrySeal !== expectedSeal) {
        return { valid: false, brokenAt: entry.seq };
      }
      expectedPrev = entry.hash;
      lastEntry = entry;
    }

    if (anchor !== null) {
      if (
        !lastEntry ||
        nonEmptyLines.length !== anchor.seq ||
        lastEntry.seq !== anchor.seq ||
        lastEntry.hash !== anchor.lastHash ||
        lastEntry.entrySeal !== anchor.entrySeal
      ) {
        return { valid: false, brokenAt: nonEmptyLines.length + 1 };
      }
    } else if (this.seq > 0 && nonEmptyLines.length < this.seq) {
      return { valid: false, brokenAt: nonEmptyLines.length + 1 };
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
