/**
 * AEP Economics - Durable Advisory-Locked WAL Store
 * Crash-safe append-only JSONL persistence for budget balances and x402 replay nonces.
 * Enforces strict DENY on miss for corrupt lines and path/symlink escapes.
 */

import * as fs from "node:fs";
import * as path from "node:path";

export type EconomicsWalRecord =
  | {
      kind: "budget_reserve";
      ts_ms: number;
      scope: string;
      scope_key: string;
      amount_micro_usd: number;
    }
  | {
      kind: "budget_release";
      ts_ms: number;
      scope: string;
      scope_key: string;
      amount_micro_usd: number;
    }
  | {
      kind: "budget_settle";
      ts_ms: number;
      scope: string;
      scope_key: string;
      reserved_micro_usd: number;
      actual_micro_usd: number;
    }
  | {
      kind: "budget_reset";
      ts_ms: number;
      scope?: string;
      scope_key?: string;
    }
  | {
      kind: "x402_session_open";
      ts_ms: number;
      session_id: string;
      agent_id: string;
      scheme: string;
    }
  | {
      kind: "x402_nonce_used";
      ts_ms: number;
      session_id: string;
      nonce: string;
      expires_at_ms: number;
    }
  | {
      kind: "x402_verified";
      ts_ms: number;
      session_id: string;
      agent_id: string;
      payment_id: string;
      amount_micro_usd: number;
    }
  | {
      kind: "x402_settled";
      ts_ms: number;
      session_id: string;
      agent_id: string;
      settlement_id: string;
      amount_micro_usd: number;
    }
  | {
      kind: "x402_closed";
      ts_ms: number;
      session_id: string;
      agent_id: string;
    };

export function resolveContainedWalPath(baseDir: string, filename: string): string {
  const trimmed = filename.trim();
  if (
    !trimmed ||
    trimmed.includes("\0") ||
    trimmed.includes("/") ||
    trimmed.includes("\\") ||
    trimmed === "." ||
    trimmed === ".."
  ) {
    throw new Error(`WAL filename '${filename}' escapes base directory (DENY on miss)`);
  }
  fs.mkdirSync(baseDir, { recursive: true });
  const canonBase = fs.realpathSync(baseDir);
  const candidate = path.resolve(canonBase, trimmed);
  if (!candidate.startsWith(canonBase + path.sep)) {
    throw new Error(`WAL path '${candidate}' escaped base directory (DENY on miss)`);
  }
  if (fs.existsSync(candidate)) {
    const stat = fs.lstatSync(candidate);
    if (stat.isSymbolicLink()) {
      throw new Error(`WAL path '${candidate}' is a symlink (DENY on miss)`);
    }
  }
  return candidate;
}

export class EconomicsWalStore {
  public readonly filePath: string;

  constructor(baseDir: string, filename: string) {
    this.filePath = resolveContainedWalPath(baseDir, filename);
  }

  append(record: EconomicsWalRecord): void {
    const lockPath = `${this.filePath}.lock`;
    let fd: number | undefined;
    for (let attempt = 0; attempt < 50; attempt++) {
      try {
        fd = fs.openSync(lockPath, "wx");
        break;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (code !== "EEXIST") throw err;
      }
    }
    if (fd === undefined) {
      throw new Error(`WAL lock contention on ${this.filePath}`);
    }
    try {
      fs.writeSync(fd, `pid=${process.pid}\n`);
      fs.fsyncSync(fd);
      const dataFd = fs.openSync(this.filePath, "a");
      try {
        fs.writeSync(dataFd, `${JSON.stringify(record)}\n`);
        fs.fsyncSync(dataFd);
      } finally {
        fs.closeSync(dataFd);
      }
    } finally {
      fs.closeSync(fd);
      try {
        fs.unlinkSync(lockPath);
      } catch {
        // Ignore cleanup race
      }
    }
  }

  loadAll(): EconomicsWalRecord[] {
    if (!fs.existsSync(this.filePath)) return [];
    const content = fs.readFileSync(this.filePath, "utf8");
    const lines = content.split(/\r?\n/);
    const out: EconomicsWalRecord[] = [];
    for (let i = 0; i < lines.length; i++) {
      const line = (lines[i] ?? "").trim();
      if (!line) continue;
      let parsed: unknown;
      try {
        parsed = JSON.parse(line);
      } catch (err) {
        throw new Error(
          `Corrupt WAL line ${i + 1} in ${this.filePath} (DENY on miss): ${err instanceof Error ? err.message : String(err)}`,
          { cause: err },
        );
      }
      if (!parsed || typeof parsed !== "object" || typeof (parsed as { kind?: unknown }).kind !== "string") {
        throw new Error(`Invalid WAL record on line ${i + 1} in ${this.filePath} (DENY on miss)`);
      }
      out.push(parsed as EconomicsWalRecord);
    }
    return out;
  }
}
