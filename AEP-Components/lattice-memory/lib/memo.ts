import { bytesToHex, sha256, utf8Compare } from "./shape.js";

export const DEFAULT_MEMO_CAPACITY = 8192;
export const DEFAULT_MEMO_BYTES = 16 * 1024 * 1024;

const KEY_TAG = Buffer.from("aep.lattice-memory.memo.v2", "utf8");
const SCOPED_KEY_TAG = Buffer.from("aep.lattice-memory.memo.scoped.v3", "utf8");
const WALL_SET_TAG = Buffer.from("aep.lattice-memory.wall-set.v1", "utf8");

export interface MemoPolicyScope {
  readonly gapPolicyDigest: Uint8Array;
  readonly wallSetDigest: Uint8Array;
}

export interface WallRow {
  readonly id: string;
  readonly family: string;
  readonly closed: boolean;
  readonly reason: string | null;
}

function u64LeBuffer(n: number): Buffer {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n), 0);
  return b;
}

export function createMemoPolicyScope(
  gapPolicyDigest: Uint8Array,
  wallIds: readonly string[],
): MemoPolicyScope {
  if (gapPolicyDigest.length !== 32) {
    throw new Error(`gapPolicyDigest must hold 32 bytes, got ${gapPolicyDigest.length}`);
  }
  const uniqueSorted = Array.from(new Set(wallIds)).sort(utf8Compare);
  const chunks: Buffer[] = [WALL_SET_TAG];
  for (const wall of uniqueSorted) {
    const raw = Buffer.from(wall, "utf8");
    chunks.push(u64LeBuffer(raw.length), raw);
  }
  return {
    gapPolicyDigest: gapPolicyDigest.slice(),
    wallSetDigest: sha256(Buffer.concat(chunks)),
  };
}

export class MemoKey {
  readonly bytes: Uint8Array;

  private constructor(bytes: Uint8Array) {
    this.bytes = bytes;
  }

  static of(family: string, input: Uint8Array | string): MemoKey {
    const famBuf = Buffer.from(family, "utf8");
    const inBuf = typeof input === "string" ? Buffer.from(input, "utf8") : Buffer.from(input);
    const full = Buffer.concat([KEY_TAG, u64LeBuffer(famBuf.length), famBuf, inBuf]);
    return new MemoKey(sha256(full));
  }

  static ofScoped(
    family: string,
    scope: MemoPolicyScope,
    input: Uint8Array | string,
  ): MemoKey {
    if (scope.gapPolicyDigest.length !== 32 || scope.wallSetDigest.length !== 32) {
      throw new Error("MemoPolicyScope digests must hold 32 bytes each");
    }
    const famBuf = Buffer.from(family, "utf8");
    const inBuf = typeof input === "string" ? Buffer.from(input, "utf8") : Buffer.from(input);
    const full = Buffer.concat([
      SCOPED_KEY_TAG,
      Buffer.from(scope.gapPolicyDigest),
      Buffer.from(scope.wallSetDigest),
      u64LeBuffer(famBuf.length),
      famBuf,
      inBuf,
    ]);
    return new MemoKey(sha256(full));
  }

  toHex(): string {
    return bytesToHex(this.bytes);
  }
}

function rowBytes(rows: readonly WallRow[]): number {
  let sum = 0;
  for (const row of rows) {
    sum +=
      Buffer.byteLength(row.id, "utf8") +
      Buffer.byteLength(row.family, "utf8") +
      (row.reason !== null ? Buffer.byteLength(row.reason, "utf8") : 0) +
      32;
  }
  return sum;
}

export class ExactMemo {
  private readonly maxEntries: number;
  private readonly maxBytes: number;
  private entries = new Map<string, { rows: WallRow[]; size: number }>();
  private usedBytes = 0;
  private scopeHex: string | null = null;

  constructor(maxEntries = DEFAULT_MEMO_CAPACITY, maxBytes = DEFAULT_MEMO_BYTES) {
    this.maxEntries = Math.max(1, Math.trunc(maxEntries));
    this.maxBytes = Math.max(64, Math.trunc(maxBytes));
  }

  setPolicyScope(scope: MemoPolicyScope): void {
    const nextHex = `${bytesToHex(scope.gapPolicyDigest)}:${bytesToHex(scope.wallSetDigest)}`;
    if (this.scopeHex !== nextHex) {
      this.scopeHex = nextHex;
      this.entries.clear();
      this.usedBytes = 0;
    }
  }

  insert(key: MemoKey, rows: readonly WallRow[]): boolean {
    const size = rowBytes(rows);
    if (size > this.maxBytes) return false;
    const hex = key.toHex();
    const existing = this.entries.get(hex);
    if (existing !== undefined) {
      this.usedBytes -= existing.size;
      this.entries.delete(hex);
    }
    while (
      this.entries.size >= this.maxEntries ||
      (this.entries.size > 0 && this.usedBytes + size > this.maxBytes)
    ) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey === undefined) break;
      const oldest = this.entries.get(oldestKey);
      if (oldest !== undefined) this.usedBytes -= oldest.size;
      this.entries.delete(oldestKey);
    }
    this.entries.set(hex, { rows: rows.map((r) => ({ ...r })), size });
    this.usedBytes += size;
    return true;
  }

  get(key: MemoKey): WallRow[] | undefined {
    const hit = this.entries.get(key.toHex());
    return hit?.rows.map((r) => ({ ...r }));
  }

  len(): number {
    return this.entries.size;
  }

  bytes(): number {
    return this.usedBytes;
  }
}
