import { utf8Compare } from "./shape.js";

export const MAX_FCA_OBJECTS = 256;
export const MAX_FCA_ATTRS = 256;
export const DEFAULT_MAX_CONCEPTS = 64;

const MASK_64 = (1n << 64n) - 1n;

function popcount64(word: bigint): number {
  let w = word & MASK_64;
  let c = 0;
  while (w !== 0n) {
    w &= w - 1n;
    c += 1;
  }
  return c;
}

export class Bitset256 {
  readonly words: readonly [bigint, bigint, bigint, bigint];

  constructor(words: readonly [bigint, bigint, bigint, bigint] = [0n, 0n, 0n, 0n]) {
    this.words = [
      words[0] & MASK_64,
      words[1] & MASK_64,
      words[2] & MASK_64,
      words[3] & MASK_64,
    ];
  }

  static empty(): Bitset256 {
    return new Bitset256([0n, 0n, 0n, 0n]);
  }

  static universal(len: number): Bitset256 {
    const clamped = Math.max(0, Math.min(256, Math.trunc(len)));
    const words: [bigint, bigint, bigint, bigint] = [0n, 0n, 0n, 0n];
    const full = Math.floor(clamped / 64);
    for (let i = 0; i < full; i += 1) {
      words[i as 0 | 1 | 2 | 3] = MASK_64;
    }
    const rem = clamped % 64;
    if (rem > 0 && full < 4) {
      words[full as 0 | 1 | 2 | 3] = (1n << BigInt(rem)) - 1n;
    }
    return new Bitset256(words);
  }

  isEmpty(): boolean {
    return (
      this.words[0] === 0n &&
      this.words[1] === 0n &&
      this.words[2] === 0n &&
      this.words[3] === 0n
    );
  }

  equals(other: Bitset256): boolean {
    return (
      this.words[0] === other.words[0] &&
      this.words[1] === other.words[1] &&
      this.words[2] === other.words[2] &&
      this.words[3] === other.words[3]
    );
  }

  withBit(index: number): Bitset256 {
    if (index < 0 || index >= 256) return this;
    const next: [bigint, bigint, bigint, bigint] = [
      this.words[0],
      this.words[1],
      this.words[2],
      this.words[3],
    ];
    const w = Math.floor(index / 64) as 0 | 1 | 2 | 3;
    next[w] |= 1n << BigInt(index % 64);
    return new Bitset256(next);
  }

  contains(index: number): boolean {
    if (index < 0 || index >= 256) return false;
    const w = Math.floor(index / 64) as 0 | 1 | 2 | 3;
    return (this.words[w] & (1n << BigInt(index % 64))) !== 0n;
  }

  countOnes(): number {
    return (
      popcount64(this.words[0]) +
      popcount64(this.words[1]) +
      popcount64(this.words[2]) +
      popcount64(this.words[3])
    );
  }

  intersect(other: Bitset256): Bitset256 {
    return new Bitset256([
      this.words[0] & other.words[0],
      this.words[1] & other.words[1],
      this.words[2] & other.words[2],
      this.words[3] & other.words[3],
    ]);
  }

  union(other: Bitset256): Bitset256 {
    return new Bitset256([
      this.words[0] | other.words[0],
      this.words[1] | other.words[1],
      this.words[2] | other.words[2],
      this.words[3] | other.words[3],
    ]);
  }

  difference(other: Bitset256): Bitset256 {
    return new Bitset256([
      this.words[0] & ~other.words[0],
      this.words[1] & ~other.words[1],
      this.words[2] & ~other.words[2],
      this.words[3] & ~other.words[3],
    ]);
  }

  isSubsetOf(other: Bitset256): boolean {
    return this.difference(other).isEmpty();
  }

  prefix(limit: number): Bitset256 {
    return this.intersect(Bitset256.universal(limit));
  }

  indices(): number[] {
    const out: number[] = [];
    for (let wordIdx = 0; wordIdx < 4; wordIdx += 1) {
      const w = this.words[wordIdx as 0 | 1 | 2 | 3];
      for (let bit = 0; bit < 64; bit += 1) {
        if ((w & (1n << BigInt(bit))) !== 0n) {
          out.push(wordIdx * 64 + bit);
        }
      }
    }
    return out;
  }
}

export interface FormalConcept {
  readonly extent: Bitset256;
  readonly intent: Bitset256;
  readonly extentIds: string[];
  readonly intentAttrs: string[];
  readonly support: number;
}

export interface ConceptImplication {
  readonly premise: string[];
  readonly conclusion: string[];
  readonly objectCount: number;
  readonly support: number;
}

export interface ObservationRow {
  readonly id: string;
  readonly weight: number;
  readonly attrs: readonly string[];
}

export class FormalContext {
  private readonly objectIds: string[];
  private readonly weights: number[];
  private readonly attrNames: string[];
  private readonly attrIndex: Map<string, number>;
  private readonly objectRows: Bitset256[];
  private readonly attrCols: Bitset256[];

  private constructor(
    objectIds: string[],
    weights: number[],
    attrNames: string[],
    attrIndex: Map<string, number>,
    objectRows: Bitset256[],
    attrCols: Bitset256[],
  ) {
    this.objectIds = objectIds;
    this.weights = weights;
    this.attrNames = attrNames;
    this.attrIndex = attrIndex;
    this.objectRows = objectRows;
    this.attrCols = attrCols;
  }

  static fromObservations(items: readonly ObservationRow[]): FormalContext {
    const attrSet = new Set<string>();
    const capped = items.slice(0, MAX_FCA_OBJECTS);
    for (const row of capped) {
      for (const attr of row.attrs) {
        const trimmed = attr.trim();
        if (trimmed.length > 0) attrSet.add(trimmed);
      }
    }
    const attrNames = Array.from(attrSet).sort(utf8Compare).slice(0, MAX_FCA_ATTRS);
    const attrIndex = new Map<string, number>();
    attrNames.forEach((name, idx) => attrIndex.set(name, idx));

    const objectIds: string[] = [];
    const weights: number[] = [];
    const objectRows: Bitset256[] = [];
    const attrCols: Bitset256[] = attrNames.map(() => Bitset256.empty());

    capped.forEach((item, objIdx) => {
      objectIds.push(item.id);
      weights.push(Math.max(1, Math.trunc(item.weight)));
      let rowBits = Bitset256.empty();
      for (const raw of item.attrs) {
        const aIdx = attrIndex.get(raw.trim());
        if (aIdx !== undefined) {
          rowBits = rowBits.withBit(aIdx);
          attrCols[aIdx] = (attrCols[aIdx] ?? Bitset256.empty()).withBit(objIdx);
        }
      }
      objectRows.push(rowBits);
    });

    return new FormalContext(objectIds, weights, attrNames, attrIndex, objectRows, attrCols);
  }

  objectCount(): number {
    return this.objectIds.length;
  }

  attrCount(): number {
    return this.attrNames.length;
  }

  attributes(): readonly string[] {
    return this.attrNames;
  }

  encodeAttrs(names: readonly string[]): Bitset256 {
    let out = Bitset256.empty();
    for (const name of names) {
      const idx = this.attrIndex.get(name);
      if (idx !== undefined) out = out.withBit(idx);
    }
    return out;
  }

  decodeAttrs(intent: Bitset256): string[] {
    return intent
      .indices()
      .map((i) => this.attrNames[i])
      .filter((s): s is string => s !== undefined);
  }

  decodeExtent(extent: Bitset256): string[] {
    return extent
      .indices()
      .map((i) => this.objectIds[i])
      .filter((s): s is string => s !== undefined);
  }

  extentSupport(extent: Bitset256): number {
    let sum = 0;
    for (const idx of extent.indices()) {
      sum += this.weights[idx] ?? 0;
    }
    return sum;
  }

  extentToIntent(extent: Bitset256): Bitset256 {
    const trimmed = extent.prefix(this.objectIds.length);
    if (trimmed.isEmpty()) {
      return Bitset256.universal(this.attrNames.length);
    }
    let acc = Bitset256.universal(this.attrNames.length);
    for (const objIdx of trimmed.indices()) {
      const row = this.objectRows[objIdx];
      if (row !== undefined) acc = acc.intersect(row);
    }
    return acc;
  }

  intentToExtent(intent: Bitset256): Bitset256 {
    const trimmed = intent.prefix(this.attrNames.length);
    if (trimmed.isEmpty()) {
      return Bitset256.universal(this.objectIds.length);
    }
    let acc = Bitset256.universal(this.objectIds.length);
    for (const attrIdx of trimmed.indices()) {
      const col = this.attrCols[attrIdx];
      if (col !== undefined) acc = acc.intersect(col);
    }
    return acc;
  }

  closure(attrs: Bitset256): Bitset256 {
    return this.extentToIntent(this.intentToExtent(attrs));
  }

  nextClosure(current: Bitset256): Bitset256 | null {
    const m = this.attrNames.length;
    for (let i = m - 1; i >= 0; i -= 1) {
      if (current.contains(i)) continue;
      const candidate = current.prefix(i).withBit(i);
      const closed = this.closure(candidate);
      if (closed.prefix(i).equals(current.prefix(i))) {
        return closed;
      }
    }
    return null;
  }

  concepts(maxConcepts: number = DEFAULT_MAX_CONCEPTS): FormalConcept[] {
    if (maxConcepts <= 0 || (this.objectIds.length === 0 && this.attrNames.length === 0)) {
      return [];
    }
    const hardStepCap = Math.max(16, Math.min(1024, maxConcepts * 4));
    const raw: FormalConcept[] = [];
    let current: Bitset256 | null = this.closure(Bitset256.empty());
    for (let step = 0; step < hardStepCap && current !== null; step += 1) {
      const extent = this.intentToExtent(current);
      raw.push({
        extent,
        intent: current,
        extentIds: this.decodeExtent(extent),
        intentAttrs: this.decodeAttrs(current),
        support: this.extentSupport(extent),
      });
      current = this.nextClosure(current);
    }
    if (raw.length > maxConcepts) {
      raw.sort((a, b) => b.support - a.support || b.intent.countOnes() - a.intent.countOnes());
      raw.length = maxConcepts;
    }
    return raw;
  }

  implications(minObjects = 2): ConceptImplication[] {
    const threshold = Math.max(1, Math.trunc(minObjects));
    const out: ConceptImplication[] = [];
    for (let idx = 0; idx < this.attrNames.length; idx += 1) {
      const single = Bitset256.empty().withBit(idx);
      const ext = this.intentToExtent(single);
      const objCount = ext.countOnes();
      if (objCount < threshold) continue;
      const closed = this.extentToIntent(ext);
      const implied = closed.difference(single);
      if (implied.isEmpty()) continue;
      const premiseName = this.attrNames[idx];
      if (premiseName !== undefined) {
        out.push({
          premise: [premiseName],
          conclusion: this.decodeAttrs(implied),
          objectCount: objCount,
          support: this.extentSupport(ext),
        });
      }
    }
    out.sort(
      (a, b) =>
        b.support - a.support || utf8Compare(a.premise[0] ?? "", b.premise[0] ?? ""),
    );
    return out;
  }
}

export function extractStructuralAttrs(
  domain: string,
  elementId: string,
  accepted: boolean,
  labels: Readonly<Record<string, string>>,
  shapeJson?: unknown,
): string[] {
  const set = new Set<string>();
  if (domain.length > 0) set.add(`domain:${domain}`);
  if (elementId.length > 0) set.add(`element:${elementId}`);
  set.add(`verdict:${accepted ? "allow" : "deny"}`);
  for (const [k, v] of Object.entries(labels)) {
    if (k === "closed") {
      for (const wall of v.split(",").map((w) => w.trim()).filter((w) => w.length > 0)) {
        set.add(`wall:${wall}`);
      }
    } else if (v.length > 0 && v.length <= 96) {
      set.add(`label:${k}=${v}`);
    }
  }
  if (shapeJson !== null && typeof shapeJson === "object" && !Array.isArray(shapeJson)) {
    const map = shapeJson as Record<string, unknown>;
    for (const key of [
      "type",
      "dynaep_type",
      "action_path",
      "tool",
      "dest_dock",
      "target_id",
      "docking_port",
      "contract_id",
      "kind",
      "phase",
    ]) {
      const val = map[key];
      if (typeof val === "string" && val.length > 0 && val.length <= 96) {
        set.add(`shape:${key}=${val}`);
      }
    }
  }
  return Array.from(set).sort(utf8Compare);
}
