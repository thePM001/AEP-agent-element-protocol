import { hmacSha256, ProposalShape, sha256 } from "./shape.js";

export const SIMHASH_BITS = 256;
export const SIMHASH_BYTES = 32;
export const SIMHASH_MAX_SCORE = 256;
export const DEFAULT_SIMHASH_MIN_SCORE = 230;
export const EMBEDDING_SCALE = 127;
export const EMBEDDING_MAX_SCORE = EMBEDDING_SCALE * EMBEDDING_SCALE;
export const MAX_EMBEDDING_DIM = 4096;

const MASK_64 = (1n << 64n) - 1n;

function popcount64(word: bigint): number {
  let w = word & MASK_64;
  let count = 0;
  while (w !== 0n) {
    w &= w - 1n;
    count += 1;
  }
  return count;
}

function roundAwayFromZero(x: number): number {
  return x >= 0 ? Math.floor(x + 0.5) : Math.ceil(x - 0.5);
}

export class SimHash {
  readonly words: readonly [bigint, bigint, bigint, bigint];

  constructor(words: readonly [bigint, bigint, bigint, bigint]) {
    this.words = [
      words[0] & MASK_64,
      words[1] & MASK_64,
      words[2] & MASK_64,
      words[3] & MASK_64,
    ];
  }

  static ofTokens(tokens: readonly string[]): SimHash {
    return SimHash.ofDigests(tokens.map((t) => sha256(t)));
  }

  static ofTokensKeyed(tokens: readonly string[], key: Uint8Array): SimHash {
    return SimHash.ofDigests(tokens.map((t) => hmacSha256(key, t)));
  }

  static ofShape(shape: ProposalShape): SimHash {
    return SimHash.ofTokens(shape.tokens());
  }

  static ofShapeKeyed(shape: ProposalShape, key: Uint8Array): SimHash {
    return SimHash.ofTokensKeyed(shape.tokens(), key);
  }

  private static ofDigests(digests: readonly Uint8Array[]): SimHash {
    const votes = new Int32Array(SIMHASH_BITS);
    for (const digest of digests) {
      for (let byteIndex = 0; byteIndex < 32; byteIndex += 1) {
        const byte = digest[byteIndex] ?? 0;
        for (let bit = 0; bit < 8; bit += 1) {
          const slot = byteIndex * 8 + bit;
          votes[slot] = (votes[slot] ?? 0) + ((byte & (1 << bit)) !== 0 ? 1 : -1);
        }
      }
    }
    const words: [bigint, bigint, bigint, bigint] = [0n, 0n, 0n, 0n];
    for (let slot = 0; slot < SIMHASH_BITS; slot += 1) {
      if ((votes[slot] ?? 0) > 0) {
        const idx = Math.floor(slot / 64) as 0 | 1 | 2 | 3;
        words[idx] |= 1n << BigInt(slot % 64);
      }
    }
    return new SimHash(words);
  }

  distance(other: SimHash): number {
    return (
      popcount64(this.words[0] ^ other.words[0]) +
      popcount64(this.words[1] ^ other.words[1]) +
      popcount64(this.words[2] ^ other.words[2]) +
      popcount64(this.words[3] ^ other.words[3])
    );
  }

  score(other: SimHash): number {
    return SIMHASH_MAX_SCORE - this.distance(other);
  }

  toBytes(): Uint8Array {
    const buf = Buffer.alloc(SIMHASH_BYTES);
    for (let i = 0; i < 4; i += 1) {
      buf.writeBigUInt64LE(this.words[i] ?? 0n, i * 8);
    }
    return new Uint8Array(buf);
  }

  static fromBytes(bytes: Uint8Array): SimHash {
    if (bytes.length !== SIMHASH_BYTES) {
      throw new Error(`SimHash dimension mismatch: expected ${SIMHASH_BYTES}, got ${bytes.length}`);
    }
    const buf = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    return new SimHash([
      buf.readBigUInt64LE(0),
      buf.readBigUInt64LE(8),
      buf.readBigUInt64LE(16),
      buf.readBigUInt64LE(24),
    ]);
  }
}

export class QuantizedEmbedding {
  private readonly values: Int8Array;

  private constructor(values: Int8Array) {
    this.values = values;
  }

  static quantize(values: readonly number[], expectedDim: number): QuantizedEmbedding {
    if (expectedDim <= 0 || expectedDim > MAX_EMBEDDING_DIM) {
      throw new Error(`embeddings disabled or invalid expectedDim ${expectedDim}`);
    }
    if (values.length !== expectedDim) {
      throw new Error(`dimension mismatch: expected ${expectedDim}, got ${values.length}`);
    }
    const f32 = new Float32Array(values.length);
    let sum = 0;
    for (let i = 0; i < values.length; i += 1) {
      const raw = values[i] ?? Number.NaN;
      const f = Math.fround(raw);
      if (!Number.isFinite(f)) {
        throw new Error(`embedding value at index ${i} is not finite`);
      }
      f32[i] = f;
      sum += f * f;
    }
    const norm = Math.sqrt(sum);
    if (norm <= 0 || !Number.isFinite(norm)) {
      throw new Error("embedding has zero norm");
    }
    const out = new Int8Array(expectedDim);
    for (let i = 0; i < expectedDim; i += 1) {
      const v = f32[i] ?? 0;
      const scaled = roundAwayFromZero((v / norm) * EMBEDDING_SCALE);
      out[i] = Math.max(-EMBEDDING_SCALE, Math.min(EMBEDDING_SCALE, scaled));
    }
    return new QuantizedEmbedding(out);
  }

  static fromBytes(bytes: Uint8Array, expectedDim: number): QuantizedEmbedding {
    if (expectedDim <= 0 || bytes.length !== expectedDim) {
      throw new Error(`dimension mismatch: expected ${expectedDim}, got ${bytes.length}`);
    }
    const out = new Int8Array(expectedDim);
    for (let i = 0; i < expectedDim; i += 1) {
      const b = bytes[i] ?? 0;
      out[i] = b > 127 ? b - 256 : b;
    }
    return new QuantizedEmbedding(out);
  }

  toBytes(): Uint8Array {
    return new Uint8Array(this.values.buffer, this.values.byteOffset, this.values.byteLength).slice();
  }

  asArray(): number[] {
    return Array.from(this.values);
  }

  dim(): number {
    return this.values.length;
  }

  score(other: QuantizedEmbedding): number {
    if (this.values.length !== other.values.length) {
      return -2147483648;
    }
    let total = 0;
    for (let i = 0; i < this.values.length; i += 1) {
      total += (this.values[i] ?? 0) * (other.values[i] ?? 0);
    }
    return total;
  }
}
