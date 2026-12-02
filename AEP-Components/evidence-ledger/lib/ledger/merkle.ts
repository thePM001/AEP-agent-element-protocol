import { createHash } from "node:crypto";

const LEAF_PREFIX = Buffer.from([0x00]);
const NODE_PREFIX = Buffer.from([0x01]);
const HEX64 = /^[0-9a-fA-F]{64}$/;

/** Largest power of two strictly less than `n` (requires `n > 1`). */
export function largestPowerOfTwoLessThan(n: number): number {
  let k = 1;
  while ((k << 1) < n) {
    k <<= 1;
  }
  return k;
}

function hashLeafBytes(leaf: Buffer): Buffer {
  return createHash("sha256").update(LEAF_PREFIX).update(leaf).digest();
}

function hashNodeBytes(left: Buffer, right: Buffer): Buffer {
  return createHash("sha256").update(NODE_PREFIX).update(left).update(right).digest();
}

function emptyRootBytes(): Buffer {
  return createHash("sha256").update("").digest();
}

function mthBytes(leaves: Buffer[]): Buffer {
  const n = leaves.length;
  if (n === 0) return emptyRootBytes();
  if (n === 1) return hashLeafBytes(leaves[0] ?? Buffer.alloc(0));
  const k = largestPowerOfTwoLessThan(n);
  return hashNodeBytes(mthBytes(leaves.slice(0, k)), mthBytes(leaves.slice(k)));
}

function inclusionPath(index: number, leaves: Buffer[], out: string[]): void {
  const n = leaves.length;
  if (n <= 1) return;
  const k = largestPowerOfTwoLessThan(n);
  if (index < k) {
    inclusionPath(index, leaves.slice(0, k), out);
    out.push("R:" + mthBytes(leaves.slice(k)).toString("hex"));
  } else {
    inclusionPath(index - k, leaves.slice(k), out);
    out.push("L:" + mthBytes(leaves.slice(0, k)).toString("hex"));
  }
}

function consistencySubproof(m: number, leaves: Buffer[], complete: boolean, out: string[]): void {
  const n = leaves.length;
  if (m === n) {
    if (!complete) {
      out.push(mthBytes(leaves).toString("hex"));
    }
    return;
  }
  const k = largestPowerOfTwoLessThan(n);
  if (m <= k) {
    consistencySubproof(m, leaves.slice(0, k), complete, out);
    out.push(mthBytes(leaves.slice(k)).toString("hex"));
  } else {
    consistencySubproof(m - k, leaves.slice(k), false, out);
    out.push(mthBytes(leaves.slice(0, k)).toString("hex"));
  }
}

function isPowerOfTwo(n: number): boolean {
  return n > 0 && (n & (n - 1)) === 0;
}

/**
 * RFC 6962 domain-separated Merkle tree matching Rust `aep-evidence-ledger::merkle` byte-for-byte.
 * Uses `0x00 || leaf` and `0x01 || left || right` with largest-power-of-two splitting and zero
 * odd-tail duplication, plus exact inclusion and append-only consistency proofs.
 */
export class Rfc6962MerkleTree {
  private readonly rawLeaves: Buffer[];

  constructor(entries: readonly string[]) {
    this.rawLeaves = entries.map((e) => Buffer.from(e, "utf-8"));
  }

  getRoot(): string {
    return mthBytes(this.rawLeaves).toString("hex");
  }

  generateProof(index: number): string[] {
    if (index < 0 || index >= this.rawLeaves.length) return [];
    const out: string[] = [];
    inclusionPath(index, this.rawLeaves, out);
    return out;
  }

  generateConsistencyProof(oldSize: number): string[] {
    const newSize = this.rawLeaves.length;
    if (oldSize < 0 || oldSize > newSize) {
      throw new Error(`oldSize ${oldSize} out of bounds for tree of size ${newSize}`);
    }
    if (oldSize === 0 || oldSize === newSize) return [];
    const out: string[] = [];
    consistencySubproof(oldSize, this.rawLeaves, true, out);
    return out;
  }

  static computeRoot(entries: readonly string[]): string {
    return new Rfc6962MerkleTree(entries).getRoot();
  }

  static hashLeaf(leaf: string): string {
    return hashLeafBytes(Buffer.from(leaf, "utf-8")).toString("hex");
  }

  static hashNode(leftHex: string, rightHex: string): string {
    return hashNodeBytes(Buffer.from(leftHex, "hex"), Buffer.from(rightHex, "hex")).toString("hex");
  }

  static verifyProof(leaf: string, proof: readonly string[], root: string): boolean {
    const trimmedRoot = root.trim();
    if (!HEX64.test(trimmedRoot)) return false;
    let current = hashLeafBytes(Buffer.from(leaf, "utf-8"));
    for (const step of proof) {
      const dir = step.slice(0, 2);
      const sibHex = step.slice(2);
      if ((dir !== "L:" && dir !== "R:") || !HEX64.test(sibHex)) {
        return false;
      }
      const sib = Buffer.from(sibHex, "hex");
      current = dir === "L:" ? hashNodeBytes(sib, current) : hashNodeBytes(current, sib);
    }
    return current.toString("hex") === trimmedRoot.toLowerCase();
  }

  static verifyConsistencyProof(
    oldRoot: string,
    oldSize: number,
    newRoot: string,
    newSize: number,
    proof: readonly string[],
  ): boolean {
    if (!Number.isInteger(oldSize) || !Number.isInteger(newSize) || oldSize < 0 || oldSize > newSize) {
      return false;
    }
    const oldTrim = oldRoot.trim().toLowerCase();
    const newTrim = newRoot.trim().toLowerCase();
    if (!HEX64.test(oldTrim) || !HEX64.test(newTrim)) {
      return false;
    }
    const oldBuf = Buffer.from(oldTrim, "hex");
    const newBuf = Buffer.from(newTrim, "hex");

    if (oldSize === 0) {
      return proof.length === 0 && oldBuf.equals(emptyRootBytes());
    }
    if (oldSize === newSize) {
      return proof.length === 0 && oldBuf.equals(newBuf);
    }
    if (proof.length === 0) {
      return false;
    }

    const decoded: Buffer[] = [];
    for (const item of proof) {
      const h = item.trim();
      if (!HEX64.test(h)) return false;
      decoded.push(Buffer.from(h, "hex"));
    }

    const chain: Buffer[] = isPowerOfTwo(oldSize) ? [oldBuf, ...decoded] : [...decoded];
    let fn = oldSize - 1;
    let sn = newSize - 1;
    while ((fn & 1) === 1) {
      fn >>>= 1;
      sn >>>= 1;
    }

    let fr = chain[0];
    let sr = chain[0];
    if (!fr || !sr) return false;

    for (let i = 1; i < chain.length; i++) {
      const c = chain[i];
      if (!c || sn === 0) return false;
      if ((fn & 1) === 1 || fn === sn) {
        fr = hashNodeBytes(c, fr);
        sr = hashNodeBytes(c, sr);
        while (fn !== 0 && (fn & 1) === 0) {
          fn >>>= 1;
          sn >>>= 1;
        }
      } else {
        sr = hashNodeBytes(sr, c);
      }
      fn >>>= 1;
      sn >>>= 1;
    }

    return sn === 0 && fr.equals(oldBuf) && sr.equals(newBuf);
  }
}

/**
 * Legacy-compatible MerkleTree with static RFC 6962 upgrades (`computeRfc6962Root`,
 * `generateRfc6962Proof`, `verifyRfc6962Proof`, `generateConsistencyProof` and
 * `verifyConsistencyProof`).
 */
export class MerkleTree {
  private leaves: string[];
  private layers: string[][];

  constructor(entries: string[]) {
    this.leaves = entries.map((e) => MerkleTree.hash(e));
    this.layers = this.buildTree();
  }

  getRoot(): string {
    return this.layers.at(-1)?.[0] ?? MerkleTree.hash("");
  }

  generateProof(index: number): string[] {
    if (index < 0 || index >= this.leaves.length) return [];
    const proof: string[] = [];
    let idx = index;

    for (const layer of this.layers.slice(0, -1)) {
      const isRight = idx % 2 === 1;
      const siblingIdx = isRight ? idx - 1 : idx + 1;
      const sibling = layer[siblingIdx] ?? layer[idx];
      if (sibling === undefined) break;
      proof.push((isRight ? "L:" : "R:") + sibling);
      idx = Math.floor(idx / 2);
    }

    return proof;
  }

  static verifyProof(leaf: string, proof: string[], root: string): boolean {
    let current = MerkleTree.hash(leaf);

    for (const step of proof) {
      const direction = step.substring(0, 2);
      const hash = step.substring(2);
      if (direction !== "L:" && direction !== "R:") {
        return false;
      }
      if (direction === "L:") {
        current = MerkleTree.hash(hash + current);
      } else {
        current = MerkleTree.hash(current + hash);
      }
    }

    return current === root;
  }

  static computeRoot(entries: string[]): string {
    const tree = new MerkleTree(entries);
    return tree.getRoot();
  }

  static hash(data: string): string {
    return createHash("sha256").update(data).digest("hex");
  }

  static computeRfc6962Root(entries: readonly string[]): string {
    return Rfc6962MerkleTree.computeRoot(entries);
  }

  static generateRfc6962Proof(entries: readonly string[], index: number): string[] {
    return new Rfc6962MerkleTree(entries).generateProof(index);
  }

  static verifyRfc6962Proof(leaf: string, proof: readonly string[], root: string): boolean {
    return Rfc6962MerkleTree.verifyProof(leaf, proof, root);
  }

  static generateConsistencyProof(entries: readonly string[], oldSize: number): string[] {
    return new Rfc6962MerkleTree(entries).generateConsistencyProof(oldSize);
  }

  static verifyConsistencyProof(
    oldRoot: string,
    oldSize: number,
    newRoot: string,
    newSize: number,
    proof: readonly string[],
  ): boolean {
    return Rfc6962MerkleTree.verifyConsistencyProof(oldRoot, oldSize, newRoot, newSize, proof);
  }

  private buildTree(): string[][] {
    if (this.leaves.length === 0) return [];
    const layers: string[][] = [this.leaves];
    let current = this.leaves;

    while (current.length > 1) {
      const next: string[] = [];

      for (let i = 0; i < current.length; i += 2) {
        const left = current[i] ?? "";
        const right = current[i + 1] ?? left;
        next.push(MerkleTree.hash(left + right));
      }

      layers.push(next);
      current = next;
    }

    return layers;
  }
}
