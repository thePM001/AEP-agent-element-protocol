import { bytesToHex, sha256 } from "./shape.js";

export interface MemoryInclusionProof {
  readonly leafIndex: number;
  readonly treeSize: number;
  readonly leafHash: Uint8Array;
  readonly auditPath: readonly Uint8Array[];
  readonly rootHash: Uint8Array;
}

export function rfc6962LeafHash(leafData: Uint8Array): Uint8Array {
  return sha256(Buffer.concat([Buffer.from([0x00]), Buffer.from(leafData)]));
}

export function rfc6962NodeHash(left: Uint8Array, right: Uint8Array): Uint8Array {
  return sha256(Buffer.concat([Buffer.from([0x01]), Buffer.from(left), Buffer.from(right)]));
}

function largestPowerOfTwoLessThan(n: number): number {
  let p = 1;
  while (p * 2 < n) {
    p *= 2;
  }
  return p;
}

export function rfc6962Root(leaves: readonly Uint8Array[]): Uint8Array {
  if (leaves.length === 0) {
    return sha256(new Uint8Array(0));
  }
  if (leaves.length === 1) {
    return rfc6962LeafHash(leaves[0] ?? new Uint8Array(0));
  }
  const k = largestPowerOfTwoLessThan(leaves.length);
  const left = rfc6962Root(leaves.slice(0, k));
  const right = rfc6962Root(leaves.slice(k));
  return rfc6962NodeHash(left, right);
}

function buildAuditPath(leaves: readonly Uint8Array[], index: number): Uint8Array[] {
  if (leaves.length <= 1) return [];
  const k = largestPowerOfTwoLessThan(leaves.length);
  if (index < k) {
    const sub = buildAuditPath(leaves.slice(0, k), index);
    sub.push(rfc6962Root(leaves.slice(k)));
    return sub;
  }
  const sub = buildAuditPath(leaves.slice(k), index - k);
  sub.push(rfc6962Root(leaves.slice(0, k)));
  return sub;
}

export function rfc6962InclusionProof(
  leaves: readonly Uint8Array[],
  leafIndex: number,
): MemoryInclusionProof | null {
  if (leaves.length === 0 || leafIndex < 0 || leafIndex >= leaves.length) {
    return null;
  }
  const leaf = leaves[leafIndex];
  if (leaf === undefined) return null;
  return {
    leafIndex,
    treeSize: leaves.length,
    leafHash: rfc6962LeafHash(leaf),
    auditPath: buildAuditPath(leaves, leafIndex),
    rootHash: rfc6962Root(leaves),
  };
}

export function verifyPositionalInclusionProof(proof: MemoryInclusionProof): boolean {
  if (
    proof.treeSize <= 0 ||
    proof.leafIndex < 0 ||
    proof.leafIndex >= proof.treeSize ||
    proof.leafHash.length !== 32 ||
    proof.rootHash.length !== 32
  ) {
    return false;
  }
  let fnIdx = proof.leafIndex;
  let sn = proof.treeSize - 1;
  let acc = proof.leafHash;
  for (const sibling of proof.auditPath) {
    if (sibling.length !== 32 || sn === 0) return false;
    if ((fnIdx & 1) === 1 || fnIdx === sn) {
      acc = rfc6962NodeHash(sibling, acc);
      while ((fnIdx & 1) === 0 && fnIdx !== 0) {
        fnIdx >>= 1;
        sn >>= 1;
      }
    } else {
      acc = rfc6962NodeHash(acc, sibling);
    }
    fnIdx >>= 1;
    sn >>= 1;
  }
  return sn === 0 && bytesToHex(acc) === bytesToHex(proof.rootHash);
}
