import { sha256 } from "./shape.js";

const CHAIN_TAG = Buffer.from("aep.lattice-memory.chain.v1", "utf8");

export type Outcome =
  | { readonly kind: "LogOnly" }
  | { readonly kind: "Reinforce"; readonly attractor: number }
  | { readonly kind: "Form"; readonly attractor: number; readonly evicted: number | null };

export interface LogEntry {
  readonly key: number;
  readonly entryId: string;
  readonly elementId: string;
  readonly accepted: boolean;
  readonly recordedAtUnix: number;
  readonly shapeDigest: Uint8Array;
  readonly fingerprintKind: number;
  readonly fingerprint: Uint8Array;
  readonly outcome: Outcome;
  readonly attractorsAfter: number;
  readonly labels: string;
  readonly body: string | null;
  readonly prevHash: Uint8Array;
}

export function genesisHash(): Uint8Array {
  return sha256(CHAIN_TAG);
}

function framedBuffer(bytes: Uint8Array): Buffer {
  const head = Buffer.alloc(4);
  head.writeUInt32LE(bytes.length, 0);
  return Buffer.concat([head, Buffer.from(bytes)]);
}

export function encodeLogEntry(entry: LogEntry): Uint8Array {
  if (entry.shapeDigest.length !== 32 || entry.prevHash.length !== 32) {
    throw new Error("shapeDigest and prevHash must hold 32 bytes each");
  }
  const fixed = Buffer.alloc(92);
  fixed.writeBigInt64LE(BigInt(Math.trunc(entry.key)), 0);
  fixed.writeBigInt64LE(BigInt(Math.trunc(entry.recordedAtUnix)), 8);
  fixed.writeUInt8(entry.accepted ? 1 : 0, 16);
  fixed.writeUInt8(entry.fingerprintKind & 0xff, 17);

  let code = 0;
  let attractor = 0;
  let evicted = 0;
  if (entry.outcome.kind === "Reinforce") {
    code = 1;
    attractor = entry.outcome.attractor;
  } else if (entry.outcome.kind === "Form") {
    code = 2;
    attractor = entry.outcome.attractor;
    evicted = entry.outcome.evicted ?? 0;
  }
  fixed.writeUInt8(code, 18);
  fixed.writeUInt8(entry.body !== null ? 1 : 0, 19);
  fixed.writeBigInt64LE(BigInt(Math.trunc(attractor)), 20);
  fixed.writeBigInt64LE(BigInt(Math.trunc(evicted)), 28);
  fixed.writeBigUInt64LE(BigInt(Math.trunc(entry.attractorsAfter)), 36);

  const chunks: Buffer[] = [
    fixed.subarray(0, 44),
    Buffer.from(entry.shapeDigest),
    Buffer.from(entry.prevHash),
    framedBuffer(Buffer.from(entry.entryId, "utf8")),
    framedBuffer(Buffer.from(entry.elementId, "utf8")),
    framedBuffer(entry.fingerprint),
    framedBuffer(Buffer.from(entry.labels, "utf8")),
  ];
  if (entry.body !== null) {
    chunks.push(framedBuffer(Buffer.from(entry.body, "utf8")));
  }
  return new Uint8Array(Buffer.concat(chunks));
}

export function decodeLogEntry(bytes: Uint8Array): LogEntry {
  const buf = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let at = 0;
  const need = (n: number): Buffer => {
    if (at + n > buf.length) throw new Error("log entry ends before its fields");
    const slice = buf.subarray(at, at + n);
    at += n;
    return slice;
  };
  const readFramed = (): Buffer => {
    const len = need(4).readUInt32LE(0);
    return need(len);
  };

  const key = Number(need(8).readBigInt64LE(0));
  const recordedAtUnix = Number(need(8).readBigInt64LE(0));
  const acceptedRaw = need(1).readUInt8(0);
  if (acceptedRaw !== 0 && acceptedRaw !== 1) throw new Error("accepted is not 0 or 1");
  const accepted = acceptedRaw === 1;
  const fingerprintKind = need(1).readUInt8(0);
  const code = need(1).readUInt8(0);
  const bodyRaw = need(1).readUInt8(0);
  if (bodyRaw !== 0 && bodyRaw !== 1) throw new Error("body flag is not 0 or 1");
  const attractor = Number(need(8).readBigInt64LE(0));
  const evicted = Number(need(8).readBigInt64LE(0));
  const attractorsAfter = Number(need(8).readBigUInt64LE(0));
  const shapeDigest = new Uint8Array(need(32));
  const prevHash = new Uint8Array(need(32));
  const entryId = readFramed().toString("utf8");
  const elementId = readFramed().toString("utf8");
  const fingerprint = new Uint8Array(readFramed());
  const labels = readFramed().toString("utf8");
  const body = bodyRaw === 1 ? readFramed().toString("utf8") : null;
  if (at !== buf.length) throw new Error("log entry holds bytes after its fields");

  let outcome: Outcome;
  if (code === 0 && attractor === 0 && evicted === 0) {
    outcome = { kind: "LogOnly" };
  } else if (code === 1 && attractor > 0 && evicted === 0) {
    outcome = { kind: "Reinforce", attractor };
  } else if (code === 2 && attractor > 0 && evicted >= 0) {
    outcome = { kind: "Form", attractor, evicted: evicted === 0 ? null : evicted };
  } else {
    throw new Error("outcome does not hold together");
  }
  if (accepted === (outcome.kind === "LogOnly")) {
    throw new Error("accepted record must name an attractor and rejection must name none");
  }
  return {
    key,
    entryId,
    elementId,
    accepted,
    recordedAtUnix,
    shapeDigest,
    fingerprintKind,
    fingerprint,
    outcome,
    attractorsAfter,
    labels,
    body,
    prevHash,
  };
}

export function entryHash(domain: string, entryBytes: Uint8Array): Uint8Array {
  const domBuf = Buffer.from(domain, "utf8");
  const domLen = Buffer.alloc(8);
  domLen.writeBigUInt64LE(BigInt(domBuf.length), 0);
  return sha256(Buffer.concat([CHAIN_TAG, domLen, domBuf, Buffer.from(entryBytes)]));
}
