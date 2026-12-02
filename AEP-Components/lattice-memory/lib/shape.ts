import { createHash, createHmac } from "node:crypto";

export const SHAPE_EVENT_FIELDS = [
  "type",
  "dynaep_type",
  "action_path",
  "tool",
  "dest_dock",
  "target_id",
  "payload",
  "delta",
] as const;

export const SHAPE_FRAME_FIELDS = ["agent_id", "docking_port", "contract_id"] as const;

export const SHAPE_LEFT_OUT = [
  "timestamp",
  "_sequenceNumber",
  "sequence_number",
  "anomaly_score",
  "_temporal",
  "expected_version",
] as const;

export const MAX_SHAPE_TOKENS = 2048;
export const MAX_DOMAIN_LEN = 128;
export const MAX_ID_LEN = 256;

const MAX_TOKEN_DEPTH = 32;
const MAX_DEEP_LEAF_BYTES = 4096;

export interface FrameContext {
  readonly agentId: string;
  readonly dockingPort: string;
  readonly contractId: string;
}

export interface CausalStamp {
  readonly hlcWallMs: number;
  readonly hlcLogical: number;
  readonly hlcNodeId: string;
  readonly timState: string;
  readonly timConfidence: string;
  readonly vectorClockDigest: string;
  readonly parentDigest: string;
}

export function utf8Compare(a: string, b: string): number {
  return Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

export function sha256(bytes: Uint8Array | string): Uint8Array {
  const hash = createHash("sha256");
  hash.update(typeof bytes === "string" ? Buffer.from(bytes, "utf8") : bytes);
  return new Uint8Array(hash.digest());
}

export function hmacSha256(key: Uint8Array, message: Uint8Array | string): Uint8Array {
  if (key.length !== 32) {
    throw new Error(`hmacSha256 requires a 32-byte key, got ${key.length}`);
  }
  const hmac = createHmac("sha256", key);
  hmac.update(typeof message === "string" ? Buffer.from(message, "utf8") : message);
  return new Uint8Array(hmac.digest());
}

export function bytesToHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("invalid hex string");
  }
  return new Uint8Array(Buffer.from(hex, "hex"));
}

export function checkDomain(domain: string): void {
  if (domain.length === 0 || domain.length > MAX_DOMAIN_LEN) {
    throw new Error(`domain must hold 1 to ${MAX_DOMAIN_LEN} bytes`);
  }
  if (domain.startsWith(".") || domain.endsWith(".") || domain.includes("..")) {
    throw new Error("domain must have non-empty dot-separated segments");
  }
  for (let i = 0; i < domain.length; i += 1) {
    const ch = domain.charCodeAt(i);
    const ok =
      (ch >= 0x61 && ch <= 0x7a) ||
      (ch >= 0x30 && ch <= 0x39) ||
      ch === 0x2d ||
      ch === 0x5f ||
      ch === 0x2e;
    if (!ok) {
      throw new Error("domain may hold lower-case ASCII letters, digits, '.', '-' and '_' only");
    }
  }
}

export function checkId(field: string, value: string): void {
  const byteLen = Buffer.byteLength(value, "utf8");
  if (byteLen === 0 || byteLen > MAX_ID_LEN) {
    throw new Error(`${field} must hold 1 to ${MAX_ID_LEN} bytes`);
  }
  for (const ch of value) {
    const code = ch.codePointAt(0) ?? 0;
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) {
      throw new Error(`${field} must not hold control characters`);
    }
  }
}

function escapeJsonString(text: string): string {
  let out = '"';
  for (const ch of text) {
    const code = ch.codePointAt(0) ?? 0;
    if (ch === '"') out += '\\"';
    else if (ch === "\\") out += "\\\\";
    else if (ch === "\n") out += "\\n";
    else if (ch === "\r") out += "\\r";
    else if (ch === "\t") out += "\\t";
    else if (code === 0x08) out += "\\b";
    else if (code === 0x0c) out += "\\f";
    else if (code < 0x20) {
      out += `\\u00${code.toString(16).padStart(2, "0")}`;
    } else {
      out += ch;
    }
  }
  out += '"';
  return out;
}

export function canonicalJson(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("canonicalJson refuses non-finite numbers");
    }
    if (Object.is(value, -0)) return "-0.0";
    return String(value);
  }
  if (typeof value === "string") return escapeJsonString(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record)
      .filter((k) => record[k] !== undefined && typeof record[k] !== "function")
      .sort(utf8Compare);
    const parts = keys.map((k) => `${escapeJsonString(k)}:${canonicalJson(record[k])}`);
    return `{${parts.join(",")}}`;
  }
  return "null";
}

function boundedLeafCanonical(value: unknown): string {
  const full = canonicalJson(value);
  const raw = Buffer.from(full, "utf8");
  if (raw.length <= MAX_DEEP_LEAF_BYTES) return full;
  const digest = sha256(raw);
  const prefix = raw.subarray(0, MAX_DEEP_LEAF_BYTES).toString("utf8");
  return `${prefix}#sha256:${bytesToHex(digest.subarray(0, 8))}`;
}

function wordsOf(text: string): string[] {
  return text
    .split(/[^\p{L}\p{N}]+/u)
    .filter((w) => w.length > 0)
    .map((w) => w.toLowerCase());
}

function collectTokens(path: string, value: unknown, depth: number, out: Set<string>): void {
  if (depth >= MAX_TOKEN_DEPTH) {
    out.add(`${path}=${boundedLeafCanonical(value)}`);
    return;
  }
  if (Array.isArray(value)) {
    const next = `${path}[]`;
    for (const item of value) {
      collectTokens(next, item, depth + 1, out);
    }
    return;
  }
  if (value !== null && typeof value === "object") {
    const record = value as Record<string, unknown>;
    for (const key of Object.keys(record).sort(utf8Compare)) {
      const item = record[key];
      if (item === undefined) continue;
      const next = path.length === 0 ? key : `${path}.${key}`;
      collectTokens(next, item, depth + 1, out);
    }
    return;
  }
  if (typeof value === "string") {
    out.add(`#${path}`);
    const words = wordsOf(value);
    if (words.length >= 2) {
      for (const word of words) {
        out.add(`${path}~${word}`);
      }
    } else {
      out.add(`${path}=${canonicalJson(value)}`);
    }
    return;
  }
  out.add(`#${path}`);
  out.add(`${path}=${canonicalJson(value)}`);
}

export class ProposalShape {
  private readonly inner: unknown;

  private constructor(value: unknown) {
    this.inner = value;
  }

  static fromEvent(event: Record<string, unknown>, frame: FrameContext): ProposalShape {
    const shape: Record<string, unknown> = {};
    for (const field of SHAPE_EVENT_FIELDS) {
      const found = event[field];
      if (found !== undefined && found !== null) {
        shape[field] = found;
      }
    }
    if (frame.agentId.length > 0) shape.agent_id = frame.agentId;
    if (frame.dockingPort.length > 0) shape.docking_port = frame.dockingPort;
    if (frame.contractId.length > 0) shape.contract_id = frame.contractId;
    return new ProposalShape(shape);
  }

  static fromValue(value: unknown): ProposalShape {
    return new ProposalShape(value);
  }

  asValue(): unknown {
    return this.inner;
  }

  canonical(): string {
    return canonicalJson(this.inner);
  }

  digest(): Uint8Array {
    return sha256(this.canonical());
  }

  keyedDigest(key: Uint8Array): Uint8Array {
    return hmacSha256(key, this.canonical());
  }

  tokens(): string[] {
    const set = new Set<string>();
    collectTokens("", this.inner, 0, set);
    const sorted = Array.from(set).sort(utf8Compare);
    return sorted.length > MAX_SHAPE_TOKENS ? sorted.slice(0, MAX_SHAPE_TOKENS) : sorted;
  }
}

export function writeCausalStampLabels(
  stamp: CausalStamp,
  labels: Record<string, string>,
): Record<string, string> {
  const out: Record<string, string> = { ...labels };
  if (stamp.hlcWallMs > 0) {
    out.hlc = `${Math.trunc(stamp.hlcWallMs)}:${Math.trunc(stamp.hlcLogical)}`;
  }
  if (stamp.hlcNodeId.length > 0 && stamp.hlcNodeId.length <= 64) {
    out.hlc_node = stamp.hlcNodeId;
  }
  if (stamp.timState.length > 0 && stamp.timState.length <= 32) {
    out.tim_state = stamp.timState;
  }
  if (stamp.timConfidence.length > 0 && stamp.timConfidence.length <= 8) {
    out.tim_conf = stamp.timConfidence;
  }
  if (stamp.vectorClockDigest.length > 0 && stamp.vectorClockDigest.length <= 96) {
    out.vc_sha256 = stamp.vectorClockDigest;
  }
  if (stamp.parentDigest.length > 0 && stamp.parentDigest.length <= 96) {
    out.parent_sha256 = stamp.parentDigest;
  }
  return out;
}

export function parseCausalStampLabels(labels: Record<string, string>): CausalStamp | null {
  const hlcRaw = labels.hlc;
  if (!hlcRaw) return null;
  const colon = hlcRaw.indexOf(":");
  if (colon <= 0) return null;
  const hlcWallMs = Number.parseInt(hlcRaw.slice(0, colon), 10);
  const hlcLogical = Number.parseInt(hlcRaw.slice(colon + 1), 10);
  if (!Number.isSafeInteger(hlcWallMs) || !Number.isSafeInteger(hlcLogical) || hlcLogical < 0) {
    return null;
  }
  return {
    hlcWallMs,
    hlcLogical,
    hlcNodeId: labels.hlc_node ?? "",
    timState: labels.tim_state ?? "",
    timConfidence: labels.tim_conf ?? "",
    vectorClockDigest: labels.vc_sha256 ?? "",
    parentDigest: labels.parent_sha256 ?? "",
  };
}
