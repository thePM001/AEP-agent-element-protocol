import { createHash } from "node:crypto";
import {
  type JsonObject,
  type MerkleReceiptBundle,
  RunspaceSdkError,
  type StepReceiptEntry,
  type UcbVerbSchema,
} from "./types.js";

const LEAF_PREFIX = Uint8Array.of(0x00);
const NODE_PREFIX = Uint8Array.of(0x01);

export const STANDARD_UCB_VERB_SCHEMAS: Readonly<Record<string, UcbVerbSchema>> = {
  http_get_scoped: {
    verb_id: "http_get_scoped",
    required_arg_keys: ["url"],
    mutating: false,
    require_dry_run: false,
  },
  schema_validate: {
    verb_id: "schema_validate",
    required_arg_keys: ["schema"],
    mutating: false,
    require_dry_run: false,
  },
  dry_run_diff: {
    verb_id: "dry_run_diff",
    required_arg_keys: ["target"],
    mutating: false,
    require_dry_run: false,
  },
  kv_session_state: {
    verb_id: "kv_session_state",
    required_arg_keys: ["key", "value"],
    mutating: true,
    require_dry_run: true,
  },
};

export function validateUcbVerbArgs(verbId: string, args: JsonObject): void {
  const schema = STANDARD_UCB_VERB_SCHEMAS[verbId];
  if (!schema) {
    throw new RunspaceSdkError(
      "aep.runspace.invalid_request",
      `unknown UCB verb schema: ${verbId}`,
    );
  }
  for (const key of schema.required_arg_keys) {
    if (!(key in args) || args[key] === undefined || args[key] === null) {
      throw new RunspaceSdkError(
        "aep.runspace.invalid_request",
        `UCB verb ${verbId} missing required argument: ${key}`,
      );
    }
  }
}

export function sha256Hex(input: string | Uint8Array): string {
  return createHash("sha256").update(input).digest("hex");
}

export function computeIdempotencyKey(
  sessionId: string,
  stepSeq: number,
  verbId: string,
  args: JsonObject,
): string {
  const canonical = `aep-idemp-v1|${sessionId}|${String(stepSeq)}|${verbId}|${JSON.stringify(args)}`;
  return sha256Hex(canonical);
}

export function canonicalLeafBytes(entry: StepReceiptEntry): Uint8Array {
  const canonical =
    `step_seq=${String(entry.step_seq)}|prev=${entry.prev_leaf_id}|actor=${entry.actor_id}` +
    `|verb=${entry.verb_id}|admitted=${String(entry.admitted)}|cost=${String(entry.cost_micro_usd)}` +
    `|payload=${entry.payload_sha256}`;
  return Buffer.from(canonical, "utf8");
}

export function hashLeaf(leaf: Uint8Array): Buffer {
  return createHash("sha256").update(LEAF_PREFIX).update(leaf).digest();
}

export function hashNode(left: Buffer, right: Buffer): Buffer {
  return createHash("sha256").update(NODE_PREFIX).update(left).update(right).digest();
}

function largestPowerOfTwoLessThan(n: number): number {
  let k = 1;
  while ((k << 1) < n) {
    k <<= 1;
  }
  return k;
}

function merkleTreeHash(leaves: readonly Buffer[]): Buffer {
  if (leaves.length === 0) {
    return createHash("sha256").digest();
  }
  if (leaves.length === 1) {
    const first = leaves[0];
    if (!first) {
      return createHash("sha256").digest();
    }
    return first;
  }
  const k = largestPowerOfTwoLessThan(leaves.length);
  const left = merkleTreeHash(leaves.slice(0, k));
  const right = merkleTreeHash(leaves.slice(k));
  return hashNode(left, right);
}

export function computeMerkleRoot(rawLeaves: readonly Uint8Array[]): string {
  const hashed = rawLeaves.map((leaf) => hashLeaf(leaf));
  return merkleTreeHash(hashed).toString("hex");
}

export function verifyReceiptBundle(bundle: MerkleReceiptBundle): void {
  if (bundle.session_id.trim().length === 0) {
    throw new RunspaceSdkError("aep.runspace.receipt_invalid", "session_id is empty");
  }
  if (bundle.entries.length === 0) {
    throw new RunspaceSdkError(
      "aep.runspace.receipt_invalid",
      "receipt bundle contains zero entries",
    );
  }
  let expectedPrev = "genesis";
  const rawLeaves: Uint8Array[] = [];

  for (let idx = 0; idx < bundle.entries.length; idx += 1) {
    const entry = bundle.entries[idx];
    if (!entry) {
      throw new RunspaceSdkError("aep.runspace.receipt_invalid", "missing receipt entry");
    }
    const expectedSeq = idx + 1;
    if (entry.step_seq !== expectedSeq) {
      throw new RunspaceSdkError(
        "aep.runspace.receipt_invalid",
        `expected step_seq ${String(expectedSeq)}, got ${String(entry.step_seq)}`,
      );
    }
    if (entry.prev_leaf_id !== expectedPrev) {
      throw new RunspaceSdkError(
        "aep.runspace.receipt_invalid",
        `step ${String(entry.step_seq)} prev_leaf_id mismatch`,
      );
    }
    const leafBytes = canonicalLeafBytes(entry);
    const expectedLeafId = hashLeaf(leafBytes).toString("hex");
    if (entry.leaf_id !== expectedLeafId) {
      throw new RunspaceSdkError(
        "aep.runspace.receipt_invalid",
        `step ${String(entry.step_seq)} leaf_id mismatch`,
      );
    }
    expectedPrev = entry.leaf_id;
    rawLeaves.push(leafBytes);
  }

  const computedRoot = computeMerkleRoot(rawLeaves);
  if (computedRoot !== bundle.merkle_root) {
    throw new RunspaceSdkError(
      "aep.runspace.receipt_invalid",
      `merkle_root mismatch: expected ${computedRoot}, got ${bundle.merkle_root}`,
    );
  }
}
