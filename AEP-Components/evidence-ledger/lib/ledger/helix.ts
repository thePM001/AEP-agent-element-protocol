import { createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join, resolve, sep } from "node:path";
import { Rfc6962MerkleTree } from "./merkle.js";
import { quantumVerify } from "./quantum.js";
import type { CostRecord, TokenUsage } from "./types.js";

export const ENTRY_SCHEMA_V1 = "aep.evidence.helix.entry.v1";
export const VERIF_SCHEMA_V1 = "aep.evidence.helix.verif.v1";
export const DEFAULT_POLICY_SCOPE_HASH =
  "sha256:0000000000000000000000000000000000000000000000000000000000000000";

const SAFE_SESSION_PATTERN = /^[A-Za-z0-9._-]+$/;

/** Recursive sorted-key JSON canonicalizer matching Rust `aep-evidence-ledger::canonical` byte-for-byte. */
export function deepCanonicalize(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(deepCanonicalize);
  if (value !== null && typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const ordered: Record<string, unknown> = {};
    for (const key of Object.keys(obj).sort()) {
      const v = obj[key];
      if (v !== undefined) {
        ordered[key] = deepCanonicalize(v);
      }
    }
    return ordered;
  }
  return value;
}

export function canonicalJsonString(value: unknown): string {
  return JSON.stringify(deepCanonicalize(value));
}

export function sha256Prefixed(data: string | Buffer): string {
  return `sha256:${createHash("sha256").update(data).digest("hex")}`;
}

/** Validate session ID (rejects empty, `.`, `..`, path separators and NUL). */
export function validateSessionId(sessionId: string): void {
  if (!sessionId || sessionId === "." || sessionId === ".." || !SAFE_SESSION_PATTERN.test(sessionId)) {
    throw new Error("invalid sessionId: must match [A-Za-z0-9._-]+ and not be . or ..");
  }
}

/** Resolve a contained path under `dir` rejecting symlink and traversal escapes (DENY on miss). */
export function resolveContainedFilePath(dir: string, sessionId: string, suffix: string): string {
  validateSessionId(sessionId);
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true });
  }
  const canonDir = resolve(dir);
  const candidate = resolve(join(canonDir, `${sessionId}${suffix}`));
  if (candidate !== canonDir && !candidate.startsWith(canonDir + sep)) {
    throw new Error(`path escape refused (DENY on miss): ${candidate}`);
  }
  if (existsSync(candidate) && lstatSync(candidate).isSymbolicLink()) {
    throw new Error(`symlink ledger file refused (DENY on miss): ${candidate}`);
  }
  return candidate;
}

export interface HelixCoords {
  causal_depth: number;
  helical_turn: number;
  verif_quorum: number;
  actor_vector: Record<string, number>;
  policy_scope_hash: string;
}

export type VerificationKind =
  | "merkle_checkpoint"
  | "pq_attestation"
  | "base_node_anchor"
  | "tsa_witness"
  | "rollback_audit";

export interface WitnessSignature {
  algorithm: string;
  witness_id: string;
  public_key_hex: string;
  signature_hex: string;
}

export interface EntryVertex {
  schema: string;
  vertex_id: string;
  session_id: string;
  seq: number;
  ts: string;
  actor_id: string;
  entry_type: string;
  parents: string[];
  anchor_verif_id?: string;
  compensates_vertex_id?: string;
  data: unknown;
  state_ref?: string;
  tokens?: TokenUsage;
  cost?: CostRecord;
  coords: HelixCoords;
}

export interface VerificationVertex {
  schema: string;
  verif_id: string;
  session_id: string;
  rung_seq: number;
  helical_turn: number;
  ts: string;
  kind: VerificationKind;
  verif_parents: string[];
  entry_frontier: string[];
  covered_count: number;
  merkle_root: string;
  consistency_proof: string[];
  witness_id: string;
  metadata: unknown;
  signatures: WitnessSignature[];
}

export interface EntryAppendInput {
  ts?: string;
  actor_id: string;
  entry_type: string;
  parents?: string[];
  anchor_verif_id?: string;
  compensates_vertex_id?: string;
  data: unknown;
  state_ref?: string;
  tokens?: TokenUsage;
  cost?: CostRecord;
  policy_scope_hash?: string;
}

export interface VerificationRungInput {
  ts?: string;
  kind: VerificationKind;
  witness_id: string;
  entry_frontier?: string[];
  verif_parents?: string[];
  metadata?: unknown;
  signatures?: WitnessSignature[];
}

export interface HelixVerifyOptions {
  max_unverified_pitch?: number;
  min_quorum?: number;
  trusted_witness_keys?: Record<string, string>;
  require_signatures?: boolean;
}

export interface HelixVerifyReport {
  valid: boolean;
  entry_count: number;
  verif_count: number;
  unverified_pitch: number;
  latest_helical_turn: number;
  max_causal_depth: number;
  effective_quorum: number;
  acyclic_union: boolean;
  equivocations: string[];
  errors: string[];
}

/** Compute deterministic canonical `vertex_id` matching Rust `compute_entry_vertex_id` byte-for-byte. */
export function computeEntryVertexId(entry: EntryVertex): string {
  const obj: Record<string, unknown> = {
    actor_id: entry.actor_id,
    coords: entry.coords,
    data: entry.data,
    entry_type: entry.entry_type,
    parents: entry.parents,
    schema: entry.schema,
    seq: entry.seq,
    session_id: entry.session_id,
    ts: entry.ts,
  };
  if (entry.anchor_verif_id !== undefined) obj.anchor_verif_id = entry.anchor_verif_id;
  if (entry.compensates_vertex_id !== undefined) {
    obj.compensates_vertex_id = entry.compensates_vertex_id;
  }
  if (entry.state_ref !== undefined) obj.state_ref = entry.state_ref;
  if (entry.tokens !== undefined) obj.tokens = entry.tokens;
  if (entry.cost !== undefined) obj.cost = entry.cost;
  return sha256Prefixed(canonicalJsonString(obj));
}

/** Compute deterministic canonical `verif_id` matching Rust `compute_verif_vertex_id` byte-for-byte. */
export function computeVerifVertexId(verif: VerificationVertex): string {
  const obj: Record<string, unknown> = {
    consistency_proof: verif.consistency_proof,
    covered_count: verif.covered_count,
    entry_frontier: verif.entry_frontier,
    helical_turn: verif.helical_turn,
    kind: verif.kind,
    merkle_root: verif.merkle_root,
    metadata: verif.metadata,
    rung_seq: verif.rung_seq,
    schema: verif.schema,
    session_id: verif.session_id,
    ts: verif.ts,
    verif_parents: verif.verif_parents,
    witness_id: verif.witness_id,
  };
  return sha256Prefixed(canonicalJsonString(obj));
}

/** Verify a detached witness signature (`Ed25519` native via node:crypto or `ML-DSA-65` via quantumVerify). */
export function verifyWitnessSignature(message: string | Buffer, sig: WitnessSignature): boolean {
  const alg = sig.algorithm.trim().toLowerCase();
  if (!/^[0-9a-fA-F]+$/.test(sig.public_key_hex) || !/^[0-9a-fA-F]+$/.test(sig.signature_hex)) {
    return false;
  }
  if (alg === "ml-dsa-65" || alg === "mldsa65") {
    const msgStr = typeof message === "string" ? message : message.toString("utf-8");
    return quantumVerify(msgStr, {
      algorithm: "ML-DSA-65",
      publicKey: sig.public_key_hex,
      signature: sig.signature_hex,
    });
  }
  if (alg === "ed25519") {
    try {
      const rawPub = Buffer.from(sig.public_key_hex, "hex");
      if (rawPub.length !== 32) return false;
      // Wrap 32-byte raw Ed25519 public key in standard RFC 8410 SubjectPublicKeyInfo DER prefix.
      const spkiPrefix = Buffer.from("302a300506032b6570032100", "hex");
      const keyObj = createPublicKey({
        key: Buffer.concat([spkiPrefix, rawPub]),
        format: "der",
        type: "spki",
      });
      const msgBuf = typeof message === "string" ? Buffer.from(message, "utf-8") : message;
      return cryptoVerify(null, msgBuf, keyObj, Buffer.from(sig.signature_hex, "hex"));
    } catch {
      return false;
    }
  }
  return false;
}

/**
 * TypeScript parity implementation of the Coupled Double-Helix Dual-DAG Evidence Ledger
 * (`EntryDAG` G_E braided with `VerificationDAG` G_V + 5-axis product-poset coordinates).
 */
export class HelicalEvidenceLedger {
  readonly sessionId: string;
  readonly maxUnverifiedPitch: number | undefined;
  readonly entries: EntryVertex[] = [];
  readonly verifications: VerificationVertex[] = [];
  private readonly clock: () => Date;

  constructor(options: {
    sessionId: string;
    maxUnverifiedPitch?: number;
    clock?: () => Date;
  }) {
    validateSessionId(options.sessionId);
    this.sessionId = options.sessionId;
    this.maxUnverifiedPitch = options.maxUnverifiedPitch;
    this.clock = options.clock ?? (() => new Date());
  }

  entryTips(): string[] {
    const referenced = new Set<string>();
    for (const e of this.entries) {
      for (const p of e.parents) referenced.add(p);
    }
    return this.entries
      .filter((e) => !referenced.has(e.vertex_id))
      .map((e) => e.vertex_id)
      .sort();
  }

  verifTips(): string[] {
    const referenced = new Set<string>();
    for (const v of this.verifications) {
      for (const p of v.verif_parents) referenced.add(p);
    }
    return this.verifications
      .filter((v) => !referenced.has(v.verif_id))
      .map((v) => v.verif_id)
      .sort();
  }

  unverifiedPitch(): number {
    let maxCovered = 0;
    for (const v of this.verifications) {
      if (v.covered_count > maxCovered) maxCovered = v.covered_count;
    }
    return Math.max(0, this.entries.length - maxCovered);
  }

  appendEntry(input: EntryAppendInput): EntryVertex {
    if (!input.actor_id.trim()) {
      throw new Error("empty actor_id (DENY on miss)");
    }
    if (this.maxUnverifiedPitch !== undefined && this.unverifiedPitch() >= this.maxUnverifiedPitch) {
      throw new Error(
        `helical unverified pitch exceeded (unverified=${this.unverifiedPitch()}, limit=${this.maxUnverifiedPitch})`,
      );
    }

    const entryMap = new Map(this.entries.map((e) => [e.vertex_id, e]));
    const verifMap = new Map(this.verifications.map((v) => [v.verif_id, v]));

    const rawParents = input.parents !== undefined ? [...input.parents] : this.entryTips();
    const parents = [...new Set(rawParents)].sort();
    for (const p of parents) {
      if (!entryMap.has(p)) {
        throw new Error(`unknown parent entry vertex: ${p}`);
      }
    }

    if (input.compensates_vertex_id !== undefined && !entryMap.has(input.compensates_vertex_id)) {
      throw new Error(`unknown compensated entry vertex: ${input.compensates_vertex_id}`);
    }

    let anchorVerifId: string | undefined;
    if (input.anchor_verif_id !== undefined) {
      if (!verifMap.has(input.anchor_verif_id)) {
        throw new Error(`unknown anchor verification vertex: ${input.anchor_verif_id}`);
      }
      anchorVerifId = input.anchor_verif_id;
    } else {
      anchorVerifId = this.verifications.at(-1)?.verif_id;
    }

    let causalDepth = 1;
    const actorVector: Record<string, number> = {};
    for (const p of parents) {
      const parent = entryMap.get(p);
      if (parent) {
        causalDepth = Math.max(causalDepth, parent.coords.causal_depth + 1);
        for (const [actor, clk] of Object.entries(parent.coords.actor_vector)) {
          actorVector[actor] = Math.max(actorVector[actor] ?? 0, clk);
        }
      }
    }
    const nextActorSeq = (actorVector[input.actor_id] ?? 0) + 1;
    actorVector[input.actor_id] = nextActorSeq;

    for (const existing of this.entries) {
      if (
        existing.actor_id === input.actor_id &&
        existing.parents.length === parents.length &&
        existing.parents.every((p, i) => p === parents[i]) &&
        existing.coords.actor_vector[input.actor_id] === nextActorSeq
      ) {
        throw new Error(`equivocation detected for actor ${input.actor_id} at seq ${nextActorSeq}`);
      }
    }

    const anchorVerif = anchorVerifId !== undefined ? verifMap.get(anchorVerifId) : undefined;
    const helicalTurn = anchorVerif ? anchorVerif.helical_turn + 1 : 0;

    const coords: HelixCoords = {
      causal_depth: causalDepth,
      helical_turn: helicalTurn,
      verif_quorum: 0,
      actor_vector: actorVector,
      policy_scope_hash: input.policy_scope_hash ?? DEFAULT_POLICY_SCOPE_HASH,
    };

    const vertex: EntryVertex = {
      schema: ENTRY_SCHEMA_V1,
      vertex_id: "",
      session_id: this.sessionId,
      seq: this.entries.length + 1,
      ts: input.ts ?? this.clock().toISOString(),
      actor_id: input.actor_id,
      entry_type: input.entry_type,
      parents,
      ...(anchorVerifId !== undefined ? { anchor_verif_id: anchorVerifId } : {}),
      ...(input.compensates_vertex_id !== undefined
        ? { compensates_vertex_id: input.compensates_vertex_id }
        : {}),
      data: input.data,
      ...(input.state_ref !== undefined ? { state_ref: input.state_ref } : {}),
      ...(input.tokens !== undefined ? { tokens: input.tokens } : {}),
      ...(input.cost !== undefined ? { cost: input.cost } : {}),
      coords,
    };
    vertex.vertex_id = computeEntryVertexId(vertex);
    this.entries.push(vertex);
    return vertex;
  }

  sealVerificationRung(input: VerificationRungInput): VerificationVertex {
    if (this.entries.length === 0) {
      throw new Error("cannot seal verification rung with empty entry frontier");
    }
    const entryIds = new Set(this.entries.map((e) => e.vertex_id));
    const verifMap = new Map(this.verifications.map((v) => [v.verif_id, v]));

    const frontier = [...new Set(input.entry_frontier ?? this.entryTips())].sort();
    if (frontier.length === 0) {
      throw new Error("cannot seal verification rung with empty entry frontier");
    }
    for (const id of frontier) {
      if (!entryIds.has(id)) {
        throw new Error(`unknown frontier entry vertex: ${id}`);
      }
    }

    const verifParents = [...new Set(input.verif_parents ?? this.verifTips())].sort();
    let parentCovered = 0;
    let maxParentTurn = 0;
    for (const vp of verifParents) {
      const parent = verifMap.get(vp);
      if (!parent) {
        throw new Error(`unknown verification parent vertex: ${vp}`);
      }
      if (parent.covered_count > parentCovered) parentCovered = parent.covered_count;
      if (parent.helical_turn > maxParentTurn) maxParentTurn = parent.helical_turn;
    }

    const allLeafIds = this.entries.map((e) => e.vertex_id);
    const coveredCount = allLeafIds.length;
    const merkleRoot = Rfc6962MerkleTree.computeRoot(allLeafIds);
    const consistencyProof = new Rfc6962MerkleTree(allLeafIds).generateConsistencyProof(parentCovered);

    const rungSeq = this.verifications.length + 1;
    const helicalTurn = Math.max(maxParentTurn + 1, rungSeq);

    const verif: VerificationVertex = {
      schema: VERIF_SCHEMA_V1,
      verif_id: "",
      session_id: this.sessionId,
      rung_seq: rungSeq,
      helical_turn: helicalTurn,
      ts: input.ts ?? this.clock().toISOString(),
      kind: input.kind,
      verif_parents: verifParents,
      entry_frontier: frontier,
      covered_count: coveredCount,
      merkle_root: merkleRoot,
      consistency_proof: consistencyProof,
      witness_id: input.witness_id,
      metadata: input.metadata ?? {},
      signatures: [...(input.signatures ?? [])],
    };
    verif.verif_id = computeVerifVertexId(verif);
    this.verifications.push(verif);
    return verif;
  }

  attachSignature(verifId: string, sig: WitnessSignature): void {
    const v = this.verifications.find((x) => x.verif_id === verifId);
    if (!v) throw new Error(`unknown verification vertex: ${verifId}`);
    v.signatures.push(sig);
  }

  verifyHelix(opts: HelixVerifyOptions = {}): HelixVerifyReport {
    const errors: string[] = [];
    const equivocations: string[] = [];
    const entryMap = new Map<string, EntryVertex>();
    const verifMap = new Map<string, VerificationVertex>();
    let maxCausalDepth = 0;
    const seenActorSlots = new Map<string, string>();

    for (let i = 0; i < this.entries.length; i++) {
      const e = this.entries[i];
      if (!e) continue;
      const expectedSeq = i + 1;
      if (e.seq !== expectedSeq) {
        errors.push(`entry seq discontinuity at index ${i}: expected ${expectedSeq}, got ${e.seq}`);
      }
      if (e.session_id !== this.sessionId) {
        errors.push(`entry seq ${e.seq} session_id mismatch: ${e.session_id}`);
      }
      if (e.schema !== ENTRY_SCHEMA_V1) {
        errors.push(`entry seq ${e.seq} unexpected schema ${e.schema}`);
      }
      const expectedId = computeEntryVertexId(e);
      if (e.vertex_id !== expectedId) {
        errors.push(`entry seq ${e.seq} vertex_id tamper detected`);
      }
      if (entryMap.has(e.vertex_id)) {
        errors.push(`duplicate entry vertex_id: ${e.vertex_id}`);
      }
      entryMap.set(e.vertex_id, e);
      if (e.coords.causal_depth > maxCausalDepth) maxCausalDepth = e.coords.causal_depth;

      const actorSeq = e.coords.actor_vector[e.actor_id] ?? 0;
      const slotKey = `${e.actor_id}|${[...e.parents].sort().join(",")}|${actorSeq}`;
      const prev = seenActorSlots.get(slotKey);
      if (prev && prev !== e.vertex_id) {
        const msg = `equivocation: actor ${e.actor_id} seq ${actorSeq} forked ${prev} vs ${e.vertex_id}`;
        equivocations.push(msg);
        errors.push(msg);
      } else {
        seenActorSlots.set(slotKey, e.vertex_id);
      }
    }

    let latestHelicalTurn = 0;
    for (let i = 0; i < this.verifications.length; i++) {
      const v = this.verifications[i];
      if (!v) continue;
      const expectedRung = i + 1;
      if (v.rung_seq !== expectedRung) {
        errors.push(`verif rung_seq discontinuity at index ${i}: expected ${expectedRung}, got ${v.rung_seq}`);
      }
      if (v.session_id !== this.sessionId) {
        errors.push(`verif rung ${v.rung_seq} session_id mismatch`);
      }
      if (v.schema !== VERIF_SCHEMA_V1) {
        errors.push(`verif rung ${v.rung_seq} unexpected schema ${v.schema}`);
      }
      const expectedId = computeVerifVertexId(v);
      if (v.verif_id !== expectedId) {
        errors.push(`verif rung ${v.rung_seq} verif_id tamper detected`);
      }
      if (verifMap.has(v.verif_id)) {
        errors.push(`duplicate verif_id: ${v.verif_id}`);
      }
      verifMap.set(v.verif_id, v);
      if (v.helical_turn > latestHelicalTurn) latestHelicalTurn = v.helical_turn;
    }

    for (const e of this.entries) {
      for (const pId of e.parents) {
        const parent = entryMap.get(pId);
        if (!parent) {
          errors.push(`entry ${e.vertex_id} references missing parent ${pId}`);
        } else {
          if (e.coords.causal_depth <= parent.coords.causal_depth) {
            errors.push(`causal_depth monotonicity violated at ${e.vertex_id}`);
          }
          for (const [actor, pClk] of Object.entries(parent.coords.actor_vector)) {
            if ((e.coords.actor_vector[actor] ?? 0) < pClk) {
              errors.push(`actor_vector monotonicity violated at ${e.vertex_id} for actor ${actor}`);
            }
          }
        }
      }
      if (e.compensates_vertex_id !== undefined && !entryMap.has(e.compensates_vertex_id)) {
        errors.push(`entry ${e.vertex_id} compensates missing vertex ${e.compensates_vertex_id}`);
      }
      if (e.anchor_verif_id !== undefined) {
        const anchor = verifMap.get(e.anchor_verif_id);
        if (!anchor) {
          errors.push(`entry ${e.vertex_id} references missing anchor_verif_id ${e.anchor_verif_id}`);
        } else if (e.coords.helical_turn < anchor.helical_turn) {
          errors.push(`helical_turn monotonicity violated at ${e.vertex_id}`);
        }
      }
    }

    const allLeafIds = this.entries.map((e) => e.vertex_id);
    const distinctWitnesses = new Set<string>();
    let hasMerkle = false;
    let hasBaseNode = false;
    let hasTsa = false;
    const trustedKeys = opts.trusted_witness_keys ?? {};
    const hasTrustedMap = Object.keys(trustedKeys).length > 0;

    for (const v of this.verifications) {
      if (v.entry_frontier.length === 0) {
        errors.push(`verif rung ${v.rung_seq} has empty entry_frontier`);
      }
      for (const fId of v.entry_frontier) {
        if (!entryMap.has(fId)) {
          errors.push(`verif rung ${v.rung_seq} references missing frontier entry ${fId}`);
        }
      }
      if (v.covered_count <= 0 || v.covered_count > allLeafIds.length) {
        errors.push(`verif rung ${v.rung_seq} invalid covered_count ${v.covered_count}`);
      } else {
        const expectedRoot = Rfc6962MerkleTree.computeRoot(allLeafIds.slice(0, v.covered_count));
        if (v.merkle_root !== expectedRoot) {
          errors.push(`verif rung ${v.rung_seq} RFC 6962 merkle_root mismatch`);
        } else {
          hasMerkle = true;
        }
      }

      let maxParent: VerificationVertex | undefined;
      for (const vpId of v.verif_parents) {
        const parent = verifMap.get(vpId);
        if (!parent) {
          errors.push(`verif rung ${v.rung_seq} references missing verif_parent ${vpId}`);
        } else {
          if (v.covered_count < parent.covered_count) {
            errors.push(`verif rung ${v.rung_seq} shrinks covered_count below parent`);
          }
          if (!maxParent || parent.covered_count > maxParent.covered_count) {
            maxParent = parent;
          }
        }
      }
      if (maxParent) {
        const ok = Rfc6962MerkleTree.verifyConsistencyProof(
          maxParent.merkle_root,
          maxParent.covered_count,
          v.merkle_root,
          v.covered_count,
          v.consistency_proof,
        );
        if (!ok) {
          errors.push(`verif rung ${v.rung_seq} RFC 6962 consistency proof failed`);
        }
      }

      if (opts.require_signatures && v.signatures.length === 0) {
        errors.push(`verif rung ${v.rung_seq} missing required cryptographic witness signature`);
      }

      let rungSigOk = true;
      for (const sig of v.signatures) {
        if (hasTrustedMap) {
          const pinned = trustedKeys[sig.witness_id];
          if (!pinned || pinned.toLowerCase() !== sig.public_key_hex.toLowerCase()) {
            rungSigOk = false;
            errors.push(`verif rung ${v.rung_seq} untrusted witness key for ${sig.witness_id}`);
            continue;
          }
        }
        if (!verifyWitnessSignature(v.verif_id, sig)) {
          rungSigOk = false;
          errors.push(`verif rung ${v.rung_seq} invalid ${sig.algorithm} signature by ${sig.witness_id}`);
        } else {
          distinctWitnesses.add(`${sig.algorithm}:${sig.public_key_hex.toLowerCase()}`);
        }
      }
      if (rungSigOk) {
        if (v.kind === "base_node_anchor") hasBaseNode = true;
        if (v.kind === "tsa_witness") hasTsa = true;
      }
    }

    const acyclicUnion = this.checkUnionAcyclicity();
    if (!acyclicUnion) {
      errors.push("coupled double-helix union graph contains a cycle");
    }

    const unverifiedPitch = this.unverifiedPitch();
    const limit = opts.max_unverified_pitch ?? this.maxUnverifiedPitch;
    if (limit !== undefined && unverifiedPitch > limit) {
      errors.push(`unverified helical pitch ${unverifiedPitch} exceeds limit ${limit}`);
    }

    let effectiveQuorum = 0;
    if (hasMerkle) effectiveQuorum += 1;
    effectiveQuorum += distinctWitnesses.size;
    if (hasBaseNode) effectiveQuorum += 1;
    if (hasTsa) effectiveQuorum += 1;
    if (opts.min_quorum !== undefined && effectiveQuorum < opts.min_quorum) {
      errors.push(`effective verification quorum ${effectiveQuorum} below required ${opts.min_quorum}`);
    }

    return {
      valid: errors.length === 0,
      entry_count: this.entries.length,
      verif_count: this.verifications.length,
      unverified_pitch: unverifiedPitch,
      latest_helical_turn: latestHelicalTurn,
      max_causal_depth: maxCausalDepth,
      effective_quorum: effectiveQuorum,
      acyclic_union: acyclicUnion,
      equivocations,
      errors,
    };
  }

  /** Atomically persist the full double-helix ledger under a contained session path. */
  saveAtomic(dir: string): string {
    const filePath = resolveContainedFilePath(dir, this.sessionId, ".helix.jsonl");
    const tmpPath = `${filePath}.tmp`;
    const lines: string[] = [];
    for (const e of this.entries) {
      lines.push(JSON.stringify({ strand: "entry", ...e }));
    }
    for (const v of this.verifications) {
      lines.push(JSON.stringify({ strand: "verification", ...v }));
    }
    writeFileSync(tmpPath, lines.length > 0 ? lines.join("\n") + "\n" : "", "utf-8");
    renameSync(tmpPath, filePath);
    return filePath;
  }

  /** Strict load: throws on any corrupt or unknown JSONL line (DENY on miss). */
  static loadStrict(
    dir: string,
    sessionId: string,
    maxUnverifiedPitch?: number,
  ): HelicalEvidenceLedger {
    const filePath = resolveContainedFilePath(dir, sessionId, ".helix.jsonl");
    const ledger = new HelicalEvidenceLedger({
      sessionId,
      ...(maxUnverifiedPitch !== undefined ? { maxUnverifiedPitch } : {}),
    });
    if (!existsSync(filePath)) return ledger;
    const raw = readFileSync(filePath, "utf-8");
    const lines = raw.split("\n");
    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx]?.trim() ?? "";
      if (!line) continue;
      let parsed: Record<string, unknown>;
      try {
        parsed = JSON.parse(line) as Record<string, unknown>;
      } catch (err) {
        throw new Error(
          `corrupt JSONL line ${idx + 1} in ${filePath}: ${err instanceof Error ? err.message : String(err)} (DENY on miss)`,
          { cause: err },
        );
      }
      const strand = parsed.strand;
      const { strand: _, ...rest } = parsed;
      if (strand === "entry") {
        ledger.entries.push(rest as unknown as EntryVertex);
      } else if (strand === "verification") {
        ledger.verifications.push(rest as unknown as VerificationVertex);
      } else {
        throw new Error(`unknown strand at line ${idx + 1} in ${filePath} (DENY on miss)`);
      }
    }
    return ledger;
  }

  private checkUnionAcyclicity(): boolean {
    const eLen = this.entries.length;
    const total = eLen + this.verifications.length;
    const eIdx = new Map<string, number>();
    this.entries.forEach((e, i) => eIdx.set(e.vertex_id, i));
    const vIdx = new Map<string, number>();
    this.verifications.forEach((v, i) => vIdx.set(v.verif_id, eLen + i));

    const adj: number[][] = Array.from({ length: total }, () => []);
    const indeg: number[] = Array.from({ length: total }, () => 0);

    for (let i = 0; i < this.entries.length; i++) {
      const e = this.entries[i];
      if (!e) continue;
      for (const p of e.parents) {
        const pi = eIdx.get(p);
        if (pi !== undefined) {
          adj[pi]?.push(i);
          indeg[i] = (indeg[i] ?? 0) + 1;
        }
      }
      if (e.anchor_verif_id !== undefined) {
        const vi = vIdx.get(e.anchor_verif_id);
        if (vi !== undefined) {
          adj[vi]?.push(i);
          indeg[i] = (indeg[i] ?? 0) + 1;
        }
      }
    }

    for (let i = 0; i < this.verifications.length; i++) {
      const v = this.verifications[i];
      if (!v) continue;
      const vi = eLen + i;
      for (const vp of v.verif_parents) {
        const vpi = vIdx.get(vp);
        if (vpi !== undefined) {
          adj[vpi]?.push(vi);
          indeg[vi] = (indeg[vi] ?? 0) + 1;
        }
      }
      for (const f of v.entry_frontier) {
        const fi = eIdx.get(f);
        if (fi !== undefined) {
          adj[fi]?.push(vi);
          indeg[vi] = (indeg[vi] ?? 0) + 1;
        }
      }
    }

    const queue: number[] = [];
    for (let i = 0; i < total; i++) {
      if ((indeg[i] ?? 0) === 0) queue.push(i);
    }
    let visited = 0;
    let head = 0;
    while (head < queue.length) {
      const u = queue[head++];
      if (u === undefined) break;
      visited++;
      for (const nxt of adj[u] ?? []) {
        const nextDeg = (indeg[nxt] ?? 0) - 1;
        indeg[nxt] = nextDeg;
        if (nextDeg === 0) queue.push(nxt);
      }
    }
    return visited === total;
  }
}
