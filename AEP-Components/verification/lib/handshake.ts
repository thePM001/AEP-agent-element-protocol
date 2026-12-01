import { AgentIdentityManager } from "../../identity/lib/manager.js";
import { MerkleTree } from "../../evidence-ledger/lib/ledger/merkle.js";
import type { ProofBundle, HandshakeResult, CovenantRequirement } from "./types.js";
import type { AgentIdentity } from "../../identity/lib/types.js";
import type { CovenantSpec } from "../../covenant/lib/types.js";

function normalizeAction(action: string): string {
  return action.trim().replace(/\s+/g, " ").toUpperCase();
}

function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalize);
  }
  if (value !== null && typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const ordered: Record<string, unknown> = {};
    for (const key of Object.keys(obj).sort()) {
      if (obj[key] !== undefined) {
        ordered[key] = canonicalize(obj[key]);
      }
    }
    return ordered;
  }
  return value;
}

export function serializeProofBundleForSigning(proof: ProofBundle): string {
  const { bundleSignature: _, ...unsigned } = proof;
  return JSON.stringify(canonicalize(unsigned));
}

export function signProofBundle(proof: ProofBundle, privateKey: string): ProofBundle {
  const payload = serializeProofBundleForSigning(proof);
  const bundleSignature = AgentIdentityManager.signPayload(payload, privateKey);
  return { ...proof, bundleSignature };
}

export function verifyCounterparty(
  proof: ProofBundle,
  requirements?: CovenantRequirement
): HandshakeResult {
  const reasons: string[] = [];

  if (!AgentIdentityManager.verify(proof.identity)) {
    return { verified: false, reasons: ["Identity signature verification failed."] };
  }

  if (AgentIdentityManager.isExpired(proof.identity)) {
    return { verified: false, reasons: ["Agent identity has expired."] };
  }

  if (!proof.bundleSignature || typeof proof.bundleSignature !== "string") {
    return { verified: false, reasons: ["ProofBundle signature is missing."] };
  }

  if (typeof proof.timestamp !== "string" || !Number.isFinite(Date.parse(proof.timestamp))) {
    return { verified: false, reasons: ["ProofBundle timestamp is missing or invalid."] };
  }

  const bundlePayload = serializeProofBundleForSigning(proof);
  if (
    !AgentIdentityManager.verifyPayload(
      bundlePayload,
      proof.bundleSignature,
      proof.identity.publicKey
    )
  ) {
    return { verified: false, reasons: ["ProofBundle signature verification failed."] };
  }

  if (!proof.merkleRoot || typeof proof.merkleRoot !== "string") {
    return { verified: false, reasons: ["Merkle root is missing or malformed."] };
  }
  // Reject garbage roots: require sha256 hex (64) or sha256:hex form.
  const root = proof.merkleRoot.trim();
  const hex64 = /^[0-9a-f]{64}$/i;
  const shaPrefixed = /^sha256:[0-9a-f]{64}$/i;
  if (!hex64.test(root) && !shaPrefixed.test(root)) {
    return {
      verified: false,
      reasons: ["Merkle root must be 64-char hex or sha256:<hex>."],
    };
  }

  // Strictly require positive integer actionCount and real Merkle inclusion proof.
  if (
    typeof proof.actionCount !== "number" ||
    !Number.isInteger(proof.actionCount) ||
    proof.actionCount <= 0
  ) {
    return {
      verified: false,
      reasons: ["actionCount must be a positive integer."],
    };
  }

  if (!proof.merkleLeaf || typeof proof.merkleLeaf !== "string") {
    return {
      verified: false,
      reasons: ["merkleLeaf required when actionCount > 0."],
    };
  }
  if (!Array.isArray(proof.merkleProof) || proof.merkleProof.length === 0) {
    return {
      verified: false,
      reasons: ["merkleProof required when actionCount > 0."],
    };
  }
  for (const step of proof.merkleProof) {
    if (typeof step !== "string" || !/^[LR]:[0-9a-fA-F]{64}$/.test(step)) {
      return {
        verified: false,
        reasons: ["merkleProof steps must be L:<64hex> or R:<64hex>."],
      };
    }
  }
  const rootNorm = shaPrefixed.test(root) ? root.slice("sha256:".length) : root;
  if (!MerkleTree.verifyProof(proof.merkleLeaf, proof.merkleProof, rootNorm)) {
    return {
      verified: false,
      reasons: ["Merkle inclusion proof does not verify against merkleRoot."],
    };
  }

  // SEC-2 / H-18: fail closed when requirements present but covenant missing
  if (requirements) {
    if (!proof.covenant) {
      return {
        verified: false,
        reasons: ["Counterparty has no covenant but covenant requirements were specified."],
      };
    }

    const rules = proof.covenant.rules ?? [];
    for (const required of requirements.requiredActions ?? []) {
      const need = normalizeAction(required);
      const hasPermit = rules.some(
        (r) =>
          r.type === "permit" &&
          typeof r.action === "string" &&
          normalizeAction(r.action) === need
      );
      if (!hasPermit) {
        reasons.push(`Counterparty covenant does not permit required action: ${required}`);
      }
    }

    // H-17: fail if counterparty PERMITS a forbidden action
    for (const forbidden of requirements.forbiddenActions ?? []) {
      const need = normalizeAction(forbidden);
      const hasPermit = rules.some(
        (r) =>
          r.type === "permit" &&
          typeof r.action === "string" &&
          normalizeAction(r.action) === need
      );
      if (hasPermit) {
        reasons.push("Counterparty covenant permits forbidden action: " + forbidden);
      }
    }

    if (reasons.length > 0) {
      return { verified: false, reasons };
    }
  }

  return {
    verified: true,
    reasons: ["All verification checks passed."],
    counterpartyId: proof.identity.agentId,
  };
}

export function generateProof(
  identity: AgentIdentity,
  covenant: CovenantSpec | null,
  merkleRoot: string,
  actionCount: number,
  privateKey?: string,
  merkle?: { merkleLeaf?: string; merkleProof?: string[] }
): ProofBundle {
  const bundle: ProofBundle = {
    identity,
    covenant,
    merkleRoot,
    actionCount,
    timestamp: new Date().toISOString(),
    ...(merkle?.merkleLeaf !== undefined ? { merkleLeaf: merkle.merkleLeaf } : {}),
    ...(merkle?.merkleProof !== undefined ? { merkleProof: merkle.merkleProof } : {}),
  };
  if (privateKey) {
    return signProofBundle(bundle, privateKey);
  }
  return bundle;
}
