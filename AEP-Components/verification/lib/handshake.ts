import { AgentIdentityManager } from "../../identity/lib/manager.js";
import { MerkleTree } from "../../evidence-ledger/lib/ledger/merkle.js";
import { verifyCovenantSignature } from "../../covenant/lib/evaluator.js";
import type {
  ProofBundle,
  HandshakeResult,
  CovenantRequirement,
  VerificationOptions,
} from "./types.js";
import type { AgentIdentity } from "../../identity/lib/types.js";
import type { CovenantSpec } from "../../covenant/lib/types.js";

const DEFAULT_MAX_AGE_MS = 300_000;
const DEFAULT_MAX_FUTURE_SKEW_MS = 60_000;

function normalizeAction(action: string): string {
  return action.trim().replace(/\s+/g, " ").toUpperCase();
}

function normalizePem(pem: string): string {
  return pem.replace(/\r\n/g, "\n").trim();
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

function resolveTrustedKey(
  identity: AgentIdentity,
  options?: VerificationOptions
): { key: string | null; reason?: string } {
  if (!options || (!options.trustedPublicKeys && !options.trustedKeyResolver)) {
    return {
      key: null,
      reason: "Untrusted counterparty public key: no trust anchor configured.",
    };
  }
  const claimed = typeof identity.publicKey === "string" ? normalizePem(identity.publicKey) : "";
  if (!claimed) {
    return { key: null, reason: "Identity public key is missing." };
  }

  if (options.trustedKeyResolver) {
    const pinned = options.trustedKeyResolver(identity.agentId);
    if (!pinned || typeof pinned !== "string") {
      return {
        key: null,
        reason: "Untrusted counterparty public key: agentId not in trust anchor.",
      };
    }
    const pinnedNorm = normalizePem(pinned);
    if (pinnedNorm !== claimed) {
      return {
        key: null,
        reason: "Untrusted counterparty public key: identity key does not match pinned trust anchor.",
      };
    }
    return { key: pinnedNorm };
  }

  const keys = options.trustedPublicKeys;
  if (keys) {
    const list = Array.isArray(keys) ? keys : Array.from(keys);
    for (const candidate of list) {
      if (typeof candidate === "string" && normalizePem(candidate) === claimed) {
        return { key: normalizePem(candidate) };
      }
    }
  }
  return {
    key: null,
    reason: "Untrusted counterparty public key: key is not pinned in trustedPublicKeys.",
  };
}

export function verifyCounterparty(
  proof: ProofBundle,
  requirements?: CovenantRequirement,
  options?: VerificationOptions
): HandshakeResult {
  const reasons: string[] = [];

  // TSB 04: DENY on miss unless counterparty key matches an explicit trust anchor.
  // Verify the identity signature under the pinned trust-anchor key without altering
  // the signed identity.publicKey bytes (e.g., PEM trailing newline).
  const trust = resolveTrustedKey(proof.identity, options);
  if (!trust.key) {
    return {
      verified: false,
      reasons: [trust.reason ?? "Untrusted counterparty public key."],
    };
  }
  const trustedKey = trust.key;

  if (
    !AgentIdentityManager.verify(proof.identity, {
      trustAnchors: { pinnedAgentKeys: { [proof.identity.agentId]: trustedKey } },
      ...(options?.nowMs !== undefined ? { nowMs: options.nowMs } : {}),
    })
  ) {
    return { verified: false, reasons: ["Identity signature verification failed."] };
  }

  if (AgentIdentityManager.isExpired(proof.identity)) {
    return { verified: false, reasons: ["Agent identity has expired."] };
  }

  if (!proof.bundleSignature || typeof proof.bundleSignature !== "string") {
    return { verified: false, reasons: ["ProofBundle signature is missing."] };
  }

  const parsedTs =
    typeof proof.timestamp === "string" ? Date.parse(proof.timestamp) : Number.NaN;
  if (!Number.isFinite(parsedTs)) {
    return { verified: false, reasons: ["ProofBundle timestamp is missing or invalid."] };
  }

  const nowMs = options?.nowMs ?? Date.now();
  const maxAgeMs = options?.maxAgeMs ?? DEFAULT_MAX_AGE_MS;
  const maxFutureSkewMs = options?.maxFutureSkewMs ?? DEFAULT_MAX_FUTURE_SKEW_MS;
  if (nowMs - parsedTs > maxAgeMs) {
    return { verified: false, reasons: ["ProofBundle timestamp is stale."] };
  }
  if (parsedTs - nowMs > maxFutureSkewMs) {
    return { verified: false, reasons: ["ProofBundle timestamp exceeds future skew."] };
  }

  if (options?.expectedNonce !== undefined) {
    if (typeof proof.nonce !== "string" || proof.nonce !== options.expectedNonce) {
      return { verified: false, reasons: ["ProofBundle challenge nonce mismatch."] };
    }
  }
  if (options?.seenNonces) {
    if (typeof proof.nonce !== "string" || proof.nonce.trim().length === 0) {
      return {
        verified: false,
        reasons: ["ProofBundle nonce is required when replay protection is enabled."],
      };
    }
    if (options.seenNonces.has(proof.nonce)) {
      return { verified: false, reasons: ["ProofBundle nonce replay detected."] };
    }
  }

  const bundlePayload = serializeProofBundleForSigning(proof);
  if (
    !AgentIdentityManager.verifyPayload(
      bundlePayload,
      proof.bundleSignature,
      trustedKey
    )
  ) {
    return { verified: false, reasons: ["ProofBundle signature verification failed."] };
  }

  if (!proof.merkleRoot || typeof proof.merkleRoot !== "string") {
    return { verified: false, reasons: ["Merkle root is missing or malformed."] };
  }
  const root = proof.merkleRoot.trim();
  const hex64 = /^[0-9a-f]{64}$/i;
  const shaPrefixed = /^sha256:[0-9a-f]{64}$/i;
  if (!hex64.test(root) && !shaPrefixed.test(root)) {
    return {
      verified: false,
      reasons: ["Merkle root must be 64-char hex or sha256:<hex>."],
    };
  }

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

  // Verify covenant signature against trusted keys whenever the covenant is signed or requires signature.
  if (
    proof.covenant &&
    (proof.covenant.requireSignature ||
      proof.covenant.signature ||
      proof.covenant.signingPublicKey)
  ) {
    const trustedCovenantKeys = [
      ...(options?.trustedPublicKeys ?? []),
      trustedKey,
    ];
    if (
      !verifyCovenantSignature(proof.covenant, {
        trustedPublicKeys: trustedCovenantKeys,
      })
    ) {
      return {
        verified: false,
        reasons: ["Counterparty covenant signature or trust-anchor verification failed."],
      };
    }
  }

  // SEC-2 / H-18: DENY on miss when requirements present but covenant missing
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

    // H-17: deny if counterparty PERMITS a forbidden action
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

  if (options?.seenNonces && typeof proof.nonce === "string") {
    options.seenNonces.add(proof.nonce);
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
  merkle?: { merkleLeaf?: string; merkleProof?: string[]; nonce?: string; timestamp?: string }
): ProofBundle {
  const bundle: ProofBundle = {
    identity,
    covenant,
    merkleRoot,
    actionCount,
    timestamp: merkle?.timestamp ?? new Date().toISOString(),
    ...(merkle?.merkleLeaf !== undefined ? { merkleLeaf: merkle.merkleLeaf } : {}),
    ...(merkle?.merkleProof !== undefined ? { merkleProof: merkle.merkleProof } : {}),
    ...(merkle?.nonce !== undefined ? { nonce: merkle.nonce } : {}),
  };
  if (privateKey) {
    return signProofBundle(bundle, privateKey);
  }
  return bundle;
}
