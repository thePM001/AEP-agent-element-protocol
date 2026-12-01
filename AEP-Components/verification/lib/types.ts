import type { AgentIdentity } from "../../identity/lib/types.js";
import type { CovenantSpec } from "../../covenant/lib/types.js";

export interface ProofBundle {
  identity: AgentIdentity;
  covenant: CovenantSpec | null;
  merkleRoot: string;
  actionCount: number;
  timestamp: string;
  /** Leaf hashed into the merkle tree (required for all bundles). */
  merkleLeaf?: string;
  /** Inclusion proof steps "L:<hash>" / "R:<hash>" (required for all bundles). */
  merkleProof?: string[];
  /** Optional challenge nonce binding this proof to a live handshake session. */
  nonce?: string;
  /** Cryptographic signature over all bundle fields under identity.publicKey. */
  bundleSignature?: string;
}

export interface HandshakeResult {
  verified: boolean;
  reasons: string[];
  counterpartyId?: string;
}

export interface CovenantRequirement {
  requiredActions: string[];
  forbiddenActions: string[];
}

export interface VerificationOptions {
  /**
   * Pinned PEM public keys trusted by the verifier. At least one of
   * `trustedPublicKeys` or `trustedKeyResolver` MUST be provided so
   * verification never relies solely on the self-asserted `identity.publicKey`.
   */
  trustedPublicKeys?: ReadonlyArray<string> | ReadonlySet<string>;
  /**
   * Optional per-agent pinned key lookup returning the trusted PEM public key
   * for `agentId`, or null/undefined when untrusted.
   */
  trustedKeyResolver?: (agentId: string) => string | null | undefined;
  /** Maximum bundle age in milliseconds (default 300 000 ms). */
  maxAgeMs?: number;
  /** Maximum future clock skew in milliseconds (default 60 000 ms). */
  maxFutureSkewMs?: number;
  /** Optional current epoch time in ms (defaults to Date.now()). */
  nowMs?: number;
  /** Optional challenge nonce that proof.nonce must match exactly. */
  expectedNonce?: string;
  /** Optional replay cache; rejects previously accepted nonces and records accepted ones. */
  seenNonces?: Set<string>;
}
