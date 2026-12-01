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
