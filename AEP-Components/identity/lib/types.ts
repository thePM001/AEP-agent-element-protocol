export interface AgentIdentity {
  agentId: string;
  name: string;
  version: string;
  operator: string;
  description: string;
  capabilities: string[];
  covenants: string[];
  endpoints: Array<{ protocol: string; url: string }>;
  publicKey: string;
  createdAt: string;
  expiresAt: string;
  signature: string;
  issuerId?: string;
  issuerPublicKey?: string;
  issuerSignature?: string;
  spiffeId?: string;
  did?: string;
  mtlsCertFingerprint?: string;
}

export interface CompactIdentity {
  agentId: string;
  name: string;
  publicKey: string;
  capabilities: string[];
  expiresAt: string;
  signature: string;
  createdAt?: string;
  compactSignature?: string;
  issuerId?: string;
  issuerSignature?: string;
}

export interface IssuerAttestation {
  issuerId: string;
  issuerPrivateKey: string;
}

export interface TrustAnchorStore {
  /** Pinned public keys (PEM SPKI) keyed by agentId or agent name. */
  pinnedAgentKeys?: Record<string, string>;
  /** Trusted issuer public keys (PEM SPKI) keyed by issuerId. */
  trustedIssuers?: Record<string, string>;
  /** Trusted Mesh CA root certificates in PEM format. */
  trustedCaCerts?: string[];
  /** Revoked agent IDs. */
  revokedAgentIds?: string[];
  /** Revoked key SHA-256 fingerprints (hex over SPKI DER) or cert DER SHA-256 fingerprints. */
  revokedKeyFingerprints?: string[];
  /** Revoked X.509 serial numbers (lowercase hex). */
  revokedSerials?: string[];
}

export interface IdentityVerifyOptions {
  trustAnchors?: TrustAnchorStore;
  /** Explicit opt-in for local unit tests only; defaults to false (DENY on miss). */
  allowSelfSigned?: boolean;
  nowMs?: number;
  /** Maximum permitted future clock skew on createdAt (default 300 s). */
  maxFutureSkewSeconds?: number;
  /** Optional upper bound on identity lifetime (expiresAt - createdAt). */
  maxTtlSeconds?: number;
}

export interface PresentedCertificate {
  cert_fingerprint: string;
  subject_cn: string | null;
  not_before_unix: number;
  not_after_unix: number;
  spiffe_uri?: string;
  serial_hex?: string;
  issuer_fingerprint?: string;
  has_client_auth_eku: boolean;
}

export interface LedgerMeshRecord {
  agent_id: string;
  transport: "unix_socket" | "mtls" | "local_seal";
  presented_certificate: PresentedCertificate | null;
}

export interface DidVerificationMethod {
  id: string;
  type: string;
  controller: string;
  public_key_hex: string;
}

export interface DidProof {
  type: string;
  algorithm: string;
  verification_method: string;
  created_unix: number;
  signature_b64: string;
  issuer_id?: string;
  issuer_signature_b64?: string;
}

export interface DidDocument {
  "@context": string[];
  id: string;
  controller: string;
  also_known_as?: string[];
  verification_key_hex: string;
  verification_method: DidVerificationMethod[];
  authentication: string[];
  assertion_method: string[];
  capabilities: string[];
  service_endpoints: string[];
  mtls_cert_fingerprint?: string;
  created_at_unix: number;
  updated_at_unix: number;
  revoked: boolean;
  proof?: DidProof;
}

export interface RevocationEntry {
  serial_hex: string;
  cert_fingerprint: string;
  agent_id: string;
  revoked_at_unix: number;
  reason: string;
}

export interface RevocationStore {
  version: number;
  crl_number: number;
  entries: RevocationEntry[];
}

export interface SpiffeUriParts {
  raw: string;
  trustDomain: string;
  kind: "agent" | "dock";
  name: string;
}
