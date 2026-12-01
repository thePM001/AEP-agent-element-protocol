import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  sign,
  verify,
  randomUUID,
} from "node:crypto";
import type {
  AgentIdentity,
  CompactIdentity,
  IdentityVerifyOptions,
  IssuerAttestation,
  TrustAnchorStore,
} from "./types.js";

export const DEFAULT_MAX_FUTURE_SKEW_SECONDS = 300;
export const DEFAULT_MAX_TTL_SECONDS = 366 * 24 * 3600;

export interface CreateIdentityInput {
  name: string;
  version: string;
  operator: string;
  description: string;
  capabilities: string[];
  covenants: string[];
  endpoints: Array<{ protocol: string; url: string }>;
  expiresAt: string;
  createdAt?: string;
  spiffeId?: string;
  did?: string;
  mtlsCertFingerprint?: string;
}

/** Canonical JSON: keys sorted recursively at every object level (parity with Rust). */
export function canonicalizeJson(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalizeJson);
  }
  if (value !== null && typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const ordered: Record<string, unknown> = {};
    for (const key of Object.keys(obj).sort()) {
      if (obj[key] !== undefined) {
        ordered[key] = canonicalizeJson(obj[key]);
      }
    }
    return ordered;
  }
  return value;
}

export function publicKeyFingerprint(publicKeyPem: string): string | null {
  try {
    const keyObj = createPublicKey({ key: publicKeyPem, format: "pem" });
    const spkiDer = keyObj.export({ type: "spki", format: "der" }) as Buffer;
    return createHash("sha256").update(spkiDer).digest("hex");
  } catch {
    return null;
  }
}

function normalizeHex(raw: string): string {
  return raw.trim().replace(/^0x/i, "").replace(/:/g, "").toLowerCase();
}

function isRevokedByAnchors(
  agentId: string,
  publicKeyPem: string,
  mtlsCertFingerprint: string | undefined,
  anchors: TrustAnchorStore | undefined,
): boolean {
  if (!anchors) return false;
  if (anchors.revokedAgentIds?.includes(agentId)) return true;
  const revokedFps = (anchors.revokedKeyFingerprints ?? []).map(normalizeHex);
  if (revokedFps.length > 0) {
    const keyFp = publicKeyFingerprint(publicKeyPem);
    if (keyFp && revokedFps.includes(keyFp)) return true;
    if (mtlsCertFingerprint && revokedFps.includes(normalizeHex(mtlsCertFingerprint))) {
      return true;
    }
  }
  return false;
}

function checkTrustAnchor(
  agentId: string,
  name: string,
  publicKeyPem: string,
  payload: string,
  issuerId: string | undefined,
  issuerSignature: string | undefined,
  options: IdentityVerifyOptions | undefined,
): boolean {
  const anchors = options?.trustAnchors;
  if (anchors?.pinnedAgentKeys) {
    const pinned = anchors.pinnedAgentKeys[agentId] ?? anchors.pinnedAgentKeys[name];
    if (pinned) {
      const actualFp = publicKeyFingerprint(publicKeyPem);
      const pinnedFp = publicKeyFingerprint(pinned);
      if (actualFp !== null && pinnedFp !== null && actualFp === pinnedFp) {
        return true;
      }
    }
  }
  if (anchors?.trustedIssuers && issuerId && issuerSignature) {
    const issuerPub = anchors.trustedIssuers[issuerId];
    if (issuerPub && AgentIdentityManager.verifyPayload(payload, issuerSignature, issuerPub)) {
      return true;
    }
  }
  return options?.allowSelfSigned === true;
}

export class AgentIdentityManager {
  static create(
    info: CreateIdentityInput,
    privateKey: string,
    issuer?: IssuerAttestation,
  ): AgentIdentity {
    const identity: AgentIdentity = {
      agentId: randomUUID(),
      name: info.name,
      version: info.version,
      operator: info.operator,
      description: info.description,
      capabilities: info.capabilities,
      covenants: info.covenants,
      endpoints: info.endpoints,
      publicKey: "",
      createdAt: info.createdAt ?? new Date().toISOString(),
      expiresAt: info.expiresAt,
      signature: "",
      ...(info.spiffeId ? { spiffeId: info.spiffeId } : {}),
      ...(info.did ? { did: info.did } : {}),
      ...(info.mtlsCertFingerprint ? { mtlsCertFingerprint: info.mtlsCertFingerprint } : {}),
    };

    try {
      const pubKey = createPublicKey({
        key: privateKey,
        format: "pem",
      } as Parameters<typeof createPublicKey>[0]);
      identity.publicKey = pubKey.export({ type: "spki", format: "pem" }) as string;
    } catch (err) {
      throw new Error(
        `Failed to derive public key from private key: ${err instanceof Error ? err.message : String(err)}`,
        { cause: err },
      );
    }

    if (issuer) {
      try {
        const issuerPub = createPublicKey({
          key: issuer.issuerPrivateKey,
          format: "pem",
        } as Parameters<typeof createPublicKey>[0]);
        identity.issuerId = issuer.issuerId;
        identity.issuerPublicKey = issuerPub.export({ type: "spki", format: "pem" }) as string;
      } catch (err) {
        throw new Error(
          `Failed to derive issuer public key: ${err instanceof Error ? err.message : String(err)}`,
          { cause: err },
        );
      }
    }

    const payload = AgentIdentityManager.serializeForSigning(identity);
    identity.signature = AgentIdentityManager.signPayload(payload, privateKey);
    if (issuer) {
      identity.issuerSignature = AgentIdentityManager.signPayload(payload, issuer.issuerPrivateKey);
    }
    return identity;
  }

  /**
   * Verify an AgentIdentity with DENY-on-miss trust-anchor enforcement, clock-skew bounds,
   * TTL bounds and revocation checks. Untrusted self-signed identities are rejected unless
   * `options.allowSelfSigned === true` is explicitly opted in for local fixtures.
   */
  static verify(identity: AgentIdentity, options?: IdentityVerifyOptions): boolean {
    if (!identity.signature || !identity.publicKey || !identity.agentId) return false;
    const nowMs = options?.nowMs ?? Date.now();
    if (AgentIdentityManager.isExpired(identity, nowMs)) return false;

    const createdMs = Date.parse(identity.createdAt);
    const expiresMs = Date.parse(identity.expiresAt);
    if (!Number.isFinite(createdMs) || !Number.isFinite(expiresMs)) return false;
    if (expiresMs <= createdMs) return false;

    const maxSkewMs = (options?.maxFutureSkewSeconds ?? DEFAULT_MAX_FUTURE_SKEW_SECONDS) * 1000;
    if (createdMs > nowMs + maxSkewMs) return false;

    const maxTtlMs = (options?.maxTtlSeconds ?? DEFAULT_MAX_TTL_SECONDS) * 1000;
    if (expiresMs - createdMs > maxTtlMs) return false;

    if (
      isRevokedByAnchors(
        identity.agentId,
        identity.publicKey,
        identity.mtlsCertFingerprint,
        options?.trustAnchors,
      )
    ) {
      return false;
    }

    const payload = AgentIdentityManager.serializeForSigning(identity);
    if (!AgentIdentityManager.verifyPayload(payload, identity.signature, identity.publicKey)) {
      return false;
    }

    return checkTrustAnchor(
      identity.agentId,
      identity.name,
      identity.publicKey,
      payload,
      identity.issuerId,
      identity.issuerSignature,
      options,
    );
  }

  static isExpired(
    identity: Pick<AgentIdentity, "expiresAt">,
    nowMs: number = Date.now(),
  ): boolean {
    const t = Date.parse(identity.expiresAt);
    if (!Number.isFinite(t)) return true;
    return t <= nowMs;
  }

  /**
   * Produce a CompactIdentity. When `privateKey` is provided, computes an independent
   * `compactSignature` over the compact fields (and optional `issuerSignature`) so
   * `verifyCompact()` can verify it standalone without the full AgentIdentity document.
   */
  static toCompact(
    identity: AgentIdentity,
    privateKey?: string,
    issuer?: IssuerAttestation,
  ): CompactIdentity {
    const compact: CompactIdentity = {
      agentId: identity.agentId,
      name: identity.name,
      publicKey: identity.publicKey,
      capabilities: identity.capabilities,
      expiresAt: identity.expiresAt,
      signature: identity.signature,
    };
    if (privateKey) {
      compact.createdAt = identity.createdAt;
      if (issuer) {
        compact.issuerId = issuer.issuerId;
      }
      const compactPayload = AgentIdentityManager.serializeCompactForSigning(compact);
      compact.compactSignature = AgentIdentityManager.signPayload(compactPayload, privateKey);
      if (issuer) {
        compact.issuerSignature = AgentIdentityManager.signPayload(
          compactPayload,
          issuer.issuerPrivateKey,
        );
      }
    }
    return compact;
  }

  /** Verify a CompactIdentity standalone (requires `compactSignature` + trust anchor). */
  static verifyCompact(compact: CompactIdentity, options?: IdentityVerifyOptions): boolean {
    if (!compact.compactSignature || !compact.publicKey || !compact.agentId) return false;
    const nowMs = options?.nowMs ?? Date.now();
    if (AgentIdentityManager.isExpired(compact, nowMs)) return false;

    if (compact.createdAt !== undefined) {
      const createdMs = Date.parse(compact.createdAt);
      const expiresMs = Date.parse(compact.expiresAt);
      if (!Number.isFinite(createdMs) || !Number.isFinite(expiresMs)) return false;
      if (expiresMs <= createdMs) return false;
      const maxSkewMs = (options?.maxFutureSkewSeconds ?? DEFAULT_MAX_FUTURE_SKEW_SECONDS) * 1000;
      if (createdMs > nowMs + maxSkewMs) return false;
      const maxTtlMs = (options?.maxTtlSeconds ?? DEFAULT_MAX_TTL_SECONDS) * 1000;
      if (expiresMs - createdMs > maxTtlMs) return false;
    }

    if (isRevokedByAnchors(compact.agentId, compact.publicKey, undefined, options?.trustAnchors)) {
      return false;
    }

    const payload = AgentIdentityManager.serializeCompactForSigning(compact);
    if (!AgentIdentityManager.verifyPayload(payload, compact.compactSignature, compact.publicKey)) {
      return false;
    }

    return checkTrustAnchor(
      compact.agentId,
      compact.name,
      compact.publicKey,
      payload,
      compact.issuerId,
      compact.issuerSignature,
      options,
    );
  }

  static generateKeyPair(): { publicKey: string; privateKey: string } {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519", {
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    return { publicKey, privateKey };
  }

  /** Ed25519 (null alg) first, then RSA/ECDSA sha256. No hash soft-signatures (C-1). */
  static signPayload(payload: string, privateKey: string): string {
    try {
      const sig = sign(null, Buffer.from(payload), {
        key: privateKey,
        format: "pem",
        type: "pkcs8",
      });
      return sig.toString("base64");
    } catch {
      try {
        const sig = sign("sha256", Buffer.from(payload), {
          key: privateKey,
          format: "pem",
          type: "pkcs8",
        });
        return sig.toString("base64");
      } catch (err) {
        throw new Error(
          `Identity signing failed (no soft hash fallback): ${err instanceof Error ? err.message : String(err)}`,
          { cause: err },
        );
      }
    }
  }

  static verifyPayload(
    payload: string,
    signatureB64: string,
    publicKeyPem: string,
  ): boolean {
    let sigBuf: Buffer;
    try {
      sigBuf = Buffer.from(signatureB64, "base64");
    } catch {
      return false;
    }
    if (sigBuf.length === 0) return false;

    try {
      return verify(
        null,
        Buffer.from(payload),
        { key: publicKeyPem, format: "pem", type: "spki" },
        sigBuf,
      );
    } catch {
      try {
        return verify(
          "sha256",
          Buffer.from(payload),
          { key: publicKeyPem, format: "pem", type: "spki" },
          sigBuf,
        );
      } catch {
        // DENY on miss: never accept bare hex hashes as valid (C-1 / C-4)
        return false;
      }
    }
  }

  static serializeForSigning(identity: AgentIdentity): string {
    const { signature: _s, issuerSignature: _is, ...fields } = identity;
    return JSON.stringify(canonicalizeJson(fields));
  }

  static serializeCompactForSigning(compact: CompactIdentity): string {
    const {
      signature: _s,
      compactSignature: _cs,
      issuerSignature: _is,
      ...fields
    } = compact;
    return JSON.stringify(canonicalizeJson(fields));
  }
}
