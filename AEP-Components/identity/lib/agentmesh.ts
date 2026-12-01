/**
 * Pure-TypeScript AgentMesh SDK backed by Node `node:crypto` (`X509Certificate`, Ed25519, SHA-256).
 * Zero external binaries. Byte-for-byte wire parity with Rust `aep-agentmesh`.
 */

import {
  X509Certificate,
  createHash,
  createPrivateKey,
  createPublicKey,
  sign,
  verify,
} from "node:crypto";
import { canonicalizeJson } from "./manager.js";
import type {
  DidDocument,
  PresentedCertificate,
  RevocationStore,
  SpiffeUriParts,
} from "./types.js";

export const DEFAULT_TRUST_DOMAIN = "aep.protocol.local";
export const W3C_DID_CONTEXT = "https://www.w3.org/ns/did/v1";
export const DEFAULT_DID_FUTURE_SKEW_SECS = 300;

const OID_CLIENT_AUTH_DER = Buffer.from([0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]);
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export function normalizeHex(raw: string): string {
  return raw.trim().replace(/^0x/i, "").replace(/:/g, "").toLowerCase();
}

/** Parse and validate `spiffe://<trust_domain>/<agent|dock>/<name>`. */
export function parseSpiffeUri(uri: string): SpiffeUriParts | null {
  if (!uri.startsWith("spiffe://")) return null;
  const rest = uri.slice("spiffe://".length);
  const parts = rest.split("/");
  if (parts.length !== 3) return null;
  const [trustDomain, kind, name] = parts;
  if (!trustDomain || !name) return null;
  if (kind !== "agent" && kind !== "dock") return null;
  const validLabel = /^[A-Za-z0-9._-]+$/;
  if (!validLabel.test(trustDomain) || !validLabel.test(name)) return null;
  return { raw: uri, trustDomain, kind, name };
}

export function expectedSpiffeUri(
  trustDomain: string,
  name: string,
  isServer: boolean = false,
): string {
  const kind = isServer ? "dock" : "agent";
  return `spiffe://${trustDomain}/${kind}/${name}`;
}

/** Split a concatenated PEM bundle into individual PEM certificate blocks. */
export function splitPemCerts(bundlePem: string): string[] {
  const out: string[] = [];
  let cur = "";
  let inBlock = false;
  for (const line of bundlePem.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed === "-----BEGIN CERTIFICATE-----") {
      cur = "";
      inBlock = true;
    }
    if (inBlock) {
      cur += `${line}\n`;
    }
    if (trimmed === "-----END CERTIFICATE-----" && inBlock) {
      out.push(cur);
      cur = "";
      inBlock = false;
    }
  }
  return out;
}

/** SHA-256 hex digest over the DER bytes of a certificate (parity with Rust `cert_fingerprint_der`). */
export function certFingerprintDer(certPemOrDer: string | Buffer): string {
  const x509 = new X509Certificate(certPemOrDer);
  return createHash("sha256").update(x509.raw).digest("hex");
}

function extractCommonName(subject: string): string | null {
  for (const line of subject.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed.startsWith("CN=")) {
      return trimmed.slice(3);
    }
  }
  return null;
}

function extractSpiffeSan(subjectAltName: string | undefined): string | undefined {
  if (!subjectAltName) return undefined;
  for (const entry of subjectAltName.split(",")) {
    const trimmed = entry.trim();
    if (trimmed.startsWith("URI:spiffe://")) {
      return trimmed.slice("URI:".length);
    }
  }
  return undefined;
}

/**
 * Parse a peer X.509 PEM/DER certificate into the canonical `PresentedCertificate`
 * shape matching Rust `aep_agentmesh::tls::presented_certificate`.
 */
export function parsePresentedCertificate(
  certPemOrDer: string | Buffer,
): PresentedCertificate {
  const x509 = new X509Certificate(certPemOrDer);
  const notBeforeUnix = Math.floor(Date.parse(x509.validFrom) / 1000);
  const notAfterUnix = Math.floor(Date.parse(x509.validTo) / 1000);
  const serialHex = normalizeHex(x509.serialNumber);
  const spiffeUri = extractSpiffeSan(x509.subjectAltName);
  const hasClientAuthEku = x509.raw.includes(OID_CLIENT_AUTH_DER);
  return {
    cert_fingerprint: createHash("sha256").update(x509.raw).digest("hex"),
    subject_cn: extractCommonName(x509.subject),
    not_before_unix: notBeforeUnix,
    not_after_unix: notAfterUnix,
    ...(spiffeUri ? { spiffe_uri: spiffeUri } : {}),
    serial_hex: serialHex,
    has_client_auth_eku: hasClientAuthEku,
  };
}

export function isRevokedInStore(
  store: RevocationStore | undefined,
  serialHex: string | undefined,
  certFingerprint: string | undefined,
): boolean {
  if (!store || !Array.isArray(store.entries)) return false;
  const normSerial = serialHex ? normalizeHex(serialHex) : "";
  const normFp = certFingerprint ? normalizeHex(certFingerprint) : "";
  return store.entries.some(
    (e) =>
      (normSerial !== "" && normalizeHex(e.serial_hex) === normSerial) ||
      (normFp !== "" && normalizeHex(e.cert_fingerprint) === normFp),
  );
}

export interface VerifyX509Options {
  nowUnix?: number;
  expectedSpiffeUri?: string;
  requireClientAuthEku?: boolean;
  revocations?: RevocationStore;
}

export interface VerifyX509Result {
  valid: boolean;
  presented?: PresentedCertificate;
  reason?: string;
}

/**
 * Verify a leaf X.509 PEM against a single CA or dual-root CA bundle PEM, checking
 * cryptographic issuer signature, validity window, EKU, SPIFFE URI SAN and revocations.
 */
export function verifyX509AgainstBundle(
  leafPem: string,
  caBundlePem: string,
  options: VerifyX509Options = {},
): VerifyX509Result {
  try {
    const leaf = new X509Certificate(leafPem);
    const presented = parsePresentedCertificate(leaf.raw);
    const nowUnix = options.nowUnix ?? Math.floor(Date.now() / 1000);

    if (nowUnix < presented.not_before_unix || nowUnix > presented.not_after_unix) {
      return { valid: false, presented, reason: "certificate expired or not yet valid" };
    }
    if (options.requireClientAuthEku !== false && !presented.has_client_auth_eku) {
      return { valid: false, presented, reason: "certificate missing ClientAuth EKU" };
    }
    if (options.expectedSpiffeUri && presented.spiffe_uri !== options.expectedSpiffeUri) {
      return {
        valid: false,
        presented,
        reason: `SPIFFE URI ${presented.spiffe_uri ?? "<none>"} does not match expected ${options.expectedSpiffeUri}`,
      };
    }
    if (isRevokedInStore(options.revocations, presented.serial_hex, presented.cert_fingerprint)) {
      return { valid: false, presented, reason: "certificate is revoked" };
    }

    const roots = splitPemCerts(caBundlePem);
    if (roots.length === 0) {
      return { valid: false, presented, reason: "CA bundle contains no certificates" };
    }
    let chained = false;
    for (const rootPem of roots) {
      try {
        const root = new X509Certificate(rootPem);
        const rootNb = Math.floor(Date.parse(root.validFrom) / 1000);
        const rootNa = Math.floor(Date.parse(root.validTo) / 1000);
        if (nowUnix < rootNb || nowUnix > rootNa) continue;
        if (root.ca && leaf.checkIssued(root) && leaf.verify(root.publicKey)) {
          chained = true;
          break;
        }
      } catch {
        continue;
      }
    }
    if (!chained) {
      return { valid: false, presented, reason: "certificate does not chain to any valid CA root" };
    }
    return { valid: true, presented };
  } catch (err) {
    return {
      valid: false,
      reason: `X.509 verification error: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

// ---------------------------------------------------------------------------
// W3C did:aep signing and verification (byte-for-byte parity with Rust did.rs)
// ---------------------------------------------------------------------------

/** Extract raw 32-byte Ed25519 public key hex from an SPKI PEM. */
export function ed25519RawPublicHexFromPem(publicKeyPem: string): string {
  const spki = createPublicKey({ key: publicKeyPem, format: "pem" }).export({
    type: "spki",
    format: "der",
  }) as Buffer;
  if (spki.length !== 44 || !spki.subarray(0, 12).equals(ED25519_SPKI_PREFIX)) {
    throw new Error("Expected Ed25519 SPKI public key");
  }
  return spki.subarray(12).toString("hex");
}

/** Build an Ed25519 SPKI KeyObject from raw 32-byte public key hex (matching Rust `ring`). */
export function ed25519KeyObjectFromRawHex(rawHex: string) {
  const raw = Buffer.from(normalizeHex(rawHex), "hex");
  if (raw.length !== 32) {
    throw new Error(`Expected 32-byte Ed25519 raw public key, got ${raw.length}`);
  }
  const spki = Buffer.concat([ED25519_SPKI_PREFIX, raw]);
  return createPublicKey({ key: spki, format: "der", type: "spki" });
}

export function serializeDidForSigning(doc: DidDocument): string {
  const { proof: _p, ...unsigned } = doc;
  // Match Rust `skip_serializing_if` conventions for empty optional fields.
  const copy: Record<string, unknown> = { ...unsigned };
  if (Array.isArray(copy.also_known_as) && copy.also_known_as.length === 0) {
    delete copy.also_known_as;
  }
  if (copy.mtls_cert_fingerprint === undefined || copy.mtls_cert_fingerprint === null) {
    delete copy.mtls_cert_fingerprint;
  }
  return JSON.stringify(canonicalizeJson(copy));
}

export function buildDidDocument(params: {
  agentId: string;
  publicKeyHex: string;
  capabilities: string[];
  serviceEndpoints?: string[];
  mtlsCertFingerprint?: string;
  trustDomain?: string;
  nowUnix?: number;
}): DidDocument {
  const now = params.nowUnix ?? Math.floor(Date.now() / 1000);
  const td = params.trustDomain ?? DEFAULT_TRUST_DOMAIN;
  const id = `did:aep:${params.agentId}`;
  const vmId = `${id}#key-1`;
  const pkHex = normalizeHex(params.publicKeyHex);
  return {
    "@context": [W3C_DID_CONTEXT],
    id,
    controller: id,
    also_known_as: [expectedSpiffeUri(td, params.agentId, false)],
    verification_key_hex: pkHex,
    verification_method: [
      {
        id: vmId,
        type: "Ed25519VerificationKey2020",
        controller: id,
        public_key_hex: pkHex,
      },
    ],
    authentication: [vmId],
    assertion_method: [vmId],
    capabilities: params.capabilities,
    service_endpoints: params.serviceEndpoints ?? [],
    ...(params.mtlsCertFingerprint ? { mtls_cert_fingerprint: params.mtlsCertFingerprint } : {}),
    created_at_unix: now,
    updated_at_unix: now,
    revoked: false,
  };
}

export function signDidDocumentEd25519(
  doc: DidDocument,
  agentPrivateKeyPem: string,
  issuer?: { issuerId: string; issuerPrivateKeyPem: string },
  nowUnix: number = Math.floor(Date.now() / 1000),
): DidDocument {
  const payload = serializeDidForSigning(doc);
  const keyObj = createPrivateKey({ key: agentPrivateKeyPem, format: "pem" });
  const sig = sign(null, Buffer.from(payload), keyObj).toString("base64");
  const proof: NonNullable<DidDocument["proof"]> = {
    type: "Ed25519Signature2020",
    algorithm: "ed25519",
    verification_method: doc.authentication[0] ?? `${doc.id}#key-1`,
    created_unix: nowUnix,
    signature_b64: sig,
  };
  if (issuer) {
    const ikey = createPrivateKey({ key: issuer.issuerPrivateKeyPem, format: "pem" });
    proof.issuer_id = issuer.issuerId;
    proof.issuer_signature_b64 = sign(null, Buffer.from(payload), ikey).toString("base64");
  }
  return {
    ...doc,
    proof,
  };
}

export interface DidTrustAnchorsTs {
  /** Map of DID or agentId -> raw 32-byte Ed25519 hex public key. */
  pinnedKeys?: Record<string, string>;
  /** Map of issuerId -> raw 32-byte Ed25519 hex public key. */
  trustedIssuers?: Record<string, string>;
  revokedDids?: string[];
}

export function verifyDidDocument(
  doc: DidDocument,
  anchors: DidTrustAnchorsTs,
  nowUnix: number = Math.floor(Date.now() / 1000),
): { valid: boolean; reason?: string } {
  if (!doc.id.startsWith("did:aep:")) {
    return { valid: false, reason: "invalid did:aep prefix" };
  }
  const rest = doc.id.slice("did:aep:".length);
  const agentId = rest.includes(":") ? rest.split(":").pop() ?? "" : rest;
  if (!agentId) return { valid: false, reason: "empty agent id in DID" };

  if (doc.revoked || anchors.revokedDids?.includes(doc.id)) {
    return { valid: false, reason: "DID is revoked/deactivated" };
  }
  if (doc.created_at_unix > nowUnix + DEFAULT_DID_FUTURE_SKEW_SECS) {
    return { valid: false, reason: "DID created_at_unix exceeds allowed future skew" };
  }
  if (!doc.proof) {
    return { valid: false, reason: "DID missing cryptographic proof" };
  }
  if (doc.proof.algorithm !== "ed25519") {
    return { valid: false, reason: `unsupported TypeScript DID proof algorithm ${doc.proof.algorithm}` };
  }

  try {
    const payload = Buffer.from(serializeDidForSigning(doc));
    const pubKeyObj = ed25519KeyObjectFromRawHex(doc.verification_key_hex);
    const sigBuf = Buffer.from(doc.proof.signature_b64, "base64");
    if (!verify(null, payload, pubKeyObj, sigBuf)) {
      return { valid: false, reason: "DID self-signature verification failed" };
    }

    const docHex = normalizeHex(doc.verification_key_hex);
    const pinnedHex = anchors.pinnedKeys?.[doc.id] ?? anchors.pinnedKeys?.[agentId];
    const pinnedMatch = pinnedHex !== undefined && normalizeHex(pinnedHex) === docHex;

    let issuerMatch = false;
    if (doc.proof.issuer_id && doc.proof.issuer_signature_b64) {
      const issuerHex = anchors.trustedIssuers?.[doc.proof.issuer_id];
      if (issuerHex) {
        const issuerKey = ed25519KeyObjectFromRawHex(issuerHex);
        const isigBuf = Buffer.from(doc.proof.issuer_signature_b64, "base64");
        issuerMatch = verify(null, payload, issuerKey, isigBuf);
      }
    }

    if (!pinnedMatch && !issuerMatch) {
      return { valid: false, reason: "DID rejected: no matching trust anchor (DENY on miss)" };
    }
    return { valid: true };
  } catch (err) {
    return {
      valid: false,
      reason: `DID verification error: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}
