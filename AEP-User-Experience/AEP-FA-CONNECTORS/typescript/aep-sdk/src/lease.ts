import {
  createHash,
  createPublicKey,
  type KeyObject,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
} from "node:crypto";
import { type DockedLeaseInfo, RunspaceSdkError } from "./types.js";

export const LEASE_CANONICAL_DOMAIN = Buffer.from("aep.cartridge.lease.v2\0", "utf8");
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const SESSION_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;
const HEX_RE = /^[0-9a-fA-F]+$/;

export function assertValidSessionId(sessionId: string): void {
  if (sessionId === "." || sessionId === ".." || !SESSION_ID_RE.test(sessionId)) {
    throw new RunspaceSdkError(
      "aep.runspace.invalid_request",
      "session_id must match ^[A-Za-z0-9._-]{1,128}$ and must not be '.' or '..'",
    );
  }
}

function encodeLenPrefixed(value: string): Buffer {
  const payload = Buffer.from(value, "utf8");
  const len = Buffer.alloc(4);
  len.writeUInt32BE(payload.length, 0);
  return Buffer.concat([len, payload]);
}

function assertSafeInteger(value: number, label: string): void {
  if (!Number.isSafeInteger(value)) {
    throw RunspaceSdkError.entitlementRequired(`${label} must be a safe integer`);
  }
}

export function canonicalLeaseBytes(
  lease: Omit<DockedLeaseInfo, "biscuit_seal_sha256" | "biscuit_signature_hex">,
): Buffer {
  assertSafeInteger(lease.seat_slot, "seat_slot");
  assertSafeInteger(lease.max_active_nodes, "max_active_nodes");
  assertSafeInteger(lease.not_before_unix, "not_before_unix");
  assertSafeInteger(lease.not_after_unix, "not_after_unix");
  assertSafeInteger(lease.forensic_table_bytes, "forensic_table_bytes");
  if (lease.seat_slot < 0 || lease.max_active_nodes < 0 || lease.forensic_table_bytes < 0) {
    throw RunspaceSdkError.entitlementRequired("lease numeric fields must be non-negative");
  }
  const fixed = Buffer.alloc(33);
  fixed.writeUInt32BE(lease.seat_slot, 0);
  fixed.writeUInt32BE(lease.max_active_nodes, 4);
  fixed.writeBigInt64BE(BigInt(lease.not_before_unix), 8);
  fixed.writeBigInt64BE(BigInt(lease.not_after_unix), 16);
  fixed.writeUInt8(lease.revoked ? 1 : 0, 24);
  fixed.writeBigUInt64BE(BigInt(lease.forensic_table_bytes), 25);
  return Buffer.concat([
    LEASE_CANONICAL_DOMAIN,
    encodeLenPrefixed(lease.sku_id),
    encodeLenPrefixed(lease.licence_id),
    encodeLenPrefixed(lease.node_did),
    fixed,
  ]);
}

export function computeLeaseSealSha256(
  lease: Omit<DockedLeaseInfo, "biscuit_seal_sha256" | "biscuit_signature_hex">,
): string {
  return createHash("sha256").update(canonicalLeaseBytes(lease)).digest("hex");
}

export function signLeaseEd25519(
  lease: Omit<DockedLeaseInfo, "biscuit_seal_sha256" | "biscuit_signature_hex">,
  privateKey: KeyObject,
): DockedLeaseInfo {
  const canon = canonicalLeaseBytes(lease);
  const seal = createHash("sha256").update(canon).digest("hex");
  const sig = cryptoSign(null, canon, privateKey).toString("hex");
  return {
    ...lease,
    biscuit_seal_sha256: seal,
    biscuit_signature_hex: sig,
  };
}

function decodeHexExact(raw: string, expectedBytes: number): Buffer | null {
  const clean = raw.trim();
  if (clean.length !== expectedBytes * 2 || !HEX_RE.test(clean)) {
    return null;
  }
  return Buffer.from(clean, "hex");
}

export function verifyLeaseSignature(
  lease: DockedLeaseInfo,
  trustedIssuerPublicKeysHex: readonly string[],
): void {
  if (trustedIssuerPublicKeysHex.length === 0) {
    throw RunspaceSdkError.entitlementRequired("no trusted Biscuit issuer public keys configured");
  }
  const presentedSeal = decodeHexExact(lease.biscuit_seal_sha256, 32);
  if (presentedSeal === null) {
    throw RunspaceSdkError.entitlementRequired("invalid Biscuit seal digest");
  }
  const canon = canonicalLeaseBytes(lease);
  const expectedSeal = createHash("sha256").update(canon).digest();
  if (!timingSafeEqual(presentedSeal, expectedSeal)) {
    throw RunspaceSdkError.entitlementRequired("Biscuit seal SHA-256 mismatch");
  }
  const sigBytes = decodeHexExact(lease.biscuit_signature_hex ?? "", 64);
  if (sigBytes === null) {
    throw RunspaceSdkError.entitlementRequired(
      "missing or invalid 64-byte Ed25519 Biscuit signature",
    );
  }
  for (const pkHex of trustedIssuerPublicKeysHex) {
    const rawPk = decodeHexExact(pkHex, 32);
    if (rawPk === null) continue;
    try {
      const pubKey = createPublicKey({
        key: Buffer.concat([ED25519_SPKI_PREFIX, rawPk]),
        format: "der",
        type: "spki",
      });
      if (cryptoVerify(null, canon, pubKey, sigBytes)) {
        return;
      }
    } catch {
      continue;
    }
  }
  throw RunspaceSdkError.entitlementRequired(
    "Biscuit Ed25519 signature did not verify against any trusted issuer key",
  );
}
