import { createHash, timingSafeEqual } from "node:crypto";
import { RunspaceSdkError } from "./types.js";

export const HEADER_PAYMENT_REQUIRED = "PAYMENT-REQUIRED" as const;
export const HEADER_PAYMENT_SIGNATURE = "PAYMENT-SIGNATURE" as const;
export const HEADER_PAYMENT_RESPONSE = "PAYMENT-RESPONSE" as const;
export const HEADER_EXTENSION_RESPONSES = "EXTENSION-RESPONSES" as const;

export const MAX_X402_HEADER_BYTES = 16_384 as const;
export const MAX_PAYMENT_RESPONSE_HEADER_B64_BYTES = 2_048 as const;
export const MAX_AEP_KYA_REQUEST_JSON_BYTES = 512 as const;
export const MAX_AEP_WITNESS_RESPONSE_JSON_BYTES = 750 as const;
export const MAX_X402_JSON_DEPTH = 32 as const;
export const X402_VERSION_V2 = 2 as const;
export const AGENTMESH_IDENTITY_MODE_LOCAL_ISSUANCE = "local-issuance" as const;
export const AEP_EXTENSION_VERSION = "1" as const;

const HEX_SHA256_RE = /^[0-9a-f]{64}$/;
const VERIF_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const KEY_ID_RE = /^[A-Za-z0-9._:-]{1,64}$/;
const B64U_NO_PAD_RE = /^[A-Za-z0-9_-]{86}$/;
const POSITIVE_INT_RE = /^[0-9]+$/;

export interface X402Resource {
  readonly url: string;
  readonly description: string;
  readonly mimeType: string;
  readonly serviceName?: string;
  readonly tags?: readonly string[];
  readonly iconUrl?: string;
}

export interface X402Accept {
  readonly scheme: string;
  readonly network: string;
  readonly amount: string;
  readonly asset: string;
  readonly payTo: string;
  readonly maxTimeoutSeconds: number;
  readonly extra: Readonly<Record<string, unknown>>;
}

export interface X402PaymentRequired {
  readonly x402Version: 2;
  readonly error: string;
  readonly resource: X402Resource;
  readonly accepts: readonly X402Accept[];
  readonly extensions: Readonly<Record<string, unknown>>;
}

export interface X402PaymentResponse {
  readonly success: boolean;
  readonly transaction: string;
  readonly network: string;
  readonly payer: string;
  readonly errorReason?: string;
  readonly extensions: Readonly<Record<string, unknown>>;
}

export interface AepKyaRequestExtension {
  readonly version: "1";
  readonly identity_mode: "local-issuance";
  readonly spiffe_id: string;
  readonly cert_sha256: string;
  readonly did?: string;
  readonly capsule_hash: string;
}

export interface AepWitnessResponseExtension {
  readonly version: "1";
  readonly verif_id: string;
  readonly helical_turn: number;
  readonly merkle_root: string;
  readonly witness_sha256: string;
  readonly key_id: string;
  readonly ed25519_sig_b64u: string;
  readonly witness_uri: string;
}

export type AepExtension =
  | { readonly kind: "kya_request"; readonly value: AepKyaRequestExtension }
  | { readonly kind: "witness_response"; readonly value: AepWitnessResponseExtension };

function invalidReq(msg: string): RunspaceSdkError {
  return new RunspaceSdkError("aep.runspace.invalid_request", msg, 400);
}

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return typeof val === "object" && val !== null && !Array.isArray(val);
}

function hasControlOrSpace(s: string): boolean {
  for (let i = 0; i < s.length; i += 1) {
    const code = s.charCodeAt(i);
    if (code <= 0x20 || code >= 0x7f) return true;
  }
  return false;
}

function rejectEmbeddedX509Chain(raw: string): void {
  const upper = raw.toUpperCase();
  if (
    upper.includes("-----BEGIN") ||
    upper.includes("-----END") ||
    upper.includes("CERTIFICATE") ||
    upper.includes("PRIVATE KEY") ||
    (raw.includes("MII") && raw.length >= 128)
  ) {
    throw invalidReq("raw X.509 PEM/DER chains are prohibited inside extensions.aep headers");
  }
}

function assertValidVerifId(verifId: string): void {
  if (
    !VERIF_ID_RE.test(verifId) ||
    verifId.includes("..") ||
    verifId.includes("::") ||
    verifId.endsWith(".") ||
    verifId.endsWith(":")
  ) {
    throw invalidReq("verif_id contains forbidden traversal or path characters");
  }
}

function assertValidWitnessUri(uri: string, expectedVerifId: string): void {
  assertValidVerifId(expectedVerifId);
  if (
    !uri.startsWith("https://") ||
    uri.length > 256 ||
    uri.includes("..") ||
    uri.includes("%") ||
    uri.includes("\\") ||
    uri.includes("?") ||
    uri.includes("#") ||
    hasControlOrSpace(uri)
  ) {
    throw invalidReq("witness_uri must be a bounded https:// URI without traversal or encoding");
  }
  const suffix = `/v1/witnesses/${expectedVerifId}`;
  if (!uri.endsWith(suffix)) {
    throw invalidReq(`witness_uri must end with '${suffix}'`);
  }
}

export function getHeaderCaseInsensitive(
  headers: Readonly<Record<string, string>> | undefined,
  name: string,
): string | undefined {
  if (!headers) return undefined;
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) {
      return v;
    }
  }
  return undefined;
}

/** Linear zero-recursion JSON nesting depth scanner run prior to JSON.parse. */
export function checkJsonDepth(bytes: Uint8Array, maxDepth: number = MAX_X402_JSON_DEPTH): number {
  if (maxDepth <= 0) {
    throw invalidReq("JSON depth cap exceeded");
  }
  let depth = 0;
  let peak = 0;
  let i = 0;
  while (i < bytes.length) {
    const b = bytes[i];
    if (b === 0x22) {
      i += 1;
      while (i < bytes.length) {
        const cur = bytes[i];
        if (cur === 0x5c) {
          i += 2;
          continue;
        }
        if (cur === 0x22) {
          break;
        }
        i += 1;
      }
      if (i >= bytes.length) {
        throw invalidReq("unterminated JSON string literal");
      }
    } else if (b === 0x7b || b === 0x5b) {
      depth += 1;
      if (depth > maxDepth) {
        throw invalidReq(`JSON nesting depth exceeded ${maxDepth}`);
      }
      if (depth > peak) peak = depth;
    } else if (b === 0x7d || b === 0x5d) {
      if (depth === 0) {
        throw invalidReq("unmatched JSON closing delimiter");
      }
      depth -= 1;
    }
    i += 1;
  }
  if (depth !== 0) {
    throw invalidReq("unclosed JSON container");
  }
  return peak;
}

function decodeBase64JsonBounded(rawB64: string, maxHeaderBytes: number): unknown {
  const trimmed = rawB64.trim();
  if (trimmed.length === 0) {
    throw invalidReq("empty Base64 x402 header");
  }
  if (trimmed.length > maxHeaderBytes) {
    throw invalidReq(`x402 header length ${trimmed.length} exceeds ${maxHeaderBytes} byte cap`);
  }
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(trimmed) || trimmed.length % 4 !== 0) {
    throw invalidReq("invalid Base64 header encoding");
  }
  const decoded = Buffer.from(trimmed, "base64");
  if (decoded.byteLength > maxHeaderBytes) {
    throw invalidReq(
      `decoded x402 JSON ${decoded.byteLength} bytes exceeds ${maxHeaderBytes} byte cap`,
    );
  }
  checkJsonDepth(decoded, MAX_X402_JSON_DEPTH);
  try {
    return JSON.parse(decoded.toString("utf8")) as unknown;
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw invalidReq(`invalid x402 JSON: ${detail}`);
  }
}

export function parseAepKyaRequest(value: unknown): AepKyaRequestExtension {
  if (!isPlainRecord(value)) {
    throw invalidReq("extensions.aep KYA request must be a JSON object");
  }
  const rawJson = JSON.stringify(value);
  rejectEmbeddedX509Chain(rawJson);
  if (Buffer.byteLength(rawJson, "utf8") > MAX_AEP_KYA_REQUEST_JSON_BYTES) {
    throw invalidReq(
      `extensions.aep KYA request exceeds ${MAX_AEP_KYA_REQUEST_JSON_BYTES} byte cap`,
    );
  }
  const allowedKeys = new Set([
    "version",
    "identity_mode",
    "spiffe_id",
    "cert_sha256",
    "did",
    "capsule_hash",
  ]);
  for (const key of Object.keys(value)) {
    if (!allowedKeys.has(key)) {
      throw invalidReq(`unknown field '${key}' in extensions.aep KYA request`);
    }
  }
  if (value["version"] !== AEP_EXTENSION_VERSION) {
    throw invalidReq(`unsupported extensions.aep version '${String(value["version"])}'`);
  }
  if (value["identity_mode"] !== AGENTMESH_IDENTITY_MODE_LOCAL_ISSUANCE) {
    throw invalidReq(
      `extensions.aep.identity_mode must be '${AGENTMESH_IDENTITY_MODE_LOCAL_ISSUANCE}'`,
    );
  }
  const spiffeId = value["spiffe_id"];
  if (
    typeof spiffeId !== "string" ||
    !spiffeId.startsWith("spiffe://") ||
    spiffeId.length > 256 ||
    hasControlOrSpace(spiffeId)
  ) {
    throw invalidReq("extensions.aep.spiffe_id must be a bounded spiffe:// URI");
  }
  const certSha256 = value["cert_sha256"];
  if (typeof certSha256 !== "string" || !HEX_SHA256_RE.test(certSha256)) {
    throw invalidReq("extensions.aep.cert_sha256 must be 64 lowercase hex chars");
  }
  const capsuleHash = value["capsule_hash"];
  if (typeof capsuleHash !== "string" || !HEX_SHA256_RE.test(capsuleHash)) {
    throw invalidReq("extensions.aep.capsule_hash must be 64 lowercase hex chars");
  }
  const didVal = value["did"];
  if (didVal !== undefined) {
    if (
      typeof didVal !== "string" ||
      !didVal.startsWith("did:aep:") ||
      didVal.length > 160 ||
      hasControlOrSpace(didVal)
    ) {
      throw invalidReq("extensions.aep.did must be a bounded did:aep: identifier");
    }
    return {
      version: "1",
      identity_mode: "local-issuance",
      spiffe_id: spiffeId,
      cert_sha256: certSha256,
      did: didVal,
      capsule_hash: capsuleHash,
    };
  }
  return {
    version: "1",
    identity_mode: "local-issuance",
    spiffe_id: spiffeId,
    cert_sha256: certSha256,
    capsule_hash: capsuleHash,
  };
}

export function parseAepWitnessResponse(value: unknown): AepWitnessResponseExtension {
  if (!isPlainRecord(value)) {
    throw invalidReq("extensions.aep witness response must be a JSON object");
  }
  const rawJson = JSON.stringify(value);
  if (Buffer.byteLength(rawJson, "utf8") >= MAX_AEP_WITNESS_RESPONSE_JSON_BYTES) {
    throw invalidReq(
      `extensions.aep witness response must stay < ${MAX_AEP_WITNESS_RESPONSE_JSON_BYTES} bytes`,
    );
  }
  const allowedKeys = new Set([
    "version",
    "verif_id",
    "helical_turn",
    "merkle_root",
    "witness_sha256",
    "key_id",
    "ed25519_sig_b64u",
    "witness_uri",
  ]);
  for (const key of Object.keys(value)) {
    if (!allowedKeys.has(key)) {
      throw invalidReq(`unknown field '${key}' in extensions.aep witness response`);
    }
  }
  if (value["version"] !== AEP_EXTENSION_VERSION) {
    throw invalidReq(`unsupported extensions.aep witness version '${String(value["version"])}'`);
  }
  const verifId = value["verif_id"];
  if (typeof verifId !== "string") {
    throw invalidReq("extensions.aep.verif_id must be a string");
  }
  assertValidVerifId(verifId);
  const helicalTurn = value["helical_turn"];
  if (typeof helicalTurn !== "number" || !Number.isSafeInteger(helicalTurn) || helicalTurn < 0) {
    throw invalidReq("extensions.aep.helical_turn must be a non-negative safe integer");
  }
  const merkleRoot = value["merkle_root"];
  if (typeof merkleRoot !== "string" || !HEX_SHA256_RE.test(merkleRoot)) {
    throw invalidReq("extensions.aep.merkle_root must be 64 lowercase hex chars");
  }
  const witnessSha256 = value["witness_sha256"];
  if (typeof witnessSha256 !== "string" || !HEX_SHA256_RE.test(witnessSha256)) {
    throw invalidReq("extensions.aep.witness_sha256 must be 64 lowercase hex chars");
  }
  const keyId = value["key_id"];
  if (typeof keyId !== "string" || !KEY_ID_RE.test(keyId)) {
    throw invalidReq("extensions.aep.key_id must be 1..=64 safe ASCII chars");
  }
  const sigB64u = value["ed25519_sig_b64u"];
  if (typeof sigB64u !== "string" || !B64U_NO_PAD_RE.test(sigB64u)) {
    throw invalidReq("extensions.aep.ed25519_sig_b64u must be 86-char Base64URL-no-pad");
  }
  const sigBytes = Buffer.from(sigB64u, "base64url");
  if (sigBytes.byteLength !== 64 || sigBytes.every((b) => b === 0)) {
    throw invalidReq("extensions.aep.ed25519_sig_b64u must decode to 64 non-zero Ed25519 bytes");
  }
  const witnessUri = value["witness_uri"];
  if (typeof witnessUri !== "string") {
    throw invalidReq("extensions.aep.witness_uri must be a string");
  }
  assertValidWitnessUri(witnessUri, verifId);
  return {
    version: "1",
    verif_id: verifId,
    helical_turn: helicalTurn,
    merkle_root: merkleRoot,
    witness_sha256: witnessSha256,
    key_id: keyId,
    ed25519_sig_b64u: sigB64u,
    witness_uri: witnessUri,
  };
}

export function parseAepExtension(value: unknown): AepExtension {
  if (!isPlainRecord(value)) {
    throw invalidReq("extensions.aep must be a JSON object");
  }
  if ("spiffe_id" in value || "identity_mode" in value) {
    return { kind: "kya_request", value: parseAepKyaRequest(value) };
  }
  if ("verif_id" in value || "witness_sha256" in value) {
    return { kind: "witness_response", value: parseAepWitnessResponse(value) };
  }
  throw invalidReq("unrecognized extensions.aep payload shape");
}

export function parsePaymentRequiredHeader(rawB64: string): X402PaymentRequired {
  const parsed = decodeBase64JsonBounded(rawB64, MAX_X402_HEADER_BYTES);
  if (!isPlainRecord(parsed)) {
    throw invalidReq("PAYMENT-REQUIRED payload must be a JSON object");
  }
  if (parsed["x402Version"] !== X402_VERSION_V2) {
    throw invalidReq(`unsupported x402Version ${String(parsed["x402Version"])} (expected 2)`);
  }
  const resRaw = parsed["resource"];
  if (!isPlainRecord(resRaw) || typeof resRaw["url"] !== "string" || !resRaw["url"].trim()) {
    throw invalidReq("PAYMENT-REQUIRED resource.url must be non-empty");
  }
  const acceptsRaw = parsed["accepts"];
  if (!Array.isArray(acceptsRaw) || acceptsRaw.length === 0) {
    throw invalidReq("PAYMENT-REQUIRED accepts array must be non-empty");
  }
  const accepts: X402Accept[] = acceptsRaw.map((entry) => {
    if (!isPlainRecord(entry)) {
      throw invalidReq("PAYMENT-REQUIRED accepts entry must be an object");
    }
    const rawAmount = entry["amount"];
    const amount =
      typeof rawAmount === "string"
        ? rawAmount.trim()
        : typeof rawAmount === "number"
          ? String(rawAmount)
          : "";
    if (!POSITIVE_INT_RE.test(amount) || BigInt(amount) <= 0n) {
      throw invalidReq(`accept.amount '${amount}' must be a positive decimal integer`);
    }
    const scheme = entry["scheme"];
    const network = entry["network"];
    const asset = entry["asset"];
    const payTo = entry["payTo"];
    const maxTimeoutSeconds = entry["maxTimeoutSeconds"];
    if (
      typeof scheme !== "string" ||
      typeof network !== "string" ||
      typeof asset !== "string" ||
      typeof payTo !== "string" ||
      typeof maxTimeoutSeconds !== "number"
    ) {
      throw invalidReq("PAYMENT-REQUIRED accepts entry missing required fields");
    }
    return {
      scheme,
      network,
      amount,
      asset,
      payTo,
      maxTimeoutSeconds,
      extra: isPlainRecord(entry["extra"]) ? entry["extra"] : {},
    };
  });
  const resource: X402Resource = {
    url: resRaw["url"],
    description: typeof resRaw["description"] === "string" ? resRaw["description"] : "",
    mimeType: typeof resRaw["mimeType"] === "string" ? resRaw["mimeType"] : "",
    ...(typeof resRaw["serviceName"] === "string" ? { serviceName: resRaw["serviceName"] } : {}),
    ...(Array.isArray(resRaw["tags"]) ? { tags: resRaw["tags"].map(String) } : {}),
    ...(typeof resRaw["iconUrl"] === "string" ? { iconUrl: resRaw["iconUrl"] } : {}),
  };
  return {
    x402Version: 2,
    error: typeof parsed["error"] === "string" ? parsed["error"] : "",
    resource,
    accepts,
    extensions: isPlainRecord(parsed["extensions"]) ? parsed["extensions"] : {},
  };
}

export function parsePaymentResponseHeader(rawB64: string): X402PaymentResponse {
  const trimmed = rawB64.trim();
  const parsed = decodeBase64JsonBounded(trimmed, MAX_X402_HEADER_BYTES);
  if (!isPlainRecord(parsed) || typeof parsed["success"] !== "boolean") {
    throw invalidReq("PAYMENT-RESPONSE payload must be an object with boolean success");
  }
  const extensions = isPlainRecord(parsed["extensions"]) ? parsed["extensions"] : {};
  if ("aep" in extensions) {
    if (trimmed.length > MAX_PAYMENT_RESPONSE_HEADER_B64_BYTES) {
      throw invalidReq(
        `compact PAYMENT-RESPONSE header ${trimmed.length} bytes exceeds ${MAX_PAYMENT_RESPONSE_HEADER_B64_BYTES} byte cap`,
      );
    }
    parseAepWitnessResponse(extensions["aep"]);
  }
  return {
    success: parsed["success"],
    transaction: typeof parsed["transaction"] === "string" ? parsed["transaction"] : "",
    network: typeof parsed["network"] === "string" ? parsed["network"] : "",
    payer: typeof parsed["payer"] === "string" ? parsed["payer"] : "",
    ...(typeof parsed["errorReason"] === "string" ? { errorReason: parsed["errorReason"] } : {}),
    extensions,
  };
}

export function encodePaymentRequiredHeader(env: X402PaymentRequired): string {
  const b64 = Buffer.from(JSON.stringify(env), "utf8").toString("base64");
  if (b64.length > MAX_X402_HEADER_BYTES) {
    throw invalidReq(`PAYMENT-REQUIRED header exceeds ${MAX_X402_HEADER_BYTES} byte cap`);
  }
  return b64;
}

export function encodePaymentResponseHeader(env: X402PaymentResponse): string {
  const hasAep = "aep" in env.extensions;
  if (hasAep) {
    parseAepWitnessResponse(env.extensions["aep"]);
  }
  const cap = hasAep ? MAX_PAYMENT_RESPONSE_HEADER_B64_BYTES : MAX_X402_HEADER_BYTES;
  const b64 = Buffer.from(JSON.stringify(env), "utf8").toString("base64");
  if (b64.length > cap) {
    throw invalidReq(`PAYMENT-RESPONSE header ${b64.length} bytes exceeds ${cap} byte cap`);
  }
  return b64;
}

export function verifyDetachedWitnessSha256(
  witness: AepWitnessResponseExtension,
  bodyBytes: Uint8Array | string,
): void {
  const buf = typeof bodyBytes === "string" ? Buffer.from(bodyBytes, "utf8") : Buffer.from(bodyBytes);
  const computed = Buffer.from(createHash("sha256").update(buf).digest("hex"), "ascii");
  const expected = Buffer.from(witness.witness_sha256, "ascii");
  if (computed.length !== expected.length || !timingSafeEqual(computed, expected)) {
    throw new RunspaceSdkError(
      "aep.runspace.receipt_invalid",
      "detached witness body SHA-256 mismatch against extensions.aep.witness_sha256",
      400,
    );
  }
}
