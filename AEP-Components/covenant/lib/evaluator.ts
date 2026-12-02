import { createPublicKey, verify as cryptoVerify } from "node:crypto";
import type { CovenantSpec, CovenantRule, Condition } from "./types.js";

export interface CovenantContext {
  action: string;
  input: Record<string, unknown>;
  [key: string]: unknown;
}

export interface CovenantAdmitWall {
  id: string;
  closed: boolean;
  reason: string;
}

export interface CovenantResult {
  allowed: boolean;
  reason: string;
  matchedRule?: CovenantRule;
  /** Soft forbid matched on an otherwise permitted action: allow with warning */
  softWarning?: string;
  /** All soft forbid warnings collected on this pass */
  softWarnings?: string[];
  /** Collect-all closed walls from the covenant pass */
  closedWalls?: CovenantAdmitWall[];
}

const MAX_REGEX_PATTERN_LEN = 128;

/** Guard against catastrophic backtracking / ReDoS patterns in `matches` conditions. */
export function isSafeRegexPattern(pattern: string): boolean {
  if (pattern.length === 0 || pattern.length > MAX_REGEX_PATTERN_LEN) return false;
  // Reject nested quantifiers such as (a+)+, (a*)*, (\w+){2,}, (a|aa)+
  if (/\([^)]*[+*?][^)]*\)\s*[+*{]/.test(pattern)) return false;
  if (/([+*])\s*[+*?]/.test(pattern)) return false;
  return true;
}

/** Canonical rule bytes for signature verification. */
export function covenantCanonicalPayload(covenant: CovenantSpec): Buffer {
  return Buffer.from(
    JSON.stringify({
      name: covenant.name,
      rules: covenant.rules,
    }),
  );
}

export interface CovenantVerifyOptions {
  /** Trusted PEM public keys authorized to sign covenants. */
  trustedPublicKeys?: readonly string[];
  /**
   * Explicitly permit verifying against the embedded `covenant.signingPublicKey`
   * without a trust store. Defaults to false (DENY on miss).
   */
  allowSelfSigned?: boolean;
}

function normalizeSpkiPem(pem: string): string | null {
  try {
    return createPublicKey(pem.trim()).export({ type: "spki", format: "pem" }).toString().trim();
  } catch {
    return null;
  }
}

export function verifyCovenantSignature(
  covenant: CovenantSpec,
  options?: CovenantVerifyOptions,
): boolean {
  const pem = String(covenant.signingPublicKey ?? "").trim();
  const sigB64 = String(covenant.signature ?? "").trim();
  if (!pem || !sigB64) return false;

  const normalizedKey = normalizeSpkiPem(pem);
  if (!normalizedKey) return false;

  const trusted = options?.trustedPublicKeys?.filter((k) => Boolean(k && k.trim())) ?? [];
  if (trusted.length > 0) {
    const trustedMatch = trusted.some((candidate) => normalizeSpkiPem(candidate) === normalizedKey);
    if (!trustedMatch) return false;
  } else if (options?.allowSelfSigned !== true) {
    // DENY on miss: never trust an unanchored embedded signingPublicKey by default.
    return false;
  }

  try {
    const key = createPublicKey(normalizedKey);
    const sig = Buffer.from(sigB64, "base64");
    if (sig.length === 0) return false;
    const payload = covenantCanonicalPayload(covenant);
    try {
      if (cryptoVerify(null, payload, key, sig)) return true;
    } catch {
      /* try sha256 */
    }
    return cryptoVerify("sha256", payload, key, sig);
  } catch {
    return false;
  }
}

function covenantWallPrefix(covenant: CovenantSpec): string {
  const clean = String(covenant.name || "unnamed").trim();
  return `covenant:${clean}`;
}

function checkSignatureWall(
  covenant: CovenantSpec,
  options?: CovenantVerifyOptions,
): CovenantAdmitWall {
  const id = `${covenantWallPrefix(covenant)}:signature`;
  const hasSig = Boolean(String(covenant.signature ?? "").trim());
  const hasKey = Boolean(String(covenant.signingPublicKey ?? "").trim());
  if (covenant.requireSignature) {
    if (!hasSig || !hasKey) {
      return {
        id,
        closed: true,
        reason: "Covenant signature required but missing signature or signingPublicKey",
      };
    }
    if (!verifyCovenantSignature(covenant, options)) {
      return {
        id,
        closed: true,
        reason: "Covenant signature verification failed",
      };
    }
    return { id, closed: false, reason: "" };
  }
  // DENY on miss when signature metadata is half-populated (one field present without the other).
  if (hasSig !== hasKey) {
    return {
      id,
      closed: true,
      reason: "Covenant signature metadata incomplete; both signature and signingPublicKey are required",
    };
  }
  if (hasSig && hasKey && !verifyCovenantSignature(covenant, options)) {
    return {
      id,
      closed: true,
      reason: "Covenant signature present but invalid",
    };
  }
  return { id, closed: false, reason: "" };
}

/**
 * Compile every covenant rule (signature, require, hard forbid, permit) into collect-all
 * Admit walls without short-circuiting. Soft forbids record warnings and never grant allow
 * or bypass subsequent hard forbids or missing permits.
 */
export function compileCovenantWalls(
  covenant: CovenantSpec,
  ctx: CovenantContext,
  options?: CovenantVerifyOptions,
): CovenantAdmitWall[] {
  const prefix = covenantWallPrefix(covenant);
  const walls: CovenantAdmitWall[] = [];

  walls.push(checkSignatureWall(covenant, options));

  for (const rule of covenant.rules) {
    if (rule.type !== "require") continue;
    for (const cond of rule.conditions) {
      // Governed context only: never allow untrusted action input to satisfy require rules.
      const rawVal = readGovernedContextField(ctx, cond.field);
      const ok = evaluateCondition(cond, rawVal, false);
      const id = `${prefix}:require:${cond.field}`;
      if (ok) {
        walls.push({ id, closed: false, reason: "" });
      } else {
        const expected = Array.isArray(cond.value) ? cond.value.join(", ") : cond.value;
        walls.push({
          id,
          closed: true,
          reason: `Requirement not met: ${cond.field} ${cond.operator} "${expected}" (actual: "${rawVal ?? ""}")`,
        });
      }
    }
  }

  for (const rule of covenant.rules) {
    if (rule.type !== "forbid") continue;
    if (!actionMatches(rule.action, ctx.action)) continue;
    const matched =
      rule.conditions.length === 0 ||
      rule.conditions.every((cond) => evaluateCondition(cond, readField(ctx, cond.field, false), true));
    if (!matched) continue;
    if (rule.severity === "soft") {
      walls.push({ id: `${prefix}:forbid_soft:${rule.action}`, closed: false, reason: "" });
    } else {
      const suffix = rule.conditions.length === 0 ? "" : " (conditions matched)";
      walls.push({
        id: `${prefix}:forbid:${rule.action}`,
        closed: true,
        reason: `Forbidden by covenant: ${rule.action}${suffix}`,
      });
    }
  }

  let hasPermitForAction = false;
  let permitted = false;
  for (const rule of covenant.rules) {
    if (rule.type !== "permit") continue;
    if (!actionMatches(rule.action, ctx.action)) continue;
    hasPermitForAction = true;
    const ok =
      rule.conditions.length === 0 ||
      rule.conditions.every((cond) => evaluateCondition(cond, readField(ctx, cond.field, false), false));
    if (ok) {
      permitted = true;
    }
  }

  const permitId = `${prefix}:permit:${ctx.action}`;
  if (permitted) {
    walls.push({ id: permitId, closed: false, reason: "" });
  } else if (hasPermitForAction) {
    walls.push({
      id: permitId,
      closed: true,
      reason: `No permit conditions matched for action: ${ctx.action}`,
    });
  } else {
    walls.push({
      id: permitId,
      closed: true,
      reason: `Default deny: no covenant rule matches action "${ctx.action}"`,
    });
  }

  return walls;
}

export function evaluateCovenant(
  covenant: CovenantSpec,
  ctx: CovenantContext,
  options?: CovenantVerifyOptions,
): CovenantResult {
  const walls = compileCovenantWalls(covenant, ctx, options);
  const closedWalls = walls.filter((w) => w.closed);

  // Collect soft warnings separately; they never override hard forbids or missing permits.
  const softWarnings: string[] = [];
  for (const rule of covenant.rules) {
    if (rule.type !== "forbid" || rule.severity !== "soft") continue;
    if (!actionMatches(rule.action, ctx.action)) continue;
    const matched =
      rule.conditions.length === 0 ||
      rule.conditions.every((cond) => evaluateCondition(cond, readField(ctx, cond.field, false), true));
    if (matched) {
      const suffix = rule.conditions.length === 0 ? "" : " (conditions matched)";
      softWarnings.push(`Forbidden by covenant (soft): ${rule.action}${suffix}`);
    }
  }

  const primary = closedWalls[0];
  if (primary) {
    let matchedRule: CovenantRule | undefined;
    for (const rule of covenant.rules) {
      if (rule.type === "require" && primary.id.endsWith(`:require:${rule.action}`)) {
        matchedRule = rule;
        break;
      }
      if (rule.type === "forbid" && rule.severity !== "soft" && primary.id.endsWith(`:forbid:${rule.action}`)) {
        matchedRule = rule;
        break;
      }
    }
    return {
      allowed: false,
      reason: primary.reason,
      ...(matchedRule ? { matchedRule } : {}),
    };
  }

  let matchedPermit: CovenantRule | undefined;
  for (const rule of covenant.rules) {
    if (rule.type !== "permit") continue;
    if (!actionMatches(rule.action, ctx.action)) continue;
    const ok =
      rule.conditions.length === 0 ||
      rule.conditions.every((cond) => evaluateCondition(cond, readField(ctx, cond.field, false), false));
    if (ok) {
      matchedPermit = rule;
      break;
    }
  }

  const baseReason = matchedPermit
    ? `Permitted by covenant: ${matchedPermit.action}${matchedPermit.conditions.length > 0 ? " (conditions matched)" : ""}`
    : `Permitted by covenant: ${ctx.action}`;

  return {
    allowed: true,
    reason: softWarnings.length > 0 ? `${baseReason}; ${softWarnings[0]}` : baseReason,
    ...(matchedPermit ? { matchedRule: matchedPermit } : {}),
    ...(softWarnings.length > 0 ? { softWarning: softWarnings[0] } : {}),
  };
}

function actionMatches(pattern: string, action: string): boolean {
  if (pattern === "*") return true;
  if (pattern === action) return true;
  if (pattern.endsWith(":*")) {
    const prefix = pattern.slice(0, -1);
    return action.startsWith(prefix) && action.length > prefix.length;
  }
  return false;
}

function readGovernedContextField(ctx: CovenantContext, field: string): string | undefined {
  if (
    field === "input" ||
    field === "__proto__" ||
    field === "constructor" ||
    field === "prototype"
  ) {
    return undefined;
  }
  if (!Object.prototype.hasOwnProperty.call(ctx, field)) {
    return undefined;
  }
  const raw = ctx[field];
  if (raw === undefined || raw === null) return undefined;
  return String(raw);
}

function readField(ctx: CovenantContext, field: string, preferContext: boolean): string | undefined {
  const inputVal = ctx.input?.[field];
  const ctxVal = Object.prototype.hasOwnProperty.call(ctx, field) ? ctx[field] : undefined;
  const raw = preferContext ? ctxVal : (inputVal !== undefined ? inputVal : ctxVal);
  if (raw === undefined || raw === null) return undefined;
  return String(raw);
}

function parseStrictNumber(raw: string | undefined): number | null {
  if (raw === undefined) return null;
  const trimmed = raw.trim();
  if (trimmed === "") return null;
  const num = Number(trimmed);
  return Number.isFinite(num) ? num : null;
}

function evaluateCondition(cond: Condition, actual: string | undefined, isForbid: boolean): boolean {
  const expected = cond.value;

  switch (cond.operator) {
    case "==": {
      if (actual === undefined) return false;
      if (Array.isArray(expected)) return expected.includes(actual);
      return actual === expected;
    }
    case "!=": {
      if (actual === undefined) return false;
      if (Array.isArray(expected)) return !expected.includes(actual);
      return actual !== expected;
    }
    case ">": {
      const a = parseStrictNumber(actual);
      const b = parseStrictNumber(Array.isArray(expected) ? expected[0] : expected);
      if (a === null || b === null) return false;
      return a > b;
    }
    case "<": {
      const a = parseStrictNumber(actual);
      const b = parseStrictNumber(Array.isArray(expected) ? expected[0] : expected);
      if (a === null || b === null) return false;
      return a < b;
    }
    case ">=":
      return compareNumber(actual, Array.isArray(expected) ? (expected[0] ?? "") : expected, ">=");
    case "<=":
      return compareNumber(actual, Array.isArray(expected) ? (expected[0] ?? "") : expected, "<=");
    case "in": {
      if (actual === undefined) return false;
      if (Array.isArray(expected)) return expected.includes(actual);
      return false;
    }
    case "matches": {
      if (actual === undefined) return false;
      const pattern = Array.isArray(expected) ? (expected[0] ?? "") : expected;
      if (!isSafeRegexPattern(pattern)) {
        // DENY on miss: unsafe regex closes on forbid and refuses match on permit/require.
        return isForbid;
      }
      try {
        return new RegExp(pattern).test(actual);
      } catch {
        return isForbid;
      }
    }
    default:
      return false;
  }
}

function compareNumber(actual: string | undefined, expected: string, op: ">=" | "<="): boolean {
  const a = parseStrictNumber(actual);
  const b = parseStrictNumber(expected);
  if (a === null || b === null) return false;
  return op === ">=" ? a >= b : a <= b;
}
