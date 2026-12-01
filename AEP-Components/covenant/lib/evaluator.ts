import { createPublicKey, verify as cryptoVerify } from "node:crypto";
import type { CovenantSpec, CovenantRule, Condition } from "./types.js";

export interface CovenantContext {
  action: string;
  input: Record<string, unknown>;
  [key: string]: unknown;
}

export interface CovenantResult {
  allowed: boolean;
  reason: string;
  matchedRule?: CovenantRule;
  /** Soft forbid matched: allow with warning (not hard deny) */
  softWarning?: string;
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

export function verifyCovenantSignature(covenant: CovenantSpec): boolean {
  const pem = String(covenant.signingPublicKey ?? "").trim();
  const sigB64 = String(covenant.signature ?? "").trim();
  if (!pem || !sigB64) return false;
  try {
    const key = createPublicKey(pem);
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

export function evaluateCovenant(covenant: CovenantSpec, ctx: CovenantContext): CovenantResult {
  // MEDIUM: signature field must be verified when required
  if (covenant.requireSignature) {
    if (!covenant.signature || !covenant.signingPublicKey) {
      return {
        allowed: false,
        reason: "Covenant signature required but missing signature or signingPublicKey",
      };
    }
    if (!verifyCovenantSignature(covenant)) {
      return {
        allowed: false,
        reason: "Covenant signature verification failed",
      };
    }
  } else if (covenant.signature && covenant.signingPublicKey) {
    // If both present, always verify (fail closed on bad signature)
    if (!verifyCovenantSignature(covenant)) {
      return {
        allowed: false,
        reason: "Covenant signature present but invalid",
      };
    }
  }

  // Check require rules first
  for (const rule of covenant.rules) {
    if (rule.type !== "require") continue;
    for (const cond of rule.conditions) {
      const rawVal = readField(ctx, cond.field, true);
      if (!evaluateCondition(cond, rawVal, false)) {
        return {
          allowed: false,
          reason: `Requirement not met: ${cond.field} ${cond.operator} "${Array.isArray(cond.value) ? cond.value.join(", ") : cond.value}" (actual: "${rawVal ?? ""}")`,
          matchedRule: rule,
        };
      }
    }
  }

  // Check forbid rules (forbid wins over permit)
  for (const rule of covenant.rules) {
    if (rule.type !== "forbid") continue;
    if (!actionMatches(rule.action, ctx.action)) continue;

    if (rule.conditions.length === 0) {
      if (rule.severity === "soft") {
        return {
          allowed: true,
          reason: `Soft forbid warning for covenant: ${rule.action}`,
          matchedRule: rule,
          softWarning: `Forbidden by covenant (soft): ${rule.action}`,
        };
      }
      return {
        allowed: false,
        reason: `Forbidden by covenant: ${rule.action}`,
        matchedRule: rule,
      };
    }

    const allConditionsMet = rule.conditions.every(cond => {
      const val = readField(ctx, cond.field, false);
      return evaluateCondition(cond, val, true);
    });

    if (allConditionsMet) {
      if (rule.severity === "soft") {
        return {
          allowed: true,
          reason: `Soft forbid warning for covenant: ${rule.action}`,
          matchedRule: rule,
          softWarning: `Forbidden by covenant (soft): ${rule.action} (conditions matched)`,
        };
      }
      return {
        allowed: false,
        reason: `Forbidden by covenant: ${rule.action} (conditions matched)`,
        matchedRule: rule,
      };
    }
  }

  // Check permit rules
  let hasPermitForAction = false;
  for (const rule of covenant.rules) {
    if (rule.type !== "permit") continue;
    if (!actionMatches(rule.action, ctx.action)) continue;

    hasPermitForAction = true;

    if (rule.conditions.length === 0) {
      return { allowed: true, reason: `Permitted by covenant: ${rule.action}`, matchedRule: rule };
    }

    const allConditionsMet = rule.conditions.every(cond => {
      const val = readField(ctx, cond.field, false);
      return evaluateCondition(cond, val, false);
    });

    if (allConditionsMet) {
      return { allowed: true, reason: `Permitted by covenant: ${rule.action} (conditions matched)`, matchedRule: rule };
    }
  }

  // Default deny for unmatched actions
  if (hasPermitForAction) {
    return { allowed: false, reason: `No permit conditions matched for action: ${ctx.action}` };
  }

  return { allowed: false, reason: `Default deny: no covenant rule matches action "${ctx.action}"` };
}

function actionMatches(pattern: string, action: string): boolean {
  if (pattern === action) return true;
  if (pattern === "*") return true;
  if (pattern.endsWith(":*")) {
    // M-5: ns:* requires a non-empty suffix after "ns:"
    const prefix = pattern.slice(0, -1); // "ns:"
    if (!action.startsWith(prefix)) return false;
    return action.length > prefix.length;
  }
  return false;
}

function readField(ctx: CovenantContext, field: string, ctxFirst: boolean): string | undefined {
  const inputObj = ctx.input && typeof ctx.input === "object" ? ctx.input : undefined;
  const first = ctxFirst
    ? (Object.hasOwn(ctx, field) ? ctx[field] : undefined)
    : (inputObj && Object.hasOwn(inputObj, field) ? inputObj[field] : undefined);
  const second = ctxFirst
    ? (inputObj && Object.hasOwn(inputObj, field) ? inputObj[field] : undefined)
    : (Object.hasOwn(ctx, field) ? ctx[field] : undefined);
  const resolved = first !== undefined && first !== null ? first : second;
  if (resolved === undefined || resolved === null) return undefined;
  return String(resolved);
}

function parseStrictNumber(raw: string | undefined): number | null {
  if (raw === undefined) return null;
  const trimmed = raw.trim();
  if (trimmed === "") return null;
  const n = Number(trimmed);
  return Number.isFinite(n) ? n : null;
}

function evaluateCondition(
  cond: Condition,
  actualValue: string | undefined,
  isForbid: boolean,
): boolean {
  const expected = cond.value;
  const actualStr = actualValue ?? "";

  switch (cond.operator) {
    case "==":
      // H-7: array expected means membership, not String(array) coercion
      if (Array.isArray(expected)) {
        return expected.map(String).includes(actualStr);
      }
      return actualStr === String(expected);
    case "!=":
      if (Array.isArray(expected)) {
        return !expected.map(String).includes(actualStr);
      }
      return actualStr !== String(expected);
    case ">": {
      const a = parseStrictNumber(actualValue);
      const b = parseStrictNumber(String(expected));
      if (a === null || b === null) return false;
      return a > b;
    }
    case "<": {
      const a = parseStrictNumber(actualValue);
      const b = parseStrictNumber(String(expected));
      if (a === null || b === null) return false;
      return a < b;
    }
    case ">=":
      return compareNumber(actualValue, String(expected), ">=");
    case "<=":
      return compareNumber(actualValue, String(expected), "<=");
    case "in":
      return Array.isArray(expected) && expected.map(String).includes(actualStr);
    case "matches": {
      try {
        const re = new RegExp(String(expected));
        return re.test(actualStr);
      } catch {
        // Invalid regex denies on miss: inside a forbid rule it triggers the forbid,
        // inside a permit/require rule it refuses the match.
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
  // H-8: missing, blank or NaN comparisons must not pass
  if (a === null || b === null) return false;
  return op === ">=" ? a >= b : a <= b;
}
