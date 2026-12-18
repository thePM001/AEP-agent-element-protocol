/**
 * Ordered bidirectional Admit-backed Middleware pipeline for `@aep/nodelet`:
 * Request -> Auth/Rate/Sanitize -> Admit Wall -> Handler -> Egress Filter -> RFC 6962 Receipt -> Response.
 */

import { createHash } from "node:crypto";

export interface MiddlewareDeny {
  readonly decision: "deny";
  readonly statusCode: number;
  readonly errorCode: number;
  readonly tag: string;
  readonly reason: string;
}

export type MiddlewareDecision = { readonly decision: "continue" } | MiddlewareDeny;

export interface MiddlewareContext {
  readonly sessionId: string;
  readonly callerDid: string;
  readonly tenantId: string;
  readonly activeStateId: string;
  readonly canonicalVerb: string;
  readonly elementId: string;
  readonly timestampMs: number;
  arguments: Record<string, unknown>;
  readonly traceStages: string[];
  readonly metadata: Record<string, string>;
}

export interface ToolDispatchOutcome {
  payload: Record<string, unknown>;
  taintedExternal: boolean;
  wrapOutputAsInert: boolean;
}

export interface NodeletMiddleware {
  readonly name: string;
  onRequest?(ctx: MiddlewareContext): MiddlewareDecision;
  onResponse?(ctx: MiddlewareContext, outcome: ToolDispatchOutcome): MiddlewareDecision;
}

const INJECTION_RE =
  /(ignore\s+previous\s+instructions|system\s*:\s*shell_exec|exfiltrate|rm\s+-rf)/gi;
const HIDDEN_UNICODE_RE =
  // eslint-disable-next-line no-control-regex, no-misleading-character-class
  /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u00AD\u061C\u115F\u1160\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFE00-\uFE0F\uFEFF\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;
const MAX_SANITIZE_DEPTH = 32;
const MAX_RATE_LIMIT_ENTRIES = 4_096;

export function isForbiddenObjectKey(key: string): boolean {
  return key === "__proto__" || key === "constructor" || key === "prototype";
}

export function rfc6962LeafHashHex(payloadBytes: Uint8Array): string {
  const hash = createHash("sha256");
  hash.update(Buffer.from([0x00]));
  hash.update(payloadBytes);
  return hash.digest("hex");
}

export function sanitizeTextValue(input: string): {
  readonly sanitized: string;
  readonly neutralized: number;
} {
  const stripped = input.replace(HIDDEN_UNICODE_RE, "");
  let neutralized = 0;
  const clean = stripped.replace(INJECTION_RE, () => {
    neutralized += 1;
    return "[NEUTRALIZED_DIRECTIVE]";
  });
  return { sanitized: clean, neutralized };
}

export function sanitizeValue(
  input: unknown,
  depth = 0,
): { readonly value: unknown; readonly neutralized: number } {
  if (depth > MAX_SANITIZE_DEPTH) {
    return { value: "[DEPTH_EXCEEDED]", neutralized: 1 };
  }
  if (typeof input === "string") {
    const res = sanitizeTextValue(input);
    return { value: res.sanitized, neutralized: res.neutralized };
  }
  if (Array.isArray(input)) {
    let total = 0;
    const out: unknown[] = new Array<unknown>(input.length);
    for (let i = 0; i < input.length; i += 1) {
      const res = sanitizeValue(input[i], depth + 1);
      total += res.neutralized;
      out[i] = res.value;
    }
    return { value: out, neutralized: total };
  }
  if (input !== null && typeof input === "object") {
    let total = 0;
    const out = Object.create(null) as Record<string, unknown>;
    for (const key of Object.keys(input)) {
      if (isForbiddenObjectKey(key)) {
        continue;
      }
      const res = sanitizeValue((input as Record<string, unknown>)[key], depth + 1);
      total += res.neutralized;
      out[key] = res.value;
    }
    return { value: out, neutralized: total };
  }
  return { value: input, neutralized: 0 };
}

export class AuthMiddleware implements NodeletMiddleware {
  public readonly name = "auth";
  private readonly allowedCallers: Set<string>;
  private readonly allowedTenants: Set<string>;

  public constructor(opts: {
    readonly allowedCallers?: readonly string[];
    readonly allowedTenants?: readonly string[];
  }) {
    this.allowedCallers = new Set(opts.allowedCallers ?? []);
    this.allowedTenants = new Set(opts.allowedTenants ?? []);
  }

  public onRequest(ctx: MiddlewareContext): MiddlewareDecision {
    if (this.allowedCallers.size > 0 && !this.allowedCallers.has(ctx.callerDid)) {
      return {
        decision: "deny",
        statusCode: 403,
        errorCode: -32010,
        tag: "aep.middleware.auth_denied",
        reason: `caller '${ctx.callerDid}' is not authorized (DENY on miss)`,
      };
    }
    if (this.allowedTenants.size > 0 && !this.allowedTenants.has(ctx.tenantId)) {
      return {
        decision: "deny",
        statusCode: 403,
        errorCode: -32010,
        tag: "aep.middleware.tenant_denied",
        reason: `tenant '${ctx.tenantId}' is not authorized (DENY on miss)`,
      };
    }
    return { decision: "continue" };
  }
}

export class RateLimitMiddleware implements NodeletMiddleware {
  public readonly name = "rate_limit";
  private readonly maxCallsPerPulse: number;
  private readonly pulseWindowMs: number;
  private readonly counters = new Map<string, number>();

  public constructor(maxCallsPerPulse: number, pulseWindowMs = 1_000) {
    this.maxCallsPerPulse = maxCallsPerPulse;
    this.pulseWindowMs = Math.max(1, pulseWindowMs);
  }

  public entryCount(): number {
    return this.counters.size;
  }

  public onRequest(ctx: MiddlewareContext): MiddlewareDecision {
    const slot = Math.floor(ctx.timestampMs / this.pulseWindowMs);
    const key = `${ctx.callerDid}|${slot}`;
    const count = this.counters.get(key) ?? 0;
    if (count >= this.maxCallsPerPulse) {
      return {
        decision: "deny",
        statusCode: 429,
        errorCode: -32011,
        tag: "aep.middleware.rate_limited",
        reason: `caller '${ctx.callerDid}' exceeded ${this.maxCallsPerPulse} calls per pulse`,
      };
    }
    if (this.counters.size >= MAX_RATE_LIMIT_ENTRIES && !this.counters.has(key)) {
      for (const existing of this.counters.keys()) {
        const sep = existing.lastIndexOf("|");
        const existingSlot = sep >= 0 ? Number(existing.slice(sep + 1)) : Number.NaN;
        if (Number.isNaN(existingSlot) || existingSlot < slot) {
          this.counters.delete(existing);
        }
      }
      while (this.counters.size >= MAX_RATE_LIMIT_ENTRIES) {
        const oldest = this.counters.keys().next().value;
        if (oldest === undefined) {
          break;
        }
        this.counters.delete(oldest);
      }
    }
    this.counters.set(key, count + 1);
    return { decision: "continue" };
  }
}

export class SanitizeMiddleware implements NodeletMiddleware {
  public readonly name = "sanitize";
  private readonly denyOnInjection: boolean;

  public constructor(denyOnInjection = true) {
    this.denyOnInjection = denyOnInjection;
  }

  public onRequest(ctx: MiddlewareContext): MiddlewareDecision {
    const res = sanitizeValue(ctx.arguments, 0);
    if (this.denyOnInjection && res.neutralized > 0) {
      return {
        decision: "deny",
        statusCode: 403,
        errorCode: -32012,
        tag: "aep.middleware.injection_denied",
        reason: `blocked ${res.neutralized} prompt-injection directive(s)`,
      };
    }
    ctx.arguments =
      res.value !== null && typeof res.value === "object" && !Array.isArray(res.value)
        ? (res.value as Record<string, unknown>)
        : (Object.create(null) as Record<string, unknown>);
    return { decision: "continue" };
  }
}

export class AdmitWallMiddleware implements NodeletMiddleware {
  public readonly name = "admit_wall";
  private readonly predicate: (ctx: MiddlewareContext) => string | undefined;

  public constructor(predicate: (ctx: MiddlewareContext) => string | undefined) {
    this.predicate = predicate;
  }

  public onRequest(ctx: MiddlewareContext): MiddlewareDecision {
    const denial = this.predicate(ctx);
    if (denial !== undefined) {
      return {
        decision: "deny",
        statusCode: 403,
        errorCode: -32013,
        tag: "aep.middleware.admit_denied",
        reason: denial,
      };
    }
    return { decision: "continue" };
  }
}

export class EgressFilterMiddleware implements NodeletMiddleware {
  public readonly name = "egress_filter";
  private readonly blockedSubstrings: readonly string[];
  private readonly forceInertOutput: boolean;

  public constructor(opts: {
    readonly blockedSubstrings?: readonly string[];
    readonly forceInertOutput?: boolean;
  } = {}) {
    this.blockedSubstrings = opts.blockedSubstrings ?? [];
    this.forceInertOutput = opts.forceInertOutput ?? false;
  }

  public onResponse(
    ctx: MiddlewareContext,
    outcome: ToolDispatchOutcome,
  ): MiddlewareDecision {
    const serialized = JSON.stringify(outcome.payload);
    for (const token of this.blockedSubstrings) {
      if (token.length > 0 && serialized.includes(token)) {
        return {
          decision: "deny",
          statusCode: 403,
          errorCode: -32014,
          tag: "aep.middleware.egress_blocked",
          reason: `egress filter blocked forbidden substring on verb ${ctx.canonicalVerb}`,
        };
      }
    }
    if (this.forceInertOutput) {
      outcome.wrapOutputAsInert = true;
    }
    ctx.metadata["egress_filter"] = "passed";
    return { decision: "continue" };
  }
}

export class MiddlewarePipeline {
  private readonly layers: NodeletMiddleware[] = [];

  public push(layer: NodeletMiddleware): void {
    this.layers.push(layer);
  }

  public execute(
    ctx: MiddlewareContext,
    handler: (ctx: MiddlewareContext) => ToolDispatchOutcome,
  ):
    | { readonly ok: true; readonly outcome: ToolDispatchOutcome; readonly receiptRootHex: string }
    | { readonly ok: false; readonly deny: MiddlewareDeny } {
    for (const layer of this.layers) {
      ctx.traceStages.push(`in:${layer.name}`);
      if (layer.onRequest !== undefined) {
        const res = layer.onRequest(ctx);
        if (res.decision === "deny") {
          return { ok: false, deny: res };
        }
      }
    }

    ctx.traceStages.push("handler");
    const outcome = handler(ctx);

    for (let i = this.layers.length - 1; i >= 0; i -= 1) {
      const layer = this.layers[i];
      if (layer === undefined) {
        continue;
      }
      ctx.traceStages.push(`out:${layer.name}`);
      if (layer.onResponse !== undefined) {
        const res = layer.onResponse(ctx, outcome);
        if (res.decision === "deny") {
          return { ok: false, deny: res };
        }
      }
    }

    ctx.traceStages.push("rfc6962_receipt");
    const eventBytes = Buffer.from(
      `${ctx.elementId}|${ctx.canonicalVerb}|${JSON.stringify(outcome.payload)}`,
      "utf8",
    );
    const receiptRootHex = rfc6962LeafHashHex(eventBytes);
    return { ok: true, outcome, receiptRootHex };
  }
}
