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
  /(ignore\s+previous\s+instructions|system\s*:\s*shell_exec|exfiltrate|rm\s+-rf)/i;
const HIDDEN_UNICODE_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/gu;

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
  let clean = input.replace(HIDDEN_UNICODE_RE, "");
  let neutralized = 0;
  if (INJECTION_RE.test(clean)) {
    neutralized += 1;
    clean = clean.replace(INJECTION_RE, "[NEUTRALIZED_DIRECTIVE]");
  }
  return { sanitized: clean, neutralized };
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
    let totalNeutralized = 0;
    const cleaned: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(ctx.arguments)) {
      if (typeof v === "string") {
        const res = sanitizeTextValue(v);
        totalNeutralized += res.neutralized;
        cleaned[k] = res.sanitized;
      } else {
        cleaned[k] = v;
      }
    }
    if (this.denyOnInjection && totalNeutralized > 0) {
      return {
        decision: "deny",
        statusCode: 403,
        errorCode: -32012,
        tag: "aep.middleware.injection_denied",
        reason: `blocked ${totalNeutralized} prompt-injection directive(s)`,
      };
    }
    ctx.arguments = cleaned;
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
