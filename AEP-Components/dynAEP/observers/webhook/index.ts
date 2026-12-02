// =============================================================================
// observers/webhook/index.ts
// Webhook listener adapter.
//
// Creates an HTTP server that accepts POST requests on a configurable port
// and endpoint.  Supports optional HMAC-SHA256 signature verification.
// Each valid request is normalised into a LatticeEvent and forwarded to the
// registered callback.
//
// Example usage:
// ```
// const adapter = new WebhookObserverAdapter({
//   port: 9000,
//   endpoint: "/events",
//   hmacSecret: "shared-secret",
// });
// adapter.onEvent((event) => console.log(event));
// await adapter.start();
// ```
// =============================================================================

import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { isIPv4 } from "node:net";
import type { LatticeEvent, ObserverAdapter } from "../interface.js";

// ── Configuration ──────────────────────────────────────────────────────────

export interface WebhookObserverConfig {
  /** HTTP listen port (default: 9000) */
  port?: number;

  /** HTTP listen host (default: the IPv4 loopback address) */
  host?: string;

  /** POST endpoint path (default: "/events") */
  endpoint?: string;

  /**
   * HMAC-SHA256 shared secret. Required by default for all bindings.
   * Unauthenticated loopback listeners must opt in explicitly via
   * allowUnauthenticatedLoopback: true.
   */
  hmacSecret?: string;

  /**
   * Explicit opt-in to run without hmacSecret on a loopback host only.
   * Non-loopback hosts always require hmacSecret regardless of this flag.
   */
  allowUnauthenticatedLoopback?: boolean;

  /**
   * Verified caller agent identity bound to this webhook channel.
   * Untrusted body.agent_id is never copied into emitted LatticeEvents.
   */
  authenticatedAgentId?: string;

  /**
   * Header name to read the HMAC signature from (default: "x-signature-256").
   */
  signatureHeader?: string;

  /**
   * Optional timestamp header for replay window checks (default: "x-webhook-timestamp").
   */
  timestampHeader?: string;

  /**
   * Optional delivery ID header for deduplication / replay protection (default: "x-webhook-delivery").
   */
  deliveryIdHeader?: string;

  /**
   * When true, requests must carry timestampHeader within replayWindowMs (default: false).
   */
  requireReplayHeaders?: boolean;

  /**
   * Replay protection window in milliseconds (default: 300_000 = 5 minutes).
   */
  replayWindowMs?: number;

  /**
   * Maximum number of delivery fingerprints kept in the replay cache (default: 10_000).
   */
  maxReplayCacheSize?: number;

  /** Adapter name for logging (default: "webhook:<port>") */
  name?: string;

  /** Maximum accepted request body in bytes (default: WEBHOOK_MAX_BODY_BYTES) */
  maxBodyBytes?: number;
}

/** IPv4 loopback address used as the default bind host. */
export const DEFAULT_WEBHOOK_HOST = [127, 0, 0, 1].join(".");

// ── Defaults ───────────────────────────────────────────────────────────────

/** BM-12: max webhook body size (1 MiB). */
export const WEBHOOK_MAX_BODY_BYTES = 1_048_576;

const DEFAULTS = {
  port: 9000,
  host: DEFAULT_WEBHOOK_HOST,
  endpoint: "/events",
  signatureHeader: "x-signature-256",
  timestampHeader: "x-webhook-timestamp",
  deliveryIdHeader: "x-webhook-delivery",
  requireReplayHeaders: false,
  replayWindowMs: 300_000,
  maxReplayCacheSize: 10_000,
  allowUnauthenticatedLoopback: false,
  maxBodyBytes: WEBHOOK_MAX_BODY_BYTES,
} as const;

/** True for localhost, ::1 and any address in 127.0.0.0/8. */
export function isLoopbackHost(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (h === "localhost" || h === "::1") return true;
  return isIPv4(h) && h.startsWith("127.");
}

function jsonReply(res: ServerResponse, status: number, body: Record<string, unknown>): void {
  if (res.headersSent) {
    res.end();
    return;
  }
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

// ── Adapter ────────────────────────────────────────────────────────────────

export class WebhookObserverAdapter implements ObserverAdapter {
  readonly name: string;
  private config: Required<
    Omit<WebhookObserverConfig, "hmacSecret" | "authenticatedAgentId">
  > & {
    hmacSecret: string | undefined;
    authenticatedAgentId: string | undefined;
  };
  private server: ReturnType<typeof createServer> | null = null;
  private eventCallback: ((event: LatticeEvent) => void) | null = null;
  private started = false;
  private seenDeliveries = new Map<string, number>();

  constructor(config?: WebhookObserverConfig) {
    const host = config?.host ?? DEFAULTS.host;
    const hmacSecret = config?.hmacSecret;
    const allowUnauthenticatedLoopback =
      config?.allowUnauthenticatedLoopback ?? DEFAULTS.allowUnauthenticatedLoopback;
    if (!isLoopbackHost(host) && !hmacSecret) {
      throw new Error(
        "WebhookObserverAdapter: hmacSecret is required when host is not loopback"
      );
    }
    if (!hmacSecret && !allowUnauthenticatedLoopback) {
      throw new Error(
        "WebhookObserverAdapter: hmacSecret is required by default (pass allowUnauthenticatedLoopback: true for local unauthenticated loopback only)"
      );
    }
    this.config = {
      port: config?.port ?? DEFAULTS.port,
      host,
      endpoint: config?.endpoint ?? DEFAULTS.endpoint,
      name: config?.name ?? `webhook:${config?.port ?? DEFAULTS.port}`,
      hmacSecret,
      allowUnauthenticatedLoopback,
      authenticatedAgentId: config?.authenticatedAgentId,
      signatureHeader: config?.signatureHeader ?? DEFAULTS.signatureHeader,
      timestampHeader: config?.timestampHeader ?? DEFAULTS.timestampHeader,
      deliveryIdHeader: config?.deliveryIdHeader ?? DEFAULTS.deliveryIdHeader,
      requireReplayHeaders: config?.requireReplayHeaders ?? DEFAULTS.requireReplayHeaders,
      replayWindowMs: config?.replayWindowMs ?? DEFAULTS.replayWindowMs,
      maxReplayCacheSize: config?.maxReplayCacheSize ?? DEFAULTS.maxReplayCacheSize,
      maxBodyBytes: config?.maxBodyBytes ?? DEFAULTS.maxBodyBytes,
    };
    this.name = this.config.name;
  }

  // ── ObserverAdapter ──────────────────────────────────────────────────────

  /** Start the HTTP server. Idempotent. */
  async start(): Promise<void> {
    if (this.started) return;
    this.started = true;

    return new Promise((resolve, reject) => {
      this.server = createServer((req, res) => this.handleRequest(req, res));

      this.server.on("error", (err) => {
        this.started = false;
        reject(err);
      });

      this.server.listen(this.config.port, this.config.host, () => {
        console.log(
          `[${this.name}] HTTP server listening on ${this.config.host}:${this.config.port}${this.config.endpoint}`
        );
        resolve();
      });
    });
  }

  /**
   * Bound address once listening (useful when port 0 asks the OS for a
   * free port), or null when the server is not listening.
   */
  address(): { host: string; port: number } | null {
    const addr = this.server?.address();
    if (!addr || typeof addr === "string") return null;
    return { host: addr.address, port: addr.port };
  }

  /** Stop the HTTP server. Idempotent. */
  async stop(): Promise<void> {
    const server = this.server;
    if (!this.started || !server) return;
    this.started = false;

    return new Promise((resolve) => {
      server.close(() => {
        this.server = null;
        console.log(`[${this.name}] Server stopped`);
        resolve();
      });
    });
  }

  /** Register the event callback. Replaces any previous callback. */
  onEvent(callback: (event: LatticeEvent) => void): void {
    this.eventCallback = callback;
  }

  // ── Request handling ─────────────────────────────────────────────────────

  /**
   * Handle an incoming HTTP request.
   * Only POST requests to the configured endpoint are processed.
   */
  private handleRequest(
    req: IncomingMessage,
    res: ServerResponse
  ): void {
    // ── Method & path check ──────────────────────────────────────────────
    if (req.method !== "POST") {
      jsonReply(res, 405, { error: "Method Not Allowed" });
      return;
    }

    const path = (req.url ?? "").split("?")[0];
    if (path !== this.config.endpoint) {
      jsonReply(res, 404, { error: "Not Found" });
      return;
    }

    // ── Read body with size cap (BM-12) ──────────────────────────────────
    const chunks: Buffer[] = [];
    let total = 0;
    let rejected = false;
    req.on("data", (chunk: Buffer) => {
      if (rejected) return;
      total += chunk.length;
      if (total > this.config.maxBodyBytes) {
        rejected = true;
        res.setHeader("Connection", "close");
        res.writeHead(413, { "Content-Type": "application/json" });
        // Drop the connection only after the 413 reply is flushed.
        res.end(JSON.stringify({ error: "Payload Too Large" }), () => req.destroy());
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (rejected) return;
      const rawBody = Buffer.concat(chunks);

      // ── Replay window & HMAC verification ──────────────────────────────
      const nowMs = Date.now();
      const rawTimestamp = req.headers[this.config.timestampHeader.toLowerCase()];
      const tsHeader = typeof rawTimestamp === "string" ? rawTimestamp.trim() : undefined;
      const rawDelivery = req.headers[this.config.deliveryIdHeader.toLowerCase()];
      const deliveryId = typeof rawDelivery === "string" ? rawDelivery.trim() : undefined;

      if (this.config.requireReplayHeaders && (!tsHeader || !deliveryId)) {
        jsonReply(res, 401, {
          error: `Missing replay headers (${this.config.timestampHeader} and ${this.config.deliveryIdHeader})`,
        });
        return;
      }

      if (tsHeader) {
        const parsedNum = Number(tsHeader);
        if (!Number.isFinite(parsedNum) || parsedNum <= 0) {
          jsonReply(res, 401, { error: "Invalid timestamp header" });
          return;
        }
        const tsMs = parsedNum < 1e11 ? parsedNum * 1000 : parsedNum;
        if (Math.abs(nowMs - tsMs) > this.config.replayWindowMs) {
          jsonReply(res, 401, { error: "Timestamp outside replay window" });
          return;
        }
      }

      let providedSig: string | undefined;
      if (this.config.hmacSecret) {
        const headerValue = req.headers[this.config.signatureHeader.toLowerCase()];
        providedSig = typeof headerValue === "string" ? headerValue.trim() : undefined;

        if (!providedSig) {
          jsonReply(res, 401, { error: `Missing ${this.config.signatureHeader} header` });
          return;
        }

        const hmac = createHmac("sha256", this.config.hmacSecret);
        if (tsHeader && deliveryId) {
          hmac.update(`${tsHeader}.${deliveryId}.`);
        } else if (tsHeader) {
          hmac.update(`${tsHeader}.`);
        } else if (deliveryId) {
          hmac.update(`${deliveryId}.`);
        }
        const computed = hmac.update(rawBody).digest("hex");

        // Constant-time comparison to prevent timing attacks.
        const providedBuf = Buffer.from(providedSig, "hex");
        const computedBuf = Buffer.from(computed, "hex");

        if (
          providedBuf.length !== computedBuf.length ||
          !timingSafeEqual(providedBuf, computedBuf)
        ) {
          jsonReply(res, 401, { error: "Invalid signature" });
          return;
        }
      }

      // Bounded replay cache check (prevents duplicate delivery replays).
      const replayKey = deliveryId
        ? `id:${deliveryId}`
        : providedSig
          ? `sig:${providedSig}:${createHash("sha256").update(rawBody).digest("hex")}`
          : undefined;
      if (replayKey) {
        this.pruneReplayCache(nowMs);
        if (this.seenDeliveries.has(replayKey)) {
          jsonReply(res, 409, { error: "Replayed webhook delivery" });
          return;
        }
        if (this.seenDeliveries.size >= this.config.maxReplayCacheSize) {
          const oldestKey = this.seenDeliveries.keys().next().value;
          if (oldestKey !== undefined) this.seenDeliveries.delete(oldestKey);
        }
        this.seenDeliveries.set(replayKey, nowMs);
      }

      // ── Parse body ─────────────────────────────────────────────────────
      let parsed: unknown;
      try {
        parsed = JSON.parse(rawBody.toString("utf8"));
      } catch {
        jsonReply(res, 400, { error: "Invalid JSON body" });
        return;
      }
      if (!isPlainObject(parsed)) {
        jsonReply(res, 400, { error: "JSON body must be an object" });
        return;
      }
      const body = parsed;

      // ── Normalise to LatticeEvent ──────────────────────────────────────
      const rawPayload = isPlainObject(body.payload) ? { ...body.payload } : {};
      if (providedSig) {
        // Always overwrite payload.signature with the cryptographically verified header signature.
        rawPayload.signature = providedSig;
      } else {
        // Unauthenticated requests must not inject a forged payload.signature.
        delete rawPayload.signature;
      }
      body.payload = rawPayload;
      const event = this.normalise(body);

      // ── Acknowledge ────────────────────────────────────────────────────
      jsonReply(res, 200, { accepted: true, action_path: event.action_path });

      // ── Forward to callback ────────────────────────────────────────────
      this.eventCallback?.(event);
    });

    req.on("error", (err) => {
      console.error(`[${this.name}] Request error:`, err.message);
      jsonReply(res, 500, { error: "Internal Server Error" });
    });
  }

  private pruneReplayCache(nowMs: number): void {
    const cutoff = nowMs - this.config.replayWindowMs;
    for (const [key, seenAt] of this.seenDeliveries) {
      if (seenAt < cutoff) {
        this.seenDeliveries.delete(key);
      } else {
        break;
      }
    }
  }

  // ── Normalisation ────────────────────────────────────────────────────────

  /**
   * Normalise a parsed JSON body into a LatticeEvent.
   *
   * Agent identity is bound strictly from config.authenticatedAgentId and never
   * copied from untrusted request bodies.
   */
  private normalise(body: Record<string, unknown>): LatticeEvent {
    const event: LatticeEvent = {
      source: typeof body.source === "string" ? body.source : this.name,
      action_path: typeof body.action_path === "string" ? body.action_path : "unknown",
      payload: isPlainObject(body.payload) ? body.payload : {},
      bridge_timestamp: Date.now(),
    };
    if (this.config.authenticatedAgentId) {
      event.agent_id = this.config.authenticatedAgentId;
    }
    return event;
  }
}
