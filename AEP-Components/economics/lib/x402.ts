/**
 * AEP Economics - X402 Nanopayments Gateway
 * HTTP 402 Payment Required integration with header codec, exact/upto/batch semantics,
 * Scanners + egress-address SSRF checks, secret redaction, native Ed25519 verification,
 * strict replay protection, deterministic idempotency keys and optional durable WAL.
 * AEP 2.9
 */

import {
  createHash,
  createHmac,
  createPublicKey,
  randomUUID,
  timingSafeEqual,
  verify as cryptoVerify,
} from "node:crypto";
import {
  redactBillingText,
  scanX402Challenge,
  validateFacilitatorUrl,
} from "./scanner-guard.js";
import type { EconomicsWalStore } from "./store.js";

export enum PaymentScheme {
  Exact = "exact",
  UpTo = "upto",
  BatchSettlement = "batch-settlement",
}

export enum SignatureFormat {
  HmacSha256 = "hmac-sha256",
  Ed25519 = "ed25519",
  MlDsa65 = "ml-dsa-65",
  Secp256k1 = "secp256k1",
}

export const DEFAULT_X402 = {
  FACILITATOR_URL: process.env.X402_FACILITATOR_URL ?? "https://x402.facilitator.example",
  SETTLEMENT_CACHE_SECONDS: 120,
  PAYMENT_SCHEME: PaymentScheme.Exact,
  MAX_UNSETTLED_MICRO_USD: 10000,
} as const;

export interface X402Config {
  enabled: boolean;
  facilitator_url: string;
  service_key: string;
  /** Separate secret for verifying agent HMAC payment signatures (never sent to facilitator). */
  hmac_secret?: string;
  /** Separate Bearer token for authenticating to the settlement facilitator. */
  facilitator_token?: string;
  /** Expected payment recipient identifier; when set, every verified request must bind it. */
  recipient?: string;
  default_scheme: PaymentScheme;
  settlement_cache_seconds: number;
  max_unsettled_micro_usd: number;
  /** Enforce mandatory nonce, expires_at and hmac_secret != facilitator_token separation. */
  strict_replay?: boolean;
  /** Max allowed future expiry horizon in ms when strict_replay is active (default 300000 ms). */
  max_expiry_horizon_ms?: number;
  /** Optional durable WAL store surviving process restarts. */
  wal?: EconomicsWalStore;
}

export interface X402PaymentChallenge {
  scheme: PaymentScheme;
  amount_micro_usd: number;
  resource: string;
  facilitator_url: string;
  expires_at_ms: number;
}

export interface X402AuthorizedPayment {
  payment_id: string;
  scheme: PaymentScheme;
  authorized_micro_usd: number;
  settled_micro_usd: number;
  settled: boolean;
}

export interface X402Session {
  session_id: string;
  agent_id: string;
  scheme: PaymentScheme;
  unsettled_micro_usd: number;
  settled_micro_usd: number;
  created_at: number;
  last_settled_at?: number;
  batch_seq?: number;
}

export interface X402VerifyRequest {
  session_id: string;
  agent_id: string;
  amount_micro_usd: number;
  scheme: PaymentScheme;
  /** Unique caller-supplied payment identifier bound into the signature to prevent replay. */
  payment_id?: string;
  /** Intended payment recipient identifier bound into the signature. */
  recipient?: string;
  signature_format?: SignatureFormat;
  signature?: string;
  /** Hex-encoded 32-byte raw Ed25519 public key or SPKI PEM when signature_format === "ed25519". */
  public_key_hex?: string;
  nonce?: string;
  expires_at?: number;
}

export interface X402VerifyResponse {
  authorized: boolean;
  payment_id?: string;
  max_authorized_micro_usd?: number;
  reason?: string;
}

export interface X402SettleRequest {
  session_id: string;
  agent_id: string;
  payment_ids: string[];
}

export interface X402SettleResponse {
  settled: boolean;
  total_settled_micro_usd: number;
  refunded_headroom_micro_usd?: number;
  settlement_id?: string;
  idempotency_key?: string;
  error?: string;
}

export interface X402Metrics {
  total_sessions: number;
  active_sessions: number;
  total_verified_micro_usd: number;
  total_settled_micro_usd: number;
  pending_settlements: number;
  failed_verifications: number;
  failed_settlements: number;
}

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/** Parse and scan an inbound HTTP 402 X-PAYMENT-REQUIRED header (JSON or key=value). */
export function parsePaymentRequiredHeader(headerValue: string): X402PaymentChallenge {
  const scanned = scanX402Challenge(headerValue);
  if (!scanned.ok) {
    throw new Error(scanned.reason);
  }
  const trimmed = headerValue.trim();
  let schemeRaw = "";
  let amount = 0;
  let resource = "";
  let facilitatorUrl = "";
  let expiresAtMs = 0;

  if (trimmed.startsWith("{")) {
    const parsed = JSON.parse(trimmed) as Partial<X402PaymentChallenge>;
    schemeRaw = String(parsed.scheme ?? "");
    amount = Number(parsed.amount_micro_usd ?? 0);
    resource = String(parsed.resource ?? "");
    facilitatorUrl = String(parsed.facilitator_url ?? "");
    expiresAtMs = Number(parsed.expires_at_ms ?? 0);
  } else {
    for (const part of trimmed.split(";")) {
      const seg = part.trim();
      if (!seg) continue;
      const eq = seg.indexOf("=");
      if (eq < 0) throw new Error("Malformed X-PAYMENT-REQUIRED header segment");
      const k = seg.slice(0, eq).trim().toLowerCase();
      const v = seg.slice(eq + 1).trim().replace(/^"|"$/g, "");
      if (k === "scheme") schemeRaw = v;
      else if (k === "amount_micro_usd" || k === "amount") amount = Number(v);
      else if (k === "resource") resource = v;
      else if (k === "facilitator" || k === "facilitator_url") facilitatorUrl = v;
      else if (k === "expires_at_ms" || k === "expires") expiresAtMs = Number(v);
    }
  }

  const validSchemes = Object.values(PaymentScheme) as string[];
  if (!validSchemes.includes(schemeRaw)) {
    throw new Error(`Unsupported x402 payment scheme: ${schemeRaw}`);
  }
  if (!Number.isFinite(amount) || amount <= 0) {
    throw new Error("Challenge amount_micro_usd must be positive");
  }
  if (!Number.isFinite(expiresAtMs) || expiresAtMs <= 0) {
    throw new Error("Challenge expires_at_ms must be positive");
  }
  const urlCheck = validateFacilitatorUrl(facilitatorUrl);
  if (!urlCheck.ok) {
    throw new Error(urlCheck.reason);
  }
  return {
    scheme: schemeRaw as PaymentScheme,
    amount_micro_usd: amount,
    resource,
    facilitator_url: facilitatorUrl,
    expires_at_ms: expiresAtMs,
  };
}

export function formatPaymentHeader(req: X402VerifyRequest): string {
  const fields = [
    `session_id=${req.session_id}`,
    `agent_id=${req.agent_id}`,
    `scheme=${req.scheme}`,
    `amount_micro_usd=${req.amount_micro_usd}`,
  ];
  if (req.payment_id !== undefined) fields.push(`payment_id=${req.payment_id}`);
  if (req.recipient !== undefined) fields.push(`recipient=${req.recipient}`);
  fields.push(
    `nonce=${req.nonce ?? ""}`,
    `expires_at_ms=${req.expires_at ?? 0}`,
    `sig_fmt=${req.signature_format ?? ""}`,
    `sig=${req.signature ?? ""}`,
  );
  return fields.join("; ");
}

export function computeSettlementIdempotencyKey(
  sessionId: string,
  batchSeq: number,
  amountMicroUsd: number,
  paymentIds: string[],
): string {
  return createHash("sha256")
    .update(`aep-x402-idempotency-v1|${sessionId}|${batchSeq}|${amountMicroUsd}|${paymentIds.join("|")}`)
    .digest("hex");
}

export class X402Gateway {
  private config: X402Config;
  private sessions: Map<string, X402Session>;
  private payments: Map<string, Map<string, X402AuthorizedPayment>>;
  private metrics: X402Metrics;
  private usedNonces: Map<string, number>;
  private agentLocks: Map<string, Promise<unknown>>;

  constructor(config: Partial<X402Config> = {}) {
    this.config = {
      enabled: false,
      facilitator_url: DEFAULT_X402.FACILITATOR_URL,
      service_key: "",
      default_scheme: DEFAULT_X402.PAYMENT_SCHEME,
      settlement_cache_seconds: DEFAULT_X402.SETTLEMENT_CACHE_SECONDS,
      max_unsettled_micro_usd: DEFAULT_X402.MAX_UNSETTLED_MICRO_USD,
      ...config,
    };
    this.sessions = new Map();
    this.payments = new Map();
    this.usedNonces = new Map();
    this.agentLocks = new Map();
    this.metrics = {
      total_sessions: 0,
      active_sessions: 0,
      total_verified_micro_usd: 0,
      total_settled_micro_usd: 0,
      pending_settlements: 0,
      failed_verifications: 0,
      failed_settlements: 0,
    };
    if (this.config.wal) {
      this.replayWal(this.config.wal);
    }
  }

  private replayWal(wal: EconomicsWalStore): void {
    const records = wal.loadAll();
    for (const rec of records) {
      if (rec.kind === "x402_session_open") {
        this.sessions.set(rec.agent_id, {
          session_id: rec.session_id,
          agent_id: rec.agent_id,
          scheme: rec.scheme as PaymentScheme,
          unsettled_micro_usd: 0,
          settled_micro_usd: 0,
          created_at: rec.ts_ms,
          batch_seq: 0,
        });
        this.payments.set(rec.agent_id, new Map());
        this.metrics.total_sessions++;
        this.metrics.active_sessions = this.sessions.size;
      } else if (rec.kind === "x402_nonce_used") {
        this.usedNonces.set(`${rec.session_id}:${rec.nonce}`, rec.expires_at_ms);
      } else if (rec.kind === "x402_verified") {
        const s = this.sessions.get(rec.agent_id);
        if (s) {
          s.unsettled_micro_usd += rec.amount_micro_usd;
          this.metrics.total_verified_micro_usd += rec.amount_micro_usd;
          this.payments.get(rec.agent_id)?.set(rec.payment_id, {
            payment_id: rec.payment_id,
            scheme: s.scheme,
            authorized_micro_usd: rec.amount_micro_usd,
            settled_micro_usd: 0,
            settled: false,
          });
        }
      } else if (rec.kind === "x402_settled") {
        const s = this.sessions.get(rec.agent_id);
        if (s) {
          s.settled_micro_usd += rec.amount_micro_usd;
          s.unsettled_micro_usd = Math.max(0, s.unsettled_micro_usd - rec.amount_micro_usd);
          s.last_settled_at = rec.ts_ms;
          s.batch_seq = (s.batch_seq ?? 0) + 1;
          this.metrics.total_settled_micro_usd += rec.amount_micro_usd;
        }
      } else if (rec.kind === "x402_closed") {
        this.sessions.delete(rec.agent_id);
        this.payments.delete(rec.agent_id);
        this.metrics.active_sessions = this.sessions.size;
      }
    }
  }

  private serializeForAgent<T>(agentKey: string, task: () => Promise<T>): Promise<T> {
    const prev = this.agentLocks.get(agentKey) ?? Promise.resolve();
    const next = prev.catch(() => undefined).then(task);
    this.agentLocks.set(agentKey, next);
    void next.finally(() => {
      if (this.agentLocks.get(agentKey) === next) {
        this.agentLocks.delete(agentKey);
      }
    });
    return next;
  }

  createSession(agentId: string, scheme?: PaymentScheme): X402Session {
    const safeAgentId = X402Gateway.sanitizeAgentId(agentId);
    const existing = this.sessions.get(safeAgentId);
    if (existing) return existing;
    const now = Date.now();
    const chosen = scheme || this.config.default_scheme;
    const session: X402Session = {
      session_id: "x402-" + safeAgentId + "-" + randomUUID(),
      agent_id: safeAgentId,
      scheme: chosen,
      unsettled_micro_usd: 0,
      settled_micro_usd: 0,
      created_at: now,
      batch_seq: 0,
    };
    this.config.wal?.append({
      kind: "x402_session_open",
      ts_ms: now,
      session_id: session.session_id,
      agent_id: safeAgentId,
      scheme: chosen,
    });
    this.sessions.set(safeAgentId, session);
    this.payments.set(safeAgentId, new Map());
    this.metrics.total_sessions++;
    this.metrics.active_sessions++;
    return session;
  }

  async verify(request: X402VerifyRequest): Promise<X402VerifyResponse> {
    if (!this.config.enabled) {
      return { authorized: false, reason: "X402 disabled (fail-closed)" };
    }
    let agentId: string;
    try {
      agentId = X402Gateway.sanitizeAgentId(request.agent_id);
    } catch {
      this.metrics.failed_verifications++;
      return { authorized: false, reason: "Invalid agent_id" };
    }
    return this.serializeForAgent(agentId, () => this.verifySerialized(request, agentId));
  }

  private async verifySerialized(
    request: X402VerifyRequest,
    agentId: string,
  ): Promise<X402VerifyResponse> {
    const urlCheck = validateFacilitatorUrl(this.config.facilitator_url);
    if (!urlCheck.ok) {
      this.metrics.failed_verifications++;
      return { authorized: false, reason: urlCheck.reason };
    }
    const session = this.sessions.get(agentId);
    if (!session) {
      this.metrics.failed_verifications++;
      return { authorized: false, reason: "No active session" };
    }
    if (request.session_id !== session.session_id) {
      this.metrics.failed_verifications++;
      return { authorized: false, reason: "Session mismatch" };
    }
    if (request.scheme !== session.scheme) {
      this.metrics.failed_verifications++;
      return { authorized: false, reason: "Payment scheme mismatch" };
    }
    const now = Date.now();
    if (this.config.recipient !== undefined) {
      if (!request.recipient || request.recipient !== this.config.recipient) {
        this.metrics.failed_verifications++;
        return { authorized: false, reason: "Payment recipient mismatch" };
      }
    }
    if (this.config.strict_replay) {
      if (!request.nonce || !request.nonce.trim()) {
        this.metrics.failed_verifications++;
        return { authorized: false, reason: "Payment nonce required in strict replay mode" };
      }
      if (request.expires_at === undefined || !Number.isFinite(request.expires_at)) {
        this.metrics.failed_verifications++;
        return { authorized: false, reason: "Payment expires_at required in strict replay mode" };
      }
      const horizon = this.config.max_expiry_horizon_ms ?? 300_000;
      if (request.expires_at > now + horizon) {
        this.metrics.failed_verifications++;
        return { authorized: false, reason: "Payment expires_at exceeds max allowed horizon" };
      }
    }
    if (request.expires_at !== undefined && (!Number.isFinite(request.expires_at) || now > request.expires_at)) {
      this.metrics.failed_verifications++;
      return { authorized: false, reason: "Payment authorization expired" };
    }
    if (!Number.isFinite(request.amount_micro_usd) || request.amount_micro_usd <= 0) {
      this.metrics.failed_verifications++;
      return { authorized: false, reason: "amount_micro_usd must be positive" };
    }
    if (!request.signature || !request.signature_format) {
      this.metrics.failed_verifications++;
      return { authorized: false, reason: "Payment signature required" };
    }
    if (!this.verifyPaymentSignature(request, agentId)) {
      this.metrics.failed_verifications++;
      return { authorized: false, reason: "Payment signature invalid" };
    }
    if (request.nonce !== undefined) {
      const nonceKey = `${session.session_id}:${request.nonce}`;
      if (!request.nonce.trim() || this.usedNonces.has(nonceKey)) {
        this.metrics.failed_verifications++;
        return { authorized: false, reason: "Payment nonce replayed or empty" };
      }
    }
    if (request.payment_id !== undefined) {
      const pid = request.payment_id.trim();
      const pidKey = `${session.session_id}:pid:${pid}`;
      if (!pid || this.usedNonces.has(pidKey)) {
        this.metrics.failed_verifications++;
        return { authorized: false, reason: "Payment id replayed or empty" };
      }
    }
    const sigDigest = createHash("sha256")
      .update(
        [
          session.session_id,
          agentId,
          String(request.amount_micro_usd),
          String(request.scheme),
          request.payment_id ?? "",
          request.recipient ?? "",
          request.nonce ?? "",
          String(request.expires_at ?? ""),
          request.signature.trim().toLowerCase(),
        ].join("|"),
      )
      .digest("hex");
    const sigReplayKey = `${session.session_id}:sig:${sigDigest}`;
    if (this.usedNonces.has(sigReplayKey)) {
      this.metrics.failed_verifications++;
      return { authorized: false, reason: "Payment signature replayed" };
    }

    const batchWindowElapsed =
      session.scheme === PaymentScheme.BatchSettlement &&
      session.unsettled_micro_usd > 0 &&
      this.config.settlement_cache_seconds > 0 &&
      now - (session.last_settled_at ?? session.created_at) >=
        this.config.settlement_cache_seconds * 1000;

    if (
      session.unsettled_micro_usd + request.amount_micro_usd > this.config.max_unsettled_micro_usd ||
      batchWindowElapsed
    ) {
      const settled = await this.settleInner({
        session_id: session.session_id,
        agent_id: agentId,
        payment_ids: [],
      });
      if (!settled.settled) {
        this.metrics.failed_verifications++;
        return { authorized: false, reason: "Settlement required" };
      }
    }
    if (session.unsettled_micro_usd + request.amount_micro_usd > this.config.max_unsettled_micro_usd) {
      this.metrics.failed_verifications++;
      return { authorized: false, reason: "Exceeds max unsettled after settlement" };
    }

    const exp = request.expires_at ?? now + (this.config.max_expiry_horizon_ms ?? 300_000);
    if (request.nonce !== undefined) {
      const nonceKey = `${session.session_id}:${request.nonce}`;
      this.config.wal?.append({
        kind: "x402_nonce_used",
        ts_ms: now,
        session_id: session.session_id,
        nonce: request.nonce,
        expires_at_ms: exp,
      });
      this.usedNonces.set(nonceKey, exp);
    }
    if (request.payment_id !== undefined) {
      const pidToken = `pid:${request.payment_id.trim()}`;
      this.config.wal?.append({
        kind: "x402_nonce_used",
        ts_ms: now,
        session_id: session.session_id,
        nonce: pidToken,
        expires_at_ms: exp,
      });
      this.usedNonces.set(`${session.session_id}:${pidToken}`, exp);
    }
    const sigToken = `sig:${sigDigest}`;
    this.config.wal?.append({
      kind: "x402_nonce_used",
      ts_ms: now,
      session_id: session.session_id,
      nonce: sigToken,
      expires_at_ms: exp,
    });
    this.usedNonces.set(sigReplayKey, exp);

    const paymentId = request.payment_id?.trim() || "pay-" + randomUUID();
    this.config.wal?.append({
      kind: "x402_verified",
      ts_ms: now,
      session_id: session.session_id,
      agent_id: agentId,
      payment_id: paymentId,
      amount_micro_usd: request.amount_micro_usd,
    });
    session.unsettled_micro_usd += request.amount_micro_usd;
    this.payments.get(agentId)?.set(paymentId, {
      payment_id: paymentId,
      scheme: request.scheme,
      authorized_micro_usd: request.amount_micro_usd,
      settled_micro_usd: 0,
      settled: false,
    });
    this.metrics.total_verified_micro_usd += request.amount_micro_usd;
    this.metrics.pending_settlements++;
    return {
      authorized: true,
      payment_id: paymentId,
      max_authorized_micro_usd: this.config.max_unsettled_micro_usd - session.unsettled_micro_usd,
    };
  }

  private verifyPaymentSignature(request: X402VerifyRequest, agentId: string): boolean {
    const fmt = String(request.signature_format ?? "").toLowerCase();
    const parts = [
      request.session_id,
      agentId,
      String(request.amount_micro_usd),
      String(request.scheme),
    ];
    if (request.payment_id !== undefined) parts.push(`pid:${request.payment_id}`);
    if (request.recipient !== undefined) parts.push(`rcpt:${request.recipient}`);
    if (request.nonce !== undefined) parts.push(request.nonce);
    if (request.expires_at !== undefined) parts.push(String(request.expires_at));
    const payload = parts.join("|");

    if (fmt === "ed25519") {
      if (!request.public_key_hex || !request.signature) return false;
      const pubHex = request.public_key_hex.trim().toLowerCase();
      const sigHex = request.signature.trim().toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(pubHex) || !/^[0-9a-f]{128}$/.test(sigHex)) return false;
      try {
        const spkiDer = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pubHex, "hex")]);
        const keyObj = createPublicKey({ key: spkiDer, format: "der", type: "spki" });
        return cryptoVerify(null, Buffer.from(payload, "utf8"), keyObj, Buffer.from(sigHex, "hex"));
      } catch {
        return false;
      }
    }

    if (fmt === "secp256k1" || fmt === "ml-dsa-65") {
      // ML-DSA-65 verification runs in native Rust aep-economics; Secp256k1 denies on miss.
      return false;
    }
    if (fmt && fmt !== "hmac-sha256" && fmt !== "hmac_sha256" && fmt !== "hmac") {
      return false;
    }
    if (
      this.config.strict_replay &&
      this.config.hmac_secret &&
      this.config.facilitator_token &&
      this.config.hmac_secret === this.config.facilitator_token
    ) {
      return false;
    }
    const hmacKey = this.config.hmac_secret || this.config.service_key;
    if (!hmacKey) return false;
    const expected = createHmac("sha256", hmacKey).update(payload).digest("hex");
    const got = (request.signature ?? "").trim().toLowerCase();
    if (!/^[0-9a-f]+$/.test(got) || got.length !== expected.length) return false;
    try {
      return timingSafeEqual(Buffer.from(expected, "hex"), Buffer.from(got, "hex"));
    } catch {
      return false;
    }
  }

  static sanitizeAgentId(agentId: string): string {
    const raw = String(agentId ?? "").trim();
    if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(raw)) {
      throw new Error("Invalid agentId for X402 session");
    }
    return raw;
  }

  async settle(request: X402SettleRequest): Promise<X402SettleResponse> {
    if (!this.config.enabled) return { settled: true, total_settled_micro_usd: 0 };
    return this.serializeForAgent(request.agent_id, () => this.settleInner(request));
  }

  /** Settle an `upto` payment for actual consumed micro-USD, refunding unused headroom. */
  async settleUpTo(
    agentId: string,
    paymentId: string,
    actualMicroUsd: number,
  ): Promise<X402SettleResponse> {
    if (!this.config.enabled) return { settled: true, total_settled_micro_usd: 0 };
    return this.serializeForAgent(agentId, async () => {
      const session = this.sessions.get(agentId);
      if (!session) {
        this.metrics.failed_settlements++;
        return { settled: false, total_settled_micro_usd: 0, error: "No active session" };
      }
      if (session.scheme !== PaymentScheme.UpTo) {
        this.metrics.failed_settlements++;
        return { settled: false, total_settled_micro_usd: 0, error: "Session scheme is not upto" };
      }
      const p = this.payments.get(agentId)?.get(paymentId);
      if (!p || p.settled) {
        this.metrics.failed_settlements++;
        return { settled: false, total_settled_micro_usd: 0, error: "Unknown or already settled payment_id" };
      }
      if (!Number.isFinite(actualMicroUsd) || actualMicroUsd < 0 || actualMicroUsd > p.authorized_micro_usd) {
        this.metrics.failed_settlements++;
        return { settled: false, total_settled_micro_usd: 0, error: "actual_micro_usd exceeds upto ceiling" };
      }
      const headroom = p.authorized_micro_usd - actualMicroUsd;
      const batchSeq = session.batch_seq ?? 0;
      const idem = computeSettlementIdempotencyKey(session.session_id, batchSeq, actualMicroUsd, [paymentId]);
      const settlement = await this.submitFacilitatorSettlement(
        session,
        { session_id: session.session_id, agent_id: agentId, payment_ids: [paymentId] },
        actualMicroUsd,
        idem,
      );
      if (!settlement.ok) {
        this.metrics.failed_settlements++;
        return { settled: false, total_settled_micro_usd: 0, error: settlement.error };
      }
      const now = Date.now();
      this.config.wal?.append({
        kind: "x402_settled",
        ts_ms: now,
        session_id: session.session_id,
        agent_id: agentId,
        settlement_id: settlement.settlementId,
        amount_micro_usd: actualMicroUsd,
      });
      session.unsettled_micro_usd = Math.max(0, session.unsettled_micro_usd - p.authorized_micro_usd);
      session.settled_micro_usd += actualMicroUsd;
      session.last_settled_at = now;
      session.batch_seq = batchSeq + 1;
      p.settled_micro_usd = actualMicroUsd;
      p.settled = true;
      this.metrics.total_settled_micro_usd += actualMicroUsd;
      this.metrics.pending_settlements = Math.max(0, this.metrics.pending_settlements - 1);
      return {
        settled: true,
        total_settled_micro_usd: actualMicroUsd,
        refunded_headroom_micro_usd: headroom,
        settlement_id: settlement.settlementId,
        idempotency_key: idem,
      };
    });
  }

  private async settleInner(request: X402SettleRequest): Promise<X402SettleResponse> {
    const session = this.sessions.get(request.agent_id);
    if (!session) {
      this.metrics.failed_settlements++;
      return { settled: false, total_settled_micro_usd: 0, error: "No active session" };
    }
    const amount = session.unsettled_micro_usd;
    if (amount <= 0) {
      return {
        settled: true,
        total_settled_micro_usd: 0,
        settlement_id: `noop-${session.session_id}`,
      };
    }

    const batchSeq = session.batch_seq ?? 0;
    const idem = computeSettlementIdempotencyKey(
      session.session_id,
      batchSeq,
      amount,
      request.payment_ids,
    );
    const settlement = await this.submitFacilitatorSettlement(session, request, amount, idem);
    if (!settlement.ok) {
      this.metrics.failed_settlements++;
      return {
        settled: false,
        total_settled_micro_usd: 0,
        error: settlement.error || "Facilitator settlement failed",
      };
    }
    const now = Date.now();
    this.config.wal?.append({
      kind: "x402_settled",
      ts_ms: now,
      session_id: session.session_id,
      agent_id: request.agent_id,
      settlement_id: settlement.settlementId,
      amount_micro_usd: amount,
    });
    session.settled_micro_usd += amount;
    session.unsettled_micro_usd = Math.max(0, session.unsettled_micro_usd - amount);
    session.last_settled_at = now;
    session.batch_seq = batchSeq + 1;
    this.metrics.total_settled_micro_usd += amount;
    this.metrics.pending_settlements = Math.max(0, this.metrics.pending_settlements - 1);
    return {
      settled: true,
      total_settled_micro_usd: amount,
      settlement_id: settlement.settlementId,
    };
  }

  private async submitFacilitatorSettlement(
    session: X402Session,
    request: X402SettleRequest,
    amount: number,
    idempotencyKey: string,
  ): Promise<{ ok: true; settlementId: string } | { ok: false; error: string }> {
    const urlCheck = validateFacilitatorUrl(this.config.facilitator_url);
    if (!urlCheck.ok) {
      return { ok: false, error: urlCheck.reason };
    }
    const url = `${this.config.facilitator_url.replace(/\/$/, "")}/v1/settle`;
    const bearerToken = this.config.facilitator_token || this.config.service_key;
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${bearerToken}`,
          "Idempotency-Key": idempotencyKey,
        },
        body: JSON.stringify({
          session_id: request.session_id,
          agent_id: request.agent_id,
          payment_ids: request.payment_ids,
          amount_micro_usd: amount,
          scheme: session.scheme,
          idempotency_key: idempotencyKey,
        }),
        signal: AbortSignal.timeout(12_000),
      });
      if (res.ok) {
        const data = (await res.json().catch(() => ({}))) as {
          settlement_id?: string;
          id?: string;
        };
        return {
          ok: true,
          settlementId:
            data.settlement_id ?? data.id ?? `facilitator-${session.session_id}-${Date.now()}`,
        };
      }
      const rawBody = await res.text().catch(() => "");
      const body = rawBody ? redactBillingText(rawBody) : "";
      return {
        ok: false,
        error: `Facilitator returned HTTP ${res.status}${body ? `: ${body}` : ""}`,
      };
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? redactBillingText(err.message) : "Facilitator unreachable",
      };
    }
  }

  getMetrics(): X402Metrics {
    return { ...this.metrics };
  }

  async closeSession(agentId: string): Promise<X402SettleResponse> {
    const session = this.sessions.get(agentId);
    if (!session) return { settled: true, total_settled_micro_usd: 0 };
    const result = await this.settle({
      session_id: session.session_id,
      agent_id: agentId,
      payment_ids: [],
    });
    if (!result.settled && session.unsettled_micro_usd > 0) {
      return result;
    }
    this.config.wal?.append({
      kind: "x402_closed",
      ts_ms: Date.now(),
      session_id: session.session_id,
      agent_id: agentId,
    });
    this.sessions.delete(agentId);
    this.payments.delete(agentId);
    this.metrics.active_sessions = Math.max(0, this.metrics.active_sessions - 1);
    return result;
  }

  getSession(agentId: string): X402Session | null {
    return this.sessions.get(agentId) || null;
  }
  get activeSessionCount(): number {
    return this.sessions.size;
  }
  get isEnabled(): boolean {
    return this.config.enabled;
  }

  health(): {
    enabled: boolean;
    facilitator: string;
    active_sessions: number;
    metrics: X402Metrics;
  } {
    return {
      enabled: this.config.enabled,
      facilitator: this.config.facilitator_url,
      active_sessions: this.sessions.size,
      metrics: this.getMetrics(),
    };
  }

  validate(): string[] {
    const errors: string[] = [];
    if (this.config.enabled) {
      if (!this.config.facilitator_url) {
        errors.push("facilitator_url is required when X402 is enabled");
      } else {
        const urlCheck = validateFacilitatorUrl(this.config.facilitator_url);
        if (!urlCheck.ok) errors.push(urlCheck.reason);
      }
      if (!this.config.service_key && !this.config.facilitator_token) {
        errors.push("service_key is required when X402 is enabled");
      }
      if (
        this.config.strict_replay &&
        this.config.hmac_secret &&
        this.config.facilitator_token &&
        this.config.hmac_secret === this.config.facilitator_token
      ) {
        errors.push("hmac_secret MUST differ from facilitator_token");
      }
    }
    return errors;
  }
}

export function createX402Gateway(config?: Partial<X402Config>): X402Gateway {
  return new X402Gateway(config);
}

// ---------------------------------------------------------------------------
// x402 v2 / AEP-402 Base64 JSON Header Codecs (PAYMENT-REQUIRED / SIGNATURE / RESPONSE)
// ---------------------------------------------------------------------------

export const X402_V2_VERSION = 2 as const;
export const BASE_MAINNET_CAIP2 = "eip155:8453" as const;
export const BASE_USDC_CONTRACT = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" as const;
export const MAX_X402_V2_HEADER_BYTES = 16 * 1024;
const PLACEHOLDER_FA01 = "0x000000000000000000000000000000000000fa01";
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

export interface X402V2ResourceInfo {
  url: string;
  description?: string;
  mimeType?: string;
}

export interface X402V2AcceptOption {
  scheme: string;
  network: string;
  amount: string;
  asset: string;
  payTo: string;
  maxTimeoutSeconds: number;
  extra?: Record<string, unknown>;
}

export interface X402V2PaymentRequired {
  x402Version: 2;
  error?: string;
  resource: X402V2ResourceInfo;
  accepts: X402V2AcceptOption[];
  extensions?: Record<string, unknown>;
}

export interface X402V2PaymentSignature {
  x402Version: 2;
  accepted: X402V2AcceptOption;
  payload: Record<string, unknown>;
  resource?: X402V2ResourceInfo;
  extensions?: Record<string, unknown>;
}

export interface X402V2PaymentResponse {
  success: boolean;
  transaction: string;
  network: string;
  payer: string;
  aep402Receipt?: Record<string, unknown>;
}

function assertValidV2Accept(opt: X402V2AcceptOption): void {
  if (!["exact", "upto", "batch-settlement"].includes(opt.scheme)) {
    throw new Error(`Unsupported x402 v2 scheme: ${opt.scheme}`);
  }
  if (!opt.network.includes(":")) {
    throw new Error("x402 v2 network must use CAIP-2 format (e.g. eip155:8453)");
  }
  const addr = opt.payTo.trim();
  if (
    !/^0x[0-9a-fA-F]{40}$/.test(addr) ||
    addr.toLowerCase() === PLACEHOLDER_FA01 ||
    addr.toLowerCase() === ZERO_ADDRESS
  ) {
    throw new Error("x402 v2 payTo invalid, zero or placeholder (DENY on miss)");
  }
  const amt = BigInt(opt.amount);
  if (amt <= 0n) {
    throw new Error("x402 v2 amount must be positive");
  }
}

export function encodePaymentRequiredV2Header(challenge: X402V2PaymentRequired): string {
  if (challenge.x402Version !== X402_V2_VERSION || challenge.accepts.length === 0) {
    throw new Error("PAYMENT-REQUIRED v2 requires x402Version=2 and non-empty accepts");
  }
  const urlCheck = validateFacilitatorUrl(challenge.resource.url);
  if (!urlCheck.ok) throw new Error(urlCheck.reason);
  for (const opt of challenge.accepts) assertValidV2Accept(opt);
  return Buffer.from(JSON.stringify(challenge), "utf8").toString("base64");
}

export function decodePaymentRequiredV2Header(headerB64: string): X402V2PaymentRequired {
  const trimmed = headerB64.trim();
  if (!trimmed || trimmed.length > MAX_X402_V2_HEADER_BYTES) {
    throw new Error("PAYMENT-REQUIRED v2 header empty or exceeds 16 KiB");
  }
  const jsonText = Buffer.from(trimmed, "base64").toString("utf8");
  const scanned = scanX402Challenge(jsonText);
  if (!scanned.ok) throw new Error(scanned.reason);
  const parsed = JSON.parse(jsonText) as X402V2PaymentRequired;
  if (parsed.x402Version !== X402_V2_VERSION || !Array.isArray(parsed.accepts) || parsed.accepts.length === 0) {
    throw new Error("PAYMENT-REQUIRED v2 invalid x402Version or empty accepts");
  }
  const urlCheck = validateFacilitatorUrl(parsed.resource.url);
  if (!urlCheck.ok) throw new Error(urlCheck.reason);
  for (const opt of parsed.accepts) assertValidV2Accept(opt);
  return parsed;
}

export function encodePaymentSignatureV2Header(sig: X402V2PaymentSignature): string {
  if (sig.x402Version !== X402_V2_VERSION) {
    throw new Error("PAYMENT-SIGNATURE v2 requires x402Version=2");
  }
  assertValidV2Accept(sig.accepted);
  const encoded = Buffer.from(JSON.stringify(sig), "utf8").toString("base64");
  if (encoded.length > MAX_X402_V2_HEADER_BYTES) {
    throw new Error("PAYMENT-SIGNATURE v2 exceeds 16 KiB cap");
  }
  return encoded;
}

export function decodePaymentSignatureV2Header(headerB64: string): X402V2PaymentSignature {
  const trimmed = headerB64.trim();
  if (!trimmed || trimmed.length > MAX_X402_V2_HEADER_BYTES) {
    throw new Error("PAYMENT-SIGNATURE v2 empty or exceeds 16 KiB cap");
  }
  const parsed = JSON.parse(Buffer.from(trimmed, "base64").toString("utf8")) as X402V2PaymentSignature;
  if (parsed.x402Version !== X402_V2_VERSION) {
    throw new Error("PAYMENT-SIGNATURE v2 requires x402Version=2");
  }
  assertValidV2Accept(parsed.accepted);
  return parsed;
}

export function encodePaymentResponseV2Header(resp: X402V2PaymentResponse): string {
  if (!resp.transaction.trim() || !resp.payer.trim()) {
    throw new Error("PAYMENT-RESPONSE v2 requires transaction and payer");
  }
  return Buffer.from(JSON.stringify(resp), "utf8").toString("base64");
}

export function decodePaymentResponseV2Header(headerB64: string): X402V2PaymentResponse {
  return JSON.parse(Buffer.from(headerB64.trim(), "base64").toString("utf8")) as X402V2PaymentResponse;
}
