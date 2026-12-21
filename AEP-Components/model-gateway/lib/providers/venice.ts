// AEP 2.9 - Optional Venice AI (VVV / DIEM) Provider Adapter (Opt-In, Off by Default)
// Routes strictly through latticeGatedFetch and validateProviderBaseUrl (HTTPS required,
// default host api.venice.ai), authenticates via isolated-host SIGN-IN-WITH-X Base64 JSON
// headers (zero wallet keys in guest or logs), consumes DIEM credits first and gates any
// HTTP 402 POST /x402/top-up USDC refill strictly through Component 14 Economics plus the
// AEP 2.9 buyer spend firewall caps with zero third-party @x402/* packages.

import { createHash, randomBytes } from "node:crypto";
import type {
  GatewayFetch,
  GatewayFetchMeta,
  ModelConfig,
  ModelRequest,
  ModelResponse,
  ProviderAdapter,
  ProviderCallOptions,
  ProviderStreamChunk,
  TokenUsage,
} from "../types.js";
import { latticeGatedFetch } from "../../../lattice-channels/client/lattice/index.js";
import type { BudgetEnforcer } from "../../../economics/lib/budget.js";
import {
  redactBillingText,
  scanX402Challenge,
  validateFacilitatorUrl,
} from "../../../economics/lib/scanner-guard.js";
import {
  buildProviderFetchMeta,
  buildSafeHeaders,
  createLinkedAbortSignal,
  validateProviderBaseUrl,
} from "./http-utils.js";

export const VENICE_DEFAULT_BASE_URL = "https://api.venice.ai/api/v1";
export const VENICE_DEFAULT_HOST = "api.venice.ai";
export const VENICE_DEFAULT_CHAIN_ID = "eip155:8453";
export const VENICE_SIWX_MAX_TTL_SECS = 300;
export const VENICE_MAX_HEADER_BYTES = 16_384;
export const VENICE_MAX_JSON_DEPTH = 32;
export const VENICE_ROLLING_24H_WINDOW_SECS = 86_400;

const FORBIDDEN_APPROVAL_TOKENS = new Set([
  "approve",
  "approvechecked",
  "setauthority",
  "closeaccount",
  "setapprovalforall",
  "delegate",
  "increaseallowance",
]);

/** Pinned SIWX challenge fields signed strictly by the isolated host signer. */
export interface VeniceSiwxChallenge {
  origin: string;
  chain_id: string;
  uri: string;
  issued_at: string;
  expires_at: string;
  nonce: string;
}

/** Complete SIGN-IN-WITH-X JSON envelope encoded as Base64 in the request header. */
export interface VeniceSiwxEnvelope extends VeniceSiwxChallenge {
  address: string;
  signature: string;
}

/** Account DIEM headroom snapshot returned before considering any USDC top-up. */
export interface VeniceDiemBalance {
  diemBalanceMicroUsd: number;
  requiredMicroUsd: number;
  sufficient: boolean;
}

export interface VeniceDiemBalanceContext {
  baseUrl: string;
  siwxHeader: string;
  fetchImpl: GatewayFetch;
  signal: AbortSignal;
  meta: GatewayFetchMeta;
}

export type VeniceDiemBalanceProvider = (
  ctx: VeniceDiemBalanceContext,
) => Promise<VeniceDiemBalance>;

export interface VeniceX402V2Accept {
  scheme: string;
  network: string;
  amount: string;
  asset: string;
  payTo: string;
  maxTimeoutSeconds: number;
  extra?: Record<string, unknown>;
}

export interface VenicePaymentRequiredEnvelope {
  x402Version: number;
  error?: string;
  resource: {
    url: string;
    description?: string;
    mimeType?: string;
  };
  accepts: VeniceX402V2Accept[];
  extensions?: Record<string, unknown>;
}

export interface VenicePaymentResponseEnvelope {
  success: boolean;
  transaction?: string;
  network?: string;
  payer?: string;
  errorReason?: string;
}

/** Economics-governed top-up proposal evaluated before calling the isolated host signer. */
export interface VeniceTopUpPaymentProposal {
  agentId: string;
  sessionId: string;
  host: string;
  topUpUrl: string;
  network: string;
  asset: string;
  payTo: string;
  facilitatorUrl: string;
  amountAtomic: string;
  proposedMicroUsd: number;
  canonicalRequestSha256: string;
  authNonce: string;
  validBeforeUnix: number;
}

export interface VeniceSignedTopUpPayload {
  payerWallet: string;
  authNonce: string;
  authorizationKind: string;
  payload: Record<string, unknown>;
}

/**
 * Isolated host wallet signer boundary.
 * Private keys live strictly outside the gVisor guest and are never passed to or logged by
 * Model Gateway.
 */
export interface VeniceIsolatedHostSigner {
  isIsolatedOutsideCaw(): boolean;
  signSiwx(challenge: VeniceSiwxChallenge): Promise<{ address: string; signature: string }>;
  signTopUpPayment(proposal: VeniceTopUpPaymentProposal): Promise<VeniceSignedTopUpPayload>;
}

/** Buyer spend firewall caps mirroring AEP-Policy-System/reference/x402-buyer-firewall.gap. */
export interface VeniceX402TopUpPolicy {
  maxPerCallMicroUsd: number;
  rolling24hMicroUsd: number;
  allowedNetworks: string[];
  allowedAssets: string[];
  allowedFacilitators: string[];
  allowedHosts: string[];
  rejectApprovalOnly?: boolean;
  requireSignerIsolation?: boolean;
}

export interface VeniceTopUpAdmitDecision {
  allow: boolean;
  reason?: string;
}

export type VeniceTopUpAdmitHook = (
  proposal: VeniceTopUpPaymentProposal,
) => VeniceTopUpAdmitDecision | Promise<VeniceTopUpAdmitDecision>;

export interface VeniceTopUpAuditEvent {
  kind: "diem_sufficient_skip_topup" | "topup_denied" | "topup_settled" | "topup_failed";
  proposedMicroUsd: number;
  reason?: string;
  transaction?: string;
}

/** Thread-safe in-process rolling 86,400 s spend and nonce lock ledger for Venice top-ups. */
export class VeniceTopUpSpendLedger {
  private readonly locks = new Map<string, "locked" | "settled" | "released" | "uncertain">();
  private readonly events: Array<{
    key: string;
    agentId: string;
    recordedAtUnix: number;
    microUsd: number;
    active: boolean;
  }> = [];

  rolling24hSpentMicroUsd(agentId: string, nowUnix: number): number {
    const cutoff = nowUnix - VENICE_ROLLING_24H_WINDOW_SECS;
    let sum = 0;
    for (const ev of this.events) {
      if (ev.active && ev.agentId === agentId && ev.recordedAtUnix >= cutoff && ev.recordedAtUnix <= nowUnix) {
        sum += ev.microUsd;
      }
    }
    return sum;
  }

  acquireAndReserve(
    network: string,
    authNonce: string,
    agentId: string,
    microUsd: number,
    rolling24hCapMicroUsd: number,
    nowUnix: number,
  ): { ok: true } | { ok: false; reason: string } {
    const key = `${network.toLowerCase()}::${authNonce.toLowerCase()}`;
    if (this.locks.has(key)) {
      return { ok: false, reason: "Venice top-up nonce already locked (replay refused)" };
    }
    const spent = this.rolling24hSpentMicroUsd(agentId, nowUnix);
    if (spent + microUsd > rolling24hCapMicroUsd) {
      return {
        ok: false,
        reason: `Venice rolling 24h top-up cap exceeded (${spent + microUsd} > ${rolling24hCapMicroUsd} micro-USD)`,
      };
    }
    this.locks.set(key, "locked");
    this.events.push({ key, agentId, recordedAtUnix: nowUnix, microUsd, active: true });
    return { ok: true };
  }

  settle(network: string, authNonce: string, actualMicroUsd?: number): void {
    const key = `${network.toLowerCase()}::${authNonce.toLowerCase()}`;
    this.locks.set(key, "settled");
    if (actualMicroUsd !== undefined) {
      for (const ev of this.events) {
        if (ev.key === key) {
          ev.microUsd = actualMicroUsd;
        }
      }
    }
  }

  releaseDenied(network: string, authNonce: string): void {
    const key = `${network.toLowerCase()}::${authNonce.toLowerCase()}`;
    this.locks.set(key, "released");
    for (const ev of this.events) {
      if (ev.key === key) {
        ev.active = false;
      }
    }
  }

  markUncertain(network: string, authNonce: string): void {
    const key = `${network.toLowerCase()}::${authNonce.toLowerCase()}`;
    this.locks.set(key, "uncertain");
  }
}

export interface VeniceAdapterOptions {
  /** Isolated host signer producing SIWX and top-up signatures outside gVisor guest. */
  signer: VeniceIsolatedHostSigner;
  /** Outbound HTTP implementation; defaults to latticeGatedFetch. */
  fetchImpl?: GatewayFetch;
  /** CAIP-2 chain ID pinned inside SIGN-IN-WITH-X challenges (default eip155:8453). */
  chainId?: string;
  /** SIWX challenge lifetime in seconds (clamped to 1..=300, default 120). */
  siwxTtlSecs?: number;
  /** Optional DIEM balance checker invoked before any top-up decision. */
  diemBalanceProvider?: VeniceDiemBalanceProvider;
  /** Optional Component 14 Economics BudgetEnforcer gating POST /x402/top-up. */
  budgetEnforcer?: BudgetEnforcer;
  /** Buyer spend firewall caps for POST /x402/top-up (default strict DENY-on-miss caps). */
  topUpPolicy?: VeniceX402TopUpPolicy;
  /** Shared rolling 24h spend and nonce lock ledger. */
  spendLedger?: VeniceTopUpSpendLedger;
  /** Optional Admit hook called before any POST /x402/top-up signing. */
  admitTopUp?: VeniceTopUpAdmitHook;
  /** Deterministic clock override for tests (returns Unix ms). */
  nowMs?: () => number;
  /** Deterministic nonce generator override for tests. */
  nonceGenerator?: () => string;
  /** Optional sanitized audit callback (never receives raw SIWX or signature headers). */
  onAudit?: (event: VeniceTopUpAuditEvent) => void;
}

export const DEFAULT_VENICE_TOPUP_POLICY: VeniceX402TopUpPolicy = {
  maxPerCallMicroUsd: 1_000_000,
  rolling24hMicroUsd: 10_000_000,
  allowedNetworks: ["eip155:8453", "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"],
  allowedAssets: [
    "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
  ],
  allowedFacilitators: ["api.cdp.coinbase.com", "api.venice.ai"],
  allowedHosts: [VENICE_DEFAULT_HOST],
  rejectApprovalOnly: true,
  requireSignerIsolation: true,
};

interface VeniceChatResponse {
  id: string;
  model: string;
  choices: Array<{
    index: number;
    message: { role: string; content: string | null };
    finish_reason: string | null;
  }>;
  usage?: {
    prompt_tokens?: number;
    completion_tokens?: number;
    total_tokens?: number;
  };
}

interface VeniceStreamChunk {
  choices?: Array<{
    delta?: { content?: string };
    finish_reason?: string | null;
  }>;
  usage?: {
    prompt_tokens: number;
    completion_tokens: number;
    total_tokens: number;
  };
}

/** Linear byte-level JSON nesting depth guard enforced strictly before JSON.parse. */
export function checkVeniceJsonDepth(rawUtf8: string, maxDepth: number = VENICE_MAX_JSON_DEPTH): number {
  let depth = 0;
  let peak = 0;
  let inString = false;
  let escaped = false;
  for (let i = 0; i < rawUtf8.length; i++) {
    const ch = rawUtf8[i];
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === "\"") {
        inString = false;
      }
      continue;
    }
    if (ch === "\"") {
      inString = true;
    } else if (ch === "{" || ch === "[") {
      depth += 1;
      if (depth > maxDepth) {
        throw new Error(`VeniceAdapter: x402 JSON nesting depth exceeded cap ${maxDepth}`);
      }
      if (depth > peak) peak = depth;
    } else if (ch === "}" || ch === "]") {
      if (depth === 0) {
        throw new Error("VeniceAdapter: unmatched JSON closing delimiter");
      }
      depth -= 1;
    }
  }
  if (inString || depth !== 0) {
    throw new Error("VeniceAdapter: malformed JSON container");
  }
  return peak;
}

function normalizeApprovalToken(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9]/g, "").toLowerCase();
}

function assertNotApprovalOnly(accept: VeniceX402V2Accept, authorizationKind?: string): void {
  if (FORBIDDEN_APPROVAL_TOKENS.has(normalizeApprovalToken(accept.scheme))) {
    throw new Error(`VeniceAdapter: allowance-only scheme '${accept.scheme}' refused (DENY on miss)`);
  }
  if (authorizationKind && FORBIDDEN_APPROVAL_TOKENS.has(normalizeApprovalToken(authorizationKind))) {
    throw new Error(`VeniceAdapter: allowance-only authorizationKind '${authorizationKind}' refused`);
  }
  if (accept.extra) {
    for (const key of ["instruction", "method", "authorizationKind", "authorization_kind", "action"]) {
      const val = accept.extra[key];
      if (typeof val === "string" && FORBIDDEN_APPROVAL_TOKENS.has(normalizeApprovalToken(val))) {
        throw new Error(`VeniceAdapter: allowance-only extra.${key}='${val}' refused`);
      }
    }
  }
}

function isAllZeroHexOrBlank(sig: string): boolean {
  const trimmed = sig.trim();
  if (!trimmed) return true;
  const stripped = trimmed.startsWith("0x") || trimmed.startsWith("0X") ? trimmed.slice(2) : trimmed;
  return stripped.length > 0 && /^0+$/.test(stripped);
}

/** Validate and bound-check an HTTP 402 PAYMENT-REQUIRED Base64 JSON header. */
export function decodeVenicePaymentRequiredHeader(rawB64: string): VenicePaymentRequiredEnvelope {
  const trimmed = rawB64.trim();
  if (!trimmed) {
    throw new Error("VeniceAdapter: empty PAYMENT-REQUIRED header (DENY on miss)");
  }
  if (trimmed.length > VENICE_MAX_HEADER_BYTES) {
    throw new Error(
      `VeniceAdapter: PAYMENT-REQUIRED header exceeds ${VENICE_MAX_HEADER_BYTES} bytes`,
    );
  }
  const decodedBuf = Buffer.from(trimmed, "base64");
  if (decodedBuf.length === 0 || decodedBuf.length > VENICE_MAX_HEADER_BYTES) {
    throw new Error("VeniceAdapter: invalid or oversized decoded PAYMENT-REQUIRED header");
  }
  const utf8 = decodedBuf.toString("utf8");
  checkVeniceJsonDepth(utf8, VENICE_MAX_JSON_DEPTH);
  const scan = scanX402Challenge(utf8);
  if (!scan.ok) {
    throw new Error(`VeniceAdapter: ${scan.reason}`);
  }
  const parsed = JSON.parse(utf8) as Partial<VenicePaymentRequiredEnvelope>;
  if (parsed.x402Version !== 2) {
    throw new Error(`VeniceAdapter: unsupported x402Version ${String(parsed.x402Version)} (v2 required)`);
  }
  if (!Array.isArray(parsed.accepts) || parsed.accepts.length === 0) {
    throw new Error("VeniceAdapter: PAYMENT-REQUIRED accepts array must be non-empty");
  }
  if (!parsed.resource || typeof parsed.resource.url !== "string" || !parsed.resource.url.trim()) {
    throw new Error("VeniceAdapter: PAYMENT-REQUIRED resource.url must be non-empty");
  }
  return parsed as VenicePaymentRequiredEnvelope;
}

/** Strictly validate Venice baseUrl: HTTPS mandatory everywhere + host allowlist enforced. */
export function validateVeniceBaseUrl(baseUrl: string, allowedHosts?: string[]): string {
  let parsed: URL;
  try {
    parsed = new URL(baseUrl);
  } catch {
    throw new Error(`VeniceAdapter: invalid baseUrl`);
  }
  if (parsed.protocol !== "https:") {
    throw new Error(`VeniceAdapter: HTTPS is mandatory for Venice baseUrl (refused ${parsed.protocol})`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("VeniceAdapter: userinfo in baseUrl is refused");
  }
  return validateProviderBaseUrl({
    adapterName: "VeniceAdapter",
    baseUrl,
    defaultHost: VENICE_DEFAULT_HOST,
    usingEnvKey: true,
    hasCredentials: true,
    ...(allowedHosts !== undefined ? { allowedHosts } : {}),
  });
}

function canonicalTopUpDigestSha256(method: string, url: URL, bodyBytes: Buffer): string {
  const h = createHash("sha256");
  h.update("aep-x402-canonical-request-v1\0");
  const push = (buf: Buffer) => {
    const lenBuf = Buffer.alloc(8);
    lenBuf.writeBigUInt64BE(BigInt(buf.length));
    h.update(lenBuf);
    h.update(buf);
  };
  push(Buffer.from(method.toUpperCase(), "utf8"));
  push(Buffer.from(url.protocol.replace(/:$/, "").toLowerCase(), "utf8"));
  push(Buffer.from(url.hostname.toLowerCase(), "utf8"));
  push(Buffer.from(url.pathname, "utf8"));
  const sortedQuery = Array.from(url.searchParams.entries())
    .sort(([aK, aV], [bK, bV]) => (aK === bK ? aV.localeCompare(bV) : aK.localeCompare(bK)))
    .map(([k, v]) => (v ? `${k}=${v}` : k))
    .join("&");
  push(Buffer.from(sortedQuery, "utf8"));
  push(bodyBytes);
  return h.digest("hex");
}

function parsePositiveAtomicMicroUsd(rawAmount: string): number {
  const trimmed = rawAmount.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`VeniceAdapter: accept.amount must be a positive decimal integer`);
  }
  const big = BigInt(trimmed);
  if (big <= 0n || big > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error("VeniceAdapter: accept.amount out of safe positive integer bounds");
  }
  return Number(big);
}

export interface VeniceAdapterMetrics {
  diemServedCount: number;
  diemSkippedWhenSufficientCount: number;
  topUpDeniedCount: number;
  topUpSettledCount: number;
  topUpCapBypassCount: number;
}

/**
 * Opt-in Venice AI (VVV / DIEM) Model Gateway adapter.
 * Not registered by default in ProviderRegistry; callers opt in explicitly.
 */
export class VeniceAdapter implements ProviderAdapter {
  readonly provider = "venice" as const;
  private readonly signer: VeniceIsolatedHostSigner;
  private readonly fetchImpl: GatewayFetch;
  private readonly chainId: string;
  private readonly siwxTtlSecs: number;
  private readonly diemBalanceProvider: VeniceDiemBalanceProvider | undefined;
  private readonly budgetEnforcer: BudgetEnforcer | undefined;
  private readonly topUpPolicy: VeniceX402TopUpPolicy;
  private readonly allowedHostsLower: Set<string>;
  private readonly allowedNetworksLower: Set<string>;
  private readonly allowedAssetsLower: Set<string>;
  private readonly allowedFacilitatorsLower: Set<string>;
  private readonly spendLedger: VeniceTopUpSpendLedger;
  private readonly admitTopUp: VeniceTopUpAdmitHook | undefined;
  private readonly nowMs: () => number;
  private readonly nonceGenerator: () => string;
  private readonly onAudit: ((event: VeniceTopUpAuditEvent) => void) | undefined;
  private readonly metrics: VeniceAdapterMetrics = {
    diemServedCount: 0,
    diemSkippedWhenSufficientCount: 0,
    topUpDeniedCount: 0,
    topUpSettledCount: 0,
    topUpCapBypassCount: 0,
  };

  constructor(options: VeniceAdapterOptions) {
    if (!options?.signer) {
      throw new Error("VeniceAdapter: isolated host signer is mandatory (DENY on miss)");
    }
    this.signer = options.signer;
    this.fetchImpl = options.fetchImpl ?? latticeGatedFetch;
    this.chainId = options.chainId ?? VENICE_DEFAULT_CHAIN_ID;
    this.siwxTtlSecs = Math.min(
      VENICE_SIWX_MAX_TTL_SECS,
      Math.max(1, Math.floor(options.siwxTtlSecs ?? 120)),
    );
    this.diemBalanceProvider = options.diemBalanceProvider;
    this.budgetEnforcer = options.budgetEnforcer;
    this.topUpPolicy = options.topUpPolicy ?? DEFAULT_VENICE_TOPUP_POLICY;
    this.allowedHostsLower = new Set(this.topUpPolicy.allowedHosts.map((h) => h.toLowerCase()));
    this.allowedNetworksLower = new Set(
      this.topUpPolicy.allowedNetworks.map((n) => n.toLowerCase()),
    );
    this.allowedAssetsLower = new Set(this.topUpPolicy.allowedAssets.map((a) => a.toLowerCase()));
    this.allowedFacilitatorsLower = new Set(
      this.topUpPolicy.allowedFacilitators.map((f) => f.toLowerCase()),
    );
    this.spendLedger = options.spendLedger ?? new VeniceTopUpSpendLedger();
    this.admitTopUp = options.admitTopUp;
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.nonceGenerator = options.nonceGenerator ?? (() => randomBytes(16).toString("hex"));
    this.onAudit = options.onAudit;
  }

  /** Return live execution counters (never exposes credentials or SIWX headers). */
  getMetrics(): VeniceAdapterMetrics {
    return { ...this.metrics };
  }

  async complete(
    request: ModelRequest,
    config: ModelConfig,
    options?: ProviderCallOptions,
  ): Promise<ModelResponse> {
    const start = this.nowMs();
    const { baseUrl, signal, cleanup, meta } = this.prepareTransport(config, options);
    const endpoint = `${baseUrl}/chat/completions`;
    const body = this.buildChatBody(request, config, false);

    try {
      const res = await this.executeWithDiemFirstAndTopUp(
        baseUrl,
        endpoint,
        body,
        config,
        options,
        signal,
        meta,
      );

      if (!res.ok) {
        const text = redactBillingText(await res.text());
        throw new Error(`Venice API ${res.status}: ${text}`);
      }

      const data = (await res.json()) as VeniceChatResponse;
      const content = data.choices?.[0]?.message?.content ?? "";
      const promptTokens = data.usage?.prompt_tokens ?? 0;
      const completionTokens = data.usage?.completion_tokens ?? 0;
      const totalTokens = data.usage?.total_tokens ?? promptTokens + completionTokens;

      return {
        content,
        model: data.model ?? request.model ?? config.model,
        provider: "venice",
        usage: {
          inputTokens: promptTokens,
          outputTokens: completionTokens,
          totalTokens,
        },
        finishReason: this.mapFinishReason(data.choices?.[0]?.finish_reason),
        latencyMs: Math.max(0, this.nowMs() - start),
        raw: data,
      };
    } finally {
      cleanup();
    }
  }

  async *stream(
    request: ModelRequest,
    config: ModelConfig,
    options?: ProviderCallOptions,
  ): AsyncGenerator<ProviderStreamChunk, void, unknown> {
    const { baseUrl, signal, cleanup, meta } = this.prepareTransport(config, options);
    const endpoint = `${baseUrl}/chat/completions`;
    const body = this.buildChatBody(request, config, true);

    try {
      const res = await this.executeWithDiemFirstAndTopUp(
        baseUrl,
        endpoint,
        body,
        config,
        options,
        signal,
        meta,
      );

      if (!res.ok) {
        const text = redactBillingText(await res.text());
        throw new Error(`Venice API ${res.status}: ${text}`);
      }
      if (!res.body) {
        throw new Error("VeniceAdapter: no response body for streaming");
      }

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      let capturedUsage: TokenUsage | undefined;
      let finishReasonSeen = false;

      try {
        while (true) {
          if (signal.aborted) {
            await reader.cancel().catch(() => {});
            throw new Error("Venice stream aborted");
          }
          const { done, value } = await reader.read();
          if (done) break;

          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split("\n");
          buffer = lines.pop() ?? "";

          for (const line of lines) {
            if (!line.startsWith("data: ")) continue;
            const payload = line.slice(6).trim();
            if (payload === "[DONE]") {
              yield capturedUsage
                ? { content: "", done: true, usage: capturedUsage }
                : { content: "", done: true };
              return;
            }
            try {
              const chunk = JSON.parse(payload) as VeniceStreamChunk;
              if (chunk.usage) {
                capturedUsage = {
                  inputTokens: chunk.usage.prompt_tokens,
                  outputTokens: chunk.usage.completion_tokens,
                  totalTokens: chunk.usage.total_tokens,
                };
              }
              const delta = chunk.choices?.[0]?.delta?.content;
              if (delta && !finishReasonSeen) {
                yield { content: delta, done: false };
              }
              if (chunk.choices?.[0]?.finish_reason) {
                finishReasonSeen = true;
                if (capturedUsage) {
                  yield { content: "", done: true, usage: capturedUsage };
                  return;
                }
              }
            } catch {
              // Skip malformed SSE lines cleanly.
            }
          }
        }
      } finally {
        reader.releaseLock();
      }

      yield capturedUsage
        ? { content: "", done: true, usage: capturedUsage }
        : { content: "", done: true };
    } finally {
      cleanup();
    }
  }

  private prepareTransport(config: ModelConfig, options?: ProviderCallOptions): {
    baseUrl: string;
    timeoutMs: number;
    signal: AbortSignal;
    cleanup: () => void;
    meta: GatewayFetchMeta;
  } {
    if ((this.topUpPolicy.requireSignerIsolation ?? true) && !this.signer.isIsolatedOutsideCaw()) {
      throw new Error(
        "VeniceAdapter: signer must be isolated outside the gVisor guest (DENY on miss)",
      );
    }
    const baseUrl = validateVeniceBaseUrl(
      config.baseUrl ?? VENICE_DEFAULT_BASE_URL,
      options?.allowedHosts,
    );
    const timeoutMs = config.timeoutMs ?? 120000;
    const { signal, cleanup } = createLinkedAbortSignal(timeoutMs, options?.signal);
    const meta = buildProviderFetchMeta("ch-venice", "venice", options, timeoutMs);
    return { baseUrl, timeoutMs, signal, cleanup, meta };
  }

  private buildChatBody(
    request: ModelRequest,
    config: ModelConfig,
    stream: boolean,
  ): Record<string, unknown> {
    const body: Record<string, unknown> = {
      model: request.model ?? config.model,
      messages: request.messages.map((m) => ({ role: m.role, content: m.content })),
      max_tokens: request.maxTokens ?? config.maxTokens ?? 4096,
    };
    if (stream) {
      body.stream = true;
      body.stream_options = { include_usage: true };
    }
    if (request.temperature !== undefined) body.temperature = request.temperature;
    else if (config.temperature !== undefined) body.temperature = config.temperature;
    if (request.topP !== undefined) body.top_p = request.topP;
    else if (config.topP !== undefined) body.top_p = config.topP;
    const stops = request.stopSequences ?? config.stopSequences;
    if (stops && stops.length > 0) body.stop = stops;
    return body;
  }

  private async buildSiwxHeader(uri: string): Promise<string> {
    if ((this.topUpPolicy.requireSignerIsolation ?? true) && !this.signer.isIsolatedOutsideCaw()) {
      throw new Error(
        "VeniceAdapter: isolated host signer check failed before SIGN-IN-WITH-X signing",
      );
    }
    const parsed = new URL(uri);
    const now = this.nowMs();
    const challenge: VeniceSiwxChallenge = {
      origin: parsed.origin,
      chain_id: this.chainId,
      uri: parsed.toString(),
      issued_at: new Date(now).toISOString(),
      expires_at: new Date(now + this.siwxTtlSecs * 1000).toISOString(),
      nonce: this.nonceGenerator(),
    };
    const signed = await this.signer.signSiwx(challenge);
    if (!signed?.address?.trim() || isAllZeroHexOrBlank(signed?.signature ?? "")) {
      throw new Error("VeniceAdapter: isolated host signer returned empty or zero SIWX signature");
    }
    const envelope: VeniceSiwxEnvelope = {
      ...challenge,
      address: signed.address.trim(),
      signature: signed.signature.trim(),
    };
    const encoded = Buffer.from(JSON.stringify(envelope), "utf8").toString("base64");
    if (encoded.length > VENICE_MAX_HEADER_BYTES) {
      throw new Error("VeniceAdapter: encoded SIGN-IN-WITH-X header exceeds byte cap");
    }
    return encoded;
  }

  private async executeWithDiemFirstAndTopUp(
    baseUrl: string,
    endpoint: string,
    body: Record<string, unknown>,
    config: ModelConfig,
    options: ProviderCallOptions | undefined,
    signal: AbortSignal,
    meta: GatewayFetchMeta,
  ): Promise<Response> {
    const siwxHeader = await this.buildSiwxHeader(endpoint);
    let diemBalance: VeniceDiemBalance | undefined;
    if (this.diemBalanceProvider) {
      diemBalance = await this.diemBalanceProvider({
        baseUrl,
        siwxHeader,
        fetchImpl: this.fetchImpl,
        signal,
        meta,
      });
    }

    const headers = buildSafeHeaders(
      {
        "Content-Type": "application/json",
        "SIGN-IN-WITH-X": siwxHeader,
      },
      config.headers,
    );

    const firstRes = await this.fetchImpl(
      endpoint,
      {
        method: "POST",
        headers,
        body: JSON.stringify(body),
        signal,
      },
      meta,
    );

    if (firstRes.status !== 402) {
      if (firstRes.ok) {
        this.metrics.diemServedCount += 1;
        if (diemBalance?.sufficient) {
          this.onAudit?.({
            kind: "diem_sufficient_skip_topup",
            proposedMicroUsd: 0,
            reason: "DIEM credits satisfied inference request without USDC top-up",
          });
        }
      }
      return firstRes;
    }

    // DIEM-first invariant: if account headroom is already sufficient, NEVER issue a USDC top-up.
    const headerDiemStr = firstRes.headers.get("x-venice-balance-diem");
    const headerDiemVal = headerDiemStr !== null ? Number(headerDiemStr) : NaN;
    const diemSufficient =
      diemBalance?.sufficient === true ||
      (diemBalance !== undefined && diemBalance.diemBalanceMicroUsd >= diemBalance.requiredMicroUsd) ||
      (Number.isFinite(headerDiemVal) && headerDiemVal > 0 && diemBalance === undefined);

    if (diemSufficient) {
      this.onAudit?.({
        kind: "diem_sufficient_skip_topup",
        proposedMicroUsd: 0,
        reason: "HTTP 402 received while DIEM balance is sufficient; refusing unnecessary USDC top-up",
      });
      throw new Error(
        "VeniceAdapter: DIEM credit balance is sufficient; refusing unnecessary POST /x402/top-up",
      );
    }

    const paymentRequiredRaw =
      firstRes.headers.get("PAYMENT-REQUIRED") ?? firstRes.headers.get("payment-required");
    if (!paymentRequiredRaw) {
      throw new Error("VeniceAdapter: HTTP 402 missing PAYMENT-REQUIRED header (DENY on miss)");
    }

    await this.executeGovernedTopUp(
      baseUrl,
      paymentRequiredRaw,
      config,
      options,
      signal,
      meta,
    );

    // Retry inference once with a fresh pinned SIWX header after governed top-up settles.
    const retrySiwx = await this.buildSiwxHeader(endpoint);
    const retryHeaders = buildSafeHeaders(
      {
        "Content-Type": "application/json",
        "SIGN-IN-WITH-X": retrySiwx,
      },
      config.headers,
    );
    return this.fetchImpl(
      endpoint,
      {
        method: "POST",
        headers: retryHeaders,
        body: JSON.stringify(body),
        signal,
      },
      meta,
    );
  }

  private async executeGovernedTopUp(
    baseUrl: string,
    paymentRequiredRaw: string,
    config: ModelConfig,
    options: ProviderCallOptions | undefined,
    signal: AbortSignal,
    meta: GatewayFetchMeta,
  ): Promise<void> {
    const challenge = decodeVenicePaymentRequiredHeader(paymentRequiredRaw);
    const accept = this.selectAllowedAccept(challenge);
    const proposedMicroUsd = parsePositiveAtomicMicroUsd(accept.amount);
    const topUpUrl = `${baseUrl}/x402/top-up`;
    const parsedTopUp = new URL(topUpUrl);
    const topUpHost = parsedTopUp.hostname.toLowerCase();

    if (!this.allowedHostsLower.has(topUpHost)) {
      this.emitDenied(proposedMicroUsd, `top-up host '${topUpHost}' not allowlisted`);
      throw new Error(`VeniceAdapter: top-up host '${topUpHost}' not allowlisted (DENY on miss)`);
    }

    const facilitatorUrl =
      typeof accept.extra?.facilitator === "string" && accept.extra.facilitator.trim()
        ? accept.extra.facilitator.trim()
        : `https://${VENICE_DEFAULT_HOST}/api/v1/x402/facilitator`;
    const facCheck = validateFacilitatorUrl(facilitatorUrl);
    if (!facCheck.ok) {
      this.emitDenied(proposedMicroUsd, facCheck.reason);
      throw new Error(`VeniceAdapter: ${facCheck.reason}`);
    }
    const facHost = new URL(facilitatorUrl).hostname.toLowerCase();
    if (!this.allowedFacilitatorsLower.has(facHost)) {
      this.emitDenied(proposedMicroUsd, `facilitator host '${facHost}' not allowlisted`);
      throw new Error(`VeniceAdapter: facilitator host '${facHost}' not allowlisted (DENY on miss)`);
    }

    if (proposedMicroUsd > this.topUpPolicy.maxPerCallMicroUsd) {
      const msg = `Venice top-up ${proposedMicroUsd} micro-USD exceeds max_per_call_micro_usd ${this.topUpPolicy.maxPerCallMicroUsd} (DENY on miss)`;
      this.emitDenied(proposedMicroUsd, msg);
      throw new Error(`VeniceAdapter: ${msg}`);
    }

    const nowMs = this.nowMs();
    const nowUnix = Math.floor(nowMs / 1000);
    const agentId = options?.agentId ?? meta.agentId;
    const sessionId = options?.sessionId ?? "venice-session";

    const spent24h = this.spendLedger.rolling24hSpentMicroUsd(agentId, nowUnix);
    if (spent24h + proposedMicroUsd > this.topUpPolicy.rolling24hMicroUsd) {
      const msg = `Venice top-up projected 24h spend ${spent24h + proposedMicroUsd} exceeds rolling_24h_micro_usd ${this.topUpPolicy.rolling24hMicroUsd} (DENY on miss)`;
      this.emitDenied(proposedMicroUsd, msg);
      throw new Error(`VeniceAdapter: ${msg}`);
    }

    // Component 14 Economics BudgetEnforcer check strictly BEFORE signer or POST /x402/top-up.
    const budgetEstimate = {
      model: config.model,
      provider: "venice",
      estimated_input_tokens: 0,
      estimated_output_tokens: 0,
      estimated_prompt_micro_usd: proposedMicroUsd,
      estimated_completion_micro_usd: 0,
      price_per_million_prompt: 0,
      price_per_million_completion: 0,
      from_cache: false,
    };
    const budgetScope = options?.sessionId ?? agentId;
    if (this.budgetEnforcer) {
      const status = this.budgetEnforcer.check(budgetEstimate, budgetScope, nowMs);
      if (!status.allowed) {
        const msg = status.reason ?? "Component 14 Economics budget cap exceeded";
        this.emitDenied(proposedMicroUsd, msg);
        throw new Error(`VeniceAdapter: Economics denied top-up: ${msg}`);
      }
    }

    const topUpBodyObj = {
      amount_atomic: accept.amount,
      network: accept.network,
      asset: accept.asset,
      pay_to: accept.payTo,
    };
    const topUpBodyStr = JSON.stringify(topUpBodyObj);
    const authNonce = this.nonceGenerator();
    const proposal: VeniceTopUpPaymentProposal = {
      agentId,
      sessionId,
      host: topUpHost,
      topUpUrl,
      network: accept.network,
      asset: accept.asset,
      payTo: accept.payTo,
      facilitatorUrl,
      amountAtomic: accept.amount,
      proposedMicroUsd,
      canonicalRequestSha256: canonicalTopUpDigestSha256(
        "POST",
        parsedTopUp,
        Buffer.from(topUpBodyStr, "utf8"),
      ),
      authNonce,
      validBeforeUnix: nowUnix + Math.max(1, Math.min(3600, accept.maxTimeoutSeconds || 300)),
    };

    if (this.admitTopUp) {
      const verdict = await this.admitTopUp(proposal);
      if (!verdict.allow) {
        const msg = verdict.reason ?? "Admit denied Venice top-up";
        this.emitDenied(proposedMicroUsd, msg);
        throw new Error(`VeniceAdapter: ${msg}`);
      }
    }

    if ((this.topUpPolicy.requireSignerIsolation ?? true) && !this.signer.isIsolatedOutsideCaw()) {
      this.emitDenied(proposedMicroUsd, "isolated host signer required");
      throw new Error("VeniceAdapter: isolated host signer required before top-up signing");
    }

    // Acquire atomic nonce lock + reserve spend strictly BEFORE calling signTopUpPayment.
    const lockRes = this.spendLedger.acquireAndReserve(
      accept.network,
      authNonce,
      agentId,
      proposedMicroUsd,
      this.topUpPolicy.rolling24hMicroUsd,
      nowUnix,
    );
    if (!lockRes.ok) {
      this.emitDenied(proposedMicroUsd, lockRes.reason);
      throw new Error(`VeniceAdapter: ${lockRes.reason}`);
    }

    let budgetReserved = false;
    if (this.budgetEnforcer) {
      this.budgetEnforcer.record(budgetEstimate, budgetScope, nowMs);
      budgetReserved = true;
    }

    try {
      const signedPayment = await this.signer.signTopUpPayment(proposal);
      if (signedPayment.authNonce !== proposal.authNonce) {
        throw new Error(
          "VeniceAdapter: isolated host signer returned mismatched authNonce (DENY on miss)",
        );
      }
      const sigField = signedPayment.payload?.signature;
      if (typeof sigField === "string" && isAllZeroHexOrBlank(sigField)) {
        throw new Error("VeniceAdapter: isolated host signer returned all-zero top-up signature");
      }
      if (this.topUpPolicy.rejectApprovalOnly ?? true) {
        assertNotApprovalOnly(accept, signedPayment.authorizationKind);
      }

      const paymentSigEnvelope = {
        x402Version: 2,
        resource: challenge.resource,
        accepted: accept,
        payload: signedPayment.payload,
        extensions: challenge.extensions ?? {},
      };
      const paymentSigHeader = Buffer.from(JSON.stringify(paymentSigEnvelope), "utf8").toString(
        "base64",
      );
      if (paymentSigHeader.length > VENICE_MAX_HEADER_BYTES) {
        throw new Error("VeniceAdapter: PAYMENT-SIGNATURE header exceeds byte cap");
      }

      const topUpSiwx = await this.buildSiwxHeader(topUpUrl);
      const topUpHeaders = buildSafeHeaders(
        {
          "Content-Type": "application/json",
          "SIGN-IN-WITH-X": topUpSiwx,
          "PAYMENT-SIGNATURE": paymentSigHeader,
        },
        config.headers,
      );

      const topUpRes = await this.fetchImpl(
        topUpUrl,
        {
          method: "POST",
          headers: topUpHeaders,
          body: topUpBodyStr,
          signal,
        },
        meta,
      );

      if (!topUpRes.ok) {
        if (topUpRes.status >= 400 && topUpRes.status < 500) {
          this.spendLedger.releaseDenied(accept.network, authNonce);
          if (budgetReserved && this.budgetEnforcer) {
            this.budgetEnforcer.release(budgetEstimate, budgetScope, nowMs);
          }
        } else {
          this.spendLedger.markUncertain(accept.network, authNonce);
        }
        const errText = redactBillingText(await topUpRes.text());
        this.onAudit?.({
          kind: "topup_failed",
          proposedMicroUsd,
          reason: `HTTP ${topUpRes.status}`,
        });
        throw new Error(`VeniceAdapter: POST /x402/top-up failed with ${topUpRes.status}: ${errText}`);
      }

      const payRespHeader =
        topUpRes.headers.get("PAYMENT-RESPONSE") ?? topUpRes.headers.get("payment-response");
      let txHash: string | undefined;
      if (payRespHeader) {
        const decoded = Buffer.from(payRespHeader.trim(), "base64").toString("utf8");
        checkVeniceJsonDepth(decoded, VENICE_MAX_JSON_DEPTH);
        const payResp = JSON.parse(decoded) as Partial<VenicePaymentResponseEnvelope>;
        if (payResp.success !== true) {
          this.spendLedger.markUncertain(accept.network, authNonce);
          throw new Error(
            `VeniceAdapter: POST /x402/top-up PAYMENT-RESPONSE success=false (${payResp.errorReason ?? "unknown"})`,
          );
        }
        txHash = payResp.transaction;
      }

      this.spendLedger.settle(accept.network, authNonce, proposedMicroUsd);
      this.metrics.topUpSettledCount += 1;
      if (budgetReserved && this.budgetEnforcer) {
        this.budgetEnforcer.recordCleanCompletion(budgetScope);
      }
      this.onAudit?.({
        kind: "topup_settled",
        proposedMicroUsd,
        ...(txHash !== undefined ? { transaction: txHash } : {}),
      });
    } catch (err) {
      if (err instanceof Error && !err.message.includes("POST /x402/top-up failed") && !err.message.includes("PAYMENT-RESPONSE")) {
        this.spendLedger.releaseDenied(accept.network, authNonce);
        if (budgetReserved && this.budgetEnforcer) {
          this.budgetEnforcer.release(budgetEstimate, budgetScope, nowMs);
        }
      }
      throw err;
    }
  }

  private selectAllowedAccept(challenge: VenicePaymentRequiredEnvelope): VeniceX402V2Accept {
    for (const accept of challenge.accepts) {
      if (this.topUpPolicy.rejectApprovalOnly ?? true) {
        assertNotApprovalOnly(accept);
      }
      if (
        this.allowedNetworksLower.has(accept.network.toLowerCase()) &&
        this.allowedAssetsLower.has(accept.asset.toLowerCase())
      ) {
        return accept;
      }
    }
    throw new Error(
      "VeniceAdapter: no PAYMENT-REQUIRED accept rail matches allowedNetworks and allowedAssets (DENY on miss)",
    );
  }

  private emitDenied(proposedMicroUsd: number, reason: string): void {
    this.metrics.topUpDeniedCount += 1;
    this.onAudit?.({ kind: "topup_denied", proposedMicroUsd, reason });
  }

  private mapFinishReason(reason: string | null | undefined): ModelResponse["finishReason"] {
    switch (reason) {
      case "stop":
        return "stop";
      case "length":
        return "length";
      case "content_filter":
        return "content_filter";
      default:
        return "unknown";
    }
  }
}
