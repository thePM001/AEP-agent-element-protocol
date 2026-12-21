// AEP 2.9 - Model Gateway Types
// Provider-agnostic types for governed LLM interactions.
// Every model call passes through the full AEP evaluation chain.

import { z } from "zod";

// Provider Identification ------------------------------------------

export const ModelProviderSchema = z.enum([
  "anthropic",
  "openai",
  "ollama",
  "custom",
  "venice",
]);

export type ModelProvider = z.infer<typeof ModelProviderSchema>;

// Model Configuration ----------------------------------------------

export const ModelConfigSchema = z.object({
  provider: ModelProviderSchema,
  model: z.string().min(1),
  apiKey: z.string().optional(),
  baseUrl: z.string().optional(),
  maxTokens: z.number().positive().optional().default(4096),
  temperature: z.number().min(0).max(2).optional().default(1),
  topP: z.number().min(0).max(1).optional(),
  stopSequences: z.array(z.string()).optional().default([]),
  headers: z.record(z.string(), z.string()).prefault({}),
  timeoutMs: z.number().positive().optional().default(120000),
});

export type ModelConfig = z.infer<typeof ModelConfigSchema>;

// Model Request ----------------------------------------------------

export const ModelMessageSchema = z.object({
  role: z.enum(["system", "user", "assistant"]),
  content: z.string(),
});

export type ModelMessage = z.infer<typeof ModelMessageSchema>;

export const ModelRequestSchema = z.object({
  messages: z.array(ModelMessageSchema).min(1),
  model: z.string().min(1).optional(),
  maxTokens: z.number().positive().optional(),
  temperature: z.number().min(0).max(2).optional(),
  topP: z.number().min(0).max(1).optional(),
  stopSequences: z.array(z.string()).optional(),
  stream: z.boolean().optional().default(false),
});

export type ModelRequest = z.infer<typeof ModelRequestSchema>;

// Token Usage ------------------------------------------------------

export interface TokenUsage {
  inputTokens: number;
  outputTokens: number;
  totalTokens: number;
}

// Raw Model Response (from provider adapter) -----------------------

export interface ModelResponse {
  content: string;
  model: string;
  provider: ModelProvider;
  usage: TokenUsage;
  finishReason: "stop" | "length" | "content_filter" | "error" | "unknown";
  latencyMs: number;
  raw?: unknown;
}

// Governance Verdict Metadata --------------------------------------

export interface ClosedWallInfo {
  id: string;
  reason: string;
}

export type ParallelMode = "race" | "hedged" | "consensus";

export interface ParallelDispatchConfig {
  mode: ParallelMode;
  candidates: ModelConfig[];
  maxConcurrency?: number;
  hedgeDelayMs?: number;
  minQuorum?: number;
}

// Governed Model Response (post-evaluation chain) ------------------

export interface GovernedModelResponse {
  content: string;
  model: string;
  provider: ModelProvider;
  usage: TokenUsage;
  cost: {
    inputCost: number;
    outputCost: number;
    totalCost: number;
    currency: string;
  };
  governance: {
    sessionId: string;
    scanPassed: boolean;
    scanFindings: string[];
    recoveryAttempted: boolean;
    recoverySucceeded: boolean;
    trustDelta: number;
    promptOptimised: boolean;
    /** Set when the response content was withheld by governance. */
    aborted?: boolean;
    /** Set when soft scanner findings were not recovered and content was withheld. */
    softDenied?: boolean;
    /** Policy gate decision for this call. */
    policyDecision?: "allow" | "deny" | "gate";
    /** Admit gate outcome when an Admit gate is wired. */
    admitAllowed?: boolean;
    /** Closed Admit walls if any were collected. */
    closedWalls?: ClosedWallInfo[];
    /** True when a secondary healthy provider served the request via fallback. */
    fallbackUsed?: boolean;
    /** Ordered list of providers attempted for this request. */
    attemptedProviders?: ModelProvider[];
    /** Parallel dispatch mode when parallel routing was used. */
    parallelMode?: ParallelMode;
  };
  finishReason: "stop" | "length" | "content_filter" | "error" | "unknown";
  latencyMs: number;
}

// Streaming Chunk --------------------------------------------------

export interface GovernedChunk {
  content: string;
  done: boolean;
  accumulated: string;
  index: number;
  usage?: TokenUsage;
  cost?: GovernedModelResponse["cost"];
  governance?: {
    aborted: boolean;
    reason?: string;
    findings?: string[];
    violations?: Array<{ rule: string; reason: string }>;
    softDenied?: boolean;
    accumulatedSha256?: string;
    accumulatedLength?: number;
  };
}

// Outbound HTTP used by provider adapters ---------------------------

/** Audit metadata every adapter attaches to its outbound request. */
export interface GatewayFetchMeta {
  agentId: string;
  channelId: string;
  gateway: string;
  sessionId?: string;
  contractId?: string;
  timeoutMs?: number;
}

/**
 * Outbound HTTP function used by provider adapters. Defaults to the
 * lattice-gated fetch; tests and embedders may inject their own.
 */
export type GatewayFetch = (
  url: string,
  init: RequestInit,
  meta: GatewayFetchMeta,
) => Promise<Response>;

export interface ProviderCallOptions {
  signal?: AbortSignal;
  sessionId?: string;
  agentId?: string;
  channelId?: string;
  contractId?: string;
  apiKeyEnv?: string;
  allowedHosts?: string[];
}

export interface ProviderStreamChunk {
  content: string;
  done: boolean;
  usage?: TokenUsage;
}

// Provider Adapter Interface ---------------------------------------

export interface ProviderAdapter {
  readonly provider: ModelProvider;

  /** Send a completion request and return the full response. */
  complete(
    request: ModelRequest,
    config: ModelConfig,
    options?: ProviderCallOptions,
  ): Promise<ModelResponse>;

  /** Stream a completion request, yielding chunks and optional closing token usage. */
  stream(
    request: ModelRequest,
    config: ModelConfig,
    options?: ProviderCallOptions,
  ): AsyncGenerator<ProviderStreamChunk, void, unknown>;
}

// Policy Configuration for Model Gateway ---------------------------

export const ModelGatewayPolicySchema = z.object({
  enabled: z.boolean().optional().default(false),
  default_provider: ModelProviderSchema.optional(),
  default_model: z.string().optional(),
  scan_output: z.boolean().optional().default(true),
  scan_input: z.boolean().optional().default(true),
  optimise_prompts: z.boolean().optional().default(true),
  max_retries: z.number().nonnegative().optional().default(2),
  cost_tracking: z.boolean().optional().default(true),
  providers: z.record(z.string(), z.object({
    api_key_env: z.string().optional(),
    base_url: z.string().optional(),
    models: z.array(z.string()).optional().default([]),
    cost_per_million_input: z.number().nonnegative().optional(),
    cost_per_million_output: z.number().nonnegative().optional(),
  })).prefault({}),
}).optional();

/**
 * Returns true when a parsed model_gateway block carries only per-provider cost rates
 * (legacy pricing-only policy shape where Zod defaulted enabled to false).
 */
export function isPricingOnlyGatewayPolicy(gw: ModelGatewayPolicy): boolean {
  if (!gw || gw.enabled !== false) return false;
  const entries = Object.values(gw.providers ?? {});
  if (entries.length === 0) return false;
  return entries.every(
    (p) =>
      (p.models === undefined || p.models.length === 0) &&
      (p.cost_per_million_input !== undefined || p.cost_per_million_output !== undefined),
  );
}

export type ModelGatewayPolicy = z.infer<typeof ModelGatewayPolicySchema>;

// Gateway Options --------------------------------------------------

export interface ModelGatewayOptions {
  sessionId: string;
  config: ModelConfig;
  agentId?: string;
  channelId?: string;
  contractId?: string;
  policyPath?: string;
  scanOutput?: boolean;
  scanInput?: boolean;
  optimisePrompts?: boolean;
  costTracking?: boolean;
  /** Number of trailing characters held back during streaming until scanned cleanly. Default 0. */
  holdbackChars?: number;
  /** Whether a stream violation aborts the stream (policy.streaming.abort_on_violation dominates when true). */
  abortOnStreamViolation?: boolean;
  /** Optional ordered fallback configurations when the primary provider is unhealthy or returns 429/5xx. */
  candidateConfigs?: ModelConfig[];
  /** Optional BalanceEngine endpoint type key for latency or weighted provider selection. */
  balanceEndpointType?: string;
  /** Optional governed parallel dispatch configuration. */
  parallel?: ParallelDispatchConfig;
  /** Optional external AbortSignal to cancel in-flight calls or streams. */
  signal?: AbortSignal;
}

// Pre-call Admit and Policy Gate Contracts -------------------------

export interface GatewayAdmitContext {
  sessionId: string;
  agentId: string;
  provider: ModelProvider;
  model: string;
  request: ModelRequest;
  estimatedCostUsd?: number;
}

export interface GatewayAdmitResult {
  allow: boolean;
  closed: ClosedWallInfo[];
}

export type GatewayAdmitGate = (
  ctx: GatewayAdmitContext,
) => GatewayAdmitResult | Promise<GatewayAdmitResult>;

export interface GatewayApprovalRequest {
  sessionId: string;
  agentId: string;
  action: string;
  provider: ModelProvider;
  model: string;
  riskLevel: string;
  reason: string;
}

export type GatewayApprovalGate = (
  req: GatewayApprovalRequest,
) => boolean | Promise<boolean>;
