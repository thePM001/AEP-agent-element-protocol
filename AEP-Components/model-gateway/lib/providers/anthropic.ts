// AEP 2.9 - Anthropic Provider Adapter
// Lattice-gated fetch via inference_engine dock with hardened URL, TLS,
// header protection, AbortSignal propagation and stream token usage capture.

import type {
  ProviderAdapter,
  ProviderCallOptions,
  ProviderStreamChunk,
  ModelConfig,
  ModelRequest,
  ModelResponse,
  GatewayFetch,
  TokenUsage,
} from "../types.js";
import { latticeGatedFetch } from "../../../lattice-channels/client/lattice/index.js";
import {
  buildProviderFetchMeta,
  buildSafeHeaders,
  createLinkedAbortSignal,
  resolveProviderApiKey,
  validateProviderBaseUrl,
} from "./http-utils.js";

const DEFAULT_BASE_URL = "https://api.anthropic.com";
const DEFAULT_HOST = "api.anthropic.com";
const API_VERSION = "2023-06-01";

interface AnthropicMessage {
  role: "user" | "assistant";
  content: string;
}

interface AnthropicResponse {
  id: string;
  type: string;
  role: string;
  content: Array<{ type: string; text?: string }>;
  model: string;
  stop_reason: string | null;
  usage: {
    input_tokens: number;
    output_tokens: number;
  };
}

interface AnthropicStreamEvent {
  type: string;
  index?: number;
  delta?: { type: string; text?: string; stop_reason?: string };
  message?: Partial<AnthropicResponse>;
  content_block?: { type: string; text?: string };
  usage?: { input_tokens?: number; output_tokens?: number };
  error?: { type?: string; message?: string };
}

export class AnthropicAdapter implements ProviderAdapter {
  readonly provider = "anthropic" as const;
  private readonly fetchImpl: GatewayFetch;

  /** @param fetchImpl outbound HTTP; defaults to the lattice-gated fetch. */
  constructor(fetchImpl: GatewayFetch = latticeGatedFetch) {
    this.fetchImpl = fetchImpl;
  }

  async complete(
    request: ModelRequest,
    config: ModelConfig,
    options?: ProviderCallOptions,
  ): Promise<ModelResponse> {
    const start = Date.now();
    const { apiKey, usingEnvKey } = resolveProviderApiKey(
      config.apiKey,
      "ANTHROPIC_API_KEY",
      options?.apiKeyEnv,
    );
    const baseUrl = validateProviderBaseUrl({
      adapterName: "AnthropicAdapter",
      baseUrl: config.baseUrl ?? DEFAULT_BASE_URL,
      defaultHost: DEFAULT_HOST,
      usingEnvKey,
      hasCredentials: true,
      ...(options?.allowedHosts !== undefined ? { allowedHosts: options.allowedHosts } : {}),
    });
    if (!apiKey || !String(apiKey).trim()) {
      throw new Error("API key is required and must be non-empty");
    }

    const { system, messages } = this.formatMessages(request.messages);
    if (messages.length === 0) {
      throw new Error("AnthropicAdapter: at least one user or assistant message is required");
    }

    const body: Record<string, unknown> = {
      model: request.model ?? config.model,
      max_tokens: request.maxTokens ?? config.maxTokens ?? 4096,
      messages,
    };

    if (system) body.system = system;
    if (request.temperature !== undefined) body.temperature = request.temperature;
    else if (config.temperature !== undefined) body.temperature = config.temperature;
    if (request.topP !== undefined) body.top_p = request.topP;
    else if (config.topP !== undefined) body.top_p = config.topP;
    const stops = request.stopSequences ?? config.stopSequences;
    if (stops && stops.length > 0) body.stop_sequences = stops;

    const headers = buildSafeHeaders(
      {
        "Content-Type": "application/json",
        "x-api-key": apiKey,
        "anthropic-version": API_VERSION,
      },
      config.headers,
    );

    const timeoutMs = config.timeoutMs ?? 120000;
    const { signal, cleanup } = createLinkedAbortSignal(timeoutMs, options?.signal);

    try {
      const res = await this.fetchImpl(
        `${baseUrl}/v1/messages`,
        {
          method: "POST",
          headers,
          body: JSON.stringify(body),
          signal,
        },
        buildProviderFetchMeta("ch-anthropic", "anthropic", options, timeoutMs),
      );

      if (!res.ok) {
        const text = await res.text();
        throw new Error(`Anthropic API ${res.status}: ${text}`);
      }

      const data = (await res.json()) as AnthropicResponse;
      const content = data.content
        .filter((b) => b.type === "text" && typeof b.text === "string")
        .map((b) => b.text as string)
        .join("");

      return {
        content,
        model: data.model,
        provider: "anthropic",
        usage: {
          inputTokens: data.usage.input_tokens,
          outputTokens: data.usage.output_tokens,
          totalTokens: data.usage.input_tokens + data.usage.output_tokens,
        },
        finishReason: this.mapStopReason(data.stop_reason),
        latencyMs: Date.now() - start,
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
    const { apiKey, usingEnvKey } = resolveProviderApiKey(
      config.apiKey,
      "ANTHROPIC_API_KEY",
      options?.apiKeyEnv,
    );
    const baseUrl = validateProviderBaseUrl({
      adapterName: "AnthropicAdapter",
      baseUrl: config.baseUrl ?? DEFAULT_BASE_URL,
      defaultHost: DEFAULT_HOST,
      usingEnvKey,
      hasCredentials: true,
      ...(options?.allowedHosts !== undefined ? { allowedHosts: options.allowedHosts } : {}),
    });
    if (!apiKey || !String(apiKey).trim()) {
      throw new Error("API key is required and must be non-empty");
    }

    const { system, messages } = this.formatMessages(request.messages);
    if (messages.length === 0) {
      throw new Error("AnthropicAdapter: at least one user or assistant message is required");
    }

    const body: Record<string, unknown> = {
      model: request.model ?? config.model,
      max_tokens: request.maxTokens ?? config.maxTokens ?? 4096,
      messages,
      stream: true,
    };

    if (system) body.system = system;
    if (request.temperature !== undefined) body.temperature = request.temperature;
    else if (config.temperature !== undefined) body.temperature = config.temperature;
    if (request.topP !== undefined) body.top_p = request.topP;
    else if (config.topP !== undefined) body.top_p = config.topP;
    const stops = request.stopSequences ?? config.stopSequences;
    if (stops && stops.length > 0) body.stop_sequences = stops;

    const headers = buildSafeHeaders(
      {
        "Content-Type": "application/json",
        "x-api-key": apiKey,
        "anthropic-version": API_VERSION,
      },
      config.headers,
    );

    const timeoutMs = config.timeoutMs ?? 120000;
    const { signal, cleanup } = createLinkedAbortSignal(timeoutMs, options?.signal);

    try {
      const res = await this.fetchImpl(
        `${baseUrl}/v1/messages`,
        {
          method: "POST",
          headers,
          body: JSON.stringify(body),
          signal,
        },
        buildProviderFetchMeta("ch-anthropic", "anthropic", options, timeoutMs),
      );

      if (!res.ok) {
        const text = await res.text();
        throw new Error(`Anthropic API ${res.status}: ${text}`);
      }

      if (!res.body) {
        throw new Error("No response body for streaming");
      }

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      let inputTokens = 0;
      let outputTokens = 0;
      let sawUsage = false;

      const buildUsage = (): TokenUsage | undefined =>
        sawUsage
          ? {
              inputTokens,
              outputTokens,
              totalTokens: inputTokens + outputTokens,
            }
          : undefined;

      try {
        while (true) {
          if (signal.aborted) {
            await reader.cancel().catch(() => {});
            throw new Error("Anthropic stream aborted");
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
              const usage = buildUsage();
              yield usage ? { content: "", done: true, usage } : { content: "", done: true };
              return;
            }

            let event: AnthropicStreamEvent;
            try {
              event = JSON.parse(payload) as AnthropicStreamEvent;
            } catch {
              continue;
            }

            if (event.type === "error") {
              const msg = event.error?.message ?? event.error?.type ?? "unknown stream error";
              throw new Error(`Anthropic stream error: ${msg}`);
            }
            if (event.type === "message_start" && event.message?.usage) {
              inputTokens = event.message.usage.input_tokens ?? inputTokens;
              outputTokens = event.message.usage.output_tokens ?? outputTokens;
              sawUsage = true;
            } else if (event.type === "message_delta" && event.usage) {
              if (typeof event.usage.input_tokens === "number") {
                inputTokens = event.usage.input_tokens;
              }
              if (typeof event.usage.output_tokens === "number") {
                outputTokens = event.usage.output_tokens;
              }
              sawUsage = true;
            } else if (event.type === "content_block_delta" && event.delta?.text) {
              yield { content: event.delta.text, done: false };
            } else if (event.type === "message_stop") {
              const usage = buildUsage();
              yield usage ? { content: "", done: true, usage } : { content: "", done: true };
              return;
            }
          }
        }
      } finally {
        reader.releaseLock();
      }

      const usage = buildUsage();
      yield usage ? { content: "", done: true, usage } : { content: "", done: true };
    } finally {
      cleanup();
    }
  }

  private formatMessages(
    messages: Array<{ role: string; content: string }>,
  ): { system: string | null; messages: AnthropicMessage[] } {
    let system: string | null = null;
    const formatted: AnthropicMessage[] = [];

    for (const msg of messages) {
      if (msg.role === "system") {
        system = system ? `${system}\n${msg.content}` : msg.content;
      } else {
        formatted.push({
          role: msg.role as "user" | "assistant",
          content: msg.content,
        });
      }
    }

    return { system, messages: formatted };
  }

  private mapStopReason(reason: string | null): ModelResponse["finishReason"] {
    switch (reason) {
      case "end_turn": return "stop";
      case "max_tokens": return "length";
      case "stop_sequence": return "stop";
      default: return "unknown";
    }
  }
}
