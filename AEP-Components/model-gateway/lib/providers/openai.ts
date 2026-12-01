// AEP 2.9 - OpenAI Provider Adapter
// Lattice-gated fetch to api.openai.com via inference_engine dock with hardened URL,
// TLS, header protection, AbortSignal propagation and stream token usage capture.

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

const DEFAULT_BASE_URL = "https://api.openai.com/v1";
const DEFAULT_HOST = "api.openai.com";

interface OpenAIMessage {
  role: "system" | "user" | "assistant";
  content: string;
}

interface OpenAIChoice {
  index: number;
  message: { role: string; content: string | null };
  finish_reason: string | null;
}

interface OpenAIResponse {
  id: string;
  object: string;
  model: string;
  choices: OpenAIChoice[];
  usage: {
    prompt_tokens: number;
    completion_tokens: number;
    total_tokens: number;
  };
}

interface OpenAIStreamChoice {
  index: number;
  delta: { role?: string; content?: string };
  finish_reason: string | null;
}

interface OpenAIStreamChunk {
  id?: string;
  object?: string;
  model?: string;
  choices?: OpenAIStreamChoice[];
  usage?: {
    prompt_tokens: number;
    completion_tokens: number;
    total_tokens: number;
  };
}

export class OpenAIAdapter implements ProviderAdapter {
  readonly provider = "openai" as const;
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
      "OPENAI_API_KEY",
      options?.apiKeyEnv,
    );
    const baseUrl = validateProviderBaseUrl({
      adapterName: "OpenAIAdapter",
      baseUrl: config.baseUrl ?? DEFAULT_BASE_URL,
      defaultHost: DEFAULT_HOST,
      usingEnvKey,
      hasCredentials: true,
      ...(options?.allowedHosts !== undefined ? { allowedHosts: options.allowedHosts } : {}),
    });
    if (!apiKey || !String(apiKey).trim()) {
      throw new Error("API key is required and must be non-empty");
    }

    const messages = this.formatMessages(request.messages);

    const body: Record<string, unknown> = {
      model: request.model ?? config.model,
      messages,
      max_tokens: request.maxTokens ?? config.maxTokens ?? 4096,
    };

    if (request.temperature !== undefined) body.temperature = request.temperature;
    else if (config.temperature !== undefined) body.temperature = config.temperature;
    if (request.topP !== undefined) body.top_p = request.topP;
    else if (config.topP !== undefined) body.top_p = config.topP;
    const stops = request.stopSequences ?? config.stopSequences;
    if (stops && stops.length > 0) body.stop = stops;

    const headers = buildSafeHeaders(
      {
        "Content-Type": "application/json",
        Authorization: `Bearer ${apiKey}`,
      },
      config.headers,
    );

    const timeoutMs = config.timeoutMs ?? 120000;
    const { signal, cleanup } = createLinkedAbortSignal(timeoutMs, options?.signal);

    try {
      const res = await this.fetchImpl(
        `${baseUrl}/chat/completions`,
        {
          method: "POST",
          headers,
          body: JSON.stringify(body),
          signal,
        },
        buildProviderFetchMeta("ch-openai", "openai", options, timeoutMs),
      );

      if (!res.ok) {
        const text = await res.text();
        throw new Error(`OpenAI API ${res.status}: ${text}`);
      }

      const data = (await res.json()) as OpenAIResponse;
      const content = data.choices[0]?.message?.content ?? "";

      return {
        content,
        model: data.model,
        provider: "openai",
        usage: {
          inputTokens: data.usage.prompt_tokens,
          outputTokens: data.usage.completion_tokens,
          totalTokens: data.usage.total_tokens,
        },
        finishReason: this.mapFinishReason(data.choices[0]?.finish_reason),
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
      "OPENAI_API_KEY",
      options?.apiKeyEnv,
    );
    const baseUrl = validateProviderBaseUrl({
      adapterName: "OpenAIAdapter",
      baseUrl: config.baseUrl ?? DEFAULT_BASE_URL,
      defaultHost: DEFAULT_HOST,
      usingEnvKey,
      hasCredentials: true,
      ...(options?.allowedHosts !== undefined ? { allowedHosts: options.allowedHosts } : {}),
    });
    if (!apiKey || !String(apiKey).trim()) {
      throw new Error("API key is required and must be non-empty");
    }

    const messages = this.formatMessages(request.messages);

    const body: Record<string, unknown> = {
      model: request.model ?? config.model,
      messages,
      max_tokens: request.maxTokens ?? config.maxTokens ?? 4096,
      stream: true,
      stream_options: { include_usage: true },
    };

    if (request.temperature !== undefined) body.temperature = request.temperature;
    else if (config.temperature !== undefined) body.temperature = config.temperature;
    if (request.topP !== undefined) body.top_p = request.topP;
    else if (config.topP !== undefined) body.top_p = config.topP;
    const stops = request.stopSequences ?? config.stopSequences;
    if (stops && stops.length > 0) body.stop = stops;

    const headers = buildSafeHeaders(
      {
        "Content-Type": "application/json",
        Authorization: `Bearer ${apiKey}`,
      },
      config.headers,
    );

    const timeoutMs = config.timeoutMs ?? 120000;
    const { signal, cleanup } = createLinkedAbortSignal(timeoutMs, options?.signal);

    try {
      const res = await this.fetchImpl(
        `${baseUrl}/chat/completions`,
        {
          method: "POST",
          headers,
          body: JSON.stringify(body),
          signal,
        },
        buildProviderFetchMeta("ch-openai", "openai", options, timeoutMs),
      );

      if (!res.ok) {
        const text = await res.text();
        throw new Error(`OpenAI API ${res.status}: ${text}`);
      }

      if (!res.body) {
        throw new Error("No response body for streaming");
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
            throw new Error("OpenAI stream aborted");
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
              const chunk = JSON.parse(payload) as OpenAIStreamChunk;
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
              // Skip malformed SSE data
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

  private formatMessages(
    messages: Array<{ role: string; content: string }>,
  ): OpenAIMessage[] {
    return messages.map((m) => ({
      role: m.role as "system" | "user" | "assistant",
      content: m.content,
    }));
  }

  private mapFinishReason(reason: string | null | undefined): ModelResponse["finishReason"] {
    switch (reason) {
      case "stop": return "stop";
      case "length": return "length";
      case "content_filter": return "content_filter";
      default: return "unknown";
    }
  }
}
