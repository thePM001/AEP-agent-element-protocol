// AEP 2.9 - Custom Provider Adapter
// OpenAI-compatible endpoint adapter with strict URL, TLS, allowlist,
// protected header stripping, AbortSignal propagation and stream token usage capture.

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

interface CustomMessage {
  role: "system" | "user" | "assistant";
  content: string;
}

interface CustomChoice {
  index: number;
  message: { role: string; content: string | null };
  finish_reason: string | null;
}

interface CustomResponse {
  id: string;
  model: string;
  choices: CustomChoice[];
  usage?: {
    prompt_tokens: number;
    completion_tokens: number;
    total_tokens: number;
  };
}

interface CustomStreamChoice {
  index: number;
  delta: { role?: string; content?: string };
  finish_reason: string | null;
}

interface CustomStreamChunk {
  id?: string;
  model?: string;
  choices?: CustomStreamChoice[];
  usage?: {
    prompt_tokens: number;
    completion_tokens: number;
    total_tokens: number;
  };
}

export class CustomAdapter implements ProviderAdapter {
  readonly provider = "custom" as const;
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
    const rawBaseUrl = config.baseUrl;

    if (!rawBaseUrl) {
      throw new Error("Custom provider requires baseUrl in config");
    }

    const { apiKey, usingEnvKey } = resolveProviderApiKey(
      config.apiKey,
      undefined,
      options?.apiKeyEnv,
    );
    const hasCredentials = apiKey.trim().length > 0;
    const baseUrl = validateProviderBaseUrl({
      adapterName: "CustomAdapter",
      baseUrl: rawBaseUrl,
      usingEnvKey: hasCredentials && usingEnvKey,
      hasCredentials,
      ...(options?.allowedHosts !== undefined ? { allowedHosts: options.allowedHosts } : {}),
    });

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

    const baseHeaders: Record<string, string> = {
      "Content-Type": "application/json",
    };
    if (hasCredentials) {
      baseHeaders["Authorization"] = `Bearer ${apiKey}`;
    }
    const headers = buildSafeHeaders(baseHeaders, config.headers);

    const timeoutMs = config.timeoutMs ?? 120000;
    const { signal, cleanup } = createLinkedAbortSignal(timeoutMs, options?.signal);

    try {
      const url = baseUrl.endsWith("/chat/completions")
        ? baseUrl
        : `${baseUrl}/chat/completions`;

      const res = await this.fetchImpl(
        url,
        {
          method: "POST",
          headers,
          body: JSON.stringify(body),
          signal,
        },
        buildProviderFetchMeta("ch-custom-llm", "custom", options, timeoutMs),
      );

      if (!res.ok) {
        const text = await res.text();
        throw new Error(`Custom API ${res.status}: ${text}`);
      }

      const data = (await res.json()) as CustomResponse;
      const content = data.choices[0]?.message?.content ?? "";

      return {
        content,
        model: data.model,
        provider: "custom",
        usage: {
          inputTokens: data.usage?.prompt_tokens ?? 0,
          outputTokens: data.usage?.completion_tokens ?? 0,
          totalTokens: data.usage?.total_tokens ?? 0,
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
    const rawBaseUrl = config.baseUrl;

    if (!rawBaseUrl) {
      throw new Error("Custom provider requires baseUrl in config");
    }

    const { apiKey, usingEnvKey } = resolveProviderApiKey(
      config.apiKey,
      undefined,
      options?.apiKeyEnv,
    );
    const hasCredentials = apiKey.trim().length > 0;
    const baseUrl = validateProviderBaseUrl({
      adapterName: "CustomAdapter",
      baseUrl: rawBaseUrl,
      usingEnvKey: hasCredentials && usingEnvKey,
      hasCredentials,
      ...(options?.allowedHosts !== undefined ? { allowedHosts: options.allowedHosts } : {}),
    });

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

    const baseHeaders: Record<string, string> = {
      "Content-Type": "application/json",
    };
    if (hasCredentials) {
      baseHeaders["Authorization"] = `Bearer ${apiKey}`;
    }
    const headers = buildSafeHeaders(baseHeaders, config.headers);

    const timeoutMs = config.timeoutMs ?? 120000;
    const { signal, cleanup } = createLinkedAbortSignal(timeoutMs, options?.signal);

    try {
      const url = baseUrl.endsWith("/chat/completions")
        ? baseUrl
        : `${baseUrl}/chat/completions`;

      const res = await this.fetchImpl(
        url,
        {
          method: "POST",
          headers,
          body: JSON.stringify(body),
          signal,
        },
        buildProviderFetchMeta("ch-custom-llm", "custom", options, timeoutMs),
      );

      if (!res.ok) {
        const text = await res.text();
        throw new Error(`Custom API ${res.status}: ${text}`);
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
            throw new Error("Custom stream aborted");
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
              const chunk = JSON.parse(payload) as CustomStreamChunk;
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
  ): CustomMessage[] {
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
