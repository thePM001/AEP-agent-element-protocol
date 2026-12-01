// AEP 2.9 - Ollama Provider Adapter
// Lattice-gated fetch via inference_engine dock with hardened URL validation,
// header protection, AbortSignal propagation and NDJSON stream token usage capture.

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
  validateProviderBaseUrl,
} from "./http-utils.js";

const DEFAULT_BASE_URL = "http://localhost:11434";

interface OllamaMessage {
  role: "system" | "user" | "assistant";
  content: string;
}

interface OllamaResponse {
  model: string;
  message: { role: string; content: string };
  done: boolean;
  total_duration?: number;
  prompt_eval_count?: number;
  eval_count?: number;
}

interface OllamaStreamChunk {
  model: string;
  message: { role: string; content: string };
  done: boolean;
  total_duration?: number;
  prompt_eval_count?: number;
  eval_count?: number;
}

export class OllamaAdapter implements ProviderAdapter {
  readonly provider = "ollama" as const;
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
    const baseUrl = validateProviderBaseUrl({
      adapterName: "OllamaAdapter",
      baseUrl: config.baseUrl ?? DEFAULT_BASE_URL,
      usingEnvKey: false,
      hasCredentials: Boolean(config.apiKey),
      ...(options?.allowedHosts !== undefined ? { allowedHosts: options.allowedHosts } : {}),
    });

    const messages = this.formatMessages(request.messages);

    const body: Record<string, unknown> = {
      model: request.model ?? config.model,
      messages,
      stream: false,
      options: {} as Record<string, unknown>,
    };

    const ollamaOptions = body.options as Record<string, unknown>;
    if (request.temperature !== undefined) ollamaOptions.temperature = request.temperature;
    else if (config.temperature !== undefined) ollamaOptions.temperature = config.temperature;
    if (request.topP !== undefined) ollamaOptions.top_p = request.topP;
    else if (config.topP !== undefined) ollamaOptions.top_p = config.topP;
    if (request.maxTokens ?? config.maxTokens) {
      ollamaOptions.num_predict = request.maxTokens ?? config.maxTokens ?? 4096;
    }
    const stops = request.stopSequences ?? config.stopSequences;
    if (stops && stops.length > 0) ollamaOptions.stop = stops;

    const headers = buildSafeHeaders(
      { "Content-Type": "application/json" },
      config.headers,
    );

    const timeoutMs = config.timeoutMs ?? 120000;
    const { signal, cleanup } = createLinkedAbortSignal(timeoutMs, options?.signal);

    try {
      const res = await this.fetchImpl(
        `${baseUrl}/api/chat`,
        {
          method: "POST",
          headers,
          body: JSON.stringify(body),
          signal,
        },
        buildProviderFetchMeta("ch-ollama", "ollama", options, timeoutMs),
      );

      if (!res.ok) {
        const text = await res.text();
        throw new Error(`Ollama API ${res.status}: ${text}`);
      }

      const data = (await res.json()) as OllamaResponse;
      const inputTokens = data.prompt_eval_count ?? 0;
      const outputTokens = data.eval_count ?? 0;

      return {
        content: data.message.content,
        model: data.model,
        provider: "ollama",
        usage: {
          inputTokens,
          outputTokens,
          totalTokens: inputTokens + outputTokens,
        },
        finishReason: data.done ? "stop" : "unknown",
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
    const baseUrl = validateProviderBaseUrl({
      adapterName: "OllamaAdapter",
      baseUrl: config.baseUrl ?? DEFAULT_BASE_URL,
      usingEnvKey: false,
      hasCredentials: Boolean(config.apiKey),
      ...(options?.allowedHosts !== undefined ? { allowedHosts: options.allowedHosts } : {}),
    });

    const messages = this.formatMessages(request.messages);

    const body: Record<string, unknown> = {
      model: request.model ?? config.model,
      messages,
      stream: true,
      options: {} as Record<string, unknown>,
    };

    const ollamaOptions = body.options as Record<string, unknown>;
    if (request.temperature !== undefined) ollamaOptions.temperature = request.temperature;
    else if (config.temperature !== undefined) ollamaOptions.temperature = config.temperature;
    if (request.topP !== undefined) ollamaOptions.top_p = request.topP;
    else if (config.topP !== undefined) ollamaOptions.top_p = config.topP;
    if (request.maxTokens ?? config.maxTokens) {
      ollamaOptions.num_predict = request.maxTokens ?? config.maxTokens ?? 4096;
    }
    const stops = request.stopSequences ?? config.stopSequences;
    if (stops && stops.length > 0) ollamaOptions.stop = stops;

    const headers = buildSafeHeaders(
      { "Content-Type": "application/json" },
      config.headers,
    );

    const timeoutMs = config.timeoutMs ?? 120000;
    const { signal, cleanup } = createLinkedAbortSignal(timeoutMs, options?.signal);

    try {
      const res = await this.fetchImpl(
        `${baseUrl}/api/chat`,
        {
          method: "POST",
          headers,
          body: JSON.stringify(body),
          signal,
        },
        buildProviderFetchMeta("ch-ollama", "ollama", options, timeoutMs),
      );

      if (!res.ok) {
        const text = await res.text();
        throw new Error(`Ollama API ${res.status}: ${text}`);
      }

      if (!res.body) {
        throw new Error("No response body for streaming");
      }

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";

      try {
        while (true) {
          if (signal.aborted) {
            await reader.cancel().catch(() => {});
            throw new Error("Ollama stream aborted");
          }
          const { done, value } = await reader.read();
          if (done) break;

          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split("\n");
          buffer = lines.pop() ?? "";

          for (const line of lines) {
            if (!line.trim()) continue;
            try {
              const chunk = JSON.parse(line) as OllamaStreamChunk;
              if (chunk.message?.content) {
                yield { content: chunk.message.content, done: false };
              }
              if (chunk.done) {
                const hasCounts =
                  typeof chunk.prompt_eval_count === "number" ||
                  typeof chunk.eval_count === "number";
                if (hasCounts) {
                  const inputTokens = chunk.prompt_eval_count ?? 0;
                  const outputTokens = chunk.eval_count ?? 0;
                  const usage: TokenUsage = {
                    inputTokens,
                    outputTokens,
                    totalTokens: inputTokens + outputTokens,
                  };
                  yield { content: "", done: true, usage };
                } else {
                  yield { content: "", done: true };
                }
                return;
              }
            } catch {
              // Skip malformed lines
            }
          }
        }
      } finally {
        reader.releaseLock();
      }

      yield { content: "", done: true };
    } finally {
      cleanup();
    }
  }

  private formatMessages(
    messages: Array<{ role: string; content: string }>,
  ): OllamaMessage[] {
    return messages.map((m) => ({
      role: m.role as "system" | "user" | "assistant",
      content: m.content,
    }));
  }
}
