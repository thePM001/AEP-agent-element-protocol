// AEP 2.9 - OpenAI Provider Adapter
// Lattice-gated fetch to api.openai.com via inference_engine dock.

import type {
  ProviderAdapter,
  ModelConfig,
  ModelRequest,
  ModelResponse,
  GatewayFetch,
} from "../types.js";
import { latticeGatedFetch } from "../../../lattice-channels/client/lattice/index.js";

const DEFAULT_BASE_URL = "https://api.openai.com/v1";
const DEFAULT_HOST = "api.openai.com";

function validateProviderBaseUrl(baseUrl: string, usingEnvKey: boolean): string {
  let parsed: URL;
  try {
    parsed = new URL(baseUrl);
  } catch {
    throw new Error(`OpenAIAdapter: invalid baseUrl: ${baseUrl}`);
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`OpenAIAdapter: unsupported baseUrl scheme ${parsed.protocol}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("OpenAIAdapter: userinfo in baseUrl is refused");
  }
  if (usingEnvKey) {
    const host = parsed.hostname.toLowerCase();
    const extra = (process.env.AEP_ALLOWED_PROVIDER_HOSTS ?? "")
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    const allowed = new Set([DEFAULT_HOST, ...extra]);
    if (!allowed.has(host)) {
      throw new Error(
        `OpenAIAdapter: refusing to send OPENAI_API_KEY to unallowlisted host ${host}`,
      );
    }
    if (host === DEFAULT_HOST && parsed.protocol !== "https:") {
      throw new Error("OpenAIAdapter: default host requires https");
    }
  }
  return baseUrl.replace(/\/+$/, "");
}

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
  id: string;
  object: string;
  model: string;
  choices: OpenAIStreamChoice[];
}

export class OpenAIAdapter implements ProviderAdapter {
  readonly provider = "openai" as const;
  private readonly fetchImpl: GatewayFetch;

  /** @param fetchImpl outbound HTTP; defaults to the lattice-gated fetch. */
  constructor(fetchImpl: GatewayFetch = latticeGatedFetch) {
    this.fetchImpl = fetchImpl;
  }

  async complete(request: ModelRequest, config: ModelConfig): Promise<ModelResponse> {
    const start = Date.now();
    const usingEnvKey = !config.apiKey;
    const baseUrl = validateProviderBaseUrl(config.baseUrl ?? DEFAULT_BASE_URL, usingEnvKey);
    const apiKey = config.apiKey ?? process.env.OPENAI_API_KEY ?? "";
    // L-11/L-12: refuse empty API key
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

    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      "Authorization": `Bearer ${apiKey}`,
      ...config.headers,
    };

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), config.timeoutMs ?? 120000);

    try {
      const res = await this.fetchImpl(
        `${baseUrl}/chat/completions`,
        {
          method: "POST",
          headers,
          body: JSON.stringify(body),
          signal: controller.signal,
        },
        { agentId: "model-gateway", channelId: "ch-openai", gateway: "openai" },
      );

      if (!res.ok) {
        const text = await res.text();
        throw new Error(`OpenAI API ${res.status}: ${text}`);
      }

      const data = await res.json() as OpenAIResponse;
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
      clearTimeout(timeout);
    }
  }

  async *stream(
    request: ModelRequest,
    config: ModelConfig,
  ): AsyncGenerator<{ content: string; done: boolean }, void, unknown> {
    const usingEnvKey = !config.apiKey;
    const baseUrl = validateProviderBaseUrl(config.baseUrl ?? DEFAULT_BASE_URL, usingEnvKey);
    const apiKey = config.apiKey ?? process.env.OPENAI_API_KEY ?? "";
    if (!apiKey || !String(apiKey).trim()) {
      throw new Error("API key is required and must be non-empty");
    }

    const messages = this.formatMessages(request.messages);

    const body: Record<string, unknown> = {
      model: request.model ?? config.model,
      messages,
      max_tokens: request.maxTokens ?? config.maxTokens ?? 4096,
      stream: true,
    };

    if (request.temperature !== undefined) body.temperature = request.temperature;
    else if (config.temperature !== undefined) body.temperature = config.temperature;
    if (request.topP !== undefined) body.top_p = request.topP;
    else if (config.topP !== undefined) body.top_p = config.topP;
    const stops = request.stopSequences ?? config.stopSequences;
    if (stops && stops.length > 0) body.stop = stops;

    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      "Authorization": `Bearer ${apiKey}`,
      ...config.headers,
    };

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), config.timeoutMs ?? 120000);

    try {
      const res = await this.fetchImpl(
        `${baseUrl}/chat/completions`,
        {
          method: "POST",
          headers,
          body: JSON.stringify(body),
          signal: controller.signal,
        },
        { agentId: "model-gateway", channelId: "ch-openai", gateway: "openai" },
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

      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;

          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split("\n");
          buffer = lines.pop() ?? "";

          for (const line of lines) {
            if (!line.startsWith("data: ")) continue;
            const payload = line.slice(6).trim();
            if (payload === "[DONE]") {
              yield { content: "", done: true };
              return;
            }

            try {
              const chunk = JSON.parse(payload) as OpenAIStreamChunk;
              const delta = chunk.choices[0]?.delta?.content;
              if (delta) {
                yield { content: delta, done: false };
              }
              if (chunk.choices[0]?.finish_reason) {
                yield { content: "", done: true };
                return;
              }
            } catch {
              // Skip malformed SSE data
            }
          }
        }
      } finally {
        reader.releaseLock();
      }

      yield { content: "", done: true };
    } finally {
      clearTimeout(timeout);
    }
  }

  private formatMessages(
    messages: Array<{ role: string; content: string }>,
  ): OpenAIMessage[] {
    return messages.map(m => ({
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
