import { afterEach, describe, it, expect } from "vitest";
import {
  AnthropicAdapter,
  CustomAdapter,
  GovernedModelGateway,
  OllamaAdapter,
  OpenAIAdapter,
  ProviderRegistry,
} from "../lib/index.js";
import { ScannerPipeline } from "../../scanners/lib/pipeline.js";
import { RecoveryEngine } from "../../recovery/lib/engine.js";
import { BudgetEnforcer } from "../../economics/lib/budget.js";
import { PriceCatalog } from "../../economics/lib/pricing.js";
import { FallbackManager } from "../../economics/lib/fallback.js";
import { BalanceEngine } from "../../economics/lib/balance.js";
import { ModelMapper } from "../../economics/lib/model-mapping.js";
import { estimateCostFromUsage, totalMicroUsd } from "../../economics/lib/cost-estimator.js";
import type { ModelConfig, ModelRequest, ProviderAdapter } from "../lib/types.js";
import {
  KeywordScanner,
  ScriptedAdapter,
  collect,
  jsonResponse,
  makeConfig,
  makeFakeFetch,
  makePolicy,
  makeRequest,
  restoreEnv,
  sentHeaders,
  setEnv,
  streamResponse,
  testKey,
} from "./fakes.js";

afterEach(() => {
  restoreEnv();
});

const sse = (obj: unknown): string => `data: ${JSON.stringify(obj)}\n`;

describe("WP3: Hardened Provider Adapters, Stream Usage and Header Protection", () => {
  it("refuses unsafe CustomAdapter baseUrls, userinfo, plaintext remote credentials and unallowlisted hosts", async () => {
    const { fetch } = makeFakeFetch(() => jsonResponse({ id: "1", model: "m", choices: [] }));
    const adapter = new CustomAdapter(fetch);

    await expect(
      adapter.complete(makeRequest(), makeConfig({ provider: "custom", model: "m", baseUrl: "file:///etc/passwd" })),
    ).rejects.toThrow(/unsupported baseUrl scheme/);

    await expect(
      adapter.complete(makeRequest(), makeConfig({ provider: "custom", model: "m", baseUrl: "https://user:pass@llm.example.com" })),
    ).rejects.toThrow(/userinfo in baseUrl is refused/);

    await expect(
      adapter.complete(makeRequest(), makeConfig({ provider: "custom", model: "m", baseUrl: "http://llm.example.com", apiKey: testKey() })),
    ).rejects.toThrow(/plaintext http/);

    setEnv("AEP_ALLOWED_PROVIDER_HOSTS", "approved.example.com");
    await expect(
      adapter.complete(makeRequest(), makeConfig({ provider: "custom", model: "m", baseUrl: "https://evil.example.com", apiKey: testKey() })),
    ).rejects.toThrow(/unallowlisted host/);
  });

  it("enforces AEP_ALLOWED_PROVIDER_HOSTS even when config.apiKey is set and blocks auth header overrides", async () => {
    const key = testKey();
    const { fetch, calls } = makeFakeFetch(() =>
      jsonResponse({
        id: "c1",
        object: "chat.completion",
        model: "gpt-test",
        choices: [{ index: 0, message: { role: "assistant", content: "hi" }, finish_reason: "stop" }],
        usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 },
      }),
    );

    setEnv("AEP_ALLOWED_PROVIDER_HOSTS", "proxy.trusted.example");
    await expect(
      new OpenAIAdapter(fetch).complete(
        makeRequest(),
        makeConfig({ provider: "openai", model: "gpt-test", apiKey: key, baseUrl: "https://untrusted.example/v1" }),
      ),
    ).rejects.toThrow(/unallowlisted host/);

    await new OpenAIAdapter(fetch).complete(
      makeRequest(),
      makeConfig({
        provider: "openai",
        model: "gpt-test",
        apiKey: key,
        baseUrl: "https://proxy.trusted.example/v1",
        headers: {
          Authorization: "Bearer hijacked",
          "X-Custom-Header": "safe",
        },
      }),
    );
    expect(sentHeaders(calls[0]).get("authorization")).toBe(`Bearer ${key}`);
    expect(sentHeaders(calls[0]).get("x-custom-header")).toBe("safe");
  });

  it("captures stream token usage across Anthropic, OpenAI and Ollama and surfaces Anthropic SSE errors", async () => {
    const anthStream = [
      sse({ type: "message_start", message: { usage: { input_tokens: 12, output_tokens: 0 } } }),
      sse({ type: "content_block_delta", delta: { type: "text_delta", text: "ok" } }),
      sse({ type: "message_delta", usage: { output_tokens: 7 } }),
      sse({ type: "message_stop" }),
    ];
    const anth = new AnthropicAdapter(makeFakeFetch(() => streamResponse(anthStream)).fetch);
    const anthChunks = await collect(
      anth.stream(makeRequest(), makeConfig({ provider: "anthropic", model: "c", apiKey: testKey() })),
    );
    expect(anthChunks.at(-1)?.usage).toEqual({ inputTokens: 12, outputTokens: 7, totalTokens: 19 });

    const anthErr = new AnthropicAdapter(
      makeFakeFetch(() => streamResponse([sse({ type: "error", error: { message: "overloaded" } })])).fetch,
    );
    await expect(
      collect(anthErr.stream(makeRequest(), makeConfig({ provider: "anthropic", model: "c", apiKey: testKey() }))),
    ).rejects.toThrow(/Anthropic stream error: overloaded/);

    const oaiStream = [
      sse({ choices: [{ index: 0, delta: { content: "hi" }, finish_reason: null }] }),
      sse({ choices: [{ index: 0, delta: {}, finish_reason: "stop" }] }),
      sse({ choices: [], usage: { prompt_tokens: 8, completion_tokens: 4, total_tokens: 12 } }),
      "data: [DONE]\n",
    ];
    const oai = new OpenAIAdapter(makeFakeFetch(() => streamResponse(oaiStream)).fetch);
    const oaiChunks = await collect(
      oai.stream(makeRequest(), makeConfig({ provider: "openai", model: "g", apiKey: testKey() })),
    );
    expect(oaiChunks.at(-1)?.usage).toEqual({ inputTokens: 8, outputTokens: 4, totalTokens: 12 });

    const ollamaStream = [
      '{"model":"m","message":{"role":"assistant","content":"hi"},"done":false}\n',
      '{"model":"m","message":{"role":"assistant","content":""},"done":true,"prompt_eval_count":5,"eval_count":3}\n',
    ];
    const ollama = new OllamaAdapter(makeFakeFetch(() => streamResponse(ollamaStream)).fetch);
    const ollamaChunks = await collect(
      ollama.stream(makeRequest(), makeConfig({ provider: "ollama", model: "m" })),
    );
    expect(ollamaChunks.at(-1)?.usage).toEqual({ inputTokens: 5, outputTokens: 3, totalTokens: 8 });
  });
});

describe("WP4: Recovery Billing, Output-Block Settlement, Latency Routing, Fallback and Parallel Dispatch", () => {
  it("honors recovery.enabled === false and multi-attempt maxAttempts bounded by budget", async () => {
    const adapterDisabled = new ScriptedAdapter(["maybe", "clean"]);
    const reg1 = new ProviderRegistry();
    reg1.register(adapterDisabled);
    const gwDisabled = new GovernedModelGateway(
      { sessionId: "s-rec-off", config: makeConfig(), optimisePrompts: false },
      {
        policy: makePolicy(),
        registry: reg1,
        scanner: new ScannerPipeline([new KeywordScanner("maybe", "soft", "tone")]),
        recovery: new RecoveryEngine({ enabled: false, maxAttempts: 3 }),
      },
    );
    const resOff = await gwDisabled.call(makeRequest());
    expect(adapterDisabled.completeCalls).toHaveLength(1);
    expect(resOff.governance.recoveryAttempted).toBe(false);
    expect(resOff.governance.softDenied).toBe(true);

    const adapterMulti = new ScriptedAdapter(["maybe 1", "maybe 2", "clean 3"]);
    const reg2 = new ProviderRegistry();
    reg2.register(adapterMulti);
    const gwMulti = new GovernedModelGateway(
      { sessionId: "s-rec-multi", config: makeConfig(), optimisePrompts: false },
      {
        policy: makePolicy({ model_gateway: { enabled: true, max_retries: 3 } }),
        registry: reg2,
        scanner: new ScannerPipeline([new KeywordScanner("maybe", "soft", "tone")]),
        recovery: new RecoveryEngine({ enabled: true, maxAttempts: 3 }),
      },
    );
    const resMulti = await gwMulti.call(makeRequest());
    expect(adapterMulti.completeCalls).toHaveLength(3);
    expect(resMulti.governance.recoverySucceeded).toBe(true);
    expect(resMulti.content).toBe("clean 3");
    expect(resMulti.usage.totalTokens).toBe(9000);
  });

  it("charges actual provider spend on hard output blocks without penalizing FallbackManager health", async () => {
    const price = { prompt: 3, completion: 15 };
    const budget = new BudgetEnforcer({
      enabled: true,
      mode: "deny",
      scope: "per-workspace",
      period: "monthly",
      hard_cap: 100,
      soft_warning_at: 0.9,
    });
    const fallback = new FallbackManager({ grace_period_min_requests: 1, error_ratio_threshold: 0.1 });
    const priceCatalog = new PriceCatalog([{ provider: "custom", model: "fake-model", price }]);

    const registry = new ProviderRegistry();
    registry.register(new ScriptedAdapter(["contains leak"]));
    const gw = new GovernedModelGateway(
      { sessionId: "s-block-bill", config: makeConfig(), optimisePrompts: false },
      {
        policy: makePolicy(),
        registry,
        scanner: new ScannerPipeline([new KeywordScanner("leak", "hard", "leak")]),
        economics: { budget, fallback, priceCatalog, costEstimateEnabled: true },
      },
    );

    await expect(gw.call(makeRequest())).rejects.toThrow("Output blocked by scanner: leak");
    const expected = estimateCostFromUsage(2000, 1000, "custom", "fake-model", {
      provider: "custom",
      model: "fake-model",
      price,
    });
    expect(budget.getSpent()).toBeCloseTo(totalMicroUsd(expected) / 1_000_000, 9);
    expect(fallback.isHealthy("custom")).toBe(true);
    expect(fallback.getHealth("custom")?.error_requests).toBe(0);
  });

  it("routes by lowest latency on balanced-latency and falls back automatically on 429/5xx", async () => {
    const balance = new BalanceEngine({
      chat: {
        strategy: "balanced-latency",
        providers: [
          { provider: "openai", weight: 0.5 },
          { provider: "anthropic", weight: 0.5 },
        ],
      },
    });
    balance.recordLatency("openai", 420);
    balance.recordLatency("anthropic", 45);
    expect(balance.selectProvider("chat")).toBe("anthropic");

    const fallback = new FallbackManager({ grace_period_min_requests: 1, error_ratio_threshold: 0.5 });
    const mapper = new ModelMapper({
      "smart-chat": ["openai/gpt-4o", "anthropic/claude-sonnet"],
    });

    const failingOpenAI = new ScriptedAdapter([], [], "openai");
    failingOpenAI.completeError = new Error("OpenAI API 429: rate limit exceeded");
    const healthyAnthropic = new ScriptedAdapter(["from-anthropic"], [], "anthropic");

    const registry = new ProviderRegistry();
    registry.register(failingOpenAI);
    registry.register(healthyAnthropic);

    const gw = new GovernedModelGateway(
      {
        sessionId: "s-fb",
        config: makeConfig({ provider: "openai", model: "smart-chat" }),
        optimisePrompts: false,
        scanInput: false,
        scanOutput: false,
      },
      {
        policy: makePolicy(),
        registry,
        economics: { fallback, modelMapper: mapper, balance },
      },
    );

    const res = await gw.call(makeRequest({ model: "smart-chat" }));
    expect(res.content).toBe("from-anthropic");
    expect(res.provider).toBe("anthropic");
    expect(res.governance.fallbackUsed).toBe(true);
    expect(res.governance.attemptedProviders).toEqual(["openai", "anthropic"]);
  });

  it("supports governed parallel race and consensus dispatch", async () => {
    let slowAborted = false;
    const slowAdapter: ProviderAdapter = {
      provider: "openai",
      async complete(_req: ModelRequest, _cfg: ModelConfig, opts) {
        return await new Promise((resolve, reject) => {
          const t = setTimeout(() => {
            resolve({
              content: "slow",
              model: "m-slow",
              provider: "openai",
              usage: { inputTokens: 10, outputTokens: 10, totalTokens: 20 },
              finishReason: "stop",
              latencyMs: 200,
            });
          }, 200);
          opts?.signal?.addEventListener("abort", () => {
            slowAborted = true;
            clearTimeout(t);
            reject(new Error("aborted"));
          });
        });
      },
      async *stream() {
        yield { content: "", done: true };
      },
    };
    const fastAdapter = new ScriptedAdapter(["fast-answer"], [], "anthropic");

    const registry = new ProviderRegistry();
    registry.register(slowAdapter);
    registry.register(fastAdapter);

    const gwRace = new GovernedModelGateway(
      {
        sessionId: "s-race",
        config: makeConfig({ provider: "openai", model: "m-slow" }),
        optimisePrompts: false,
        scanInput: false,
        scanOutput: false,
        parallel: {
          mode: "race",
          candidates: [
            makeConfig({ provider: "openai", model: "m-slow" }),
            makeConfig({ provider: "anthropic", model: "m-fast" }),
          ],
        },
      },
      { policy: makePolicy(), registry },
    );

    const raceRes = await gwRace.call(makeRequest());
    expect(raceRes.content).toBe("fast-answer");
    expect(raceRes.governance.parallelMode).toBe("race");
    expect(slowAborted).toBe(true);

    const regCons = new ProviderRegistry();
    regCons.register(new ScriptedAdapter(["42"], [], "openai"));
    regCons.register(new ScriptedAdapter(["42"], [], "anthropic"));
    regCons.register(new ScriptedAdapter(["99"], [], "ollama"));

    const gwCons = new GovernedModelGateway(
      {
        sessionId: "s-cons",
        config: makeConfig({ provider: "openai", model: "m1" }),
        optimisePrompts: false,
        scanInput: false,
        scanOutput: false,
        parallel: {
          mode: "consensus",
          minQuorum: 2,
          candidates: [
            makeConfig({ provider: "openai", model: "m1" }),
            makeConfig({ provider: "anthropic", model: "m2" }),
            makeConfig({ provider: "ollama", model: "m3" }),
          ],
        },
      },
      { policy: makePolicy(), registry: regCons },
    );

    const consRes = await gwCons.call(makeRequest());
    expect(consRes.content).toBe("42");
    expect(consRes.governance.parallelMode).toBe("consensus");
  });
});
