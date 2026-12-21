import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  ModelProviderSchema,
  ProviderRegistry,
  VeniceAdapter,
  VeniceTopUpSpendLedger,
  DEFAULT_VENICE_TOPUP_POLICY,
  type GatewayFetch,
  type VeniceIsolatedHostSigner,
  type VeniceSiwxChallenge,
  type VeniceSiwxEnvelope,
  type VeniceTopUpAuditEvent,
  type VeniceTopUpPaymentProposal,
} from "../lib/index.js";
import { BudgetEnforcer } from "../../economics/lib/budget.js";
import { makeConfig, makeRequest } from "./fakes.js";

function b64Json(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj), "utf8").toString("base64");
}

function makePaymentRequiredHeader(amountMicroUsd: number, extra?: Record<string, unknown>): string {
  return b64Json({
    x402Version: 2,
    error: "DIEM balance exhausted; USDC top-up required",
    resource: {
      url: "https://api.venice.ai/api/v1/x402/top-up",
      description: "Venice AI USDC credit top-up",
      mimeType: "application/json",
    },
    accepts: [
      {
        scheme: "exact",
        network: "eip155:8453",
        amount: String(amountMicroUsd),
        asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        payTo: "0x111122223333444455556666777788889999aabb",
        maxTimeoutSeconds: 300,
        extra: {
          facilitator: "https://api.cdp.coinbase.com/platform/v2/x402",
          ...extra,
        },
      },
    ],
  });
}

function makeFakeSigner(isolated: boolean = true) {
  const siwxCalls: VeniceSiwxChallenge[] = [];
  const topUpCalls: VeniceTopUpPaymentProposal[] = [];

  const signer: VeniceIsolatedHostSigner = {
    isIsolatedOutsideCaw: () => isolated,
    async signSiwx(challenge) {
      siwxCalls.push(challenge);
      return {
        address: "0x222233334444555566667777888899990000ccdd",
        signature: "0xdeadbeefcafebabe11223344556677889900aabbccddeeff0011223344556677",
      };
    },
    async signTopUpPayment(proposal) {
      topUpCalls.push(proposal);
      return {
        payerWallet: "0x222233334444555566667777888899990000ccdd",
        authNonce: proposal.authNonce,
        authorizationKind: "eip3009",
        payload: {
          authorization: {
            from: "0x222233334444555566667777888899990000ccdd",
            to: proposal.payTo,
            value: proposal.amountAtomic,
            nonce: proposal.authNonce,
          },
          signature: "0xfeedface0102030405060708090a0b0c",
        },
      };
    },
  };

  return { signer, siwxCalls, topUpCalls };
}

function makeVeniceChatOk(content: string = "hello from venice"): Response {
  return new Response(
    JSON.stringify({
      id: "chatcmpl-venice-001",
      model: "llama-3.3-70b",
      choices: [{ index: 0, message: { role: "assistant", content }, finish_reason: "stop" }],
      usage: { prompt_tokens: 12, completion_tokens: 8, total_tokens: 20 },
    }),
    { status: 200, headers: { "Content-Type": "application/json", "x-venice-balance-diem": "4.25" } },
  );
}

describe("Venice AI SIGN-IN-WITH-X / DIEM Model Gateway provider (AEP29-X402-003)", () => {
  it("is strictly opt-in (off by default) in ProviderRegistry and accepted by ModelProviderSchema", () => {
    expect(ModelProviderSchema.parse("venice")).toBe("venice");
    const defaultRegistry = new ProviderRegistry();
    expect(defaultRegistry.has("venice")).toBe(false);
    expect(defaultRegistry.list().sort()).toEqual(["anthropic", "custom", "ollama", "openai"]);

    const { signer } = makeFakeSigner(true);
    const optInRegistry = new ProviderRegistry({ venice: { signer } });
    expect(optInRegistry.has("venice")).toBe(true);
    expect(optInRegistry.get("venice")).toBeInstanceOf(VeniceAdapter);
  });

  it("consumes DIEM credits first on HTTP 200 with pinned SIGN-IN-WITH-X and 0 top-up calls", async () => {
    const { signer, siwxCalls, topUpCalls } = makeFakeSigner(true);
    const urls: string[] = [];
    const seenHeaders: Array<Record<string, string>> = [];
    const audits: VeniceTopUpAuditEvent[] = [];

    const fetchImpl: GatewayFetch = async (url, init) => {
      urls.push(url);
      seenHeaders.push((init.headers ?? {}) as Record<string, string>);
      return makeVeniceChatOk("diem served");
    };

    const adapter = new VeniceAdapter({
      signer,
      fetchImpl,
      nowMs: () => 1_797_800_000_000,
      nonceGenerator: () => "nonce-diem-0001",
      diemBalanceProvider: async () => ({
        diemBalanceMicroUsd: 5_000_000,
        requiredMicroUsd: 20_000,
        sufficient: true,
      }),
      onAudit: (ev) => audits.push(ev),
    });

    const config = makeConfig({
      provider: "venice",
      model: "llama-3.3-70b",
      baseUrl: "https://api.venice.ai/api/v1",
      headers: {
        "SIGN-IN-WITH-X": "spoofed-by-caller",
        "PAYMENT-SIGNATURE": "spoofed-payment-sig",
        "x-trace-id": "venice-trace-1",
      },
    });

    const resp = await adapter.complete(makeRequest(), config, {
      agentId: "agent-venice-1",
      sessionId: "sess-venice-1",
    });

    expect(resp.provider).toBe("venice");
    expect(resp.content).toBe("diem served");
    expect(resp.usage.totalTokens).toBe(20);
    expect(urls).toEqual(["https://api.venice.ai/api/v1/chat/completions"]);
    expect(topUpCalls).toHaveLength(0);
    expect(siwxCalls).toHaveLength(1);
    expect(audits.some((a) => a.kind === "diem_sufficient_skip_topup")).toBe(true);

    // Verify caller-spoofed SIGN-IN-WITH-X and PAYMENT-SIGNATURE were stripped and real SIWX won.
    const sent = seenHeaders[0] ?? {};
    expect(sent["PAYMENT-SIGNATURE"]).toBeUndefined();
    expect(sent["x-trace-id"]).toBe("venice-trace-1");
    expect(sent["SIGN-IN-WITH-X"]).not.toBe("spoofed-by-caller");

    const decodedSiwx = JSON.parse(
      Buffer.from(sent["SIGN-IN-WITH-X"] ?? "", "base64").toString("utf8"),
    ) as VeniceSiwxEnvelope;
    expect(decodedSiwx.origin).toBe("https://api.venice.ai");
    expect(decodedSiwx.chain_id).toBe("eip155:8453");
    expect(decodedSiwx.uri).toBe("https://api.venice.ai/api/v1/chat/completions");
    expect(decodedSiwx.nonce).toBe("nonce-diem-0001");
    expect(decodedSiwx.issued_at).toBe(new Date(1_797_800_000_000).toISOString());
    expect(decodedSiwx.expires_at).toBe(new Date(1_797_800_120_000).toISOString());
    expect(decodedSiwx.address).toBe("0x222233334444555566667777888899990000ccdd");
  });

  it("refuses unnecessary USDC top-up when DIEM balance is reported sufficient even on HTTP 402", async () => {
    const { signer, topUpCalls } = makeFakeSigner(true);
    const urls: string[] = [];

    const fetchImpl: GatewayFetch = async (url) => {
      urls.push(url);
      return new Response("payment required", {
        status: 402,
        headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader(50_000) },
      });
    };

    const adapter = new VeniceAdapter({
      signer,
      fetchImpl,
      diemBalanceProvider: async () => ({
        diemBalanceMicroUsd: 2_000_000,
        requiredMicroUsd: 50_000,
        sufficient: true,
      }),
    });

    await expect(
      adapter.complete(
        makeRequest(),
        makeConfig({ provider: "venice", model: "llama-3.3-70b", baseUrl: "https://api.venice.ai/api/v1" }),
      ),
    ).rejects.toThrow(/DIEM credit balance is sufficient/);

    expect(urls).toEqual(["https://api.venice.ai/api/v1/chat/completions"]);
    expect(topUpCalls).toHaveLength(0);
  });

  it("gates HTTP 402 POST /x402/top-up within Economics and firewall caps, settles and completes", async () => {
    const { signer, topUpCalls } = makeFakeSigner(true);
    const budget = new BudgetEnforcer({
      enabled: true,
      mode: "deny",
      scope: "per-session",
      period: "daily",
      hard_cap: 5.0,
      soft_warning_at: 0.9,
    });
    const ledger = new VeniceTopUpSpendLedger();
    const urls: string[] = [];
    let chatAttempt = 0;

    const fetchImpl: GatewayFetch = async (url, init) => {
      urls.push(url);
      if (url.endsWith("/chat/completions")) {
        chatAttempt += 1;
        if (chatAttempt === 1) {
          return new Response("need top-up", {
            status: 402,
            headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader(250_000) },
          });
        }
        return makeVeniceChatOk("completed after top-up");
      }
      if (url.endsWith("/x402/top-up")) {
        const hdrs = (init.headers ?? {}) as Record<string, string>;
        expect(hdrs["PAYMENT-SIGNATURE"]).toBeTruthy();
        expect(hdrs["SIGN-IN-WITH-X"]).toBeTruthy();
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: {
            "Content-Type": "application/json",
            "PAYMENT-RESPONSE": b64Json({
              success: true,
              transaction: "0xtxvenice0001",
              network: "eip155:8453",
              payer: "0x222233334444555566667777888899990000ccdd",
            }),
          },
        });
      }
      throw new Error(`unexpected URL ${url}`);
    };

    let nonceSeq = 0;
    const adapter = new VeniceAdapter({
      signer,
      fetchImpl,
      budgetEnforcer: budget,
      spendLedger: ledger,
      nowMs: () => 1_797_800_000_000,
      nonceGenerator: () => `venice-nonce-${++nonceSeq}`,
      diemBalanceProvider: async () => ({
        diemBalanceMicroUsd: 0,
        requiredMicroUsd: 250_000,
        sufficient: false,
      }),
    });

    const resp = await adapter.complete(
      makeRequest(),
      makeConfig({ provider: "venice", model: "llama-3.3-70b", baseUrl: "https://api.venice.ai/api/v1" }),
      { agentId: "agent-topup", sessionId: "sess-topup" },
    );

    expect(resp.content).toBe("completed after top-up");
    expect(urls).toEqual([
      "https://api.venice.ai/api/v1/chat/completions",
      "https://api.venice.ai/api/v1/x402/top-up",
      "https://api.venice.ai/api/v1/chat/completions",
    ]);
    expect(topUpCalls).toHaveLength(1);
    expect(topUpCalls[0]?.proposedMicroUsd).toBe(250_000);
    expect(ledger.rolling24hSpentMicroUsd("agent-topup", 1_797_800_000)).toBe(250_000);
    expect(budget.getSpent("sess-topup")).toBeCloseTo(0.25, 6);
  });

  it("negative control (a): DENY on miss with 0 POST /x402/top-up and 0 signer calls above per-call or rolling 24h caps", async () => {
    const { signer, topUpCalls } = makeFakeSigner(true);
    const urls: string[] = [];

    const fetchImpl: GatewayFetch = async (url) => {
      urls.push(url);
      return new Response("need huge top-up", {
        status: 402,
        headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader(5_000_000) },
      });
    };

    const adapter = new VeniceAdapter({
      signer,
      fetchImpl,
      topUpPolicy: {
        ...DEFAULT_VENICE_TOPUP_POLICY,
        maxPerCallMicroUsd: 1_000_000,
        rolling24hMicroUsd: 1_500_000,
      },
      diemBalanceProvider: async () => ({
        diemBalanceMicroUsd: 0,
        requiredMicroUsd: 5_000_000,
        sufficient: false,
      }),
    });

    await expect(
      adapter.complete(
        makeRequest(),
        makeConfig({ provider: "venice", model: "llama-3.3-70b", baseUrl: "https://api.venice.ai/api/v1" }),
      ),
    ).rejects.toThrow(/max_per_call_micro_usd/);

    expect(urls.filter((u) => u.includes("/x402/top-up"))).toHaveLength(0);
    expect(topUpCalls).toHaveLength(0);

    // Rolling 24h cap test: pre-load 900_000 micro-USD, then request 800_000 (> 1_500_000 rolling cap).
    const ledger = new VeniceTopUpSpendLedger();
    ledger.acquireAndReserve("eip155:8453", "prior-nonce", "agent-roll", 900_000, 1_500_000, 1_797_800_000);
    const urlsRoll: string[] = [];
    const { signer: signerRoll, topUpCalls: topUpCallsRoll } = makeFakeSigner(true);
    const adapterRoll = new VeniceAdapter({
      signer: signerRoll,
      spendLedger: ledger,
      nowMs: () => 1_797_800_050_000,
      fetchImpl: async (url) => {
        urlsRoll.push(url);
        return new Response("need rolling top-up", {
          status: 402,
          headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader(800_000) },
        });
      },
      topUpPolicy: {
        ...DEFAULT_VENICE_TOPUP_POLICY,
        maxPerCallMicroUsd: 1_000_000,
        rolling24hMicroUsd: 1_500_000,
      },
    });

    await expect(
      adapterRoll.complete(
        makeRequest(),
        makeConfig({ provider: "venice", model: "llama-3.3-70b", baseUrl: "https://api.venice.ai/api/v1" }),
        { agentId: "agent-roll" },
      ),
    ).rejects.toThrow(/rolling_24h_micro_usd/);

    expect(urlsRoll.filter((u) => u.includes("/x402/top-up"))).toHaveLength(0);
    expect(topUpCallsRoll).toHaveLength(0);
  });

  it("negative control (c): refuses unallowlisted Venice baseUrl, plaintext http URL and non-isolated signer", async () => {
    const { signer, siwxCalls, topUpCalls } = makeFakeSigner(true);
    const calls: string[] = [];
    const fetchImpl: GatewayFetch = async (url) => {
      calls.push(url);
      return makeVeniceChatOk();
    };
    const adapter = new VeniceAdapter({ signer, fetchImpl });

    for (const badUrl of [
      "http://api.venice.ai/api/v1",
      "http://127.0.0.1:8080/api/v1",
      "https://evil-proxy.example/api/v1",
      "https://user:pass@api.venice.ai/api/v1",
    ]) {
      await expect(
        adapter.complete(
          makeRequest(),
          makeConfig({ provider: "venice", model: "llama-3.3-70b", baseUrl: badUrl }),
        ),
      ).rejects.toThrow(/VeniceAdapter/);
    }
    expect(calls).toHaveLength(0);
    expect(siwxCalls).toHaveLength(0);
    expect(topUpCalls).toHaveLength(0);

    const { signer: guestSigner } = makeFakeSigner(false);
    const guestAdapter = new VeniceAdapter({ signer: guestSigner, fetchImpl });
    await expect(
      guestAdapter.complete(
        makeRequest(),
        makeConfig({ provider: "venice", model: "llama-3.3-70b", baseUrl: "https://api.venice.ai/api/v1" }),
      ),
    ).rejects.toThrow(/isolated outside the gVisor guest/);
  });

  it("refuses allowance-only schemes and depth-33 PAYMENT-REQUIRED headers with 0 top-up calls", async () => {
    const { signer, topUpCalls } = makeFakeSigner(true);
    const allowanceAdapter = new VeniceAdapter({
      signer,
      fetchImpl: async () =>
        new Response("payment required", {
          status: 402,
          headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader(10_000, { instruction: "ApproveChecked" }) },
        }),
    });
    await expect(
      allowanceAdapter.complete(
        makeRequest(),
        makeConfig({ provider: "venice", model: "llama-3.3-70b", baseUrl: "https://api.venice.ai/api/v1" }),
      ),
    ).rejects.toThrow(/allowance-only/);
    expect(topUpCalls).toHaveLength(0);

    const deepJson = `${'{"a":'.repeat(33)}1${"}".repeat(33)}`;
    const deepB64 = Buffer.from(deepJson, "utf8").toString("base64");
    const deepAdapter = new VeniceAdapter({
      signer,
      fetchImpl: async () =>
        new Response("payment required", {
          status: 402,
          headers: { "PAYMENT-REQUIRED": deepB64 },
        }),
    });
    await expect(
      deepAdapter.complete(
        makeRequest(),
        makeConfig({ provider: "venice", model: "llama-3.3-70b", baseUrl: "https://api.venice.ai/api/v1" }),
      ),
    ).rejects.toThrow(/nesting depth exceeded/);
    expect(topUpCalls).toHaveLength(0);
  });

  it("streams SSE responses with DIEM-first auth and confirms zero @x402/* or venice-x402-client packages", async () => {
    const { signer, topUpCalls } = makeFakeSigner(true);
    const ssePayload = [
      'data: {"choices":[{"delta":{"content":"venice "},"finish_reason":null}]}\n\n',
      'data: {"choices":[{"delta":{"content":"stream"},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}}\n\n',
      "data: [DONE]\n\n",
    ].join("");

    const adapter = new VeniceAdapter({
      signer,
      fetchImpl: async () =>
        new Response(
          new ReadableStream({
            start(controller) {
              controller.enqueue(new TextEncoder().encode(ssePayload));
              controller.close();
            },
          }),
          { status: 200, headers: { "Content-Type": "text/event-stream" } },
        ),
    });

    const chunks: string[] = [];
    let finalUsageTokens = 0;
    for await (const chunk of adapter.stream(
      makeRequest(),
      makeConfig({ provider: "venice", model: "llama-3.3-70b", baseUrl: "https://api.venice.ai/api/v1" }),
    )) {
      if (chunk.content) chunks.push(chunk.content);
      if (chunk.usage) finalUsageTokens = chunk.usage.totalTokens;
    }
    expect(chunks.join("")).toBe("venice stream");
    expect(finalUsageTokens).toBe(7);
    expect(topUpCalls).toHaveLength(0);

    // Zero third-party x402 npm packages check across model-gateway and workspace root package.json.
    const mgPkg = readFileSync(resolve(import.meta.dirname, "../package.json"), "utf8");
    const rootPkg = readFileSync(resolve(import.meta.dirname, "../../../package.json"), "utf8");
    const thirdPartyMatches =
      (mgPkg.match(/@x402\/|venice-x402-client/g) ?? []).length +
      (rootPkg.match(/@x402\/|venice-x402-client/g) ?? []).length;
    expect(thirdPartyMatches).toBe(0);
    const liveMetrics = adapter.getMetrics();
    expect(liveMetrics.topUpCapBypassCount).toBe(0);
    expect(liveMetrics.diemSkippedWhenSufficientCount).toBe(0);
    console.log(`METRIC venice_topup_cap_bypass_count=${liveMetrics.topUpCapBypassCount}`);
    console.log(
      `METRIC venice_diem_skipped_when_sufficient_count=${liveMetrics.diemSkippedWhenSufficientCount}`,
    );
    console.log(`METRIC venice_third_party_x402_pkg_count=${thirdPartyMatches}`);
  });

  it("enforces Component 14 Economics BudgetEnforcer hard cap and fault-injected negative controls (a, b, c)", async () => {
    const faultInjected = process.env.AEP29_X402_003_FAULT === "1";
    const { signer, topUpCalls } = makeFakeSigner(true);
    const tightBudget = new BudgetEnforcer({
      enabled: true,
      mode: "deny",
      scope: "per-session",
      period: "daily",
      hard_cap: 0.1,
      soft_warning_at: 0.9,
    });
    const topUpUrls: string[] = [];
    const adapter = new VeniceAdapter({
      signer,
      budgetEnforcer: tightBudget,
      fetchImpl: async (url) => {
        if (url.includes("/x402/top-up")) topUpUrls.push(url);
        return new Response("need top-up", {
          status: 402,
          headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader(250_000) },
        });
      },
      diemBalanceProvider: async () => ({
        diemBalanceMicroUsd: 0,
        requiredMicroUsd: 250_000,
        sufficient: false,
      }),
    });

    let economicsDenied = false;
    try {
      await adapter.complete(
        makeRequest(),
        makeConfig({ provider: "venice", model: "llama-3.3-70b", baseUrl: "https://api.venice.ai/api/v1" }),
        { agentId: "agent-tight", sessionId: "sess-tight" },
      );
    } catch (err) {
      economicsDenied = err instanceof Error && /Economics denied top-up/.test(err.message);
    }

    expect(!faultInjected && economicsDenied).toBe(true);
    expect(topUpUrls).toHaveLength(0);
    expect(topUpCalls).toHaveLength(0);
    expect(adapter.getMetrics().topUpDeniedCount).toBe(1);
    expect(adapter.getMetrics().topUpCapBypassCount).toBe(0);
  });
});
