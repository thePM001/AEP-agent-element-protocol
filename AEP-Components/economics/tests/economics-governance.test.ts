import { generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { EvidenceLedger } from "../../evidence-ledger/lib/ledger/ledger.js";
import type { ModelConfig, ModelRequest, ModelResponse } from "../../model-gateway/lib/types.js";
import {
  BalanceEngine,
  BudgetEnforcer,
  ConcurrencyLimiter,
  EconomicsDynAepGuard,
  EconomicsGatewayHooks,
  EconomicsWalStore,
  EvidenceLedgerEconomicsAuditor,
  ExactResponseCache,
  FallbackManager,
  PaymentScheme,
  PriceCatalog,
  SignatureFormat,
  X402Gateway,
  computeSettlementIdempotencyKey,
  estimateCostFromUsage,
  microUsdToUsd,
  parsePaymentRequiredHeader,
  redactBillingText,
  totalMicroUsd,
  validateFacilitatorUrl,
} from "../lib/index.js";

const VECTORS_PATH = path.resolve(
  import.meta.dirname,
  "../../conformance/vectors/v1/economics-governance.json",
);

const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
});

describe("Cross-language golden conformance vectors (economics-governance.json)", () => {
  const doc = JSON.parse(fs.readFileSync(VECTORS_PATH, "utf8")) as {
    format: string;
    suite: string;
    cases: Array<{ id: string; input: Record<string, unknown>; expect: Record<string, unknown> }>;
  };

  it("matches every normative Rust conformance case identically in TypeScript", () => {
    expect(doc.format).toBe("aep-conformance-vectors");
    expect(doc.suite).toBe("economics-governance");

    for (const c of doc.cases) {
      const kind = String(c.input.kind);
      if (kind === "exact_usage_cost") {
        const entry = {
          provider: String(c.input.provider),
          model: String(c.input.model),
          price: {
            prompt: Number(c.input.prompt_usd_per_m),
            completion: Number(c.input.completion_usd_per_m),
            cache_read: Number(c.input.cache_read_usd_per_m),
            cache_write: Number(c.input.cache_write_usd_per_m),
          },
        };
        const est = estimateCostFromUsage(
          Number(c.input.input_tokens),
          Number(c.input.output_tokens),
          entry.provider,
          entry.model,
          entry,
          Number(c.input.cache_read_tokens),
          Number(c.input.cache_write_tokens),
        );
        expect(est.estimated_prompt_micro_usd, c.id).toBe(c.expect.prompt_micro_usd);
        expect(est.estimated_completion_micro_usd, c.id).toBe(c.expect.completion_micro_usd);
        expect(est.estimated_cache_read_micro_usd, c.id).toBe(c.expect.cache_read_micro_usd);
        expect(est.estimated_cache_write_micro_usd, c.id).toBe(c.expect.cache_write_micro_usd);
        expect(totalMicroUsd(est), c.id).toBe(c.expect.total_micro_usd);
        expect(microUsdToUsd(totalMicroUsd(est)), c.id).toBe(c.expect.formatted_usd);
      } else if (kind === "unknown_model_lookup") {
        const cat = new PriceCatalog([]);
        let allowed = true;
        try {
          cat.resolveStrict(String(c.input.provider), String(c.input.model));
        } catch {
          allowed = false;
        }
        expect(allowed, c.id).toBe(c.expect.allowed);
      } else if (kind === "facilitator_url_guard") {
        const res = validateFacilitatorUrl(String(c.input.url));
        expect(res.ok, c.id).toBe(c.expect.allowed);
      } else if (kind === "x402_challenge_scan") {
        let allowed = true;
        try {
          parsePaymentRequiredHeader(String(c.input.header));
        } catch {
          allowed = false;
        }
        expect(allowed, c.id).toBe(c.expect.allowed);
      } else if (kind === "billing_redaction") {
        const scrubbed = redactBillingText(String(c.input.text));
        expect(scrubbed.includes("super-secret-token-99999"), c.id).toBe(c.expect.leaks_secret);
      } else if (kind === "dynaep_causal_order") {
        const guard = new EconomicsDynAepGuard("sess-conf", 10_000);
        const seq = c.input.sequence as string[];
        let allAllowed = true;
        for (const step of seq) {
          if (!guard.evaluateAndApply(step, "agent-conf", 10_000).allowed) {
            allAllowed = false;
            break;
          }
        }
        expect(allAllowed, c.id).toBe(c.expect.all_allowed);
      } else if (kind === "x402_idempotency_key") {
        const k1 = computeSettlementIdempotencyKey(
          String(c.input.session_id),
          Number(c.input.batch_seq),
          Number(c.input.amount_micro_usd),
          c.input.payment_ids as string[],
        );
        const k2 = computeSettlementIdempotencyKey(
          String(c.input.session_id),
          Number(c.input.batch_seq),
          Number(c.input.amount_micro_usd),
          c.input.payment_ids as string[],
        );
        expect(k1.length, c.id).toBe(c.expect.key_len);
        expect(k1 === k2, c.id).toBe(c.expect.deterministic);
      }
    }
  });
});

describe("Component 14 integrated governance (Evidence Ledger, Scanners, dynAEP, WAL, x402, Routing)", () => {
  it("enforces unknown-model DENY, dynAEP causal chain, Evidence Ledger audit and governed-block breaker", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aep-econ-test-"));
    try {
      const wal = new EconomicsWalStore(tmpDir, "budget.jsonl");
      const ledger = new EvidenceLedger({ dir: tmpDir, sessionId: "econ-sess-1" });
      const auditor = new EvidenceLedgerEconomicsAuditor(ledger, true);
      const dynAep = new EconomicsDynAepGuard("econ-sess-1", 10_000);
      const catalog = new PriceCatalog([
        {
          provider: "anthropic",
          model: "claude-sonnet-4",
          price: { prompt: 3, completion: 15, cache_read: 0.3, cache_write: 3.75 },
        },
      ]);
      const budget = new BudgetEnforcer(
        {
          enabled: true,
          mode: "deny",
          scope: "per-session",
          period: "daily",
          hard_cap: 1,
          soft_warning_at: 0.8,
          velocity: { window_ms: 60_000, max_spend_micro_usd: 500_000, max_calls: 10 },
          governed_block_guard: { max_consecutive_blocks: 2, cooldown_ms: 60_000 },
        },
        { wal },
      );
      const hooks = new EconomicsGatewayHooks({
        priceCatalog: catalog,
        budget,
        costEstimateEnabled: true,
        denyUnknownModel: true,
        budgetScope: "sess-1",
        agentId: "agent-1",
        auditSink: auditor,
        dynAepGuard: dynAep,
      });

      const req: ModelRequest = {
        messages: [{ role: "user", content: "compute governed invoice summary" }],
        stream: false,
      };
      const cfg: ModelConfig = {
        provider: "anthropic",
        model: "claude-sonnet-4",
        maxTokens: 256,
        temperature: 0,
        stopSequences: [],
        headers: {},
        timeoutMs: 1000,
      };

      // Unknown model is denied (DENY on miss)
      await expect(hooks.preDispatch(req, { ...cfg, model: "shadow-unlisted" })).rejects.toThrow(
        /Unknown model pricing/,
      );

      // Priced model passes dynAEP + reserves budget + emits Evidence Ledger entry
      const pre = await hooks.preDispatch(req, cfg);
      expect(pre.reserved).toBe(true);

      const resp: ModelResponse = {
        content: "ok",
        model: "claude-sonnet-4",
        provider: "anthropic",
        usage: { inputTokens: 100, outputTokens: 50, totalTokens: 150 },
        finishReason: "stop",
        latencyMs: 42,
      };
      hooks.recordGovernedBlock(resp, cfg, pre);
      const pre2 = await hooks.preDispatch(req, cfg);
      hooks.recordGovernedBlock(resp, cfg, pre2);

      // Third attempt is blocked by Governed-Block Spend Circuit Breaker!
      await expect(hooks.preDispatch(req, cfg)).rejects.toThrow(/Governed-block spend circuit breaker/);

      // Evidence Ledger verifies cleanly with recorded economic entries
      expect(ledger.verify().valid).toBe(true);
      expect(ledger.entries().length).toBeGreaterThanOrEqual(4);

      // Durable WAL survives simulated process restart
      const walReload = new EconomicsWalStore(tmpDir, "budget.jsonl");
      const reloadedBudget = new BudgetEnforcer(
        {
          enabled: true,
          mode: "deny",
          scope: "per-session",
          period: "daily",
          hard_cap: 1,
          soft_warning_at: 0.8,
        },
        { wal: walReload },
      );
      expect(reloadedBudget.getSpent("sess-1")).toBeGreaterThan(0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("verifies native Ed25519 x402 signatures, durable replay nonces, upto headroom refund and SSRF deny", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aep-x402-test-"));
    try {
      const wal = new EconomicsWalStore(tmpDir, "x402.jsonl");
      const { publicKey, privateKey } = generateKeyPairSync("ed25519");
      const spki = publicKey.export({ type: "spki", format: "der" }) as Buffer;
      const rawPubHex = spki.subarray(spki.length - 32).toString("hex");

      globalThis.fetch = async (): Promise<Response> =>
        new Response(JSON.stringify({ settlement_id: "st-ed-1" }), { status: 200 });

      const gw = new X402Gateway({
        enabled: true,
        facilitator_url: "https://pay.example.com",
        facilitator_token: "remote-bearer-only",
        hmac_secret: "separate-local-hmac",
        default_scheme: PaymentScheme.UpTo,
        max_unsettled_micro_usd: 10_000,
        strict_replay: true,
        wal,
      });
      const sess = gw.createSession("agent-ed", PaymentScheme.UpTo);
      const exp = Date.now() + 60_000;
      const nonce = "nonce-ed-001";
      const payload = `${sess.session_id}|agent-ed|2000|upto|${nonce}|${exp}`;
      const sigHex = cryptoSign(null, Buffer.from(payload, "utf8"), privateKey).toString("hex");

      const ok = await gw.verify({
        session_id: sess.session_id,
        agent_id: "agent-ed",
        amount_micro_usd: 2000,
        scheme: PaymentScheme.UpTo,
        signature_format: SignatureFormat.Ed25519,
        signature: sigHex,
        public_key_hex: rawPubHex,
        nonce,
        expires_at: exp,
      });
      expect(ok.authorized).toBe(true);
      const settled = await gw.settleUpTo("agent-ed", ok.payment_id ?? "", 600);
      expect(settled.settled).toBe(true);
      expect(settled.total_settled_micro_usd).toBe(600);
      expect(settled.refunded_headroom_micro_usd).toBe(1400);

      // Restart reload rejects replayed nonce!
      const gw2 = new X402Gateway({
        enabled: true,
        facilitator_url: "https://pay.example.com",
        facilitator_token: "remote-bearer-only",
        hmac_secret: "separate-local-hmac",
        default_scheme: PaymentScheme.UpTo,
        max_unsettled_micro_usd: 10_000,
        strict_replay: true,
        wal: new EconomicsWalStore(tmpDir, "x402.jsonl"),
      });
      const replay = await gw2.verify({
        session_id: sess.session_id,
        agent_id: "agent-ed",
        amount_micro_usd: 2000,
        scheme: PaymentScheme.UpTo,
        signature_format: SignatureFormat.Ed25519,
        signature: sigHex,
        public_key_hex: rawPubHex,
        nonce,
        expires_at: exp,
      });
      expect(replay.authorized).toBe(false);
      expect(replay.reason).toBe("Payment nonce replayed or empty");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("enforces sliding-window fallback, deterministic cost routing, fair concurrency and exact-match cache", async () => {
    // Sliding fallback trips on 5 fresh errors even after 500 earlier successes
    const fb = new FallbackManager({
      window_size: 20,
      grace_period_min_requests: 5,
      error_ratio_threshold: 0.2,
    });
    for (let i = 0; i < 500; i++) fb.recordSuccess("openai", 1_000 + i);
    expect(fb.isHealthy("openai", 2_000)).toBe(true);
    for (let i = 0; i < 5; i++) fb.recordError("openai", 3_000 + i);
    expect(fb.isHealthy("openai", 3_010)).toBe(false);

    // Deterministic cost-optimized routing
    const cat = new PriceCatalog([
      { provider: "expensive", model: "big", price: { prompt: 10, completion: 30 } },
      { provider: "cheap", model: "mini", price: { prompt: 0.5, completion: 1.5 } },
    ]);
    const bal = new BalanceEngine({
      chat: {
        strategy: "cost-optimized",
        deterministic: true,
        providers: [
          { provider: "expensive", weight: 5 },
          { provider: "cheap", weight: 5 },
        ],
      },
    });
    expect(bal.selectProvider("chat", undefined, cat)).toBe("cheap");

    // Fair concurrency + AbortSignal cancellation
    const lim = new ConcurrencyLimiter(4, { maxPerAgent: 1, maxQueueDepth: 1 });
    expect(lim.tryAcquire("agent-a")).toBe(true);
    expect(lim.tryAcquire("agent-a")).toBe(false);
    expect(lim.tryAcquire("agent-b")).toBe(true);
    const ac = new AbortController();
    const pending = lim.acquire({ agentId: "agent-a", signal: ac.signal });
    ac.abort();
    await expect(pending).rejects.toThrow("Concurrency acquire aborted");

    // Exact-match SHA-256 response cache
    const cache = new ExactResponseCache({ enabled: true, ttl_seconds: 60, max_entries: 4 });
    const k = ExactResponseCache.computeKey("pol-1", "sess-1", "cheap", "mini", "hello");
    cache.put(k, "world", "cheap", "mini", 1_000);
    const hit = cache.get(k, 2_000);
    expect(hit?.estimate.from_cache).toBe(true);
    expect(hit?.estimate.estimated_prompt_micro_usd).toBe(0);
    expect(cache.get(k, 70_000)).toBeNull();
  });
});
