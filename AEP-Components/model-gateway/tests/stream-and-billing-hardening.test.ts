import { afterEach, describe, expect, it } from "vitest";
import { rmSync } from "node:fs";
import { GovernedModelGateway, ProviderRegistry } from "../lib/index.js";
import { ScannerPipeline } from "../../scanners/lib/pipeline.js";
import { BudgetEnforcer } from "../../economics/lib/budget.js";
import { ConcurrencyLimiter } from "../../economics/lib/concurrency.js";
import { PriceCatalog } from "../../economics/lib/pricing.js";
import type { EconomicsGatewayDeps } from "../../economics/lib/gateway-integration.js";
import type { ModelConfig, ModelRequest, ProviderAdapter } from "../lib/types.js";
import {
  KeywordScanner,
  ScriptedAdapter,
  collect,
  makeConfig,
  makeLedger,
  makePolicy,
  makeRequest,
} from "./fakes.js";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

describe("Model gateway streaming holdback and economics settlement hardening", () => {
  it("never emits refused final holdback chunks and records real contentLength on post-stream deny", async () => {
    const made = makeLedger();
    dirs.push(made.dir);

    const adapter: ProviderAdapter = {
      provider: "custom",
      async complete() {
        throw new Error("unused");
      },
      async *stream(_req: ModelRequest, _cfg: ModelConfig) {
        yield { content: "harmless intro ", done: false };
        yield { content: "FORBIDDEN_END", done: false };
        yield { content: "", done: true };
      },
    };
    const registry = new ProviderRegistry();
    registry.register(adapter);

    const gw = new GovernedModelGateway(
      {
        sessionId: "s-stream-hard",
        config: makeConfig(),
        optimisePrompts: false,
        holdbackChars: 32,
      },
      {
        policy: makePolicy({
          forbidden: [{ pattern: "FORBIDDEN_END", severity: "soft", reason: "blocked end token" }],
        }),
        scanner: new ScannerPipeline([]),
        registry,
        ledger: made.ledger,
      },
    );

    const chunks = await collect(gw.stream(makeRequest()));
    const combined = chunks.map((c) => c.content).join("");
    expect(combined).not.toContain("FORBIDDEN_END");

    const entries = made.ledger.entries();
    const denyEntry = entries.find((e) => e.data.decision === "deny" && e.data.streaming === true);
    expect(denyEntry).toBeDefined();
    expect(Number(denyEntry?.data.contentLength)).toBe("harmless intro FORBIDDEN_END".length);
  });

  it("charges governed output blocks without refunding as provider failure", async () => {
    const made = makeLedger();
    dirs.push(made.dir);

    const budget = new BudgetEnforcer({
      enabled: true,
      mode: "deny",
      scope: "per-workspace",
      period: "monthly",
      hard_cap: 100,
      soft_warning_at: 0.9,
    });
    const concurrency = new ConcurrencyLimiter(2);
    const priceCatalog = new PriceCatalog([
      { provider: "custom", model: "fake-model", price: { prompt: 3, completion: 15 } },
    ]);
    const economics: EconomicsGatewayDeps = {
      budget,
      concurrency,
      priceCatalog,
      costEstimateEnabled: true,
    };

    const adapter = new ScriptedAdapter(["leaked SECRET token"]);
    const registry = new ProviderRegistry();
    registry.register(adapter);

    const gw = new GovernedModelGateway(
      {
        sessionId: "s-econ",
        config: makeConfig(),
        optimisePrompts: false,
      },
      {
        policy: makePolicy(),
        registry,
        scanner: new ScannerPipeline([new KeywordScanner("SECRET", "hard", "secrets")]),
        ledger: made.ledger,
        economics,
      },
    );

    await expect(gw.call(makeRequest())).rejects.toThrow(/Output blocked by scanner/);
    // Usage must remain charged against budget (not refunded as provider transport failure).
    expect(budget.getSpent()).toBeGreaterThan(0);
    expect(concurrency.active).toBe(0);
  });
});
