import { afterEach, describe, it, expect } from "vitest";
import { rmSync } from "node:fs";
import { GovernedModelGateway, ProviderRegistry } from "../lib/index.js";
import { AEPStreamValidator } from "../../streaming/lib/validator.js";
import { StreamMiddleware } from "../../streaming/lib/middleware.js";
import { ScannerPipeline } from "../../scanners/lib/pipeline.js";
import { AEPTelemetryExporter } from "../../telemetry/lib/otel-exporter.js";
import { BudgetEnforcer } from "../../economics/lib/budget.js";
import { PriceCatalog } from "../../economics/lib/pricing.js";
import { estimateCostFromUsage, totalMicroUsd } from "../../economics/lib/cost-estimator.js";
import type { CovenantSpec } from "../../covenant/lib/types.js";
import type { ModelConfig, ModelRequest, ProviderAdapter, ProviderCallOptions } from "../lib/types.js";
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

describe("WP2: Wired Collect-All Streaming, Holdback, Cancellation and Telemetry", () => {
  it("collects violations across covenant, protected element and scanner walls together", async () => {
    const covenant: CovenantSpec = {
      name: "stream-cov",
      rules: [{ type: "forbid", action: "CP-00001", conditions: [] }],
    };
    const validator = new AEPStreamValidator({
      covenant,
      scene: { elements: [{ id: "CP-00001", protected: true }] },
      scannerPipeline: new ScannerPipeline([
        new KeywordScanner("CP-00001", "hard", "leak"),
        new KeywordScanner("CP-00001", "hard", "pii"),
      ]),
    });

    const verdict = validator.onChunk("CP-00001", "mutating CP-00001");
    expect(verdict.continue).toBe(false);
    const rules = (verdict.violations ?? []).map((v) => v.rule);
    expect(rules).toContain("covenant:forbid:CP-00001");
    expect(rules).toContain("aep:protected-element:CP-00001");
    expect(rules).toContain("scanner:kw-leak:leak");
    expect(rules).toContain("scanner:kw-pii:pii");
  });

  it("prevents split-chunk secret prefix leakage with holdbackChars and logs redacted SHA-256 receipt", async () => {
    const made = makeLedger();
    dirs.push(made.dir);
    const telemetry = new AEPTelemetryExporter({
      endpoint: "http://localhost:4318",
      serviceName: "mg-stream",
    });

    let upstreamAborted = false;
    const cancellingAdapter: ProviderAdapter = {
      provider: "custom",
      async complete() {
        throw new Error("unused");
      },
      async *stream(_req: ModelRequest, _cfg: ModelConfig, opts?: ProviderCallOptions) {
        opts?.signal?.addEventListener("abort", () => {
          upstreamAborted = true;
        });
        yield { content: "safe ", done: false };
        yield { content: "SEC", done: false };
        yield { content: "RET", done: false };
        yield { content: " trailing", done: false };
        yield { content: "", done: true };
      },
    };

    const registry = new ProviderRegistry();
    registry.register(cancellingAdapter);

    const gw = new GovernedModelGateway(
      {
        sessionId: "s-holdback",
        config: makeConfig(),
        optimisePrompts: false,
        holdbackChars: 6,
      },
      {
        policy: makePolicy(),
        registry,
        scanner: new ScannerPipeline([new KeywordScanner("SECRET", "hard", "secrets")]),
        ledger: made.ledger,
        telemetry,
      },
    );

    const chunks = await collect(gw.stream(makeRequest()));
    const emittedText = chunks.map((c) => c.content).join("");
    expect(emittedText).not.toContain("SEC");
    expect(emittedText).not.toContain("SECRET");
    const last = chunks.at(-1);
    expect(last?.governance?.aborted).toBe(true);
    expect(last?.governance?.accumulatedSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(upstreamAborted).toBe(true);

    const abortEntry = made.ledger.entries().find((e) => e.type === "stream:abort");
    expect(abortEntry?.data.accumulated).toBe("[REDACTED]");
    expect(abortEntry?.data.accumulatedSha256).toBe(last?.governance?.accumulatedSha256);
    expect(telemetry.getSpans().length).toBeGreaterThanOrEqual(1);
  });

  it("supports holdback buffering inside StreamMiddleware.wrap", async () => {
    const validator = new AEPStreamValidator({
      covenant: { name: "no-key", rules: [{ type: "forbid", action: "TOKEN", conditions: [] }] },
    });
    const pieces = ["hello ", "TO", "KEN", " tail"];
    let i = 0;
    const src = new ReadableStream<string>({
      pull(controller) {
        const piece = pieces[i++];
        if (piece === undefined) controller.close();
        else controller.enqueue(piece);
      },
    });
    const wrapped = StreamMiddleware.wrap(src, validator, undefined, { holdbackChars: 5 });
    const reader = wrapped.getReader();
    const emitted: string[] = [];
    let err: Error | null = null;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        emitted.push(value);
      }
    } catch (e) {
      err = e instanceof Error ? e : new Error(String(e));
    }
    expect(err?.message).toMatch(/AEP stream aborted/);
    expect(emitted.join("")).not.toContain("TO");
  });

  it("logs ledger and exports OTEL telemetry on stream input denial and post-stream soft policy", async () => {
    const made = makeLedger();
    dirs.push(made.dir);
    const telemetry = new AEPTelemetryExporter({
      endpoint: "http://localhost:4318",
      serviceName: "mg-stream-audit",
    });
    const registry = new ProviderRegistry();
    registry.register(new ScriptedAdapter([], ["clean ", "softword"]));

    const gw = new GovernedModelGateway(
      { sessionId: "s-audit", config: makeConfig(), optimisePrompts: false },
      {
        policy: makePolicy({
          forbidden: [{ pattern: "softword", reason: "soft_policy_rule", severity: "soft" }],
        }),
        registry,
        scanner: new ScannerPipeline([new KeywordScanner("blocked_in", "hard", "injection")]),
        ledger: made.ledger,
        telemetry,
      },
    );

    const denied = await collect(
      gw.stream(makeRequest({ messages: [{ role: "user", content: "blocked_in" }] })),
    );
    expect(denied[0]?.governance?.aborted).toBe(true);
    expect(made.ledger.entries().some((e) => e.data.reason === "input_scan_hard_violation")).toBe(true);

    const softChunks = await collect(gw.stream(makeRequest()));
    const tail = softChunks.at(-1);
    expect(tail?.governance?.softDenied).toBe(true);
    expect(tail?.governance?.findings).toContain("policy:forbidden:soft_policy_rule");
    expect(telemetry.getSpans().length).toBeGreaterThanOrEqual(2);
  });

  it("settles exact stream token usage into BudgetEnforcer when provider reports stream usage", async () => {
    const budget = new BudgetEnforcer({
      enabled: true,
      mode: "deny",
      scope: "per-workspace",
      period: "monthly",
      hard_cap: 100,
      soft_warning_at: 0.9,
    });
    const price = { prompt: 3, completion: 15 };
    const priceCatalog = new PriceCatalog([
      { provider: "custom", model: "fake-model", price },
    ]);

    const usageAdapter: ProviderAdapter = {
      provider: "custom",
      async complete() {
        throw new Error("unused");
      },
      async *stream() {
        yield { content: "hi ", done: false };
        yield { content: "there", done: false };
        yield {
          content: "",
          done: true,
          usage: { inputTokens: 1000, outputTokens: 500, totalTokens: 1500 },
        };
      },
    };

    const registry = new ProviderRegistry();
    registry.register(usageAdapter);
    const gw = new GovernedModelGateway(
      { sessionId: "s-usage", config: makeConfig(), optimisePrompts: false, scanInput: false, scanOutput: false },
      {
        policy: makePolicy(),
        registry,
        economics: { budget, priceCatalog, costEstimateEnabled: true },
      },
    );

    const chunks = await collect(gw.stream(makeRequest()));
    const doneChunk = chunks.at(-1);
    expect(doneChunk?.usage).toEqual({ inputTokens: 1000, outputTokens: 500, totalTokens: 1500 });
    const expected = estimateCostFromUsage(1000, 500, "custom", "fake-model", {
      provider: "custom",
      model: "fake-model",
      price,
    });
    expect(budget.getSpent()).toBeCloseTo(totalMicroUsd(expected) / 1_000_000, 9);
  });
});
