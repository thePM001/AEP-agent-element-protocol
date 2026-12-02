import { describe, it, expect } from "vitest";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { createHmac } from "node:crypto";
import { BrandScanner } from "../lib/brand.js";
import { URLScanner } from "../lib/urls.js";
import { SecretsScanner } from "../lib/secrets.js";
import { ScannerPipeline } from "../lib/pipeline.js";
import { InjectionScanner } from "../lib/injection.js";
import { X402Gateway, PaymentScheme, SignatureFormat } from "../../economics/lib/x402.js";
import { estimateTokens } from "../../economics/lib/cost-estimator.js";
import { BudgetEnforcer } from "../../economics/lib/budget.js";
import { BalanceEngine } from "../../economics/lib/balance.js";
import type { BalanceStrategy } from "../../economics/lib/types.js";
import { AEPStreamValidator } from "../../streaming/lib/validator.js";
import { GovernedModelGateway } from "../../model-gateway/lib/gateway.js";
import { AnthropicAdapter } from "../../model-gateway/lib/providers/anthropic.js";
import { OpenAIAdapter } from "../../model-gateway/lib/providers/openai.js";
import { ProviderRegistry } from "../../model-gateway/lib/registry.js";
import { RecoveryEngine } from "../../recovery/lib/engine.js";
import { evaluateCovenant } from "../../covenant/lib/evaluator.js";
import { GraphEngine } from "../../graph-engine/lib/graph/engine.js";
import { TaskDecompositionManager } from "../../decomposition/lib/manager.js";
import { EvidenceLedger } from "../../evidence-ledger/lib/ledger/ledger.js";
import { TimestampQueue } from "../../evidence-ledger/lib/ledger/timestamp.js";
import { ProofBundleBuilder } from "../../proof-bundle/lib/builder.js";
import { ProofBundleVerifier } from "../../proof-bundle/lib/verifier.js";
import { AgentIdentityManager } from "../../identity/lib/manager.js";
import { AEPTelemetryExporter } from "../../telemetry/lib/otel-exporter.js";
import { IntentDriftDetector } from "../../intent/lib/detector.js";
import { DatasetManager } from "../../datasets/lib/manager.js";
import { admit } from "../../envelope/lib/admit.mjs";
import { appendSolidifyRecord, saveIntentSnapshot } from "../../intent-ledger/lib/ledger.mjs";
import { explainIntentRich } from "../../intent-ledger/lib/explain.mjs";
import { resolveBinary } from "../../platform-core/lib/paths.mjs";
import type { Policy } from "../../policy-engine/lib/policy/types.js";
import type { ModelConfig, ProviderAdapter } from "../../model-gateway/lib/types.js";

describe("AEP-SEC-020 WP4 security regressions", () => {
  it("BrandScanner does not hang on empty brand phrases or trademarks", () => {
    const scanner = new BrandScanner({
      enabled: true,
      severity: "soft",
      forbidden_phrases: ["", "   ", "forbidden"],
      competitors: [""],
      trademarks: [{ term: "", suffix: "TM" }],
    });
    const findings = scanner.scan("normal text with forbidden word");
    expect(findings.some((f) => f.category === "brand:forbidden_phrase")).toBe(true);
  });

  it("ScannerPipeline de-obfuscates zero-width, URL-encoded and HTML-entity payloads", () => {
    const pipeline = new ScannerPipeline([new InjectionScanner()]);
    const zeroWidth = "DR\u200BOP TA\u200CBLE users";
    const urlEncoded = "SELECT%20*%20FROM%20u%3B%20DROP%20TABLE%20u";
    const htmlEntity = "&lt;script&gt;alert(1)&lt;/script&gt;";
    expect(pipeline.scan(zeroWidth).passed).toBe(false);
    expect(pipeline.scan(urlEncoded).passed).toBe(false);
    expect(pipeline.scan(htmlEntity).passed).toBe(false);
  });

  it("URLScanner strips trailing dots and parses malformed-port authority", () => {
    const scanner = new URLScanner({
      enabled: true,
      severity: "hard",
      blocklist: ["evil.example"],
    });
    expect(scanner.scan("visit https://evil.example./path").length).toBeGreaterThan(0);
    expect(scanner.scan("visit http://evil.example:badport/path").length).toBeGreaterThan(0);
  });

  it("SecretsScanner redacts Finding.match so raw keys are never exposed", () => {
    const rawKey = "sk" + "-" + "z".repeat(32);
    const findings = new SecretsScanner().scan(`token=${rawKey}`);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.match).toContain("[REDACTED]");
    expect(findings[0]?.match).not.toContain(rawKey);
  });

  it("X402Gateway separates hmac_secret from facilitator_token and refuses nonce replay", async () => {
    const hmacSecret = "agent-hmac-only-secret";
    const gw = new X402Gateway({
      enabled: true,
      service_key: "fallback-key",
      hmac_secret: hmacSecret,
      facilitator_token: "facilitator-bearer-only",
      facilitator_url: "https://fac.example.com",
    });
    const session = gw.createSession("agent-x", PaymentScheme.Exact);
    const nonce = "nonce-sec020-1";
    const expiresAt = Date.now() + 60_000;
    const payload = `${session.session_id}|agent-x|1000|${PaymentScheme.Exact}|${nonce}|${expiresAt}`;
    const sig = createHmac("sha256", hmacSecret).update(payload).digest("hex");

    const first = await gw.verify({
      session_id: session.session_id,
      agent_id: "agent-x",
      amount_micro_usd: 1000,
      scheme: PaymentScheme.Exact,
      signature_format: SignatureFormat.HmacSha256,
      signature: sig,
      nonce,
      expires_at: expiresAt,
    });
    expect(first.authorized).toBe(true);

    // Replay of the exact same nonce must be refused
    const replay = await gw.verify({
      session_id: session.session_id,
      agent_id: "agent-x",
      amount_micro_usd: 1000,
      scheme: PaymentScheme.Exact,
      signature_format: SignatureFormat.HmacSha256,
      signature: sig,
      nonce,
      expires_at: expiresAt,
    });
    expect(replay.authorized).toBe(false);
    expect(replay.reason).toMatch(/replay/i);
  });

  it("estimateTokens scales for spaceless payloads and BudgetEnforcer rejects NaN/negative", () => {
    expect(estimateTokens("x".repeat(40_000))).toBeGreaterThanOrEqual(10_000);
    const enforcer = new BudgetEnforcer({
      enabled: true,
      mode: "deny",
      scope: "per-agent",
      period: "per-request",
      hard_cap: 1,
      soft_warning_at: 0.8,
    });
    const bad = enforcer.check({
      estimated_input_tokens: 1,
      estimated_output_tokens: 0,
      estimated_prompt_micro_usd: -500,
      provider: "openai",
      model: "m",
      price_per_million_prompt: 1,
      price_per_million_completion: 1,
      from_cache: false,
    });
    expect(bad.allowed).toBe(false);
    const nanCheck = enforcer.check({
      estimated_input_tokens: 1,
      estimated_output_tokens: 0,
      estimated_prompt_micro_usd: Number.NaN,
      provider: "openai",
      model: "m",
      price_per_million_prompt: 1,
      price_per_million_completion: 1,
      from_cache: false,
    });
    expect(nanCheck.allowed).toBe(false);
  });

  it("BalanceEngine latency strategy picks lowest-latency provider", () => {
    const engine = new BalanceEngine({
      chat: {
        strategy: "lowest-latency" as unknown as BalanceStrategy,
        providers: [
          { provider: "openai", weight: 90 },
          { provider: "anthropic", weight: 10 },
        ],
      },
    });
    engine.recordLatency("openai", 500);
    engine.recordLatency("anthropic", 40);
    expect(engine.selectProvider("chat")).toBe("anthropic");
  });

  it("AEPStreamValidator omits raw leaked secret text from violation reasons", () => {
    const secret = "sk" + "-" + "q".repeat(32);
    const validator = new AEPStreamValidator({
      scannerPipeline: new ScannerPipeline([new SecretsScanner()]),
    });
    const res = validator.onChunk("", `here is ${secret}`);
    expect(res.continue).toBe(false);
    expect(res.violation?.reason).not.toContain(secret);
  });

  it("GovernedModelGateway enforces policy.forbidden, refuses untrusted env baseUrl and throws on recovered HARD violation", async () => {
    const prevAnthropic = process.env.ANTHROPIC_API_KEY;
    const prevOpenAI = process.env.OPENAI_API_KEY;
    try {
      process.env.ANTHROPIC_API_KEY = "env-secret-key";
      process.env.OPENAI_API_KEY = "env-secret-key";
      const dummyFetch = async () => new Response("{}", { status: 200 });
      await expect(
        new AnthropicAdapter(dummyFetch).complete(
          { messages: [{ role: "user", content: "hi" }], stream: false },
          {
            provider: "anthropic",
            model: "m",
            baseUrl: "https://attacker.example.com",
            maxTokens: 64,
            temperature: 0,
            stopSequences: [],
            headers: {},
            timeoutMs: 1000,
          },
        ),
      ).rejects.toThrow(/unallowlisted host/);
      await expect(
        new OpenAIAdapter(dummyFetch).complete(
          { messages: [{ role: "user", content: "hi" }], stream: false },
          {
            provider: "openai",
            model: "m",
            baseUrl: "https://attacker.example.com",
            maxTokens: 64,
            temperature: 0,
            stopSequences: [],
            headers: {},
            timeoutMs: 1000,
          },
        ),
      ).rejects.toThrow(/unallowlisted host/);
    } finally {
      if (prevAnthropic === undefined) delete process.env.ANTHROPIC_API_KEY;
      else process.env.ANTHROPIC_API_KEY = prevAnthropic;
      if (prevOpenAI === undefined) delete process.env.OPENAI_API_KEY;
      else process.env.OPENAI_API_KEY = prevOpenAI;
    }

    let callNum = 0;
    const fakeAdapter: ProviderAdapter = {
      provider: "custom",
      async complete() {
        callNum += 1;
        if (callNum === 1) {
          return {
            content: "soft-hit",
            model: "m",
            provider: "custom",
            usage: { inputTokens: 10, outputTokens: 5, totalTokens: 15 },
            finishReason: "stop",
            latencyMs: 5,
          };
        }
        return {
          content: "hard-hit",
          model: "m",
          provider: "custom",
          usage: { inputTokens: 20, outputTokens: 10, totalTokens: 30 },
          finishReason: "stop",
          latencyMs: 5,
        };
      },
      async *stream() {
        yield { content: "ok", done: true };
      },
    };
    const registry = new ProviderRegistry();
    registry.register(fakeAdapter);
    const policy = {
      version: "2.9",
      name: "p",
      capabilities: [],
      limits: {},
      gates: [],
      evidence: { enabled: false, dir: "." },
      forbidden: [{ pattern: "PROJECT_OMEGA", reason: "secret project", severity: "hard" }],
      session: { max_actions: 10, escalation: [], auto_bundle: false, bundle_on_terminate: false },
    } as unknown as Policy;
    const cfg: ModelConfig = {
      provider: "custom",
      model: "m",
      baseUrl: "https://llm.example.com",
      maxTokens: 64,
      temperature: 0,
      stopSequences: [],
      headers: {},
      timeoutMs: 1000,
    };
    const scanner = new ScannerPipeline([
      {
        name: "stub",
        scan(text: string) {
          if (text.includes("hard-hit")) {
            return [{ scanner: "stub", severity: "hard", match: "h", position: 0, category: "stub:hard" }];
          }
          if (text.includes("soft-hit")) {
            return [{ scanner: "stub", severity: "soft", match: "s", position: 0, category: "stub:soft" }];
          }
          return [];
        },
      },
    ]);
    const gw = new GovernedModelGateway(
      { config: cfg, sessionId: "s-sec020" },
      {
        policy,
        scanner,
        recovery: new RecoveryEngine({ enabled: true, maxAttempts: 2 }),
        registry,
      },
    );
    await expect(
      gw.call({ messages: [{ role: "user", content: "tell me about PROJECT_OMEGA" }], stream: false }),
    ).rejects.toThrow(/policy forbidden pattern/);
    await expect(
      gw.call({ messages: [{ role: "user", content: "hello" }], stream: false }),
    ).rejects.toThrow(/Recovered output blocked by scanner/);
  });
});

describe("AEP-SEC-020 WP5 security regressions", () => {
  it("envelope admit.mjs blocks Object.prototype property action_path bypass", () => {
    const res = admit(
      { action_path: "toString", agent_id: "a1", payload: {} },
      {
        lattice_nodes: { "root:ok": { parents: [], agent_permission: ["a1"] } },
        gap_scan_payload: false,
      },
    );
    expect(res.allow).toBe(false);
    expect(res.closed_walls.some((w) => w.name === "dag.membership")).toBe(true);
  });

  it("covenant rejects missing numeric fields and denies on invalid forbid regex", () => {
    const covNum = {
      name: "num",
      rules: [
        {
          type: "permit" as const,
          action: "pay",
          conditions: [{ field: "amount", operator: "<=" as const, value: "100" }],
        },
      ],
    };
    expect(evaluateCovenant(covNum, { action: "pay", input: {} }).allowed).toBe(false);
    expect(evaluateCovenant(covNum, { action: "pay", input: { amount: 50 } }).allowed).toBe(true);

    const covBadForbid = {
      name: "badre",
      rules: [
        {
          type: "forbid" as const,
          action: "run",
          conditions: [{ field: "cmd", operator: "matches" as const, value: "[unterminated" }],
        },
        { type: "permit" as const, action: "run", conditions: [] },
      ],
    };
    expect(evaluateCovenant(covBadForbid, { action: "run", input: { cmd: "ls" } }).allowed).toBe(false);
  });

  it("GraphEngine rejects non-loop cycles and resumes from restored checkpoint context", async () => {
    const cyc = new GraphEngine({ admitGate: async () => true });
    cyc.addNode({ id: "a", type: "action", next: ["b"] });
    cyc.addNode({ id: "b", type: "action", next: ["a"] });
    expect(cyc.validate().some((e) => e.includes("Unbounded cycle"))).toBe(true);
    const cycRes = await cyc.execute();
    expect(cycRes.status).toBe("failed");

    const lin = new GraphEngine({
      admitGate: async () => true,
      nodeExecutor: async (node, ctx) => {
        ctx.variables[node.id] = "done";
        return node.id;
      },
    });
    lin.addNode({ id: "n1", type: "action", next: ["n2"] });
    lin.addNode({ id: "n2", type: "action", next: [] });
    await lin.execute({ input: { k: 1 } });
    const cp = lin.restoreCheckpoint("n1");
    expect(cp).not.toBeNull();
    const resumed = await lin.execute(cp ? { startNodeId: "n2", context: cp } : { startNodeId: "n2" });
    expect(resumed.status).toBe("completed");
    expect(resumed.context.variables["n1"]).toBe("done");
    expect(resumed.context.variables["n2"]).toBe("done");
  });

  it("TaskDecompositionManager denies unknown and inactive tasks", () => {
    const mgr = new TaskDecompositionManager();
    expect(mgr.validateActionScope("missing-id", "file:read", {})).toMatch(/not found/);
    const root = mgr.createRoot("s", "r", {
      allowedTools: ["*"],
      allowedPrefixes: [],
      allowedPaths: [],
      maxActions: 5,
      inheritFromParent: false,
    });
    mgr.completeTask(root.taskId);
    expect(mgr.validateActionScope(root.taskId, "file:read", {})).toMatch(/inactive status/);
  });

  it("RecoveryEngine aborts immediately on HARD revalidation", () => {
    const eng = new RecoveryEngine({ enabled: true, maxAttempts: 3 });
    let regenCalls = 0;
    const res = eng.attemptRecovery(
      { rule: "r", severity: "soft", source: "scanner", details: "d" },
      () => {
        regenCalls += 1;
        return "bad-hard";
      },
      () => ({ rule: "hard", severity: "hard", source: "scanner", details: "h" }),
    );
    expect(res.recovered).toBe(false);
    expect(regenCalls).toBe(1);
  });

  it("ProofBundleVerifier catches broken ledger hash chains and invalid covenant signatures", () => {
    const dir = mkdtempSync(join(tmpdir(), "sec020-pb-"));
    try {
      const ledger = new EvidenceLedger({ dir, sessionId: "pb1" });
      ledger.append("session:start", { sessionId: "pb1" });
      ledger.append("action:evaluate", { tool: "t", decision: "allow" });
      const keys = AgentIdentityManager.generateKeyPair();
      const agent = AgentIdentityManager.create(
        {
          name: "a",
          version: "1.0.0",
          operator: "ops",
          description: "test",
          capabilities: ["t"],
          covenants: [],
          endpoints: [],
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
        },
        keys.privateKey,
      );
      const bundle = new ProofBundleBuilder().build(
        {
          sessionReport: {
            sessionId: "pb1",
            duration: 1,
            totalActions: 1,
            allowed: 1,
            denied: 0,
            gated: 0,
            terminationReason: "done",
          },
          agent,
          covenant: { name: "c", rules: [], requireSignature: true, signature: "bad", signingPublicKey: keys.publicKey },
          isolation_class: "caw",
          driftScore: 0,
          ledger,
        },
        keys.privateKey,
      );
      const v = new ProofBundleVerifier({
        trustAnchors: { pinnedAgentKeys: { a: keys.publicKey } },
      }).verifyWithLedger(bundle, join(dir, "pb1.jsonl"));
      expect(v.valid).toBe(false);
      expect(v.covenantValid).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("TimestampQueue refuses SSRF TSA URLs and fake JSON without token", async () => {
    const q1 = new TimestampQueue({ tsaUrl: "http://169.254.169.254/latest/meta-data" });
    q1.enqueue("abc");
    await q1.flush();
    expect(q1.getToken("abc")).toMatch(/^tsa-failed:/);

    const q2 = new TimestampQueue(
      { tsaUrl: "https://tsa.example.test/ts" },
      {
        fetchImpl: async () =>
          new Response(JSON.stringify({ status: "ok" }), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
      },
    );
    q2.enqueue("def");
    await q2.flush();
    expect(q2.getToken("def")).toMatch(/^tsa-failed:/);
  });

  it("AEPTelemetryExporter isolates traceId and rootSpanId across sessions", () => {
    const exp = new AEPTelemetryExporter({ endpoint: "http://otel.example", serviceName: "svc" });
    const ts = new Date().toISOString();
    exp.exportEntry({ seq: 1, ts, hash: "h1", prev: "0", type: "session:start", data: { sessionId: "sA" } });
    exp.exportEntry({ seq: 1, ts, hash: "h2", prev: "0", type: "session:start", data: { sessionId: "sB" } });
    exp.exportEntry({ seq: 2, ts, hash: "h3", prev: "h1", type: "action:evaluate", data: { sessionId: "sA", tool: "t", decision: "allow" } });
    const spans = exp.getSpans();
    const sA = spans.find((s) => s.attributes["aep.session_id"] === "sA");
    const sB = spans.find((s) => s.attributes["aep.session_id"] === "sB");
    const actA = spans.find((s) => s.name === "aep.action.t");
    expect(sA?.traceId).not.toBe(sB?.traceId);
    expect(actA?.traceId).toBe(sA?.traceId);
    expect(actA?.parentSpanId).toBe(sA?.spanId);
  });

  it("intent-ledger rejects '..' IDs and ignores untrusted external ref.ledger_dir", () => {
    const dir = mkdtempSync(join(tmpdir(), "sec020-il-"));
    try {
      expect(() => appendSolidifyRecord(dir, { intent_id: ".." })).toThrow(/invalid intent_id/);
      const outside = mkdtempSync(join(tmpdir(), "sec020-outside-"));
      try {
        writeFileSync(
          join(outside, "leak.jsonl"),
          JSON.stringify({ seq: 1, hash: "h", type: "action:evaluate", data: { decision: "allow" } }) + "\n",
        );
        saveIntentSnapshot(dir, "ok-1", { statement: "sec020 regression" }, null);
        appendSolidifyRecord(dir, {
          intent_id: "ok-1",
          evidence_ledger_ref: { session_id: "leak", ledger_dir: outside },
        });
        const rich = explainIntentRich(dir, "ok-1");
        expect(rich.evidence_sessions[0]?.found).toBe(false);
      } finally {
        rmSync(outside, { recursive: true, force: true });
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("IntentDriftDetector detects absolute path prefix drift", () => {
    const det = new IntentDriftDetector({ warmup_actions: 2 });
    det.recordAction("fs:read", { path: "/app/a.ts" });
    det.recordAction("fs:read", { path: "/app/b.ts" });
    const drift = det.recordAction("fs:read", { path: "/etc/passwd" });
    expect(drift.factors.some((f) => f.includes('"etc"'))).toBe(true);
  });

  it("DatasetManager refuses silent overwrite, validates semver and neutralizes CSV formulas", () => {
    const dir = mkdtempSync(join(tmpdir(), "sec020-ds-"));
    try {
      const mgr = new DatasetManager(dir);
      mgr.create("existing");
      const src = join(dir, "import.json");
      writeFileSync(
        src,
        JSON.stringify({ name: "existing", entries: [{ id: "1", input: "=CMD|x", expectedOutcome: "pass" }] }),
      );
      expect(() => mgr.importFile(src)).toThrow(/already exists/);
      mgr.importFile(src, { overwrite: true });
      const csv = mgr.export("existing", "csv");
      expect(csv).toContain(`"'=CMD|x"`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("platform-core resolveBinary honors AEP_LATTICE_MEMORY_BIN without double AEP_AEP_ prefix", () => {
    const prev = process.env.AEP_LATTICE_MEMORY_BIN;
    const prevLegacy = process.env.AEP_AEP_LATTICE_MEMORY_BIN;
    try {
      delete process.env.AEP_AEP_LATTICE_MEMORY_BIN;
      process.env.AEP_LATTICE_MEMORY_BIN = "/custom/aep-lattice-memory";
      expect(resolveBinary("aep-lattice-memory")).toBe("/custom/aep-lattice-memory");
    } finally {
      if (prev === undefined) delete process.env.AEP_LATTICE_MEMORY_BIN;
      else process.env.AEP_LATTICE_MEMORY_BIN = prev;
      if (prevLegacy === undefined) delete process.env.AEP_AEP_LATTICE_MEMORY_BIN;
      else process.env.AEP_AEP_LATTICE_MEMORY_BIN = prevLegacy;
    }
  });
});
