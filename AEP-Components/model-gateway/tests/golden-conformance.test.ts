import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, it, expect } from "vitest";
import { GovernedModelGateway, ProviderRegistry } from "../lib/index.js";
import { Session } from "../../session/lib/session.js";
import { ScriptedAdapter, collect, makeConfig, makePolicy, makeRequest } from "./fakes.js";
import type { ModelProvider } from "../lib/types.js";

interface VectorFile {
  version: string;
  pre_call_cases: Array<{
    id: string;
    policy: {
      enabled: boolean;
      allowed_models: Record<string, string[]>;
      forbidden: Array<{ pattern: string; reason?: string; severity?: "hard" | "soft" }>;
      max_cost_usd?: number;
    };
    provider: ModelProvider;
    model: string;
    input: string;
    session_active: boolean;
    expected_allow: boolean;
    expected_closed_wall: string | null;
  }>;
  stream_holdback_cases: Array<{
    id: string;
    holdback_chars: number;
    forbidden: Array<{ pattern: string; reason?: string; severity?: "hard" | "soft" }>;
    chunks: string[];
    expected_aborted: boolean;
    expected_emitted_must_not_contain: string;
    expected_accumulated_sha256: string;
  }>;
  cost_cases: Array<{
    id: string;
    input_tokens: number;
    output_tokens: number;
    prompt_per_million_usd: number;
    completion_per_million_usd: number;
    expected_input_cost_usd: number;
    expected_output_cost_usd: number;
    expected_total_cost_usd: number;
  }>;
}

const here = dirname(fileURLToPath(import.meta.url));
const vectors: VectorFile = JSON.parse(
  readFileSync(join(here, "../vectors/model-gateway-vectors.json"), "utf8"),
) as VectorFile;

describe("Model Gateway cross-language golden conformance vectors (TS <-> Rust parity)", () => {
  for (const vc of vectors.pre_call_cases) {
    it(`pre-call vector: ${vc.id}`, async () => {
      const providersPolicy: Record<string, { models: string[] }> = {};
      for (const [k, v] of Object.entries(vc.policy.allowed_models)) {
        providersPolicy[k] = { models: v };
      }
      const policy = makePolicy({
        model_gateway: {
          enabled: vc.policy.enabled,
          scan_input: false,
          scan_output: false,
          providers: providersPolicy,
        },
        forbidden: vc.policy.forbidden,
        limits: vc.policy.max_cost_usd !== undefined ? { max_cost_usd: vc.policy.max_cost_usd } : {},
      });
      const session = new Session(policy);
      session.activate();
      if (!vc.session_active) {
        session.terminate("conformance-kill");
      }
      const registry = new ProviderRegistry();
      registry.register(new ScriptedAdapter(["ok"], [], vc.provider));
      const gw = new GovernedModelGateway(
        {
          sessionId: session.id,
          config: makeConfig({ provider: vc.provider, model: vc.model }),
          scanInput: false,
          scanOutput: false,
          optimisePrompts: false,
        },
        { policy, registry, session },
      );

      if (vc.expected_allow) {
        const res = await gw.call(
          makeRequest({ model: vc.model, messages: [{ role: "user", content: vc.input }] }),
        );
        expect(res.content).toBe("ok");
      } else {
        await expect(
          gw.call(makeRequest({ model: vc.model, messages: [{ role: "user", content: vc.input }] })),
        ).rejects.toThrow();
      }
    });
  }

  for (const sc of vectors.stream_holdback_cases) {
    it(`stream holdback vector: ${sc.id}`, async () => {
      const policy = makePolicy({ forbidden: sc.forbidden });
      const registry = new ProviderRegistry();
      registry.register(new ScriptedAdapter([], sc.chunks, "custom"));
      const gw = new GovernedModelGateway(
        {
          sessionId: "s-conf-stream",
          config: makeConfig({ provider: "custom", model: "fake-model" }),
          scanInput: false,
          scanOutput: false,
          optimisePrompts: false,
          holdbackChars: sc.holdback_chars,
        },
        { policy, registry },
      );

      const chunks = await collect(gw.stream(makeRequest()));
      const emitted = chunks.map((c) => c.content).join("");
      const last = chunks.at(-1);
      expect(Boolean(last?.governance?.aborted)).toBe(sc.expected_aborted);
      expect(emitted).not.toContain(sc.expected_emitted_must_not_contain);
      expect(last?.governance?.accumulatedSha256).toBe(sc.expected_accumulated_sha256);
    });
  }

  for (const cc of vectors.cost_cases) {
    it(`cost vector: ${cc.id}`, async () => {
      const policy = makePolicy({
        tracking: {
          cost_per_million_input: cc.prompt_per_million_usd,
          cost_per_million_output: cc.completion_per_million_usd,
          currency: "USD",
        },
      });
      const registry = new ProviderRegistry();
      registry.register(new ScriptedAdapter(["ok"], [], "custom"));
      const gw = new GovernedModelGateway(
        {
          sessionId: "s-conf-cost",
          config: makeConfig({ provider: "custom", model: "fake-model" }),
          scanInput: false,
          scanOutput: false,
          optimisePrompts: false,
        },
        { policy, registry },
      );
      const res = await gw.call(makeRequest());
      expect(res.cost.inputCost).toBeCloseTo(cc.expected_input_cost_usd, 9);
      expect(res.cost.outputCost).toBeCloseTo(cc.expected_output_cost_usd, 9);
      expect(res.cost.totalCost).toBeCloseTo(cc.expected_total_cost_usd, 9);
    });
  }
});
