import { afterEach, beforeEach, describe, it, expect } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  PolicyEvaluator,
  evaluateGapDslBool,
  loadGapInstruction,
  loadPolicyFromSource,
  parseGapDsl,
  validateGapInstructionV13,
} from "../lib/policy/index.js";
import { Session } from "../../session/lib/session.js";

let dir = "";
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "aep-gap-bridge-"));
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe("policy-engine GAP v1.3 and transpiler bridge", () => {
  it("loads a valid .gap v1.3 instruction and executes it through PolicyEvaluator", () => {
    const gapPath = join(dir, "finance.gap");
    writeFileSync(
      gapPath,
      `address:
  domain: com.example.finance
  id: pay.v1
pattern:
  guard:
    expr: "wrap == 'finance' && amount < 100"
    lang: gapdsl
  invariants:
    - expr: "approved == true"
      lang: gapdsl
      severity: hard
action:
  type: template
  content: "allow finance.pay"
weight: 1.0
composition:
  type: atomic
metadata:
  provenance: "test.seed"
  version: "1.0.0"
  stability: stable
  aep_version: "2.9.0"
  wrap: finance
  agent_permission:
    - "finance:pay"
`,
      "utf-8",
    );

    const inst = loadGapInstruction(gapPath);
    expect(inst.address).toEqual({ domain: "com.example.finance", id: "pay.v1" });

    const policy = loadPolicyFromSource(gapPath);
    expect(policy.name).toBe("com.example.finance/pay.v1");
    expect(policy.capabilities.map((c) => c.tool)).toContain("finance:pay");

    const evaluator = new PolicyEvaluator(policy);
    const session = new Session(policy);
    session.activate();
    const allow = evaluator.evaluate(
      {
        tool: "finance:pay",
        input: { amount: 10 },
        timestamp: new Date(),
      },
      session,
    );
    expect(allow.decision).toBe("allow");

    const deny = evaluator.evaluate(
      {
        tool: "shell:exec",
        input: { cmd: "id" },
        timestamp: new Date(),
      },
      session,
    );
    expect(deny.decision).toBe("deny");
  });

  it("transpiles .cedar and .rego files through GAP v1.3 validation into PolicyEvaluator", () => {
    const cedarPath = join(dir, "rules.cedar");
    writeFileSync(
      cedarPath,
      [
        'permit (principal == User::"alice", action == Action::"read", resource);',
        'forbid (principal, action == Action::"delete", resource);',
      ].join("\n"),
      "utf-8",
    );
    const cedarPolicy = loadPolicyFromSource(cedarPath);
    expect(cedarPolicy.name).toBe("cedar.imported/policy");
    expect(cedarPolicy.forbidden.some((f) => f.pattern === "cedar_effect_forbid_2")).toBe(true);

    const regoPath = join(dir, "rules.rego");
    writeFileSync(
      regoPath,
      `package aep.bridge\ndeny[msg] {\n  input.bad == true\n  msg := "blocked"\n}\nallow {\n  input.ok == true\n}\n`,
      "utf-8",
    );
    const regoPolicy = loadPolicyFromSource(regoPath);
    expect(regoPolicy.name).toBe("aep.bridge/policy");
    expect(regoPolicy.forbidden.some((f) => f.pattern === "rego_deny_1")).toBe(true);
  });

  it("rejects undeclared metadata fields, invalid gapdsl and sequence self-cycles", () => {
    const bad = validateGapInstructionV13({
      address: { domain: "com.example.bad", id: "cycle.v1" },
      pattern: {
        guard: { expr: "1 + + 2", lang: "gapdsl" },
      },
      action: { type: "template", content: "x" },
      weight: 1.0,
      composition: {
        type: "sequence",
        steps: [{ domain: "com.example.bad", id: "cycle.v1" }],
      },
      metadata: {
        provenance: "seed",
        version: "1.0.0",
        stability: "stable",
        trust_ring: 1,
      },
    });
    expect(bad.valid).toBe(false);
    expect(bad.errors.some((e) => e.includes("trust_ring"))).toBe(true);
    expect(bad.errors.some((e) => e.includes("self-reference"))).toBe(true);
    expect(bad.errors.some((e) => e.includes("gapdsl"))).toBe(true);
  });

  it("parses and evaluates gapdsl expressions deterministically with DENY on unbound variables", () => {
    expect(() => parseGapDsl("wrap == 'ops' && risk_score <= 5")).not.toThrow();
    expect(
      evaluateGapDslBool("action in ['read', 'list'] && risk_score < 5", {
        action: "read",
        risk_score: 2,
      }),
    ).toBe(true);
    expect(
      evaluateGapDslBool("action in ['read', 'list'] && risk_score < 5", {
        action: "delete",
        risk_score: 2,
      }),
    ).toBe(false);
    expect(() => evaluateGapDslBool("unbound_flag == true", {})).toThrow(/unbound identifier/);
  });
});
