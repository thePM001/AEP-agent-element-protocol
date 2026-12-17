import { afterEach, beforeEach, describe, it, expect } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  PolicyEvaluator,
  evaluateGapDslBool,
  gapInstructionToPolicy,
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
        input: { amount: 10, approved: true },
        timestamp: new Date(),
      },
      session,
    );
    expect(allow.decision).toBe("allow");

    const missingApproved = evaluator.evaluate(
      {
        tool: "finance:pay",
        input: { amount: 10 },
        timestamp: new Date(),
      },
      session,
    );
    expect(missingApproved.decision).toBe("deny");

    const unapproved = evaluator.evaluate(
      {
        tool: "finance:pay",
        input: { amount: 10, approved: false },
        timestamp: new Date(),
      },
      session,
    );
    expect(unapproved.decision).toBe("deny");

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
    expect(cedarPolicy.capabilities.map((c) => c.tool)).toEqual(["read"]);
    expect(cedarPolicy.capabilities.map((c) => c.tool)).not.toContain("delete");
    expect(cedarPolicy.predicates).toContainEqual(
      expect.objectContaining({ expr: 'principal == "alice" && action == "read"', effect: "permit" }),
    );
    expect(cedarPolicy.predicates).toContainEqual(
      expect.objectContaining({ expr: '!(action == "delete")', effect: "forbid", severity: "hard" }),
    );

    const cedarEval = new PolicyEvaluator(cedarPolicy);
    const cedarSess = new Session(cedarPolicy);
    cedarSess.activate();
    expect(cedarEval.evaluate({ tool: "read", agentId: "alice", input: {}, timestamp: new Date() }, cedarSess).decision).toBe("allow");
    expect(cedarEval.evaluate({ tool: "read", agentId: "bob", input: {}, timestamp: new Date() }, cedarSess).decision).toBe("deny");
    expect(cedarEval.evaluate({ tool: "delete", agentId: "alice", input: {}, timestamp: new Date() }, cedarSess).decision).toBe("deny");

    const regoPath = join(dir, "rules.rego");
    writeFileSync(
      regoPath,
      `package aep.bridge\ndeny[msg] {\n  input.bad == true\n  msg := "blocked"\n}\nallow {\n  input.ok == true\n}\n`,
      "utf-8",
    );
    const regoPolicy = loadPolicyFromSource(regoPath);
    expect(regoPolicy.name).toBe("aep.bridge/policy");
    expect(regoPolicy.capabilities).toEqual([]);
    expect(regoPolicy.predicates).toContainEqual(
      expect.objectContaining({ expr: "!(input.bad == true)", effect: "forbid", severity: "hard" }),
    );
    expect(regoPolicy.predicates).toContainEqual(
      expect.objectContaining({ expr: "input.ok == true", effect: "permit" }),
    );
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
    expect(evaluateGapDslBool("false && unbound_flag == true", {})).toBe(false);
    expect(evaluateGapDslBool("true || unbound_flag == true", {})).toBe(true);
  });

  it("AEP-SEC-040 denies empty agent_permission and binds object agent_id permissions", () => {
    const fault = process.env["AEP_SEC040_FAULT"] === "1";
    const emptyPolicy = gapInstructionToPolicy({
      address: { domain: "com.example.empty", id: "deny.v1" },
      pattern: { guard: "true" },
      action: { type: "template", content: "noop" },
      weight: 1.0,
      composition: { type: "atomic" },
      metadata: { provenance: "test", version: "1.0.0", stability: "stable" },
    });
    expect(emptyPolicy.capabilities.length > 0).toBe(fault);
    const evEmpty = new PolicyEvaluator(emptyPolicy);
    const sEmpty = new Session(emptyPolicy);
    sEmpty.activate();
    expect(evEmpty.evaluate({ tool: "any:tool", input: {}, timestamp: new Date() }, sEmpty).decision).toBe("deny");

    const scopedPolicy = gapInstructionToPolicy({
      address: { domain: "com.example.scoped", id: "agent.v1" },
      pattern: { guard: "true" },
      action: { type: "template", content: "noop" },
      weight: 1.0,
      composition: { type: "atomic" },
      metadata: {
        provenance: "test",
        version: "1.0.0",
        stability: "stable",
        agent_permission: [{ agent_id: "alice", action: "docs:read" }],
      },
    });
    const evScoped = new PolicyEvaluator(scopedPolicy);
    const sScoped = new Session(scopedPolicy);
    sScoped.activate();
    expect(evScoped.evaluate({ tool: "docs:read", agentId: "alice", input: {}, timestamp: new Date() }, sScoped).decision).toBe("allow");
    expect(evScoped.evaluate({ tool: "docs:read", agentId: "bob", input: {}, timestamp: new Date() }, sScoped).decision).toBe("deny");
    expect(evScoped.evaluate({ tool: "docs:read", input: {}, timestamp: new Date() }, sScoped).decision).toBe("deny");
  });
});
