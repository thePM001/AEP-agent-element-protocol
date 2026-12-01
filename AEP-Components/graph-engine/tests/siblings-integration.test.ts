import { describe, it, expect } from "vitest";
import { createGovernedGraphEngine } from "../lib/graph/index.js";
import type { AdmitGate } from "../lib/graph/index.js";
import { TaskDecompositionManager } from "../../decomposition/lib/manager.js";
import { RecoveryEngine } from "../../recovery/lib/engine.js";
import { SessionManager } from "../../session/lib/session-manager.js";
import { KillSwitch } from "../../session/lib/kill-switch.js";

const allow: AdmitGate = async () => true;

describe("AEP29-GE-005 sibling integration: session kill switch, recovery engine and decomposition gates", () => {
  it("aborts an active graph run when KillSwitch terminates its Session", async () => {
    const sessionManager = new SessionManager();
    const policy = {
      version: "1.0",
      name: "ge-test",
      description: "test policy",
      capabilities: [],
      gates: [],
      forbidden: [],
      limits: {},
    } as unknown as Parameters<SessionManager["createSessionFromPolicy"]>[0];
    const session = sessionManager.createSessionFromPolicy(policy, { agentId: "agent-1" });
    session.activate();
    const killSwitch = new KillSwitch(sessionManager);
    const controller = new AbortController();

    const engine = createGovernedGraphEngine({
      admitGate: allow,
      sessionGuard: { session, abortController: controller },
      nodeExecutor: async (node) => {
        if (node.id === "start") {
          killSwitch.killAll("emergency_stop");
        }
        return node.id;
      },
    });
    engine.addNode({ id: "start", type: "action", next: ["after"] });
    engine.addNode({ id: "after", type: "action", next: [] });

    const res = await engine.execute({ signal: controller.signal });
    expect(res.status).toBe("failed");
    expect(res.error).toBe("session_killed");
    expect(controller.signal.aborted).toBe(true);
    expect(res.history[1]?.status).toBe("failed");
  });

  it("recovers soft node violations via RecoveryEngine and halts hard violations immediately", async () => {
    const recoveryEngine = new RecoveryEngine({ enabled: true, maxAttempts: 2 });

    const softEngine = createGovernedGraphEngine({
      admitGate: allow,
      recovery: {
        recoveryEngine,
        classifyViolation: (_node, error) => ({
          source: "policy",
          rule: "style-check",
          severity: error.includes("HARD") ? "hard" : "soft",
          details: error,
        }),
        regenerate: () => "clean-regenerated-output",
        validate: (output) => (output === "clean-regenerated-output" ? null : {
          source: "policy",
          rule: "style-check",
          severity: "soft",
          details: "still bad",
        }),
      },
      nodeExecutor: async (node) => {
        if (node.id === "soft_node") throw new Error("soft_formatting_issue");
        if (node.id === "hard_node") throw new Error("HARD_secret_leak");
        return "ok";
      },
    });
    softEngine.addNode({ id: "soft_node", type: "action", next: [] });
    const recovered = await softEngine.execute({ startNodeId: "soft_node" });
    expect(recovered.status).toBe("completed");
    expect(recovered.history[0]?.output).toBe("clean-regenerated-output");
    expect(recovered.history[0]?.metadata).toEqual({ recovered: true });

    softEngine.addNode({ id: "hard_node", type: "action", next: [] });
    const hardFailed = await softEngine.execute({ startNodeId: "hard_node" });
    expect(hardFailed.status).toBe("failed");
    expect(hardFailed.error).toBe("HARD_secret_leak");
  });

  it("enforces intersected TaskDecomposition scopes and DENY-on-miss tests_pass/custom completion gates", async () => {
    const mgr = new TaskDecompositionManager({
      enabled: true,
      completion_gate: true,
      completion_criteria: [
        { type: "tests_pass", met: false },
        { type: "custom", value: "security_signoff", met: false },
      ],
    });

    const root = mgr.createRoot("sess-1", "root-graph", {
      allowedTools: ["graph.node.start", "graph.node.b1", "graph.node.join"],
      allowedPrefixes: [],
      allowedPaths: ["src/**"],
      maxActions: 10,
      inheritFromParent: false,
    });
    const [child] = mgr.decompose(root.taskId, [
      {
        description: "branch-b1",
        scope: {
          allowedTools: ["graph.node.b1", "graph.node.forbidden_tool"],
          allowedPrefixes: [],
          allowedPaths: ["src/app/**"],
          maxActions: 5,
          inheritFromParent: true,
        },
      },
    ]);

    // Intersection strips graph.node.forbidden_tool because parent did not permit it.
    const deniedEngine = createGovernedGraphEngine({
      admitGate: allow,
      decomposition: {
        manager: mgr,
        taskIdForNode: () => child!.taskId,
      },
      nodeExecutor: async (n) => n.id,
    });
    deniedEngine.addNode({
      id: "bad_tool",
      type: "action",
      actionPath: "graph.node.forbidden_tool",
      next: [],
    });
    const scopeDenied = await deniedEngine.execute();
    expect(scopeDenied.status).toBe("failed");
    expect(scopeDenied.error).toMatch(/decomposition_scope_denied/);

    // Direct DENY-on-miss verification on tests_pass and custom criteria.
    expect(mgr.completeTask(child!.taskId, {}).passed).toBe(false);
    expect(mgr.completeTask(child!.taskId, { testsPassed: true }).passed).toBe(false);
    expect(
      mgr.completeTask(child!.taskId, {
        testsPassed: true,
        customResults: { security_signoff: true },
      }).passed,
    ).toBe(true);
  });
});
