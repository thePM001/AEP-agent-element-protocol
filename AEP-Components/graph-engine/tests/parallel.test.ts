import { describe, it, expect } from "vitest";
import { createGraphEngine } from "../lib/graph/index.js";
import type { AdmitGate, GraphNode } from "../lib/graph/index.js";

const allow: AdmitGate = async () => true;

describe("AEP29-GE-002 parallel fan-out, join barriers and deterministic context merge", () => {
  it("rejects non-parallel nodes with multiple next targets and invalid join barriers in validate()", () => {
    const engine = createGraphEngine();
    engine.addNode({ id: "start", type: "action", next: ["a", "b"] });
    engine.addNode({ id: "a", type: "action", next: ["j"] });
    engine.addNode({ id: "b", type: "action", next: [] });
    engine.addNode({ id: "p_bad", type: "parallel", next: ["a"] });
    engine.addNode({ id: "j", type: "join", next: [], joinMode: "quorum", quorumCount: 3 });

    const errors = engine.validate();
    expect(errors).toContain("Non-parallel node start cannot declare multiple next targets (2)");
    expect(errors).toContain("Parallel node p_bad requires at least 2 next targets");
    expect(errors).toContain("Join node j requires at least 2 incoming edges (found 1)");
    expect(errors).toContain("Join node j quorumCount (3) exceeds incoming edges (1)");
  });

  it("executes a 4-branch diamond fan-out concurrently to an all-join barrier within maxConcurrency", async () => {
    let active = 0;
    let peak = 0;

    const engine = createGraphEngine({
      admitGate: allow,
      maxConcurrency: 2,
      nodeExecutor: async (node, ctx) => {
        if (node.id.startsWith("b")) {
          active += 1;
          peak = Math.max(peak, active);
          await new Promise((r) => setTimeout(r, 15));
          ctx.variables[`res_${node.id}`] = node.id.toUpperCase();
          active -= 1;
        }
        return { ran: node.id };
      },
    });

    const nodes: GraphNode[] = [
      { id: "start", type: "parallel", next: ["b1", "b2", "b3", "b4"] },
      { id: "b1", type: "action", next: ["join"] },
      { id: "b2", type: "action", next: ["join"] },
      { id: "b3", type: "action", next: ["join"] },
      { id: "b4", type: "action", next: ["join"] },
      { id: "join", type: "join", next: ["finish"], joinMode: "all" },
      { id: "finish", type: "action", next: [] },
    ];
    for (const n of nodes) engine.addNode(n);

    const res = await engine.execute();
    expect(res.status).toBe("completed");
    expect(peak).toBe(2);
    expect(res.context.variables).toEqual({
      res_b1: "B1",
      res_b2: "B2",
      res_b3: "B3",
      res_b4: "B4",
    });
    expect(res.context.history[res.context.history.length - 1]).toBe("finish");
  });

  it("supports quorum and any join modes", async () => {
    const quorumEngine = createGraphEngine({
      admitGate: allow,
      nodeExecutor: async (node, ctx) => {
        ctx.variables[node.id] = true;
        return node.id;
      },
    });
    quorumEngine.addNode({ id: "start", type: "parallel", next: ["b1", "b2", "b3"] });
    quorumEngine.addNode({ id: "b1", type: "action", next: ["join"] });
    quorumEngine.addNode({ id: "b2", type: "action", next: ["join"] });
    quorumEngine.addNode({ id: "b3", type: "wait", next: ["join"] });
    quorumEngine.addNode({ id: "join", type: "join", next: ["done"], joinMode: "quorum", quorumCount: 2 });
    quorumEngine.addNode({ id: "done", type: "action", next: [] });

    const qRes = await quorumEngine.execute();
    // b1 and b2 satisfy quorum=2 so join and done execute while b3 remains waiting.
    expect(qRes.context.history).toContain("join");
    expect(qRes.context.history).toContain("done");
    expect(qRes.status).toBe("waiting");

    const anyEngine = createGraphEngine({
      admitGate: allow,
      nodeExecutor: async (node) => node.id,
    });
    anyEngine.addNode({ id: "start", type: "parallel", next: ["b1", "b2"] });
    anyEngine.addNode({ id: "b1", type: "action", next: ["join"] });
    anyEngine.addNode({ id: "b2", type: "wait", next: ["join"] });
    anyEngine.addNode({ id: "join", type: "join", next: ["done"], joinMode: "any" });
    anyEngine.addNode({ id: "done", type: "action", next: [] });

    const anyRes = await anyEngine.execute();
    expect(anyRes.context.history).toContain("join");
    expect(anyRes.context.history).toContain("done");
  });

  it("rejects conflicting sibling variable writes under strict_no_conflict and isolates under namespace_by_branch", async () => {
    const build = (mergeStrategy: "strict_no_conflict" | "namespace_by_branch") => {
      const engine = createGraphEngine({
        admitGate: allow,
        nodeExecutor: async (node, ctx) => {
          if (node.id === "b1" || node.id === "b2") {
            ctx.variables.shared = `from_${node.id}`;
          }
          return node.id;
        },
      });
      engine.addNode({ id: "start", type: "parallel", next: ["b1", "b2"] });
      engine.addNode({ id: "b1", type: "action", next: ["join"] });
      engine.addNode({ id: "b2", type: "action", next: ["join"] });
      engine.addNode({ id: "join", type: "join", next: [], joinMode: "all", mergeStrategy });
      return engine;
    };

    const conflict = await build("strict_no_conflict").execute();
    expect(conflict.status).toBe("failed");
    expect(conflict.error).toMatch(/^branch_variable_conflict: key 'shared'/);

    const namespaced = await build("namespace_by_branch").execute();
    expect(namespaced.status).toBe("completed");
    expect(namespaced.context.variables).toEqual({
      "b1.shared": "from_b1",
      "b2.shared": "from_b2",
    });
  });

  it("cancels sibling branches on fail_fast failure and preserves completed siblings on wait-in-parallel resume", async () => {
    const failEngine = createGraphEngine({
      admitGate: allow,
      nodeExecutor: async (node) => {
        if (node.id === "b1") throw new Error("branch_boom");
        await new Promise((r) => setTimeout(r, 25));
        return node.id;
      },
    });
    failEngine.addNode({ id: "start", type: "parallel", next: ["b1", "b2"] });
    failEngine.addNode({ id: "b1", type: "action", next: ["join"], onBranchFailure: "fail_fast" });
    failEngine.addNode({ id: "b2", type: "action", next: ["join"], onBranchFailure: "fail_fast" });
    failEngine.addNode({ id: "join", type: "join", next: [], joinMode: "all" });

    const failed = await failEngine.execute();
    expect(failed.status).toBe("failed");
    expect(failed.error).toBe("branch_boom");

    const ran: string[] = [];
    const waitEngine = createGraphEngine({
      admitGate: allow,
      nodeExecutor: async (node, ctx) => {
        ran.push(node.id);
        ctx.variables[`v_${node.id}`] = true;
        return node.id;
      },
    });
    waitEngine.addNode({ id: "start", type: "parallel", next: ["fast", "human"] });
    waitEngine.addNode({ id: "fast", type: "action", next: ["join"] });
    waitEngine.addNode({ id: "human", type: "wait", next: ["join"] });
    waitEngine.addNode({ id: "join", type: "join", next: ["done"], joinMode: "all" });
    waitEngine.addNode({ id: "done", type: "action", next: [] });

    const paused = await waitEngine.execute({ runId: "par-wait-run" });
    expect(paused.status).toBe("waiting");
    expect(ran).toEqual(["fast"]);

    const resumed = await waitEngine.resume({
      runId: "par-wait-run",
      approvalDecisions: { human: true },
    });
    expect(resumed.status).toBe("completed");
    expect(resumed.context.variables).toEqual({ v_fast: true, v_human: true, v_join: true, v_done: true });
    // fast branch executed once and was never re-executed on resume.
    expect(ran.filter((id) => id === "fast")).toHaveLength(1);
    expect(ran).toEqual(["fast", "human", "join", "done"]);
  });
});
