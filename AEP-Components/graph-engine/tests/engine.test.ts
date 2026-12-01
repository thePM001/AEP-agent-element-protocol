import { describe, it, expect, vi } from "vitest";
import {
  CHECKPOINT_PAGE_RECORDS,
  GRAPH_CHECKPOINT_DOMAIN,
  GraphEngine,
  LatticeMemoryCheckpointStore,
  VolatileCheckpointStore,
  createGraphEngine,
} from "../lib/graph/index.js";
import type {
  AdmitGate,
  CheckpointStore,
  GraphCheckpoint,
  GraphNode,
  GraphEngineOptions,
  MemoryProgram,
  NodeExecutor,
} from "../lib/graph/index.js";

const allow: AdmitGate = async () => true;

function action(id: string, next: string[] = []): GraphNode {
  return { id, type: "action", next };
}

function engineWith(nodes: GraphNode[], options: GraphEngineOptions = {}): GraphEngine {
  const engine = createGraphEngine(options);
  for (const node of nodes) engine.addNode(node);
  return engine;
}

describe("GraphEngine.validate", () => {
  it("reports an empty graph", () => {
    expect(new GraphEngine().validate()).toEqual(["Graph has no nodes"]);
  });

  it("reports missing next targets, branch targets, loop bounds and entry", () => {
    const engine = engineWith(
      [
        action("a", ["ghost"]),
        { id: "d", type: "decision", next: [], branches: { yes: "nowhere" } },
        { id: "l", type: "loop", next: [] },
      ],
      { entryNodeId: "missing" },
    );
    expect(engine.validate()).toEqual([
      "Node a references missing node ghost",
      "Node d branch 'yes' references missing node nowhere",
      "Loop node l requires loop.maxIterations >= 1",
      "Entry node 'missing' does not exist",
    ]);
  });

  it("accepts a well formed graph", () => {
    expect(engineWith([action("start", ["b"]), action("b")]).validate()).toEqual([]);
  });

  it("copies nodes on add so caller mutation has no effect", () => {
    const node = action("a", ["b"]);
    const engine = engineWith([node, action("b")]);
    node.next.push("ghost");
    expect(engine.getNode("a")?.next).toEqual(["b"]);
    expect(engine.listNodes().map((n) => n.id)).toEqual(["a", "b"]);
  });
});

describe("GraphEngine.detectCycles", () => {
  it("finds a cycle through next and branches", () => {
    const engine = engineWith([
      action("a", ["b"]),
      { id: "b", type: "decision", next: [], branches: { back: "a" } },
    ]);
    expect(engine.detectCycles()).toEqual([["a", "b", "a"]]);
  });

  it("returns no cycles for a DAG", () => {
    expect(engineWith([action("a", ["b", "c"]), action("b", ["c"]), action("c")]).detectCycles()).toEqual([]);
  });
});

describe("GraphEngine.execute admit gate", () => {
  it("denies by default when no admit gate is injected", async () => {
    let ran = false;
    const engine = engineWith([action("start")], {
      nodeExecutor: async () => {
        ran = true;
        return "x";
      },
    });
    const result = await engine.execute();
    expect(result.status).toBe("failed");
    expect(result.error).toBe("admit_denied");
    expect(result.history).toEqual([
      { nodeId: "start", type: "action", status: "failed", attempts: 0, error: "admit_denied" },
    ]);
    expect(result.vectorClock).toEqual({ "graph-engine": 0 });
    expect(ran).toBe(false);
  });

  it("stops at a node the gate denies", async () => {
    const engine = engineWith([action("start", ["b"]), action("b")], {
      admitGate: async (node) => node.id !== "b",
      nodeExecutor: async (node) => node.id,
    });
    const result = await engine.execute();
    expect(result.status).toBe("failed");
    expect(result.history.map((h) => [h.nodeId, h.status])).toEqual([
      ["start", "completed"],
      ["b", "failed"],
    ]);
    expect(result.vectorClock).toEqual({ "graph-engine": 1 });
  });

  // These behaviour tests replace the source text check of the former crate
  // graph-engine-admit-gate: the gate is asked before the executor runs and the local
  // clock ticks only after an allow.
  it("asks the gate before the executor and ticks the clock only after an allow", async () => {
    const calls: string[] = [];
    const holder: { engine?: GraphEngine } = {};
    const clock = (): number => holder.engine?.["vectorClock"]["graph-engine"] ?? -1;
    holder.engine = engineWith([action("start", ["b"]), action("b")], {
      admitGate: async (node) => {
        calls.push(`admit:${node.id}:clock=${clock()}`);
        return node.id === "start";
      },
      nodeExecutor: async (node) => {
        calls.push(`exec:${node.id}:clock=${clock()}`);
        return node.id;
      },
    });
    const result = await holder.engine.execute();
    expect(calls).toEqual(["admit:start:clock=0", "exec:start:clock=0", "admit:b:clock=1"]);
    expect(result.error).toBe("admit_denied");
    expect(result.vectorClock).toEqual({ "graph-engine": 1 });
  });

  it("never runs the executor when the injected gate throws", async () => {
    let ran = false;
    const engine = engineWith([action("start")], {
      admitGate: async () => {
        throw new Error("gate down");
      },
      nodeExecutor: async () => {
        ran = true;
        return "x";
      },
    });
    await expect(engine.execute()).rejects.toThrow("gate down");
    expect(ran).toBe(false);
  });
});

describe("GraphEngine.execute flow", () => {
  it("runs a linear graph, records checkpoints and ticks the clock per node", async () => {
    const seen: string[] = [];
    const engine = engineWith([action("start", ["b"]), action("b", ["c"]), action("c")], {
      admitGate: allow,
      vectorClockAgentId: "agent-1",
      nodeExecutor: async (node, ctx) => {
        seen.push(`${node.id}:${String(ctx.input.job)}`);
        return { done: node.id };
      },
    });
    const result = await engine.execute({ input: { job: 7 } });
    expect(result.status).toBe("completed");
    expect(seen).toEqual(["start:7", "b:7", "c:7"]);
    expect(result.context.history).toEqual(["start", "b", "c"]);
    expect(result.history.map((h) => h.output)).toEqual([{ done: "start" }, { done: "b" }, { done: "c" }]);
    expect(result.checkpoints.map((c) => c.nodeId)).toEqual(["start", "b", "c"]);
    expect(result.vectorClock).toEqual({ "agent-1": 3 });
    expect(engine.getCheckpoints()).toHaveLength(3);
  });

  it("uses a fail closed default executor result when none is injected", async () => {
    const result = await engineWith([action("start", ["after"]), action("after")], { admitGate: allow }).execute();
    expect(result.status).toBe("failed");
    expect(result.error).toBe("executor_not_configured");
    expect(result.history).toEqual([
      {
        nodeId: "start",
        type: "action",
        status: "failed",
        attempts: 1,
        error: "executor_not_configured",
      },
    ]);
    expect(result.context.history).toEqual(["start"]);
  });

  it("prefers the node named start, then an explicit entry, then a start parameter", async () => {
    const order: string[] = [];
    const executor: NodeExecutor = async (node) => order.push(node.id);
    const nodes = [action("x"), action("start"), action("y")];

    await engineWith(nodes, { admitGate: allow, nodeExecutor: executor }).execute();
    await engineWith(nodes, { admitGate: allow, nodeExecutor: executor, entryNodeId: "y" }).execute();
    await engineWith(nodes, { admitGate: allow, nodeExecutor: executor }).execute({ startNodeId: "x" });
    expect(order).toEqual(["start", "y", "x"]);
  });

  it("fails on validation errors before running anything", async () => {
    const result = await engineWith([action("start", ["ghost"])], { admitGate: allow }).execute({ input: { a: 1 } });
    expect(result.status).toBe("failed");
    expect(result.error).toBe("Node start references missing node ghost");
    expect(result.history).toEqual([]);
    expect(result.context).toEqual({ input: { a: 1 }, variables: {}, history: [] });
  });

  it("fails when the start node does not exist", async () => {
    const result = await engineWith([action("start")], { admitGate: allow }).execute({ startNodeId: "nope" });
    expect(result.status).toBe("failed");
    expect(result.error).toBe("Missing node nope");
  });

  it("follows the branch chosen by the policy evaluator", async () => {
    const strictEngine = engineWith(
      [
        { id: "start", type: "decision", next: ["fallback"], branches: { approve: "ship", reject: "stop" } },
        action("ship"),
        action("stop"),
        action("fallback"),
      ],
      { admitGate: allow, policyEvaluator: async (_node, ctx) => String(ctx.input.verdict), nodeExecutor: async () => "ok" },
    );
    const approved = await strictEngine.execute({ input: { verdict: "approve" } });
    expect(approved.status).toBe("completed");
    expect(approved.context.history).toEqual(["start", "ship"]);
    expect(approved.history[0]?.output).toEqual({ branch: "approve", target: "ship" });
    // Decision checkpoint captures the post-tick vector clock, matching action and wait nodes.
    expect(approved.checkpoints[0]?.vectorClock).toEqual({ "graph-engine": 1 });

    const unmatched = await strictEngine.execute({ input: { verdict: "maybe" } });
    expect(unmatched.status).toBe("failed");
    expect(unmatched.error).toBe("unmatched_decision_branch: maybe");
    expect(unmatched.context.history).toEqual(["start"]);

    const defaultedEngine = engineWith(
      [
        {
          id: "start",
          type: "decision",
          next: [],
          branches: { approve: "ship", reject: "stop", default: "fallback" },
        },
        action("ship"),
        action("stop"),
        action("fallback"),
      ],
      { admitGate: allow, policyEvaluator: async (_node, ctx) => String(ctx.input.verdict), nodeExecutor: async () => "ok" },
    );
    const defaulted = await defaultedEngine.execute({ input: { verdict: "maybe" } });
    expect(defaulted.status).toBe("completed");
    expect(defaulted.context.history).toEqual(["start", "fallback"]);
  });

  it("returns waiting when the approval gate declines and continues when it approves", async () => {
    const nodes: GraphNode[] = [{ id: "start", type: "wait", next: ["after"] }, action("after")];
    const declined = await engineWith(nodes, { admitGate: allow, approvalGate: async () => false }).execute();
    expect(declined.status).toBe("waiting");
    expect(declined.history[0]?.status).toBe("waiting");
    expect(declined.checkpoints.map((c) => c.nodeId)).toEqual(["start"]);

    const approved = await engineWith(nodes, {
      admitGate: allow,
      approvalGate: async () => true,
      nodeExecutor: async () => "ok",
    }).execute();
    expect(approved.status).toBe("completed");
    expect(approved.context.history).toEqual(["start", "after"]);
  });

  it("treats an approval timeout as not approved", async () => {
    const nodes: GraphNode[] = [{ id: "start", type: "wait", next: [], waitTimeoutMs: 5 }];
    const result = await engineWith(nodes, {
      admitGate: allow,
      approvalGate: () => new Promise<boolean>((resolve) => setTimeout(() => resolve(true), 200)),
    }).execute();
    expect(result.status).toBe("waiting");
  });

  it("retries a failing node and succeeds within the retry budget", async () => {
    let calls = 0;
    const engine = engineWith(
      [{ id: "start", type: "action", next: [], retry: { maxAttempts: 3, backoff: "exponential", baseDelayMs: 1 } }],
      {
        admitGate: allow,
        nodeExecutor: async () => {
          calls++;
          if (calls < 3) throw new Error(`transient ${calls}`);
          return "ok";
        },
      },
    );
    const result = await engine.execute();
    expect(result.status).toBe("completed");
    expect(result.history[0]?.attempts).toBe(3);
    expect(calls).toBe(3);
  });

  it("fails with the last error once retries are exhausted", async () => {
    const engine = engineWith(
      [{ id: "start", type: "action", next: [], retry: { maxAttempts: 2, backoff: "fibonacci", baseDelayMs: 0 } }],
      {
        admitGate: allow,
        nodeExecutor: async () => {
          throw "bad input";
        },
      },
    );
    const result = await engine.execute();
    expect(result.status).toBe("failed");
    expect(result.error).toBe("bad input");
    expect(result.history[0]?.attempts).toBe(2);
    expect(result.vectorClock).toEqual({ "graph-engine": 1 });
  });

  it("stops a self loop at its iteration bound", async () => {
    let runs = 0;
    const engine = engineWith([{ id: "start", type: "loop", next: ["start"], loop: { maxIterations: 2 } }], {
      admitGate: allow,
      nodeExecutor: async () => ++runs,
    });
    const result = await engine.execute();
    expect(result.status).toBe("completed");
    expect(runs).toBe(2);
    expect(result.history.map((h) => h.status)).toEqual(["completed", "completed", "skipped"]);
    expect(result.history[2]?.error).toBe("Loop bound exceeded (2)");
  });
});

describe("GraphEngine.restoreCheckpoint", () => {
  it("restores the latest checkpoint context and vector clock for a node", async () => {
    const engine = engineWith([action("start", ["b"]), action("b")], {
      admitGate: allow,
      nodeExecutor: async () => "ok",
    });
    await engine.execute({ input: { n: 1 } });
    expect(engine.restoreCheckpoint("b")).toEqual({ input: { n: 1 }, variables: {}, history: ["start"] });
    const ctx = engine.restoreCheckpoint("start");
    expect(ctx).toEqual({ input: { n: 1 }, variables: {}, history: [] });
    expect(engine.restoreCheckpoint("missing")).toBeNull();

    const after = await engine.execute();
    // The clock resumed from the restored value (1) and ticked twice more.
    expect(after.vectorClock).toEqual({ "graph-engine": 3 });
  });
});

describe("checkpoint stores", () => {
  const chain = [action("start", ["b"]), action("b", ["c"]), action("c")];
  const run: GraphEngineOptions = { admitGate: allow, nodeExecutor: async (n) => ({ ok: n.id }) };

  /**
   * A stand-in for the program of Lattice Memory: it keeps what `record` hands it and
   * answers `history` in pages, as the program does. The place of the next page is the
   * count of the records read so far.
   */
  function fakeProgram(): {
    program: MemoryProgram;
    records: Record<string, unknown>[];
    pages: () => number;
  } {
    const records: Record<string, unknown>[] = [];
    let pages = 0;
    const program: MemoryProgram = (command, request) => {
      const asked = request as Record<string, unknown>;
      if (command === "record") {
        records.push(JSON.parse(JSON.stringify(asked)) as Record<string, unknown>);
        return { ok: true, key: records.length };
      }
      pages += 1;
      const from = typeof asked.after === "string" ? Number(asked.after) : 0;
      const limit = typeof asked.limit === "number" ? asked.limit : 1000;
      const found: Record<string, unknown>[] = [];
      let at = from;
      while (at < records.length && found.length < limit) {
        const record = records[at] as Record<string, unknown>;
        if (record.domain === asked.domain && record.element_id === asked.element_id) found.push(record);
        at += 1;
      }
      return { records: found, next: at < records.length ? String(at) : null };
    };
    return { program, records, pages: () => pages };
  }

  it("hands every checkpoint to the store and reads the kept ones back from it", async () => {
    const kept: GraphCheckpoint[] = [];
    const store: CheckpointStore = {
      append: (checkpoint) => {
        kept.push(checkpoint);
      },
      list: () => [...kept],
    };
    const engine = engineWith(chain, { ...run, checkpointStore: store });
    const result = await engine.execute({ input: { n: 1 } });
    expect(result.status).toBe("completed");
    expect(kept.map((c) => c.nodeId)).toEqual(["start", "b", "c"]);
    expect(result.checkpoints).toEqual(kept);
    expect(engine.getCheckpoints()).toEqual(kept);
    // A second engine on the same store resumes from what the first one kept.
    const second = engineWith(chain, { ...run, checkpointStore: store });
    expect(second.restoreCheckpoint("c")).toEqual({ input: { n: 1 }, variables: {}, history: ["start", "b"] });
  });

  it("ends the run when a checkpoint cannot be kept", async () => {
    const store: CheckpointStore = {
      append: () => {
        throw new Error("disk full");
      },
      list: () => [],
    };
    const result = await engineWith(chain, { ...run, checkpointStore: store }).execute();
    expect(result.status).toBe("failed");
    expect(result.error).toBe("checkpoint_not_persisted: disk full");
    expect(result.history.map((h) => h.nodeId)).toEqual(["start"]);
  });

  it("gives no checkpoints in a result when the store cannot be read", async () => {
    const store: CheckpointStore = {
      append: () => undefined,
      list: () => {
        throw new Error("unreadable");
      },
    };
    const engine = engineWith(chain, { ...run, checkpointStore: store });
    const result = await engine.execute();
    expect(result.status).toBe("completed");
    expect(result.checkpoints).toEqual([]);
    expect(() => engine.getCheckpoints()).toThrow(/unreadable/);
  });

  it("the volatile store keeps copies, so a caller cannot change what is kept", () => {
    const store = new VolatileCheckpointStore();
    const checkpoint: GraphCheckpoint = {
      nodeId: "a",
      timestamp: 1,
      context: { input: { n: 1 }, variables: {}, history: ["x"] },
      vectorClock: { e: 1 },
    };
    store.append(checkpoint);
    checkpoint.context.history.push("changed");
    for (const listed of store.list()) listed.vectorClock.e = 99;
    expect(store.list()).toEqual([
      { nodeId: "a", timestamp: 1, context: { input: { n: 1 }, variables: {}, history: ["x"] }, vectorClock: { e: 1 } },
    ]);
  });

  it("the Lattice Memory store needs a run id and a program", () => {
    const { program } = fakeProgram();
    expect(() => new LatticeMemoryCheckpointStore({ runId: "", program })).toThrow(/runId is required/);
    expect(
      () => new LatticeMemoryCheckpointStore({ runId: "r", program: undefined as unknown as MemoryProgram }),
    ).toThrow(/program is required/);
    expect(GRAPH_CHECKPOINT_DOMAIN).toBe("graph");
  });

  it("the Lattice Memory store writes one record per checkpoint and reads a run back", async () => {
    const { program, records } = fakeProgram();
    const first = engineWith(chain, {
      ...run,
      checkpointStore: new LatticeMemoryCheckpointStore({ runId: "run-1", program }),
    });
    const result = await first.execute({ input: { n: 1, nested: { a: [1, 2] } } });
    expect(result.status).toBe("completed");
    expect(records).toHaveLength(3);
    expect(records.map((r) => r.element_id)).toEqual(["run-1", "run-1", "run-1"]);
    expect(records.map((r) => r.domain)).toEqual(["graph", "graph", "graph"]);
    expect(records.map((r) => r.result)).toEqual(["accepted", "accepted", "accepted"]);
    expect(records.map((r) => (r.labels as Record<string, string>).node_id)).toEqual(["start", "b", "c"]);
    expect(records[2]?.shape).toEqual({ kind: "graph_checkpoint", node_id: "c", history: ["start", "b"] });
    expect(new Set(records.map((r) => r.id)).size).toBe(3);
    // Another engine on the same run, as after a restart, reads the checkpoints back.
    const second = engineWith(chain, {
      ...run,
      checkpointStore: new LatticeMemoryCheckpointStore({ runId: "run-1", program }),
    });
    expect(second.getCheckpoints()).toEqual(result.checkpoints);
    expect(second.restoreCheckpoint("c")).toEqual({
      input: { n: 1, nested: { a: [1, 2] } },
      variables: {},
      history: ["start", "b"],
    });
    // Another run in the same store has checkpoints of its own.
    expect(new LatticeMemoryCheckpointStore({ runId: "run-2", program }).list()).toEqual([]);
  });

  it("the Lattice Memory store skips records that hold no checkpoint", () => {
    const program: MemoryProgram = () => ({
      records: [
        { body: null },
        { body: { nodeId: "a" } },
        "text",
        { body: { nodeId: "a", timestamp: 2, context: { input: {}, variables: {}, history: [] }, vectorClock: {} } },
      ],
      next: null,
    });
    const store = new LatticeMemoryCheckpointStore({ runId: "run-1", program });
    expect(store.list().map((c) => c.nodeId)).toEqual(["a"]);
  });

  it("the Lattice Memory store refuses an answer that is no page", () => {
    for (const answer of [null, [], "text", { records: "none" }]) {
      const program: MemoryProgram = () => answer;
      const store = new LatticeMemoryCheckpointStore({ runId: "run-1", program });
      expect(() => store.list()).toThrow(/no page of records/);
    }
    // A next page that is the page just read would never end.
    const stuck: MemoryProgram = () => ({ records: [], next: "7" });
    expect(() => new LatticeMemoryCheckpointStore({ runId: "run-1", program: stuck }).list()).toThrow(
      /names no next page/,
    );
    const odd: MemoryProgram = () => ({ records: [], next: 7 });
    expect(() => new LatticeMemoryCheckpointStore({ runId: "run-1", program: odd }).list()).toThrow(
      /names no next page/,
    );
  });

  it("a run of 10000 checkpoints is read back in pages and resumes", () => {
    const { program, records, pages } = fakeProgram();
    const store = new LatticeMemoryCheckpointStore({ runId: "long-run", program });
    const other = new LatticeMemoryCheckpointStore({ runId: "other-run", program });
    for (let index = 0; index < 10_000; index += 1) {
      store.append({
        nodeId: `n-${index}`,
        timestamp: 1_000 + index,
        context: { input: { n: index }, variables: {}, history: index === 0 ? [] : [`n-${index - 1}`] },
        vectorClock: { e: index + 1 },
      });
      if (index % 100 === 0) {
        other.append({
          nodeId: `o-${index}`,
          timestamp: 1_000 + index,
          context: { input: {}, variables: {}, history: [] },
          vectorClock: { e: 1 },
        });
      }
    }
    expect(records).toHaveLength(10_100);
    const kept = new LatticeMemoryCheckpointStore({ runId: "long-run", program }).list();
    expect(kept).toHaveLength(10_000);
    expect(kept.map((c) => c.nodeId)).toEqual(Array.from({ length: 10_000 }, (_, index) => `n-${index}`));
    // No request asked for more than one page of records.
    expect(pages()).toBeGreaterThanOrEqual(10_000 / CHECKPOINT_PAGE_RECORDS);
    const engine = engineWith([action("n-9999")], {
      ...run,
      checkpointStore: new LatticeMemoryCheckpointStore({ runId: "long-run", program }),
    });
    expect(engine.restoreCheckpoint("n-9999")).toEqual({ input: { n: 9999 }, variables: {}, history: ["n-9998"] });
  });

  it("a program that fails ends the run and names the failure", async () => {
    const program: MemoryProgram = () => {
      throw new Error("aep-lattice-memory record failed: no such file");
    };
    const engine = engineWith(chain, {
      ...run,
      checkpointStore: new LatticeMemoryCheckpointStore({ runId: "run-1", program }),
    });
    const result = await engine.execute();
    expect(result.status).toBe("failed");
    expect(result.error).toBe("checkpoint_not_persisted: aep-lattice-memory record failed: no such file");
  });
});

describe("AEP29-GE-001 DENY-on-miss guards, timeouts, loops, step bounds and Tarjan SCC cycles", () => {
  it("pauses wait nodes with approval_gate_missing when approvalGate is absent and never runs executor", async () => {
    let executed = false;
    const engine = engineWith([{ id: "start", type: "wait", next: ["after"] }, action("after")], {
      admitGate: allow,
      nodeExecutor: async () => {
        executed = true;
        return "should-not-run";
      },
    });
    const result = await engine.execute();
    expect(result.status).toBe("waiting");
    expect(result.error).toBe("approval_gate_missing");
    expect(result.history[0]?.status).toBe("waiting");
    expect(result.history[0]?.error).toBe("approval_gate_missing");
    expect(executed).toBe(false);
  });

  it("fails wait nodes with approval_gate_missing when waitTimeoutPolicy is fail and approvalGate is absent", async () => {
    let executed = false;
    const engine = engineWith(
      [{ id: "start", type: "wait", next: ["after"], waitTimeoutPolicy: "fail" }, action("after")],
      {
        admitGate: allow,
        nodeExecutor: async () => {
          executed = true;
          return "should-not-run";
        },
      },
    );
    const result = await engine.execute();
    expect(result.status).toBe("failed");
    expect(result.error).toBe("approval_gate_missing");
    expect(executed).toBe(false);
  });

  it("applies waitTimeoutPolicy fail and escalate on approval timeout", async () => {
    const slowGate = () => new Promise<boolean>((resolve) => setTimeout(() => resolve(true), 200));

    const failEngine = engineWith(
      [{ id: "start", type: "wait", next: ["after"], waitTimeoutMs: 5, waitTimeoutPolicy: "fail" }, action("after")],
      { admitGate: allow, approvalGate: slowGate, nodeExecutor: async (n) => n.id },
    );
    const failed = await failEngine.execute();
    expect(failed.status).toBe("failed");
    expect(failed.error).toBe("wait_timeout");

    const escalatedSteps: string[] = [];
    const escalateEngine = engineWith(
      [
        {
          id: "start",
          type: "wait",
          next: ["normal"],
          waitTimeoutMs: 5,
          waitTimeoutPolicy: "escalate",
          escalationNodeId: "escalate_owner",
        },
        action("normal"),
        action("escalate_owner"),
      ],
      {
        admitGate: allow,
        approvalGate: slowGate,
        nodeExecutor: async (n) => {
          escalatedSteps.push(n.id);
          return n.id;
        },
      },
    );
    const escalated = await escalateEngine.execute();
    expect(escalated.status).toBe("completed");
    expect(escalated.context.history).toEqual(["start", "escalate_owner"]);
    expect(escalatedSteps).toEqual(["escalate_owner"]);
  });

  it("clears the wait timeout handle when approvalGate settles early", async () => {
    const clearSpy = vi.spyOn(globalThis, "clearTimeout");
    try {
      const engine = engineWith([{ id: "start", type: "wait", next: [], waitTimeoutMs: 60_000 }], {
        admitGate: allow,
        approvalGate: async () => true,
        nodeExecutor: async () => "approved",
      });
      const result = await engine.execute();
      expect(result.status).toBe("completed");
      expect(clearSpy).toHaveBeenCalled();
    } finally {
      clearSpy.mockRestore();
    }
  });

  it("refuses decision nodes with policy_evaluator_missing when policyEvaluator is absent", async () => {
    let executed = false;
    const engine = engineWith(
      [{ id: "start", type: "decision", next: [], branches: { yes: "after" } }, action("after")],
      {
        admitGate: allow,
        nodeExecutor: async () => {
          executed = true;
          return "should-not-run";
        },
      },
    );
    const result = await engine.execute();
    expect(result.status).toBe("failed");
    expect(result.error).toBe("policy_evaluator_missing");
    expect(executed).toBe(false);
  });

  it("routes decision nodes via explicit defaultBranch when outcome is unmatched", async () => {
    const engine = engineWith(
      [
        {
          id: "start",
          type: "decision",
          next: [],
          branches: { approve: "ship", fallback: "safe" },
          defaultBranch: "fallback",
        },
        action("ship"),
        action("safe"),
      ],
      { admitGate: allow, policyEvaluator: async () => "unknown", nodeExecutor: async (n) => n.id },
    );
    const result = await engine.execute();
    expect(result.status).toBe("completed");
    expect(result.context.history).toEqual(["start", "safe"]);
    expect(result.checkpoints[0]?.vectorClock).toEqual({ "graph-engine": 1 });
  });

  it("supports loop exitCondition, exitTarget and onBoundExceeded fail", async () => {
    const exited = await engineWith(
      [
        {
          id: "start",
          type: "loop",
          next: ["start"],
          loop: {
            maxIterations: 10,
            exitCondition: (ctx, iteration) => {
              ctx.variables.lastIter = iteration;
              return iteration >= 3;
            },
            exitTarget: "after",
          },
        },
        action("after"),
      ],
      { admitGate: allow, nodeExecutor: async (n) => n.id },
    ).execute();
    expect(exited.status).toBe("completed");
    expect(exited.context.history).toEqual(["start", "start", "start", "after"]);
    expect(exited.context.variables.lastIter).toBe(3);

    const exitedOnBound = await engineWith(
      [
        {
          id: "start",
          type: "loop",
          next: ["start"],
          loop: { maxIterations: 2, exitTarget: "cleanup", onBoundExceeded: "exit" },
        },
        action("cleanup"),
      ],
      { admitGate: allow, nodeExecutor: async (n) => n.id },
    ).execute();
    expect(exitedOnBound.status).toBe("completed");
    expect(exitedOnBound.context.history).toEqual(["start", "start", "cleanup"]);

    const failedOnBound = await engineWith(
      [{ id: "start", type: "loop", next: ["start"], loop: { maxIterations: 2, onBoundExceeded: "fail" } }],
      { admitGate: allow, nodeExecutor: async (n) => n.id },
    ).execute();
    expect(failedOnBound.status).toBe("failed");
    expect(failedOnBound.error).toBe("loop_bound_exceeded");
  });

  it("halts runaway non-loop cycles at maxSteps", async () => {
    const engine = engineWith(
      [
        action("start", ["decide"]),
        { id: "decide", type: "decision", next: [], branches: { again: "start" } },
      ],
      {
        admitGate: allow,
        policyEvaluator: async () => "again",
        nodeExecutor: async (n) => n.id,
        maxSteps: 6,
      },
    );
    const result = await engine.execute();
    expect(result.status).toBe("failed");
    expect(result.error).toBe("max_steps_exceeded");
    expect(result.history).toHaveLength(6);
  });

  it("cancels execution cleanly via AbortSignal before run, mid-run and during wait or retry", async () => {
    const preAborted = new AbortController();
    preAborted.abort();
    const res1 = await engineWith([action("start")], {
      admitGate: allow,
      nodeExecutor: async () => "ok",
    }).execute({ signal: preAborted.signal });
    expect(res1.status).toBe("failed");
    expect(res1.error).toBe("execution_aborted");
    expect(res1.history).toEqual([]);

    const midController = new AbortController();
    const res2 = await engineWith([action("start", ["second"]), action("second")], {
      admitGate: allow,
      nodeExecutor: async (node) => {
        if (node.id === "start") midController.abort();
        return node.id;
      },
    }).execute({ signal: midController.signal });
    expect(res2.status).toBe("failed");
    expect(res2.error).toBe("execution_aborted");
    expect(res2.context.history).toEqual(["start"]);

    const waitController = new AbortController();
    setTimeout(() => waitController.abort(), 10);
    const res3 = await engineWith([{ id: "start", type: "wait", next: [], waitTimeoutMs: 5000 }], {
      admitGate: allow,
      approvalGate: () => new Promise<boolean>(() => undefined),
      nodeExecutor: async () => "ok",
    }).execute({ signal: waitController.signal });
    expect(res3.status).toBe("failed");
    expect(res3.error).toBe("execution_aborted");
  });

  it("enumerates secondary cycles sharing vertices and self-loops via Tarjan SCC", () => {
    const figureEight = engineWith([
      action("a", ["b"]),
      action("b", ["a", "c"]),
      action("c", ["b"]),
    ]);
    expect(figureEight.detectCycles()).toEqual([
      ["a", "b", "a"],
      ["b", "c", "b"],
    ]);

    const sharedComplex = engineWith([
      action("a", ["b"]),
      action("b", ["c", "d"]),
      action("c", ["a"]),
      action("d", ["b"]),
      action("self", ["self"]),
    ]);
    expect(sharedComplex.detectCycles()).toEqual([
      ["a", "b", "c", "a"],
      ["b", "d", "b"],
      ["self", "self"],
    ]);

    // Bounded cap prevents runaway output on dense graphs.
    expect(sharedComplex.detectCycles(2)).toHaveLength(2);
  });

  it("validates decision targets, defaultBranch, escalation targets, loop exitTarget and maxSteps", () => {
    const engine = engineWith(
      [
        { id: "d1", type: "decision", next: [] },
        { id: "d2", type: "decision", next: [], branches: { ok: "a" }, defaultBranch: "missing_key" },
        { id: "w1", type: "wait", next: [], waitTimeoutPolicy: "escalate" },
        { id: "w2", type: "wait", next: [], waitTimeoutPolicy: "escalate", escalationNodeId: "nope" },
        { id: "l1", type: "loop", next: [], loop: { maxIterations: 2, exitTarget: "missing_exit" } },
        action("a"),
      ],
      { maxSteps: 0 },
    );
    expect(engine.validate()).toEqual([
      "maxSteps must be an integer >= 1",
      "Decision node d1 requires at least one branch or next target",
      "Node d2 defaultBranch 'missing_key' does not exist in branches",
      "Wait node w1 with waitTimeoutPolicy 'escalate' requires escalationNodeId",
      "Wait node w2 escalationNodeId references missing node nope",
      "Loop node l1 exitTarget references missing node missing_exit",
    ]);
  });

  it("re-checks admitGate on retry and refuses when closed before attempt 2", async () => {
    let gateCalls = 0;
    let execCalls = 0;
    const engine = engineWith(
      [
        {
          id: "start",
          type: "action",
          next: [],
          retry: { maxAttempts: 3, backoff: "linear", baseDelayMs: 1 },
        },
      ],
      {
        admitGate: async () => {
          gateCalls++;
          return gateCalls === 1;
        },
        nodeExecutor: async () => {
          execCalls++;
          throw new Error("transient_error");
        },
      },
    );
    const res = await engine.execute();
    expect(res.status).toBe("failed");
    expect(res.error).toBe("admit_denied");
    expect(gateCalls).toBe(2);
    expect(execCalls).toBe(1);
  });

  it("rejects unbounded non-loop cycles in validate when maxSteps is omitted", () => {
    const engine = engineWith([
      action("start", ["b"]),
      action("b", ["start"]),
    ]);
    const errors = engine.validate();
    expect(errors.some((e) => e.includes("Unbounded cycle without loop node"))).toBe(true);
  });

  it("preserves caller-supplied context without mutating the caller object", async () => {
    const callerContext = {
      input: { seed: 1 },
      variables: { prior: "kept" },
      history: ["prev"],
    };
    const engine = engineWith([action("start")], {
      admitGate: allow,
      nodeExecutor: async (_node, ctx) => {
        ctx.variables.added = "next";
        return ctx.variables.prior;
      },
    });
    const res = await engine.execute({ context: callerContext, input: { extra: 2 } });
    expect(res.status).toBe("completed");
    expect(res.context.input).toEqual({ seed: 1, extra: 2 });
    expect(res.context.variables).toEqual({ prior: "kept", added: "next" });
    expect(res.context.history).toEqual(["prev", "start"]);
    expect(callerContext).toEqual({
      input: { seed: 1 },
      variables: { prior: "kept" },
      history: ["prev"],
    });
  });
});
