import { describe, it, expect } from "vitest";
import {
  GraphEngine,
  LatticeMemoryCheckpointStore,
  VolatileCheckpointStore,
  verifyCheckpointChain,
} from "../lib/graph/index.js";
import type { AdmitGate, CheckpointStore, GraphCheckpoint, GraphNode, MemoryProgram } from "../lib/graph/index.js";

const allow: AdmitGate = async () => true;

function createInMemoryProgram(): MemoryProgram {
  const records: Array<Record<string, unknown>> = [];
  return (command, request) => {
    const req = request as Record<string, unknown>;
    if (command === "record") {
      records.push(structuredClone(req));
      return { ok: true, key: records.length };
    }
    const from = typeof req.after === "string" ? Number(req.after) : 0;
    const limit = typeof req.limit === "number" ? req.limit : 500;
    const found: Array<Record<string, unknown>> = [];
    let at = from;
    while (at < records.length && found.length < limit) {
      const rec = records[at]!;
      if (rec.domain === req.domain && rec.element_id === req.element_id) found.push(rec);
      at += 1;
    }
    return { records: found, next: at < records.length ? String(at) : null };
  };
}

describe("AEP29-GE-003 hash-chained checkpoints and state-restoring resume", () => {
  it("deep-clones nested context objects so later node mutations never corrupt earlier checkpoints", async () => {
    const store = new VolatileCheckpointStore();
    const engine = new GraphEngine({
      admitGate: allow,
      checkpointStore: store,
      nodeExecutor: async (node, ctx) => {
        if (node.id === "start") {
          ctx.variables.nested = { list: ["a"] };
        } else if (node.id === "second") {
          const nested = ctx.variables.nested as { list: string[] };
          nested.list.push("b");
        }
        return node.id;
      },
    });
    engine.addNode({ id: "start", type: "action", next: ["second"] });
    engine.addNode({ id: "second", type: "action", next: [] });

    const res = await engine.execute();
    expect(res.status).toBe("completed");
    expect(res.checkpoints[0]?.context.variables.nested).toEqual({ list: ["a"] });
    expect(res.checkpoints[1]?.context.variables.nested).toEqual({ list: ["a", "b"] });
    expect(verifyCheckpointChain(res.checkpoints, engine.getGraphDigest())).toEqual({ valid: true });
  });

  it("resumes a paused run on a fresh engine instance over LatticeMemoryCheckpointStore without repeating completed steps", async () => {
    const program = createInMemoryProgram();
    const nodes: GraphNode[] = [
      { id: "start", type: "action", next: ["approve"] },
      { id: "approve", type: "wait", next: ["finish"] },
      { id: "finish", type: "action", next: [] },
    ];
    const executed: string[] = [];

    const makeEngine = () => {
      const eng = new GraphEngine({
        admitGate: allow,
        checkpointStore: new LatticeMemoryCheckpointStore({ runId: "resume-run-1", program }),
        nodeExecutor: async (node, ctx) => {
          executed.push(node.id);
          ctx.variables[`done_${node.id}`] = true;
          return { step: node.id };
        },
      });
      for (const n of nodes) eng.addNode(n);
      return eng;
    };

    const first = makeEngine();
    const paused = await first.execute({ runId: "resume-run-1", input: { job: "build" } });
    expect(paused.status).toBe("waiting");
    expect(executed).toEqual(["start"]);

    // Brand-new engine instance reads persisted hash-chained checkpoints and completes remaining steps.
    const second = makeEngine();
    const completed = await second.resume({
      runId: "resume-run-1",
      approvalDecisions: { approve: true },
    });
    expect(completed.status).toBe("completed");
    expect(completed.context.input).toEqual({ job: "build" });
    expect(completed.context.variables).toEqual({
      done_start: true,
      done_approve: true,
      done_finish: true,
    });
    expect(executed).toEqual(["start", "approve", "finish"]);
  });

  it("refuses resume on tampered checkpoint digest, broken chain or mutated graph topology", async () => {
    const kept: GraphCheckpoint[] = [];
    const mutableStore: CheckpointStore = {
      append: (cp) => kept.push(structuredClone(cp)),
      list: () => kept.map((cp) => structuredClone(cp)),
    };

    const build = (extraNode: boolean) => {
      const eng = new GraphEngine({
        admitGate: allow,
        checkpointStore: mutableStore,
        nodeExecutor: async (n) => n.id,
      });
      eng.addNode({ id: "start", type: "action", next: ["gate"] });
      eng.addNode({ id: "gate", type: "wait", next: extraNode ? ["extra"] : [] });
      if (extraNode) eng.addNode({ id: "extra", type: "action", next: [] });
      return eng;
    };

    const first = build(false);
    const paused = await first.execute({ runId: "tamper-run" });
    expect(paused.status).toBe("waiting");

    // Topology drift must fail resume (DENY on miss).
    const drifted = build(true);
    const driftRes = await drifted.resume({ runId: "tamper-run", approvalDecisions: { gate: true } });
    expect(driftRes.status).toBe("failed");
    expect(driftRes.error).toMatch(/graph_digest_mismatch/);

    // Tampering a checkpoint variable must fail SHA-256 verification.
    kept[0]!.context.variables.injected = "evil";
    const tamperedEngine = build(false);
    const tamperRes = await tamperedEngine.resume({
      runId: "tamper-run",
      approvalDecisions: { gate: true },
    });
    expect(tamperRes.status).toBe("failed");
    expect(tamperRes.error).toMatch(/checkpoint_tampered/);
  });
});
