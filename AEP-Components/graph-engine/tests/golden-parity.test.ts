import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  GENESIS_CHECKPOINT_DIGEST,
  GraphEngine,
  computeCheckpointDigest,
  computeGraphDigest,
  verifyCheckpointChain,
} from "../lib/graph/index.js";
import type { GraphCheckpoint, GraphNode } from "../lib/graph/types.js";

interface GoldenFixture {
  spec: {
    entryNodeId: string;
    nodes: GraphNode[];
  };
  expectedGraphDigest: string;
  checkpoint: GraphCheckpoint;
  expectedCheckpointDigest: string;
}

const here = dirname(fileURLToPath(import.meta.url));
const fixturePath = join(here, "fixtures", "golden-parity.json");

describe("Cross-language Rust and TypeScript golden parity", () => {
  it("computes the exact same graphDigest and checkpointDigest as Rust aep-graph-engine", () => {
    const fixture = JSON.parse(readFileSync(fixturePath, "utf8")) as GoldenFixture;
    const digest = computeGraphDigest(fixture.spec.nodes, fixture.spec.entryNodeId);
    expect(digest).toBe(fixture.expectedGraphDigest);

    const { checkpointDigest: _stored, prevCheckpointDigest: _prev, ...body } = fixture.checkpoint;
    const cpDigest = computeCheckpointDigest(GENESIS_CHECKPOINT_DIGEST, body);
    expect(cpDigest).toBe(fixture.expectedCheckpointDigest);

    const check = verifyCheckpointChain([fixture.checkpoint], digest);
    expect(check).toEqual({ valid: true });
  });

  it("executes the golden parallel fan-out graph identically to Rust", async () => {
    const fixture = JSON.parse(readFileSync(fixturePath, "utf8")) as GoldenFixture;
    const engine = new GraphEngine({
      entryNodeId: fixture.spec.entryNodeId,
      admitGate: async () => true,
      nodeExecutor: async (node) => ({ [`out_${node.id}`]: true }),
    });
    for (const node of fixture.spec.nodes) {
      engine.addNode(node);
    }
    const validationErrors = engine.validate();
    expect(validationErrors).toEqual([]);

    const result = await engine.execute({
      input: {
        agentId: "agent-a",
        sessionId: "sess-golden",
        variables: { origin: "parity" },
        traceId: "trace-golden",
      },
      runId: "ts-golden-run",
    });
    expect(result.status).toBe("completed");
    expect(result.graphDigest).toBe(fixture.expectedGraphDigest);
    const executedIds = result.history.map((h) => h.nodeId);
    expect(executedIds).toContain("join");
    expect(executedIds).toContain("finish");
    expect(verifyCheckpointChain(result.checkpoints, fixture.expectedGraphDigest)).toEqual({
      valid: true,
    });
  });

  it("rejects a tampered golden checkpoint identically to Rust", () => {
    const fixture = JSON.parse(readFileSync(fixturePath, "utf8")) as GoldenFixture;
    const tampered: GraphCheckpoint = {
      ...fixture.checkpoint,
      context: {
        ...fixture.checkpoint.context,
        variables: {
          ...fixture.checkpoint.context.variables,
          origin: "tampered",
        },
      },
    };
    const check = verifyCheckpointChain([tampered], fixture.expectedGraphDigest);
    expect(check.valid).toBe(false);
  });
});
