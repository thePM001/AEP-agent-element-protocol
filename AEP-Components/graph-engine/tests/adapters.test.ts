import { describe, it, expect } from "vitest";
import { mkdtempSync, existsSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createBaseNodeAdmitGate,
  createDynAEPLatticeBridge,
  createEvidenceLedgerSink,
  createGAPPolicyEvaluator,
  createGovernedGraphEngine,
} from "../lib/graph/index.js";
import type { LatticeConfig } from "../../dynAEP/bridge/lattice/index.js";
import { EvidenceLedger } from "../../evidence-ledger/lib/ledger/ledger.js";
import { loadGraph } from "../../hyperlattice/lib/graph-store.mjs";
import type { CovenantSpec } from "../../covenant/lib/types.js";

describe("AEP29-GE-004 real in-tree governance adapters", () => {
  it("createBaseNodeAdmitGate enforces DENY on miss when unconfigured, closed wall or unreachable dock, and allows live dock", async () => {
    const emptyGate = createBaseNodeAdmitGate();
    const emptyRes = await emptyGate(
      { id: "start", type: "action", next: [] },
      { input: {}, variables: {}, history: [] },
    );
    expect(emptyRes).toBe(false);

    const closedGate = createBaseNodeAdmitGate({
      walls: [() => ({ id: "writing:test", closed: true, reason: "rule closed" })],
    });
    expect(
      await closedGate(
        { id: "start", type: "action", next: [] },
        { input: {}, variables: {}, history: [] },
      ),
    ).toBe(false);

    const dir = mkdtempSync(join(tmpdir(), "aep-ge-dock-"));
    const sockPath = join(dir, "validation.sock");
    const server = createServer((socket) => {
      socket.once("data", (buf) => {
        const req = JSON.parse(buf.toString("utf8").trim()) as { node_id?: string };
        const allow = req.node_id !== "blocked";
        socket.end(`${JSON.stringify({ allow, reason: allow ? "" : "dock_refused" })}\n`);
      });
    });

    try {
      await new Promise<void>((resolve) => server.listen(sockPath, resolve));
      const dockGate = createBaseNodeAdmitGate({ socketPath: sockPath });
      expect(
        await dockGate(
          { id: "ok_node", type: "action", next: [] },
          { input: {}, variables: {}, history: [] },
        ),
      ).toBe(true);
      expect(
        await dockGate(
          { id: "blocked", type: "action", next: [] },
          { input: {}, variables: {}, history: [] },
        ),
      ).toBe(false);
    } finally {
      server.close();
      rmSync(dir, { recursive: true, force: true });
    }

    // Unreachable socket denies cleanly.
    const deadGate = createBaseNodeAdmitGate({ socketPath: join(dir, "missing.sock") });
    expect(
      await deadGate(
        { id: "start", type: "action", next: [] },
        { input: {}, variables: {}, history: [] },
      ),
    ).toBe(false);
  });

  it("createGovernedGraphEngine wires Admit, GAP Covenant, dynAEP Action Lattice, Hyperlattice projection and Evidence Ledger", async () => {
    const dir = mkdtempSync(join(tmpdir(), "aep-ge-gov-"));
    try {
      const latticeConfig: LatticeConfig = {
        aep_version: "2.9.0",
        dynaep_version: "1.0.0",
        lattice_revision: 1,
        actions: {
          "workflow.start": {
            label: "Start",
            category: "agent_action",
            parents: [],
            children: ["workflow.decide", "workflow.ship"],
            constraints: [],
            agent_permission: ["agent-alpha"],
          },
          "workflow.decide": {
            label: "Decide",
            category: "agent_action",
            parents: ["workflow.start"],
            children: ["workflow.ship"],
            constraints: [],
            agent_permission: ["agent-alpha"],
          },
          "workflow.ship": {
            label: "Ship",
            category: "output",
            parents: ["workflow.decide"],
            children: [],
            constraints: [],
            agent_permission: ["agent-alpha"],
          },
        },
      };

      const covenant: CovenantSpec = {
        name: "release-covenant",
        rules: [
          {
            type: "permit",
            action: "workflow.decide",
            conditions: [{ field: "env", operator: "==", value: "staging" }],
          },
          {
            type: "forbid",
            severity: "hard",
            action: "workflow.decide",
            conditions: [{ field: "env", operator: "==", value: "prod-unverified" }],
          },
        ],
      };

      const ledger = new EvidenceLedger({ dir, sessionId: "ge-gov-session" });

      const engine = createGovernedGraphEngine({
        admit: { walls: [() => ({ id: "admit:ok", closed: false, reason: "" })] },
        gapPolicy: { covenant },
        dynAEP: {
          lattice: latticeConfig,
          defaultAgentId: "agent-alpha",
          projectionDataDir: dir,
        },
        evidenceLedger: { ledger, runId: "gov-run-1" },
        nodeExecutor: async (node) => ({ ok: node.id }),
      });

      engine.addNode({
        id: "start",
        type: "action",
        actionPath: "workflow.start",
        next: ["decide"],
      });
      engine.addNode({
        id: "decide",
        type: "decision",
        actionPath: "workflow.decide",
        next: [],
        branches: { approve: "ship", reject: "halt" },
      });
      engine.addNode({ id: "ship", type: "action", actionPath: "workflow.ship", next: [] });
      engine.addNode({ id: "halt", type: "action", next: [] });

      const allowedRun = await engine.execute({ runId: "gov-run-1", input: { env: "staging" } });
      expect(allowedRun.status).toBe("completed");
      expect(allowedRun.context.history).toEqual(["start", "decide", "ship"]);

      // Evidence ledger recorded hash-chained entries for all three nodes and verifies intact.
      expect(ledger.entries()).toHaveLength(3);
      expect(ledger.verify().valid).toBe(true);

      // Hyperlattice projection written to disk as a read-only projection.
      expect(existsSync(join(dir, "composer-lite-graph.json"))).toBe(true);
      const projected = loadGraph(dir) as { nodes: Array<{ id: string }> };
      expect(projected.nodes.some((n) => n.id === "wf-ship")).toBe(true);

      // Covenant hard forbid routes decision to reject -> halt.
      const deniedBridge = createDynAEPLatticeBridge({
        lattice: latticeConfig,
        defaultAgentId: "unauthorized-agent",
      });
      const deniedCheck = await deniedBridge.beforeNode(
        { id: "start", type: "action", actionPath: "workflow.start", next: [] },
        { input: {}, variables: {}, history: [] },
      );
      expect(deniedCheck.allow).toBe(false);
      expect(deniedCheck.reason).toMatch(/dynaep_lattice_denied/);

      const policyEval = createGAPPolicyEvaluator({ covenant });
      const rejectBranch = await policyEval(
        { id: "decide", type: "decision", actionPath: "workflow.decide", next: [], branches: { approve: "ship", reject: "halt" } },
        { input: { env: "prod-unverified" }, variables: {}, history: [] },
      );
      expect(rejectBranch).toBe("reject");

      // Strict evidence sink throws if ledger append fails.
      const brokenSink = createEvidenceLedgerSink({
        ledger: {
          append: () => {
            throw new Error("ledger_io_error");
          },
        } as unknown as EvidenceLedger,
        strict: true,
      });
      await expect(
        brokenSink(
          { nodeId: "x", type: "action", status: "completed", attempts: 1 },
          { input: {}, variables: {}, history: [] },
        ),
      ).rejects.toThrow("ledger_io_error");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
