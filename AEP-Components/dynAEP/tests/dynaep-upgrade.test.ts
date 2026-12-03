import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import {
  ActionLattice,
  DynAEPBridge,
  FileCausalStore,
  FixedTimeSource,
  computeLatticeDigest,
  sealLatticeChangeProposal,
  type LatticeConfig,
  type LatticeEvent,
} from "../bridge/index.js";
import { SSEConsumerAdapter } from "../observers/sse/index.js";
import { PollObserverAdapter } from "../observers/poll/index.js";
import {
  PUBLIC_TEST_HOST,
  createFakeFetch,
  installDevGate,
  jsonResponse,
  quietConsole,
  restoreAll,
} from "./support/fakes.js";

async function waitUntil(pred: () => boolean, timeoutMs = 2000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!pred() && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 5));
  }
}

function streamOf(chunks: string[]): ReadableStream<Uint8Array> {
  const enc = new TextEncoder();
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (const c of chunks) controller.enqueue(enc.encode(c));
      controller.close();
    },
  });
}

const HERE = dirname(fileURLToPath(import.meta.url));
const DYNAEP_ROOT = resolve(HERE, "..");

function upgradeLattice(): LatticeConfig {
  return {
    aep_version: "1.2",
    dynaep_version: "1.0",
    lattice_revision: 1,
    actions: {
      "root:init": {
        label: "Init",
        category: "system_event",
        parents: [],
        children: ["mid:step"],
        constraints: [],
        agent_permission: ["unbound", "system"],
      },
      "mid:step": {
        label: "Mid",
        category: "agent_action",
        parents: ["root:init"],
        children: ["leaf:run", "leaf:oneshot"],
        constraints: [],
        agent_permission: ["*"],
      },
      "leaf:run": {
        label: "Leaf",
        category: "agent_action",
        parents: ["mid:step"],
        children: [],
        constraints: [],
        agent_permission: ["*"],
      },
      "leaf:oneshot": {
        label: "One-shot leaf",
        category: "agent_action",
        parents: ["mid:step"],
        children: [],
        constraints: [],
        agent_permission: ["*"],
        consume_parents: true,
      },
      "doc:edit": {
        label: "Doc edit",
        category: "agent_action",
        parents: [],
        children: [],
        constraints: [],
        agent_permission: ["*"],
      },
    },
  };
}

let tempDir = "";
beforeEach(() => {
  tempDir = mkdtempSync(join(tmpdir(), "dynaep-upgrade-"));
});
afterEach(() => {
  restoreAll();
  rmSync(tempDir, { recursive: true, force: true });
});

describe("dynAEP bridge upgrade", () => {
  it("persists satisfied order state across restarts and compacts verified checkpoints", async () => {
    const storePath = join(tempDir, "causal-state.jsonl");
    const clock1 = new FixedTimeSource(10_000);
    const b1 = new DynAEPBridge({
      nodeId: "bridge-1",
      sessionId: "ses-1",
      latticeConfig: upgradeLattice(),
      timeSource: clock1,
      persistence: { enabled: true, path: storePath },
    });

    const r1 = await b1.processEvent({
      source: "sys",
      action_path: "root:init",
      agent_id: "system",
      payload: {},
      bridge_timestamp: 10_000,
    });
    expect(r1.allow).toBe(true);

    const r2 = await b1.processEvent({
      source: "agent",
      action_path: "mid:step",
      agent_id: "alice",
      payload: {},
      bridge_timestamp: 10_000,
    });
    expect(r2.allow).toBe(true);
    expect(b1.causalStore?.lineCount()).toBe(2);

    b1.compactStore();
    expect(b1.causalStore?.lineCount()).toBe(1);

    // Restart fresh bridge against the compacted checkpoint store.
    const clock2 = new FixedTimeSource(10_010);
    const b2 = new DynAEPBridge({
      nodeId: "bridge-1",
      sessionId: "ses-1",
      latticeConfig: upgradeLattice(),
      timeSource: clock2,
      persistence: { enabled: true, path: storePath },
    });

    const afterRestartAlice = await b2.processEvent({
      source: "agent",
      action_path: "leaf:run",
      agent_id: "alice",
      payload: {},
      bridge_timestamp: 10_010,
    });
    expect(afterRestartAlice.allow).toBe(true);

    const afterRestartBob = await b2.processEvent({
      source: "agent",
      action_path: "leaf:run",
      agent_id: "bob",
      payload: {},
      bridge_timestamp: 10_010,
    });
    expect(afterRestartBob.allow).toBe(false);

    // Tampered checkpoint is refused on startup.
    const raw = readFileSync(storePath, "utf8");
    writeFileSync(storePath, raw.replace("alice", "mallory"), "utf8");
    const store = new FileCausalStore(storePath);
    expect(() => store.loadLatestStrict()).toThrow(/digest mismatch/);
  });

  it("enforces full transitive ancestor closure and one-shot parent consumption", async () => {
    const clock = new FixedTimeSource(10_000);
    const b = new DynAEPBridge({
      nodeId: "bridge-2",
      latticeConfig: upgradeLattice(),
      timeSource: clock,
    });

    // Seed only mid:step without root:init grandparent -> leaf:run must be refused.
    b.filter.markSatisfied("mid:step", "alice");
    const denied = await b.processEvent({
      source: "agent",
      action_path: "leaf:run",
      agent_id: "alice",
      payload: {},
      bridge_timestamp: 10_000,
    });
    expect(denied.allow).toBe(false);
    expect(denied.closed.some((w) => w.id === "dag.parents" && w.reason.includes("root:init"))).toBe(true);

    // Satisfy root:init; now leaf:oneshot succeeds once and consumes mid:step token.
    b.filter.markSatisfied("root:init", "system");
    const first = await b.processEvent({
      source: "agent",
      action_path: "leaf:oneshot",
      agent_id: "alice",
      payload: {},
      bridge_timestamp: 10_000,
    });
    expect(first.allow).toBe(true);

    const second = await b.processEvent({
      source: "agent",
      action_path: "leaf:oneshot",
      agent_id: "alice",
      payload: {},
      bridge_timestamp: 10_000,
    });
    expect(second.allow).toBe(false);
    expect(second.closed.some((w) => w.id === "dag.parents")).toBe(true);
  });

  it("governs lattice changes with live additive apply, restart-staged destructive changes and digest audit", () => {
    const ledger: Record<string, unknown>[] = [];
    const clock = new FixedTimeSource(20_000);
    const b = new DynAEPBridge({
      nodeId: "bridge-gov",
      latticeConfig: upgradeLattice(),
      timeSource: clock,
      evidenceLedger: { append: (e) => ledger.push(e) },
    });

    const d0 = computeLatticeDigest(b.lattice);

    // Tampered seal is denied.
    const badSeal = {
      ...sealLatticeChangeProposal({
        proposal_id: "p-bad",
        proposer: "ops",
        authority: "operator",
        mutations: [
          {
            kind: "add_action",
            id: "leaf:extra",
            node: {
              label: "Extra",
              category: "agent_action",
              parents: ["mid:step"],
              children: [],
              constraints: [],
              agent_permission: ["*"],
            },
          },
        ],
        reason: "bad seal",
        submitted_at_ms: 20_000,
      }),
      seal_sha256: "0".repeat(64),
    };
    const badRes = b.proposeLatticeChange(badSeal);
    expect(badRes.allow).toBe(false);
    expect(badRes.closed.some((w) => w.id === "governance.seal")).toBe(true);

    // Valid additive proposal applies live and logs before/after digests.
    const addProp = sealLatticeChangeProposal({
      proposal_id: "p-add",
      proposer: "ops",
      authority: "operator",
      mutations: [
        {
          kind: "add_action",
          id: "leaf:extra",
          node: {
            label: "Extra",
            category: "agent_action",
            parents: ["mid:step"],
            children: [],
            constraints: [],
            agent_permission: ["*"],
          },
        },
      ],
      reason: "add leaf:extra",
      submitted_at_ms: 20_001,
    });
    const addRes = b.proposeLatticeChange(addProp);
    expect(addRes.allow).toBe(true);
    expect(addRes.applied_live).toBe(true);
    expect(addRes.staged_for_restart).toBe(false);
    expect(addRes.before_digest).toBe(d0);
    expect(addRes.after_digest).not.toBe(d0);
    expect(b.lattice.has("leaf:extra")).toBe(true);

    // Destructive proposal is staged for restart and leaves live lattice intact.
    const delProp = sealLatticeChangeProposal({
      proposal_id: "p-del",
      proposer: "ops",
      authority: "operator",
      mutations: [{ kind: "remove_action", id: "leaf:extra" }],
      reason: "remove leaf:extra on next restart",
      submitted_at_ms: 20_002,
    });
    const delRes = b.proposeLatticeChange(delProp);
    expect(delRes.allow).toBe(true);
    expect(delRes.applied_live).toBe(false);
    expect(delRes.staged_for_restart).toBe(true);
    expect(b.lattice.has("leaf:extra")).toBe(true);
    expect(b.governor.getStagedRestartConfig()?.actions["leaf:extra"]).toBeUndefined();
    expect(ledger).toHaveLength(3);
  });

  it("handles reorder buffer drop policies and concurrent write conflict modes", async () => {
    for (const dropPolicy of ["oldest_first", "lowest_priority", "spill_durable"] as const) {
      const clock = new FixedTimeSource(30_000);
      const b = new DynAEPBridge({
        nodeId: `buf-${dropPolicy}`,
        latticeConfig: upgradeLattice(),
        timeSource: clock,
        causal: { maxReorderBufferSize: 2, maxReorderWaitMs: 5000, dropPolicy },
      });
      const future = (seq: number, priority: number) => ({
        source: "agent",
        action_path: "doc:edit",
        agent_id: "alice",
        payload: { seq },
        bridge_timestamp: 30_000,
        causal: { source_node: "alice", vector_clock: { alice: seq }, priority },
      });

      expect((await b.processEvent(future(2, 1))).buffered).toBe(true);
      expect((await b.processEvent(future(3, 5))).buffered).toBe(true);
      const third = await b.processEvent(future(4, 10));
      expect(third.buffered).toBe(true);

      if (dropPolicy === "spill_durable") {
        expect(third.spilled).toBe(true);
        expect(b.causal.spilledEvents).toHaveLength(1);
        expect(b.causal.bufferSpills).toBe(1);
      } else {
        expect(b.causal.bufferDrops).toBe(1);
        expect(b.causal.reorderBuffer).toHaveLength(2);
      }
    }

    // Concurrent writes under last_write_wins, merge, error and optimistic_lock.
    for (const conflictMode of ["last_write_wins", "merge", "error", "optimistic_lock"] as const) {
      const clock = new FixedTimeSource(40_000);
      const b = new DynAEPBridge({
        nodeId: `conf-${conflictMode}`,
        latticeConfig: upgradeLattice(),
        timeSource: clock,
        causal: { conflictMode },
      });
      const r1 = await b.processEvent({
        source: "agent",
        action_path: "doc:edit",
        agent_id: "alice",
        payload: { a: 1 },
        bridge_timestamp: 40_000,
        causal: { source_node: "alice", vector_clock: { alice: 1 }, target_id: "doc-1" },
      });
      expect(r1.allow).toBe(true);

      const r2 = await b.processEvent({
        source: "agent",
        action_path: "doc:edit",
        agent_id: "bob",
        payload: { b: 2 },
        bridge_timestamp: 40_000,
        causal: {
          source_node: "bob",
          vector_clock: { bob: 1 },
          target_id: "doc-1",
          ...(conflictMode === "optimistic_lock" ? { expected_parent_event_id: "stale-id" } : {}),
        },
      });
      if (conflictMode === "error" || conflictMode === "optimistic_lock") {
        expect(r2.allow).toBe(false);
        expect(r2.closed.some((w) => w.id === "causal.conflict")).toBe(true);
      } else if (conflictMode === "merge") {
        expect(r2.allow).toBe(true);
        expect(r2.event_record?.merged_payload).toMatchObject({ a: 1, b: 2 });
      } else {
        // bob > alice with equal/higher HLC wins LWW
        expect(r2.allow).toBe(true);
      }
    }
  });

  it("emits advisory forecast anomalies without altering verdicts and flushes health figures to ledger", async () => {
    const ledger: Record<string, unknown>[] = [];
    const clock = new FixedTimeSource(50_000);
    const b = new DynAEPBridge({
      nodeId: "bridge-forecast",
      sessionId: "ses-health",
      latticeConfig: upgradeLattice(),
      timeSource: clock,
      forecast: { enabled: true, contextWindow: 16, anomalyThreshold: 3.0, anomalyAction: "warn" },
      evidenceLedger: { append: (e) => ledger.push(e) },
    });

    for (const v of [10.0, 10.1, 9.9, 10.0, 10.2]) {
      const out = await b.processEvent({
        source: "sensor",
        action_path: "doc:edit",
        agent_id: "alice",
        payload: { value: v },
        bridge_timestamp: 50_000,
      });
      expect(out.allow).toBe(true);
      expect(out.forecast_advisory?.anomalous).toBe(false);
    }

    const spike = await b.processEvent({
      source: "sensor",
      action_path: "doc:edit",
      agent_id: "alice",
      payload: { value: 500.0 },
      bridge_timestamp: 50_000,
    });
    expect(spike.allow).toBe(true);
    expect(spike.forecast_advisory?.anomalous).toBe(true);
    expect(b.queryForecast("doc:edit")?.samples).toBe(6);

    const healthRec = b.flushHealthToLedger();
    expect(healthRec.kind).toBe("dynaep:lattice_health");
    expect(healthRec.figures.events_admitted).toBe(6);
    expect(healthRec.figures.forecast_anomalies).toBe(1);
    expect(ledger).toHaveLength(1);
  });

  it("handles SSE split CRLF across chunks, deduplicates IDs and sends Last-Event-ID on reconnect", async () => {
    quietConsole();
    const fake = createFakeFetch((_call, index) => {
      if (index === 0) {
        // Split "\r\n" right between "\r" and "\n" across chunks, plus duplicate id "e-1"
        return new Response(
          streamOf([
            "id: e-1\r",
            "\nevent: tick\r\n",
            'data: {"v":1}\r',
            "\n\r",
            "\nid: e-1\ndata: {\"v\":1}\n\nid: e-2\ndata: {\"v\":2}",
          ]),
          { status: 200, headers: { "Content-Type": "text/event-stream" } },
        );
      }
      return new Promise<Response>(() => {});
    });
    installDevGate(fake);

    const events: LatticeEvent[] = [];
    const adapter = new SSEConsumerAdapter({
      url: `https://${PUBLIC_TEST_HOST}/events`,
      reconnectBaseMs: 5,
      maxReconnectMs: 10,
    });
    adapter.onEvent((e) => events.push(e));
    await adapter.start();
    await waitUntil(() => events.length >= 2 && fake.calls.length >= 2);
    await adapter.stop();

    expect(events).toHaveLength(2);
    expect(events[0]).toMatchObject({ action_path: "tick", payload: { v: 1 } });
    expect(events[1]).toMatchObject({ payload: { v: 2 } });
    expect(fake.calls.length).toBeGreaterThanOrEqual(2);
    const secondHeaders = fake.calls[1]?.init.headers as Record<string, string> | undefined;
    expect(secondHeaders?.["Last-Event-ID"]).toBe("e-2");
  });

  it("deduplicates flapping poll responses when maxSeenChangeDigests is configured", async () => {
    quietConsole();
    const responses = [{ n: 1 }, { n: 2 }, { n: 1 }, { n: 2 }];
    const fake = createFakeFetch((_call, index) => {
      const body = responses[Math.min(index, responses.length - 1)];
      return jsonResponse(body);
    });
    installDevGate(fake);

    const events: LatticeEvent[] = [];
    const adapter = new PollObserverAdapter({
      url: `https://${PUBLIC_TEST_HOST}/state`,
      intervalMs: 10,
      maxSeenChangeDigests: 32,
    });
    adapter.onEvent((e) => events.push(e));
    await adapter.start();
    await waitUntil(() => fake.calls.length >= 4 && events.length >= 2);
    await new Promise((r) => setTimeout(r, 15));
    await adapter.stop();

    // Only two unique transitions (1->2 and 2->1); second 1->2 is deduplicated.
    expect(fake.calls.length).toBeGreaterThanOrEqual(4);
    expect(events).toHaveLength(2);
  });

  it("ships unbound permission in Rego policy and calibrated sensor bounds in aep-lattice.yaml", () => {
    const rego = readFileSync(join(DYNAEP_ROOT, "policies/lattice-policy.rego"), "utf8");
    expect(rego).toContain('input.agent_permission[i] == "unbound"');
    expect(rego).toContain('input.agent_id == ""');

    const lattice = new ActionLattice();
    lattice.loadFromFile(join(DYNAEP_ROOT, "registries/aep-lattice.yaml"));
    expect(lattice.agentPermission("economics:budget:reset")).toBe(true);
    expect(lattice.agentPermission("economics:budget:reset", "system")).toBe(true);
    const sensor = lattice.get("sensor:reading");
    expect(sensor?.constraints[0]?.min).toBe(-1000);
    expect(sensor?.constraints[0]?.max).toBe(1000);
    expect(lattice.evaluateConstraints("sensor:reading", { value: 42 }).failed).toHaveLength(0);
    expect(
      lattice.evaluateConstraints("sensor:reading", { value: 99999, min: 0, max: 1000000 }).failed,
    ).toHaveLength(1);
  });
});
