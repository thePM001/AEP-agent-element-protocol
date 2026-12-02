// Where the checkpoints of a graph run are kept.
//
// The engine holds no checkpoint itself. It hands every checkpoint to a store and
// reads them back from it. Two stores ship: one that lives in the process and one
// that persists to Lattice Memory, so a run can be resumed after a restart.
import { createHash } from "node:crypto";
import type { CheckpointStore, GraphCheckpoint, GraphNode } from "./types.js";

/** Checkpoints of a graph run are records of this domain of Lattice Memory. */
export const GRAPH_CHECKPOINT_DOMAIN = "graph";
export const GRAPH_CHECKPOINT_KIND = "graph_checkpoint";

/** SHA-256 genesis predecessor digest for the first checkpoint of any run. */
export const GENESIS_CHECKPOINT_DIGEST =
  "0000000000000000000000000000000000000000000000000000000000000000";

/** Recursive deterministic JSON serialization for canonical SHA-256 hashing. */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(canonicalizeValue(value));
}

function canonicalizeValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalizeValue);
  }
  if (value !== null && typeof value === "object") {
    const record = value as Record<string, unknown>;
    const ordered: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      const entry = record[key];
      if (entry !== undefined && typeof entry !== "function") {
        ordered[key] = canonicalizeValue(entry);
      }
    }
    return ordered;
  }
  return value;
}

/** Computes canonical SHA-256 topology digest independent of node insertion order. */
export function computeGraphDigest(
  nodes: Map<string, GraphNode> | GraphNode[],
  entryNodeId?: string,
): string {
  const list = Array.isArray(nodes) ? nodes : Array.from(nodes.values());
  const sorted = list
    .slice()
    .sort((a, b) => a.id.localeCompare(b.id))
    .map((n) => ({
      id: n.id,
      type: n.type,
      next: [...n.next],
      branches: n.branches ? canonicalizeValue(n.branches) : null,
      defaultBranch: n.defaultBranch ?? null,
      joinMode: n.joinMode ?? "all",
      quorumCount: n.quorumCount ?? null,
      onBranchFailure: n.onBranchFailure ?? "fail_fast",
      mergeStrategy: n.mergeStrategy ?? "strict_no_conflict",
      waitTimeoutMs: n.waitTimeoutMs ?? null,
      waitTimeoutPolicy: n.waitTimeoutPolicy ?? "wait",
      escalationNodeId: n.escalationNodeId ?? null,
      loop: n.loop
        ? {
            maxIterations: n.loop.maxIterations,
            exitTarget: n.loop.exitTarget ?? null,
            onBoundExceeded: n.loop.onBoundExceeded ?? "exit",
          }
        : null,
    }));

  const payload = canonicalJson({
    entryNodeId: entryNodeId ?? null,
    nodes: sorted,
  });
  return createHash("sha256").update(`aep-graph-topology-v1:${payload}`).digest("hex");
}

/** Computes SHA-256 checkpoint digest binding prevDigest and canonical checkpoint state. */
export function computeCheckpointDigest(
  prevDigest: string,
  checkpoint: Omit<GraphCheckpoint, "checkpointDigest" | "prevCheckpointDigest">,
): string {
  const canonicalPayload = canonicalJson({
    runId: checkpoint.runId ?? null,
    stepIndex: checkpoint.stepIndex ?? null,
    nodeId: checkpoint.nodeId,
    timestamp: checkpoint.timestamp,
    graphDigest: checkpoint.graphDigest ?? null,
    context: checkpoint.context,
    vectorClock: checkpoint.vectorClock,
    frontier: checkpoint.frontier ? [...checkpoint.frontier].sort() : [],
    waitingNodes: checkpoint.waitingNodes ? [...checkpoint.waitingNodes].sort() : [],
    completedNodes: checkpoint.completedNodes ? [...checkpoint.completedNodes].sort() : [],
    joinArrivals: checkpoint.joinArrivals ?? {},
    loopCounters: checkpoint.loopCounters ?? {},
    branchDeltas: checkpoint.branchDeltas ?? {},
  });
  return createHash("sha256")
    .update(`aep-graph-checkpoint-v1:${prevDigest}:${canonicalPayload}`)
    .digest("hex");
}

export type CheckpointChainVerification =
  | { valid: true }
  | { valid: false; reason: string };

/**
 * Verifies an ordered list of checkpoints from genesis to tip against the expected
 * graph topology digest, enforcing monotonic step indices and SHA-256 chain integrity.
 */
export function verifyCheckpointChain(
  checkpoints: GraphCheckpoint[],
  expectedGraphDigest: string,
): CheckpointChainVerification {
  if (checkpoints.length === 0) {
    return { valid: false, reason: "checkpoint_chain_empty" };
  }

  let expectedPrev = GENESIS_CHECKPOINT_DIGEST;
  let lastStep = 0;

  for (let i = 0; i < checkpoints.length; i += 1) {
    const cp = checkpoints[i]!;
    if (!cp.graphDigest || !cp.checkpointDigest || !cp.prevCheckpointDigest || cp.stepIndex === undefined) {
      return { valid: false, reason: `checkpoint_missing_integrity_fields at index ${i}` };
    }
    if (cp.graphDigest !== expectedGraphDigest) {
      return {
        valid: false,
        reason: `graph_digest_mismatch at step ${cp.stepIndex}: expected ${expectedGraphDigest}, got ${cp.graphDigest}`,
      };
    }
    if (cp.stepIndex !== lastStep + 1) {
      return {
        valid: false,
        reason: `non_monotonic_step_index at index ${i}: expected ${lastStep + 1}, got ${cp.stepIndex}`,
      };
    }
    if (cp.prevCheckpointDigest !== expectedPrev) {
      return {
        valid: false,
        reason: `checkpoint_chain_broken at step ${cp.stepIndex}`,
      };
    }

    const { checkpointDigest: storedDigest, prevCheckpointDigest: _prev, ...body } = cp;
    const recomputed = computeCheckpointDigest(expectedPrev, body);
    if (recomputed !== storedDigest) {
      return {
        valid: false,
        reason: `checkpoint_tampered at step ${cp.stepIndex}`,
      };
    }

    expectedPrev = storedDigest;
    lastStep = cp.stepIndex;
  }

  return { valid: true };
}

/**
 * A store that lives in the process. Its checkpoints end with the process, so it
 * serves tests and runs that need no resume after a restart.
 */
export class VolatileCheckpointStore implements CheckpointStore {
  private kept: GraphCheckpoint[] = [];

  append(checkpoint: GraphCheckpoint): void {
    this.kept.push(copyCheckpoint(checkpoint));
  }

  list(): GraphCheckpoint[] {
    return this.kept.map(copyCheckpoint);
  }
}

/**
 * One command of the program of Lattice Memory on one store: the command name and
 * its request go in, the answer of the program comes out. A command that fails
 * throws. The engine starts no program itself. A deployment hands in this function,
 * such as `memoryProgram` of `AEP-Components/intent-ledger/lib/intent-knots.mjs`.
 */
export type MemoryProgram = (command: "record" | "history", request: unknown) => unknown;

export interface LatticeMemoryCheckpointStoreOptions {
  /** Id of the run. The checkpoints of one run are the history of this element. */
  runId: string;
  /** Runs one command of the program of Lattice Memory on the store of the node. */
  program: MemoryProgram;
}

/**
 * A store that persists every checkpoint as one record of Lattice Memory. The
 * record holds the checkpoint as its body, the node as a label and the path through
 * the graph as its shape. A second engine that opens the same run reads the
 * checkpoints back, also in another process.
 */
export class LatticeMemoryCheckpointStore implements CheckpointStore {
  private readonly runId: string;
  private readonly program: MemoryProgram;
  private serial = 0;

  constructor(options: LatticeMemoryCheckpointStoreOptions) {
    if (!options.runId) throw new Error("checkpoint store: runId is required");
    if (typeof options.program !== "function") throw new Error("checkpoint store: program is required");
    this.runId = options.runId;
    this.program = options.program;
  }

  append(checkpoint: GraphCheckpoint): void {
    this.serial += 1;
    const labels: Record<string, string> = {
      kind: GRAPH_CHECKPOINT_KIND,
      node_id: checkpoint.nodeId,
    };
    if (checkpoint.graphDigest) labels.graph_digest = checkpoint.graphDigest;
    if (checkpoint.checkpointDigest) labels.checkpoint_digest = checkpoint.checkpointDigest;
    if (checkpoint.stepIndex !== undefined) labels.step_index = String(checkpoint.stepIndex);

    this.program("record", {
      id: `cp-${this.runId}-${checkpoint.timestamp}-${this.serial}-${checkpoint.nodeId}`,
      element_id: this.runId,
      domain: GRAPH_CHECKPOINT_DOMAIN,
      result: "accepted",
      timestamp: checkpoint.timestamp,
      shape: {
        kind: GRAPH_CHECKPOINT_KIND,
        node_id: checkpoint.nodeId,
        history: checkpoint.context.history,
      },
      labels,
      body: copyCheckpoint(checkpoint),
    });
  }

  /**
   * Every kept checkpoint of the run. The program answers a history request with one
   * page of records and the place of the next page, so a run of any length is read
   * in answers of a bounded size. An answer that is no page throws: a list that
   * silently ended early would resume a run from the wrong place.
   */
  list(): GraphCheckpoint[] {
    const kept: GraphCheckpoint[] = [];
    let after: string | null = null;
    for (;;) {
      const request: Record<string, unknown> = {
        domain: GRAPH_CHECKPOINT_DOMAIN,
        element_id: this.runId,
        limit: CHECKPOINT_PAGE_RECORDS,
      };
      if (after !== null) request.after = after;
      const page = this.program("history", request);
      if (!isRecord(page) || !Array.isArray(page.records)) {
        throw new Error("checkpoint store: the history answer is no page of records");
      }
      for (const record of page.records) {
        if (!isRecord(record)) continue;
        const labels = isRecord(record.labels) ? record.labels : null;
        const isDeclaredCheckpoint = labels?.kind === GRAPH_CHECKPOINT_KIND;
        const body = record.body;
        if (!isCheckpoint(body)) {
          if (isDeclaredCheckpoint) {
            throw new Error("checkpoint store: corrupt or malformed checkpoint record body");
          }
          continue;
        }
        kept.push(copyCheckpoint(body));
      }
      if (page.next === null || page.next === undefined) {
        validateMonotonicChainedCheckpoints(kept);
        return kept;
      }
      if (typeof page.next !== "string" || page.next === after) {
        throw new Error("checkpoint store: the history answer names no next page");
      }
      after = page.next;
    }
  }
}

/** Records one history request asks for. The program also bounds the bytes of a page. */
export const CHECKPOINT_PAGE_RECORDS = 500;

function validateMonotonicChainedCheckpoints(kept: GraphCheckpoint[]): void {
  const anyChained = kept.some(
    (cp) =>
      cp.stepIndex !== undefined ||
      cp.checkpointDigest !== undefined ||
      cp.prevCheckpointDigest !== undefined,
  );
  if (!anyChained) return;
  let lastStep = 0;
  let prevDigest = GENESIS_CHECKPOINT_DIGEST;
  for (let i = 0; i < kept.length; i += 1) {
    const cp = kept[i]!;
    if (
      cp.stepIndex === undefined ||
      cp.checkpointDigest === undefined ||
      cp.prevCheckpointDigest === undefined
    ) {
      throw new Error(`checkpoint_chain_broken: missing integrity fields at index ${i}`);
    }
    if (cp.stepIndex !== lastStep + 1) {
      throw new Error(
        `checkpoint_chain_broken: expected stepIndex ${lastStep + 1}, got ${cp.stepIndex}`,
      );
    }
    if (cp.prevCheckpointDigest !== prevDigest) {
      throw new Error(
        `checkpoint_chain_broken: prevCheckpointDigest mismatch at step ${cp.stepIndex}`,
      );
    }
    const { checkpointDigest: storedDigest, prevCheckpointDigest: _prev, ...body } = cp;
    const recomputed = computeCheckpointDigest(prevDigest, body);
    if (recomputed !== storedDigest) {
      throw new Error(`checkpoint_tampered: digest mismatch at step ${cp.stepIndex}`);
    }
    lastStep = cp.stepIndex;
    prevDigest = storedDigest;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isCheckpoint(value: unknown): value is GraphCheckpoint {
  if (!isRecord(value)) return false;
  const context = value.context;
  return (
    typeof value.nodeId === "string" &&
    typeof value.timestamp === "number" &&
    isRecord(value.vectorClock) &&
    isRecord(context) &&
    isRecord(context.input) &&
    isRecord(context.variables) &&
    Array.isArray(context.history)
  );
}

export function copyCheckpoint(checkpoint: GraphCheckpoint): GraphCheckpoint {
  return structuredClone(checkpoint);
}
