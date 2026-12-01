// AdmitGate defaults to deny. executeNode calls admitGate before nodeExecutor.
// tickVectorClock only after allow. Local vector clock is not kernel Admit.
import { randomUUID } from "node:crypto";
import type {
  AdmitGate,
  ApprovalGate,
  CheckpointStore,
  GraphCheckpoint,
  GraphContext,
  GraphEngineOptions,
  GraphExecuteParams,
  GraphExecutionResult,
  GraphNode,
  GraphResumeParams,
  NodeExecutionResult,
  NodeExecutor,
  RetryPolicy,
} from "./types.js";
import {
  GENESIS_CHECKPOINT_DIGEST,
  VolatileCheckpointStore,
  computeCheckpointDigest,
  computeGraphDigest,
  verifyCheckpointChain,
} from "./checkpoint-store.js";
import {
  computeIncoming,
  diffVariables,
  isJoinSatisfied,
  mergeBranchVariables,
  mergeVectorClocks,
  runBoundedBatch,
} from "./scheduler.js";

const DEFAULT_MAX_STEPS = 1000;
const DEFAULT_MAX_CONCURRENCY = 8;
const DEFAULT_MAX_DETECTED_CYCLES = 1000;

interface ApprovalOutcome {
  approved: boolean;
  timedOut: boolean;
  aborted: boolean;
}

interface RunState {
  runId: string;
  graphDigest: string;
  incoming: Map<string, string[]>;
  context: GraphContext;
  history: NodeExecutionResult[];
  frontier: string[];
  waitingNodes: Set<string>;
  completedNodes: Set<string>;
  joinArrivals: Map<string, Set<string>>;
  branchDeltas: Map<string, Record<string, unknown>>;
  loopCounters: Map<string, number>;
  nonLoopVisitsSinceLoop: Set<string>;
  enforceUnboundedCycleGuard: boolean;
  stepIndex: number;
  headCheckpointDigest: string;
  approvalDecisions: Record<string, boolean>;
  maxSteps: number;
  maxConcurrency: number;
  signal?: AbortSignal | undefined;
}

export class GraphEngine {
  private nodes = new Map<string, GraphNode>();
  // The engine keeps no checkpoint itself. Every checkpoint goes to this store.
  private readonly store: CheckpointStore;
  private vectorClock: Record<string, number> = {};
  private readonly options: GraphEngineOptions;

  constructor(options: GraphEngineOptions = {}) {
    this.options = options;
    this.store = options.checkpointStore ?? new VolatileCheckpointStore();
    const agentId = options.vectorClockAgentId ?? "graph-engine";
    this.vectorClock[agentId] = 0;
  }

  addNode(node: GraphNode): void {
    this.nodes.set(node.id, {
      ...node,
      next: [...node.next],
      ...(node.branches ? { branches: { ...node.branches } } : {}),
      ...(node.retry ? { retry: { ...node.retry } } : {}),
      ...(node.loop ? { loop: { ...node.loop } } : {}),
      ...(node.metadata ? { metadata: structuredClone(node.metadata) } : {}),
    });
  }

  getNode(id: string): GraphNode | undefined {
    return this.nodes.get(id);
  }

  listNodes(): GraphNode[] {
    return Array.from(this.nodes.values());
  }

  getGraphDigest(): string {
    return computeGraphDigest(this.nodes, this.options.entryNodeId);
  }

  validate(): string[] {
    const errors: string[] = [];
    if (this.nodes.size === 0) {
      errors.push("Graph has no nodes");
    }

    if (
      this.options.maxSteps !== undefined &&
      (!Number.isInteger(this.options.maxSteps) || this.options.maxSteps < 1)
    ) {
      errors.push("maxSteps must be an integer >= 1");
    }

    if (
      this.options.maxConcurrency !== undefined &&
      (!Number.isInteger(this.options.maxConcurrency) || this.options.maxConcurrency < 1)
    ) {
      errors.push("maxConcurrency must be an integer >= 1");
    }

    const incoming = computeIncoming(this.nodes);

    for (const [id, node] of this.nodes) {
      for (const nextId of node.next) {
        if (!this.nodes.has(nextId)) {
          errors.push(`Node ${id} references missing node ${nextId}`);
        }
      }
      if (node.branches) {
        for (const [branch, target] of Object.entries(node.branches)) {
          if (!this.nodes.has(target)) {
            errors.push(`Node ${id} branch '${branch}' references missing node ${target}`);
          }
        }
      }
      if (node.defaultBranch !== undefined) {
        const hasDefault =
          node.branches !== undefined &&
          Object.prototype.hasOwnProperty.call(node.branches, node.defaultBranch);
        if (!hasDefault) {
          errors.push(`Node ${id} defaultBranch '${node.defaultBranch}' does not exist in branches`);
        }
      }
      if (node.type !== "parallel" && node.next.length > 1) {
        errors.push(`Non-parallel node ${id} cannot declare multiple next targets (${node.next.length})`);
      }
      if (node.type === "parallel" && node.next.length < 2) {
        errors.push(`Parallel node ${id} requires at least 2 next targets`);
      }
      if (node.type === "decision") {
        const branchCount = node.branches ? Object.keys(node.branches).length : 0;
        if (branchCount === 0 && node.next.length === 0) {
          errors.push(`Decision node ${id} requires at least one branch or next target`);
        }
      }
      if (node.type === "loop") {
        if (!node.loop || !Number.isInteger(node.loop.maxIterations) || node.loop.maxIterations < 1) {
          errors.push(`Loop node ${id} requires loop.maxIterations >= 1`);
        }
        if (node.loop?.exitTarget !== undefined && !this.nodes.has(node.loop.exitTarget)) {
          errors.push(`Loop node ${id} exitTarget references missing node ${node.loop.exitTarget}`);
        }
      }
      if (node.type === "wait") {
        if (node.escalationNodeId !== undefined && !this.nodes.has(node.escalationNodeId)) {
          errors.push(`Wait node ${id} escalationNodeId references missing node ${node.escalationNodeId}`);
        }
        if (node.waitTimeoutPolicy === "escalate" && !node.escalationNodeId) {
          errors.push(`Wait node ${id} with waitTimeoutPolicy 'escalate' requires escalationNodeId`);
        }
      }
      if (node.type === "join") {
        const preds = incoming.get(id) ?? [];
        if (preds.length < 2) {
          errors.push(`Join node ${id} requires at least 2 incoming edges (found ${preds.length})`);
        }
        if (node.joinMode === "quorum") {
          if (
            node.quorumCount === undefined ||
            !Number.isInteger(node.quorumCount) ||
            node.quorumCount < 1
          ) {
            errors.push(`Join node ${id} with quorum mode requires quorumCount >= 1`);
          } else if (node.quorumCount > preds.length) {
            errors.push(
              `Join node ${id} quorumCount (${node.quorumCount}) exceeds incoming edges (${preds.length})`,
            );
          }
        }
      }
    }

    const entry = this.resolveEntryNodeId();
    if (entry && !this.nodes.has(entry)) {
      errors.push(`Entry node '${entry}' does not exist`);
    }

    if (this.options.maxSteps === undefined) {
      for (const cycle of this.detectCycles()) {
        const hasLoop = cycle.some((nodeId) => this.nodes.get(nodeId)?.type === "loop");
        if (!hasLoop) {
          errors.push(`Unbounded cycle without loop node: ${cycle.join(" -> ")}`);
        }
      }
    }

    return errors;
  }

  /**
   * Enumerates elementary directed cycles using Tarjan strongly connected components
   * followed by Johnson-style bounded cycle enumeration per cyclic SCC so secondary
   * cycles sharing vertices are never missed.
   */
  detectCycles(maxCycles?: number): string[][] {
    const limit = maxCycles ?? this.options.maxDetectedCycles ?? DEFAULT_MAX_DETECTED_CYCLES;
    if (limit <= 0 || this.nodes.size === 0) return [];

    const orderedIds = Array.from(this.nodes.keys());
    const adj = new Map<string, string[]>();
    for (const id of orderedIds) {
      const node = this.nodes.get(id);
      const targets: string[] = [];
      const seen = new Set<string>();
      const pushTarget = (target: string | undefined) => {
        if (target && this.nodes.has(target) && !seen.has(target)) {
          seen.add(target);
          targets.push(target);
        }
      };
      if (node) {
        for (const next of node.next) pushTarget(next);
        if (node.branches) {
          for (const target of Object.values(node.branches)) pushTarget(target);
        }
        pushTarget(node.escalationNodeId);
        pushTarget(node.loop?.exitTarget);
      }
      adj.set(id, targets);
    }

    const indexMap = new Map<string, number>();
    const lowlink = new Map<string, number>();
    const onStack = new Set<string>();
    const stack: string[] = [];
    const sccs: string[][] = [];
    let currentIndex = 0;

    const strongConnect = (v: string) => {
      indexMap.set(v, currentIndex);
      lowlink.set(v, currentIndex);
      currentIndex += 1;
      stack.push(v);
      onStack.add(v);

      for (const w of adj.get(v) ?? []) {
        if (!indexMap.has(w)) {
          strongConnect(w);
          lowlink.set(v, Math.min(lowlink.get(v)!, lowlink.get(w)!));
        } else if (onStack.has(w)) {
          lowlink.set(v, Math.min(lowlink.get(v)!, indexMap.get(w)!));
        }
      }

      if (lowlink.get(v) === indexMap.get(v)) {
        const component: string[] = [];
        for (;;) {
          const w = stack.pop()!;
          onStack.delete(w);
          component.push(w);
          if (w === v) break;
        }
        sccs.push(component);
      }
    };

    for (const id of orderedIds) {
      if (!indexMap.has(id)) strongConnect(id);
    }

    const orderPos = new Map<string, number>();
    orderedIds.forEach((id, idx) => orderPos.set(id, idx));

    const cycles: string[][] = [];
    const sortedSccs = sccs
      .map((comp) => comp.slice().sort((a, b) => orderPos.get(a)! - orderPos.get(b)!))
      .sort((a, b) => orderPos.get(a[0]!)! - orderPos.get(b[0]!)!);

    for (const comp of sortedSccs) {
      if (cycles.length >= limit) break;
      if (comp.length === 1) {
        const only = comp[0]!;
        if ((adj.get(only) ?? []).includes(only)) {
          cycles.push([only, only]);
        }
        continue;
      }

      for (let startIdx = 0; startIdx < comp.length && cycles.length < limit; startIdx++) {
        const startNode = comp[startIdx]!;
        const allowed = new Set<string>(comp.slice(startIdx));
        const blocked = new Set<string>();
        const blockMap = new Map<string, Set<string>>();
        const path: string[] = [startNode];

        const unblock = (u: string) => {
          blocked.delete(u);
          const dependents = blockMap.get(u);
          if (dependents) {
            for (const w of dependents) {
              if (blocked.has(w)) unblock(w);
            }
            dependents.clear();
          }
        };

        const circuit = (v: string): boolean => {
          if (cycles.length >= limit) return false;
          let foundCycle = false;
          blocked.add(v);

          for (const w of adj.get(v) ?? []) {
            if (!allowed.has(w)) continue;
            if (w === startNode) {
              cycles.push([...path, startNode]);
              foundCycle = true;
              if (cycles.length >= limit) break;
            } else if (!blocked.has(w)) {
              path.push(w);
              if (circuit(w)) foundCycle = true;
              path.pop();
            }
          }

          if (foundCycle) {
            unblock(v);
          } else {
            for (const w of adj.get(v) ?? []) {
              if (!allowed.has(w)) continue;
              let set = blockMap.get(w);
              if (!set) {
                set = new Set<string>();
                blockMap.set(w, set);
              }
              set.add(v);
            }
          }
          return foundCycle;
        };

        circuit(startNode);
      }
    }

    return cycles;
  }

  getCheckpoints(): GraphCheckpoint[] {
    return this.store.list();
  }

  restoreCheckpoint(nodeId: string): GraphContext | null {
    const cp = this.store.list().reverse().find((c) => c.nodeId === nodeId);
    if (!cp) return null;
    this.vectorClock = { ...cp.vectorClock };
    return structuredClone(cp.context);
  }

  async execute(params: GraphExecuteParams = {}): Promise<GraphExecutionResult> {
    const maxSteps = params.maxSteps ?? this.options.maxSteps ?? DEFAULT_MAX_STEPS;
    if (!Number.isInteger(maxSteps) || maxSteps < 1) {
      return {
        status: "failed",
        history: [],
        context: this.emptyContext(params.input),
        checkpoints: [],
        error: "maxSteps must be an integer >= 1",
        vectorClock: { ...this.vectorClock },
      };
    }

    const maxConcurrency = params.maxConcurrency ?? this.options.maxConcurrency ?? DEFAULT_MAX_CONCURRENCY;
    if (!Number.isInteger(maxConcurrency) || maxConcurrency < 1) {
      return {
        status: "failed",
        history: [],
        context: this.emptyContext(params.input),
        checkpoints: [],
        error: "maxConcurrency must be an integer >= 1",
        vectorClock: { ...this.vectorClock },
      };
    }

    const validationErrors = this.validate();
    if (validationErrors.length > 0) {
      return {
        status: "failed",
        history: [],
        context: this.emptyContext(params.input),
        checkpoints: [],
        error: validationErrors.join("; "),
        vectorClock: { ...this.vectorClock },
      };
    }

    const entryId = params.startNodeId ?? this.resolveEntryNodeId();
    if (!entryId || !this.nodes.has(entryId)) {
      return {
        status: "failed",
        history: [],
        context: this.emptyContext(params.input),
        checkpoints: this.listKept(),
        error: `Missing node ${String(entryId)}`,
        vectorClock: { ...this.vectorClock },
      };
    }

    const runId = params.runId ?? `run-${randomUUID()}`;
    const graphDigest = this.getGraphDigest();
    const initialContext: GraphContext = params.context
      ? {
          input: structuredClone({ ...params.context.input, ...(params.input ?? {}) }),
          variables: structuredClone(params.context.variables),
          history: [...params.context.history],
        }
      : {
          input: structuredClone(params.input ?? {}),
          variables: {},
          history: [],
        };
    const state: RunState = {
      runId,
      graphDigest,
      incoming: computeIncoming(this.nodes),
      context: initialContext,
      history: [],
      frontier: [entryId],
      waitingNodes: new Set<string>(),
      completedNodes: new Set<string>(),
      joinArrivals: new Map<string, Set<string>>(),
      branchDeltas: new Map<string, Record<string, unknown>>(),
      loopCounters: new Map<string, number>(),
      nonLoopVisitsSinceLoop: new Set<string>(),
      enforceUnboundedCycleGuard: params.maxSteps === undefined && this.options.maxSteps === undefined,
      stepIndex: 0,
      headCheckpointDigest: GENESIS_CHECKPOINT_DIGEST,
      approvalDecisions: { ...(params.approvalDecisions ?? {}) },
      maxSteps,
      maxConcurrency,
      signal: params.signal,
    };

    return this.driveRun(state);
  }

  /**
   * Resumes a previously checkpointed run from the checkpoint store after verifying
   * full SHA-256 hash-chain integrity, monotonic step indices and matching graphDigest.
   */
  async resume(params: GraphResumeParams = {}): Promise<GraphExecutionResult> {
    const validationErrors = this.validate();
    if (validationErrors.length > 0) {
      return {
        status: "failed",
        history: [],
        context: this.emptyContext(),
        checkpoints: this.listKept(),
        error: validationErrors.join("; "),
        vectorClock: { ...this.vectorClock },
      };
    }

    let allCheckpoints: GraphCheckpoint[];
    try {
      allCheckpoints = this.store.list();
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      return {
        status: "failed",
        history: [],
        context: this.emptyContext(),
        checkpoints: [],
        error: `checkpoint_store_unreadable: ${detail}`,
        vectorClock: { ...this.vectorClock },
      };
    }

    const scoped = params.runId
      ? allCheckpoints.filter((cp) => cp.runId === params.runId)
      : allCheckpoints;

    const graphDigest = this.getGraphDigest();
    const check = verifyCheckpointChain(scoped, graphDigest);
    if (!check.valid) {
      return {
        status: "failed",
        history: [],
        context: this.emptyContext(),
        checkpoints: scoped,
        error: `checkpoint_verification_failed: ${check.reason}`,
        vectorClock: { ...this.vectorClock },
        graphDigest,
      };
    }

    const tip = scoped[scoped.length - 1]!;
    this.vectorClock = { ...tip.vectorClock };

    const approvals = params.approvalDecisions ?? {};
    const restoredWaiting = new Set<string>(tip.waitingNodes ?? []);
    const releasedWaits: string[] = [];
    for (const waitingId of Array.from(restoredWaiting)) {
      if (approvals[waitingId] === true) {
        restoredWaiting.delete(waitingId);
        releasedWaits.push(waitingId);
      } else if (approvals[waitingId] === false) {
        return {
          status: "failed",
          history: [],
          context: structuredClone(tip.context),
          checkpoints: scoped,
          error: `approval_denied: ${waitingId}`,
          vectorClock: { ...this.vectorClock },
          ...(tip.runId !== undefined ? { runId: tip.runId } : {}),
          graphDigest,
        };
      }
    }

    const frontierSet = new Set<string>([...releasedWaits, ...(tip.frontier ?? [])]);
    const joinArrivals = new Map<string, Set<string>>();
    for (const [joinId, arrived] of Object.entries(tip.joinArrivals ?? {})) {
      joinArrivals.set(joinId, new Set(arrived));
    }
    const branchDeltas = new Map<string, Record<string, unknown>>();
    for (const [branchId, delta] of Object.entries(tip.branchDeltas ?? {})) {
      branchDeltas.set(branchId, structuredClone(delta));
    }
    const loopCounters = new Map<string, number>();
    for (const [loopId, count] of Object.entries(tip.loopCounters ?? {})) {
      loopCounters.set(loopId, count);
    }

    // Reconstruct completed history: checkpoint stores context before current node push;
    // include the tip nodeId if it completed (not waiting).
    const restoredContext = structuredClone(tip.context);
    const completedNodes = new Set<string>(tip.completedNodes ?? []);
    if (completedNodes.has(tip.nodeId) && restoredContext.history[restoredContext.history.length - 1] !== tip.nodeId) {
      restoredContext.history.push(tip.nodeId);
    }

    const maxSteps = params.maxSteps ?? this.options.maxSteps ?? DEFAULT_MAX_STEPS;
    const maxConcurrency = params.maxConcurrency ?? this.options.maxConcurrency ?? DEFAULT_MAX_CONCURRENCY;

    const state: RunState = {
      runId: tip.runId ?? params.runId ?? `run-${randomUUID()}`,
      graphDigest,
      incoming: computeIncoming(this.nodes),
      context: restoredContext,
      history: [],
      frontier: Array.from(frontierSet),
      waitingNodes: restoredWaiting,
      completedNodes,
      joinArrivals,
      branchDeltas,
      loopCounters,
      nonLoopVisitsSinceLoop: new Set<string>(),
      enforceUnboundedCycleGuard: params.maxSteps === undefined && this.options.maxSteps === undefined,
      stepIndex: tip.stepIndex ?? scoped.length,
      headCheckpointDigest: tip.checkpointDigest ?? GENESIS_CHECKPOINT_DIGEST,
      approvalDecisions: { ...approvals },
      maxSteps,
      maxConcurrency,
      signal: params.signal,
    };

    return this.driveRun(state);
  }

  private async driveRun(state: RunState): Promise<GraphExecutionResult> {
    let stepsExecutedThisCall = 0;

    while (state.frontier.length > 0) {
      if (state.signal?.aborted) {
        return this.buildResult("failed", state, "execution_aborted");
      }

      if (stepsExecutedThisCall >= state.maxSteps) {
        return this.buildResult("failed", state, "max_steps_exceeded");
      }

      const readyNow: string[] = [];
      const deferredJoins: string[] = [];

      for (const nodeId of state.frontier) {
        const node = this.nodes.get(nodeId);
        if (!node) {
          return this.buildResult("failed", state, `Missing node ${nodeId}`);
        }
        if (node.type === "join") {
          const preds = state.incoming.get(nodeId) ?? [];
          const arrived = state.joinArrivals.get(nodeId) ?? new Set<string>();
          if (isJoinSatisfied(node, preds, arrived)) {
            readyNow.push(nodeId);
          } else {
            deferredJoins.push(nodeId);
          }
        } else {
          readyNow.push(nodeId);
        }
      }

      if (readyNow.length === 0) {
        if (state.waitingNodes.size > 0) {
          state.frontier = deferredJoins;
          return this.buildResult("waiting", state);
        }
        return this.buildResult(
          "failed",
          state,
          `join_deadlock: unsatisfied joins ${deferredJoins.join(",")}`,
        );
      }

      const batch = readyNow.slice(0, state.maxConcurrency);
      const restReady = readyNow.slice(state.maxConcurrency);
      state.frontier = [...restReady, ...deferredJoins];

      if (batch.length === 1) {
        const nodeId = batch[0]!;
        const node = this.nodes.get(nodeId)!;

        // Loop bound handling before step execution.
        let loopIteration = 0;
        if (node.type === "loop") {
          state.nonLoopVisitsSinceLoop.clear();
          const count = (state.loopCounters.get(node.id) ?? 0) + 1;
          const max = node.loop?.maxIterations ?? 1;
          if (count > max) {
            if (node.loop?.onBoundExceeded === "fail") {
              state.history.push({
                nodeId: node.id,
                type: node.type,
                status: "failed",
                attempts: 0,
                error: "loop_bound_exceeded",
              });
              return this.buildResult("failed", state, "loop_bound_exceeded");
            }
            state.history.push({
              nodeId: node.id,
              type: node.type,
              status: "skipped",
              attempts: 0,
              error: `Loop bound exceeded (${max})`,
            });
            if (node.loop?.exitTarget) {
              this.enqueueUnique(state.frontier, node.loop.exitTarget);
              continue;
            }
            break;
          }
          loopIteration = count;
          state.loopCounters.set(node.id, count);
        } else if (state.enforceUnboundedCycleGuard) {
          if (state.nonLoopVisitsSinceLoop.has(node.id)) {
            return this.buildResult("failed", state, `Unbounded cycle detected at node ${node.id}`);
          }
          state.nonLoopVisitsSinceLoop.add(node.id);
        }

        // Merge accumulated branch variable deltas before executing a join node.
        if (node.type === "join") {
          const preds = state.incoming.get(node.id) ?? [];
          const deltas: Array<[string, Record<string, unknown>]> = [];
          for (const pred of preds) {
            const d = state.branchDeltas.get(pred);
            if (d && Object.keys(d).length > 0) deltas.push([pred, d]);
          }
          const merged = mergeBranchVariables(
            state.context.variables,
            deltas,
            node.mergeStrategy ?? "strict_no_conflict",
          );
          if (!merged.ok) {
            state.history.push({
              nodeId: node.id,
              type: node.type,
              status: "failed",
              attempts: 0,
              error: merged.error,
            });
            return this.buildResult("failed", state, merged.error);
          }
          state.context.variables = merged.variables;
        }

        stepsExecutedThisCall += 1;
        const beforeVars = structuredClone(state.context.variables);
        const result = await this.executeNode(node, state.context, state.signal, state.approvalDecisions);
        const varDelta = diffVariables(beforeVars, state.context.variables);
        state.history.push(result);

        if (this.options.afterNode) {
          await this.options.afterNode(result, state.context);
        }

        if (result.error === "admit_denied" || result.error === "execution_aborted") {
          return this.buildResult("failed", state, result.error);
        }

        if (result.status === "failed") {
          state.context.history.push(node.id);
          return this.buildResult("failed", state, result.error ?? `Node ${node.id} failed`);
        }

        if (result.status === "waiting") {
          state.waitingNodes.add(node.id);
          const persistErr = this.persistChainedCheckpoint(state, node.id, result);
          state.context.history.push(node.id);
          if (persistErr) return this.buildResult("failed", state, persistErr);
          if (state.frontier.length === 0) {
            return this.buildResult("waiting", state, result.error);
          }
          continue;
        }

        // Completed node: compute next targets.
        let nextTargets = result.next ?? node.next;
        if (node.type === "loop" && node.loop?.exitCondition) {
          const shouldExit = await node.loop.exitCondition(state.context, loopIteration);
          if (shouldExit) {
            nextTargets = node.loop.exitTarget ? [node.loop.exitTarget] : [];
          }
        }

        state.completedNodes.add(node.id);
        this.recordOutgoingTransitions(state, node.id, nextTargets, varDelta);

        const persistErr = this.persistChainedCheckpoint(state, node.id, result);
        state.context.history.push(node.id);
        if (persistErr) return this.buildResult("failed", state, persistErr);
      } else {
        // Bounded concurrent parallel batch execution with isolated contexts.
        const batchController = new AbortController();
        const onOuterAbort = () => batchController.abort();
        if (state.signal) {
          if (state.signal.aborted) batchController.abort();
          else state.signal.addEventListener("abort", onOuterAbort, { once: true });
        }

        const failFast = batch.some((id) => (this.nodes.get(id)?.onBranchFailure ?? "fail_fast") === "fail_fast");
        const baseClock = { ...this.vectorClock };
        const baseContext = structuredClone(state.context);

        try {
          const branchOutcomes = await runBoundedBatch(batch, state.maxConcurrency, async (nodeId) => {
            const node = this.nodes.get(nodeId)!;
            const branchCtx = structuredClone(baseContext);
            const branchVarsBefore = structuredClone(branchCtx.variables);
            const res = await this.executeNodeIsolated(
              node,
              branchCtx,
              baseClock,
              batchController.signal,
              state.approvalDecisions,
            );
            if (failFast && res.result.status === "failed") {
              batchController.abort();
            }
            const delta = diffVariables(branchVarsBefore, branchCtx.variables);
            return { node, result: res.result, clock: res.clock, delta, branchCtx };
          });

          // Apply branch outcomes deterministically sorted by node id.
          const sortedOutcomes = branchOutcomes.slice().sort((a, b) => a.node.id.localeCompare(b.node.id));
          this.vectorClock = mergeVectorClocks([this.vectorClock, ...sortedOutcomes.map((o) => o.clock)]);

          let firstFailure: string | undefined;
          let waitingError: string | undefined;

          for (const item of sortedOutcomes) {
            stepsExecutedThisCall += 1;
            state.history.push(item.result);
            if (this.options.afterNode) {
              await this.options.afterNode(item.result, item.branchCtx);
            }

            if (item.result.status === "failed") {
              if (!firstFailure) firstFailure = item.result.error ?? `Node ${item.node.id} failed`;
              continue;
            }

            if (item.result.status === "waiting") {
              state.waitingNodes.add(item.node.id);
              if (!waitingError && item.result.error) waitingError = item.result.error;
              const persistErr = this.persistChainedCheckpoint(state, item.node.id, item.result);
              if (persistErr) return this.buildResult("failed", state, persistErr);
              continue;
            }

            // Completed sibling branch.
            const nextTargets = item.result.next ?? item.node.next;
            state.completedNodes.add(item.node.id);
            this.recordOutgoingTransitions(state, item.node.id, nextTargets, item.delta);
            // Only apply directly to context.variables if branch does NOT feed a join node.
            const feedsJoin = nextTargets.some((t) => this.nodes.get(t)?.type === "join");
            if (!feedsJoin) {
              Object.assign(state.context.variables, item.delta);
            }

            const persistErr = this.persistChainedCheckpoint(state, item.node.id, item.result);
            state.context.history.push(item.node.id);
            if (persistErr) return this.buildResult("failed", state, persistErr);
          }

          if (firstFailure) {
            return this.buildResult("failed", state, firstFailure);
          }
          if (state.waitingNodes.size > 0 && state.frontier.length === 0) {
            return this.buildResult("waiting", state, waitingError);
          }
        } finally {
          if (state.signal) {
            state.signal.removeEventListener("abort", onOuterAbort);
          }
        }
      }
    }

    if (state.waitingNodes.size > 0) {
      return this.buildResult("waiting", state);
    }

    return this.buildResult("completed", state);
  }

  private recordOutgoingTransitions(
    state: RunState,
    fromId: string,
    nextTargets: string[],
    varDelta: Record<string, unknown>,
  ): void {
    for (const targetId of nextTargets) {
      const targetNode = this.nodes.get(targetId);
      if (targetNode?.type === "join") {
        let arrived = state.joinArrivals.get(targetId);
        if (!arrived) {
          arrived = new Set<string>();
          state.joinArrivals.set(targetId, arrived);
        }
        arrived.add(fromId);
        state.branchDeltas.set(fromId, structuredClone(varDelta));
      }
      this.enqueueUnique(state.frontier, targetId);
    }
  }

  private enqueueUnique(queue: string[], id: string): void {
    if (!queue.includes(id)) queue.push(id);
  }

  private persistChainedCheckpoint(
    state: RunState,
    nodeId: string,
    result: NodeExecutionResult,
  ): string | null {
    if (!result.checkpoint) return null;
    state.stepIndex += 1;

    const serializableJoins: Record<string, string[]> = {};
    for (const [k, set] of state.joinArrivals) {
      serializableJoins[k] = Array.from(set).sort();
    }
    const serializableLoops: Record<string, number> = {};
    for (const [k, v] of state.loopCounters) {
      serializableLoops[k] = v;
    }
    const serializableDeltas: Record<string, Record<string, unknown>> = {};
    for (const [k, v] of state.branchDeltas) {
      serializableDeltas[k] = structuredClone(v);
    }

    const baseCp: Omit<GraphCheckpoint, "checkpointDigest" | "prevCheckpointDigest"> = {
      nodeId,
      timestamp: result.checkpoint.timestamp,
      context: structuredClone(state.context),
      vectorClock: { ...this.vectorClock },
      runId: state.runId,
      stepIndex: state.stepIndex,
      graphDigest: state.graphDigest,
      frontier: [...state.frontier].sort(),
      waitingNodes: Array.from(state.waitingNodes).sort(),
      completedNodes: Array.from(state.completedNodes).sort(),
      joinArrivals: serializableJoins,
      loopCounters: serializableLoops,
      branchDeltas: serializableDeltas,
    };

    const digest = computeCheckpointDigest(state.headCheckpointDigest, baseCp);
    const fullCp: GraphCheckpoint = {
      ...baseCp,
      prevCheckpointDigest: state.headCheckpointDigest,
      checkpointDigest: digest,
    };
    result.checkpoint = fullCp;

    try {
      this.store.append(fullCp);
      state.headCheckpointDigest = digest;
      return null;
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      return `checkpoint_not_persisted: ${detail}`;
    }
  }

  private buildResult(
    status: "completed" | "waiting" | "failed",
    state: RunState,
    error?: string,
  ): GraphExecutionResult {
    return {
      status,
      history: state.history,
      context: state.context,
      checkpoints: this.listKept(),
      ...(error ? { error } : {}),
      vectorClock: { ...this.vectorClock },
      runId: state.runId,
      graphDigest: state.graphDigest,
    };
  }

  private async executeNodeIsolated(
    node: GraphNode,
    context: GraphContext,
    baseClock: Record<string, number>,
    signal: AbortSignal,
    approvalDecisions: Record<string, boolean>,
  ): Promise<{ result: NodeExecutionResult; clock: Record<string, number> }> {
    const localClock = { ...baseClock };
    const agentId = this.options.vectorClockAgentId ?? "graph-engine";
    const tickLocal = () => {
      localClock[agentId] = (localClock[agentId] ?? 0) + 1;
    };
    const result = await this.executeNodeWithClock(
      node,
      context,
      signal,
      approvalDecisions,
      tickLocal,
      () => ({ ...localClock }),
    );
    return { result, clock: localClock };
  }

  private async executeNode(
    node: GraphNode,
    context: GraphContext,
    signal?: AbortSignal,
    approvalDecisions: Record<string, boolean> = {},
  ): Promise<NodeExecutionResult> {
    return this.executeNodeWithClock(
      node,
      context,
      signal,
      approvalDecisions,
      () => this.tickVectorClock(),
      () => ({ ...this.vectorClock }),
    );
  }

  private async executeNodeWithClock(
    node: GraphNode,
    context: GraphContext,
    signal: AbortSignal | undefined,
    approvalDecisions: Record<string, boolean>,
    tickClock: () => void,
    readClock: () => Record<string, number>,
  ): Promise<NodeExecutionResult> {
    const admitGate = this.options.admitGate ?? defaultAdmitGate;
    const admitted = await admitGate(node, context);
    if (!admitted) {
      return {
        nodeId: node.id,
        type: node.type,
        status: "failed",
        attempts: 0,
        error: "admit_denied",
      };
    }

    if (this.options.beforeNode) {
      const pre = await this.options.beforeNode(node, context);
      if (!pre.allow) {
        return {
          nodeId: node.id,
          type: node.type,
          status: "failed",
          attempts: 0,
          error: pre.reason ?? "before_node_denied",
          ...(pre.metadata ? { metadata: pre.metadata } : {}),
        };
      }
    }

    if (signal?.aborted) {
      return {
        nodeId: node.id,
        type: node.type,
        status: "failed",
        attempts: 0,
        error: "execution_aborted",
      };
    }

    const executor = this.options.nodeExecutor ?? defaultNodeExecutor;
    const policyEvaluator = this.options.policyEvaluator;
    const approvalGate = this.options.approvalGate;
    const retry = node.retry ?? { maxAttempts: 1, backoff: "linear", baseDelayMs: 0 };

    if (node.type === "parallel") {
      tickClock();
      return {
        nodeId: node.id,
        type: node.type,
        status: "completed",
        output: { fanOut: [...node.next] },
        next: [...node.next],
        attempts: 1,
        checkpoint: this.makeCheckpoint(node.id, context, readClock()),
      };
    }

    if (node.type === "join" && !this.options.nodeExecutor) {
      tickClock();
      return {
        nodeId: node.id,
        type: node.type,
        status: "completed",
        output: { joined: node.id },
        next: [...node.next],
        attempts: 1,
        checkpoint: this.makeCheckpoint(node.id, context, readClock()),
      };
    }

    if (node.type === "decision" && !policyEvaluator) {
      tickClock();
      return {
        nodeId: node.id,
        type: node.type,
        status: "failed",
        attempts: 0,
        error: "policy_evaluator_missing",
      };
    }

    if (node.type === "wait" && approvalDecisions[node.id] !== true && !approvalGate) {
      tickClock();
      if (node.waitTimeoutPolicy === "fail") {
        return {
          nodeId: node.id,
          type: node.type,
          status: "failed",
          attempts: 0,
          error: "approval_gate_missing",
        };
      }
      return {
        nodeId: node.id,
        type: node.type,
        status: "waiting",
        attempts: 0,
        error: "approval_gate_missing",
        checkpoint: this.makeCheckpoint(node.id, context, readClock()),
      };
    }

    let attempts = 0;
    let lastError: string | undefined;

    while (attempts < retry.maxAttempts) {
      if (signal?.aborted) {
        return {
          nodeId: node.id,
          type: node.type,
          status: "failed",
          attempts,
          error: "execution_aborted",
        };
      }

      attempts++;
      if (attempts > 1) {
        const reAdmitted = await admitGate(node, context);
        if (!reAdmitted) {
          return {
            nodeId: node.id,
            type: node.type,
            status: "failed",
            attempts,
            error: "admit_denied",
          };
        }
      }
      try {
        if (node.type === "decision" && policyEvaluator) {
          const branch = await policyEvaluator(node, context);
          const target = resolveDecisionTarget(node, branch);
          tickClock();
          if (!target) {
            return {
              nodeId: node.id,
              type: node.type,
              status: "failed",
              attempts,
              error: `unmatched_decision_branch: ${String(branch)}`,
            };
          }
          const checkpoint = this.makeCheckpoint(node.id, context, readClock());
          return {
            nodeId: node.id,
            type: node.type,
            status: "completed",
            output: { branch, target },
            next: [target],
            attempts,
            checkpoint,
          };
        }

        if (node.type === "wait" && approvalDecisions[node.id] !== true && approvalGate) {
          const outcome = await this.waitForApproval(node, context, approvalGate, signal);
          if (outcome.aborted) {
            return {
              nodeId: node.id,
              type: node.type,
              status: "failed",
              attempts,
              error: "execution_aborted",
            };
          }
          if (outcome.timedOut) {
            const timeoutPolicy = node.waitTimeoutPolicy ?? "wait";
            tickClock();
            if (timeoutPolicy === "fail") {
              return {
                nodeId: node.id,
                type: node.type,
                status: "failed",
                attempts,
                error: "wait_timeout",
              };
            }
            if (timeoutPolicy === "escalate") {
              const target = node.escalationNodeId;
              return {
                nodeId: node.id,
                type: node.type,
                status: "completed",
                output: { escalated: true, target },
                next: target ? [target] : [],
                attempts,
                checkpoint: this.makeCheckpoint(node.id, context, readClock()),
              };
            }
            return {
              nodeId: node.id,
              type: node.type,
              status: "waiting",
              attempts,
              error: "wait_timeout",
              checkpoint: this.makeCheckpoint(node.id, context, readClock()),
            };
          }
          if (!outcome.approved) {
            tickClock();
            return {
              nodeId: node.id,
              type: node.type,
              status: "waiting",
              attempts,
              checkpoint: this.makeCheckpoint(node.id, context, readClock()),
            };
          }
        }

        const output = await executor(node, context);
        tickClock();
        return {
          nodeId: node.id,
          type: node.type,
          status: "completed",
          output,
          attempts,
          checkpoint: this.makeCheckpoint(node.id, context, readClock()),
        };
      } catch (err) {
        if (signal?.aborted) {
          return {
            nodeId: node.id,
            type: node.type,
            status: "failed",
            attempts,
            error: "execution_aborted",
          };
        }
        lastError = err instanceof Error ? err.message : String(err);

        // Governed recovery hook for soft violations before blind retry.
        if (this.options.onNodeViolation) {
          const recovered = await this.options.onNodeViolation(node, lastError, context);
          if (recovered.recovered) {
            tickClock();
            return {
              nodeId: node.id,
              type: node.type,
              status: "completed",
              output: recovered.output,
              attempts,
              checkpoint: this.makeCheckpoint(node.id, context, readClock()),
              metadata: { recovered: true },
            };
          }
        }

        if (attempts < retry.maxAttempts) {
          const abortedDuringDelay = await delay(backoffDelay(retry, attempts), signal);
          if (abortedDuringDelay) {
            return {
              nodeId: node.id,
              type: node.type,
              status: "failed",
              attempts,
              error: "execution_aborted",
            };
          }
        }
      }
    }

    tickClock();
    return {
      nodeId: node.id,
      type: node.type,
      status: "failed",
      attempts,
      error: lastError ?? "execution_failed",
    };
  }

  private async waitForApproval(
    node: GraphNode,
    context: GraphContext,
    approvalGate: ApprovalGate,
    signal?: AbortSignal,
  ): Promise<ApprovalOutcome> {
    if (signal?.aborted) {
      return { approved: false, timedOut: false, aborted: true };
    }

    const timeoutMs = node.waitTimeoutMs ?? 0;
    const racers: Promise<ApprovalOutcome>[] = [
      approvalGate(node, context).then((approved) => ({ approved, timedOut: false, aborted: false })),
    ];

    let timer: ReturnType<typeof setTimeout> | undefined;
    let onAbort: (() => void) | undefined;

    if (timeoutMs > 0) {
      racers.push(
        new Promise<ApprovalOutcome>((resolve) => {
          timer = setTimeout(() => {
            timer = undefined;
            resolve({ approved: false, timedOut: true, aborted: false });
          }, timeoutMs);
        }),
      );
    }

    if (signal) {
      racers.push(
        new Promise<ApprovalOutcome>((resolve) => {
          onAbort = () => resolve({ approved: false, timedOut: false, aborted: true });
          signal.addEventListener("abort", onAbort, { once: true });
        }),
      );
    }

    try {
      return await Promise.race(racers);
    } finally {
      if (timer !== undefined) {
        clearTimeout(timer);
      }
      if (signal && onAbort) {
        signal.removeEventListener("abort", onAbort);
      }
    }
  }

  private makeCheckpoint(
    nodeId: string,
    context: GraphContext,
    vectorClock: Record<string, number>,
  ): GraphCheckpoint {
    return {
      nodeId,
      timestamp: Date.now(),
      context: structuredClone(context),
      vectorClock: { ...vectorClock },
    };
  }

  /** The kept checkpoints for a result. A store that cannot be read gives none. */
  private listKept(): GraphCheckpoint[] {
    try {
      return this.store.list();
    } catch {
      return [];
    }
  }

  private tickVectorClock(): void {
    const agentId = this.options.vectorClockAgentId ?? "graph-engine";
    this.vectorClock[agentId] = (this.vectorClock[agentId] ?? 0) + 1;
  }

  private resolveEntryNodeId(): string | null {
    if (this.options.entryNodeId) return this.options.entryNodeId;
    if (this.nodes.has("start")) return "start";
    const first = this.nodes.keys().next();
    return first.done ? null : first.value;
  }

  private emptyContext(input?: Record<string, unknown>): GraphContext {
    return { input: structuredClone(input ?? {}), variables: {}, history: [] };
  }
}

function resolveDecisionTarget(node: GraphNode, branch: string | null): string | undefined {
  if (branch !== null && node.branches && Object.prototype.hasOwnProperty.call(node.branches, branch)) {
    return node.branches[branch];
  }
  if (
    node.defaultBranch !== undefined &&
    node.branches &&
    Object.prototype.hasOwnProperty.call(node.branches, node.defaultBranch)
  ) {
    return node.branches[node.defaultBranch];
  }
  if (node.branches && Object.prototype.hasOwnProperty.call(node.branches, "default")) {
    return node.branches["default"];
  }
  return undefined;
}

const defaultAdmitGate: AdmitGate = async () => false;

const defaultNodeExecutor: NodeExecutor = async () => {
  throw new Error("executor_not_configured");
};

function backoffDelay(policy: RetryPolicy, attempt: number): number {
  const base = policy.baseDelayMs;
  switch (policy.backoff) {
    case "exponential":
      return base * Math.pow(2, attempt - 1);
    case "fibonacci":
      return base * fib(attempt);
    case "linear":
    default:
      return base * attempt;
  }
}

function fib(n: number): number {
  if (n <= 1) return 1;
  let a = 1;
  let b = 1;
  for (let i = 2; i <= n; i++) {
    const t = a + b;
    a = b;
    b = t;
  }
  return b;
}

function delay(ms: number, signal?: AbortSignal): Promise<boolean> {
  if (signal?.aborted) return Promise.resolve(true);
  if (ms <= 0) return Promise.resolve(false);
  return new Promise((resolve) => {
    let onAbort: (() => void) | undefined;
    const timer = setTimeout(() => {
      if (signal && onAbort) signal.removeEventListener("abort", onAbort);
      resolve(false);
    }, ms);
    if (signal) {
      onAbort = () => {
        clearTimeout(timer);
        resolve(true);
      };
      signal.addEventListener("abort", onAbort, { once: true });
    }
  });
}

export function createGraphEngine(options?: GraphEngineOptions): GraphEngine {
  return new GraphEngine(options);
}
