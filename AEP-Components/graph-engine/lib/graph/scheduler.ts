// Bounded-concurrency parallel frontier scheduler, join barriers and deterministic
// branch context/vector-clock merge for AEP 2.9 GraphEngine.
import { canonicalJson } from "./checkpoint-store.js";
import type { BranchMergeStrategy, GraphNode } from "./types.js";

/** Maps each target node id to its sorted unique predecessor node ids. */
export function computeIncoming(nodes: Map<string, GraphNode>): Map<string, string[]> {
  const incoming = new Map<string, Set<string>>();
  for (const [fromId, node] of nodes) {
    const targets = new Set<string>(node.next);
    if (node.branches) {
      for (const target of Object.values(node.branches)) targets.add(target);
    }
    if (node.escalationNodeId) targets.add(node.escalationNodeId);
    if (node.loop?.exitTarget) targets.add(node.loop.exitTarget);

    for (const target of targets) {
      let preds = incoming.get(target);
      if (!preds) {
        preds = new Set<string>();
        incoming.set(target, preds);
      }
      preds.add(fromId);
    }
  }

  const result = new Map<string, string[]>();
  for (const [target, set] of incoming) {
    result.set(target, Array.from(set).sort());
  }
  return result;
}

/** Evaluates whether a join barrier node is ready to execute. */
export function isJoinSatisfied(
  joinNode: GraphNode,
  expectedPredecessors: string[],
  arrived: Set<string>,
): boolean {
  const arrivedValid = expectedPredecessors.filter((p) => arrived.has(p)).length;
  const mode = joinNode.joinMode ?? "all";
  switch (mode) {
    case "any":
      return arrivedValid >= 1;
    case "quorum": {
      const need = joinNode.quorumCount ?? 1;
      return need >= 1 && arrivedValid >= need;
    }
    case "all":
    default:
      return expectedPredecessors.length > 0 && arrivedValid === expectedPredecessors.length;
  }
}

/** Extracts keys added or modified by an isolated branch relative to its base snapshot. */
export function diffVariables(
  before: Record<string, unknown>,
  after: Record<string, unknown>,
): Record<string, unknown> {
  const delta: Record<string, unknown> = {};
  for (const key of Object.keys(after)) {
    const nextVal = after[key];
    if (!Object.prototype.hasOwnProperty.call(before, key)) {
      delta[key] = structuredClone(nextVal);
    } else if (canonicalJson(before[key]) !== canonicalJson(nextVal)) {
      delta[key] = structuredClone(nextVal);
    }
  }
  return delta;
}

export type BranchMergeResult =
  | { ok: true; variables: Record<string, unknown> }
  | { ok: false; error: string };

/**
 * Deterministic variable merge across parallel sibling branches at a join barrier.
 * Default strategy `strict_no_conflict` refuses conflicting writes to the same key.
 */
export function mergeBranchVariables(
  baseVariables: Record<string, unknown>,
  branchDeltas: Array<[string, Record<string, unknown>]>,
  strategy: BranchMergeStrategy = "strict_no_conflict",
): BranchMergeResult {
  const sorted = branchDeltas.slice().sort(([a], [b]) => a.localeCompare(b));
  const merged: Record<string, unknown> = structuredClone(baseVariables);

  if (strategy === "namespace_by_branch") {
    for (const [branchId, delta] of sorted) {
      for (const [key, value] of Object.entries(delta)) {
        merged[`${branchId}.${key}`] = structuredClone(value);
      }
    }
    return { ok: true, variables: merged };
  }

  if (strategy === "last_write_deterministic_id") {
    for (const [, delta] of sorted) {
      for (const [key, value] of Object.entries(delta)) {
        merged[key] = structuredClone(value);
      }
    }
    return { ok: true, variables: merged };
  }

  // strict_no_conflict: DENY on conflicting sibling modifications to the same key.
  const owners = new Map<string, string>();
  for (const [branchId, delta] of sorted) {
    for (const [key, value] of Object.entries(delta)) {
      const prevOwner = owners.get(key);
      if (prevOwner !== undefined && prevOwner !== branchId) {
        if (canonicalJson(merged[key]) !== canonicalJson(value)) {
          return {
            ok: false,
            error: `branch_variable_conflict: key '${key}' modified by '${prevOwner}' and '${branchId}'`,
          };
        }
      } else {
        owners.set(key, branchId);
        merged[key] = structuredClone(value);
      }
    }
  }

  return { ok: true, variables: merged };
}

/** Element-wise maximum merge over branch vector clocks. */
export function mergeVectorClocks(clocks: Array<Record<string, number>>): Record<string, number> {
  const merged: Record<string, number> = {};
  for (const vc of clocks) {
    for (const [agent, count] of Object.entries(vc)) {
      merged[agent] = Math.max(merged[agent] ?? 0, count);
    }
  }
  return merged;
}

/**
 * Executes `items` concurrently with at most `maxConcurrency` in-flight workers,
 * preserving deterministic output order aligned with `items`.
 */
export async function runBoundedBatch<T, R>(
  items: T[],
  maxConcurrency: number,
  worker: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  if (items.length === 0) return [];
  const cap = Math.max(1, Math.min(maxConcurrency, items.length));
  const results = new Array<R>(items.length);
  let cursor = 0;

  const runners = Array.from({ length: cap }, async () => {
    for (;;) {
      const idx = cursor;
      cursor += 1;
      if (idx >= items.length) break;
      results[idx] = await worker(items[idx]!, idx);
    }
  });

  await Promise.all(runners);
  return results;
}
