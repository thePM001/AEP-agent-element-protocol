// Governance hooks wiring Component 05 sibling packages into AEP 2.9 GraphEngine:
// - AEP-Components/session (Session + SessionManager + KillSwitch abort enforcement)
// - AEP-Components/recovery (RecoveryEngine for soft node violations)
// - AEP-Components/decomposition (TaskDecompositionManager scope & completion gates)
import type { TaskDecompositionManager } from "../../../decomposition/lib/manager.js";
import type { RecoveryEngine } from "../../../recovery/lib/engine.js";
import type { Violation } from "../../../recovery/lib/types.js";
import type { Session } from "../../../session/lib/session.js";
import type {
  AfterNodeHook,
  BeforeNodeHook,
  GraphContext,
  GraphNode,
  NodeExecutionResult,
  NodeViolationHook,
} from "../graph/types.js";

export interface SessionKillGuardOptions {
  /** Active AEP Session instance whose status is polled before every node dispatch. */
  session: Session;
  /** Optional AbortController aborted immediately if the session terminates or is killed. */
  abortController?: AbortController;
}

/**
 * Blocks node dispatch with `session_killed` whenever the bound AEP Session is no longer active.
 */
export function createSessionKillGuard(options: SessionKillGuardOptions): BeforeNodeHook {
  return async () => {
    if (options.session.state !== "active") {
      options.abortController?.abort();
      return {
        allow: false,
        reason: "session_killed",
        metadata: { sessionId: options.session.id, sessionStatus: options.session.state },
      };
    }
    return { allow: true };
  };
}

export interface RecoveryHookOptions {
  /** RecoveryEngine instance from AEP-Components/recovery. */
  recoveryEngine: RecoveryEngine;
  /** Classifies a node execution error into a soft or hard Violation. */
  classifyViolation: (node: GraphNode, error: string, context: GraphContext) => Violation;
  /** Regenerates output given a correction prompt from RecoveryEngine. */
  regenerate: (prompt: string, node: GraphNode, context: GraphContext) => string;
  /** Re-validates regenerated output; returns null when clean or Violation when still failing. */
  validate: (output: string, node: GraphNode, context: GraphContext) => Violation | null;
}

/**
 * Hooks RecoveryEngine into GraphEngine node failures: soft violations attempt governed
 * recovery before retry while hard violations bypass recovery immediately.
 */
export function createRecoveryHook(options: RecoveryHookOptions): NodeViolationHook {
  return async (node: GraphNode, error: string, context: GraphContext) => {
    const violation = options.classifyViolation(node, error, context);
    const outcome = options.recoveryEngine.attemptRecovery(
      violation,
      (prompt) => options.regenerate(prompt, node, context),
      (output) => options.validate(output, node, context),
    );
    if (outcome.recovered) {
      return { recovered: true, output: outcome.finalOutput };
    }
    return { recovered: false };
  };
}

export interface DecompositionGuardOptions {
  /** TaskDecompositionManager instance from AEP-Components/decomposition. */
  manager: TaskDecompositionManager;
  /** Maps a graph node id to its owning task id in the decomposition tree. */
  taskIdForNode: (node: GraphNode) => string | undefined;
  /** Optional completion evidence provider evaluated when a join node completes. */
  completionContext?: (
    node: GraphNode,
    context: GraphContext,
  ) => { driftScore?: number; violations?: number; testsPassed?: boolean; customResults?: Record<string, boolean> };
}

/**
 * Enforces intersected TaskScope limits (allowedTools, allowedPaths, maxActions) before
 * node execution and task completion gates when a join node completes.
 */
export function createDecompositionGuard(options: DecompositionGuardOptions): {
  beforeNode: BeforeNodeHook;
  afterNode: AfterNodeHook;
} {
  const beforeNode: BeforeNodeHook = async (node: GraphNode, context: GraphContext) => {
    const taskId = options.taskIdForNode(node);
    if (!taskId) return { allow: true };

    const tool = node.actionPath ?? `graph.node.${node.id}`;
    const err = options.manager.validateActionScope(taskId, tool, {
      ...context.input,
      ...context.variables,
    });
    if (err !== null) {
      return {
        allow: false,
        reason: `decomposition_scope_denied: ${err}`,
        metadata: { taskId, tool },
      };
    }
    return { allow: true, metadata: { taskId } };
  };

  const afterNode: AfterNodeHook = async (result: NodeExecutionResult, context: GraphContext) => {
    if (result.status !== "completed") return;
    const taskId = options.taskIdForNode({
      id: result.nodeId,
      type: result.type,
      next: result.next ?? [],
    });
    if (!taskId) return;

    options.manager.assignAction(taskId, `${result.nodeId}:${result.attempts}`);
    if (result.type === "join") {
      const ctx = options.completionContext
        ? options.completionContext({ id: result.nodeId, type: result.type, next: [] }, context)
        : undefined;
      const gate = options.manager.completeTask(taskId, ctx);
      if (!gate.passed) {
        throw new Error(`decomposition_completion_gate_failed: task ${taskId}`);
      }
    }
  };

  return { beforeNode, afterNode };
}

/** Composes multiple BeforeNodeHooks in order with short-circuit DENY on miss. */
export function composeBeforeNodeHooks(hooks: Array<BeforeNodeHook | undefined>): BeforeNodeHook {
  const active = hooks.filter((h): h is BeforeNodeHook => typeof h === "function");
  return async (node: GraphNode, context: GraphContext) => {
    for (const hook of active) {
      const res = await hook(node, context);
      if (!res.allow) return res;
    }
    return { allow: true };
  };
}

/** Composes multiple AfterNodeHooks in order. */
export function composeAfterNodeHooks(hooks: Array<AfterNodeHook | undefined>): AfterNodeHook {
  const active = hooks.filter((h): h is AfterNodeHook => typeof h === "function");
  return async (result: NodeExecutionResult, context: GraphContext) => {
    for (const hook of active) {
      await hook(result, context);
    }
  };
}
