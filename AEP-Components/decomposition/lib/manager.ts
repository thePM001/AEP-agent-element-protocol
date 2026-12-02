import { randomUUID } from "node:crypto";
import { posix as pathPosix } from "node:path";
import type {
  TaskNode,
  TaskScope,
  TaskTree,
  CompletionGate,
  CompletionCriterion,
  DecompositionConfig,
} from "./types.js";

function normalizeScopedPath(raw: string): string | null {
  if (!raw || raw.includes("\0")) return null;
  const unified = raw.replace(/\\/g, "/");
  // Reject explicit parent-directory traversal attempts regardless of where they appear.
  const rawSegments = unified.split("/");
  if (rawSegments.includes("..")) return null;
  let norm = pathPosix.normalize(unified);
  if (norm === ".") return ".";
  if (norm.startsWith("./")) norm = norm.slice(2);
  if (norm.length > 1 && norm.endsWith("/")) norm = norm.slice(0, -1);
  if (norm === ".." || norm.startsWith("../")) return null;
  return norm;
}

function pathMatchesPattern(rawPath: string, rawPattern: string): boolean {
  if (rawPattern === "*" || rawPattern === "**") {
    return normalizeScopedPath(rawPath) !== null;
  }
  const actionPath = normalizeScopedPath(rawPath);
  if (actionPath === null) return false;

  if (rawPattern.endsWith("/**")) {
    const base = normalizeScopedPath(rawPattern.slice(0, -3));
    if (base === null) return false;
    return actionPath === base || actionPath.startsWith(base === "/" ? "/" : base + "/");
  }
  if (rawPattern.endsWith("/*")) {
    const base = normalizeScopedPath(rawPattern.slice(0, -2));
    if (base === null) return false;
    const prefix = base === "/" ? "/" : base + "/";
    if (!actionPath.startsWith(prefix)) return false;
    const rel = actionPath.slice(prefix.length);
    return rel.length > 0 && !rel.includes("/");
  }
  const exact = normalizeScopedPath(rawPattern);
  if (exact === null) return false;
  return actionPath === exact || actionPath.startsWith(exact === "/" ? "/" : exact + "/");
}

function patternWithinParent(childPattern: string, parentPattern: string): boolean {
  if (parentPattern === "*" || parentPattern === "**") {
    const stripped = childPattern.replace(/\/?\*\*?$/, "") || ".";
    return normalizeScopedPath(stripped) !== null;
  }
  if (childPattern === "*" || childPattern === "**") {
    return false;
  }
  const childIsDeep = childPattern.endsWith("/**");
  const childIsShallow = !childIsDeep && childPattern.endsWith("/*");
  const parentIsDeep = parentPattern.endsWith("/**");
  const parentIsShallow = !parentIsDeep && parentPattern.endsWith("/*");

  const childBaseRaw = childIsDeep
    ? childPattern.slice(0, -3)
    : childIsShallow
      ? childPattern.slice(0, -2)
      : childPattern;
  const parentBaseRaw = parentIsDeep
    ? parentPattern.slice(0, -3)
    : parentIsShallow
      ? parentPattern.slice(0, -2)
      : parentPattern;

  const childBase = normalizeScopedPath(childBaseRaw);
  const parentBase = normalizeScopedPath(parentBaseRaw);
  if (childBase === null || parentBase === null) return false;

  if (parentIsShallow) {
    if (childIsDeep) return false;
    if (childIsShallow) return childBase === parentBase;
    const prefix = parentBase === "/" ? "/" : parentBase + "/";
    if (!childBase.startsWith(prefix)) return false;
    const rel = childBase.slice(prefix.length);
    return rel.length > 0 && !rel.includes("/");
  }

  return childBase === parentBase || childBase.startsWith(parentBase === "/" ? "/" : parentBase + "/");
}

const DEFAULT_CONFIG: DecompositionConfig = {
  enabled: false,
  max_depth: 5,
  max_children: 10,
  scope_inheritance: "intersection",
  completion_gate: false,
  completion_criteria: [],
};

export class TaskDecompositionManager {
  private trees: Map<string, TaskTree> = new Map();
  private taskIndex: Map<string, TaskNode> = new Map();
  private config: DecompositionConfig;

  constructor(config?: Partial<DecompositionConfig>) {
    this.config = { ...DEFAULT_CONFIG, ...config };
  }

  createRoot(
    sessionId: string,
    description: string,
    scope: TaskScope
  ): TaskNode {
    const taskId = randomUUID();
    const node: TaskNode = {
      taskId,
      parentTaskId: null,
      sessionId,
      description,
      status: "active",
      scope,
      children: [],
      actionIds: [],
      createdAt: new Date().toISOString(),
      completedAt: null,
    };

    const tree: TaskTree = {
      rootTaskId: taskId,
      nodes: { [taskId]: node },
      sessionId,
    };

    this.trees.set(sessionId, tree);
    this.taskIndex.set(taskId, node);

    return node;
  }

  decompose(
    parentTaskId: string,
    subtasks: Array<{ description: string; scope: TaskScope }>
  ): TaskNode[] {
    const parent = this.taskIndex.get(parentTaskId);
    if (!parent) {
      throw new Error(`Parent task "${parentTaskId}" not found.`);
    }

    // Enforce max_children
    if (parent.children.length + subtasks.length > this.config.max_children) {
      throw new Error(
        `Max children exceeded: ${parent.children.length + subtasks.length} > ${this.config.max_children}.`
      );
    }

    // Enforce max_depth
    const depth = this.getDepth(parentTaskId);
    if (depth >= this.config.max_depth) {
      throw new Error(
        `Max decomposition depth exceeded: depth ${depth + 1} > ${this.config.max_depth}.`
      );
    }

    const tree = this.trees.get(parent.sessionId);
    if (!tree) {
      throw new Error(`Task tree for session "${parent.sessionId}" not found.`);
    }

    const created: TaskNode[] = [];

    for (const sub of subtasks) {
      const taskId = randomUUID();

      // SCOPE INTERSECTION: child scope is intersection of parent scope and declared scope
      const intersectedScope = this.intersectScope(parent.scope, sub.scope);

      const node: TaskNode = {
        taskId,
        parentTaskId,
        sessionId: parent.sessionId,
        description: sub.description,
        status: "pending",
        scope: intersectedScope,
        children: [],
        actionIds: [],
        createdAt: new Date().toISOString(),
        completedAt: null,
      };

      parent.children.push(taskId);
      tree.nodes[taskId] = node;
      this.taskIndex.set(taskId, node);
      created.push(node);
    }

    return created;
  }

  assignAction(taskId: string, actionId: string, action?: { tool?: string; input?: Record<string, unknown> }): void {
    const task = this.taskIndex.get(taskId);
    if (!task) {
      throw new Error(`Task "${taskId}" not found.`);
    }
    if (action) {
      const err = this.validateActionScope(taskId, action.tool ?? "", action.input ?? {});
      if (err) throw new Error(err);
    } else {
      // Enforce action budget across this task and every ancestor subtree even when tool/input omitted.
      const budgetErr = this.checkActionBudgetHierarchy(taskId);
      if (budgetErr) {
        throw new Error(budgetErr);
      }
    }
    task.actionIds.push(actionId);
  }

  /**
   * Validates whether an action is within a task's scope.
   * Returns null if allowed, or a denial reason string if outside scope.
   */
  validateActionScope(
    taskId: string,
    tool: string,
    input: Record<string, unknown>
  ): string | null {
    const task = this.taskIndex.get(taskId);
    if (!task) {
      return `Task "${taskId}" not found (DENY on miss).`;
    }
    if (
      task.status === "cancelled" ||
      task.status === "failed" ||
      task.status === "completed"
    ) {
      return `Task "${taskId}" has inactive status "${task.status}".`;
    }

    const scope = task.scope;

    // Check tool allowlist
    if (scope.allowedTools.length > 0) {
      const toolAllowed = scope.allowedTools.some((allowed) => {
        if (allowed === tool) return true;
        if (allowed === "*") return true;
        if (allowed.endsWith(":*")) {
          return tool.startsWith(allowed.slice(0, -1));
        }
        return false;
      });
      if (!toolAllowed) {
        return `Tool "${tool}" is outside task scope. Allowed: ${scope.allowedTools.join(", ")}`;
      }
    }

    // Check AEP prefix allowlist
    if (scope.allowedPrefixes.length > 0) {
      const id = input.id ?? input.elementId ?? input.target;
      if (typeof id === "string" && id.includes("-")) {
        const prefix = id.slice(0, id.indexOf("-"));
        if (!scope.allowedPrefixes.includes(prefix)) {
          return `AEP prefix "${prefix}" is outside task scope. Allowed: ${scope.allowedPrefixes.join(", ")}`;
        }
      }
    }

    // Check normalized path allowlist (refuses .. traversal and sibling-prefix escapes)
    if (scope.allowedPaths.length > 0 && input.path !== undefined) {
      const actionPath = String(input.path);
      const pathAllowed = scope.allowedPaths.some((pattern) =>
        pathMatchesPattern(actionPath, pattern),
      );
      if (!pathAllowed) {
        return `Path "${actionPath}" is outside task scope. Allowed: ${scope.allowedPaths.join(", ")}`;
      }
    }

    // Check action budget across this task and every ancestor subtree so children cannot multiply budget.
    const budgetErr = this.checkActionBudgetHierarchy(taskId);
    if (budgetErr) {
      return budgetErr;
    }

    return null;
  }

  completeTask(
    taskId: string,
    context?: {
      driftScore?: number;
      violations?: number;
      testsPassed?: boolean;
      customResults?: Record<string, boolean>;
    }
  ): CompletionGate {
    const task = this.taskIndex.get(taskId);
    if (!task) {
      throw new Error(`Task "${taskId}" not found.`);
    }

    const criteria: CompletionCriterion[] = this.config.completion_criteria.map(
      (c) => ({ ...c, met: false })
    );

    for (const criterion of criteria) {
      switch (criterion.type) {
        case "all_children_complete":
          criterion.met = task.children.every((childId) => {
            const child = this.taskIndex.get(childId);
            return child?.status === "completed";
          });
          break;

        case "no_violations":
          criterion.met = (context?.violations ?? 0) === 0;
          break;

        case "drift_below":
          if (typeof criterion.value === "number" && context?.driftScore !== undefined) {
            criterion.met = context.driftScore < criterion.value;
          }
          break;

        case "tests_pass":
          // DENY on miss: requires explicit verified testsPassed === true evidence.
          criterion.met = context?.testsPassed === true;
          break;

        case "custom": {
          // DENY on miss: requires explicit verified customResults[key] === true evidence.
          const key = typeof criterion.value === "string" ? criterion.value : "default";
          criterion.met = context?.customResults?.[key] === true;
          break;
        }
      }
    }

    const passed =
      criteria.length === 0 || criteria.every((c) => c.met);

    if (passed) {
      task.status = "completed";
      task.completedAt = new Date().toISOString();
    }

    return { taskId, criteria, passed };
  }

  getTree(sessionId: string): TaskTree | null {
    return this.trees.get(sessionId) ?? null;
  }

  getTask(taskId: string): TaskNode | null {
    return this.taskIndex.get(taskId) ?? null;
  }

  getTaskScope(taskId: string): TaskScope | null {
    const task = this.taskIndex.get(taskId);
    return task?.scope ?? null;
  }

  cancelSubtree(taskId: string): void {
    const task = this.taskIndex.get(taskId);
    if (!task) return;

    task.status = "cancelled";
    task.completedAt = new Date().toISOString();

    for (const childId of task.children) {
      this.cancelSubtree(childId);
    }
  }

  getConfig(): DecompositionConfig {
    return { ...this.config };
  }

  /**
   * Compute the intersection of parent scope and child's declared scope.
   * A child can NEVER have more access than its parent.
   */
  private intersectScope(parentScope: TaskScope, childScope: TaskScope): TaskScope {
    const allowedTools =
      childScope.allowedTools.length > 0
        ? childScope.allowedTools.filter(
            (t) =>
              parentScope.allowedTools.length === 0 ||
              parentScope.allowedTools.includes(t) ||
              parentScope.allowedTools.some((pt) => {
                if (pt === "*") return true;
                if (pt.endsWith(":*")) return t.startsWith(pt.slice(0, -1));
                return false;
              })
          )
        : [...parentScope.allowedTools];

    const allowedPrefixes =
      childScope.allowedPrefixes.length > 0
        ? childScope.allowedPrefixes.filter(
            (p) =>
              parentScope.allowedPrefixes.length === 0 ||
              parentScope.allowedPrefixes.includes(p)
          )
        : [...parentScope.allowedPrefixes];

    const allowedPaths =
      childScope.allowedPaths.length > 0
        ? childScope.allowedPaths.filter(
            (p) =>
              normalizeScopedPath(p.replace(/\/?\*\*?$/, "") || ".") !== null &&
              (parentScope.allowedPaths.length === 0 ||
                parentScope.allowedPaths.some((pp) => patternWithinParent(p, pp))),
          )
        : [...parentScope.allowedPaths];

    // An empty allow-list means "unrestricted". If the child declared entries and
    // none of them survive the intersection, the child may do nothing in that
    // dimension; leaving the list empty would widen it to unrestricted. Fail
    // closed with a zero action budget instead.
    const emptied =
      (childScope.allowedTools.length > 0 && allowedTools.length === 0) ||
      (childScope.allowedPrefixes.length > 0 && allowedPrefixes.length === 0) ||
      (childScope.allowedPaths.length > 0 && allowedPaths.length === 0);

    return {
      allowedTools,
      allowedPrefixes,
      allowedPaths,
      maxActions: emptied ? 0 : Math.min(parentScope.maxActions, childScope.maxActions),
      inheritFromParent: childScope.inheritFromParent,
    };
  }

  private countSubtreeActions(taskId: string): number {
    const node = this.taskIndex.get(taskId);
    if (!node) return 0;
    let total = node.actionIds.length;
    for (const childId of node.children) {
      total += this.countSubtreeActions(childId);
    }
    return total;
  }

  private checkActionBudgetHierarchy(taskId: string): string | null {
    let current = this.taskIndex.get(taskId);
    let isSelf = true;
    while (current) {
      const subtreeCount = this.countSubtreeActions(current.taskId);
      if (subtreeCount >= current.scope.maxActions) {
        return isSelf
          ? `Task action budget exceeded: ${subtreeCount}/${current.scope.maxActions}.`
          : `Ancestor task "${current.taskId}" action budget exceeded: ${subtreeCount}/${current.scope.maxActions}.`;
      }
      isSelf = false;
      current = current.parentTaskId ? this.taskIndex.get(current.parentTaskId) : undefined;
    }
    return null;
  }

  private getDepth(taskId: string): number {
    let depth = 0;
    let current = this.taskIndex.get(taskId);
    while (current?.parentTaskId) {
      depth++;
      current = this.taskIndex.get(current.parentTaskId);
    }
    return depth;
  }
}
// AEP 2.9 release line.
