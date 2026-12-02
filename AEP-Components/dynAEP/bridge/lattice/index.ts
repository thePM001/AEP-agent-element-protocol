// =============================================================================
// Action Lattice protocol (AEP-Components/dynAEP/bridge/lattice/index.ts)
// In-tree Action Lattice for AEP 2.9.
//
// Each node in the lattice represents a system action with:
// - category (external_event, system_event, agent_action, output)
// - parents (partial order: what must happen first)
// - children (what may follow)
// - constraints (validation gates at event arrival time)
// - agent_permission (GAP dimension: which agents may this action)
//
// The lattice filter validates every event against its partial-order
// closure and constraints BEFORE it reaches any output renderer.
// =============================================================================

import { readFileSync, existsSync } from "fs";
import { load } from "js-yaml";

// ── Types ────────────────────────────────────────────────────────────────

export type ActionCategory =
  | "external_event"
  | "system_event"
  | "agent_action"
  | "output";

/** Config hook name -> HookRegistry registration key */
export const HOOK_NAME_ALIASES: Record<string, string> = {
  mle: "mle-validator",
  "mle-validator": "mle-validator",
  gliner2: "gliner2-validator",
  "gliner2.5-decide": "gliner2-validator",
  system1: "gliner2-validator",
  noop: "noop",
};

export type LatticeGovernanceMode =
  | "filter_all"
  | "events_only"
  | "ui_only"
  | "disabled";

/**
 * Whether lattice filtering applies to an action category under a governance mode.
 */
export function governanceAppliesToCategory(
  governance: LatticeGovernanceMode,
  category: ActionCategory,
): boolean {
  if (governance === "disabled" || governance === "ui_only") {
    return false;
  }
  if (governance === "filter_all") {
    return true;
  }
  return category === "external_event" || category === "system_event";
}

export type ConstraintType =
  | "required_field"
  | "threshold"
  | "authorization"
  | "custom";

export interface LatticeConstraint {
  type: ConstraintType;
  field?: string;
  condition?: string;
  min?: number;
  max?: number;
  description?: string;
}

export interface LatticeNode {
  id: string;
  label: string;
  category: ActionCategory;
  parents: string[];
  children: string[];
  constraints: LatticeConstraint[];
  agent_permission: string[];
  /** When true, each admitted execution consumes one token of each direct parent. */
  consume_parents?: boolean;
}

export interface LatticeConfig {
  aep_version: string;
  dynaep_version: string;
  lattice_revision: number;
  actions: Record<string, Omit<LatticeNode, "id">>;
}

/**
 * Canonical event shape. Defined ONCE here: every observer adapter
 * and every consumer imports this type. Do NOT redefine elsewhere.
 */
export interface LatticeEvent {
  /** Source identifier (e.g. "webhook:stripe", "eth:0x...") */
  source: string;
  /** Dot-delimited action path for lattice routing (e.g. "webhook:incoming") */
  action_path: string;
  /** Free-form payload carried to agents */
  payload: Record<string, unknown>;
  /** Millisecond epoch timestamp set by the bridge at ingest time */
  bridge_timestamp: number;
  /** Optional agent that originated this event (if known) */
  agent_id?: string;
}

export interface AgentInterest {
  agent_id: string;
  watch_paths: string[];
  notify: "wake" | "queue" | "log";
  max_rate?: string;
  constraints?: Record<string, unknown>;
}

export interface LatticeFilterResult {
  passed: boolean;
  action_path: string;
  matched_node: LatticeNode | null;
  constraints_passed: string[];
  constraints_failed: Array<{ constraint: LatticeConstraint; reason: string }>;
  partial_order_satisfied: boolean;
  missing_parents: string[];
  agent_permission: boolean;
  matched_interests: AgentInterest[];
  next_actions: string[];
  duration_us: number;
}

/**
 * Validation hook interface. Hooks receive the full event, lattice, and
 * matched node and return a pass/fail verdict. Used for custom constraints.
 */
export interface HookResult {
  passed: boolean;
  score: number;
  confidence: number;
  adjustments?: Record<string, unknown>;
  details?: string;
}

export interface ValidationHook {
  name: string;
  version: string;
  validate(
    event: LatticeEvent,
    lattice: ActionLattice,
    node: LatticeNode,
  ): Promise<HookResult>;
}

/**
 * Simple map-based hook registry.
 */
export class HookRegistry {
  private hooks: Map<string, ValidationHook> = new Map();

  register(hook: ValidationHook): void {
    if (this.hooks.has(hook.name)) {
      throw new Error(`HookRegistry: hook '${hook.name}' already registered (v${this.hooks.get(hook.name)!.version})`);
    }
    this.hooks.set(hook.name, hook);
  }

  get(name: string): ValidationHook | undefined {
    return this.hooks.get(name) ?? this.hooks.get(HOOK_NAME_ALIASES[name] ?? "");
  }

  has(name: string): boolean {
    return this.hooks.has(name);
  }

  unregister(name: string): boolean {
    return this.hooks.delete(name);
  }

  list(): Array<{ name: string; version: string }> {
    return Array.from(this.hooks.values()).map((h) => ({ name: h.name, version: h.version }));
  }

  get size(): number { return this.hooks.size; }
  clear(): void { this.hooks.clear(); }
}

// ── Action Lattice ───────────────────────────────────────────────────────

export class ActionLattice {
  private nodes: Map<string, LatticeNode> = new Map();
  private forwardEdges: Map<string, Set<string>> = new Map();
  private ancestorClosure: Map<string, string[]> = new Map();
  private aepVersion = "1.2";
  private dynaepVersion = "1.0";
  private latticeRevision = 1;

  constructor(config?: LatticeConfig) {
    if (config) {
      this.load(config);
    }
  }

  /** Load from parsed YAML config. Performs cycle detection and precomputes ancestor closure. */
  load(config: LatticeConfig): void {
    this.nodes.clear();
    this.forwardEdges.clear();
    this.ancestorClosure.clear();
    this.aepVersion = config.aep_version ?? "1.2";
    this.dynaepVersion = config.dynaep_version ?? "1.0";
    this.latticeRevision = config.lattice_revision ?? 1;

    for (const [id, data] of Object.entries(config.actions)) {
      const node: LatticeNode = {
        id,
        label: data.label,
        category: data.category,
        parents: [...(data.parents ?? [])],
        children: [...(data.children ?? [])],
        constraints: [...(data.constraints ?? [])],
        agent_permission: [...(data.agent_permission ?? [])],
        ...(data.consume_parents !== undefined ? { consume_parents: data.consume_parents } : {}),
      };
      this.nodes.set(id, node);

      // Build forward edges (parent -> child)
      for (const parent of node.parents) {
        if (!this.forwardEdges.has(parent)) {
          this.forwardEdges.set(parent, new Set());
        }
        this.forwardEdges.get(parent)!.add(id);
      }
    }

    // Validate references + detect cycles
    this.validate();

    // Precompute strict transitive ancestor closure (lower set minus self) for every node.
    for (const id of this.nodes.keys()) {
      const ancestors = this.lowerSet(id).filter((a) => a !== id).sort();
      this.ancestorClosure.set(id, ancestors);
    }
  }

  /** Snapshot the current lattice back to a plain LatticeConfig. */
  toConfig(): LatticeConfig {
    const actions: Record<string, Omit<LatticeNode, "id">> = {};
    for (const id of Array.from(this.nodes.keys()).sort()) {
      const node = this.nodes.get(id)!;
      const entry: Omit<LatticeNode, "id"> = {
        label: node.label,
        category: node.category,
        parents: [...node.parents],
        children: [...node.children],
        constraints: node.constraints.map((c) => ({ ...c })),
        agent_permission: [...node.agent_permission],
      };
      if (node.consume_parents !== undefined) {
        entry.consume_parents = node.consume_parents;
      }
      actions[id] = entry;
    }
    return {
      aep_version: this.aepVersion,
      dynaep_version: this.dynaepVersion,
      lattice_revision: this.latticeRevision,
      actions,
    };
  }

  /** Strict transitive ancestors (all predecessors in the DAG excluding self). */
  ancestorsOf(path: string): string[] {
    return [...(this.ancestorClosure.get(path) ?? [])];
  }

  /** Load from YAML file path */
  loadFromFile(path: string): void {
    if (!existsSync(path)) {
      throw new Error(`Lattice file not found: ${path}`);
    }
    const raw = readFileSync(path, "utf8");
    const config = load(raw) as LatticeConfig;
    this.load(config);
  }

  /** Validate parent/child references + cycle detection */
  private validate(): void {
    // Check references
    for (const [id, node] of this.nodes) {
      for (const parent of node.parents) {
        if (!this.nodes.has(parent)) {
          throw new Error(
            `Lattice validation: action '${id}' references unknown parent '${parent}'`
          );
        }
      }
      for (const child of node.children) {
        if (!this.nodes.has(child)) {
          throw new Error(
            `Lattice validation: action '${id}' references unknown child '${child}'`
          );
        }
      }
    }

    // Cycle detection via DFS with recursion stack
    const visited = new Set<string>();
    const recStack = new Set<string>();

    const detectCycle = (id: string): boolean => {
      if (recStack.has(id)) return true;
      if (visited.has(id)) return false;

      visited.add(id);
      recStack.add(id);

      const children = this.forwardEdges.get(id);
      if (children) {
        for (const child of children) {
          if (detectCycle(child)) return true;
        }
      }

      recStack.delete(id);
      return false;
    };

    for (const id of this.nodes.keys()) {
      if (!visited.has(id) && detectCycle(id)) {
        throw new Error(`Lattice validation: cycle detected involving action '${id}'`);
      }
    }
  }

  /** Get a node by action path */
  get(path: string): LatticeNode | undefined {
    return this.nodes.get(path);
  }

  /** Check if a path exists in the lattice */
  has(path: string): boolean {
    return this.nodes.has(path);
  }

  /** Get all known action paths */
  paths(): string[] {
    return Array.from(this.nodes.keys());
  }

  /** Number of nodes */
  size(): number {
    return this.nodes.size;
  }

  /** All known action paths (alias for Rego policy consumption) */
  allActions(): string[] {
    return this.paths();
  }

  /**
   * Compute parents of a given path. Used by Rego policy integration.
   */
  parentsOf(path: string): string[] {
    const node = this.nodes.get(path);
    return node ? [...node.parents] : [];
  }

  /**
   * Check if an action path is a root node (no parents).
   */
  isRoot(path: string): boolean {
    const node = this.nodes.get(path);
    return node ? node.parents.length === 0 : false;
  }

  /**
   * Upper set: all nodes reachable by following children, INCLUDING the query node.
   */
  upperSet(path: string): string[] {
    const visited = new Set<string>([path]);
    const queue = [path];
    while (queue.length > 0) {
      const current = queue.shift()!;
      const edges = this.forwardEdges.get(current);
      if (edges) {
        for (const child of edges) {
          if (!visited.has(child)) {
            visited.add(child);
            queue.push(child);
          }
        }
      }
    }
    return Array.from(visited);
  }

  /**
   * Lower set: all nodes reachable by following parents backward, INCLUDING the query node.
   */
  lowerSet(path: string): string[] {
    const visited = new Set<string>([path]);
    const queue = [path];
    while (queue.length > 0) {
      const current = queue.shift()!;
      const node = this.nodes.get(current);
      if (node) {
        for (const parent of node.parents) {
          if (!visited.has(parent)) {
            visited.add(parent);
            queue.push(parent);
          }
        }
      }
    }
    return Array.from(visited);
  }

  /** Canonical key folding check for one ancestor/parent action path. */
  isActionSatisfied(
    actionPath: string,
    satisfiedActions: Set<string>,
    agentId?: string,
    sessionId?: string,
  ): boolean {
    const pnode = this.nodes.get(actionPath);
    const systemish =
      pnode?.category === "system_event" ||
      pnode?.category === "external_event" ||
      actionPath.startsWith("system:") ||
      actionPath.startsWith("system_");
    if (systemish) {
      if (satisfiedActions.has(actionPath)) return true;
      if (sessionId && satisfiedActions.has(`ses|${sessionId}|${actionPath}`)) return true;
      if (satisfiedActions.has(`agt|system|${actionPath}`)) return true;
      return false;
    }
    const who = agentId && agentId.length > 0 ? agentId : "unbound";
    const candidates = [
      ...(sessionId ? [`ses|${sessionId}|agt|${who}|${actionPath}`] : []),
      `agt|${who}|${actionPath}`,
      ...(agentId ? [`${agentId}:${actionPath}`] : []),
    ];
    return candidates.some((key) => satisfiedActions.has(key));
  }

  /**
   * Check if the partial order is satisfied for a given action.
   * Verifies the full strict transitive ancestor closure (lower set minus self),
   * never trusting a parent whose own ancestor never ran.
   */
  partialOrderSatisfied(
    actionPath: string,
    satisfiedActions: Set<string>,
    agentId?: string,
    sessionId?: string,
  ): { satisfied: boolean; missing: string[] } {
    const node = this.nodes.get(actionPath);
    if (!node) {
      return { satisfied: false, missing: [actionPath] };
    }

    const requiredAncestors = this.ancestorClosure.get(actionPath) ?? node.parents;
    const missing: string[] = [];
    for (const ancestor of requiredAncestors) {
      if (!this.isActionSatisfied(ancestor, satisfiedActions, agentId, sessionId)) {
        missing.push(ancestor);
      }
    }

    return { satisfied: missing.length === 0, missing };
  }

  /**
   * GAP dimension: Agent A may X. No numeric rank.
   */
  agentPermission(actionPath: string, agentId?: string): boolean {
    const node = this.nodes.get(actionPath);
    if (!node) return false;
    const perms = node.agent_permission ?? [];
    if (perms.length === 0) return false;
    return perms.some((item) => {
      if (item === "*") return Boolean(agentId);
      if (item === "unbound") return !agentId;
      return item === agentId;
    });
  }

  /**
   * Evaluate all constraints for an action against event payload.
   * Custom constraints dispatch to registered hooks if provided.
   */
  evaluateConstraints(
    actionPath: string,
    payload: Record<string, unknown>,
    _hook?: ValidationHook,
  ): { passed: string[]; failed: Array<{ constraint: LatticeConstraint; reason: string }> } {
    const node = this.nodes.get(actionPath);
    if (!node) {
      return { passed: [], failed: [] };
    }

    const passed: string[] = [];
    const failed: Array<{ constraint: LatticeConstraint; reason: string }> = [];

    for (const constraint of node.constraints ?? []) {
      switch (constraint.type) {
        case "required_field": {
          if (constraint.field && payload[constraint.field] !== undefined) {
            // Check condition if specified (e.g. condition: "true" -> value must be true)
            if (constraint.condition) {
              const condCheck = this.evaluateRequiredFieldCondition(
                constraint.field,
                payload[constraint.field],
                constraint.condition,
              );
              if (condCheck.passed) {
                passed.push(constraint.field);
              } else {
                failed.push({ constraint, reason: condCheck.reason });
              }
            } else {
              passed.push(constraint.field);
            }
          } else {
            failed.push({
              constraint,
              reason: `Required field '${constraint.field}' is missing`,
            });
          }
          break;
        }
        case "threshold": {
          if (constraint.field && constraint.condition) {
            const value = payload[constraint.field];
            const result = this.evaluateThreshold(
              constraint.field,
              value,
              constraint.condition,
              constraint,
            );
            if (result.passed) {
              passed.push(constraint.field);
            } else {
              failed.push({ constraint, reason: result.reason });
            }
          } else {
            failed.push({
              constraint,
              reason: "threshold constraint missing field or condition (fail closed)",
            });
          }
          break;
        }
        case "authorization": {
          if (constraint.field && constraint.condition) {
            const value = payload[constraint.field];
            const result = this.evaluateAuthorization(
              constraint.field,
              value,
              constraint.condition,
              payload,
            );
            if (result.passed) {
              passed.push(constraint.field);
            } else {
              failed.push({ constraint, reason: result.reason });
            }
          } else {
            failed.push({
              constraint,
              reason: "authorization constraint missing field or condition (fail closed)",
            });
          }
          break;
        }
        case "custom": {
          // Deferred to LatticeFilter.filterAsync() hook dispatch.
          break;
        }
        default:
          failed.push({ constraint, reason: `Unknown constraint type '${constraint.type}' (fail closed)` });
      }
    }

    return { passed, failed };
  }

  private evaluateRequiredFieldCondition(
    field: string,
    value: unknown,
    condition: string,
  ): { passed: boolean; reason: string } {
    if (condition === "true") {
      return {
        passed: value === true,
        reason: value === true ? "" : `Field '${field}' must be true (got ${JSON.stringify(value)})`,
      };
    }
    if (condition === "non_empty") {
      const empty = value === "" || value === null || value === undefined ||
        (Array.isArray(value) && value.length === 0) ||
        (typeof value === "object" && Object.keys(value as object).length === 0);
      return {
        passed: !empty,
        reason: empty ? `Field '${field}' must be non-empty` : "",
      };
    }
    // HIGH: unknown required_field conditions fail closed (was fail-open)
    return {
      passed: false,
      reason: `Unknown required_field condition '${condition}' for '${field}' (fail closed)`,
    };
  }

  private evaluateThreshold(
    field: string,
    value: unknown,
    condition: string,
    constraint?: LatticeConstraint,
  ): { passed: boolean; reason: string } {
    if (value === undefined) {
      return { passed: false, reason: `Field '${field}' is undefined` };
    }

    if (condition === "exists") {
      return { passed: true, reason: "" };
    }
    if (condition === "defined") {
      const defined = value !== null;
      return { passed: defined, reason: defined ? "" : `Field '${field}' is null` };
    }
    if (condition.startsWith("> ")) {
      const threshold = parseFloat(condition.substring(2));
      const v = typeof value === "number" ? value : parseFloat(String(value));
      if (isNaN(v)) {
        return { passed: false, reason: `Field '${field}' is not numeric` };
      }
      return {
        passed: v > threshold,
        reason: v > threshold ? "" : `${field} (${v}) is not > ${threshold}`,
      };
    }
    if (condition.startsWith(">= ")) {
      const threshold = parseFloat(condition.substring(3));
      const v = typeof value === "number" ? value : parseFloat(String(value));
      if (isNaN(v)) {
        return { passed: false, reason: `Field '${field}' is not numeric` };
      }
      return {
        passed: v >= threshold,
        reason: v >= threshold ? "" : `${field} (${v}) is not >= ${threshold}`,
      };
    }
    if (condition.startsWith("< ")) {
      const threshold = parseFloat(condition.substring(2));
      const v = typeof value === "number" ? value : parseFloat(String(value));
      if (isNaN(v)) {
        return { passed: false, reason: `Field '${field}' is not numeric` };
      }
      return {
        passed: v < threshold,
        reason: v < threshold ? "" : `${field} (${v}) is not < ${threshold}`,
      };
    }
    if (condition.startsWith("<= ")) {
      const threshold = parseFloat(condition.substring(3));
      const v = typeof value === "number" ? value : parseFloat(String(value));
      if (isNaN(v)) {
        return { passed: false, reason: `Field '${field}' is not numeric` };
      }
      return {
        passed: v <= threshold,
        reason: v <= threshold ? "" : `${field} (${v}) is not <= ${threshold}`,
      };
    }
    if (condition === "within_range") {
      const v = typeof value === "number" ? value : parseFloat(String(value));
      if (isNaN(v)) {
        return { passed: false, reason: `Field '${field}' is not numeric` };
      }
      // Bounds must come strictly from the constraint definition, never from untrusted event payloads.
      const min = constraint?.min;
      const max = constraint?.max;
      if (min === undefined || max === undefined || !Number.isFinite(min) || !Number.isFinite(max)) {
        return {
          passed: false,
          reason: `within_range requires numeric min and max on the constraint definition for field '${field}'`,
        };
      }
      if (min > max) {
        return { passed: false, reason: `within_range invalid bounds: min (${min}) > max (${max})` };
      }
      const inRange = v >= min && v <= max;
      return {
        passed: inRange,
        reason: inRange ? "" : `${field} (${v}) is not within range ${min}-${max}`,
      };
    }
    if (condition.startsWith("between ")) {
      const match = condition.match(/between\s+(-?[\d.]+)\s+and\s+(-?[\d.]+)/);
      const minText = match?.[1];
      const maxText = match?.[2];
      if (minText !== undefined && maxText !== undefined) {
        const min = parseFloat(minText);
        const max = parseFloat(maxText);
        const v = typeof value === "number" ? value : parseFloat(String(value));
        if (isNaN(v)) {
          return { passed: false, reason: `Field '${field}' is not numeric` };
        }
        return {
          passed: v >= min && v <= max,
          reason:
            v >= min && v <= max
              ? ""
              : `${field} (${v}) is not between ${min} and ${max}`,
        };
      }
    }
    if (condition === "true") {
      return {
        passed: value === true || value === "true",
        reason: value === true || value === "true" ? "" : `${field} is not true`,
      };
    }

    return {
      passed: false,
      reason: `Unknown threshold condition '${condition}' (fail closed)`,
    };
  }

  private evaluateAuthorization(
    field: string,
    value: unknown,
    condition: string,
    payload: Record<string, unknown> = {},
  ): { passed: boolean; reason: string } {
    if (value === undefined) {
      return { passed: false, reason: `Authorization field '${field}' is missing` };
    }

    if (condition === "matches_registered") {
      // HIGH: require explicit registered set; non-empty string alone is not enough
      if (typeof value !== "string" || value.length === 0) {
        return { passed: false, reason: "Agent ID does not match any registered agent" };
      }
      const raw =
        payload.registered_agents ??
        payload.registered_agent_ids ??
        payload.registered;
      let list: string[] = [];
      if (Array.isArray(raw)) {
        list = raw.map(String);
      } else if (raw && typeof raw === "object") {
        list = Object.keys(raw as object);
      }
      if (list.length === 0) {
        return {
          passed: false,
          reason: "matches_registered requires server-registered agents (fail-closed)",
        };
      }
      const ok = list.includes(value);
      return {
        passed: ok,
        reason: ok ? "" : "Agent ID does not match any registered agent",
      };
    }

    // HIGH: unknown authorization conditions fail closed
    return {
      passed: false,
      reason: `Unknown authorization condition '${condition}' (fail closed)`,
    };
  }
}

// ── Lattice Filter ──────────────────────────────────────────────────────

export class LatticeFilter {
  private lattice: ActionLattice;
  private interests: Map<string, AgentInterest> = new Map();
  private interestTimestamps: Map<string, number[]> = new Map();
  /** Satisfied set across system and per-agent/session keys. */
  private satisfiedActions: Set<string> = new Set();
  /** Per-key satisfaction token counts for consumable parent edges. */
  private satisfactionCounts: Map<string, number> = new Map();
  private hookRegistry: HookRegistry;
  private hookName: string | null;
  private sessionId: string;
  private consumeParentsPerEvent: boolean;

  constructor(
    lattice: ActionLattice,
    hookRegistry?: HookRegistry,
    hookName?: string,
    opts?: { sessionId?: string; consumeParentsPerEvent?: boolean },
  ) {
    this.lattice = lattice;
    this.hookRegistry = hookRegistry || new HookRegistry();
    this.hookName = hookName || null;
    this.sessionId = opts?.sessionId ?? "";
    this.consumeParentsPerEvent = opts?.consumeParentsPerEvent ?? false;
  }

  /** Register an agent's interest in lattice paths */
  registerInterest(interest: AgentInterest): void {
    this.interests.set(interest.agent_id, interest);
  }

  /** Remove an agent's interest registration */
  deregisterInterest(agentId: string): void {
    this.interests.delete(agentId);
  }

  /** Canonical key for storing satisfaction of an action path. */
  private canonicalKey(actionPath: string, agentId?: string, sessionId?: string): string {
    const path = String(actionPath ?? "");
    const node = this.lattice.get(path);
    const systemish =
      node?.category === "system_event" ||
      node?.category === "external_event" ||
      path.startsWith("system:") ||
      path.startsWith("system_") ||
      agentId === "system";
    const sid = sessionId ?? this.sessionId;
    if (systemish) {
      return path;
    }
    const who = agentId && agentId.length > 0 ? agentId : "unbound";
    return sid ? `ses|${sid}|agt|${who}|${path}` : `agt|${who}|${path}`;
  }

  /**
   * Mark an action as satisfied and increment its satisfaction token count.
   */
  markSatisfied(actionPath: string, agentId?: string, sessionId?: string): void {
    const key = this.canonicalKey(actionPath, agentId, sessionId);
    this.satisfiedActions.add(key);
    this.satisfactionCounts.set(key, (this.satisfactionCounts.get(key) ?? 0) + 1);
  }

  /**
   * Consume one token from each direct parent when the child node uses per-event
   * consumption (`node.consume_parents === true` or filter `consumeParentsPerEvent`).
   */
  consumeParents(actionPath: string, agentId?: string, sessionId?: string): void {
    const node = this.lattice.get(actionPath);
    if (!node) return;
    if (!node.consume_parents && !this.consumeParentsPerEvent) return;
    const sid = sessionId ?? this.sessionId;
    const who = agentId && agentId.length > 0 ? agentId : "unbound";
    for (const parent of node.parents) {
      const pnode = this.lattice.get(parent);
      const systemish =
        pnode?.category === "system_event" ||
        pnode?.category === "external_event" ||
        parent.startsWith("system:") ||
        parent.startsWith("system_");
      const candidates = systemish
        ? [parent, ...(sid ? [`ses|${sid}|${parent}`] : []), `agt|system|${parent}`]
        : [
            ...(sid ? [`ses|${sid}|agt|${who}|${parent}`] : []),
            `agt|${who}|${parent}`,
            ...(agentId ? [`${agentId}:${parent}`] : []),
          ];
      for (const key of candidates) {
        if (this.satisfiedActions.has(key)) {
          const prev = this.satisfactionCounts.get(key) ?? 1;
          const next = prev - 1;
          if (next <= 0) {
            this.satisfactionCounts.delete(key);
            this.satisfiedActions.delete(key);
          } else {
            this.satisfactionCounts.set(key, next);
          }
          break;
        }
      }
    }
  }

  /** Export durable satisfied state for checkpoint persistence. */
  exportSatisfiedState(): { satisfied: string[]; counts: Record<string, number> } {
    const counts: Record<string, number> = {};
    for (const key of Array.from(this.satisfiedActions).sort()) {
      counts[key] = this.satisfactionCounts.get(key) ?? 1;
    }
    return { satisfied: Array.from(this.satisfiedActions).sort(), counts };
  }

  /** Restore durable satisfied state from a verified checkpoint. */
  restoreSatisfiedState(satisfied: string[], counts?: Record<string, number>): void {
    this.satisfiedActions.clear();
    this.satisfactionCounts.clear();
    for (const key of satisfied) {
      this.satisfiedActions.add(key);
      const c = counts && typeof counts[key] === "number" && counts[key] > 0 ? counts[key] : 1;
      this.satisfactionCounts.set(key, c);
    }
  }

  /** Linear-time segment glob matcher (no dynamic RegExp; ReDoS-proof). */
  pathMatchesGlob(glob: string, actionPath: string): boolean {
    if (!glob || !actionPath) return false;
    const g = glob.split(":");
    const p = actionPath.split(":");
    const m = g.length;
    const n = p.length;
    const dp: boolean[][] = Array.from({ length: m + 1 }, () => Array<boolean>(n + 1).fill(false));
    dp[0]![0] = true;
    for (let i = 1; i <= m; i++) {
      if (g[i - 1] === "**") dp[i]![0] = dp[i - 1]![0]!;
    }
    for (let i = 1; i <= m; i++) {
      for (let j = 1; j <= n; j++) {
        if (g[i - 1] === "**") {
          dp[i]![j] = dp[i - 1]![j]! || dp[i]![j - 1]!;
        } else if (g[i - 1] === "*" || g[i - 1] === p[j - 1]) {
          dp[i]![j] = dp[i - 1]![j - 1]!;
        }
      }
    }
    return dp[m]![n]!;
  }

  /** Parse rate string such as "10/min", "2/sec" or "100/hour". */
  private parseRateSpec(rate?: string): { limit: number; windowMs: number } | null {
    if (!rate) return null;
    const m = rate.trim().match(/^(\d+)\s*\/\s*(sec|min|hour)$/i);
    if (!m) return null;
    const limit = Number(m[1]);
    if (!Number.isFinite(limit) || limit <= 0) return null;
    const unit = m[2]!.toLowerCase();
    const windowMs = unit === "sec" ? 1_000 : unit === "min" ? 60_000 : 3_600_000;
    return { limit, windowMs };
  }

  /** Match registered agent interests enforcing glob, constraints and max_rate sliding window. */
  matchInterests(event: LatticeEvent, nowMs: number = Date.now()): AgentInterest[] {
    const matched: AgentInterest[] = [];
    for (const [, interest] of this.interests) {
      const pathOk = interest.watch_paths.some((wp) => this.pathMatchesGlob(wp, event.action_path));
      if (!pathOk) continue;

      if (interest.constraints) {
        let constraintOk = true;
        for (const [k, expected] of Object.entries(interest.constraints)) {
          if (k === "min_confidence" && typeof expected === "number") {
            const actual = Number(event.payload?.confidence);
            if (!Number.isFinite(actual) || actual < expected) {
              constraintOk = false;
              break;
            }
          } else if (event.payload?.[k] !== expected) {
            constraintOk = false;
            break;
          }
        }
        if (!constraintOk) continue;
      }

      const rate = this.parseRateSpec(interest.max_rate);
      if (rate) {
        const cutoff = nowMs - rate.windowMs;
        const prev = (this.interestTimestamps.get(interest.agent_id) ?? []).filter((t) => t >= cutoff);
        if (prev.length >= rate.limit) {
          this.interestTimestamps.set(interest.agent_id, prev);
          continue;
        }
        prev.push(nowMs);
        this.interestTimestamps.set(interest.agent_id, prev);
      }

      matched.push(interest);
    }
    return matched;
  }

  /** Collect-all Admit evaluation over Action Lattice walls (order-invariant). */
  admitCollectAll(event: LatticeEvent): {
    allow: boolean;
    walls: Array<{ id: string; family: string; closed: boolean; reason: string }>;
  } {
    const walls: Array<{ id: string; family: string; closed: boolean; reason: string }> = [];
    const node = this.lattice.get(event.action_path);
    walls.push({
      id: "dag.membership",
      family: "dag",
      closed: !node,
      reason: node ? "node exists" : `unknown action_path ${event.action_path}`,
    });

    if (!node) {
      walls.push({ id: "dag.parents", family: "dag", closed: false, reason: "membership wall covers miss" });
      walls.push({ id: "gap.agent_permission", family: "gap", closed: false, reason: "membership wall covers miss" });
      walls.push({ id: "dag.constraints", family: "dag", closed: false, reason: "membership wall covers miss" });
      return { allow: false, walls };
    }

    const permOk = this.lattice.agentPermission(event.action_path, event.agent_id);
    walls.push({
      id: "gap.agent_permission",
      family: "gap",
      closed: !permOk,
      reason: permOk ? "agent permission listed" : "this agent does not have permission for this action",
    });

    const orderCheck = this.lattice.partialOrderSatisfied(
      event.action_path,
      this.satisfiedActions,
      event.agent_id,
      this.sessionId,
    );
    walls.push({
      id: "dag.parents",
      family: "dag",
      closed: !orderCheck.satisfied,
      reason: orderCheck.satisfied ? "parents satisfied" : `missing parents ${orderCheck.missing.join(",")}`,
    });

    const serverPayload: Record<string, unknown> = {
      ...(event.payload || {}),
      registered_agents: Array.from(this.interests.keys()),
      registered_agent_ids: Array.from(this.interests.keys()),
    };
    delete serverPayload.registered;
    const cc = this.lattice.evaluateConstraints(event.action_path, serverPayload);
    walls.push({
      id: "dag.constraints",
      family: "dag",
      closed: cc.failed.length > 0,
      reason: cc.failed.length === 0 ? "constraints satisfied" : cc.failed.map((f) => f.reason).join("; "),
    });

    return { allow: walls.every((w) => !w.closed), walls };
  }

  /**
   * Filter a single event through the lattice.
   * On pass, automatically marks the action as satisfied.
   * Set autoMarkSatisfied=false to disable (caller must do it).
   */
  filter(
    event: LatticeEvent,
    autoMarkSatisfied: boolean = true,
    deferCustomHooks: boolean = false,
  ): LatticeFilterResult {
    const startTime = process.hrtime.bigint();

    const result: LatticeFilterResult = {
      passed: false,
      action_path: event.action_path,
      matched_node: null,
      constraints_passed: [],
      constraints_failed: [],
      partial_order_satisfied: false,
      missing_parents: [],
      agent_permission: false,
      matched_interests: [],
      next_actions: [],
      duration_us: 0,
    };

    // 1. Check lattice membership
    const node = this.lattice.get(event.action_path);
    if (!node) {
      result.constraints_failed.push({
        constraint: {
          type: "custom",
          description: "Action path not found in lattice",
        },
        reason: `Unknown action path: ${event.action_path}`,
      });
      result.duration_us = this.elapsedUs(startTime);
      return result;
    }
    result.matched_node = node;

    // 2. GAP dimension agent permission-do-what.
    result.agent_permission = this.lattice.agentPermission(event.action_path, event.agent_id);
    if (!result.agent_permission) {
      const who = event.agent_id ? event.agent_id : "unbound";
      result.constraints_failed.push({
        constraint: {
          type: "authorization",
          field: "agent_id",
          condition: "agent_permission",
          description: `GAP dimension agent_permission closed: agent '${who}' may not '${event.action_path}'`,
        },
        reason: `GAP dimension agent_permission closed: agent '${who}' may not '${event.action_path}'`,
      });
      result.duration_us = this.elapsedUs(startTime);
      return result;
    }

    // 3. Check partial order closure (per-agent if agent_id provided)
    const orderCheck = this.lattice.partialOrderSatisfied(
      event.action_path,
      this.satisfiedActions,
      event.agent_id,
      this.sessionId,
    );
    result.partial_order_satisfied = orderCheck.satisfied;
    result.missing_parents = orderCheck.missing;
    if (!orderCheck.satisfied) {
      result.constraints_failed.push({
        constraint: {
          type: "custom",
          description: "Partial order not satisfied",
        },
        reason: `Missing parent actions: ${orderCheck.missing.join(", ")}`,
      });
      result.duration_us = this.elapsedUs(startTime);
      return result;
    }

    // 4. Evaluate built-in constraints
    // Overwrite client registered_* lists with server-side interest registry only.
    const serverPayload: Record<string, unknown> = {
      ...(event.payload || {}),
      registered_agents: Array.from(this.interests.keys()),
      registered_agent_ids: Array.from(this.interests.keys()),
    };
    delete serverPayload.registered;
    const constraintCheck = this.lattice.evaluateConstraints(
      event.action_path,
      serverPayload,
    );
    result.constraints_passed = constraintCheck.passed;
    result.constraints_failed = constraintCheck.failed;
    if (constraintCheck.failed.length > 0) {
      result.duration_us = this.elapsedUs(startTime);
      return result;
    }

    // 5. Custom constraints require async hook dispatch (fail closed in sync path)
    const hasCustomConstraints = (node.constraints ?? []).some((c) => c.type === "custom");
    if (hasCustomConstraints && !deferCustomHooks) {
      const resolvedHook = this.hookName
        ? (HOOK_NAME_ALIASES[this.hookName] ?? this.hookName)
        : null;
      if (!resolvedHook || !this.hookRegistry.get(resolvedHook)) {
        result.constraints_failed.push({
          constraint: {
            type: "custom",
            description: "Custom lattice constraint requires a registered validation hook",
          },
          reason: resolvedHook
            ? `Validation hook '${this.hookName}' is not registered`
            : "lattice.hook is not configured for custom constraints",
        });
        result.duration_us = this.elapsedUs(startTime);
        return result;
      }
      result.constraints_failed.push({
        constraint: {
          type: "custom",
          description: "Custom hook evaluation requires filterAsync()",
        },
        reason: "Use LatticeFilter.filterAsync() for events with custom lattice constraints",
      });
      result.duration_us = this.elapsedUs(startTime);
      return result;
    }

    // 6. Match agent interests (glob matching)
    for (const [, interest] of this.interests) {
      for (const watchPath of interest.watch_paths) {
        if (this.pathMatchesGlob(watchPath, event.action_path)) {
          result.matched_interests.push(interest);
          break;
        }
      }
    }

    // 7. Compute next actions (children of this node)
    result.next_actions = node.children;

    // 8. Consume parent tokens (if configured) and mark as satisfied (auto) - deferred when custom hooks still pending
    if (autoMarkSatisfied && !(deferCustomHooks && hasCustomConstraints)) {
      this.consumeParents(event.action_path, event.agent_id);
      this.markSatisfied(event.action_path, event.agent_id);
    }

    // All built-in checks passed (custom hook may still be pending)
    result.passed = true;
    result.duration_us = this.elapsedUs(startTime);
    return result;
  }

  /** Async filter with hook dispatch for custom constraints */
  async filterAsync(event: LatticeEvent, autoMarkSatisfied: boolean = true): Promise<LatticeFilterResult> {
    const startTime = process.hrtime.bigint();
    const node = this.lattice.get(event.action_path);
    const hasCustomConstraints = (node?.constraints ?? []).some((c) => c.type === "custom");

    if (hasCustomConstraints) {
      const resolvedHook = this.hookName
        ? (HOOK_NAME_ALIASES[this.hookName] ?? this.hookName)
        : null;
      if (!resolvedHook || !this.hookRegistry.get(resolvedHook)) {
        const fail: LatticeFilterResult = {
          passed: false,
          action_path: event.action_path,
          matched_node: node ?? null,
          constraints_passed: [],
          constraints_failed: [{
            constraint: {
              type: "custom",
              description: "Custom lattice constraint requires a registered validation hook",
            },
            reason: resolvedHook
              ? `Validation hook '${this.hookName}' is not registered`
              : "lattice.hook is not configured for custom constraints",
          }],
          partial_order_satisfied: false,
          missing_parents: [],
          agent_permission: false,
          matched_interests: [],
          next_actions: [],
          duration_us: this.elapsedUs(startTime),
        };
        return fail;
      }
    }

    const result = this.filter(event, false, hasCustomConstraints);

    if (!result.passed) {
      result.duration_us = this.elapsedUs(startTime);
      return result;
    }

    if (hasCustomConstraints && this.hookName && result.matched_node) {
      const resolvedHook = HOOK_NAME_ALIASES[this.hookName] ?? this.hookName;
      const hook = this.hookRegistry.get(resolvedHook);
      if (hook) {
        try {
          const hookResult = await hook.validate(event, this.lattice, result.matched_node);
          if (hookResult.passed) {
            result.constraints_passed.push(
              `hook:${resolvedHook}:${hookResult.score.toFixed(2)}`,
            );
          } else {
            result.passed = false;
            result.constraints_failed.push({
              constraint: { type: "custom", description: `Hook '${resolvedHook}' rejected` },
              reason:
                hookResult.details ||
                `Hook '${resolvedHook}' score ${hookResult.score.toFixed(2)} below threshold`,
            });
          }
        } catch (err) {
          result.passed = false;
          result.constraints_failed.push({
            constraint: { type: "custom", description: `Hook '${resolvedHook}' error` },
            reason: (err as Error).message,
          });
        }
      }
    }

    if (result.passed && autoMarkSatisfied) {
      this.consumeParents(event.action_path, event.agent_id);
      this.markSatisfied(event.action_path, event.agent_id);
    }

    result.duration_us = this.elapsedUs(startTime);
    return result;
  }

  /** Filter multiple events in batch */
  filterBatch(events: LatticeEvent[], autoMarkSatisfied: boolean = true): LatticeFilterResult[] {
    return events.map((e) => this.filter(e, autoMarkSatisfied));
  }

  /** Seed the satisfied set for system startup sequence */
  seedStartupSequence(): void {
    this.markSatisfied("system:startup");
    this.markSatisfied("system:health:check");
    this.markSatisfied("system:ready");
  }

  /** Get the hook registry for external hook registration */
  getHookRegistry(): HookRegistry {
    return this.hookRegistry;
  }

  /** Get satisfied actions (for debugging / Rego policy feed) */
  getSatisfiedActions(): string[] {
    return Array.from(this.satisfiedActions);
  }

  /** Get all known lattice action paths (for Rego policy feed) */
  getAllActionPaths(): string[] {
    return this.lattice.allActions();
  }

  /** Get parent information for a path (for Rego policy feed) */
  getParents(path: string): string[] {
    return this.lattice.parentsOf(path);
  }

  /** Check if a path is a root node (for Rego policy feed) */
  isRootAction(path: string): boolean {
    return this.lattice.isRoot(path);
  }

  private elapsedUs(startTime: bigint): number {
    return Number(process.hrtime.bigint() - startTime) / 1000;
  }
}
