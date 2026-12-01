// GAP Policy & Covenant evaluator adapter for AEP 2.9 GraphEngine decision nodes.
// Bridges decision routing directly to AEP-Components/policy-engine and AEP-Components/covenant.
import { evaluateCovenant } from "../../../covenant/lib/evaluator.js";
import type { CovenantSpec } from "../../../covenant/lib/types.js";
import type { PolicyEvaluator as PolicyEngineEvaluator } from "../../../policy-engine/lib/policy/evaluator.js";
import type { AgentAction } from "../../../policy-engine/lib/policy/types.js";
import type { Session } from "../../../session/lib/session.js";
import type { GraphContext, GraphNode, PolicyEvaluator } from "../graph/types.js";

export interface GAPPolicyEvaluatorOptions {
  /** Optional AEP PolicyEvaluator instance from AEP-Components/policy-engine. */
  policyEngine?: PolicyEngineEvaluator;
  /** Active Session required when policyEngine is configured. */
  session?: Session;
  /** Optional CovenantSpec from AEP-Components/covenant. */
  covenant?: CovenantSpec;
  /** Optional mapping from policy decision ("allow" | "deny" | "gate" | "warn") to branch key. */
  branchMapping?: Partial<Record<"allow" | "deny" | "gate" | "warn", string>>;
  /** Optional builder turning (node, context) into an AgentAction for policy-engine. */
  buildAction?: (node: GraphNode, context: GraphContext) => AgentAction;
}

/**
 * Creates a GraphEngine PolicyEvaluator backed by AEP PolicyEvaluator and/or CovenantSpec.
 * Any hard denial routes to the mapped deny branch (or "reject" / "deny"); missing both
 * evaluators returns null so GraphEngine DENY-on-miss decision logic refuses execution.
 */
export function createGAPPolicyEvaluator(options: GAPPolicyEvaluatorOptions = {}): PolicyEvaluator {
  const mapAllow = options.branchMapping?.allow ?? "approve";
  const mapDeny = options.branchMapping?.deny ?? "reject";
  const mapGate = options.branchMapping?.gate ?? "gate";
  const mapWarn = options.branchMapping?.warn ?? "warn";

  return async (node: GraphNode, context: GraphContext): Promise<string | null> => {
    if (!options.policyEngine && !options.covenant) {
      return null;
    }

    const action: AgentAction = options.buildAction
      ? options.buildAction(node, context)
      : {
          tool: node.actionPath ?? `graph.decision.${node.id}`,
          input: { ...context.input, ...context.variables },
          agentId: node.agentId ?? "graph-engine",
          timestamp: new Date(),
        };

    if (options.covenant) {
      const cov = evaluateCovenant(options.covenant, {
        action: action.tool,
        input: action.input,
      });
      if (!cov.allowed) {
        return selectBranch(node, [mapDeny, "deny", "reject"]);
      }
      if (cov.softWarning) {
        const warnKey = selectBranch(node, [mapWarn, "warn", mapAllow, "allow", "approve"]);
        if (warnKey) return warnKey;
      }
    }

    if (options.policyEngine) {
      if (!options.session) {
        return selectBranch(node, [mapDeny, "deny", "reject"]);
      }
      const verdict = options.policyEngine.evaluate(action, options.session);
      const decision = verdict.decision;
      if (decision === "allow") {
        return selectBranch(node, [mapAllow, "allow", "approve"]);
      }
      if (decision === "gate") {
        return selectBranch(node, [mapGate, "gate", mapDeny, "deny", "reject"]);
      }
      return selectBranch(node, [mapDeny, "deny", "reject"]);
    }

    return selectBranch(node, [mapAllow, "allow", "approve"]);
  };
}

function selectBranch(node: GraphNode, candidates: string[]): string | null {
  if (!node.branches) return candidates[0] ?? null;
  for (const key of candidates) {
    if (Object.prototype.hasOwnProperty.call(node.branches, key)) {
      return key;
    }
  }
  return candidates[0] ?? null;
}
