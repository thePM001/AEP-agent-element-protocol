// dynAEP Action Lattice & Hyperlattice projection adapter for AEP 2.9 GraphEngine.
// Live graph state belongs solely to dynAEP (Component 07). This adapter validates
// partial-order parent closure and agent permissions before node dispatch and writes
// read-only execution projections to AEP-Components/hyperlattice/lib/graph-store.mjs.
import { ActionLattice, LatticeFilter } from "../../../dynAEP/bridge/lattice/index.js";
import type { LatticeConfig, LatticeEvent } from "../../../dynAEP/bridge/lattice/index.js";
import { saveGraph, starterGraph } from "../../../hyperlattice/lib/graph-store.mjs";
import type {
  AfterNodeHook,
  BeforeNodeHook,
  GraphContext,
  GraphNode,
  NodeExecutionResult,
} from "../graph/types.js";

export interface DynAEPLatticeBridgeOptions {
  /** ActionLattice instance or raw LatticeConfig from AEP-Components/dynAEP. */
  lattice: ActionLattice | LatticeConfig;
  /** Default agent id when a node does not specify node.agentId. */
  defaultAgentId?: string;
  /** Optional AEP_DATA directory to write read-only Hyperlattice canvas projections. */
  projectionDataDir?: string;
  /** Optional clock returning Unix ms timestamps for LatticeEvent construction. */
  nowMs?: () => number;
}

export interface DynAEPLatticeBridge {
  readonly lattice: ActionLattice;
  readonly filter: LatticeFilter;
  readonly beforeNode: BeforeNodeHook;
  readonly afterNode: AfterNodeHook;
  readonly projectionNodes: () => Array<{ id: string; status: string; type: string }>;
}

export function createDynAEPLatticeBridge(options: DynAEPLatticeBridgeOptions): DynAEPLatticeBridge {
  const lattice =
    options.lattice instanceof ActionLattice ? options.lattice : new ActionLattice(options.lattice);
  const filter = new LatticeFilter(lattice);
  const defaultAgentId = options.defaultAgentId ?? "graph-engine";
  const nowMs = options.nowMs ?? (() => Date.now());
  const nodeStates = new Map<string, { id: string; status: string; type: string }>();

  const beforeNode: BeforeNodeHook = async (node: GraphNode, context: GraphContext) => {
    const actionPath = node.actionPath;
    if (!actionPath) {
      return { allow: true };
    }

    const event: LatticeEvent = {
      source: "graph-engine",
      action_path: actionPath,
      agent_id: node.agentId ?? defaultAgentId,
      payload: {
        nodeId: node.id,
        nodeType: node.type,
        input: context.input,
        variables: context.variables,
      },
      bridge_timestamp: nowMs(),
    };

    const res = filter.filter(event, true);
    if (!res.passed) {
      const reasons: string[] = [];
      if (!res.agent_permission) reasons.push(`agent '${event.agent_id}' not permitted`);
      if (!res.partial_order_satisfied && res.missing_parents.length > 0) {
        reasons.push(`missing parents: ${res.missing_parents.join(",")}`);
      }
      for (const fail of res.constraints_failed) {
        reasons.push(fail.reason);
      }
      return {
        allow: false,
        reason: `dynaep_lattice_denied: ${reasons.join("; ") || "action not permitted"}`,
        metadata: {
          missingParents: res.missing_parents,
          agentPermission: res.agent_permission,
          actionPath,
        },
      };
    }

    return { allow: true, metadata: { actionPath } };
  };

  const afterNode: AfterNodeHook = async (result: NodeExecutionResult) => {
    nodeStates.set(result.nodeId, {
      id: result.nodeId,
      status: result.status,
      type: result.type,
    });

    if (options.projectionDataDir) {
      const base = starterGraph() as {
        nodes: Array<Record<string, unknown>>;
        edges: Array<Record<string, unknown>>;
        [key: string]: unknown;
      };
      let idx = 0;
      for (const entry of nodeStates.values()) {
        base.nodes.push({
          id: `wf-${entry.id}`,
          type: "agent",
          label: `${entry.id} (${entry.status})`,
          x: 120 + idx * 180,
          y: 440,
          data: {
            contract_id: "dynaep-action-lattice",
            notes: `projection:${entry.type}:${entry.status}`,
          },
        });
        idx += 1;
      }
      saveGraph(options.projectionDataDir, base);
    }
  };

  return {
    lattice,
    filter,
    beforeNode,
    afterNode,
    projectionNodes: () => Array.from(nodeStates.values()),
  };
}
