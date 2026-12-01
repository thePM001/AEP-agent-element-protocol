// Base Node Admit Gate adapter for AEP 2.9 GraphEngine.
// Connects GraphEngine.admitGate to AEP-Components/admit/lib/admit.mjs (collect-all walls)
// and optionally to a Base Node Unix validation dock socket (DENY on miss if unreachable).
import { createConnection } from "node:net";
import { admitCollectAll, admitWallClose, admitWallOpen } from "../../../admit/lib/admit.mjs";
import type { AdmitGate, GraphContext, GraphNode } from "../graph/types.js";

export interface AdmitWallDecision {
  id: string;
  closed: boolean;
  reason: string;
}

export type AdmitWallCheck = (
  node: GraphNode,
  context: GraphContext,
) => AdmitWallDecision | Promise<AdmitWallDecision>;

export interface BaseNodeAdmitGateOptions {
  /** Optional Unix domain socket path for a live Base Node validation dock. */
  socketPath?: string;
  /** Socket timeout in milliseconds. Default: 1500. */
  socketTimeoutMs?: number;
  /** Optional in-process collect-all wall checks evaluated alongside dock admit. */
  walls?: AdmitWallCheck[];
  /** Callback invoked with the collect-all admit outcome and any closed walls. */
  onDecision?: (
    node: GraphNode,
    outcome: { allow: boolean; closed: AdmitWallDecision[] },
  ) => void;
}

/**
 * Creates an AdmitGate backed by AEP collect-all wall evaluation and optional
 * Base Node Unix validation dock probing. Any closed wall or unreachable dock
 * returns false (DENY on miss).
 */
export function createBaseNodeAdmitGate(options: BaseNodeAdmitGateOptions = {}): AdmitGate {
  const walls = options.walls ?? [];
  const timeoutMs = options.socketTimeoutMs ?? 1500;

  return async (node: GraphNode, context: GraphContext): Promise<boolean> => {
    const collected: AdmitWallDecision[] = [];

    // Require at least one configured wall or a live dock socket (DENY on miss when empty).
    if (!options.socketPath && walls.length === 0) {
      collected.push(admitWallClose("admit:unconfigured", "no dock socket or walls configured"));
    }

    for (const check of walls) {
      try {
        const res = await check(node, context);
        collected.push(res.closed ? admitWallClose(res.id, res.reason) : admitWallOpen(res.id));
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        collected.push(admitWallClose("admit:wall_error", msg));
      }
    }

    if (options.socketPath) {
      const dockWall = await probeValidationDock(options.socketPath, timeoutMs, node, context);
      collected.push(dockWall);
    }

    const verdict = admitCollectAll(collected) as { allow: boolean; closed: AdmitWallDecision[] };
    options.onDecision?.(node, verdict);
    return verdict.allow === true;
  };
}

function probeValidationDock(
  socketPath: string,
  timeoutMs: number,
  node: GraphNode,
  context: GraphContext,
): Promise<AdmitWallDecision> {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (decision: AdmitWallDecision) => {
      if (settled) return;
      settled = true;
      resolve(decision);
    };

    const socket = createConnection({ path: socketPath });
    const timer = setTimeout(() => {
      socket.destroy();
      finish(admitWallClose("dock:timeout", `validation dock timed out after ${timeoutMs} ms`));
    }, timeoutMs);

    let buffer = "";

    socket.once("connect", () => {
      const payload = JSON.stringify({
        op: "admit",
        node_id: node.id,
        node_type: node.type,
        action_path: node.actionPath ?? `graph.node.${node.id}`,
        agent_id: node.agentId ?? "graph-engine",
        history_len: context.history.length,
      });
      socket.write(`${payload}\n`);
    });

    socket.on("data", (chunk: Buffer) => {
      buffer += chunk.toString("utf8");
      const nl = buffer.indexOf("\n");
      if (nl !== -1) {
        clearTimeout(timer);
        const line = buffer.slice(0, nl).trim();
        socket.end();
        try {
          const parsed = JSON.parse(line) as { allow?: boolean; admitted?: boolean; reason?: string };
          if (parsed.allow === true || parsed.admitted === true) {
            finish(admitWallOpen("dock:validation"));
          } else {
            finish(admitWallClose("dock:validation", parsed.reason ?? "dock denied"));
          }
        } catch {
          finish(admitWallClose("dock:parse_error", "malformed validation dock response"));
        }
      }
    });

    socket.once("error", (err: Error) => {
      clearTimeout(timer);
      finish(admitWallClose("dock:unreachable", err.message));
    });

    socket.once("close", () => {
      clearTimeout(timer);
      finish(admitWallClose("dock:closed", "validation dock closed without decision"));
    });
  });
}
