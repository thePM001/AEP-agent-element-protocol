// Base Node Admit Gate adapter for AEP 2.9 Model Gateway.
// Connects GovernedModelGateway pre-call gating to AEP-Components/admit/lib/admit.mjs
// (collect-all walls) and optionally to a live Base Node Unix validation dock socket.
// Any closed wall, error or unreachable dock returns allow: false (DENY on miss).

import { createConnection } from "node:net";
import { admitCollectAll, admitWallClose, admitWallOpen } from "../../../admit/lib/admit.mjs";
import type { Policy } from "../../../policy-engine/lib/policy/types.js";
import {
  isPricingOnlyGatewayPolicy,
  type ClosedWallInfo,
  type GatewayAdmitContext,
  type GatewayAdmitGate,
  type GatewayAdmitResult,
} from "../types.js";

export interface AdmitWallDecision {
  id: string;
  closed: boolean;
  reason: string;
}

export type ModelAdmitWallCheck = (
  ctx: GatewayAdmitContext,
) => AdmitWallDecision | Promise<AdmitWallDecision>;

export interface BaseNodeModelAdmitOptions {
  /** Optional Unix domain socket path for a live Base Node validation dock. */
  socketPath?: string;
  /** Socket probe timeout in milliseconds. Default 1500. */
  socketTimeoutMs?: number;
  /** In-process collect-all wall checks evaluated alongside dock admit. */
  walls?: ModelAdmitWallCheck[];
  /** Optional callback receiving every collect-all outcome. */
  onDecision?: (ctx: GatewayAdmitContext, outcome: GatewayAdmitResult) => void;
}

/** Wall enforcing policy.model_gateway.enabled when explicitly configured as false. */
export function createGatewayEnabledWall(policy: Policy): ModelAdmitWallCheck {
  return () => {
    if (
      policy.model_gateway !== undefined &&
      policy.model_gateway.enabled === false &&
      !isPricingOnlyGatewayPolicy(policy.model_gateway)
    ) {
      return admitWallClose(
        "model_gateway:disabled",
        "policy.model_gateway.enabled is false",
      ) as AdmitWallDecision;
    }
    return admitWallOpen("model_gateway:enabled") as AdmitWallDecision;
  };
}

/** Wall enforcing policy.model_gateway.providers[provider].models allowlists. */
export function createModelAllowlistWall(policy: Policy): ModelAdmitWallCheck {
  return (ctx: GatewayAdmitContext) => {
    const gw = policy.model_gateway;
    if (!gw) {
      return admitWallOpen("model_gateway:model_allowlist") as AdmitWallDecision;
    }
    const providerEntry = gw.providers?.[ctx.provider];
    const allowedModels = providerEntry?.models ?? [];
    if (allowedModels.length > 0 && !allowedModels.includes(ctx.model)) {
      return admitWallClose(
        "model_gateway:model_not_allowlisted",
        `Model "${ctx.model}" is not in policy allowlist for provider "${ctx.provider}"`,
      ) as AdmitWallDecision;
    }
    return admitWallOpen("model_gateway:model_allowlist") as AdmitWallDecision;
  };
}

/** Wall enforcing policy.limits.max_cost_usd against estimated request cost. */
export function createCostCeilingWall(policy: Policy): ModelAdmitWallCheck {
  return (ctx: GatewayAdmitContext) => {
    const cap = policy.limits?.max_cost_usd;
    if (
      cap !== undefined &&
      ctx.estimatedCostUsd !== undefined &&
      Number.isFinite(ctx.estimatedCostUsd) &&
      ctx.estimatedCostUsd > cap
    ) {
      return admitWallClose(
        "model_gateway:max_cost_usd",
        `Estimated cost ${ctx.estimatedCostUsd} USD exceeds policy limit ${cap} USD`,
      ) as AdmitWallDecision;
    }
    return admitWallOpen("model_gateway:max_cost_usd") as AdmitWallDecision;
  };
}

/**
 * Builds a collect-all GatewayAdmitGate backed by AEP-Components/admit and optional
 * Base Node Unix validation dock probing. Enforces DENY on miss when unconfigured,
 * when any wall throws or closes, or when the validation dock is unreachable.
 */
export function createBaseNodeModelAdmitGate(
  options: BaseNodeModelAdmitOptions = {},
): GatewayAdmitGate {
  const walls = options.walls ?? [];
  const timeoutMs = options.socketTimeoutMs ?? 1500;

  return async (ctx: GatewayAdmitContext): Promise<GatewayAdmitResult> => {
    const collected: AdmitWallDecision[] = [];

    if (!options.socketPath && walls.length === 0) {
      collected.push(
        admitWallClose(
          "admit:unconfigured",
          "no validation dock socket or admit walls configured",
        ) as AdmitWallDecision,
      );
    }

    for (const check of walls) {
      try {
        const res = await check(ctx);
        collected.push(
          (res.closed
            ? admitWallClose(res.id, res.reason)
            : admitWallOpen(res.id)) as AdmitWallDecision,
        );
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        collected.push(admitWallClose("admit:wall_error", msg) as AdmitWallDecision);
      }
    }

    if (options.socketPath) {
      const dockWall = await probeValidationDock(options.socketPath, timeoutMs, ctx);
      collected.push(dockWall);
    }

    const raw = admitCollectAll(collected) as {
      allow: boolean;
      closed: Array<{ id: string; reason: string }>;
    };
    const closed: ClosedWallInfo[] = raw.closed.map((w) => ({
      id: w.id,
      reason: w.reason,
    }));
    const outcome: GatewayAdmitResult = {
      allow: raw.allow === true,
      closed,
    };
    options.onDecision?.(ctx, outcome);
    return outcome;
  };
}

function probeValidationDock(
  socketPath: string,
  timeoutMs: number,
  ctx: GatewayAdmitContext,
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
      finish(
        admitWallClose(
          "dock:timeout",
          `validation dock timed out after ${timeoutMs} ms`,
        ) as AdmitWallDecision,
      );
    }, timeoutMs);

    let buffer = "";

    socket.on("connect", () => {
      const probe = JSON.stringify({
        ping: true,
        action: "model:call",
        session_id: ctx.sessionId,
        agent_id: ctx.agentId,
        provider: ctx.provider,
        model: ctx.model,
      });
      socket.write(`${probe}\n`);
    });

    socket.on("data", (chunk: Buffer) => {
      buffer += chunk.toString("utf8");
      const newline = buffer.indexOf("\n");
      if (newline === -1) return;
      clearTimeout(timer);
      const line = buffer.slice(0, newline).trim();
      socket.end();
      try {
        const parsed = JSON.parse(line) as {
          ok?: boolean;
          pong?: boolean;
          allow?: boolean;
          error?: string;
        };
        if (parsed.ok === true || parsed.pong === true || parsed.allow === true) {
          finish(admitWallOpen("dock:validation") as AdmitWallDecision);
        } else {
          finish(
            admitWallClose(
              "dock:refused",
              parsed.error ?? "validation dock refused request",
            ) as AdmitWallDecision,
          );
        }
      } catch {
        finish(
          admitWallClose(
            "dock:malformed",
            "validation dock returned non-JSON response",
          ) as AdmitWallDecision,
        );
      }
    });

    socket.on("error", (err: Error) => {
      clearTimeout(timer);
      finish(
        admitWallClose(
          "dock:unreachable",
          `validation dock unreachable: ${err.message}`,
        ) as AdmitWallDecision,
      );
    });

    socket.on("close", () => {
      clearTimeout(timer);
      if (!settled) {
        finish(
          admitWallClose(
            "dock:closed",
            "validation dock closed connection without verdict",
          ) as AdmitWallDecision,
        );
      }
    });
  });
}
