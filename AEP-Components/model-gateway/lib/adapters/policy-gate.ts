// Pre-call Policy and Covenant Gate adapter for AEP 2.9 Model Gateway.
// Wires PolicyEvaluator (AEP-Components/policy-engine) and evaluateCovenant
// (AEP-Components/covenant) alongside policy.model_gateway rules and approval gates.

import { PolicyEvaluator } from "../../../policy-engine/lib/policy/evaluator.js";
import type { AgentAction, Policy, Verdict } from "../../../policy-engine/lib/policy/types.js";
import { evaluateCovenant } from "../../../covenant/lib/evaluator.js";
import type { CovenantSpec } from "../../../covenant/lib/types.js";
import { Session } from "../../../session/lib/session.js";
import {
  isPricingOnlyGatewayPolicy,
  type ClosedWallInfo,
  type GatewayApprovalGate,
  type ModelProvider,
  type ModelRequest,
} from "../types.js";

export interface PolicyGateOptions {
  policy: Policy;
  covenant?: CovenantSpec;
  evaluator?: PolicyEvaluator;
  session?: Session;
  approvalGate?: GatewayApprovalGate;
  /** When true, require explicit capabilities even when policy.capabilities is empty. */
  requireCapabilities?: boolean;
}

export interface PolicyGateResult {
  decision: "allow" | "deny" | "gate";
  reasons: string[];
  closedWalls: ClosedWallInfo[];
  trustDelta: number;
}

export class ModelPolicyGate {
  private readonly policy: Policy;
  private readonly covenant: CovenantSpec | undefined;
  private readonly evaluator: PolicyEvaluator;
  private readonly fallbackSession: Session;
  private readonly externalSession: Session | undefined;
  private readonly approvalGate: GatewayApprovalGate | undefined;
  private readonly requireCapabilities: boolean;

  constructor(options: PolicyGateOptions) {
    this.policy = options.policy;
    this.covenant = options.covenant;
    // PolicyEvaluator scanner is set to null here because GovernedModelGateway runs
    // its own ScannerPipeline with explicit hard/soft and recovery handling.
    this.evaluator =
      options.evaluator ??
      new PolicyEvaluator(options.policy, {
        ...(options.covenant !== undefined ? { covenant: options.covenant } : {}),
        scanner: null,
      });
    this.externalSession = options.session;
    this.fallbackSession = new Session(options.policy, { source: "model-gateway" });
    this.fallbackSession.activate();
    this.approvalGate = options.approvalGate;
    this.requireCapabilities = options.requireCapabilities ?? false;
  }

  async evaluatePreCall(params: {
    sessionId: string;
    agentId: string;
    provider: ModelProvider;
    model: string;
    request: ModelRequest;
    estimatedCostUsd?: number;
  }): Promise<PolicyGateResult> {
    const reasons: string[] = [];
    const closedWalls: ClosedWallInfo[] = [];
    let trustDelta = 0;

    // 1. policy.model_gateway.enabled check (when model_gateway block is declared)
    const gwPolicy = this.policy.model_gateway;
    if (
      gwPolicy !== undefined &&
      gwPolicy.enabled === false &&
      !isPricingOnlyGatewayPolicy(gwPolicy)
    ) {
      const msg = "policy.model_gateway.enabled is false";
      reasons.push(msg);
      closedWalls.push({ id: "policy:model_gateway_disabled", reason: msg });
    }

    // 2. Provider model allowlist check
    const providerPolicy = gwPolicy?.providers?.[params.provider];
    const allowedModels = providerPolicy?.models ?? [];
    if (allowedModels.length > 0 && !allowedModels.includes(params.model)) {
      const msg = `Model "${params.model}" is not allowlisted for provider "${params.provider}"`;
      reasons.push(msg);
      closedWalls.push({ id: "policy:model_not_allowlisted", reason: msg });
    }

    // 3. Policy cost ceiling check
    const maxCostUsd = this.policy.limits?.max_cost_usd;
    if (
      maxCostUsd !== undefined &&
      params.estimatedCostUsd !== undefined &&
      Number.isFinite(params.estimatedCostUsd) &&
      params.estimatedCostUsd > maxCostUsd
    ) {
      const msg = `Estimated cost ${params.estimatedCostUsd} USD exceeds policy.limits.max_cost_usd (${maxCostUsd} USD)`;
      reasons.push(msg);
      closedWalls.push({ id: "policy:max_cost_usd", reason: msg });
    }

    // 4. PolicyEvaluator capability, gate, rate-limit and session checks
    const shouldRunEvaluator =
      this.requireCapabilities ||
      this.policy.capabilities.length > 0 ||
      this.policy.gates.length > 0;

    if (shouldRunEvaluator) {
      const session = this.externalSession ?? this.fallbackSession;
      const toolCandidates = [`model:${params.provider}`, "model:call"];
      let chosenVerdict: Verdict | null = null;
      let chosenTool = toolCandidates[0] ?? "model:call";

      for (const tool of toolCandidates) {
        const action: AgentAction = {
          tool,
          input: {
            provider: params.provider,
            model: params.model,
            sessionId: params.sessionId,
            messageCount: params.request.messages.length,
          },
          timestamp: new Date(),
          agentId: params.agentId,
        };
        const verdict = this.evaluator.evaluate(action, session);
        chosenVerdict = verdict;
        chosenTool = tool;
        if (verdict.decision === "allow" || verdict.decision === "gate") {
          break;
        }
      }

      if (chosenVerdict) {
        if (typeof chosenVerdict.trustDelta === "number") {
          trustDelta += chosenVerdict.trustDelta;
        }
        if (chosenVerdict.decision === "deny") {
          for (const r of chosenVerdict.reasons) {
            reasons.push(r);
            closedWalls.push({ id: "policy:evaluator_deny", reason: r });
          }
        } else if (chosenVerdict.decision === "gate") {
          const gateReason =
            chosenVerdict.reasons.join("; ") || `Approval gate required for ${chosenTool}`;
          if (!this.approvalGate) {
            reasons.push(`Approval gate required (DENY on miss): ${gateReason}`);
            closedWalls.push({
              id: "policy:approval_gate_missing",
              reason: gateReason,
            });
          } else {
            let approved = false;
            try {
              approved = await this.approvalGate({
                sessionId: params.sessionId,
                agentId: params.agentId,
                action: chosenTool,
                provider: params.provider,
                model: params.model,
                riskLevel: chosenVerdict.matchedGate?.risk_level ?? "high",
                reason: gateReason,
              });
            } catch (err) {
              const errMsg = err instanceof Error ? err.message : String(err);
              reasons.push(`Approval gate error (DENY on miss): ${errMsg}`);
              closedWalls.push({ id: "policy:approval_gate_error", reason: errMsg });
            }
            if (!approved) {
              reasons.push(`Approval gate denied: ${gateReason}`);
              closedWalls.push({ id: "policy:approval_gate_denied", reason: gateReason });
            }
          }
        }
      }
    }

    // 5. Covenant evaluation (when CovenantSpec is wired and PolicyEvaluator did not already run it)
    if (this.covenant && !shouldRunEvaluator) {
      const covRes = evaluateCovenant(this.covenant, {
        action: `model:${params.provider}`,
        input: {
          provider: params.provider,
          model: params.model,
          sessionId: params.sessionId,
        },
        agentId: params.agentId,
      });
      if (!covRes.allowed) {
        reasons.push(covRes.reason);
        closedWalls.push({ id: "covenant:deny", reason: covRes.reason });
      }
    }

    if (closedWalls.length > 0) {
      return {
        decision: "deny",
        reasons,
        closedWalls,
        trustDelta,
      };
    }

    return {
      decision: "allow",
      reasons: [],
      closedWalls: [],
      trustDelta,
    };
  }
}

export function createModelPolicyGate(options: PolicyGateOptions): ModelPolicyGate {
  return new ModelPolicyGate(options);
}
