// AEP 2.9 - Default Step Activation Profile
// Defines the 15-step evaluation chain with activation modes and preconditions.
// Step 2 is gap_capability. Who-may-do-what is GAP dimension Conjunction.

import { StepActivationMode, type StepActivationProfile } from "./types.js";

export const DEFAULT_STEP_ACTIVATION_PROFILE: StepActivationProfile = {
  steps: [
    {
      step: 0,
      name: "task_scope",
      mode: StepActivationMode.ACTIVE,
      precondition: "decomposition_enabled",
    },
    {
      step: 1,
      name: "session_state",
      mode: StepActivationMode.ALWAYS,
    },
    {
      step: 2,
      name: "gap_capability",
      mode: StepActivationMode.ALWAYS,
    },
    {
      step: 3,
      name: "system_rate_limit",
      mode: StepActivationMode.ALWAYS,
    },
    {
      step: 4,
      name: "session_rate_limit",
      mode: StepActivationMode.ALWAYS,
    },
    {
      step: 5,
      name: "intent_drift",
      mode: StepActivationMode.ACTIVE,
      precondition: "warmup_complete",
    },
    {
      step: 6,
      name: "escalation",
      mode: StepActivationMode.ACTIVE,
      precondition: "escalation_rules_defined",
    },
    {
      step: 7,
      name: "covenant_evaluation",
      mode: StepActivationMode.ALWAYS,
    },
    {
      step: 8,
      name: "rego_check",
      mode: StepActivationMode.ALWAYS,
    },
    {
      step: 9,
      name: "capability_trust",
      mode: StepActivationMode.ALWAYS,
    },
    {
      step: 10,
      name: "budget_limit",
      mode: StepActivationMode.ACTIVE,
      precondition: "budgets_configured",
    },
    {
      step: 11,
      name: "gate_check",
      mode: StepActivationMode.ACTIVE,
      precondition: "gates_configured_for_action_type",
    },
    {
      step: 12,
      name: "cross_agent_verification",
      mode: StepActivationMode.ACTIVE,
      precondition: "fleet_multi_agent",
    },
    {
      step: 13,
      name: "knowledge_validation",
      mode: StepActivationMode.ACTIVE,
      precondition: "knowledge_active_and_retrieval",
    },
    {
      step: 14,
      name: "content_scanners",
      mode: StepActivationMode.ALWAYS,
    },
  ],
  force_all_preconditions: false,
};

export const ALWAYS_MODE_STEPS = [1, 2, 3, 4, 7, 8, 9, 14];
export const ACTIVE_MODE_STEPS = [0, 5, 6, 10, 11, 12, 13];

/** Canonical Unified Validation Envelope wall IDs projected onto each evaluation-chain step. */
export const STEP_PRIMARY_WALLS: ReadonlyArray<readonly string[]> = [
  ["dag.membership", "dag.parents"],
  ["scene.membership", "channel.dock", "time.authority", "causal.sequence"],
  ["gap.agent_permission"],
  ["rego.output_ceiling"],
  ["rate.session"],
  ["forecast.anomaly"],
  ["ledger.unavailable"],
  ["covenant.tools"],
  ["rego.restricted", "rego.forbidden_seq"],
  ["capability.trust"],
  ["budget.window"],
  ["gate.check"],
  ["verification.counterparty"],
  ["gap.writing"],
  ["scanner.bundle"],
];

export function stepForWallId(wallId: string): number {
  switch (wallId) {
    case "dag.membership":
    case "dag.parents":
    case "action.path":
    case "payload.json":
      return 0;
    case "scene.membership":
    case "channel.dock":
    case "time.authority":
    case "causal.sequence":
      return 1;
    case "gap.agent_permission":
    case "gap:agent_permission":
    case "hub.agent_permission":
      return 2;
    case "rego.output_ceiling":
      return 3;
    case "rate.session":
      return 4;
    case "forecast.anomaly":
      return 5;
    case "covenant.tools":
      return 7;
    case "rego.restricted":
    case "rego.forbidden_seq":
      return 8;
    case "gap.writing":
      return 13;
    case "scanner.bundle":
      return 14;
    default:
      break;
  }
  if (wallId.startsWith("dag.") || wallId.startsWith("task.")) return 0;
  if (
    wallId.startsWith("scene.") ||
    wallId.startsWith("channel.") ||
    wallId.startsWith("time.") ||
    wallId.startsWith("temporal:") ||
    wallId.startsWith("temporal.") ||
    wallId.startsWith("causal.") ||
    wallId.startsWith("dock.") ||
    wallId.startsWith("frame.")
  ) {
    return 1;
  }
  if (wallId.startsWith("hub.") || wallId.startsWith("gap:agent")) return 2;
  if (wallId.startsWith("gateway.")) return 3;
  if (wallId.startsWith("rate.")) return 4;
  if (wallId.startsWith("forecast.") || wallId.startsWith("intent.")) return 5;
  if (wallId.startsWith("escalation.") || wallId.startsWith("ledger.")) return 6;
  if (wallId.startsWith("covenant.")) return 7;
  if (wallId.startsWith("rego.") || wallId.startsWith("lattice:") || wallId.startsWith("policy.")) return 8;
  if (wallId.startsWith("capability.") || wallId.startsWith("identity.") || wallId.startsWith("agentmesh.")) return 9;
  if (wallId.startsWith("budget.") || wallId.startsWith("budget:")) return 10;
  if (wallId.startsWith("verification.") || wallId.startsWith("counterparty.")) return 12;
  if (wallId.startsWith("writing:") || wallId.startsWith("ucm.") || wallId.startsWith("knowledge.")) return 13;
  if (wallId.startsWith("scanner.") || wallId.startsWith("scanner:")) return 14;
  return 11;
}
