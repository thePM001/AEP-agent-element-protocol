// AEP 2.9 - Model Gateway Public Entrypoint and Governed Factory.
// Exports GovernedModelGateway, ProviderRegistry, provider adapters,
// pre-call Admit/Policy/Session adapters, router and createGovernedModelGateway().

import { GovernedModelGateway, type GatewayDependencies } from "./gateway.js";
import { ProviderRegistry } from "./registry.js";
import {
  createBaseNodeModelAdmitGate,
  createCostCeilingWall,
  createGatewayEnabledWall,
  createModelAllowlistWall,
  type BaseNodeModelAdmitOptions,
} from "./adapters/base-node-admit.js";
import { createDefaultPipeline } from "../../scanners/lib/pipeline.js";
import { RecoveryEngine } from "../../recovery/lib/engine.js";
import { AEPStreamValidator } from "../../streaming/lib/validator.js";
import type { ModelGatewayOptions } from "./types.js";

export * from "./types.js";
export * from "./registry.js";
export * from "./gateway.js";
export * from "./router.js";
export * from "./providers/http-utils.js";
export * from "./providers/anthropic.js";
export * from "./providers/openai.js";
export * from "./providers/ollama.js";
export * from "./providers/custom.js";
export * from "./providers/venice.js";
export * from "./adapters/base-node-admit.js";
export * from "./adapters/policy-gate.js";
export * from "./adapters/session-guard.js";

export interface GovernedGatewayFactoryOptions {
  gateway: ModelGatewayOptions;
  deps: GatewayDependencies;
  /** Optional Base Node validation dock socket path for live Admit wall checks. */
  validationDockSocketPath?: string;
  /** Optional extra Admit options layered onto the default policy walls. */
  admitOptions?: BaseNodeModelAdmitOptions;
}

/**
 * Batteries-included factory wiring GovernedModelGateway to default in-tree
 * ScannerPipeline, RecoveryEngine, AEPStreamValidator, collect-all Base Node Admit
 * walls and ProviderRegistry.
 */
export function createGovernedModelGateway(
  input: GovernedGatewayFactoryOptions,
): GovernedModelGateway {
  const { gateway, deps, validationDockSocketPath, admitOptions } = input;
  const policy = deps.policy;

  const scanner = deps.scanner ?? createDefaultPipeline();
  const recovery =
    deps.recovery ??
    new RecoveryEngine({
      enabled: policy.recovery?.enabled ?? false,
      maxAttempts: policy.recovery?.max_attempts ?? policy.model_gateway?.max_retries ?? 2,
    });

  const admitGate =
    deps.admitGate ??
    createBaseNodeModelAdmitGate({
      ...(validationDockSocketPath !== undefined ? { socketPath: validationDockSocketPath } : {}),
      walls: [
        createGatewayEnabledWall(policy),
        createModelAllowlistWall(policy),
        createCostCeilingWall(policy),
        ...(admitOptions?.walls ?? []),
      ],
      ...(admitOptions?.socketTimeoutMs !== undefined
        ? { socketTimeoutMs: admitOptions.socketTimeoutMs }
        : {}),
      ...(admitOptions?.onDecision !== undefined ? { onDecision: admitOptions.onDecision } : {}),
    });

  const streamValidator =
    deps.streamValidator ??
    new AEPStreamValidator({
      policy,
      scannerPipeline: scanner,
      ...(deps.covenant !== undefined ? { covenant: deps.covenant } : {}),
      ...(deps.scene !== undefined ? { scene: deps.scene } : {}),
      ...(deps.elementRegistry !== undefined ? { registry: deps.elementRegistry } : {}),
      invalidRegexDeny: true,
    });

  return new GovernedModelGateway(gateway, {
    ...deps,
    registry: deps.registry ?? new ProviderRegistry(),
    scanner,
    recovery,
    admitGate,
    streamValidator,
  });
}
