#!/usr/bin/env node
/**
 * Build DynAEPBridgeConfig from Base Node config.dynaep.
 */

import { existsSync } from "node:fs";
import { join, isAbsolute } from "node:path";

/**
 * @param {object} dynaepConfig - config.dynaep from Base Node JSON
 * @param {string} repoRoot - absolute path to AEP 2.9 repo root
 * @returns {import("../../dynAEP/bridge/index.js").DynAEPBridgeConfig | null}
 */
export function buildBridgeConfigFromDynaep(dynaepConfig, repoRoot) {
  if (!dynaepConfig?.enabled) return null;

  const registryRel = dynaepConfig.lattice_registry ?? dynaepConfig.bridge?.lattice?.registry;
  if (!registryRel) return null;

  const registryPath = isAbsolute(registryRel)
    ? registryRel
    : join(repoRoot, registryRel);

  if (!existsSync(registryPath)) {
    throw new Error(`dynAEP lattice registry not found: ${registryPath}`);
  }

  const composerCcaRel =
    dynaepConfig.composer_cca_registry ??
    dynaepConfig.bridge?.lattice?.composer_cca_registry ??
    "AEP-Components/hyperlattice/registries/optional-action-lattice.yaml";
  const composerCcaRegistry = isAbsolute(composerCcaRel)
    ? composerCcaRel
    : join(repoRoot, composerCcaRel);

  const governance =
    dynaepConfig.governance_mode ??
    dynaepConfig.bridge?.lattice?.governance ??
    "filter_all";

  const hook =
    dynaepConfig.validation_hook ??
    dynaepConfig.bridge?.lattice?.hook ??
    (dynaepConfig.bridge?.system1?.enabled ? "gliner2" : "mle");

  const latticePolicyRel =
    dynaepConfig.bridge?.rego?.separate_policy_paths?.lattice ??
    "AEP-Components/dynAEP/policies/lattice-policy.rego";
  const latticePolicyPath = isAbsolute(latticePolicyRel)
    ? latticePolicyRel
    : join(repoRoot, latticePolicyRel);

  return {
    validation: dynaepConfig.bridge?.validation ?? {
      mode: "strict",
      jit_on_every_delta: true,
    },
    runtime_reflection: dynaepConfig.bridge?.runtime_reflection ?? {
      enabled: false,
      method: "observer",
      debounce_ms: 250,
      broadcast_to_agent: false,
    },
    approval_policy: dynaepConfig.bridge?.approval_policy ?? {},
    conflict_resolution: dynaepConfig.bridge?.conflict_resolution ?? {
      mode: dynaepConfig.causal_ordering?.conflict_resolution ?? "last_write_wins",
    },
    causal_ordering: {
      enabled: dynaepConfig.causal_ordering?.enabled ?? true,
      max_reorder_buffer_size: dynaepConfig.causal_ordering?.max_reorder_buffer_size ?? 64,
      max_reorder_wait_ms: dynaepConfig.causal_ordering?.max_reorder_wait_ms ?? 200,
      conflict_resolution:
        dynaepConfig.causal_ordering?.conflict_resolution ??
        dynaepConfig.bridge?.conflict_resolution?.mode ??
        "last_write_wins",
      drop_policy: dynaepConfig.causal_ordering?.drop_policy ?? "reject",
      enable_vector_clocks: dynaepConfig.causal_ordering?.enable_vector_clocks ?? true,
      persistence: dynaepConfig.causal_ordering?.persistence ?? {
        enabled: false,
        backend: "file",
        path: join(repoRoot, ".dynaep-causal-state"),
      },
    },
    forecast: {
      enabled: dynaepConfig.forecast?.enabled ?? false,
      context_window: dynaepConfig.forecast?.context_window ?? 64,
      anomaly_threshold: dynaepConfig.forecast?.anomaly_threshold ?? 3.0,
      anomaly_action: dynaepConfig.forecast?.anomaly_action ?? "warn",
      max_tracked_elements: dynaepConfig.forecast?.max_tracked_elements ?? 500,
    },
    lattice_memory: dynaepConfig.lattice_memory ?? {
      enabled: true,
      max_attractors: 2000,
      similarity_threshold: 0.95,
    },
    id_minting: dynaepConfig.bridge?.id_minting ?? {
      enabled: true,
      counters_persist: false,
    },
    lattice: {
      registry: registryPath,
      composer_cca_registry: existsSync(composerCcaRegistry) ? composerCcaRegistry : undefined,
      governance,
      agent_interest_enabled:
        dynaepConfig.agent_interest_enabled ??
        dynaepConfig.bridge?.lattice?.agent_interest_enabled ??
        true,
      hook,
    },
    system1: dynaepConfig.bridge?.system1 ?? {
      enabled: false,
      default_model: "fastino/GLiNER2.5-Decide",
      bridge_url: "http://127.0.0.1:18431/v1/system1/evaluate",
      max_latency_ms: 150,
      on_timeout: "deny",
    },
    rego: {
      policyPath: dynaepConfig.bridge?.rego?.policy_path ?? join(repoRoot, "AEP-Components/dynAEP/policies/aep-policy.rego"),
      evaluation: dynaepConfig.bridge?.rego?.evaluation ?? "precompiled",
      bundleMode: dynaepConfig.bridge?.rego?.bundle_mode ?? "separate",
      decisionCacheSize: dynaepConfig.bridge?.rego?.decision_cache_size ?? 5000,
      cacheInvalidateOnReload: true,
      separatePolicyPaths: {
        structural: dynaepConfig.bridge?.rego?.separate_policy_paths?.structural ?? join(repoRoot, "AEP-Components/dynAEP/policies/aep-policy.rego"),
        temporal: dynaepConfig.bridge?.rego?.separate_policy_paths?.temporal ?? join(repoRoot, "AEP-Components/dynAEP/policies/temporal-policy.rego"),
        perception: dynaepConfig.bridge?.rego?.separate_policy_paths?.perception ?? join(repoRoot, "AEP-Components/dynAEP/policies/perception-policy.rego"),
        lattice: latticePolicyPath,
      },
    },
    hyperlattice: {
      lattice_policy_path: latticePolicyPath,
      gap_writing_lint: true,
      mode: dynaepConfig.bridge?.validation?.mode ?? "strict",
    },
  };
}

/**
 * Observer adapter launch hints from config.dynaep.observers.
 * @param {object} dynaepConfig
 */
export function listDynaepObserverSpecs(dynaepConfig) {
  const observers = dynaepConfig?.observers;
  if (!observers || typeof observers !== "object") return [];
  return Object.entries(observers)
    .filter(([, spec]) => spec?.enabled)
    .map(([id, spec]) => ({ id, ...spec }));
}