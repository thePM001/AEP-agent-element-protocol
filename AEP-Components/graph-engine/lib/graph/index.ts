export { GraphEngine, createGraphEngine } from "./engine.js";
export {
  CHECKPOINT_PAGE_RECORDS,
  GENESIS_CHECKPOINT_DIGEST,
  GRAPH_CHECKPOINT_DOMAIN,
  GRAPH_CHECKPOINT_KIND,
  LatticeMemoryCheckpointStore,
  VolatileCheckpointStore,
  canonicalJson,
  computeCheckpointDigest,
  computeGraphDigest,
  copyCheckpoint,
  verifyCheckpointChain,
} from "./checkpoint-store.js";
export type {
  CheckpointChainVerification,
  LatticeMemoryCheckpointStoreOptions,
  MemoryProgram,
} from "./checkpoint-store.js";
export {
  computeIncoming,
  diffVariables,
  isJoinSatisfied,
  mergeBranchVariables,
  mergeVectorClocks,
  runBoundedBatch,
} from "./scheduler.js";
export type { BranchMergeResult } from "./scheduler.js";
export { createBaseNodeAdmitGate } from "../adapters/base-node-admit.js";
export type {
  AdmitWallCheck,
  AdmitWallDecision,
  BaseNodeAdmitGateOptions,
} from "../adapters/base-node-admit.js";
export { createGAPPolicyEvaluator } from "../adapters/gap-policy.js";
export type { GAPPolicyEvaluatorOptions } from "../adapters/gap-policy.js";
export { createDynAEPLatticeBridge } from "../adapters/dynaep-lattice.js";
export type {
  DynAEPLatticeBridge,
  DynAEPLatticeBridgeOptions,
} from "../adapters/dynaep-lattice.js";
export { createEvidenceLedgerSink } from "../adapters/evidence-ledger.js";
export type { EvidenceLedgerSinkOptions } from "../adapters/evidence-ledger.js";
export {
  composeAfterNodeHooks,
  composeBeforeNodeHooks,
  createDecompositionGuard,
  createRecoveryHook,
  createSessionKillGuard,
} from "../adapters/governance-hooks.js";
export type {
  DecompositionGuardOptions,
  RecoveryHookOptions,
  SessionKillGuardOptions,
} from "../adapters/governance-hooks.js";
export type {
  GraphNode,
  GraphNodeType,
  GraphContext,
  GraphCheckpoint,
  CheckpointStore,
  GraphExecutionResult,
  GraphExecuteParams,
  GraphResumeParams,
  NodeExecutionResult,
  RetryPolicy,
  BackoffStrategy,
  LoopBounds,
  LoopBoundPolicy,
  WaitTimeoutPolicy,
  JoinMode,
  BranchFailurePolicy,
  BranchMergeStrategy,
  PolicyEvaluator,
  NodeExecutor,
  ApprovalGate,
  AdmitGate,
  BeforeNodeHook,
  AfterNodeHook,
  NodeViolationHook,
  GraphEngineOptions,
} from "./types.js";

import { GraphEngine } from "./engine.js";
import type { GraphEngineOptions } from "./types.js";
import { createBaseNodeAdmitGate, type BaseNodeAdmitGateOptions } from "../adapters/base-node-admit.js";
import { createGAPPolicyEvaluator, type GAPPolicyEvaluatorOptions } from "../adapters/gap-policy.js";
import { createDynAEPLatticeBridge, type DynAEPLatticeBridgeOptions } from "../adapters/dynaep-lattice.js";
import { createEvidenceLedgerSink, type EvidenceLedgerSinkOptions } from "../adapters/evidence-ledger.js";
import {
  composeAfterNodeHooks,
  composeBeforeNodeHooks,
  createDecompositionGuard,
  createRecoveryHook,
  createSessionKillGuard,
  type DecompositionGuardOptions,
  type RecoveryHookOptions,
  type SessionKillGuardOptions,
} from "../adapters/governance-hooks.js";

export interface GovernedGraphEngineConfig
  extends Omit<GraphEngineOptions, "admitGate" | "policyEvaluator" | "beforeNode" | "afterNode" | "onNodeViolation"> {
  admit?: BaseNodeAdmitGateOptions;
  admitGate?: GraphEngineOptions["admitGate"];
  gapPolicy?: GAPPolicyEvaluatorOptions;
  policyEvaluator?: GraphEngineOptions["policyEvaluator"];
  dynAEP?: DynAEPLatticeBridgeOptions;
  evidenceLedger?: EvidenceLedgerSinkOptions;
  sessionGuard?: SessionKillGuardOptions;
  recovery?: RecoveryHookOptions;
  decomposition?: DecompositionGuardOptions;
  beforeNode?: GraphEngineOptions["beforeNode"];
  afterNode?: GraphEngineOptions["afterNode"];
  onNodeViolation?: GraphEngineOptions["onNodeViolation"];
}

/**
 * Default production factory wiring Base Node Admit, GAP policy evaluation,
 * dynAEP Action Lattice + Hyperlattice projection, Evidence Ledger receipts,
 * Session KillSwitch, RecoveryEngine and TaskDecompositionManager.
 */
export function createGovernedGraphEngine(config: GovernedGraphEngineConfig): GraphEngine {
  const admitGate = config.admitGate ?? (config.admit ? createBaseNodeAdmitGate(config.admit) : undefined);
  const policyEvaluator =
    config.policyEvaluator ?? (config.gapPolicy ? createGAPPolicyEvaluator(config.gapPolicy) : undefined);
  const dynBridge = config.dynAEP ? createDynAEPLatticeBridge(config.dynAEP) : undefined;
  const ledgerSink = config.evidenceLedger ? createEvidenceLedgerSink(config.evidenceLedger) : undefined;
  const killGuard = config.sessionGuard ? createSessionKillGuard(config.sessionGuard) : undefined;
  const decompGuard = config.decomposition ? createDecompositionGuard(config.decomposition) : undefined;
  const recoveryHook =
    config.onNodeViolation ?? (config.recovery ? createRecoveryHook(config.recovery) : undefined);

  const beforeNode = composeBeforeNodeHooks([
    killGuard,
    dynBridge?.beforeNode,
    decompGuard?.beforeNode,
    config.beforeNode,
  ]);
  const afterNode = composeAfterNodeHooks([
    dynBridge?.afterNode,
    decompGuard?.afterNode,
    ledgerSink,
    config.afterNode,
  ]);

  const {
    admit: _admit,
    gapPolicy: _gapPolicy,
    dynAEP: _dynAEP,
    evidenceLedger: _evidenceLedger,
    sessionGuard: _sessionGuard,
    recovery: _recovery,
    decomposition: _decomposition,
    admitGate: _ag,
    policyEvaluator: _pe,
    beforeNode: _bn,
    afterNode: _an,
    onNodeViolation: _ov,
    ...baseConfig
  } = config;

  const options: GraphEngineOptions = {
    ...baseConfig,
    beforeNode,
    afterNode,
    ...(admitGate !== undefined ? { admitGate } : {}),
    ...(policyEvaluator !== undefined ? { policyEvaluator } : {}),
    ...(recoveryHook !== undefined ? { onNodeViolation: recoveryHook } : {}),
  };

  return new GraphEngine(options);
}
