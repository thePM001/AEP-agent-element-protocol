export type GraphNodeType = "action" | "decision" | "wait" | "parallel" | "join" | "loop";

export type BackoffStrategy = "linear" | "exponential" | "fibonacci";

export type WaitTimeoutPolicy = "wait" | "fail" | "escalate";

export type LoopBoundPolicy = "exit" | "fail";

export type JoinMode = "all" | "any" | "quorum";

export type BranchFailurePolicy = "fail_fast" | "collect_all";

export type BranchMergeStrategy =
  | "strict_no_conflict"
  | "namespace_by_branch"
  | "last_write_deterministic_id";

export interface RetryPolicy {
  maxAttempts: number;
  backoff: BackoffStrategy;
  baseDelayMs: number;
}

export interface LoopBounds {
  maxIterations: number;
  /** Optional predicate returning true when the loop should exit cleanly. */
  exitCondition?: (context: GraphContext, iteration: number) => boolean | Promise<boolean>;
  /** Optional target node entered when exitCondition holds or bound is exceeded with onBoundExceeded "exit". */
  exitTarget?: string;
  /** Behaviour when maxIterations is exceeded. Default: "exit". */
  onBoundExceeded?: LoopBoundPolicy;
}

export interface GraphNode {
  id: string;
  type: GraphNodeType;
  next: string[];
  /** Decision branch keyed by policy outcome */
  branches?: Record<string, string>;
  /** Explicit fallback branch key inside `branches` when policy outcome is unmatched */
  defaultBranch?: string;
  /** Join barrier synchronization mode for `join` nodes. Default: "all". */
  joinMode?: JoinMode;
  /** Required predecessor count when joinMode is "quorum". */
  quorumCount?: number;
  /** Branch failure handling on parallel fan-out. Default: "fail_fast". */
  onBranchFailure?: BranchFailurePolicy;
  /** Deterministic branch variable merge strategy at join barriers. Default: "strict_no_conflict". */
  mergeStrategy?: BranchMergeStrategy;
  retry?: RetryPolicy;
  loop?: LoopBounds;
  /** Wait node timeout before timeout policy applies */
  waitTimeoutMs?: number;
  /** Policy applied when a wait node times out. Default: "wait". */
  waitTimeoutPolicy?: WaitTimeoutPolicy;
  /** Target node entered when waitTimeoutPolicy is "escalate" and waitTimeoutMs expires */
  escalationNodeId?: string;
  /** Optional dynAEP Action Lattice action path for transition validation */
  actionPath?: string;
  /** Optional agent identifier bound to this node */
  agentId?: string;
  metadata?: Record<string, unknown>;
}

export interface GraphCheckpoint {
  nodeId: string;
  timestamp: number;
  context: GraphContext;
  vectorClock: Record<string, number>;
  /** v2 integrity and state-restoring resume fields */
  runId?: string;
  stepIndex?: number;
  graphDigest?: string;
  prevCheckpointDigest?: string;
  checkpointDigest?: string;
  frontier?: string[];
  waitingNodes?: string[];
  completedNodes?: string[];
  joinArrivals?: Record<string, string[]>;
  loopCounters?: Record<string, number>;
  branchDeltas?: Record<string, Record<string, unknown>>;
}

/** Where the checkpoints of a run are kept. The engine holds none itself. */
export interface CheckpointStore {
  /** Keep one checkpoint. Throws when the checkpoint cannot be kept. */
  append(checkpoint: GraphCheckpoint): void;
  /** Every kept checkpoint of the run in the order it was kept. */
  list(): GraphCheckpoint[];
}

export interface GraphContext {
  input: Record<string, unknown>;
  variables: Record<string, unknown>;
  history: string[];
}

export interface NodeExecutionResult {
  nodeId: string;
  type: GraphNodeType;
  status: "completed" | "waiting" | "failed" | "skipped";
  output?: unknown;
  next?: string[];
  error?: string;
  attempts: number;
  checkpoint?: GraphCheckpoint;
  metadata?: Record<string, unknown>;
}

export interface GraphExecutionResult {
  status: "completed" | "waiting" | "failed";
  history: NodeExecutionResult[];
  context: GraphContext;
  checkpoints: GraphCheckpoint[];
  error?: string;
  vectorClock: Record<string, number>;
  runId?: string;
  graphDigest?: string;
}

export interface GraphExecuteParams {
  input?: Record<string, unknown>;
  startNodeId?: string;
  context?: GraphContext;
  runId?: string;
  /** Pre-supplied approval decisions keyed by wait nodeId */
  approvalDecisions?: Record<string, boolean>;
  /** Run-wide ceiling on executed steps. Defaults to GraphEngineOptions.maxSteps (1000). */
  maxSteps?: number;
  /** Max concurrent parallel branches. Defaults to GraphEngineOptions.maxConcurrency (8). */
  maxConcurrency?: number;
  /** Optional AbortSignal to cancel an active execution cleanly. */
  signal?: AbortSignal;
}

export interface GraphResumeParams {
  runId?: string;
  /** Human approval decisions keyed by wait nodeId to release waiting branches on resume */
  approvalDecisions?: Record<string, boolean>;
  maxSteps?: number;
  maxConcurrency?: number;
  signal?: AbortSignal;
}

export type PolicyEvaluator = (
  node: GraphNode,
  context: GraphContext,
) => Promise<string | null>;

export type NodeExecutor = (
  node: GraphNode,
  context: GraphContext,
) => Promise<unknown>;

export type ApprovalGate = (
  node: GraphNode,
  context: GraphContext,
) => Promise<boolean>;

/** Envelope Admit hook. Missing admitGate is deny. policyEvaluator is not Admit. */
export type AdmitGate = (
  node: GraphNode,
  context: GraphContext,
) => Promise<boolean>;

export type BeforeNodeHook = (
  node: GraphNode,
  context: GraphContext,
) => Promise<{ allow: boolean; reason?: string; metadata?: Record<string, unknown> }>;

export type AfterNodeHook = (
  result: NodeExecutionResult,
  context: GraphContext,
) => Promise<void>;

export type NodeViolationHook = (
  node: GraphNode,
  error: string,
  context: GraphContext,
) => Promise<{ recovered: boolean; output?: unknown }>;

export interface GraphEngineOptions {
  entryNodeId?: string;
  policyEvaluator?: PolicyEvaluator;
  nodeExecutor?: NodeExecutor;
  approvalGate?: ApprovalGate;
  admitGate?: AdmitGate;
  beforeNode?: BeforeNodeHook;
  afterNode?: AfterNodeHook;
  onNodeViolation?: NodeViolationHook;
  vectorClockAgentId?: string;
  /** Run-wide ceiling on total executed steps per execute() call. Default: 1000. */
  maxSteps?: number;
  /** Bounded concurrency cap for parallel branch execution. Default: 8. */
  maxConcurrency?: number;
  /** Cap on elementary cycles enumerated by detectCycles(). Default: 1000. */
  maxDetectedCycles?: number;
  /**
   * Where the checkpoints of the run are kept. Default: a store that lives in the
   * process. Hand in a LatticeMemoryCheckpointStore to resume a run after a restart.
   */
  checkpointStore?: CheckpointStore;
}
