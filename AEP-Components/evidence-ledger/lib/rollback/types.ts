export interface CompensationPlan {
  actionId: string;
  tool: string;
  originalInput: Record<string, unknown>;
  compensationAction: Record<string, unknown> | null;
  backup: { path: string; content: string; snapshotHash: string };
  /** Optional Strand A vertex ID causally compensated by this plan. */
  targetVertexId?: string;
}

export type RollbackExecutionMode = "state_undone" | "compensation_recorded_only";

export interface RollbackResult {
  actionId: string;
  success: boolean;
  compensationApplied: Record<string, unknown> | null;
  /** True only when a real state-undo executor ran; false when only a ledger compensation record was written. */
  stateUndone?: boolean;
  mode?: RollbackExecutionMode;
  notice?: string;
  error?: string;
  rollbackVertexId?: string;
  auditVerifId?: string;
}
