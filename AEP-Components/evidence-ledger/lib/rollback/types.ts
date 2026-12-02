export interface CompensationPlan {
  actionId: string;
  tool: string;
  originalInput: Record<string, unknown>;
  compensationAction: Record<string, unknown> | null;
  backup: { path: string; content: string; snapshotHash: string };
  /** Optional Strand A vertex ID causally compensated by this plan. */
  targetVertexId?: string;
}

export interface RollbackResult {
  actionId: string;
  success: boolean;
  compensationApplied: Record<string, unknown> | null;
  error?: string;
  rollbackVertexId?: string;
  auditVerifId?: string;
}
