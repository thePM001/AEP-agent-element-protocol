import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { CompensationPlan, RollbackResult } from "./types.js";
import type { EvidenceLedger } from "../ledger/ledger.js";
import type { HelicalEvidenceLedger, WitnessSignature } from "../ledger/helix.js";

function sha256(data: string): string {
  return createHash("sha256").update(data).digest("hex");
}

export type CompensationExecutor = (
  action: Record<string, unknown>,
  plan: CompensationPlan,
) => boolean;

interface PersistedRollbackState {
  plans: Array<[string, CompensationPlan]>;
  sessionActions: Array<[string, string[]]>;
  actionSession: Array<[string, string]>;
}

export class RollbackManager {
  private plans: Map<string, CompensationPlan> = new Map();
  private sessionActions: Map<string, string[]> = new Map();
  private ledger: EvidenceLedger | null = null;
  private ledgersBySession: Map<string, EvidenceLedger> = new Map();
  private actionSession: Map<string, string> = new Map();
  private compensationExecutor: CompensationExecutor | null = null;
  private readonly persistPath: string | undefined;

  constructor(options?: { persistPath?: string }) {
    this.persistPath = options?.persistPath;
    if (this.persistPath && existsSync(this.persistPath)) {
      const raw = readFileSync(this.persistPath, "utf-8").trim();
      if (raw) {
        const parsed = JSON.parse(raw) as PersistedRollbackState;
        this.plans = new Map(parsed.plans);
        this.sessionActions = new Map(parsed.sessionActions);
        this.actionSession = new Map(parsed.actionSession);
      }
    }
  }

  private persist(): void {
    if (!this.persistPath) return;
    const parent = dirname(this.persistPath);
    if (!existsSync(parent)) mkdirSync(parent, { recursive: true });
    const state: PersistedRollbackState = {
      plans: [...this.plans.entries()],
      sessionActions: [...this.sessionActions.entries()],
      actionSession: [...this.actionSession.entries()],
    };
    const tmp = `${this.persistPath}.tmp`;
    writeFileSync(tmp, JSON.stringify(state, null, 2) + "\n", "utf-8");
    renameSync(tmp, this.persistPath);
  }

  setLedger(ledger: EvidenceLedger, sessionId?: string): void {
    if (sessionId) {
      this.ledgersBySession.set(sessionId, ledger);
    } else {
      this.ledger = ledger;
    }
  }

  private ledgerForAction(actionId: string): EvidenceLedger | null {
    const sid = this.actionSession.get(actionId);
    if (sid && this.ledgersBySession.has(sid)) {
      return this.ledgersBySession.get(sid) ?? null;
    }
    return this.ledger;
  }

  setCompensationExecutor(executor: CompensationExecutor): void {
    this.compensationExecutor = executor;
  }

  recordCompensation(sessionId: string, plan: CompensationPlan): void {
    this.plans.set(plan.actionId, plan);
    this.actionSession.set(plan.actionId, sessionId);
    const actions = this.sessionActions.get(sessionId) ?? [];
    if (!actions.includes(plan.actionId)) {
      actions.push(plan.actionId);
    }
    this.sessionActions.set(sessionId, actions);
    this.persist();
  }

  rollback(actionId: string): RollbackResult {
    const plan = this.plans.get(actionId);
    if (!plan) {
      return {
        actionId,
        success: false,
        compensationApplied: null,
        error: `No compensation plan found for action "${actionId}".`,
      };
    }

    if (!plan.compensationAction) {
      return {
        actionId,
        success: false,
        compensationApplied: null,
        error: `No compensation action defined for tool "${plan.tool}".`,
      };
    }

    // Verify backup snapshot hash before applying compensation (DENY on miss).
    if (sha256(plan.backup.content) !== plan.backup.snapshotHash) {
      return {
        actionId,
        success: false,
        compensationApplied: null,
        error: `Snapshot digest mismatch for action "${actionId}" (DENY on miss).`,
      };
    }

    const hasCustomExecutor = this.compensationExecutor !== null;
    const executor = this.compensationExecutor ?? this.defaultCompensationExecutor.bind(this);
    let applied: boolean;
    try {
      applied = executor(plan.compensationAction, plan);
    } catch (err) {
      return {
        actionId,
        success: false,
        compensationApplied: null,
        error: err instanceof Error ? err.message : String(err),
      };
    }

    if (!applied) {
      return {
        actionId,
        success: false,
        compensationApplied: null,
        error: `Compensation execution failed for tool "${plan.tool}".`,
      };
    }

    const mode = hasCustomExecutor ? "state_undone" : "compensation_recorded_only";
    try {
      this.ledgerForAction(actionId)?.append("action:rollback", {
        actionId,
        tool: plan.tool,
        compensationAction: plan.compensationAction,
        snapshotHash: plan.backup.snapshotHash,
        compensationExecuted: hasCustomExecutor,
        stateUndone: hasCustomExecutor,
        compensationOnly: !hasCustomExecutor,
        mode,
      });

      this.plans.delete(actionId);
      this.actionSession.delete(actionId);
      this.persist();

      return {
        actionId,
        success: true,
        compensationApplied: plan.compensationAction,
        stateUndone: hasCustomExecutor,
        mode,
        ...(hasCustomExecutor
          ? {}
          : {
              notice:
                "No state-undo executor configured; compensation was recorded to the evidence ledger only.",
            }),
      };
    } catch (err) {
      return {
        actionId,
        success: false,
        compensationApplied: null,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  /**
   * Execute rollback coupled directly to a `HelicalEvidenceLedger`: requires an explicit
   * executor (DENY on miss), verifies snapshot digest, emits a causal Strand A
   * `action:rollback` vertex linked to `plan.targetVertexId` and seals a Strand B
   * `rollback_audit` rung.
   */
  rollbackInHelix(
    actionId: string,
    helix: HelicalEvidenceLedger,
    options: {
      actorId: string;
      witnessId?: string;
      ts?: string;
      signatures?: WitnessSignature[];
      executor: CompensationExecutor;
    },
  ): RollbackResult {
    const plan = this.plans.get(actionId);
    if (!plan) {
      return {
        actionId,
        success: false,
        compensationApplied: null,
        error: `No compensation plan found for action "${actionId}".`,
      };
    }
    if (!plan.compensationAction) {
      return {
        actionId,
        success: false,
        compensationApplied: null,
        error: `No compensation action defined for tool "${plan.tool}".`,
      };
    }
    if (sha256(plan.backup.content) !== plan.backup.snapshotHash) {
      return {
        actionId,
        success: false,
        compensationApplied: null,
        error: `Snapshot digest mismatch for action "${actionId}" (DENY on miss).`,
      };
    }
    let applied: boolean;
    try {
      applied = options.executor(plan.compensationAction, plan);
    } catch (err) {
      return {
        actionId,
        success: false,
        compensationApplied: null,
        error: err instanceof Error ? err.message : String(err),
      };
    }
    if (!applied) {
      return {
        actionId,
        success: false,
        compensationApplied: null,
        error: `Compensation execution failed for tool "${plan.tool}".`,
      };
    }

    const parents = helix.entryTips();
    if (plan.targetVertexId && !parents.includes(plan.targetVertexId)) {
      parents.push(plan.targetVertexId);
    }
    const rbEntry = helix.appendEntry({
      ...(options.ts !== undefined ? { ts: options.ts } : {}),
      actor_id: options.actorId,
      entry_type: "action:rollback",
      parents,
      ...(plan.targetVertexId !== undefined ? { compensates_vertex_id: plan.targetVertexId } : {}),
      data: {
        action_id: plan.actionId,
        compensation_action: plan.compensationAction,
        compensation_executed: true,
        snapshot_hash: plan.backup.snapshotHash,
        tool: plan.tool,
      },
    });
    const auditVerif = helix.sealVerificationRung({
      ...(options.ts !== undefined ? { ts: options.ts } : {}),
      kind: "rollback_audit",
      witness_id: options.witnessId ?? "rollback-auditor",
      metadata: {
        action_id: plan.actionId,
        compensated_vertex_id: plan.targetVertexId ?? null,
        rollback_vertex_id: rbEntry.vertex_id,
        snapshot_hash: plan.backup.snapshotHash,
      },
      ...(options.signatures ? { signatures: options.signatures } : {}),
    });

    this.plans.delete(actionId);
    this.actionSession.delete(actionId);
    this.persist();

    return {
      actionId,
      success: true,
      compensationApplied: plan.compensationAction,
      stateUndone: true,
      mode: "state_undone",
      rollbackVertexId: rbEntry.vertex_id,
      auditVerifId: auditVerif.verif_id,
    };
  }

  rollbackSession(sessionId: string): RollbackResult[] {
    const actionIds = this.sessionActions.get(sessionId) ?? [];
    const results: RollbackResult[] = [];
    const remaining: string[] = [];

    for (const id of [...actionIds].reverse()) {
      const result = this.rollback(id);
      results.push(result);
      if (!result.success) {
        remaining.unshift(id);
      }
    }

    if (remaining.length === 0) {
      this.sessionActions.delete(sessionId);
    } else {
      this.sessionActions.set(sessionId, remaining);
    }
    this.persist();
    return results;
  }

  getPlan(actionId: string): CompensationPlan | null {
    return this.plans.get(actionId) ?? null;
  }

  getSessionPlans(sessionId: string): CompensationPlan[] {
    const actionIds = this.sessionActions.get(sessionId) ?? [];
    return actionIds
      .map((id) => this.plans.get(id))
      .filter((p): p is CompensationPlan => p !== undefined);
  }

  private defaultCompensationExecutor(
    action: Record<string, unknown>,
    plan: CompensationPlan,
  ): boolean {
    const tool = String(action.tool ?? "");
    switch (tool) {
      case "aep:delete_element":
      case "aep:create_element":
      case "aep:update_element":
      case "aep:update_skin":
      case "aep:update_registry": {
        const targetLedger = this.ledgerForAction(plan.actionId);
        if (!targetLedger) return false;
        targetLedger.append("aep:compensate", {
          compensation: action,
          backupPath: plan.backup.path,
          snapshotHash: plan.backup.snapshotHash,
          stateUndone: false,
          compensationOnly: true,
        });
        return true;
      }
      default:
        return false;
    }
  }

  static buildAEPCompensation(
    actionId: string,
    tool: string,
    input: Record<string, unknown>,
    previousState?: Record<string, unknown>,
    targetVertexId?: string,
  ): CompensationPlan {
    let compensationAction: Record<string, unknown> | null = null;
    let backupPath: string;
    let backupContent: string;

    switch (tool) {
      case "aep:create_element":
        compensationAction = {
          tool: "aep:delete_element",
          input: { id: input.id },
        };
        backupPath = `aep:element:${String(input.id)}`;
        backupContent = JSON.stringify(input);
        break;

      case "aep:delete_element":
        backupPath = `aep:element:${String(input.id)}`;
        if (previousState) {
          compensationAction = {
            tool: "aep:create_element",
            input: previousState,
          };
          backupContent = JSON.stringify(previousState);
        } else {
          compensationAction = {
            tool: "aep:create_element",
            input: input,
          };
          backupContent = JSON.stringify(input);
        }
        break;

      case "aep:update_element":
        backupPath = `aep:element:${String(input.id)}`;
        if (previousState) {
          compensationAction = {
            tool: "aep:update_element",
            input: previousState,
          };
          backupContent = JSON.stringify(previousState);
        } else {
          backupContent = JSON.stringify(input);
        }
        break;

      case "aep:update_skin":
        backupPath = "aep:skin";
        if (previousState) {
          compensationAction = {
            tool: "aep:update_skin",
            input: previousState,
          };
          backupContent = JSON.stringify(previousState);
        } else {
          backupContent = JSON.stringify(input);
        }
        break;

      case "aep:update_registry":
        backupPath = "aep:registry";
        if (previousState) {
          compensationAction = {
            tool: "aep:update_registry",
            input: previousState,
          };
          backupContent = JSON.stringify(previousState);
        } else {
          backupContent = JSON.stringify(input);
        }
        break;

      default:
        backupPath = `aep:generic:${tool}`;
        backupContent = JSON.stringify(input);
        break;
    }

    return {
      actionId,
      tool,
      originalInput: input,
      compensationAction,
      backup: {
        path: backupPath,
        content: backupContent,
        snapshotHash: sha256(backupContent),
      },
      ...(targetVertexId !== undefined ? { targetVertexId } : {}),
    };
  }
}
