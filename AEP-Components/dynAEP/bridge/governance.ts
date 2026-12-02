// =============================================================================
// dynAEP Governed Lattice Change Proposals (TypeScript parity with governance.rs)
// - Sealed change proposals evaluated via collect-all Admit pass
// - Additive / tightening mutations apply live only after Admit passes
// - Destructive / loosening mutations stage for next restart (never weaken live)
// - Before and after lattice digests recorded to the Evidence Ledger sink
// =============================================================================

import { canonicalJson, sha256Hex } from "./causal.js";
import {
  ActionLattice,
  type LatticeConfig,
  type LatticeConstraint,
  type LatticeNode,
} from "./lattice/index.js";

export type LatticeMutation =
  | { kind: "add_action"; id: string; node: Omit<LatticeNode, "id"> }
  | { kind: "add_constraint"; action_path: string; constraint: LatticeConstraint }
  | { kind: "add_parent"; action_path: string; parent: string }
  | { kind: "remove_action"; id: string }
  | { kind: "remove_constraint"; action_path: string; index: number }
  | { kind: "remove_parent"; action_path: string; parent: string }
  | { kind: "update_permissions"; action_path: string; agent_permission: string[] };

export interface LatticeChangeProposal {
  proposal_id: string;
  proposer: string;
  authority: string;
  mutations: LatticeMutation[];
  reason: string;
  submitted_at_ms: number;
  seal_sha256: string;
}

export interface GovernanceWall {
  id: string;
  family: "governance";
  closed: boolean;
  reason: string;
}

export interface EvidenceLedgerSink {
  append(entry: Record<string, unknown>): void;
}

export interface LatticeChangeAuditEntry {
  kind: "dynaep:lattice_change";
  proposal_id: string;
  proposer: string;
  authority: string;
  allow: boolean;
  applied_live: boolean;
  staged_for_restart: boolean;
  before_digest: string;
  after_digest: string;
  closed_walls: string[];
  recorded_at_ms: number;
  entry_sha256: string;
}

export interface LatticeChangeDecision {
  allow: boolean;
  applied_live: boolean;
  staged_for_restart: boolean;
  before_digest: string;
  after_digest: string;
  walls: GovernanceWall[];
  closed: GovernanceWall[];
  audit_entry: LatticeChangeAuditEntry;
}

export interface LatticeGovernanceConfig {
  authorizedAuthorities?: string[];
  ledgerSink?: EvidenceLedgerSink;
}

/** Deterministic SHA-256 digest of a lattice configuration. */
export function computeLatticeDigest(latticeOrConfig: ActionLattice | LatticeConfig): string {
  const cfg = latticeOrConfig instanceof ActionLattice ? latticeOrConfig.toConfig() : latticeOrConfig;
  return sha256Hex(canonicalJson(cfg));
}

/** Compute the canonical SHA-256 seal of a lattice change proposal body. */
export function computeProposalSeal(proposal: Omit<LatticeChangeProposal, "seal_sha256">): string {
  return sha256Hex(
    canonicalJson({
      proposal_id: proposal.proposal_id,
      proposer: proposal.proposer,
      authority: proposal.authority,
      mutations: proposal.mutations,
      reason: proposal.reason,
      submitted_at_ms: proposal.submitted_at_ms,
    }),
  );
}

/** Build a sealed lattice change proposal. */
export function sealLatticeChangeProposal(
  input: Omit<LatticeChangeProposal, "seal_sha256">,
): LatticeChangeProposal {
  return {
    ...input,
    seal_sha256: computeProposalSeal(input),
  };
}

function isDestructiveMutation(mut: LatticeMutation, currentConfig: LatticeConfig): boolean {
  if (mut.kind === "remove_action" || mut.kind === "remove_constraint" || mut.kind === "remove_parent") {
    return true;
  }
  if (mut.kind === "update_permissions") {
    const existing = currentConfig.actions[mut.action_path];
    if (!existing) return true;
    const prevSet = new Set(existing.agent_permission ?? []);
    // Widening permissions (adding new principals or "*") is destructive/loosening.
    for (const p of mut.agent_permission) {
      if (!prevSet.has(p)) return true;
    }
    return false;
  }
  return false;
}

function applyMutationsToCopy(base: LatticeConfig, mutations: LatticeMutation[]): LatticeConfig {
  const next: LatticeConfig = {
    aep_version: base.aep_version,
    dynaep_version: base.dynaep_version,
    lattice_revision: (base.lattice_revision ?? 1) + 1,
    actions: {},
  };
  for (const [id, node] of Object.entries(base.actions)) {
    next.actions[id] = {
      label: node.label,
      category: node.category,
      parents: [...node.parents],
      children: [...node.children],
      constraints: node.constraints.map((c) => ({ ...c })),
      agent_permission: [...node.agent_permission],
      ...(node.consume_parents !== undefined ? { consume_parents: node.consume_parents } : {}),
    };
  }

  for (const mut of mutations) {
    switch (mut.kind) {
      case "add_action": {
        if (next.actions[mut.id]) {
          throw new Error(`action '${mut.id}' already exists`);
        }
        next.actions[mut.id] = {
          label: mut.node.label,
          category: mut.node.category,
          parents: [...(mut.node.parents ?? [])],
          children: [...(mut.node.children ?? [])],
          constraints: (mut.node.constraints ?? []).map((c) => ({ ...c })),
          agent_permission: [...(mut.node.agent_permission ?? [])],
          ...(mut.node.consume_parents !== undefined ? { consume_parents: mut.node.consume_parents } : {}),
        };
        for (const p of mut.node.parents ?? []) {
          const parentNode = next.actions[p];
          if (parentNode && !parentNode.children.includes(mut.id)) {
            parentNode.children.push(mut.id);
          }
        }
        break;
      }
      case "add_constraint": {
        const node = next.actions[mut.action_path];
        if (!node) throw new Error(`unknown action '${mut.action_path}'`);
        node.constraints.push({ ...mut.constraint });
        break;
      }
      case "add_parent": {
        const node = next.actions[mut.action_path];
        const parentNode = next.actions[mut.parent];
        if (!node) throw new Error(`unknown action '${mut.action_path}'`);
        if (!parentNode) throw new Error(`unknown parent '${mut.parent}'`);
        if (!node.parents.includes(mut.parent)) node.parents.push(mut.parent);
        if (!parentNode.children.includes(mut.action_path)) parentNode.children.push(mut.action_path);
        break;
      }
      case "remove_action": {
        if (!next.actions[mut.id]) throw new Error(`unknown action '${mut.id}'`);
        delete next.actions[mut.id];
        for (const node of Object.values(next.actions)) {
          node.parents = node.parents.filter((p) => p !== mut.id);
          node.children = node.children.filter((c) => c !== mut.id);
        }
        break;
      }
      case "remove_constraint": {
        const node = next.actions[mut.action_path];
        if (!node) throw new Error(`unknown action '${mut.action_path}'`);
        if (mut.index < 0 || mut.index >= node.constraints.length) {
          throw new Error(`constraint index ${mut.index} out of bounds for '${mut.action_path}'`);
        }
        node.constraints.splice(mut.index, 1);
        break;
      }
      case "remove_parent": {
        const node = next.actions[mut.action_path];
        if (!node) throw new Error(`unknown action '${mut.action_path}'`);
        node.parents = node.parents.filter((p) => p !== mut.parent);
        const parentNode = next.actions[mut.parent];
        if (parentNode) {
          parentNode.children = parentNode.children.filter((c) => c !== mut.action_path);
        }
        break;
      }
      case "update_permissions": {
        const node = next.actions[mut.action_path];
        if (!node) throw new Error(`unknown action '${mut.action_path}'`);
        node.agent_permission = [...mut.agent_permission];
        break;
      }
    }
  }
  return next;
}

export class LatticeChangeGovernor {
  private readonly authorizedAuthorities: Set<string>;
  private readonly ledgerSink: EvidenceLedgerSink | undefined;
  private stagedRestartConfig: LatticeConfig | null = null;
  readonly auditLog: LatticeChangeAuditEntry[] = [];

  constructor(cfg: LatticeGovernanceConfig = {}) {
    this.authorizedAuthorities = new Set(
      cfg.authorizedAuthorities ?? ["operator", "lattice-governor", "system"],
    );
    this.ledgerSink = cfg.ledgerSink;
  }

  /** Retrieve a destructive change staged for the next restart, if any. */
  getStagedRestartConfig(): LatticeConfig | null {
    return this.stagedRestartConfig;
  }

  /** Evaluate and (when admitted) apply or stage a sealed lattice change proposal. */
  propose(
    lattice: ActionLattice,
    proposal: LatticeChangeProposal,
    nowMs: number = Date.now(),
  ): LatticeChangeDecision {
    const currentConfig = lattice.toConfig();
    const beforeDigest = computeLatticeDigest(currentConfig);
    const walls: GovernanceWall[] = [];

    // Wall 1: Cryptographic seal check
    const expectedSeal = computeProposalSeal({
      proposal_id: proposal.proposal_id,
      proposer: proposal.proposer,
      authority: proposal.authority,
      mutations: proposal.mutations,
      reason: proposal.reason,
      submitted_at_ms: proposal.submitted_at_ms,
    });
    const sealOk = Boolean(proposal.seal_sha256) && proposal.seal_sha256 === expectedSeal;
    walls.push({
      id: "governance.seal",
      family: "governance",
      closed: !sealOk,
      reason: sealOk ? "proposal seal verified" : "proposal seal_sha256 mismatch or missing",
    });

    // Wall 2: Authority check
    const authOk = this.authorizedAuthorities.has(proposal.authority);
    walls.push({
      id: "governance.authority",
      family: "governance",
      closed: !authOk,
      reason: authOk
        ? `authority '${proposal.authority}' authorized`
        : `authority '${proposal.authority}' not authorized for lattice changes`,
    });

    // Wall 3: Non-empty mutations
    const nonEmpty = Array.isArray(proposal.mutations) && proposal.mutations.length > 0;
    walls.push({
      id: "governance.mutations",
      family: "governance",
      closed: !nonEmpty,
      reason: nonEmpty ? "mutations present" : "proposal contains no mutations",
    });

    // Wall 4: Simulate candidate DAG + cycle/reference validation
    let candidateConfig: LatticeConfig | null = null;
    let dagError = "";
    if (nonEmpty) {
      try {
        const candidate = applyMutationsToCopy(currentConfig, proposal.mutations);
        // Full reference + cycle + ancestor closure check via fresh ActionLattice
        const validator = new ActionLattice();
        validator.load(candidate);
        candidateConfig = candidate;
      } catch (err) {
        dagError = err instanceof Error ? err.message : String(err);
      }
    } else {
      dagError = "skipped due to empty mutations";
    }
    walls.push({
      id: "governance.dag_valid",
      family: "governance",
      closed: candidateConfig === null,
      reason: candidateConfig ? "candidate lattice acyclic and valid" : dagError,
    });

    walls.sort((a, b) => a.id.localeCompare(b.id));
    const closed = walls.filter((w) => w.closed);
    const allow = closed.length === 0 && candidateConfig !== null;

    let appliedLive = false;
    let stagedForRestart = false;
    let afterDigest = beforeDigest;

    if (allow && candidateConfig) {
      const destructive = proposal.mutations.some((m) => isDestructiveMutation(m, currentConfig));
      afterDigest = computeLatticeDigest(candidateConfig);
      if (destructive) {
        this.stagedRestartConfig = candidateConfig;
        stagedForRestart = true;
      } else {
        lattice.load(candidateConfig);
        appliedLive = true;
      }
    }

    const entryBody = {
      kind: "dynaep:lattice_change" as const,
      proposal_id: proposal.proposal_id,
      proposer: proposal.proposer,
      authority: proposal.authority,
      allow,
      applied_live: appliedLive,
      staged_for_restart: stagedForRestart,
      before_digest: beforeDigest,
      after_digest: afterDigest,
      closed_walls: closed.map((w) => w.id),
      recorded_at_ms: nowMs,
    };
    const auditEntry: LatticeChangeAuditEntry = {
      ...entryBody,
      entry_sha256: sha256Hex(canonicalJson(entryBody)),
    };
    this.auditLog.push(auditEntry);
    this.ledgerSink?.append(auditEntry as unknown as Record<string, unknown>);

    return {
      allow,
      applied_live: appliedLive,
      staged_for_restart: stagedForRestart,
      before_digest: beforeDigest,
      after_digest: afterDigest,
      walls,
      closed,
      audit_entry: auditEntry,
    };
  }
}
