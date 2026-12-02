#!/usr/bin/env node

import { resolve, sep } from "node:path";
import { buildFcaContextFromChain, explainIntent, verifyChain } from "./ledger.mjs";
import { buildPolicyLatticeView } from "../../hyperlattice/lib/policy-lattice.mjs";
import {
  resolveEvidenceLedgerDir,
  summarizeEvidenceSession,
} from "./evidence-link.mjs";
import { historyIntentKnots, searchIntentKnots } from "./intent-knots.mjs";
import {
  DependencyGraph,
  GEOMETRY_ID,
  StructuringElement,
} from "./geometry.mjs";

/**
 * Rich intent explanation: ledger chain + evidence sessions + intent knots +
 * policy lattice summary + Dual-Galois Morpho-Logic and bounded-window FCA audit.
 * @param {string} dataDir
 * @param {string} intentId
 * @param {{ activeLrps?: string[], ledgerDir?: string, memoryStore?: string, allowanceSteps?: number }} [opts]
 */
export function explainIntentRich(dataDir, intentId, opts = {}) {
  const base = explainIntent(dataDir, intentId);
  const activeLrps = opts.activeLrps ?? [];

  const policyView = buildPolicyLatticeView(activeLrps);
  const chainVerify = verifyChain(dataDir);

  const evidenceRefs = (base.solidify_chain ?? [])
    .map((e) => e.evidence_ledger_ref)
    .filter(Boolean);
  const ledgerDir = resolveEvidenceLedgerDir(dataDir, opts.ledgerDir);
  const allowedRoots = [resolve(dataDir), resolve(ledgerDir)];
  const safeRefLedgerDir = (candidate) => {
    if (typeof candidate !== "string" || !candidate.trim()) return ledgerDir;
    const resolved = resolve(candidate);
    const within = allowedRoots.some(
      (root) => resolved === root || resolved.startsWith(root + sep),
    );
    return within ? resolved : ledgerDir;
  };
  const evidence_sessions = evidenceRefs.map((ref) =>
    summarizeEvidenceSession(safeRefLedgerDir(ref.ledger_dir), ref.session_id),
  );

  const intent_knots = {
    history: historyIntentKnots(intentId, { dataDir, memoryStore: opts.memoryStore }),
    nearest: searchIntentKnots(intentId, { dataDir, memoryStore: opts.memoryStore, limit: 5 }),
  };

  const git = {
    at_propose: base.git_refs_propose ?? null,
    at_solidify: (base.solidify_chain ?? [])
      .map((e) => e.git_refs)
      .filter(Boolean),
  };

  const declaredComponents = new Set([
    ...(base.declaration?.declared_components ?? []),
    ...(base.blast_radius?.impact?.components ?? []),
  ]);
  const graph = DependencyGraph.aepDefault();
  const se = StructuringElement.fromGraph(graph, declaredComponents, 1, true);
  const allowanceSteps = opts.allowanceSteps ?? 1;
  const dilatedEnvelope = Array.from(se.dilateSteps(declaredComponents, allowanceSteps)).sort();
  const fcaContext = buildFcaContextFromChain(dataDir);
  const fcaReport = fcaContext.evaluateImplications(declaredComponents, 2);

  const betti0 = graph.betti0(declaredComponents);
  const topology =
    declaredComponents.size === 0
      ? "empty"
      : betti0 === 1
        ? declaredComponents.size === 1
          ? "singleton"
          : "connected"
        : "disconnected";

  return {
    ...base,
    git,
    topology,
    geometry: GEOMETRY_ID,
    geometry_summary: {
      declared_components: Array.from(declaredComponents).sort(),
      dilated_envelope: dilatedEnvelope,
      betti_0: betti0,
      fca: fcaReport,
    },
    provenance: {
      chain_valid: chainVerify.valid,
      chain_length: chainVerify.length ?? 0,
      chain_broken_at: chainVerify.broken_at ?? null,
    },
    evidence_sessions,
    intent_knots,
    policy_lattice_summary: {
      hierarchy: (policyView.hierarchy ?? []).map((h) => ({
        id: h.id,
        label: h.label,
        level: h.level,
      })),
      active_lrp_ids: (policyView.active_lrps ?? []).map((l) => l.id),
      channel_bindings: (policyView.channel_bindings ?? []).length,
    },
  };
}
