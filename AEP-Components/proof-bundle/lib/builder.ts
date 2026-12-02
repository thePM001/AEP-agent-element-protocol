import { createHash, sign, randomUUID } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import type {
  HelicalBundleProof,
  ProofBundle,
  ReliabilityIndex,
  ReliabilityWeights,
} from "./types.js";
import { DEFAULT_RELIABILITY_WEIGHTS } from "./types.js";
import type { AgentIdentity } from "../../identity/lib/types.js";
import type { CovenantSpec } from "../../covenant/lib/types.js";
import type { SessionReport } from "../../session/lib/session.js";
import type { TaskTree } from "../../decomposition/lib/types.js";
import { MerkleTree, Rfc6962MerkleTree } from "../../evidence-ledger/lib/ledger/merkle.js";
import type { EvidenceLedger } from "../../evidence-ledger/lib/ledger/ledger.js";
import type { LedgerEntry } from "../../evidence-ledger/lib/ledger/types.js";
import type {
  HelicalEvidenceLedger,
  WitnessSignature,
} from "../../evidence-ledger/lib/ledger/helix.js";
import { quantumSign } from "../../evidence-ledger/lib/ledger/quantum.js";

export interface ProofBundleBuildContext {
  sessionReport: SessionReport;
  agent: AgentIdentity;
  covenant: CovenantSpec | null;
  isolation_class: string;
  driftScore: number;
  ledger: EvidenceLedger;
  taskTree?: TaskTree | null;
  reliabilityWeights?: ReliabilityWeights;
  /** Optional Coupled Double-Helix Dual-DAG ledger to bind RFC 6962 root, consistency proof and quorum. */
  helix?: HelicalEvidenceLedger;
  previousRoot?: string;
  previousSize?: number;
  /** Optional ML-DSA-65 witness key to attach a post-quantum signature to `helicalProof`. */
  pqWitnessKey?: { witnessId: string; publicKey: string; privateKey: string };
}

export class ProofBundleBuilder {
  build(context: ProofBundleBuildContext, privateKey: string): ProofBundle {
    const entries = context.ledger.entries();
    const entryStrings = entries.map((e) => JSON.stringify(e));

    const merkleRoot =
      entryStrings.length > 0
        ? MerkleTree.computeRoot(entryStrings)
        : MerkleTree.hash("");

    const ledgerContent = entryStrings.map((s) => s + "\n").join("");
    const ledgerHash =
      "sha256:" +
      createHash("sha256").update(ledgerContent).digest("hex");

    const reliabilityIndex = ProofBundleBuilder.computeReliability(
      entries,
      context.driftScore,
      context.reliabilityWeights ?? DEFAULT_RELIABILITY_WEIGHTS,
    );

    let helicalProof: HelicalBundleProof | undefined;
    if (context.helix) {
      const report = context.helix.verifyHelix();
      if (!report.valid) {
        throw new Error(
          `Cannot build proof bundle from invalid helical ledger (DENY on miss): ${report.errors.join("; ")}`,
        );
      }
      const leafIds = context.helix.entries.map((e) => e.vertex_id);
      const rfc6962Tree = new Rfc6962MerkleTree(leafIds);
      const rfc6962Root = rfc6962Tree.getRoot();
      const latestVerifId = context.helix.verifications.at(-1)?.verif_id ?? null;

      let consistencyProof: string[] | undefined;
      if (context.previousRoot !== undefined && context.previousSize !== undefined) {
        consistencyProof = rfc6962Tree.generateConsistencyProof(context.previousSize);
      }

      let pqSignature: WitnessSignature | undefined;
      if (context.pqWitnessKey) {
        const msg = `${context.helix.sessionId}:${leafIds.length}:${rfc6962Root}:${latestVerifId ?? "none"}`;
        const signed = quantumSign(
          msg,
          context.pqWitnessKey.privateKey,
          context.pqWitnessKey.publicKey,
        );
        pqSignature = {
          algorithm: signed.algorithm,
          witness_id: context.pqWitnessKey.witnessId,
          public_key_hex: signed.publicKey,
          signature_hex: signed.signature,
        };
      }

      helicalProof = {
        rfc6962Root,
        latestVerifId,
        latestHelicalTurn: report.latest_helical_turn,
        effectiveQuorum: report.effective_quorum,
        ...(context.previousRoot !== undefined ? { previousRoot: context.previousRoot } : {}),
        ...(context.previousSize !== undefined ? { previousSize: context.previousSize } : {}),
        ...(consistencyProof !== undefined ? { consistencyProof } : {}),
        ...(pqSignature !== undefined ? { pqSignature } : {}),
      };
    }

    const bundle: ProofBundle = {
      bundleId: randomUUID(),
      version: "2.9.0",
      createdAt: new Date().toISOString(),
      agent: context.agent,
      covenant: context.covenant,
      sessionReport: context.sessionReport,
      merkleRoot,
      entryCount: entries.length,
      isolation_class: context.isolation_class,
      driftScore: context.driftScore,
      ledgerHash,
      signature: "",
      taskTree: context.taskTree ?? null,
      reliabilityIndex,
      ...(helicalProof !== undefined ? { helicalProof } : {}),
    };

    const payload = ProofBundleBuilder.serializeForSigning(bundle);
    bundle.signature = ProofBundleBuilder.signPayload(payload, privateKey);

    return bundle;
  }

  toFile(bundle: ProofBundle, path: string): void {
    writeFileSync(path, JSON.stringify(bundle, null, 2) + "\n", "utf-8");
  }

  fromFile(path: string): ProofBundle {
    const content = readFileSync(path, "utf-8");
    return JSON.parse(content) as ProofBundle;
  }

  static computeReliability(
    entries: LedgerEntry[],
    driftScore: number,
    weights: ReliabilityWeights,
    mlScore?: number,
  ): ReliabilityIndex {
    const evaluations = entries.filter((e) => e.type === "action:evaluate");
    const denials = evaluations.filter(
      (e) => (e.data as Record<string, unknown>).decision === "deny",
    );
    const totalEvals = evaluations.length || 1;
    const hardComplianceRate = Math.max(0, Math.min(1, 1 - denials.length / totalEvals));

    const recoveryAttempts = entries.filter((e) => e.type === "recovery:attempt");
    const recoverySuccesses = entries.filter((e) => e.type === "recovery:success");
    const softRecoveryRate =
      recoveryAttempts.length === 0
        ? 1.0
        : Math.min(1, recoverySuccesses.length / recoveryAttempts.length);

    const driftComponent = Math.max(0, Math.min(1, 1 - driftScore));

    const scannerFindings = entries.filter((e) => e.type === "scanner:finding");
    const actionResults = entries.filter((e) => e.type === "action:result");
    const totalScans = actionResults.length || 1;
    const cleanScans = Math.max(0, totalScans - scannerFindings.length);
    const scannerPassRate = Math.min(1, cleanScans / totalScans);

    const mlComponent = mlScore !== undefined ? Math.max(0, Math.min(1, mlScore)) : undefined;
    const mlWeight = mlComponent !== undefined ? (weights.ml ?? 0.20) : 0;

    const theta = Math.max(
      0,
      Math.min(
        1,
        weights.hard * hardComplianceRate +
          weights.recovery * softRecoveryRate +
          weights.drift * driftComponent +
          weights.scanner * scannerPassRate +
          mlWeight * (mlComponent ?? 0),
      ),
    );

    const result: ReliabilityIndex = {
      hardComplianceRate: Math.round(hardComplianceRate * 1000) / 1000,
      softRecoveryRate: Math.round(softRecoveryRate * 1000) / 1000,
      driftScore: Math.round(driftComponent * 1000) / 1000,
      scannerPassRate: Math.round(scannerPassRate * 1000) / 1000,
      theta: Math.round(theta * 1000) / 1000,
    };

    if (mlComponent !== undefined) {
      result.mlScore = Math.round(mlComponent * 1000) / 1000;
    }

    return result;
  }

  static deepCanonicalize(value: unknown): unknown {
    if (Array.isArray(value)) {
      return value.map((v) => ProofBundleBuilder.deepCanonicalize(v));
    }
    if (value !== null && typeof value === "object") {
      const obj = value as Record<string, unknown>;
      const ordered: Record<string, unknown> = {};
      for (const key of Object.keys(obj).sort()) {
        ordered[key] = ProofBundleBuilder.deepCanonicalize(obj[key]);
      }
      return ordered;
    }
    return value;
  }

  static serializeForSigning(bundle: ProofBundle): string {
    const { signature: _, ...fields } = bundle;
    return JSON.stringify(ProofBundleBuilder.deepCanonicalize(fields));
  }

  static signPayload(payload: string, privateKey: string): string {
    try {
      const sig = sign(null, Buffer.from(payload), {
        key: privateKey,
        format: "pem",
        type: "pkcs8",
      });
      return sig.toString("base64");
    } catch {
      try {
        const sig = sign("sha256", Buffer.from(payload), {
          key: privateKey,
          format: "pem",
          type: "pkcs8",
        });
        return sig.toString("base64");
      } catch (err) {
        throw new Error(
          `Proof bundle signing failed (no soft hash fallback): ${err instanceof Error ? err.message : String(err)}`,
          { cause: err },
        );
      }
    }
  }
}
