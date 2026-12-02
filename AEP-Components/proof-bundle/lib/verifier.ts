import { createHash, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import type { ProofBundle, BundleVerification } from "./types.js";
import { DEFAULT_RELIABILITY_WEIGHTS } from "./types.js";
import { AgentIdentityManager } from "../../identity/lib/manager.js";
import type { IdentityVerifyOptions } from "../../identity/lib/types.js";
import { MerkleTree, Rfc6962MerkleTree } from "../../evidence-ledger/lib/ledger/merkle.js";
import { ProofBundleBuilder } from "./builder.js";
import { verifyCovenantSignature } from "../../covenant/lib/evaluator.js";
import type { LedgerEntry } from "../../evidence-ledger/lib/ledger/types.js";
import { computeEntrySeal } from "../../evidence-ledger/lib/ledger/ledger.js";
import {
  verifyWitnessSignature,
  type HelicalEvidenceLedger,
  type HelixVerifyOptions,
} from "../../evidence-ledger/lib/ledger/helix.js";

const LEDGER_ZERO_HASH =
  "sha256:0000000000000000000000000000000000000000000000000000000000000000";

function deepCanonicalize(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(deepCanonicalize);
  if (value !== null && typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const ordered: Record<string, unknown> = {};
    for (const key of Object.keys(obj).sort()) {
      ordered[key] = deepCanonicalize(obj[key]);
    }
    return ordered;
  }
  return value;
}

function computeLedgerEntryHash(
  prevHash: string,
  type: string,
  data: Record<string, unknown>,
): string {
  const payload = prevHash + type + JSON.stringify(deepCanonicalize(data));
  return `sha256:${createHash("sha256").update(payload).digest("hex")}`;
}

export interface ProofBundleVerifyOptions extends IdentityVerifyOptions {
  /** Trusted PEM public keys authorized to sign attached covenants. */
  covenantTrustKeys?: readonly string[];
}

export class ProofBundleVerifier {
  private readonly defaultOptions: ProofBundleVerifyOptions | undefined;

  constructor(options?: ProofBundleVerifyOptions) {
    this.defaultOptions = options;
  }

  verify(bundle: ProofBundle, options?: ProofBundleVerifyOptions): BundleVerification {
    const errors: string[] = [];
    const mergedOptions: ProofBundleVerifyOptions = {
      ...this.defaultOptions,
      ...options,
      allowSelfSigned: options?.allowSelfSigned ?? this.defaultOptions?.allowSelfSigned ?? false,
    };

    const signatureValid = this.verifySignature(bundle);
    if (!signatureValid) {
      errors.push("Bundle signature verification failed.");
    }

    const identityValid = AgentIdentityManager.verify(bundle.agent, mergedOptions);
    if (!identityValid) {
      errors.push("Agent identity signature or trust-anchor verification failed.");
    }

    let covenantValid = true;
    if (bundle.covenant !== null) {
      if (!bundle.covenant.name || !Array.isArray(bundle.covenant.rules)) {
        covenantValid = false;
        errors.push("Covenant structure is invalid: missing name or rules.");
      } else if (
        bundle.covenant.requireSignature ||
        bundle.covenant.signature ||
        bundle.covenant.signingPublicKey
      ) {
        const trustedCovenantKeys: string[] = [
          ...(mergedOptions.covenantTrustKeys ?? []),
          ...Object.values(mergedOptions.trustAnchors?.trustedIssuers ?? {}),
          ...Object.values(mergedOptions.trustAnchors?.pinnedAgentKeys ?? {}),
        ];
        if (
          !verifyCovenantSignature(bundle.covenant, {
            trustedPublicKeys: trustedCovenantKeys,
            allowSelfSigned: mergedOptions.allowSelfSigned === true,
          })
        ) {
          covenantValid = false;
          errors.push("Covenant signature or trust-anchor verification failed.");
        }
      }
    }

    const identityExpired = AgentIdentityManager.isExpired(bundle.agent);
    if (identityExpired) {
      errors.push("Agent identity has expired.");
    }

    const valid = signatureValid && identityValid && covenantValid && !identityExpired;

    return {
      valid,
      signatureValid,
      identityValid,
      covenantValid,
      identityExpired,
      ledgerHashMatch: null,
      merkleRootMatch: null,
      errors,
    };
  }

  verifyWithLedger(
    bundle: ProofBundle,
    ledgerPath: string,
    options?: ProofBundleVerifyOptions,
  ): BundleVerification {
    const baseResult = this.verify(bundle, options);

    let ledgerHashMatch = false;
    let merkleRootMatch = false;
    let ledgerContent = "";
    try {
      ledgerContent = readFileSync(ledgerPath, "utf-8");
      const computedHash =
        "sha256:" + createHash("sha256").update(ledgerContent).digest("hex");
      ledgerHashMatch = computedHash === bundle.ledgerHash;
      if (!ledgerHashMatch) {
        baseResult.errors.push(
          `Ledger hash mismatch: computed ${computedHash}, bundle has ${bundle.ledgerHash}.`,
        );
      }
    } catch (err) {
      baseResult.errors.push(
        `Failed to read ledger file: ${err instanceof Error ? err.message : String(err)}`,
      );
    }

    let chainValid = true;
    let entryCountValid = true;
    let reliabilityValid = true;
    try {
      ledgerContent = ledgerContent.trim();
      const parsedEntries: LedgerEntry[] = [];
      if (ledgerContent) {
        const lines = ledgerContent.split("\n").filter((l) => l.trim());
        const entryStrings = lines.map((line) => {
          const entry = JSON.parse(line) as LedgerEntry;
          parsedEntries.push(entry);
          return JSON.stringify(entry);
        });
        const computedRoot = MerkleTree.computeRoot(entryStrings);
        merkleRootMatch = computedRoot === bundle.merkleRoot;
        if (!merkleRootMatch) {
          baseResult.errors.push(
            `Merkle root mismatch: computed ${computedRoot}, bundle has ${bundle.merkleRoot}.`,
          );
        }

        let expectedPrev = LEDGER_ZERO_HASH;
        for (let idx = 0; idx < parsedEntries.length; idx++) {
          const entry = parsedEntries[idx];
          if (!entry) continue;
          if (entry.seq !== idx + 1) {
            chainValid = false;
            baseResult.errors.push(
              `Ledger sequence discontinuity at index ${idx}: expected ${idx + 1}, got ${entry.seq}.`,
            );
            break;
          }
          if (entry.prev !== expectedPrev) {
            chainValid = false;
            baseResult.errors.push(
              `Ledger hash chain broken at seq ${entry.seq}: prev mismatch.`,
            );
            break;
          }
          const expectedHash = computeLedgerEntryHash(
            entry.prev,
            entry.type,
            (entry.data ?? {}) as Record<string, unknown>,
          );
          if (entry.hash !== expectedHash) {
            chainValid = false;
            baseResult.errors.push(
              `Ledger hash chain broken at seq ${entry.seq}: entry hash mismatch.`,
            );
            break;
          }
          if (typeof entry.entrySeal !== "string" || entry.entrySeal.length === 0) {
            chainValid = false;
            baseResult.errors.push(
              `Ledger missing required full-field entrySeal at seq ${entry.seq} (DENY on miss).`,
            );
            break;
          }
          const expectedSeal = computeEntrySeal(bundle.sessionReport.sessionId, entry);
          if (entry.entrySeal !== expectedSeal) {
            chainValid = false;
            baseResult.errors.push(
              `Ledger full-field entrySeal tamper detected at seq ${entry.seq}.`,
            );
            break;
          }
          expectedPrev = entry.hash;
        }
      } else {
        const emptyRoot = MerkleTree.hash("");
        merkleRootMatch = emptyRoot === bundle.merkleRoot;
        if (!merkleRootMatch) {
          baseResult.errors.push("Merkle root mismatch for empty ledger.");
        }
      }

      if (parsedEntries.length !== bundle.entryCount) {
        entryCountValid = false;
        baseResult.errors.push(
          `Entry count mismatch: ledger has ${parsedEntries.length}, bundle claims ${bundle.entryCount}.`,
        );
      }

      if (bundle.reliabilityIndex) {
        const expectedRel = ProofBundleBuilder.computeReliability(
          parsedEntries,
          bundle.driftScore,
          DEFAULT_RELIABILITY_WEIGHTS,
          bundle.reliabilityIndex.mlScore,
        );
        const rel = bundle.reliabilityIndex;
        const fieldsOk =
          Number.isFinite(rel.theta) &&
          rel.theta >= 0 &&
          rel.theta <= 1 &&
          Math.abs(rel.hardComplianceRate - expectedRel.hardComplianceRate) <= 1e-3 &&
          Math.abs(rel.softRecoveryRate - expectedRel.softRecoveryRate) <= 1e-3 &&
          Math.abs(rel.driftScore - expectedRel.driftScore) <= 1e-3 &&
          Math.abs(rel.scannerPassRate - expectedRel.scannerPassRate) <= 1e-3;
        if (!fieldsOk) {
          reliabilityValid = false;
          baseResult.errors.push(
            `Reliability index mismatch: ledger rates do not match bundle reliabilityIndex (theta=${rel.theta}).`,
          );
        }
      }
    } catch (err) {
      chainValid = false;
      if (!baseResult.errors.some((e) => e.includes("Failed to read"))) {
        baseResult.errors.push(
          `Failed to compute Merkle root: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }

    const valid =
      baseResult.signatureValid &&
      baseResult.identityValid &&
      baseResult.covenantValid &&
      !baseResult.identityExpired &&
      ledgerHashMatch &&
      merkleRootMatch &&
      chainValid &&
      entryCountValid &&
      reliabilityValid;

    return {
      ...baseResult,
      valid,
      ledgerHashMatch,
      merkleRootMatch,
    };
  }

  /**
   * Verify a `ProofBundle` against a Coupled Double-Helix Dual-DAG (`HelicalEvidenceLedger`),
   * checking RFC 6962 root, append-only consistency proof, helical acyclicity, quorum and
   * optional post-quantum ML-DSA-65 witness signature (DENY on miss).
   */
  verifyWithHelix(
    bundle: ProofBundle,
    helix: HelicalEvidenceLedger,
    options?: {
      identity?: IdentityVerifyOptions;
      helixOptions?: HelixVerifyOptions;
    },
  ): BundleVerification {
    const base = this.verify(bundle, options?.identity);
    const hp = bundle.helicalProof;
    if (!hp) {
      base.errors.push("Bundle is missing required helicalProof section (DENY on miss).");
      return {
        ...base,
        valid: false,
        helicalValid: false,
        consistencyValid: false,
        pqSignatureValid: false,
      };
    }

    const report = helix.verifyHelix(options?.helixOptions);
    let helicalValid = report.valid;
    if (!report.valid) {
      for (const e of report.errors) base.errors.push(`Helix: ${e}`);
    }

    const leafIds = helix.entries.map((e) => e.vertex_id);
    const computedRfcRoot = Rfc6962MerkleTree.computeRoot(leafIds);
    const merkleRootMatch = computedRfcRoot === hp.rfc6962Root;
    if (!merkleRootMatch) {
      helicalValid = false;
      base.errors.push(
        `RFC 6962 root mismatch: computed ${computedRfcRoot}, bundle has ${hp.rfc6962Root}.`,
      );
    }

    const latestVerifId = helix.verifications.at(-1)?.verif_id ?? null;
    if (hp.latestVerifId !== latestVerifId) {
      helicalValid = false;
      base.errors.push(
        `Helical latestVerifId mismatch: helix has ${latestVerifId ?? "null"}, bundle has ${hp.latestVerifId ?? "null"}.`,
      );
    }

    let consistencyValid = true;
    if (hp.previousRoot !== undefined && hp.previousSize !== undefined) {
      consistencyValid = Rfc6962MerkleTree.verifyConsistencyProof(
        hp.previousRoot,
        hp.previousSize,
        hp.rfc6962Root,
        leafIds.length,
        hp.consistencyProof ?? [],
      );
      if (!consistencyValid) {
        base.errors.push("RFC 6962 append-only consistency proof failed (DENY on miss).");
      }
    }

    let pqSignatureValid = true;
    if (hp.pqSignature !== undefined) {
      const msg = `${helix.sessionId}:${leafIds.length}:${hp.rfc6962Root}:${hp.latestVerifId ?? "none"}`;
      pqSignatureValid = verifyWitnessSignature(msg, hp.pqSignature);
      if (!pqSignatureValid) {
        base.errors.push("Helical post-quantum witness signature verification failed (DENY on miss).");
      }
    }

    const valid =
      base.valid && helicalValid && merkleRootMatch && consistencyValid && pqSignatureValid;

    return {
      ...base,
      valid,
      merkleRootMatch,
      helicalValid,
      consistencyValid,
      pqSignatureValid,
    };
  }

  private verifySignature(bundle: ProofBundle): boolean {
    if (!bundle.signature || !bundle.agent.publicKey) return false;

    const payload = ProofBundleBuilder.serializeForSigning(bundle);
    const sigBuf = Buffer.from(bundle.signature, "base64");

    try {
      return verify(
        null,
        Buffer.from(payload),
        { key: bundle.agent.publicKey, format: "pem", type: "spki" },
        sigBuf,
      );
    } catch {
      try {
        return verify(
          "sha256",
          Buffer.from(payload),
          { key: bundle.agent.publicKey, format: "pem", type: "spki" },
          sigBuf,
        );
      } catch {
        return false;
      }
    }
  }
}
