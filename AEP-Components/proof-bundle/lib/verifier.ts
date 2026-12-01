import { createHash, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import type { ProofBundle, BundleVerification } from "./types.js";
import { DEFAULT_RELIABILITY_WEIGHTS } from "./types.js";
import { AgentIdentityManager } from "../../identity/lib/manager.js";
import type { IdentityVerifyOptions } from "../../identity/lib/types.js";
import { MerkleTree } from "../../evidence-ledger/lib/ledger/merkle.js";
import { ProofBundleBuilder } from "./builder.js";
import { verifyCovenantSignature } from "../../covenant/lib/evaluator.js";
import type { LedgerEntry } from "../../evidence-ledger/lib/ledger/types.js";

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

export class ProofBundleVerifier {
  private readonly defaultOptions: IdentityVerifyOptions | undefined;

  constructor(options?: IdentityVerifyOptions) {
    this.defaultOptions = options;
  }

  verify(bundle: ProofBundle, options?: IdentityVerifyOptions): BundleVerification {
    const errors: string[] = [];
    const mergedOptions: IdentityVerifyOptions = {
      ...this.defaultOptions,
      ...options,
      allowSelfSigned: options?.allowSelfSigned ?? this.defaultOptions?.allowSelfSigned ?? false,
    };

    // 1. Verify bundle signature
    const signatureValid = this.verifySignature(bundle);
    if (!signatureValid) {
      errors.push("Bundle signature verification failed.");
    }

    // 2. Verify agent identity signature and trust anchor (DENY on miss)
    const identityValid = AgentIdentityManager.verify(bundle.agent, mergedOptions);
    if (!identityValid) {
      errors.push("Agent identity signature or trust-anchor verification failed.");
    }

    // 3. Verify covenant integrity and signature (if present)
    let covenantValid = true;
    if (bundle.covenant !== null) {
      if (
        !bundle.covenant.name ||
        !Array.isArray(bundle.covenant.rules)
      ) {
        covenantValid = false;
        errors.push("Covenant structure is invalid: missing name or rules.");
      } else if (
        bundle.covenant.requireSignature ||
        (bundle.covenant.signature && bundle.covenant.signingPublicKey)
      ) {
        if (!verifyCovenantSignature(bundle.covenant)) {
          covenantValid = false;
          errors.push("Covenant signature verification failed.");
        }
      }
    }

    // 4. Check agent identity expiration
    const identityExpired = AgentIdentityManager.isExpired(bundle.agent);
    if (identityExpired) {
      errors.push("Agent identity has expired.");
    }

    const valid =
      signatureValid && identityValid && covenantValid && !identityExpired;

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
    options?: IdentityVerifyOptions,
  ): BundleVerification {
    // Run all standard checks first
    const baseResult = this.verify(bundle, options);

    // 5. Hash the ledger file, compare to bundle.ledgerHash
    // L-27: one read for hash and merkle
    let ledgerHashMatch = false;
    let merkleRootMatch = false;
    let ledgerContent = "";
    try {
      ledgerContent = readFileSync(ledgerPath, "utf-8");
      const computedHash =
        "sha256:" +
        createHash("sha256").update(ledgerContent).digest("hex");
      ledgerHashMatch = computedHash === bundle.ledgerHash;
      if (!ledgerHashMatch) {
        baseResult.errors.push(
          `Ledger hash mismatch: computed ${computedHash}, bundle has ${bundle.ledgerHash}.`
        );
      }
    } catch (err) {
      baseResult.errors.push(
        `Failed to read ledger file: ${err instanceof Error ? err.message : String(err)}`
      );
    }

    // 6. Compute Merkle root and verify hash chain, entryCount and reliabilityIndex
    let chainValid = true;
    let entryCountValid = true;
    let reliabilityValid = true;
    try {
      ledgerContent = ledgerContent.trim();
      const parsedEntries: LedgerEntry[] = [];
      if (ledgerContent) {
        const lines = ledgerContent
          .split("\n")
          .filter((l) => l.trim());
        const entryStrings = lines.map((line) => {
          // Parse and re-stringify to normalize
          const entry = JSON.parse(line) as LedgerEntry;
          parsedEntries.push(entry);
          return JSON.stringify(entry);
        });
        const computedRoot = MerkleTree.computeRoot(entryStrings);
        merkleRootMatch = computedRoot === bundle.merkleRoot;
        if (!merkleRootMatch) {
          baseResult.errors.push(
            `Merkle root mismatch: computed ${computedRoot}, bundle has ${bundle.merkleRoot}.`
          );
        }

        // Verify internal EvidenceLedger hash chain
        let expectedPrev = LEDGER_ZERO_HASH;
        for (const entry of parsedEntries) {
          if (entry.prev !== expectedPrev) {
            chainValid = false;
            baseResult.errors.push(
              `Ledger hash chain broken at seq ${entry.seq}: prev mismatch.`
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
              `Ledger hash chain broken at seq ${entry.seq}: entry hash mismatch.`
            );
            break;
          }
          expectedPrev = entry.hash;
        }
      } else {
        // Empty ledger
        const emptyRoot = MerkleTree.hash("");
        merkleRootMatch = emptyRoot === bundle.merkleRoot;
        if (!merkleRootMatch) {
          baseResult.errors.push("Merkle root mismatch for empty ledger.");
        }
      }

      if (parsedEntries.length !== bundle.entryCount) {
        entryCountValid = false;
        baseResult.errors.push(
          `Entry count mismatch: ledger has ${parsedEntries.length}, bundle claims ${bundle.entryCount}.`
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
            `Reliability index mismatch: ledger rates do not match bundle reliabilityIndex (theta=${rel.theta}).`
          );
        }
      }
    } catch (err) {
      chainValid = false;
      if (!baseResult.errors.some((e) => e.includes("Failed to read"))) {
        baseResult.errors.push(
          `Failed to compute Merkle root: ${err instanceof Error ? err.message : String(err)}`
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

  private verifySignature(bundle: ProofBundle): boolean {
    if (!bundle.signature || !bundle.agent.publicKey) return false;

    const payload = ProofBundleBuilder.serializeForSigning(bundle);
    const sigBuf = Buffer.from(bundle.signature, "base64");

    // Try Ed25519 native verification (null algorithm) first
    try {
      return verify(
        null,
        Buffer.from(payload),
        { key: bundle.agent.publicKey, format: "pem", type: "spki" },
        sigBuf
      );
    } catch {
      // Fall back to RSA/ECDSA with sha256 algorithm
      try {
        return verify(
          "sha256",
          Buffer.from(payload),
          { key: bundle.agent.publicKey, format: "pem", type: "spki" },
          sigBuf
        );
      } catch {
        // C-4: fail closed. Never accept arbitrary 64-char hex as a valid signature.
        return false;
      }
    }
  }
}
