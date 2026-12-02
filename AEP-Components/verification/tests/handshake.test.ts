import { describe, it, expect } from "vitest";
import { generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import { verifyCounterparty, generateProof, signProofBundle } from "../lib/handshake.js";
import { createRequirements } from "../lib/requirements.js";
import type { ProofBundle, VerificationOptions } from "../lib/types.js";
import { AgentIdentityManager } from "../../identity/lib/manager.js";
import type { AgentIdentity } from "../../identity/lib/types.js";
import type { CovenantSpec } from "../../covenant/lib/types.js";
import { covenantCanonicalPayload } from "../../covenant/lib/evaluator.js";
import { MerkleTree } from "../../evidence-ledger/lib/ledger/merkle.js";

const { publicKey, privateKey } = AgentIdentityManager.generateKeyPair();
const TRUST_OPTS: VerificationOptions = { trustedPublicKeys: [publicKey] };

function identity(
  expiresAt = new Date(Date.now() + 3600_000).toISOString(),
  key: string = privateKey,
): AgentIdentity {
  return AgentIdentityManager.create(
    {
      name: "peer",
      version: "1.0.0",
      operator: "ops",
      description: "counterparty",
      capabilities: ["file:read"],
      covenants: ["Peer"],
      endpoints: [],
      expiresAt,
    },
    key,
  );
}

const covenant: CovenantSpec = {
  name: "Peer",
  rules: [
    { type: "permit", action: "file:read", conditions: [] },
    { type: "permit", action: "Data  Export", conditions: [] },
    { type: "forbid", action: "file:delete", conditions: [] },
  ],
};

const LEDGER = ["e0", "e1", "e2", "e3", "e4"];

function provenBundle(
  id: AgentIdentity,
  cov: CovenantSpec | null = covenant,
  extra?: { nonce?: string; timestamp?: string },
  key: string = privateKey,
): ProofBundle {
  const tree = new MerkleTree(LEDGER);
  return generateProof(id, cov, tree.getRoot(), LEDGER.length, key, {
    merkleLeaf: "e4",
    merkleProof: tree.generateProof(4),
    ...extra,
  });
}

describe("generateProof", () => {
  it("builds a bundle with the given fields and a timestamp", () => {
    const id = identity();
    const root = "a".repeat(64);
    const bundle = generateProof(id, null, root, 1, privateKey);
    expect(bundle).toMatchObject({ identity: id, covenant: null, merkleRoot: root, actionCount: 1 });
    expect(Number.isNaN(Date.parse(bundle.timestamp))).toBe(false);
    expect(typeof bundle.bundleSignature).toBe("string");
  });
});

describe("verifyCounterparty success", () => {
  it("verifies an identity with no ledger work", () => {
    const id = identity();
    const r = verifyCounterparty(
      generateProof(id, null, MerkleTree.hash(""), 0, privateKey),
      undefined,
      TRUST_OPTS,
    );
    expect(r).toEqual({ verified: false, reasons: ["actionCount must be a positive integer."] });
  });

  it("accepts sha256: prefixed roots", () => {
    const id = identity();
    const tree = new MerkleTree(LEDGER);
    const bundle = generateProof(id, null, "sha256:" + tree.getRoot(), LEDGER.length, privateKey, {
      merkleLeaf: "e1",
      merkleProof: tree.generateProof(1),
    });
    expect(verifyCounterparty(bundle, undefined, TRUST_OPTS).verified).toBe(true);
  });

  it("verifies an inclusion proof, including the odd last leaf", () => {
    const id = identity();
    const r = verifyCounterparty(provenBundle(id), undefined, TRUST_OPTS);
    expect(r).toEqual({
      verified: true,
      reasons: ["All verification checks passed."],
      counterpartyId: id.agentId,
    });
  });

  it("checks required and forbidden actions with normalisation", () => {
    const reqs = createRequirements(["FILE:READ", "data export"], ["file:delete"]);
    expect(verifyCounterparty(provenBundle(identity()), reqs, TRUST_OPTS).verified).toBe(true);
  });

  it("supports per-agent trustedKeyResolver and challenge nonce replay cache", () => {
    const id = identity();
    const seen = new Set<string>();
    const opts: VerificationOptions = {
      trustedKeyResolver: (agentId) => (agentId === id.agentId ? publicKey : null),
      expectedNonce: "chal-001",
      seenNonces: seen,
    };
    const bundle = provenBundle(id, covenant, { nonce: "chal-001" });
    expect(verifyCounterparty(bundle, undefined, opts).verified).toBe(true);
    // Replaying the exact same bundle must be refused.
    expect(verifyCounterparty(bundle, undefined, opts)).toEqual({
      verified: false,
      reasons: ["ProofBundle nonce replay detected."],
    });
  });
});

describe("verifyCounterparty trust anchor and replay failures (TSB 04)", () => {
  it("refuses bundles when no trust anchor is configured", () => {
    const bundle = provenBundle(identity());
    expect(verifyCounterparty(bundle)).toEqual({
      verified: false,
      reasons: ["Untrusted counterparty public key: no trust anchor configured."],
    });
  });

  it("refuses self-signed bundles minted by an untrusted ephemeral keypair", () => {
    const rogue = AgentIdentityManager.generateKeyPair();
    const rogueId = identity(undefined, rogue.privateKey);
    const rogueBundle = provenBundle(rogueId, covenant, undefined, rogue.privateKey);
    expect(verifyCounterparty(rogueBundle, undefined, TRUST_OPTS)).toEqual({
      verified: false,
      reasons: ["Untrusted counterparty public key: key is not pinned in trustedPublicKeys."],
    });
  });

  it("refuses a signed covenant anchored to an untrusted key", () => {
    const rogue = generateKeyPairSync("ed25519");
    const roguePem = rogue.publicKey.export({ type: "spki", format: "pem" }).toString();
    const sig = cryptoSign(null, covenantCanonicalPayload(covenant), rogue.privateKey).toString("base64");
    const rogueCov: CovenantSpec = {
      ...covenant,
      signature: sig,
      signingPublicKey: roguePem,
      requireSignature: true,
    };
    const bundle = provenBundle(identity(), rogueCov);
    expect(verifyCounterparty(bundle, undefined, TRUST_OPTS)).toEqual({
      verified: false,
      reasons: ["Counterparty covenant signature or trust-anchor verification failed."],
    });
  });

  it("refuses stale timestamps and future-skewed timestamps", () => {
    const id = identity();
    const nowMs = Date.now();
    const stale = provenBundle(id, covenant, {
      timestamp: new Date(nowMs - 400_000).toISOString(),
    });
    expect(
      verifyCounterparty(stale, undefined, { ...TRUST_OPTS, nowMs, maxAgeMs: 300_000 }).reasons,
    ).toEqual(["ProofBundle timestamp is stale."]);

    const future = provenBundle(id, covenant, {
      timestamp: new Date(nowMs + 120_000).toISOString(),
    });
    expect(
      verifyCounterparty(future, undefined, { ...TRUST_OPTS, nowMs, maxFutureSkewMs: 60_000 }).reasons,
    ).toEqual(["ProofBundle timestamp exceeds future skew."]);
  });

  it("refuses missing or mismatched challenge nonces", () => {
    const id = identity();
    const wrong = provenBundle(id, covenant, { nonce: "wrong" });
    expect(
      verifyCounterparty(wrong, undefined, { ...TRUST_OPTS, expectedNonce: "expected" }).reasons,
    ).toEqual(["ProofBundle challenge nonce mismatch."]);

    const missing = provenBundle(id, covenant);
    expect(
      verifyCounterparty(missing, undefined, { ...TRUST_OPTS, seenNonces: new Set() }).reasons,
    ).toEqual(["ProofBundle nonce is required when replay protection is enabled."]);
  });
});

describe("verifyCounterparty integrity failures", () => {
  it("rejects a tampered identity", () => {
    const id = identity();
    const bundle = provenBundle({ ...id, capabilities: ["command:run"] });
    expect(verifyCounterparty(bundle, undefined, TRUST_OPTS)).toEqual({
      verified: false,
      reasons: ["Identity signature verification failed."],
    });
  });

  it("rejects an expired identity", () => {
    const bundle = provenBundle(identity(new Date(Date.now() - 1000).toISOString()));
    expect(verifyCounterparty(bundle, undefined, TRUST_OPTS).verified).toBe(false);
  });

  it("rejects unsigned bundles and tampered bundle fields (AEP-SEC-010 WP5)", () => {
    const id = identity();
    const tree = new MerkleTree(LEDGER);
    const unsigned = generateProof(id, covenant, tree.getRoot(), LEDGER.length, undefined, {
      merkleLeaf: "e4",
      merkleProof: tree.generateProof(4),
    });
    expect(verifyCounterparty(unsigned, undefined, TRUST_OPTS)).toEqual({
      verified: false,
      reasons: ["ProofBundle signature is missing."],
    });
    const signed = provenBundle(id);
    expect(
      verifyCounterparty({ ...signed, covenant: { name: "Forged", rules: [] } }, undefined, TRUST_OPTS).reasons,
    ).toEqual(["ProofBundle signature verification failed."]);
    expect(
      verifyCounterparty({ ...signed, actionCount: 999 }, undefined, TRUST_OPTS).reasons,
    ).toEqual(["ProofBundle signature verification failed."]);
    expect(
      verifyCounterparty(
        { ...signed, timestamp: new Date(Date.now() + 10_000).toISOString() },
        undefined,
        TRUST_OPTS,
      ).reasons,
    ).toEqual(["ProofBundle signature verification failed."]);
    expect(
      verifyCounterparty({ ...signed, merkleRoot: "b".repeat(64) }, undefined, TRUST_OPTS).reasons,
    ).toEqual(["ProofBundle signature verification failed."]);
  });

  it("refuses zero, negative, fractional or NaN actionCount without skipping Merkle proofs (AEP-SEC-010 WP5)", () => {
    const id = identity();
    const root = new MerkleTree(LEDGER).getRoot();
    for (const badCount of [0, -1, Number.NaN, 1.5, Number.POSITIVE_INFINITY]) {
      const bundle = generateProof(id, null, root, badCount, privateKey);
      expect(verifyCounterparty(bundle, undefined, TRUST_OPTS)).toEqual({
        verified: false,
        reasons: ["actionCount must be a positive integer."],
      });
    }
  });

  it("rejects missing or malformed merkle roots", () => {
    const id = identity();
    expect(verifyCounterparty(generateProof(id, null, "", 1, privateKey), undefined, TRUST_OPTS).reasons).toEqual([
      "Merkle root is missing or malformed.",
    ]);
    expect(
      verifyCounterparty(generateProof(id, null, "not-hex", 1, privateKey), undefined, TRUST_OPTS).reasons,
    ).toEqual(["Merkle root must be 64-char hex or sha256:<hex>."]);
  });

  it("requires leaf and proof when actionCount claims work", () => {
    const id = identity();
    const root = new MerkleTree(LEDGER).getRoot();
    expect(verifyCounterparty(generateProof(id, null, root, 3, privateKey), undefined, TRUST_OPTS).reasons).toEqual([
      "merkleLeaf required when actionCount > 0.",
    ]);
    expect(
      verifyCounterparty(
        generateProof(id, null, root, 3, privateKey, { merkleLeaf: "e1", merkleProof: [] }),
        undefined,
        TRUST_OPTS,
      ).reasons,
    ).toEqual(["merkleProof required when actionCount > 0."]);
  });

  it("rejects malformed proof steps", () => {
    const bundle = signProofBundle(
      { ...provenBundle(identity()), merkleProof: ["X:" + "a".repeat(64)] },
      privateKey,
    );
    expect(verifyCounterparty(bundle, undefined, TRUST_OPTS).reasons).toEqual([
      "merkleProof steps must be L:<64hex> or R:<64hex>.",
    ]);
  });

  it("rejects a proof for a leaf that is not in the ledger", () => {
    const bundle = signProofBundle(
      { ...provenBundle(identity()), merkleLeaf: "forged entry" },
      privateKey,
    );
    expect(verifyCounterparty(bundle, undefined, TRUST_OPTS).reasons).toEqual([
      "Merkle inclusion proof does not verify against merkleRoot.",
    ]);
  });

  it("fails closed when requirements exist but the peer has no covenant", () => {
    const r = verifyCounterparty(
      provenBundle(identity(), null),
      createRequirements(["file:read"]),
      TRUST_OPTS,
    );
    expect(r.verified).toBe(false);
    expect(r.reasons[0]).toMatch(/no covenant/);
  });

  it("lists every missing required action and every permitted forbidden action", () => {
    const reqs = createRequirements(["net:fetch", "db:write"], ["file:read", "file:delete"]);
    const r = verifyCounterparty(provenBundle(identity()), reqs, TRUST_OPTS);
    expect(r.verified).toBe(false);
    expect(r.reasons).toEqual([
      "Counterparty covenant does not permit required action: net:fetch",
      "Counterparty covenant does not permit required action: db:write",
      "Counterparty covenant permits forbidden action: file:read",
    ]);
  });
});

describe("createRequirements", () => {
  it("defaults to empty lists", () => {
    expect(createRequirements()).toEqual({ requiredActions: [], forbiddenActions: [] });
  });
});
