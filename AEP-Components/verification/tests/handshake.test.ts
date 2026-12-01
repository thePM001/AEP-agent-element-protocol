import { describe, it, expect } from "vitest";
import { verifyCounterparty, generateProof, signProofBundle } from "../lib/handshake.js";
import { createRequirements } from "../lib/requirements.js";
import type { ProofBundle } from "../lib/types.js";
import { AgentIdentityManager } from "../../identity/lib/manager.js";
import type { AgentIdentity } from "../../identity/lib/types.js";
import type { CovenantSpec } from "../../covenant/lib/types.js";
import { MerkleTree } from "../../evidence-ledger/lib/ledger/merkle.js";

const { privateKey } = AgentIdentityManager.generateKeyPair();

function identity(expiresAt = new Date(Date.now() + 3600_000).toISOString()): AgentIdentity {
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
    privateKey,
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

function provenBundle(id: AgentIdentity, cov: CovenantSpec | null = covenant): ProofBundle {
  const tree = new MerkleTree(LEDGER);
  return generateProof(id, cov, tree.getRoot(), LEDGER.length, privateKey, {
    merkleLeaf: "e4",
    merkleProof: tree.generateProof(4),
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
    // AEP-SEC-010 WP5: actionCount <= 0 is refused so Merkle inclusion proofs are never skipped.
    const id = identity();
    const r = verifyCounterparty(generateProof(id, null, MerkleTree.hash(""), 0, privateKey));
    expect(r).toEqual({ verified: false, reasons: ["actionCount must be a positive integer."] });
  });

  it("accepts sha256: prefixed roots", () => {
    const id = identity();
    const tree = new MerkleTree(LEDGER);
    const bundle = generateProof(id, null, "sha256:" + tree.getRoot(), LEDGER.length, privateKey, {
      merkleLeaf: "e1",
      merkleProof: tree.generateProof(1),
    });
    expect(verifyCounterparty(bundle).verified).toBe(true);
  });

  it("verifies an inclusion proof, including the odd last leaf", () => {
    const id = identity();
    const r = verifyCounterparty(provenBundle(id));
    expect(r).toEqual({ verified: true, reasons: ["All verification checks passed."], counterpartyId: id.agentId });
  });

  it("checks required and forbidden actions with normalisation", () => {
    const reqs = createRequirements(["FILE:READ", "data export"], ["file:delete"]);
    expect(verifyCounterparty(provenBundle(identity()), reqs).verified).toBe(true);
  });
});

describe("verifyCounterparty failures", () => {
  it("rejects a tampered identity", () => {
    const id = identity();
    const bundle = provenBundle({ ...id, capabilities: ["command:run"] });
    expect(verifyCounterparty(bundle)).toEqual({ verified: false, reasons: ["Identity signature verification failed."] });
  });

  it("rejects an expired identity", () => {
    const bundle = provenBundle(identity(new Date(Date.now() - 1000).toISOString()));
    expect(verifyCounterparty(bundle).verified).toBe(false);
  });

  it("rejects unsigned bundles and tampered bundle fields (AEP-SEC-010 WP5)", () => {
    const id = identity();
    const tree = new MerkleTree(LEDGER);
    const unsigned = generateProof(id, covenant, tree.getRoot(), LEDGER.length, undefined, {
      merkleLeaf: "e4",
      merkleProof: tree.generateProof(4),
    });
    expect(verifyCounterparty(unsigned)).toEqual({
      verified: false,
      reasons: ["ProofBundle signature is missing."],
    });
    const signed = provenBundle(id);
    // Tampering covenant, merkleRoot, actionCount or timestamp must fail signature check.
    expect(
      verifyCounterparty({ ...signed, covenant: { name: "Forged", rules: [] } }).reasons
    ).toEqual(["ProofBundle signature verification failed."]);
    expect(
      verifyCounterparty({ ...signed, actionCount: 999 }).reasons
    ).toEqual(["ProofBundle signature verification failed."]);
    expect(
      verifyCounterparty({ ...signed, timestamp: new Date(Date.now() + 60_000).toISOString() }).reasons
    ).toEqual(["ProofBundle signature verification failed."]);
    expect(
      verifyCounterparty({ ...signed, merkleRoot: "b".repeat(64) }).reasons
    ).toEqual(["ProofBundle signature verification failed."]);
  });

  it("refuses zero, negative, fractional or NaN actionCount without skipping Merkle proofs (AEP-SEC-010 WP5)", () => {
    const id = identity();
    const root = new MerkleTree(LEDGER).getRoot();
    for (const badCount of [0, -1, Number.NaN, 1.5, Number.POSITIVE_INFINITY]) {
      const bundle = generateProof(id, null, root, badCount, privateKey);
      expect(verifyCounterparty(bundle)).toEqual({
        verified: false,
        reasons: ["actionCount must be a positive integer."],
      });
    }
  });

  it("rejects missing or malformed merkle roots", () => {
    const id = identity();
    expect(verifyCounterparty(generateProof(id, null, "", 1, privateKey)).reasons).toEqual(["Merkle root is missing or malformed."]);
    expect(verifyCounterparty(generateProof(id, null, "not-hex", 1, privateKey)).reasons).toEqual([
      "Merkle root must be 64-char hex or sha256:<hex>.",
    ]);
  });

  it("requires leaf and proof when actionCount claims work", () => {
    const id = identity();
    const root = new MerkleTree(LEDGER).getRoot();
    expect(verifyCounterparty(generateProof(id, null, root, 3, privateKey)).reasons).toEqual([
      "merkleLeaf required when actionCount > 0.",
    ]);
    expect(
      verifyCounterparty(generateProof(id, null, root, 3, privateKey, { merkleLeaf: "e1", merkleProof: [] })).reasons
    ).toEqual([
      "merkleProof required when actionCount > 0.",
    ]);
  });

  it("rejects malformed proof steps", () => {
    const bundle = signProofBundle(
      { ...provenBundle(identity()), merkleProof: ["X:" + "a".repeat(64)] },
      privateKey,
    );
    expect(verifyCounterparty(bundle).reasons).toEqual(["merkleProof steps must be L:<64hex> or R:<64hex>."]);
  });

  it("rejects a proof for a leaf that is not in the ledger", () => {
    const bundle = signProofBundle(
      { ...provenBundle(identity()), merkleLeaf: "forged entry" },
      privateKey,
    );
    expect(verifyCounterparty(bundle).reasons).toEqual(["Merkle inclusion proof does not verify against merkleRoot."]);
  });

  it("fails closed when requirements exist but the peer has no covenant", () => {
    const r = verifyCounterparty(provenBundle(identity(), null), createRequirements(["file:read"]));
    expect(r.verified).toBe(false);
    expect(r.reasons[0]).toMatch(/no covenant/);
  });

  it("lists every missing required action and every permitted forbidden action", () => {
    const reqs = createRequirements(["net:fetch", "db:write"], ["file:read", "file:delete"]);
    const r = verifyCounterparty(provenBundle(identity()), reqs);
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
