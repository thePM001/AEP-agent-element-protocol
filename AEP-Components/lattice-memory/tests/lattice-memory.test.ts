import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  Bitset256,
  bytesToHex,
  canonicalJson,
  checkDomain,
  createMemoPolicyScope,
  decodeLogEntry,
  DEFAULT_SIMHASH_MIN_SCORE,
  encodeLogEntry,
  entryHash,
  ExactMemo,
  extractStructuralAttrs,
  FormalContext,
  genesisHash,
  MemoKey,
  parseCausalStampLabels,
  ProposalShape,
  QuantizedEmbedding,
  rfc6962InclusionProof,
  rfc6962LeafHash,
  rfc6962NodeHash,
  rfc6962Root,
  SimHash,
  verifyPositionalInclusionProof,
  writeCausalStampLabels,
} from "../lib/index.js";

const GOLDEN_BASE_DIGEST = "fde659efeea91c481ee351171a0ce6de72d0bd90c07c995680e35bdf96806c9a";
const GOLDEN_NEAR_DIGEST = "f073a5a22194a26cb6c3d79b62b778c0afa95ce406e462482548bd8920684302";
const GOLDEN_UNRELATED_DIGEST =
  "50cf473d42d0794f6b03c83667e9d023cf71de2d3a50b1546d80405e420ea844";
const GOLDEN_BASE_SIMHASH = "c114e24f31136615fbfbad69272b71d50ae8f27733928b03eaca56e4a73d2ef2";
const GOLDEN_NEAR_SIMHASH = "c194e24b31136e15fafbad6927ab70d50eecf27733938b83eaca50e4a33d2e72";
const GOLDEN_NEAR_SCORE = 242;
const GOLDEN_UNRELATED_SCORE = 143;
const GOLDEN_EMBEDDING = [-46, -39, -32, -26, -19, -12, -5, 2, 8, 15, 22, 29, 36, 42, 49, 56];
const GOLDEN_EMBEDDING_SCORE = 16127;
const GOLDEN_GENESIS = "9767d49b22b0f6c373f19c5ef74e865ce435ba148f4ded00530af639f6e0c432";
const GOLDEN_ENTRY_HASH = "62bd0cf7e8ded2d7ff82b4ac5d6d6d1f472e3bc818181d73c538aa34b449950c";
const GOLDEN_MEMO_SLOT_HEX = "91a0096cd455ee84df3b6de814137029b07e3b7f03cad256c7bf41fd86e89725";

const FRAME = {
  agentId: "agent-a",
  dockingPort: "validation_engine",
  contractId: "PM-DYNAEP-001",
};

function baseShape(): ProposalShape {
  return ProposalShape.fromEvent(
    {
      type: "CUSTOM",
      action_path: "action:write",
      target_id: "scene-a",
      tool: "editor",
      timestamp: 1_000_000,
      _sequenceNumber: 7,
      payload: {
        note: "rename the parser module and update every caller in the workspace",
        files: ["src/parser.rs", "src/lexer.rs", "src/lib.rs"],
        mode: "write",
        priority: 3,
      },
    },
    FRAME,
  );
}

function nearShape(): ProposalShape {
  return ProposalShape.fromEvent(
    {
      type: "CUSTOM",
      action_path: "action:write",
      target_id: "scene-a",
      tool: "editor",
      timestamp: 2_000_000,
      _sequenceNumber: 8,
      payload: {
        note: "rename the parser module and update every caller in the repository",
        files: ["src/parser.rs", "src/lexer.rs", "src/lib.rs"],
        mode: "write",
        priority: 3,
      },
    },
    FRAME,
  );
}

function unrelatedShape(): ProposalShape {
  return ProposalShape.fromEvent(
    {
      type: "STATE_DELTA",
      action_path: "billing:refund",
      delta: [{ op: "replace", path: "/registry/CN-7/amount", value: 4200 }],
      payload: { reason: "customer asked for a refund after the trial ended" },
    },
    {
      agentId: "agent-z",
      dockingPort: "inference_engine",
      contractId: "PM-BILLING-002",
    },
  );
}

describe("@aep/lattice-memory Rust/WASM/TS bit-for-bit parity", () => {
  it("reproduces pinned canonical shape digests and 256-bit SimHashes", () => {
    const a = baseShape();
    const b = nearShape();
    const c = unrelatedShape();

    expect(bytesToHex(a.digest())).toBe(GOLDEN_BASE_DIGEST);
    expect(bytesToHex(b.digest())).toBe(GOLDEN_NEAR_DIGEST);
    expect(bytesToHex(c.digest())).toBe(GOLDEN_UNRELATED_DIGEST);

    const simA = SimHash.ofShape(a);
    const simB = SimHash.ofShape(b);
    const simC = SimHash.ofShape(c);

    expect(bytesToHex(simA.toBytes())).toBe(GOLDEN_BASE_SIMHASH);
    expect(bytesToHex(simB.toBytes())).toBe(GOLDEN_NEAR_SIMHASH);
    expect(simA.score(simB)).toBe(GOLDEN_NEAR_SCORE);
    expect(simA.score(simC)).toBe(GOLDEN_UNRELATED_SCORE);
    expect(simA.score(simB)).toBeGreaterThanOrEqual(DEFAULT_SIMHASH_MIN_SCORE);
    expect(simA.score(simC)).toBeLessThan(DEFAULT_SIMHASH_MIN_SCORE);
  });

  it("reproduces pinned int8 quantized embeddings and dot-product scores", () => {
    const values = Array.from({ length: 16 }, (_, i) => (i * 0.37 - 2.5) / 3.0);
    const quantized = QuantizedEmbedding.quantize(values, 16);
    expect(quantized.asArray()).toEqual(GOLDEN_EMBEDDING);

    const otherValues = Array.from({ length: 16 }, (_, i) => (i * 0.35 - 2.4) / 3.0);
    const other = QuantizedEmbedding.quantize(otherValues, 16);
    expect(quantized.score(other)).toBe(GOLDEN_EMBEDDING_SCORE);
  });

  it("reproduces pinned genesis hash, log entry binary framing, entry hash and memo key", () => {
    const base = baseShape();
    expect(bytesToHex(genesisHash())).toBe(GOLDEN_GENESIS);

    const entry = {
      key: 1,
      entryId: "frame-1",
      elementId: "agent-a",
      accepted: true,
      recordedAtUnix: 1_795_202_440,
      shapeDigest: base.digest(),
      fingerprintKind: 1,
      fingerprint: SimHash.ofShape(base).toBytes(),
      outcome: { kind: "Form" as const, attractor: 1, evicted: null },
      attractorsAfter: 1,
      labels: canonicalJson({ verdict: "allow" }),
      body: null,
      prevHash: genesisHash(),
    };
    const encoded = encodeLogEntry(entry);
    expect(bytesToHex(entryHash("admit.validation_engine", encoded))).toBe(GOLDEN_ENTRY_HASH);

    const decoded = decodeLogEntry(encoded);
    expect(decoded.key).toBe(1);
    expect(decoded.entryId).toBe("frame-1");
    expect(decoded.outcome).toEqual({ kind: "Form", attractor: 1, evicted: null });

    const memoSlot = MemoKey.of("writing", base.canonical());
    expect(memoSlot.toHex()).toBe(GOLDEN_MEMO_SLOT_HEX);
  });

  it("enforces domain validation, policy-scoped memo isolation and CausalStamp round-trip", () => {
    expect(() => checkDomain("admit.validation_engine")).not.toThrow();
    expect(() => checkDomain(".bad")).toThrow();
    expect(() => checkDomain("bad.")).toThrow();
    expect(() => checkDomain("bad..domain")).toThrow();

    const scopeA = createMemoPolicyScope(new Uint8Array(32).fill(0x11), ["writing:no_em_dashes"]);
    const scopeB = createMemoPolicyScope(new Uint8Array(32).fill(0x22), ["writing:no_em_dashes"]);
    const memo = new ExactMemo(16, 4096);
    memo.setPolicyScope(scopeA);
    const kA = MemoKey.ofScoped("writing", scopeA, "clean text");
    memo.insert(kA, [{ id: "writing:no_em_dashes", family: "writing", closed: false, reason: null }]);
    expect(memo.get(kA)).toHaveLength(1);
    memo.setPolicyScope(scopeB);
    expect(memo.get(kA)).toBeUndefined();

    const stamp = {
      hlcWallMs: 1_795_000_123,
      hlcLogical: 4,
      hlcNodeId: "bridge-1",
      timState: "locked",
      timConfidence: "A",
      vectorClockDigest: "aa".repeat(32),
      parentDigest: "bb".repeat(32),
    };
    const labels = writeCausalStampLabels(stamp, { verdict: "allow" });
    expect(parseCausalStampLabels(labels)).toEqual(stamp);
  });

  it("computes RFC 6962 Merkle inclusion proofs and FCA Galois closures", () => {
    const leaves = [0, 1, 2, 3, 4].map((i) => new Uint8Array([i, i + 1, i + 2]));
    expect(bytesToHex(rfc6962LeafHash(leaves[0]!))).not.toBe(
      bytesToHex(rfc6962NodeHash(leaves[0]!, leaves[1]!)),
    );
    const root = rfc6962Root(leaves);
    for (let idx = 0; idx < leaves.length; idx += 1) {
      const proof = rfc6962InclusionProof(leaves, idx);
      expect(proof).not.toBeNull();
      expect(verifyPositionalInclusionProof(proof!)).toBe(true);
      expect(bytesToHex(proof!.rootHash)).toBe(bytesToHex(root));
      const tampered = { ...proof!, leafIndex: (idx + 1) % leaves.length };
      expect(verifyPositionalInclusionProof(tampered)).toBe(false);
    }

    const attrs = extractStructuralAttrs(
      "intent",
      "INT-1",
      false,
      { closed: "temporal:pulse,covenant:sig" },
      { kind: "intent_knot" },
    );
    const ctx = FormalContext.fromObservations([
      { id: "r1", weight: 1, attrs },
      { id: "r2", weight: 1, attrs },
    ]);
    const subset = ctx.encodeAttrs(["wall:temporal:pulse"]);
    expect(ctx.closure(subset).equals(ctx.closure(ctx.closure(subset)))).toBe(true);
    expect(Bitset256.universal(4).countOnes()).toBe(4);
    const imps = ctx.implications(2);
    expect(
      imps.some(
        (imp) =>
          imp.premise[0] === "wall:temporal:pulse" &&
          imp.conclusion.includes("wall:covenant:sig"),
      ),
    ).toBe(true);
  });

  it("satisfies every cross-language conformance vector in lattice-memory-v2.json", () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const vecPath = resolve(here, "../../conformance/vectors/v1/lattice-memory-v2.json");
    const doc = JSON.parse(readFileSync(vecPath, "utf8")) as {
      suite: string;
      cases: Array<{ id: string; input: Record<string, unknown>; expect: Record<string, unknown> }>;
    };
    expect(doc.suite).toBe("lattice-memory-v2");
    for (const c of doc.cases) {
      const kind = c.input.kind;
      if (kind === "simhash_pair") {
        const fA = c.input.frame as Record<string, string>;
        const fB = (c.input.frame_b as Record<string, string> | undefined) ?? fA;
        const sA = ProposalShape.fromEvent(c.input.event_a as Record<string, unknown>, {
          agentId: fA.agent_id ?? "",
          dockingPort: fA.docking_port ?? "",
          contractId: fA.contract_id ?? "",
        });
        const sB = ProposalShape.fromEvent(c.input.event_b as Record<string, unknown>, {
          agentId: fB.agent_id ?? "",
          dockingPort: fB.docking_port ?? "",
          contractId: fB.contract_id ?? "",
        });
        const simA = SimHash.ofShape(sA);
        const simB = SimHash.ofShape(sB);
        const score = simA.score(simB);
        expect(bytesToHex(sA.digest()), c.id).toBe(c.expect.digest_a);
        expect(bytesToHex(sB.digest()), c.id).toBe(c.expect.digest_b);
        expect(score, c.id).toBe(c.expect.score);
        expect(score >= DEFAULT_SIMHASH_MIN_SCORE, c.id).toBe(c.expect.hot_at_230);
      } else if (kind === "domain_check") {
        const domains = c.input.domains as string[];
        const got = domains.map((d) => {
          try {
            checkDomain(d);
            return true;
          } catch {
            return false;
          }
        });
        expect(got, c.id).toEqual(c.expect.results);
      } else if (kind === "scoped_memo") {
        const family = c.input.family as string;
        const text = c.input.text as string;
        const walls = c.input.walls as string[];
        const sA1 = createMemoPolicyScope(new Uint8Array(32).fill(c.input.gap_a_byte as number), walls);
        const sA2 = createMemoPolicyScope(new Uint8Array(32).fill(c.input.gap_a_byte as number), walls);
        const sB = createMemoPolicyScope(new Uint8Array(32).fill(c.input.gap_b_byte as number), walls);
        expect(MemoKey.ofScoped(family, sA1, text).toHex() === MemoKey.ofScoped(family, sA2, text).toHex(), c.id).toBe(
          c.expect.same_scope_equal,
        );
        expect(MemoKey.ofScoped(family, sA1, text).toHex() === MemoKey.ofScoped(family, sB, text).toHex(), c.id).toBe(
          c.expect.rotated_scope_equal,
        );
      } else if (kind === "merkle_inclusion") {
        const leaves = (c.input.leaves_utf8 as string[]).map(
          (s) => new Uint8Array(Buffer.from(s, "utf8")),
        );
        const proof = rfc6962InclusionProof(leaves, c.input.leaf_index as number)!;
        expect(proof.treeSize, c.id).toBe(c.expect.tree_size);
        expect(verifyPositionalInclusionProof(proof), c.id).toBe(c.expect.valid_proof);
        expect(
          verifyPositionalInclusionProof({ ...proof, leafIndex: c.input.wrong_index as number }),
          c.id,
        ).toBe(c.expect.wrong_index_valid);
      } else if (kind === "fca_implications") {
        const domain = c.input.domain as string;
        const obs = c.input.observations as Array<{ id: string; accepted: boolean; closed: string }>;
        const rows = obs.map((o) => ({
          id: o.id,
          weight: 1,
          attrs: extractStructuralAttrs(
            domain,
            "agent-a",
            o.accepted,
            o.closed ? { closed: o.closed } : {},
          ),
        }));
        const ctx = FormalContext.fromObservations(rows);
        expect(ctx.objectCount(), c.id).toBe(c.expect.object_count);
        const imps = ctx.implications(c.input.min_support as number);
        expect(
          imps.some(
            (imp) =>
              imp.premise[0] === "wall:temporal:pulse" &&
              imp.conclusion.includes("wall:covenant:sig"),
          ),
          c.id,
        ).toBe(c.expect.pulse_implies_covenant);
      }
    }
  });
});
