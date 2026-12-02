import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { generateKeyPairSync } from "node:crypto";

import {
  DependencyGraph,
  FormalContext,
  StructuringElement,
  evaluateCommitGeometry,
  lcaDepth,
  normalizeRepoPath,
  pathToComponent,
  ultrametricDistance,
} from "../lib/geometry.mjs";
import { appendSolidifyRecord, hashRecord, saveIntentSnapshot, verifyChain } from "../lib/ledger.mjs";
import { openSandbox } from "./env-guard.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const VECTOR_PATH = join(HERE, "../../conformance/vectors/v1/intent-ledger-geometry.json");

describe("Dual-Galois Intent Ledger geometry (TS parity with Rust)", () => {
  it("passes all cross-language golden conformance vectors in intent-ledger-geometry.json", () => {
    const doc = JSON.parse(readFileSync(VECTOR_PATH, "utf8"));
    expect(Array.isArray(doc.cases)).toBe(true);
    expect(doc.cases.length).toBeGreaterThanOrEqual(8);

    for (const c of doc.cases) {
      const { kind } = c.input;
      if (kind === "path_normalize") {
        let norm = null;
        let ok;
        try {
          norm = normalizeRepoPath(c.input.path, null);
          ok = true;
        } catch {
          ok = false;
        }
        expect(ok, c.id).toBe(c.expect.ok);
        if (ok && norm !== null) {
          expect(norm, c.id).toBe(c.expect.normalized);
          expect(pathToComponent(norm), c.id).toBe(c.expect.component);
        }
      } else if (kind === "ultrametric") {
        expect(lcaDepth(c.input.a, c.input.b), c.id).toBe(c.expect.lca_depth);
        expect(ultrametricDistance(c.input.a, c.input.b), c.id).toBe(c.expect.distance);
      } else if (kind === "commit_geometry") {
        const fca = new FormalContext(64);
        for (const h of c.input.history ?? []) {
          fca.addObject(h.intent_id, h.components);
        }
        const v = evaluateCommitGeometry({
          declaredPaths: c.input.declared_paths,
          actualPaths: c.input.actual_paths,
          allowanceSteps: c.input.allowance_steps,
          maxBetti0: c.input.max_betti_0,
          fcaContext: fca,
        });
        expect(v.allowed, c.id).toBe(c.expect.allowed);
        expect(v.betti_0, c.id).toBe(c.expect.betti_0);
        expect(v.morpho.morphological_distance, c.id).toBe(c.expect.morphological_distance);
        expect(v.morpho.breached, c.id).toEqual(c.expect.breached);
        expect(v.fca.missing_implied, c.id).toEqual(c.expect.missing_implied);
      } else if (kind === "canonical_hash") {
        const h1 = hashRecord(c.input.record, c.input.prev_hash);
        const reordered = {
          intent_id: "INT-VEC-1",
          nested: { a: [1, 2], b: true },
          a_field: "alpha",
          z_field: 2,
        };
        const h2 = hashRecord(reordered, c.input.prev_hash);
        expect(h1).toHaveLength(64);
        expect(h1).toBe(h2);
      }
    }
  });

  it("satisfies Morpho-Logic Galois adjunction and closing/opening idempotence", () => {
    const g = DependencyGraph.aepDefault();
    const se = StructuringElement.fromGraph(g, [], 1, true);
    const x = new Set(["intent-ledger"]);
    const y = new Set(["intent-ledger", "intent", "conformance"]);
    const dilatedX = se.dilate(x);
    const erodedY = se.erode(y);
    const lhs = Array.from(dilatedX).every((e) => y.has(e));
    const rhs = Array.from(x).every((e) => erodedY.has(e));
    expect(lhs).toBe(rhs);

    const cl = se.close(x);
    expect(Array.from(se.close(cl)).sort()).toEqual(Array.from(cl).sort());
    const op = se.open(y);
    expect(Array.from(se.open(op)).sort()).toEqual(Array.from(op).sort());
  });

  it("verifies Ed25519 signed solidify chains with DENY on miss for wrong anchor", () => {
    const box = openSandbox();
    try {
      const dataDir = join(box.dir, "data");
      const kp1 = generateKeyPairSync("ed25519");
      const kp2 = generateKeyPairSync("ed25519");
      const priv1 = kp1.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
      const pub1 = kp1.publicKey.export({ type: "spki", format: "pem" }).toString();
      const pub2 = kp2.publicKey.export({ type: "spki", format: "pem" }).toString();

      saveIntentSnapshot(dataDir, "INT-SIG-1", { statement: "signed intent" }, null);
      appendSolidifyRecord(
        dataDir,
        { intent_id: "INT-SIG-1", agent_id: "agent-a", touched_components: ["intent-ledger"] },
        { privateKeyPem: priv1 },
      );

      expect(
        verifyChain(dataDir, { pinnedPublicKeys: { "agent-a": pub1 }, requireSignatures: true }).valid,
      ).toBe(true);
      expect(
        verifyChain(dataDir, { pinnedPublicKeys: { "agent-a": pub2 }, requireSignatures: true }).valid,
      ).toBe(false);
    } finally {
      box.restore();
    }
  });
});
