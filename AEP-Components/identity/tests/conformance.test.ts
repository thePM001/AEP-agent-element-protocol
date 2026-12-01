import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import {
  normalizeHex,
  parseSpiffeUri,
  serializeDidForSigning,
} from "../lib/agentmesh.js";
import type { DidDocument } from "../lib/types.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const VECTOR_PATH = resolve(
  __dirname,
  "../../conformance/vectors/v1/agentmesh-identity.json",
);

interface VectorCase {
  id: string;
  input: Record<string, unknown>;
  expect: Record<string, unknown>;
}

interface VectorFile {
  cases: VectorCase[];
}

describe("AgentMesh cross-language golden conformance vectors", () => {
  const vectors = JSON.parse(readFileSync(VECTOR_PATH, "utf8")) as VectorFile;

  it("matches every SPIFFE URI, canonical W3C did:aep and revocation vector identically to Rust", () => {
    expect(vectors.cases.length).toBeGreaterThan(0);
    for (const c of vectors.cases) {
      const kind = c.input.kind;
      if (kind === "spiffe") {
        const parsed = parseSpiffeUri(String(c.input.uri));
        expect(parsed !== null, c.id).toBe(c.expect.valid);
        if (parsed) {
          expect(parsed.trustDomain).toBe(c.expect.trust_domain);
          expect(parsed.kind).toBe(c.expect.kind);
          expect(parsed.name).toBe(c.expect.name);
        }
      } else if (kind === "did_canonical") {
        expect(serializeDidForSigning(c.input.document as DidDocument), c.id).toBe(
          c.expect.canonical_json,
        );
      } else if (kind === "revocation_serial") {
        expect(normalizeHex(String(c.input.raw_serial)), c.id).toBe(c.expect.normalized);
      } else {
        throw new Error(`unexpected vector kind: ${String(kind)}`);
      }
    }
  });
});
