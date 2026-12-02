import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { CORE_WALL_IDS, admit } from "../lib/admit.mjs";

const VECTOR_PATH = fileURLToPath(new URL("../vectors/envelope-v1.json", import.meta.url));
const VECTOR_FILE = JSON.parse(readFileSync(VECTOR_PATH, "utf8"));

describe("Unified Validation Envelope golden cross-language conformance vectors", () => {
  it("contains at least 13 shared vectors", () => {
    expect(VECTOR_FILE.vectors.length).toBeGreaterThanOrEqual(13);
  });

  for (const vec of VECTOR_FILE.vectors) {
    it(`matches golden vector ${vec.id}`, () => {
      const res = admit(vec.action, vec.snapshot);
      expect(res.closed.length + res.open.length).toBe(CORE_WALL_IDS.length);
      expect(res.allow).toBe(vec.expect_allow);
      const gotClosed = res.closed.map((w) => w.id).sort();
      const wantClosed = [...vec.expect_closed].sort();
      expect(gotClosed).toEqual(wantClosed);
    });
  }
});
