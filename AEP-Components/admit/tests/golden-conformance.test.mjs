import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { admitCollectAll, admitCollectAllStrict, closedSetKey } from "../lib/admit.mjs";
import { compileWritingWalls, lintWritingRules } from "../lib/writing-rules.mjs";

const GOLDEN_PATH = join(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "vectors",
  "admit-golden.json",
);

const golden = JSON.parse(readFileSync(GOLDEN_PATH, "utf8"));

describe("cross-language golden conformance vectors", () => {
  it("matches every 11-rule writing vector identically to Rust aep-admit", () => {
    expect(golden.schema).toBe("aep.admit-golden.v1");
    for (const tc of golden.writing_cases) {
      const walls = compileWritingWalls(tc.text);
      expect(walls).toHaveLength(11);
      const closedRules = lintWritingRules(tc.text).map((v) => v.rule);
      expect(closedRules, tc.name).toEqual(tc.expected_closed);
    }
  });

  it("matches every collect-all and strict empty-set vector with order independence", () => {
    for (const tc of golden.collect_all_cases) {
      const run = tc.strict ? admitCollectAllStrict : admitCollectAll;
      const fwd = run(tc.walls);
      const rev = run([...tc.walls].reverse());
      expect(fwd.allow, tc.name).toBe(tc.expected_allow);
      expect(fwd.closed.map((w) => w.id), tc.name).toEqual(tc.expected_closed_ids);
      expect(rev.allow, `${tc.name} reversed`).toBe(fwd.allow);
      expect(closedSetKey(rev), `${tc.name} key`).toBe(closedSetKey(fwd));
    }
  });
});
