import { describe, it, expect } from "vitest";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { validateGapFile, validateGapInstructionV13 } from "../lib/gap-compile.mjs";
import {
  evaluateGapDslBool,
  validateGapInstructionV13 as validateBridgeV13,
} from "../../policy-engine/lib/policy/gap-bridge.js";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../../..");

function collectGapFiles(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectGapFiles(full));
    } else if (entry.isFile() && entry.name.endsWith(".gap")) {
      out.push(full);
    }
  }
  return out.sort();
}

describe("GAP v1.3 golden conformance vectors (JS/TS parity)", () => {
  const golden = JSON.parse(
    readFileSync(join(repoRoot, "AEP-Components/gap/vectors/gap-v13-golden.json"), "utf8"),
  );

  it("matches every instruction schema and composition golden case", () => {
    for (const c of golden.instructions) {
      const bridgeRes = validateBridgeV13(c.doc);
      expect(bridgeRes.valid, `policy-engine bridge case '${c.name}': ${bridgeRes.errors.join("; ")}`).toBe(
        c.expect_valid,
      );
      if (c.name !== "invalid-gapdsl-syntax-in-invariant") {
        const compileRes = validateGapInstructionV13(c.doc);
        expect(compileRes.valid, `gap-compile case '${c.name}': ${compileRes.errors.join("; ")}`).toBe(
          c.expect_valid,
        );
      }
    }
  });

  it("matches every gapdsl evaluation golden case", () => {
    for (const c of golden.gapdsl_eval) {
      if (c.expect_ok) {
        expect(evaluateGapDslBool(c.expr, c.env), `gapdsl case '${c.name}'`).toBe(c.expect_bool);
      } else {
        expect(() => evaluateGapDslBool(c.expr, c.env), `gapdsl case '${c.name}'`).toThrow();
      }
    }
  });

  it("validates every shipped .gap file in AEP-Components/gap/policies/reference and AEP-Policy-System", () => {
    const files = [
      ...collectGapFiles(join(repoRoot, "AEP-Components/gap/policies/reference")),
      ...collectGapFiles(join(repoRoot, "AEP-Policy-System")),
    ];
    expect(files.length).toBeGreaterThanOrEqual(35);
    const failures = [];
    for (const f of files) {
      const res = validateGapFile(f);
      if (!res.valid) {
        failures.push(`${f}: ${res.errors.join("; ")}`);
      }
    }
    expect(failures).toEqual([]);
  });
});
