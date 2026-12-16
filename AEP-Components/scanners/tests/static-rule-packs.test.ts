import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const rulesDir = join(here, "..", "rules");
const schemaPath = join(rulesDir, "scan-rule-table.schema.json");

interface StaticRuleRow {
  id: string;
  class: string;
  category: string;
  default_severity: string;
  redact: string;
  sensitivity_weight: number;
  ts: { pattern: string; flags: string };
  admit: { kind: string; pattern?: string; ci?: boolean };
}

interface StaticRuleTable {
  schema_id: string;
  table_version: number;
  format: string;
  id: string;
  one_source: string;
  consumers: Array<{ path: string; role: string }>;
  rules: StaticRuleRow[];
}

const STATIC_PACKS: ReadonlyArray<{ file: string; expectedClass: string }> = [
  { file: "static-model-rules.json", expectedClass: "model" },
  { file: "static-llmio-rules.json", expectedClass: "llmio" },
  { file: "static-agent-rules.json", expectedClass: "agent" },
  { file: "static-iac-rules.json", expectedClass: "iac" },
];

const UNSUPPORTED_LINEAR_RE = /\(\?[=!<]|\\[1-9]/;
const NESTED_QUANTIFIER_RE = /\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*]/;

describe("static AI-safety rule packs (NDLT-007)", () => {
  it("schema enumerates model, llmio, agent and iac classes", () => {
    const schema = JSON.parse(readFileSync(schemaPath, "utf8")) as {
      properties: {
        rules: {
          items: {
            properties: {
              class: { enum: string[] };
            };
          };
        };
      };
    };
    const allowed = schema.properties.rules.items.properties.class.enum;
    for (const cls of ["model", "llmio", "agent", "iac"]) {
      expect(allowed).toContain(cls);
    }
  });

  it("all four static rule packs conform strictly to scan-rule-table.schema.json with zero ReDoS hazards", () => {
    const globalIds = new Set<string>();
    let totalRules = 0;

    for (const pack of STATIC_PACKS) {
      const raw = JSON.parse(readFileSync(join(rulesDir, pack.file), "utf8")) as StaticRuleTable;
      expect(raw.table_version).toBe(2);
      expect(raw.format).toBe("json");
      expect(raw.id).toBe("scan-rule-table");
      expect(raw.schema_id.length).toBeGreaterThan(0);
      expect(raw.one_source.length).toBeGreaterThan(0);
      expect(raw.consumers.length).toBeGreaterThan(0);
      expect(raw.rules.length).toBeGreaterThanOrEqual(6);

      for (const rule of raw.rules) {
        expect(rule.id).toMatch(/^[a-z][a-z0-9_]*$/);
        expect(globalIds.has(rule.id)).toBe(false);
        globalIds.add(rule.id);

        expect(rule.class).toBe(pack.expectedClass);
        expect(rule.category.length).toBeGreaterThanOrEqual(3);
        expect(["hard", "soft"]).toContain(rule.default_severity);
        expect(["none", "secret", "pii"]).toContain(rule.redact);
        expect(rule.sensitivity_weight).toBeGreaterThanOrEqual(1);
        expect(rule.sensitivity_weight).toBeLessThanOrEqual(100);

        expect(UNSUPPORTED_LINEAR_RE.test(rule.ts.pattern)).toBe(false);
        expect(NESTED_QUANTIFIER_RE.test(rule.ts.pattern)).toBe(false);
        expect(() => new RegExp(rule.ts.pattern, rule.ts.flags)).not.toThrow();

        expect(rule.admit.kind).toBe("regex");
        expect(typeof rule.admit.pattern).toBe("string");
        if (typeof rule.admit.pattern === "string") {
          expect(UNSUPPORTED_LINEAR_RE.test(rule.admit.pattern)).toBe(false);
          expect(NESTED_QUANTIFIER_RE.test(rule.admit.pattern)).toBe(false);
          expect(() => new RegExp(rule.admit.pattern ?? "", rule.admit.ci ? "gi" : "g")).not.toThrow();
        }
        totalRules += 1;
      }
    }
    expect(totalRules).toBeGreaterThanOrEqual(30);
  });
});
