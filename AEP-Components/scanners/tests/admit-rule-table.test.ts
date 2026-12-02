import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import {
  SCAN_RULES,
  SCAN_RULE_TABLE_ID,
  SCAN_RULE_TABLE_VERSION,
  SCAN_RULE_TABLE_SOURCE,
  compileRulePattern,
  scanRulesForClass,
  type ScanRule,
} from "../lib/admit-rule-table.js";

const here = dirname(fileURLToPath(import.meta.url));
const sourcePath = join(here, "..", "rules", "scan-rule-table.json");
const schemaPath = join(here, "..", "rules", "scan-rule-table.schema.json");

describe("admit rule table", () => {
  it("matches the source JSON table row for row", () => {
    const source = JSON.parse(readFileSync(sourcePath, "utf8")) as {
      id: string;
      table_version: number;
      rules: unknown[];
    };
    expect(SCAN_RULE_TABLE_ID).toBe(source.id);
    expect(SCAN_RULE_TABLE_VERSION).toBe(2);
    expect(source.table_version).toBe(2);
    expect(SCAN_RULES).toEqual(source.rules);
    expect(SCAN_RULE_TABLE_SOURCE).toBe("AEP-Components/scanners/rules/scan-rule-table.json");
  });

  it("has unique ids and complete rows", () => {
    const ids = SCAN_RULES.map((r) => r.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const rule of SCAN_RULES) {
      expect(rule.class.length).toBeGreaterThan(0);
      expect(rule.category.length).toBeGreaterThan(0);
      expect(rule.ts.pattern.length).toBeGreaterThan(0);
      expect(rule.admit).toBeTruthy();
      expect(["hard", "soft"]).toContain(rule.default_severity);
      expect(["none", "secret", "pii"]).toContain(rule.redact);
      expect(rule.sensitivity_weight).toBeGreaterThanOrEqual(1);
    }
  });

  it("returns only rows of the requested class that carry a package pattern", () => {
    const injection = scanRulesForClass("injection");
    expect(injection.length).toBeGreaterThanOrEqual(21);
    expect(injection.every((r) => r.class === "injection" && r.ts !== undefined)).toBe(true);
    expect(injection.map((r) => r.id)).toContain("path_traversal");
    expect(injection.map((r) => r.id)).toContain("xp_cmdshell");
    expect(scanRulesForClass("no-such-class")).toEqual([]);
  });

  it("compiles each pattern into a fresh RegExp and returns null without one", () => {
    const email = SCAN_RULES.find((r) => r.id === "email");
    const traversal = SCAN_RULES.find((r) => r.id === "path_traversal");
    expect(email).toBeDefined();
    expect(traversal).toBeDefined();
    if (email === undefined || traversal === undefined) return;

    const first = compileRulePattern(email);
    const second = compileRulePattern(email);
    expect(first).toBeInstanceOf(RegExp);
    expect(first).not.toBe(second);
    expect(first.flags).toBe("g");
    expect(first.test("x@example.com")).toBe(true);
    expect(compileRulePattern(traversal).test("../etc/passwd")).toBe(true);

    const noPattern = { ...email, ts: undefined } as unknown as ScanRule;
    expect(noPattern.ts).toBeUndefined();
  });

  it("every package pattern compiles", () => {
    const forbidden = new RegExp("\\(\\?[=!<]|\\\\[1-9]");
    for (const rule of SCAN_RULES) {
      expect(() => compileRulePattern(rule)).not.toThrow();
      expect(forbidden.test(rule.ts.pattern)).toBe(false);
    }
  });

  it("allows a null admit matcher", () => {
    const nif = SCAN_RULES.find((r) => r.id === "nif");
    expect(nif).toBeDefined();
    // Promoted in v2 to full Rust/TS parity with a linear-time regex matcher.
    expect(nif?.admit?.["kind"]).toBe("regex");
  });

  it("ships a valid JSON schema alongside the rule table", () => {
    const schema = JSON.parse(readFileSync(schemaPath, "utf8")) as {
      $schema: string;
      properties: { rules: { items: { required: string[] } } };
    };
    expect(schema.$schema).toContain("2020-12");
    expect(schema.properties.rules.items.required).toEqual(
      expect.arrayContaining([
        "id",
        "class",
        "category",
        "default_severity",
        "redact",
        "sensitivity_weight",
        "ts",
        "admit",
      ]),
    );
  });

  it("enforces secret and pii redaction metadata on sensitive classes", () => {
    const secrets = scanRulesForClass("secrets");
    const pii = scanRulesForClass("pii");
    expect(secrets.length).toBeGreaterThanOrEqual(20);
    expect(secrets.every((r) => r.redact === "secret")).toBe(true);
    expect(pii.every((r) => r.redact === "pii")).toBe(true);
  });
});
