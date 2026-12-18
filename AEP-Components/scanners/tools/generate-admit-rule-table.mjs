// Generator for the scanners package view of the one scan rule table.
// Source table: AEP-Components/scanners/rules/scan-rule-table.json
// Output: AEP-Components/scanners/lib/admit-rule-table.ts
// Both the TypeScript scanners package and the Rust aep-scanners / Admit policy
// crates read the same table, so no second copy of these rules exists.
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const source = join(here, "..", "rules", "scan-rule-table.json");
const target = join(here, "..", "lib", "admit-rule-table.ts");
const checkOnly = process.argv.includes("--check");

const ALLOWED_CLASSES = new Set([
  "pii",
  "secrets",
  "injection",
  "prompt-injection",
  "jailbreak",
  "supply-chain",
  "urls",
  "malware",
  "mail",
  "bindings",
  "unicode",
  "network",
  "lattice",
  "deployment",
  "compliance",
  "cbrn",
]);

const ALLOWED_SEVERITIES = new Set(["hard", "soft"]);
const ALLOWED_REDACT = new Set(["none", "secret", "pii"]);
const ALLOWED_ADMIT_KINDS = new Set([
  "email",
  "phone",
  "luhn",
  "ssn",
  "ipv4",
  "chars",
  "literal",
  "any_literal",
  "all_any",
  "prefix_len",
  "regex",
]);

// Reject regex features unsupported by Rust linear-time regex or prone to ReDoS.
const UNSUPPORTED_LINEAR_RE = /\(\?[=!<]|\\[1-9]/;
const NESTED_QUANTIFIER_RE = /\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*]/;

function assertSafeLinearPattern(id, pattern) {
  if (UNSUPPORTED_LINEAR_RE.test(pattern)) {
    throw new Error(`rule ${id} uses lookaround or backreference unsupported by linear-time regex: ${pattern}`);
  }
  if (NESTED_QUANTIFIER_RE.test(pattern)) {
    throw new Error(`rule ${id} contains a nested quantifier ReDoS hazard: ${pattern}`);
  }
}

const table = JSON.parse(readFileSync(source, "utf8"));
if (table.table_version !== 2) {
  throw new Error(`expected table_version 2, got ${String(table.table_version)}`);
}
if (!Array.isArray(table.rules) || table.rules.length === 0) {
  throw new Error("the scan rule table carries no rules");
}

const seenIds = new Set();
for (const rule of table.rules) {
  if (!rule.id || !rule.class || !rule.category) {
    throw new Error(`scan rule row is incomplete: ${JSON.stringify(rule)}`);
  }
  if (seenIds.has(rule.id)) {
    throw new Error(`duplicate scan rule id: ${rule.id}`);
  }
  seenIds.add(rule.id);
  if (!ALLOWED_CLASSES.has(rule.class)) {
    throw new Error(`rule ${rule.id} has unknown class: ${rule.class}`);
  }
  if (!ALLOWED_SEVERITIES.has(rule.default_severity)) {
    throw new Error(`rule ${rule.id} has invalid default_severity: ${String(rule.default_severity)}`);
  }
  if (!ALLOWED_REDACT.has(rule.redact)) {
    throw new Error(`rule ${rule.id} has invalid redact policy: ${String(rule.redact)}`);
  }
  if (typeof rule.sensitivity_weight !== "number" || rule.sensitivity_weight < 1 || rule.sensitivity_weight > 100) {
    throw new Error(`rule ${rule.id} has invalid sensitivity_weight: ${String(rule.sensitivity_weight)}`);
  }
  if (!rule.ts || typeof rule.ts.pattern !== "string" || typeof rule.ts.flags !== "string") {
    throw new Error(`rule ${rule.id} is missing ts pattern`);
  }
  assertSafeLinearPattern(rule.id, rule.ts.pattern);
  new RegExp(rule.ts.pattern, rule.ts.flags);

  if (!rule.admit || typeof rule.admit !== "object" || !ALLOWED_ADMIT_KINDS.has(rule.admit.kind)) {
    throw new Error(`rule ${rule.id} has missing or invalid admit matcher`);
  }
  if (rule.admit.kind === "regex") {
    if (typeof rule.admit.pattern !== "string" || rule.admit.pattern.length === 0) {
      throw new Error(`rule ${rule.id} regex admit matcher is missing pattern`);
    }
    assertSafeLinearPattern(rule.id, rule.admit.pattern);
    new RegExp(rule.admit.pattern, rule.admit.ci ? "gi" : "g");
  }
}

const rows = table.rules.map((rule) => JSON.stringify(rule)).join(",\n  ");

const generated = [
  "// GENERATED FILE. Do not edit by hand.",
  "// Source table: AEP-Components/scanners/rules/scan-rule-table.json",
  "// Generator: AEP-Components/scanners/tools/generate-admit-rule-table.mjs",
  "// This module is the scanners package view of the one scan rule table.",
  "// Rust aep-scanners and Admit policy crates read the same JSON source.",
  "",
  "export type ScanRuleSeverity = \"hard\" | \"soft\";",
  "export type ScanRuleRedaction = \"none\" | \"secret\" | \"pii\";",
  "",
  "export interface ScanRulePattern {",
  "  pattern: string;",
  "  flags: string;",
  "}",
  "",
  "export interface ScanRule {",
  "  id: string;",
  "  class: string;",
  "  category: string;",
  "  default_severity: ScanRuleSeverity;",
  "  redact: ScanRuleRedaction;",
  "  sensitivity_weight: number;",
  "  ts: ScanRulePattern;",
  "  admit: Record<string, unknown>;",
  "}",
  "",
  `export const SCAN_RULE_TABLE_ID = ${JSON.stringify(table.id)};`,
  `export const SCAN_RULE_TABLE_VERSION = ${JSON.stringify(table.table_version)};`,
  `export const SCAN_RULE_TABLE_SOURCE = ${JSON.stringify("AEP-Components/scanners/rules/scan-rule-table.json")};`,
  "",
  "export const SCAN_RULES: ScanRule[] = [",
  "  " + rows,
  "];",
  "",
  "/** Rows of one class that carry a package pattern. */",
  "export function scanRulesForClass(name: string): ScanRule[] {",
  "  return SCAN_RULES.filter((rule) => rule.class === name);",
  "}",
  "",
  "/** Compile one row pattern into a fresh RegExp so the caller own lastIndex is used. */",
  "export function compileRulePattern(rule: ScanRule): RegExp {",
  "  return new RegExp(rule.ts.pattern, rule.ts.flags);",
  "}",
  "",
].join("\n");

if (checkOnly) {
  const existing = readFileSync(target, "utf8");
  if (existing !== generated) {
    console.error(`drift detected: ${target} does not match ${source}`);
    process.exit(1);
  }
  console.log(`ok ${target} rules=${table.rules.length} version=${table.table_version}`);
  process.exit(0);
}

writeFileSync(target, generated, "utf8");
console.log(`wrote ${target} rules=${table.rules.length} version=${table.table_version}`);
